//! Handler for `TPM2_PolicyNV` (`0x00000149`).

use core::cmp::Ordering;

use tpm2::commands::PolicyNV;
use tpm2::crypto::hash;
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Locality, Name, Tpm2bOperand, TpmCc, TpmEo, TpmHt, TpmNt, TpmaNv, TpmiAlgHash,
    TpmiStCommandTag, UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::{MAX_COMMAND_SIZE, MAX_RESPONSE_BODY};
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::nv::index::nv_read_auth_check;
use crate::nv::{IndexState, map_nv_storage_err};
use crate::platform::Platform;
use crate::policy::extend_policy_digest;
use crate::session::{marshal_empty_response_with_sessions, parse_sessions};

fn signed_compare(a: &[u8], b: &[u8]) -> Ordering {
    if a.is_empty() || b.is_empty() {
        return a.cmp(b);
    }
    let sign_a = a[0] & 0x80;
    let sign_b = b[0] & 0x80;
    if sign_a != sign_b {
        if sign_a != 0 {
            Ordering::Less
        } else {
            Ordering::Greater
        }
    } else {
        a.cmp(b)
    }
}

fn evaluate_comparison(op: TpmEo, operand_a: &[u8], operand_b: &[u8]) -> bool {
    match op {
        TpmEo::Eq => operand_a == operand_b,
        TpmEo::Neq => operand_a != operand_b,
        TpmEo::SignedGT => signed_compare(operand_a, operand_b) == Ordering::Greater,
        TpmEo::UnsignedGT => operand_a.cmp(operand_b) == Ordering::Greater,
        TpmEo::SignedLT => signed_compare(operand_a, operand_b) == Ordering::Less,
        TpmEo::UnsignedLT => operand_a.cmp(operand_b) == Ordering::Less,
        TpmEo::SignedGE => signed_compare(operand_a, operand_b) != Ordering::Less,
        TpmEo::UnsignedGE => operand_a.cmp(operand_b) != Ordering::Less,
        TpmEo::SignedLE => signed_compare(operand_a, operand_b) != Ordering::Greater,
        TpmEo::UnsignedLE => operand_a.cmp(operand_b) != Ordering::Greater,
        TpmEo::BitSet => operand_a
            .iter()
            .zip(operand_b.iter())
            .all(|(&a, &b)| (a & b) == b),
        TpmEo::BitClear => operand_a
            .iter()
            .zip(operand_b.iter())
            .all(|(&a, &b)| (a & b) == 0),
    }
}

/// Handles `TPM2_PolicyNV` (Part 3, Section 23.9).
pub(crate) fn policy_nv<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = PolicyNV::unmarshal_handles(&mut body)?;
    let [auth_handle, nv_index, policy_session] = raw_handles;

    // Handle area validation in wire order: H1 (`authHandle`), H2 (`nvIndex`),
    // H3 (`policySession`).
    if matches!(auth_handle, Handle::RH_OWNER | Handle::RH_PLATFORM)
        && !engine.state.is_hierarchy_enabled(auth_handle)
    {
        return Err(TpmRc::HIERARCHY.with(Position::handle(1)));
    }
    let (auth_header, header) =
        if auth_handle == nv_index && auth_handle.handle_type() == Some(TpmHt::NVIndex) {
            (
                None,
                engine.nv_accessible_index_header(auth_handle, Position::handle(1))?,
            )
        } else {
            let auth_header = (auth_handle.handle_type() == Some(TpmHt::NVIndex))
                .then(|| engine.nv_accessible_index_header(auth_handle, Position::handle(1)))
                .transpose()?;
            let header = engine.nv_accessible_index_header(nv_index, Position::handle(2))?;
            (auth_header, header)
        };
    let session = engine.resolve_policy_session(policy_session, Position::handle(3))?;
    let auth_hash = session.auth_hash();
    let is_trial = session.is_trial();

    // Session parsing and USER-role authorization on `authHandle`.
    let mut sessions = parse_sessions(
        TpmCc::PolicyNV,
        tag,
        &mut body,
        &raw_handles,
        1,
        &engine.state.sessions,
    )?;
    // Part 3 §31.1: on non-trial self-authorized reads, check `TPMA_NV_WRITTEN`
    // before verifying the NV Index `authValue` so unwritten indices return
    // `TPM_RC_NV_UNINITIALIZED` without triggering DA.
    if !is_trial
        && auth_handle == nv_index
        && header.attributes.contains(TpmaNv::AUTHREAD)
        && !matches!(
            header.attributes.get_index_type(),
            Some(TpmNt::PinFail | TpmNt::PinPass)
        )
        && !header.attributes.contains(TpmaNv::WRITTEN)
    {
        return Err(TpmRc::NV_UNINITIALIZED);
    }
    engine.authorize_nv_handle(
        &mut sessions,
        0,
        auth_handle,
        Position::handle(1),
        Some(auth_header.as_ref().unwrap_or(&header)),
        false,
    )?;
    let mut decrypt_buf = Zeroizing::new([0u8; MAX_COMMAND_SIZE]);
    let body = engine.finish_command_sessions(&mut sessions, body, &mut decrypt_buf)?;

    let handles = to_entity_handles(raw_handles);
    let cmd: PolicyNV<'_> = unmarshal_command(&handles, body)?;

    let operand_b = cmd.operand_b.as_slice();
    // Part 3 §23.9.1 & §31.1: read-authorization eligibility (`OWNERREAD`,
    // `PPREAD`, `authHandle == nvIndex`) applies to trial sessions as well.
    nv_read_auth_check(auth_handle, nv_index, header.attributes)?;
    if !is_trial {
        if header.attributes.contains(TpmaNv::READLOCKED) {
            return Err(TpmRc::NV_LOCKED);
        }
        if !header.attributes.contains(TpmaNv::WRITTEN) {
            return Err(TpmRc::NV_UNINITIALIZED);
        }
        if cmd.offset > header.data_size {
            return Err(TpmRc::VALUE.with(Position::parameter(2)));
        }
        if usize::from(header.data_size - cmd.offset) < operand_b.len() {
            return Err(TpmRc::NV_RANGE);
        }

        let mut operand_a = Zeroizing::new([0u8; Tpm2bOperand::CAP]);
        engine
            .state
            .nv
            .index
            .read_item(
                nv_index.0,
                header.metadata_size + cmd.offset,
                &mut operand_a[..operand_b.len()],
            )
            .map_err(map_nv_storage_err)?;

        if !evaluate_comparison(cmd.operation, &operand_a[..operand_b.len()], operand_b) {
            return Err(TpmRc::POLICY);
        }
    }

    // args = H_authHash(operandB || offset || operation)
    let offset_bytes = cmd.offset.to_be_bytes();
    let op_bytes = (cmd.operation as u16).to_be_bytes();
    let mut args_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let args = hash::<P::Crypto>(
        auth_hash,
        &[operand_b, &offset_bytes, &op_bytes],
        &mut args_buf,
    )
    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;

    let nv_name = header.compute_name::<P::Crypto>()?;
    let mut name_buf = [0u8; Name::MAX_BYTES];
    let nv_name_bytes = nv_name.as_name().to_bytes(&mut name_buf);

    let session = engine.resolve_policy_session_mut(policy_session, Position::handle(3))?;
    let policy = session.policy_mut().ok_or(TpmRc::FAILURE)?;
    policy.digest = extend_policy_digest::<P::Crypto>(
        &policy.digest,
        TpmCc::PolicyNV,
        &[args.digest(), nv_name_bytes],
    )?;

    marshal_empty_response_with_sessions(engine, &sessions, rsp_body)
}
