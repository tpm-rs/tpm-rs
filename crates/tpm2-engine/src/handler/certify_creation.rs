//! Handler for `TPM2_CertifyCreation` (`0x0000014A`).

use tpm2::commands::{CertifyCreation, responses};
use tpm2::crypto::{Crypto, MAX_SIGNATURE_BYTES, SignatureBuffer};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Locality, Marshal, Name, Ticket, Tpm2b, TpmiStCommandTag, TpmsAttest, TpmsCreationInfo,
    TpmuAttest, UnmarshalCommand,
};

use crate::Engine;
use crate::attest::{resolve_attest_scheme, validate_in_scheme};
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{marshal_response, to_entity_handles, unmarshal_command};
use crate::platform::Platform;

/// Attaches `pos` to unpositioned `TPM_RC_FW_LIMITED`, `TPM_RC_SVN_LIMITED`,
/// and `TPM_RC_VALUE` errors returned by [`Engine::resolve_hierarchy_proof`].
fn position_ticket_hierarchy(rc: TpmRc, pos: Position) -> TpmRc {
    if rc == TpmRc::FW_LIMITED.to_rc() {
        TpmRc::FW_LIMITED.with(pos)
    } else if rc == TpmRc::SVN_LIMITED.to_rc() {
        TpmRc::SVN_LIMITED.with(pos)
    } else if rc == TpmRc::VALUE.to_rc() {
        TpmRc::VALUE.with(pos)
    } else {
        rc
    }
}

/// Handles `TPM2_CertifyCreation` (Part 3, Section 18.3).
pub(crate) fn certify_creation<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    _tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = CertifyCreation::unmarshal_handles(&mut body)?;
    let [raw_sign_handle, object_handle] = raw_handles;
    let sign_handle = (raw_sign_handle != Handle::RH_NULL).then_some(raw_sign_handle);

    // Handle area load-status checks in wire order (Part 3 §5.4) before
    // authorization checks and parameter unmarshaling.
    if let Some(h) = sign_handle {
        engine.ensure_object_loaded(h, Position::handle(1), false)?;
        let _ = engine.resolve_object(h, Position::handle(1))?;
    }
    engine.ensure_object_loaded(object_handle, Position::handle(2), false)?;
    let signer = match sign_handle {
        None => None,
        Some(h) => Some(engine.resolve_object(h, Position::handle(1))?),
    };
    let certified = engine.resolve_object(object_handle, Position::handle(2))?;

    // Authorization check (Part 3 §5.6) for `@signHandle`.
    if signer.is_some_and(|s| !s.has_auth_available()) {
        return Err(TpmRc::AUTH_UNAVAILABLE);
    }

    let handles = to_entity_handles(raw_handles);
    let cmd: CertifyCreation<'_> = unmarshal_command(&handles, body)?;
    validate_in_scheme::<P::Crypto>(cmd.in_scheme, Position::parameter(3))?;

    // 1. Reject sequence objects as `objectHandle`.
    if certified.sequence.is_some() {
        return Err(TpmRc::TYPE.with(Position::handle(2)));
    }

    // 2. Validate signer key and scheme before checking the creation ticket.
    let actual_scheme = resolve_attest_scheme(
        signer,
        cmd.in_scheme,
        Position::handle(1),
        Position::parameter(3),
    )?;

    // 3. Verify the creation ticket.
    let ticket_hierarchy = cmd.creation_ticket.hierarchy();
    // Part 1 §11.5 ("Hierarchy Proofs"): a ticket cannot be used when its
    // associated hierarchy is disabled. Checked after `resolve_hierarchy_proof`
    // so unsupported FW/SVN-limited hierarchies still fail consistently with
    // `FW_LIMITED`/`SVN_LIMITED` on parameter 4 even when the base hierarchy is
    // disabled.
    let _ = engine
        .resolve_hierarchy_proof(ticket_hierarchy)
        .map_err(|rc| position_ticket_hierarchy(rc, Position::parameter(4)))?;
    if !engine.state.is_hierarchy_enabled(ticket_hierarchy) {
        return Err(TpmRc::TICKET.with(Position::parameter(4)));
    }
    let mut obj_name_buf = [0u8; Name::MAX_BYTES];
    let obj_name_bytes = certified.name.as_name().to_bytes(&mut obj_name_buf);
    let (expected_digest, expected_len) = engine.compute_creation_ticket(
        ticket_hierarchy,
        obj_name_bytes,
        cmd.creation_hash.as_slice(),
    )?;
    if !P::Crypto::ct_eq(
        cmd.creation_ticket.digest().as_slice(),
        &expected_digest[..expected_len],
    ) {
        return Err(TpmRc::TICKET.with(Position::parameter(4)));
    }

    // 4. Build and marshal `TPMS_ATTEST`.
    let mut attest = TpmsAttest::new(TpmuAttest::Creation(TpmsCreationInfo {
        object_name: certified.name.as_name(),
        creation_hash: cmd.creation_hash,
    }));
    engine.fill_in_attest_info(&mut attest, signer, actual_scheme, cmd.qualifying_data)?;

    let mut attest_buf = [0u8; TpmsAttest::MAX_SIZE];
    let attest_len = attest.marshal(&mut attest_buf);

    // 5. Sign the attestation payload.
    let mut sig_buf: SignatureBuffer = [0u8; MAX_SIGNATURE_BYTES];
    let signature = engine.sign_attestation_block(
        sign_handle,
        actual_scheme,
        Position::parameter(3),
        &attest_buf[..attest_len],
        &mut sig_buf,
    )?;

    let attest =
        tpm2::Unmarshal::unmarshal(&mut &attest_buf[..attest_len]).map_err(|_| TpmRc::FAILURE)?;
    Ok(marshal_response(
        &responses::CertifyCreation {
            certify_info: Tpm2b(attest),
            signature,
        },
        rsp_body,
    ))
}
