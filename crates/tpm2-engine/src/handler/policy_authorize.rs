//! Handler for `TPM2_PolicyAuthorize` (`0x0000016A`).

use tpm2::commands::PolicyAuthorize;
use tpm2::crypto::{Crypto, HmacContext, check_hash_supported, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Alg, Handle, Locality, Name, Ticket, Tpm2bDigest, Tpm2bNonce, TpmCc, TpmSt, TpmiAlgHash,
    TpmiStCommandTag, TpmtTkVerified, Unmarshal, UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::platform::Platform;
use crate::policy::extend_policy_digest_two_step;
use crate::session::{marshal_empty_response_with_sessions, parse_sessions};

/// Unmarshals `TPM2B_NAME` as raw bytes bounded by [`Name::MAX_BYTES`]
/// (`TPM2B_NAME_MarshalUnmarshal`, Part 2 §10.4.3), deferring inner hash
/// algorithm and digest-size validation to `TPM2_PolicyAuthorize` command
/// actions (Part 3 §23.16.1).
fn unmarshal_raw_name<'a>(src: &mut &'a [u8], pos: Position) -> Result<&'a [u8], TpmRc> {
    let len: usize = u16::unmarshal(src).map_err(|e| e.with(pos))?.into();
    if len > Name::MAX_BYTES {
        return Err(TpmRc::SIZE.with(pos));
    }
    let (buf, rest) = src
        .split_at_checked(len)
        .ok_or_else(|| TpmRc::INSUFFICIENT.with(pos))?;
    *src = rest;
    Ok(buf)
}

/// Unmarshals `TPMT_TK_VERIFIED` in strict wire order (Part 2 §10.6.5,
/// Part 3 §5.8.2), validating `digest_alg` against `C` (`TPM_RC_HASH + pos`)
/// before reading `digest` on `TPM_ST_DIGEST_VERIFIED` tickets.
fn unmarshal_and_validate_tk_verified<'a, C: Crypto>(
    src: &mut &'a [u8],
    pos: Position,
) -> Result<TpmtTkVerified<'a>, TpmRc> {
    let tag = TpmSt::unmarshal(src).map_err(|e| e.with(pos))?;
    let unmarshal_hierarchy = |src: &mut &'a [u8]| -> Result<Handle, TpmRc> {
        let h = Handle::unmarshal(src).map_err(|e| e.with(pos))?;
        if !matches!(
            h.normalize_hierarchy(),
            Handle::RH_OWNER | Handle::RH_ENDORSEMENT | Handle::RH_PLATFORM | Handle::RH_NULL
        ) {
            return Err(TpmRc::VALUE.with(pos));
        }
        Ok(h)
    };
    match tag {
        TpmSt::VERIFIED => {
            let hierarchy = unmarshal_hierarchy(src)?;
            let digest = Tpm2bDigest::unmarshal(src).map_err(|e| e.with(pos))?;
            Ok(TpmtTkVerified::Verified(hierarchy, digest))
        }
        TpmSt::MESSAGE_VERIFIED => {
            let hierarchy = unmarshal_hierarchy(src)?;
            let digest = Tpm2bDigest::unmarshal(src).map_err(|e| e.with(pos))?;
            Ok(TpmtTkVerified::MessageVerified(hierarchy, digest))
        }
        TpmSt::DIGEST_VERIFIED => {
            let hierarchy = unmarshal_hierarchy(src)?;
            let digest_alg = TpmiAlgHash::unmarshal(src).map_err(|e| e.with(pos))?;
            check_hash_supported::<C>(digest_alg)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(pos)))?;
            let digest = Tpm2bDigest::unmarshal(src).map_err(|e| e.with(pos))?;
            Ok(TpmtTkVerified::DigestVerified(
                hierarchy, digest_alg, digest,
            ))
        }
        _ => Err(TpmRc::TAG.with(pos)),
    }
}

/// Handles `TPM2_PolicyAuthorize` (Part 3, Section 23.16).
pub(crate) fn policy_authorize<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = PolicyAuthorize::unmarshal_handles(&mut body)?;
    let session = engine.resolve_policy_session(raw_handles[0], Position::handle(1))?;
    let auth_hash = session.auth_hash();
    let is_trial = session.is_trial();

    let sessions = parse_sessions(tag, &mut body, 0, &engine.state.sessions)?;

    // Unmarshal parameters in wire order (Part 3 §5.8.2 & Table 170):
    // P1 `approvedPolicy`, P2 `policyRef`, P3 `keySign` (raw TPM2B_NAME),
    // P4 `checkTicket`.
    let approved_policy =
        Tpm2bDigest::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(1)))?;
    let policy_ref =
        Tpm2bNonce::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(2)))?;
    let key_sign_bytes = unmarshal_raw_name(&mut body, Position::parameter(3))?;
    let check_ticket =
        unmarshal_and_validate_tk_verified::<P::Crypto>(&mut body, Position::parameter(4))?;
    if !body.is_empty() {
        return Err(TpmRc::SIZE.to_rc());
    }

    // `keySign` must be a valid digest Name (`nameAlg || H(public)`).
    // Part 3 §23.16.1: return `TPM_RC_SIZE + P3` for size < 2, `TPM_RC_HASH + P3`
    // when the first two octets are not a supported hash algorithm, and
    // `TPM_RC_SIZE + P3` when the remaining length does not match its digest size.
    if key_sign_bytes.len() < 2 {
        return Err(TpmRc::SIZE.with(Position::parameter(3)));
    }
    let alg_id = u16::from_be_bytes([key_sign_bytes[0], key_sign_bytes[1]]);
    let key_sign_alg = TpmiAlgHash::try_from(Alg::new(alg_id))
        .map_err(|_| TpmRc::HASH.with(Position::parameter(3)))?;
    check_hash_supported::<P::Crypto>(key_sign_alg)
        .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(3))))?;
    if key_sign_bytes.len() - 2 != key_sign_alg.digest_size() {
        return Err(TpmRc::SIZE.with(Position::parameter(3)));
    }

    if !is_trial {
        let current_digest = engine
            .resolve_policy_session(raw_handles[0], Position::handle(1))?
            .policy()
            .ok_or(TpmRc::FAILURE)?
            .digest
            .digest();
        if approved_policy.as_slice() != current_digest {
            return Err(TpmRc::VALUE.with(Position::parameter(1)));
        }

        let ticket_hierarchy = check_ticket.hierarchy();
        // A `TPM_RH_NULL` (including FW/SVN-limited NULL) ticket, empty digest,
        // disabled hierarchy, or unsupported limited hierarchy can never validate
        // in `PolicyAuthorize` (Part 1 §11.5, Part 3 §23.16.1).
        if ticket_hierarchy.normalize_hierarchy() == Handle::RH_NULL
            || check_ticket.digest().as_slice().is_empty()
            || !engine.state.is_hierarchy_enabled(ticket_hierarchy)
        {
            return Err(TpmRc::POLICY);
        }
        let proof = engine
            .resolve_hierarchy_proof(ticket_hierarchy)
            .map_err(|_| TpmRc::POLICY)?;

        let approved_bytes = approved_policy.as_slice();
        let policy_ref_bytes = policy_ref.as_slice();
        let mut expected_buf = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
        let expected_len = match check_ticket {
            TpmtTkVerified::Verified(..) => {
                let mut a_hash_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
                let a_hash = hash::<P::Crypto>(
                    key_sign_alg,
                    &[approved_bytes, policy_ref_bytes],
                    &mut a_hash_buf,
                )
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(3))))?;

                let mut ctx = HmacContext::<P::Crypto>::new(P::CONTEXT_INTEGRITY_HASH_ALG, proof)
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                ctx.update(&TpmSt::VERIFIED.id().to_be_bytes())
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                ctx.update(a_hash.digest())
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                ctx.update(key_sign_bytes)
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                ctx.finalize(&mut *expected_buf)
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?
                    .digest()
                    .len()
            }
            TpmtTkVerified::MessageVerified(..) => {
                let mut ctx = HmacContext::<P::Crypto>::new(P::CONTEXT_INTEGRITY_HASH_ALG, proof)
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                ctx.update(&TpmSt::MESSAGE_VERIFIED.id().to_be_bytes())
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                ctx.update(approved_bytes)
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                ctx.update(policy_ref_bytes)
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                ctx.update(key_sign_bytes)
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                ctx.finalize(&mut *expected_buf)
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?
                    .digest()
                    .len()
            }
            TpmtTkVerified::DigestVerified(_, digest_alg, _) => {
                let mut a_hash_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
                let a_hash = hash::<P::Crypto>(
                    digest_alg,
                    &[approved_bytes, policy_ref_bytes],
                    &mut a_hash_buf,
                )
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(4))))?;

                let mut ctx = HmacContext::<P::Crypto>::new(P::CONTEXT_INTEGRITY_HASH_ALG, proof)
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                ctx.update(&TpmSt::DIGEST_VERIFIED.id().to_be_bytes())
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                ctx.update(a_hash.digest())
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                ctx.update(key_sign_bytes)
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                ctx.update(&Alg::from(digest_alg).id().to_be_bytes())
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                ctx.finalize(&mut *expected_buf)
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?
                    .digest()
                    .len()
            }
        };

        if !P::Crypto::ct_eq(
            check_ticket.digest().as_slice(),
            &expected_buf[..expected_len],
        ) {
            return Err(TpmRc::POLICY);
        }
    }

    // Part 3 §23.16: zero `policyDigest` before the two-step hash with `keySign`
    // and `policyRef`.
    let zero_digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let new_digest = extend_policy_digest_two_step::<P::Crypto>(
        &zero_digest[..auth_hash.digest_size()],
        auth_hash,
        TpmCc::PolicyAuthorize,
        key_sign_bytes,
        policy_ref.as_slice(),
    )?;

    let session = engine.resolve_policy_session_mut(raw_handles[0], Position::handle(1))?;
    session.policy_mut().ok_or(TpmRc::FAILURE)?.digest = new_digest;

    marshal_empty_response_with_sessions(&sessions, rsp_body)
}
