//! Handler for `TPM2_PolicyAuthorize` (`0x0000016A`).

use tpm2::commands::PolicyAuthorize;
use tpm2::crypto::{Crypto, HmacContext, check_hash_supported, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Alg, Handle, Locality, Name, Ticket, TpmCc, TpmSt, TpmiAlgHash, TpmiStCommandTag,
    TpmtTkVerified, UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::platform::Platform;
use crate::policy::{extend_policy_digest_two_step, position_limited_hierarchy};
use crate::session::{marshal_empty_response_with_sessions, parse_sessions};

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

    let sessions = parse_sessions(tag, &mut body, 0)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: PolicyAuthorize<'_> = unmarshal_command(&handles, body)?;

    // Validate backend hash support for `DigestVerified` ticket `digest_alg`
    // at parameter-unmarshaling time, including on trial sessions (Part 3 §5.8.2).
    if let TpmtTkVerified::DigestVerified(_, digest_alg, _) = cmd.check_ticket {
        check_hash_supported::<P::Crypto>(digest_alg)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(4))))?;
    }

    // `keySign` must be a valid digest Name (`nameAlg || H(public)`).
    // Part 3 §23.16.1: return `TPM_RC_SIZE + P3` for size < 2, `TPM_RC_HASH + P3`
    // when the first two octets are not a supported hash algorithm, and
    // `TPM_RC_SIZE + P3` when the remaining length does not match its digest size.
    let key_sign_alg = match cmd.key_sign {
        Name::Empty => return Err(TpmRc::SIZE.with(Position::parameter(3))),
        Name::Handle(h) => {
            let alg = TpmiAlgHash::try_from(Alg::new((h.0 >> 16) as u16))
                .map_err(|_| TpmRc::HASH.with(Position::parameter(3)))?;
            check_hash_supported::<P::Crypto>(alg)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(3))))?;
            return Err(TpmRc::SIZE.with(Position::parameter(3)));
        }
        Name::Digest(key_sign_ha) => {
            let alg = key_sign_ha.hash_alg();
            check_hash_supported::<P::Crypto>(alg)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(3))))?;
            alg
        }
    };

    let mut key_sign_buf = [0u8; Name::MAX_BYTES];
    let key_sign_bytes = cmd.key_sign.to_bytes(&mut key_sign_buf);

    if !is_trial {
        let current_digest = engine
            .resolve_policy_session(raw_handles[0], Position::handle(1))?
            .policy()
            .ok_or(TpmRc::FAILURE)?
            .digest
            .digest();
        if cmd.approved_policy.as_slice() != current_digest {
            return Err(TpmRc::VALUE.with(Position::parameter(1)));
        }

        let ticket_hierarchy = cmd.check_ticket.hierarchy();
        let proof = engine
            .resolve_hierarchy_proof(ticket_hierarchy)
            .map_err(|rc| {
                let positioned = position_limited_hierarchy(rc, Position::parameter(4));
                if positioned == TpmRc::VALUE.to_rc() {
                    TpmRc::POLICY
                } else {
                    positioned
                }
            })?;
        // A `TPM_RH_NULL` ticket or empty digest never validates in `PolicyAuthorize`
        // (Part 3 §23.16.1: invalid ticket returns `TPM_RC_POLICY`).
        if ticket_hierarchy == Handle::RH_NULL || cmd.check_ticket.digest().as_slice().is_empty() {
            return Err(TpmRc::POLICY);
        }

        let approved_bytes = cmd.approved_policy.as_slice();
        let policy_ref_bytes = cmd.policy_ref.as_slice();
        let mut expected_buf = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
        let expected_len = match cmd.check_ticket {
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
            cmd.check_ticket.digest().as_slice(),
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
        cmd.policy_ref.as_slice(),
    )?;

    let session = engine.resolve_policy_session_mut(raw_handles[0], Position::handle(1))?;
    session.policy_mut().ok_or(TpmRc::FAILURE)?.digest = new_digest;

    marshal_empty_response_with_sessions(&sessions, rsp_body)
}
