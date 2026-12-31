//! Handler for `TPM2_PolicyOR` (`0x00000171`).

use tpm2::commands::PolicyOR;
use tpm2::crypto::HashContext;
use tpm2::errors::{Position, TpmRc};
use tpm2::{Locality, TpmCc, TpmiAlgHash, TpmiStCommandTag, UnmarshalCommand};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::platform::Platform;
use crate::session::{marshal_empty_response_with_sessions, parse_sessions};

/// Handles `TPM2_PolicyOR` (Part 3, Section 23.6).
pub(crate) fn policy_or<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = PolicyOR::unmarshal_handles(&mut body)?;
    let _ = engine.resolve_policy_session(raw_handles[0], Position::handle(1))?;
    let mut sessions = parse_sessions(
        TpmCc::PolicyOR,
        tag,
        &mut body,
        &raw_handles,
        0,
        &engine.state.sessions,
    )?;
    engine.verify_non_auth_sessions(&mut sessions)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: PolicyOR<'_> = unmarshal_command(&handles, body)?;

    let digests = cmd.p_hash_list.as_slice();

    let session = engine.resolve_policy_session_mut(raw_handles[0], Position::handle(1))?;
    let is_trial = session.is_trial();
    let policy = session.policy_mut().ok_or(TpmRc::FAILURE)?;
    let auth_hash = policy.digest.hash_alg();

    if !is_trial {
        let current = policy.digest.digest();
        if !digests.iter().any(|d| d.as_slice() == current) {
            return Err(TpmRc::VALUE.with(Position::parameter(1)));
        }
    }

    // Part 3 §23.6: zero `policyDigest` before extending with `TPM_CC_PolicyOR`
    // and every digest buffer in `pHashList`.
    let zero_digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let mut ctx = HashContext::<P::Crypto>::new(auth_hash)
        .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    ctx.update(&zero_digest[..auth_hash.digest_size()])
        .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    ctx.update(&TpmCc::PolicyOR.code().to_be_bytes())
        .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    for d in digests {
        ctx.update(d.as_slice())
            .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    }
    let mut new_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let new_digest = ctx
        .finalize(&mut new_buf)
        .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    policy.digest = new_digest.to_buf();

    marshal_empty_response_with_sessions(engine, &sessions, rsp_body)
}
