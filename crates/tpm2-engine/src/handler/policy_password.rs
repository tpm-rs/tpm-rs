//! Handler for `TPM2_PolicyPassword` (`0x0000018C`).

use tpm2::commands::PolicyPassword;
use tpm2::errors::{Position, TpmRc};
use tpm2::{Locality, TpmCc, TpmiStCommandTag, UnmarshalCommand};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::platform::Platform;
use crate::policy::extend_policy_digest;
use crate::session::{marshal_empty_response_with_sessions, parse_sessions};

/// Handles `TPM2_PolicyPassword` (Part 3, Section 23.18).
///
/// Extends `policyDigest` using `TPM_CC_PolicyAuthValue` (not
/// `TPM_CC_PolicyPassword`) so that a policy satisfied by `PolicyPassword`
/// produces the same digest as `PolicyAuthValue`.
pub(crate) fn policy_password<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = PolicyPassword::unmarshal_handles(&mut body)?;
    let _ = engine.resolve_policy_session(raw_handles[0], Position::handle(1))?;
    let mut sessions = parse_sessions(
        TpmCc::PolicyPassword,
        tag,
        &mut body,
        &raw_handles,
        0,
        &engine.state.sessions,
    )?;
    engine.verify_non_auth_sessions(&mut sessions)?;
    let handles = to_entity_handles(raw_handles);
    let _cmd: PolicyPassword = unmarshal_command(&handles, body)?;

    let session = engine.resolve_policy_session_mut(raw_handles[0], Position::handle(1))?;
    let is_trial = session.is_trial();
    let policy = session.policy_mut().ok_or(TpmRc::FAILURE)?;
    policy.digest = extend_policy_digest::<P::Crypto>(&policy.digest, TpmCc::PolicyAuthValue, &[])?;
    if !is_trial {
        policy.is_password_needed = true;
        policy.is_auth_value_needed = false;
    }

    marshal_empty_response_with_sessions(engine, &sessions, rsp_body)
}
