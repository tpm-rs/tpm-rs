//! Handler for `TPM2_PolicyCommandCode` (`0x0000016C`).

use tpm2::commands::PolicyCommandCode;
use tpm2::errors::{Position, TpmRc};
use tpm2::{Locality, TpmCc, TpmiStCommandTag, UnmarshalCommand};

use crate::Engine;
use crate::dispatch::{self, MAX_RESPONSE_BODY};
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::platform::Platform;
use crate::policy::extend_policy_digest;
use crate::session::{marshal_empty_response_with_sessions, parse_sessions};

/// Handles `TPM2_PolicyCommandCode` (Part 3, Section 23.11).
pub(crate) fn policy_command_code<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = PolicyCommandCode::unmarshal_handles(&mut body)?;
    let _ = engine.resolve_policy_session(raw_handles[0], Position::handle(1))?;
    let mut sessions = parse_sessions(
        TpmCc::PolicyCommandCode,
        tag,
        &mut body,
        &raw_handles,
        0,
        &engine.state.sessions,
    )?;
    engine.verify_non_auth_sessions(&mut sessions)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: PolicyCommandCode = unmarshal_command(&handles, body)?;

    let session = engine.resolve_policy_session_mut(raw_handles[0], Position::handle(1))?;
    let policy = session.policy_mut().ok_or(TpmRc::FAILURE)?;

    // Part 3 §23.11: reject conflicting commandCode before checking whether
    // `cmd.code` is implemented (`TPM_RC_VALUE + P1`, then `TPM_RC_POLICY_CC + P1`).
    if let Some(existing) = policy.command_code
        && existing != cmd.code
    {
        return Err(TpmRc::VALUE.with(Position::parameter(1)));
    }
    if dispatch::handler::<P>(cmd.code).is_none() {
        return Err(TpmRc::POLICY_CC.with(Position::parameter(1)));
    }

    let cc_bytes = cmd.code.code().to_be_bytes();
    policy.digest =
        extend_policy_digest::<P::Crypto>(&policy.digest, TpmCc::PolicyCommandCode, &[&cc_bytes])?;
    policy.command_code = Some(cmd.code);

    marshal_empty_response_with_sessions(engine, &sessions, rsp_body)
}
