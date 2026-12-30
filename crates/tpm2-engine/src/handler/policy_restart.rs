//! Handler for `TPM2_PolicyRestart` (`0x00000180`).

use tpm2::commands::PolicyRestart;
use tpm2::errors::{Position, TpmRc};
use tpm2::{Locality, TpmCc, TpmiStCommandTag, UnmarshalCommand};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::platform::Platform;
use crate::session::{marshal_empty_response_with_sessions, parse_sessions};

/// Handles `TPM2_PolicyRestart` (Part 3, Section 11.2).
pub(crate) fn policy_restart<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = PolicyRestart::unmarshal_handles(&mut body)?;
    let _ = engine.resolve_policy_session(raw_handles[0], Position::handle(1))?;
    let mut sessions = parse_sessions(
        TpmCc::PolicyRestart,
        tag,
        &mut body,
        &raw_handles,
        0,
        &engine.state.sessions,
    )?;
    engine.verify_non_auth_sessions(&mut sessions)?;
    let handles = to_entity_handles(raw_handles);
    let _cmd: PolicyRestart = unmarshal_command(&handles, body)?;

    let session = engine.resolve_policy_session_mut(raw_handles[0], Position::handle(1))?;
    session.policy_mut().ok_or(TpmRc::FAILURE)?.reset();

    marshal_empty_response_with_sessions(engine, &sessions, rsp_body)
}
