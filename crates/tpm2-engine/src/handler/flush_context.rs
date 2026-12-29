//! Handler for `TPM2_FlushContext` (`0x00000165`, Part 3 §28.4).

use tpm2::commands::FlushContext;
use tpm2::errors::{Position, TpmRc};
use tpm2::{Locality, TpmHt, TpmiStCommandTag};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::unmarshal_command;
use crate::platform::Platform;
use crate::state::SESSION_INDEX_MASK;

/// Handles `TPM2_FlushContext` (Part 3, Section 28.4).
///
/// Sessions are forbidden for this command and rejected in `Engine::try_execute`
/// with `TPM_RC_AUTH_CONTEXT`.
pub(crate) fn flush_context<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    _tag: TpmiStCommandTag,
    body: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: FlushContext = unmarshal_command(&[], body)?;

    // Part 2 §9.11 (`TPMI_DH_CONTEXT`) & §7.5 (`TPM_HC`): reject transient
    // indices `>= MAX_LOADED_OBJECTS` and session indices
    // `>= MAX_ACTIVE_SESSIONS` with `TPM_RC_VALUE + P1` before lookup.
    match cmd.flush_handle.handle_type() {
        Some(TpmHt::Transient) => {
            if (cmd.flush_handle.0 & 0x00FF_FFFF) as usize >= engine.state.objects.capacity() {
                return Err(TpmRc::VALUE.with(Position::parameter(1)));
            }
            engine
                .state
                .objects
                .remove_transient(cmd.flush_handle)
                .ok_or_else(|| TpmRc::HANDLE.with(Position::parameter(1)))?;
        }
        Some(TpmHt::HMACSession | TpmHt::PolicySession) => {
            if (cmd.flush_handle.0 & SESSION_INDEX_MASK) as usize
                >= engine.state.sessions.capacity()
            {
                return Err(TpmRc::VALUE.with(Position::parameter(1)));
            }
            // Part 3 §28.4: flush matching session slot regardless of whether
            // `0x02` (HMAC) or `0x03` (policy) MSO was passed.
            engine
                .state
                .sessions
                .remove_by_slot(cmd.flush_handle)
                .ok_or_else(|| TpmRc::HANDLE.with(Position::parameter(1)))?;
        }
        _ => return Err(TpmRc::VALUE.with(Position::parameter(1))),
    }

    Ok(0)
}
