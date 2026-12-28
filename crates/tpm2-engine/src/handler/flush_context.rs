//! Handler for `TPM2_FlushContext` (`0x00000165`, Part 3 §28.4).

use tpm2::commands::FlushContext;
use tpm2::errors::{Position, TpmRc};
use tpm2::{Locality, TpmHt, TpmiStCommandTag};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::unmarshal_command;
use crate::platform::Platform;
use crate::state::{FlushedSession, MAX_ACTIVE_SESSIONS, SESSION_INDEX_MASK};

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
            if (cmd.flush_handle.0 & SESSION_INDEX_MASK) as usize >= MAX_ACTIVE_SESSIONS {
                return Err(TpmRc::VALUE.with(Position::parameter(1)));
            }
            // Part 3 §28.4: flush matching loaded or saved session slot
            // regardless of whether `0x02` (HMAC) or `0x03` (policy) MSO was passed.
            // Flushing a saved session mutates `reset.context_array` and must
            // invalidate any pending orderly shutdown state (`NV_ClearOrderly`,
            // Part 1 §9.3) so a subsequent orderly restart cannot restore the
            // flushed session slot.
            match engine
                .state
                .sessions
                .flush_session(cmd.flush_handle, &mut engine.state.nv.reset)
            {
                Some(FlushedSession::Loaded) => {}
                Some(FlushedSession::Saved) => {
                    engine.state.nv.persistent.orderly_state = None;
                }
                None => return Err(TpmRc::HANDLE.with(Position::parameter(1))),
            }
        }
        _ => return Err(TpmRc::VALUE.with(Position::parameter(1))),
    }

    Ok(0)
}
