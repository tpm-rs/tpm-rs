//! Handler for `TPM2_ContextLoad` (`0x00000161`, Part 3 §28.3).

use tpm2::commands::ContextLoad;
use tpm2::errors::{Position, TpmRc};
use tpm2::{Handle, Locality, Marshal, TpmHt, TpmiStCommandTag};
use zeroize::Zeroizing;

use crate::Engine;
use crate::context::{
    MAX_CONTEXT_PAYLOAD_SIZE, SAVED_HANDLE_OBJECT, SAVED_HANDLE_SEQUENCE, SAVED_HANDLE_ST_CLEAR,
    decode_context_object, decode_context_sequence, decode_context_session,
};
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::unmarshal_command;
use crate::platform::Platform;
use crate::state::{MAX_ACTIVE_SESSIONS, MAX_CONTEXT_GAP, SESSION_INDEX_MASK};

/// Handles `TPM2_ContextLoad` (Part 3, Section 28.3).
///
/// Sessions are forbidden for this command and rejected in `Engine::try_execute`
/// with `TPM_RC_AUTH_CONTEXT`.
pub(crate) fn context_load<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    _tag: TpmiStCommandTag,
    body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: ContextLoad<'_> = unmarshal_command(&[], body)?;
    let ctx = cmd.context;

    // Part 1 §27.2.2–§27.2.3 & Part 2 §14.6.1–§14.6.2 (see also
    // `docs/specs/ReferenceSpecConflicts.md` Spec Conflict 6): validate
    // `savedHandle` session range and `sequence` viable bounds BEFORE any
    // cryptographic processing occurs.
    match ctx.saved_handle.handle_type() {
        Some(TpmHt::Transient) => {
            if ctx.sequence == 0 || ctx.sequence > engine.state.nv.reset.object_context_id {
                return Err(TpmRc::VALUE.with(Position::parameter(1)));
            }
        }
        Some(TpmHt::HMACSession | TpmHt::PolicySession) => {
            if (ctx.saved_handle.0 & SESSION_INDEX_MASK) as usize >= MAX_ACTIVE_SESSIONS {
                return Err(TpmRc::VALUE.with(Position::parameter(1)));
            }
            let reset = &engine.state.nv.reset;
            if ctx.sequence == 0
                || ctx.sequence >= reset.context_counter
                || (reset.context_counter - ctx.sequence) > MAX_CONTEXT_GAP
            {
                return Err(TpmRc::VALUE.with(Position::parameter(1)));
            }
        }
        _ => return Err(TpmRc::VALUE.with(Position::parameter(1))),
    }

    // Verify integrity HMAC in constant time BEFORE deriving encryption keys,
    // then decrypt and verify the embedded 8-byte sequence fingerprint.
    let mut payload_buf = Zeroizing::new([0u8; MAX_CONTEXT_PAYLOAD_SIZE]);
    let payload_len = engine.unwrap_context_blob(
        ctx.hierarchy,
        ctx.sequence,
        ctx.saved_handle,
        ctx.context_blob.as_slice(),
        &mut payload_buf,
    )?;
    let payload = &payload_buf[..payload_len];

    let loaded_handle = match ctx.saved_handle.handle_type() {
        Some(TpmHt::Transient) => {
            if !engine.state.is_hierarchy_enabled(ctx.hierarchy) {
                return Err(TpmRc::HIERARCHY.with(Position::parameter(1)));
            }
            let allocated = engine.state.objects.allocate_transient_handle()?;
            let obj = match ctx.saved_handle {
                SAVED_HANDLE_OBJECT => {
                    let obj = decode_context_object::<P::Crypto>(allocated, payload)?;
                    if obj.st_clear || obj.hierarchy != ctx.hierarchy {
                        return Err(TpmRc::FAILURE);
                    }
                    obj
                }
                SAVED_HANDLE_ST_CLEAR => {
                    let obj = decode_context_object::<P::Crypto>(allocated, payload)?;
                    if !obj.st_clear || obj.hierarchy != ctx.hierarchy {
                        return Err(TpmRc::FAILURE);
                    }
                    obj
                }
                SAVED_HANDLE_SEQUENCE => {
                    if ctx.hierarchy != Handle::RH_NULL {
                        return Err(TpmRc::FAILURE);
                    }
                    decode_context_sequence::<P::Crypto>(allocated, payload)?
                }
                _ => return Err(TpmRc::FAILURE),
            };
            engine.state.objects.insert(obj)?;
            allocated
        }
        Some(TpmHt::HMACSession | TpmHt::PolicySession) => {
            if ctx.hierarchy != Handle::RH_NULL {
                return Err(TpmRc::FAILURE);
            }
            let session = decode_context_session(payload)?;
            if session.handle != ctx.saved_handle {
                return Err(TpmRc::FAILURE);
            }

            if !engine.state.sessions.is_saved_sequence_valid(
                ctx.saved_handle,
                ctx.sequence,
                &engine.state.nv.reset,
            ) {
                return Err(TpmRc::HANDLE.with(Position::parameter(1)));
            }

            engine
                .state
                .sessions
                .load_saved_session(session, &mut engine.state.nv.reset)?;
            engine.state.nv.persistent.orderly_state = None;
            ctx.saved_handle
        }
        _ => return Err(TpmRc::FAILURE),
    };

    let handle_bytes = loaded_handle.0.to_be_bytes();
    rsp_body[..Handle::MAX_SIZE].copy_from_slice(&handle_bytes);
    Ok(Handle::MAX_SIZE)
}
