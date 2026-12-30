//! Handler for `TPM2_ContextSave` (`0x00000162`, Part 3 §28.2).

use tpm2::commands::{ContextSave, responses};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Locality, Tpm2bContextData, TpmHt, TpmiStCommandTag, TpmsContext, UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::context::{
    MAX_CONTEXT_BLOB_SIZE, MAX_CONTEXT_PAYLOAD_SIZE, SAVED_HANDLE_OBJECT, SAVED_HANDLE_SEQUENCE,
    SAVED_HANDLE_ST_CLEAR, encode_context_object, encode_context_sequence, encode_context_session,
};
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{marshal_response, to_entity_handles, unmarshal_command};
use crate::platform::Platform;
use crate::state::{MAX_ACTIVE_SESSIONS, SESSION_INDEX_MASK};

/// Handles `TPM2_ContextSave` (Part 3, Section 28.2).
///
/// Handle area validation (Part 3 §5.4) runs before rejecting `TPM_ST_SESSIONS`
/// with `TPM_RC_AUTH_CONTEXT` (Part 3 §5.5 item 1).
pub(crate) fn context_save<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = ContextSave::unmarshal_handles(&mut body)?;
    let [save_handle] = raw_handles;

    // Handle area validation (Part 3 §5.4) precedes session and parameter checks.
    match save_handle.handle_type() {
        Some(TpmHt::Transient) => {
            let _ = engine.resolve_object(save_handle, Position::handle(1))?;
        }
        Some(TpmHt::HMACSession | TpmHt::PolicySession) => {
            if (save_handle.0 & SESSION_INDEX_MASK) as usize >= MAX_ACTIVE_SESSIONS {
                return Err(TpmRc::VALUE.with(Position::handle(1)));
            }
            let session = engine
                .state
                .sessions
                .get(save_handle)
                .ok_or(TpmRc::REFERENCE_H0)?;
            if session.handle != save_handle {
                return Err(TpmRc::HANDLE.with(Position::handle(1)));
            }
        }
        _ => return Err(TpmRc::VALUE.with(Position::handle(1))),
    }

    // Session area validation (Part 3 §5.5 item 1): `TPM2_ContextSave` forbids
    // sessions (`TPM_ST_NO_SESSIONS`).
    if tag == TpmiStCommandTag::Sessions {
        return Err(TpmRc::AUTH_CONTEXT);
    }

    let handles = to_entity_handles(raw_handles);
    let _cmd: ContextSave = unmarshal_command(&handles, body)?;

    let mut payload_buf = Zeroizing::new([0u8; MAX_CONTEXT_PAYLOAD_SIZE]);
    let mut blob_buf = Zeroizing::new([0u8; MAX_CONTEXT_BLOB_SIZE]);

    let (sequence, saved_handle, hierarchy, blob_len) = match save_handle.handle_type() {
        Some(TpmHt::Transient) => {
            let next_id = engine
                .state
                .nv
                .reset
                .object_context_id
                .checked_add(1)
                .ok_or(TpmRc::FAILURE)?;

            let (saved_handle, hierarchy, payload_len) = {
                let obj = engine
                    .state
                    .objects
                    .get(save_handle)
                    .ok_or(TpmRc::FAILURE)?;
                if obj.sequence.is_some() {
                    let len = encode_context_sequence(obj, &mut payload_buf)?;
                    (SAVED_HANDLE_SEQUENCE, Handle::RH_NULL, len)
                } else {
                    let len = encode_context_object(obj, &mut payload_buf)?;
                    let sh = if obj.st_clear {
                        SAVED_HANDLE_ST_CLEAR
                    } else {
                        SAVED_HANDLE_OBJECT
                    };
                    (sh, obj.hierarchy, len)
                }
            };

            let blob_len = engine.wrap_context_blob(
                hierarchy,
                Position::handle(1),
                next_id,
                saved_handle,
                &payload_buf[..payload_len],
                &mut blob_buf,
            )?;

            // Commit state update only after crypto/encoding succeeded.
            // Transient objects remain loaded in TPM RAM (Part 1 §27.4).
            engine.state.nv.reset.object_context_id = next_id;
            engine.state.nv.persistent.orderly_state = None;
            (next_id, saved_handle, hierarchy, blob_len)
        }
        Some(TpmHt::HMACSession | TpmHt::PolicySession) => {
            let (sequence, next_counter) = engine
                .state
                .sessions
                .prepare_save_session(save_handle, &engine.state.nv.reset)?;

            let payload_len = {
                let session = engine
                    .state
                    .sessions
                    .get(save_handle)
                    .ok_or(TpmRc::FAILURE)?;
                encode_context_session(session, &mut payload_buf)?
            };

            let blob_len = engine.wrap_context_blob(
                Handle::RH_NULL,
                Position::handle(1),
                sequence,
                save_handle,
                &payload_buf[..payload_len],
                &mut blob_buf,
            )?;

            // Commit session save: records truncated sequence, updates counter
            // and oldest tracking, and removes the RAM session copy (Part 1 §27.5).
            engine.state.sessions.commit_save_session(
                save_handle,
                sequence,
                next_counter,
                &mut engine.state.nv.reset,
            )?;
            engine.state.nv.persistent.orderly_state = None;
            (sequence, save_handle, Handle::RH_NULL, blob_len)
        }
        _ => return Err(TpmRc::FAILURE),
    };

    let context_blob = Tpm2bContextData::new(&blob_buf[..blob_len]).ok_or(TpmRc::FAILURE)?;
    let rsp = responses::ContextSave {
        context: TpmsContext {
            sequence,
            saved_handle,
            hierarchy,
            context_blob,
        },
    };
    Ok(marshal_response(&rsp, rsp_body))
}
