//! Handler for `TPM2_EvictControl` (`0x00000120`, Part 3 §28.5).

use tpm2::commands::EvictControl;
use tpm2::errors::{Position, TpmRc};
use tpm2::{Handle, Locality, TpmCc, TpmHt, TpmiStCommandTag, UnmarshalCommand};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::platform::Platform;
use crate::session::{marshal_empty_response_with_sessions, parse_sessions};

/// Returns `true` if `handle` is in the Owner persistent range
/// (`0x8100_0000..=0x817F_FFFF`).
const fn is_owner_persistent(handle: Handle) -> bool {
    handle.0 >= 0x8100_0000 && handle.0 <= 0x817F_FFFF
}

/// Returns `true` if `handle` is in the Platform persistent range
/// (`0x8180_0000..=0x81FF_FFFF`).
const fn is_platform_persistent(handle: Handle) -> bool {
    handle.0 >= 0x8180_0000 && handle.0 <= 0x81FF_FFFF
}

/// Returns `true` if `hierarchy` is a firmware-limited or SVN-limited hierarchy.
fn is_limited_hierarchy(hierarchy: Handle) -> bool {
    matches!(
        hierarchy,
        Handle::RH_FW_OWNER
            | Handle::RH_FW_ENDORSEMENT
            | Handle::RH_FW_PLATFORM
            | Handle::RH_FW_NULL
    ) || (Handle::RH_SVN_OWNER_BASE.0..=Handle::RH_SVN_NULL_BASE.0 + Handle::SVN_MAX)
        .contains(&hierarchy.0)
}

/// Handles `TPM2_EvictControl` (Part 3, Section 28.5).
pub(crate) fn evict_control<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = EvictControl::unmarshal_handles(&mut body)?;
    let [auth_handle, object_handle] = raw_handles;

    // 1. Handle-area checks in wire order (Part 3 §5.4):
    //    `auth` (`TPM_RH_OWNER` or `TPM_RH_PLATFORM`), then `objectHandle`.
    let expected_auth = match auth_handle {
        Handle::RH_OWNER => {
            if !engine.state.nv.clear.sh_enable {
                return Err(TpmRc::HIERARCHY.with(Position::handle(1)));
            }
            engine.state.nv.persistent.owner_auth()
        }
        Handle::RH_PLATFORM => {
            if !engine.state.ph_enable {
                return Err(TpmRc::HIERARCHY.with(Position::handle(1)));
            }
            engine.state.nv.clear.platform_auth()
        }
        _ => return Err(TpmRc::VALUE.with(Position::handle(1))),
    };
    let mut auth_copy = Zeroizing::new([0u8; tpm2::TpmiAlgHash::MAX_DIGEST_BYTES]);
    let auth_len = expected_auth.len();
    auth_copy[..auth_len].copy_from_slice(expected_auth);

    let is_persistent = match object_handle.handle_type() {
        Some(TpmHt::Transient) => {
            let _ = engine.resolve_object(object_handle, Position::handle(2))?;
            false
        }
        Some(TpmHt::Persistent) => {
            // `EvictControl` allows evicting a persistent Endorsement object
            // even when `ehEnable` is clear (`Object.c::ObjectLoadEvict`).
            engine.ensure_object_loaded(object_handle, Position::handle(2), true)?;
            true
        }
        _ => return Err(TpmRc::VALUE.with(Position::handle(2))),
    };

    // 2. Session parsing and `auth` authorization (Part 3 §5.5–§5.6).
    let mut sessions = parse_sessions(
        TpmCc::EvictControl,
        tag,
        &mut body,
        &raw_handles,
        1,
        &engine.state.sessions,
    )?;
    engine.verify_auth_session(&mut sessions, 0, &auth_copy[..auth_len], true)?;
    engine.verify_non_auth_sessions(&mut sessions)?;

    // 3. Unmarshal command parameters (`persistentHandle` validated in `0x81xx_xxxx`).
    let handles = to_entity_handles(raw_handles);
    let cmd: EvictControl<'_> = unmarshal_command(&handles, body)?;

    if !is_persistent {
        // Persist a transient object (Part 3 §28.5 items 1–7).
        // Note: v1.85 allows persisting public-only objects.
        let obj = engine
            .state
            .objects
            .get(object_handle)
            .ok_or(TpmRc::FAILURE)?;

        // Item 1: `RH_NULL`, FW/SVN-limited, sequence (`temporary`), or `stClear`
        // (self or ancestor) -> `TPM_RC_ATTRIBUTES + H2`.
        if obj.hierarchy == Handle::RH_NULL
            || is_limited_hierarchy(obj.hierarchy)
            || obj.st_clear
            || obj.sequence.is_some()
        {
            return Err(TpmRc::ATTRIBUTES.with(Position::handle(2)));
        }

        // Item 2: hierarchy must match `auth`.
        let hierarchy_ok = match auth_handle {
            Handle::RH_PLATFORM => obj.hierarchy == Handle::RH_PLATFORM,
            Handle::RH_OWNER => matches!(obj.hierarchy, Handle::RH_OWNER | Handle::RH_ENDORSEMENT),
            _ => false,
        };
        if !hierarchy_ok {
            return Err(TpmRc::HIERARCHY.with(Position::handle(2)));
        }

        // Item 3: `persistentHandle` must be in the range for `auth`.
        let range_ok = match auth_handle {
            Handle::RH_OWNER => is_owner_persistent(cmd.persistent_handle),
            Handle::RH_PLATFORM => is_platform_persistent(cmd.persistent_handle),
            _ => false,
        };
        if !range_ok {
            return Err(TpmRc::RANGE.with(Position::parameter(1)));
        }

        // Items 4–7: persist to NV (`NV_DEFINED`, `NV_SPACE`, etc.) without
        // flushing the transient copy.
        engine.nv_persist_object(cmd.persistent_handle, object_handle)?;
    } else {
        // Evict a persistent object (Part 3 §28.5 items 8–10).
        // Item 8 (v1.85, see `docs/specs/ReferenceSpecConflicts.md` Conflict 5):
        // Owner auth may only evict handles in `0x8100_0000..=0x817F_FFFF`
        // (`TPM_RC_RANGE + H2`).
        if auth_handle == Handle::RH_OWNER && !is_owner_persistent(object_handle) {
            return Err(TpmRc::RANGE.with(Position::handle(2)));
        }

        // Item 9: `objectHandle` must equal `persistentHandle`.
        if object_handle != cmd.persistent_handle {
            return Err(TpmRc::HANDLE.with(Position::handle(2)));
        }

        // Item 10: remove persistent object from NV.
        engine.nv_evict_object(object_handle, Position::handle(2))?;
    }

    marshal_empty_response_with_sessions(engine, &sessions, rsp_body)
}
