//! Handler for `TPM2_LoadExternal` (`0x00000167`, Part 3 §12.3).

use tpm2::commands::{LoadExternal, responses};
use tpm2::crypto::check_hash_supported;
use tpm2::errors::{Position, TpmRc};
use tpm2::{Handle, Locality, TpmCc, TpmaObject, TpmiStCommandTag};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::{MAX_COMMAND_SIZE, MAX_RESPONSE_BODY};
use crate::handler::unmarshal_command;
use crate::object::{AuthBuf, DigestBuf, LoadedObject, SeedBuf};
use crate::object_protection::compute_public_name;
use crate::object_validation::{
    attach_position, load_object_key, validate_public_attributes, validate_public_backend_support,
    validate_scheme_checks, validate_sensitive_backend_support,
};
use crate::platform::Platform;
use crate::session::{marshal_handle_response_with_sessions, parse_sessions, strip_trailing_zeros};

/// Validates that `hierarchy` is a supported, enabled base hierarchy for
/// `TPM2_LoadExternal`, mapping FW/SVN-limited hierarchies to
/// `FW_LIMITED`/`SVN_LIMITED + pos` and disabled hierarchies to `HIERARCHY + pos`.
fn check_external_hierarchy<P: Platform>(
    engine: &Engine<'_, P>,
    hierarchy: Handle,
    pos: Position,
) -> Result<(), TpmRc> {
    match hierarchy {
        Handle::RH_OWNER | Handle::RH_ENDORSEMENT | Handle::RH_PLATFORM | Handle::RH_NULL => {
            if !engine.state.is_hierarchy_enabled(hierarchy) {
                return Err(TpmRc::HIERARCHY.with(pos));
            }
            Ok(())
        }
        Handle::RH_FW_OWNER
        | Handle::RH_FW_ENDORSEMENT
        | Handle::RH_FW_PLATFORM
        | Handle::RH_FW_NULL => Err(TpmRc::FW_LIMITED.with(pos)),
        h if (Handle::RH_SVN_OWNER_BASE.0..=Handle::RH_SVN_NULL_BASE.0 + Handle::SVN_MAX)
            .contains(&h.0) =>
        {
            Err(TpmRc::SVN_LIMITED.with(pos))
        }
        _ => Err(TpmRc::VALUE.with(pos)),
    }
}

/// Handles `TPM2_LoadExternal` (Part 3, Section 12.3).
pub(crate) fn load_external<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let mut sessions = parse_sessions(
        TpmCc::LoadExternal,
        tag,
        &mut body,
        &[],
        0,
        &engine.state.sessions,
    )?;
    let mut decrypt_buf = Zeroizing::new([0u8; MAX_COMMAND_SIZE]);
    let body = engine.finish_command_sessions(&mut sessions, body, &mut decrypt_buf)?;
    let cmd: LoadExternal<'_> = unmarshal_command(&[], body)?;

    // Part 3 §5.8.2: validate backend support for `inPrivate.sensitiveType` (P1)
    // and `inPublic` (P2) in wire order before command actions (including slot
    // allocation and hierarchy checks).
    if let Some(in_priv) = &cmd.in_private {
        validate_sensitive_backend_support::<P::Crypto>(&in_priv.0, Position::parameter(1))?;
    }
    validate_public_backend_support::<P::Crypto>(&cmd.in_public.0, Position::parameter(2))?;

    // Check for a free object slot before doing heavy validation (matching `LoadExternal.c`).
    let object_handle = engine.state.objects.allocate_transient_handle()?;

    check_external_hierarchy(engine, cmd.hierarchy, Position::parameter(3))?;

    // Per `docs/specs/ReferenceSpecConflicts.md` (Conflict 1) and `#364`,
    // `nameAlg == TPM_ALG_NULL` is rejected even in `TPM2_LoadExternal`.
    let public = &cmd.in_public.0;
    let name_alg = public
        .name_alg
        .ok_or_else(|| TpmRc::HASH.with(Position::parameter(2)))?;
    check_hash_supported::<P::Crypto>(name_alg)
        .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(2))))?;

    let attrs = public.object_attributes;
    // Note (Part 2 §8.3.2 & Part 3 §12.3): for public-only `TPM2_LoadExternal`,
    // `firmwareLimited` and `svnLimited` are preserved so the computed Name
    // matches the remote TPM; when `inPrivate` is present, `validate_public_attributes`
    // below requires both flags to be CLEAR (`TPM_RC_ATTRIBUTES + P2`).

    let policy_len = public.auth_policy.as_slice().len();
    if policy_len != 0 && policy_len != name_alg.digest_size() {
        return Err(TpmRc::SIZE.with(Position::parameter(2)));
    }

    if let Some(in_priv) = &cmd.in_private {
        if cmd.hierarchy != Handle::RH_NULL {
            return Err(TpmRc::HIERARCHY.with(Position::parameter(3)));
        }
        if attrs
            .intersects(TpmaObject::FIXED_TPM | TpmaObject::FIXED_PARENT | TpmaObject::RESTRICTED)
        {
            return Err(TpmRc::ATTRIBUTES.with(Position::parameter(2)));
        }
        if in_priv.0.seed_value.as_slice().len() > name_alg.digest_size() {
            return Err(TpmRc::KEY_SIZE.with(Position::parameter(1)));
        }
        validate_public_attributes::<P::Crypto>(None, None, public)
            .map_err(|rc| attach_position(rc, Position::parameter(2)))?;
    } else {
        validate_scheme_checks::<P::Crypto>(None, public)
            .map_err(|rc| attach_position(rc, Position::parameter(2)))?;
    }

    let sensitive = cmd.in_private.as_ref().map(|s| &s.0);
    let key = load_object_key::<P::Crypto>(
        public,
        name_alg,
        sensitive,
        Position::parameter(2),
        Position::parameter(1),
    )?;

    let name = compute_public_name::<P::Crypto>(public, name_alg)?;
    let auth_value = match sensitive {
        Some(s) => AuthBuf::from_slice(strip_trailing_zeros(s.auth_value.as_slice()))
            .ok_or(TpmRc::FAILURE)?,
        None => AuthBuf::default(),
    };
    let seed_value = match sensitive {
        Some(s) => SeedBuf::from_slice(s.seed_value.as_slice()).ok_or(TpmRc::FAILURE)?,
        None => SeedBuf::default(),
    };
    let auth_policy = DigestBuf::from_slice(public.auth_policy.as_slice()).ok_or(TpmRc::FAILURE)?;

    let loaded = LoadedObject {
        handle: object_handle,
        hierarchy: cmd.hierarchy,
        object_attributes: attrs,
        name_alg,
        name: name.clone(),
        // Part 3 §12.3: external objects have `QualifiedName == Name`.
        qualified_name: name.clone(),
        auth_value,
        auth_policy,
        seed_value,
        st_clear: attrs.contains(TpmaObject::ST_CLEAR),
        is_external: true,
        is_evict_copy: false,
        sequence: None,
        key,
    };
    engine.state.objects.insert(loaded)?;

    marshal_handle_response_with_sessions(
        engine,
        &responses::LoadExternal {
            object_handle,
            name: name.as_name(),
        },
        &sessions,
        rsp_body,
    )
}
