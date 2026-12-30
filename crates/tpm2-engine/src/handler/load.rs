//! Handler for `TPM2_Load` (`0x00000157`, Part 3 §12.2).

use tpm2::commands::{Load, responses};
use tpm2::crypto::check_hash_supported;
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Locality, Marshal, Name, TpmCc, TpmaObject, TpmiStCommandTag, TpmtSensitive, Unmarshal,
    UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::{MAX_COMMAND_SIZE, MAX_RESPONSE_BODY};
use crate::handler::crypto_ops::authorize_object_user;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::object::{AuthBuf, DigestBuf, LoadedObject, SeedBuf};
use crate::object_protection::{
    compute_public_name, compute_qualified_name, private_to_sensitive_bytes,
};
use crate::object_validation::{
    attach_position, load_object_key, validate_public_attributes, validate_public_backend_support,
};
use crate::platform::Platform;
use crate::session::{marshal_handle_response_with_sessions, parse_sessions, strip_trailing_zeros};

/// Handles `TPM2_Load` (Part 3, Section 12.2).
pub(crate) fn load<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = Load::unmarshal_handles(&mut body)?;
    let parent_handle = raw_handles[0];
    engine.ensure_object_loaded(parent_handle, Position::handle(1), false)?;
    let parent = engine.resolve_object(parent_handle, Position::handle(1))?;

    let mut sessions = parse_sessions(
        TpmCc::Load,
        tag,
        &mut body,
        &raw_handles,
        1,
        &engine.state.sessions,
    )?;
    authorize_object_user(engine, &mut sessions, 0, parent)?;
    let mut decrypt_buf = Zeroizing::new([0u8; MAX_COMMAND_SIZE]);
    let body = engine.finish_command_sessions(&mut sessions, body, &mut decrypt_buf)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: Load<'_> = unmarshal_command(&handles, body)?;

    // Part 3 §5.8.2: validate backend support for `inPublic` (P2) before
    // command actions (slot allocation, parent checks, private unwrap).
    validate_public_backend_support::<P::Crypto>(&cmd.in_public.0, Position::parameter(2))?;

    // Check for a free object slot before unwrapping (matching `Load.c`).
    let object_handle = engine.state.objects.allocate_transient_handle()?;

    if cmd.in_private.as_slice().is_empty() {
        return Err(TpmRc::SIZE.with(Position::parameter(1)));
    }
    if !parent.is_storage_parent() {
        return Err(TpmRc::TYPE.with(Position::handle(1)));
    }

    let public = &cmd.in_public.0;
    let name_alg = public
        .name_alg
        .ok_or_else(|| TpmRc::HASH.with(Position::parameter(2)))?;
    check_hash_supported::<P::Crypto>(name_alg)
        .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(2))))?;

    let obj_name = compute_public_name::<P::Crypto>(public, name_alg)?;
    let mut name_bytes_buf = [0u8; Name::MAX_BYTES];
    let obj_name_bytes = obj_name.as_name().to_bytes(&mut name_bytes_buf);

    let mut plain_buf = Zeroizing::new([0u8; TpmtSensitive::MAX_SIZE]);
    let plain_len = private_to_sensitive_bytes::<P::Crypto>(
        cmd.in_private.as_slice(),
        obj_name_bytes,
        parent,
        &mut plain_buf,
    )
    .map_err(|rc| {
        if rc == TpmRc::SENSITIVE {
            TpmRc::SENSITIVE
        } else {
            attach_position(rc, Position::parameter(1))
        }
    })?;

    let mut sens_slice = &plain_buf[..plain_len];
    let sensitive = TpmtSensitive::unmarshal(&mut sens_slice).map_err(|_| TpmRc::SENSITIVE)?;
    if !sens_slice.is_empty() {
        return Err(TpmRc::SENSITIVE);
    }

    if sensitive.seed_value.as_slice().len() > name_alg.digest_size() {
        return Err(TpmRc::KEY_SIZE.with(Position::parameter(1)));
    }

    validate_public_attributes::<P::Crypto>(Some(parent), None, public)
        .map_err(|rc| attach_position(rc, Position::parameter(2)))?;

    let key = load_object_key::<P::Crypto>(
        public,
        name_alg,
        Some(&sensitive),
        Position::parameter(2),
        Position::parameter(1),
    )?;

    let qualified_name = compute_qualified_name::<P::Crypto>(
        parent.qualified_name.as_name(),
        name_alg,
        obj_name.as_name(),
    )?;
    let attrs = public.object_attributes;
    let hierarchy = parent.hierarchy;
    let st_clear = attrs.contains(TpmaObject::ST_CLEAR) || parent.st_clear;

    let auth_value = AuthBuf::from_slice(strip_trailing_zeros(sensitive.auth_value.as_slice()))
        .ok_or(TpmRc::FAILURE)?;
    let auth_policy = DigestBuf::from_slice(public.auth_policy.as_slice()).ok_or(TpmRc::FAILURE)?;
    let seed_value = SeedBuf::from_slice(sensitive.seed_value.as_slice()).ok_or(TpmRc::FAILURE)?;

    let loaded = LoadedObject {
        handle: object_handle,
        hierarchy,
        object_attributes: attrs,
        name_alg,
        name: obj_name.clone(),
        qualified_name,
        auth_value,
        auth_policy,
        seed_value,
        st_clear,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key,
    };
    engine.state.objects.insert(loaded)?;

    marshal_handle_response_with_sessions(
        engine,
        &responses::Load {
            object_handle,
            name: obj_name.as_name(),
        },
        &sessions,
        rsp_body,
    )
}
