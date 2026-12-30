//! Handler for `TPM2_Create` (`0x00000153`, Part 3 §12.1).

use tpm2::commands::{Create, responses};
use tpm2::crypto::check_hash_supported;
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Locality, Marshal, Name, Tpm2b, Tpm2bDigest, Tpm2bPrivate, TpmCc, TpmaObject,
    TpmiAlgHash, TpmiStCommandTag, TpmsCreationData, TpmtTkCreation, Unmarshal, UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::{MAX_COMMAND_SIZE, MAX_RESPONSE_BODY};
use crate::handler::crypto_ops::authorize_object_user;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::object::{AuthBuf, DigestBuf, LoadedObject, PublicKeyExportBuf, SensitiveKeyExportBuf};
use crate::object_protection::{
    CreationDataInput, ParentProtection, compute_public_name, fill_in_creation_data,
    sensitive_to_private,
};
use crate::object_validation::{
    EntropySource, attach_position, generate_object_key, validate_create_checks,
    validate_public_backend_support,
};
use crate::platform::Platform;
use crate::session::{marshal_response_with_sessions, parse_sessions, strip_trailing_zeros};

/// Handles `TPM2_Create` (Part 3, Section 12.1).
pub(crate) fn create<P: Platform>(
    engine: &mut Engine<'_, P>,
    locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = Create::unmarshal_handles(&mut body)?;
    let parent_handle = raw_handles[0];
    engine.ensure_object_loaded(parent_handle, Position::handle(1), false)?;
    let parent = engine.resolve_object(parent_handle, Position::handle(1))?;

    let mut sessions = parse_sessions(
        TpmCc::Create,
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
    let cmd: Create<'_> = unmarshal_command(&handles, body)?;

    // Part 3 §5.8.2: validate backend support for `inPublic` (P2) and
    // `creationPCR` hashes (P4) in wire order before command actions.
    validate_public_backend_support::<P::Crypto>(&cmd.in_public.0, Position::parameter(2))?;
    for sel in cmd.creation_pcr.as_slice() {
        check_hash_supported::<P::Crypto>(sel.hash)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(4))))?;
    }

    if !parent.is_storage_parent() {
        return Err(TpmRc::TYPE.with(Position::handle(1)));
    }

    let template = &cmd.in_public.0;
    let name_alg = validate_create_checks::<P::Crypto>(
        Some(parent),
        None,
        template,
        cmd.in_sensitive.0.data.as_slice().len(),
    )
    .map_err(|rc| attach_position(rc, Position::parameter(2)))?;

    let stripped_auth = strip_trailing_zeros(cmd.in_sensitive.0.user_auth.as_slice());
    if stripped_auth.len() > name_alg.digest_size() {
        return Err(TpmRc::SIZE.with(Position::parameter(1)));
    }

    let parent_hierarchy = parent.hierarchy;
    let parent_name_alg = parent.name_alg;
    let parent_sym = parent.key.symmetric_params().ok_or(TpmRc::FAILURE)?;
    let parent_seed = parent.seed_value.clone();

    let mut entropy = EntropySource::Rng(&mut engine.state.rng);
    let (key, seed_value) = generate_object_key::<P::Crypto>(
        template,
        name_alg,
        cmd.in_sensitive.0.data.as_slice(),
        &mut entropy,
        None,
        Position::parameter(1),
        Position::parameter(2),
    )?;

    let auth_value = AuthBuf::from_slice(stripped_auth).ok_or(TpmRc::FAILURE)?;
    let auth_policy =
        DigestBuf::from_slice(template.auth_policy.as_slice()).ok_or(TpmRc::FAILURE)?;
    let attrs = template.object_attributes;

    // Temporary object container (never inserted into `state.objects`; dropped
    // on exit so all private key material and seeds are zeroized).
    let created = LoadedObject {
        handle: Handle::RH_NULL,
        hierarchy: parent_hierarchy,
        object_attributes: attrs,
        name_alg,
        name: Default::default(),
        qualified_name: Default::default(),
        auth_value,
        auth_policy,
        seed_value,
        st_clear: attrs.contains(TpmaObject::ST_CLEAR),
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key,
    };

    let mut pub_buf = PublicKeyExportBuf::default();
    let out_public = created.export_public(&mut pub_buf)?;
    let obj_name = compute_public_name::<P::Crypto>(&out_public, name_alg)?;
    let mut name_bytes_buf = [0u8; Name::MAX_BYTES];
    let obj_name_bytes = obj_name.as_name().to_bytes(&mut name_bytes_buf);

    // Wrap `TPMT_SENSITIVE` under parent into `TPM2B_PRIVATE`.
    let mut priv_buf = [0u8; Tpm2bPrivate::CAP];
    let priv_len = {
        let mut sens_buf = SensitiveKeyExportBuf::default();
        let sens = created
            .export_sensitive(&mut sens_buf)?
            .ok_or(TpmRc::FAILURE)?;
        sensitive_to_private::<P::Crypto>(
            &sens,
            name_alg,
            obj_name_bytes,
            ParentProtection {
                name_alg: parent_name_alg,
                sym: parent_sym,
                seed: parent_seed.as_slice(),
            },
            &mut engine.state.rng,
            &mut priv_buf,
        )?
    };

    let mut cd_buf = [0u8; TpmsCreationData::MAX_SIZE];
    let mut ch_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let (cd_len, ch_len) = fill_in_creation_data(
        engine,
        &CreationDataInput {
            parent_handle,
            name_alg,
            locality,
            creation_pcr: &cmd.creation_pcr,
            outside_info: cmd.outside_info,
        },
        &mut cd_buf,
        &mut ch_buf,
    )?;

    let (ticket_buf, ticket_len) =
        engine.compute_creation_ticket(parent_hierarchy, obj_name_bytes, &ch_buf[..ch_len])?;

    let mut cd_slice = &cd_buf[..cd_len];
    let creation_data = TpmsCreationData::unmarshal(&mut cd_slice).map_err(|_| TpmRc::FAILURE)?;
    let creation_hash = Tpm2bDigest::new(&ch_buf[..ch_len]).ok_or(TpmRc::FAILURE)?;
    let ticket_digest = Tpm2bDigest::new(&ticket_buf[..ticket_len]).ok_or(TpmRc::FAILURE)?;
    let creation_ticket = TpmtTkCreation::Creation(parent_hierarchy, ticket_digest);
    let out_private = Tpm2bPrivate::new(&priv_buf[..priv_len]).ok_or(TpmRc::FAILURE)?;

    marshal_response_with_sessions(
        engine,
        &responses::Create {
            out_private,
            out_public: Tpm2b(out_public),
            creation_data: Tpm2b(creation_data),
            creation_hash,
            creation_ticket,
        },
        &sessions,
        rsp_body,
    )
}
