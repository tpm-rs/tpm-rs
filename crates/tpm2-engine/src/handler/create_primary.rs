//! Handler for `TPM2_CreatePrimary` (`0x00000131`, Part 3 §24.1).

use tpm2::commands::{CreatePrimary, responses};
use tpm2::crypto::{Drbg, Rng, backend::Random, check_hash_supported};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Locality, Marshal, Name, Tpm2b, Tpm2bDigest, TpmCc, TpmaObject, TpmiAlgHash,
    TpmiStCommandTag, TpmsCreationData, TpmtTkCreation, Unmarshal, UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::{MAX_COMMAND_SIZE, MAX_RESPONSE_BODY};
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::object::{AuthBuf, DigestBuf, LoadedObject, PublicKeyExportBuf};
use crate::object_protection::{
    CreationDataInput, compute_public_name, compute_qualified_name, fill_in_creation_data,
};
use crate::object_validation::{
    EntropySource, attach_position, generate_object_key, validate_create_checks,
    validate_public_backend_support,
};
use crate::platform::Platform;
use crate::session::{parse_sessions, strip_trailing_zeros, write_response_bytes};

/// Validates `primary_handle` and returns its authorization slice.
fn primary_hierarchy_auth<'a, P: Platform>(
    engine: &'a Engine<'_, P>,
    primary_handle: Handle,
) -> Result<&'a [u8], TpmRc> {
    match primary_handle {
        Handle::RH_OWNER => {
            if !engine.state.nv.clear.sh_enable {
                return Err(TpmRc::HIERARCHY.with(Position::handle(1)));
            }
            Ok(engine.state.nv.persistent.owner_auth())
        }
        Handle::RH_ENDORSEMENT => {
            if !engine.state.nv.clear.eh_enable {
                return Err(TpmRc::HIERARCHY.with(Position::handle(1)));
            }
            Ok(engine.state.nv.persistent.endorsement_auth())
        }
        Handle::RH_PLATFORM => {
            if !engine.state.ph_enable {
                return Err(TpmRc::HIERARCHY.with(Position::handle(1)));
            }
            Ok(engine.state.nv.clear.platform_auth())
        }
        Handle::RH_NULL => Ok(&[]),
        Handle::RH_FW_OWNER
        | Handle::RH_FW_ENDORSEMENT
        | Handle::RH_FW_PLATFORM
        | Handle::RH_FW_NULL => Err(TpmRc::FW_LIMITED.with(Position::handle(1))),
        h if (Handle::RH_SVN_OWNER_BASE.0..=Handle::RH_SVN_NULL_BASE.0 + Handle::SVN_MAX)
            .contains(&h.0) =>
        {
            Err(TpmRc::SVN_LIMITED.with(Position::handle(1)))
        }
        _ => Err(TpmRc::VALUE.with(Position::handle(1))),
    }
}

/// Handles `TPM2_CreatePrimary` (Part 3, Section 24.1).
pub(crate) fn create_primary<P: Platform>(
    engine: &mut Engine<'_, P>,
    locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = CreatePrimary::unmarshal_handles(&mut body)?;
    let primary_handle = raw_handles[0];
    let expected_auth = primary_hierarchy_auth(engine, primary_handle)?;

    let mut sessions = parse_sessions(
        TpmCc::CreatePrimary,
        tag,
        &mut body,
        &raw_handles,
        1,
        &engine.state.sessions,
    )?;
    engine.verify_auth_session(&mut sessions, 0, expected_auth, true)?;
    let mut decrypt_buf = Zeroizing::new([0u8; MAX_COMMAND_SIZE]);
    let body = engine.finish_command_sessions(&mut sessions, body, &mut decrypt_buf)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: CreatePrimary<'_> = unmarshal_command(&handles, body)?;

    // Part 3 §5.8.2: validate backend support for `inPublic` (P2) and
    // `creationPCR` hashes (P4) in wire order before command actions.
    validate_public_backend_support::<P::Crypto>(&cmd.in_public.0, Position::parameter(2))?;
    for sel in cmd.creation_pcr.as_slice() {
        check_hash_supported::<P::Crypto>(sel.hash)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(4))))?;
    }

    let object_handle = engine.state.objects.allocate_transient_handle()?;

    let template = &cmd.in_public.0;
    let name_alg = validate_create_checks::<P::Crypto>(
        None,
        Some(primary_handle),
        template,
        cmd.in_sensitive.0.data.as_slice().len(),
    )
    .map_err(|rc| attach_position(rc, Position::parameter(2)))?;

    let stripped_auth = strip_trailing_zeros(cmd.in_sensitive.0.user_auth.as_slice());
    if stripped_auth.len() > name_alg.digest_size() {
        return Err(TpmRc::SIZE.with(Position::parameter(1)));
    }

    // All bits of `inPublic` (including the caller's `unique` template field)
    // contribute to primary derivation via `template_name` (Part 3 §24.1).
    let template_name = compute_public_name::<P::Crypto>(template, name_alg)?;
    let mut tname_buf = [0u8; Name::MAX_BYTES];
    let tname_bytes = template_name.as_name().to_bytes(&mut tname_buf);

    let primary_seed = match primary_handle {
        Handle::RH_OWNER => &engine.state.nv.persistent.sp_seed,
        Handle::RH_ENDORSEMENT => &engine.state.nv.persistent.ep_seed,
        Handle::RH_PLATFORM => &engine.state.nv.persistent.pp_seed,
        Handle::RH_NULL => &engine.state.nv.reset.null_seed,
        _ => return Err(TpmRc::FAILURE),
    };
    let mut drbg =
        <P::Crypto as Random>::Drbg::from_seed(primary_seed).map_err(|_| TpmRc::FAILURE)?;
    drbg.stir_bytes(b"PRIMARY_OBJECT_CREATION\0")
        .map_err(|_| TpmRc::FAILURE)?;
    drbg.stir_bytes(tname_bytes).map_err(|_| TpmRc::FAILURE)?;
    drbg.stir_bytes(cmd.in_sensitive.0.data.as_slice())
        .map_err(|_| TpmRc::FAILURE)?;

    // Part 1 §24.7.4: Endorsement primary keys stir `shProof` and `ehProof`
    // into the DRBG after keypair generation and before drawing `seedValue`,
    // so `TPM2_Clear` keeps the EK keypair stable while rotating its `seedValue`.
    let endorsement_proofs = (primary_handle == Handle::RH_ENDORSEMENT).then_some((
        engine.state.nv.persistent.sh_proof.as_slice(),
        engine.state.nv.persistent.eh_proof.as_slice(),
    ));

    let mut entropy = EntropySource::Drbg(&mut drbg);
    let (key, seed_value) = generate_object_key::<P::Crypto>(
        template,
        name_alg,
        cmd.in_sensitive.0.data.as_slice(),
        &mut entropy,
        endorsement_proofs,
        Position::parameter(1),
        Position::parameter(2),
    )?;
    drop(drbg);

    let auth_value = AuthBuf::from_slice(stripped_auth).ok_or(TpmRc::FAILURE)?;
    let auth_policy =
        DigestBuf::from_slice(template.auth_policy.as_slice()).ok_or(TpmRc::FAILURE)?;
    let attrs = template.object_attributes;

    let mut loaded = LoadedObject {
        handle: object_handle,
        hierarchy: primary_handle,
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

    // Compute final `Name` and `QualifiedName` from the generated public area.
    let (name, qualified_name) = {
        let mut pub_buf = PublicKeyExportBuf::default();
        let out_pub = loaded.export_public(&mut pub_buf)?;
        let name = compute_public_name::<P::Crypto>(&out_pub, name_alg)?;
        let qn = compute_qualified_name::<P::Crypto>(
            Name::Handle(primary_handle),
            name_alg,
            name.as_name(),
        )?;
        (name, qn)
    };
    loaded.name = name;
    loaded.qualified_name = qualified_name;

    // Build `TPMS_CREATION_DATA`, `creationHash`, and `creationTicket`.
    let mut cd_buf = [0u8; TpmsCreationData::MAX_SIZE];
    let mut ch_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let (cd_len, ch_len) = fill_in_creation_data(
        engine,
        &CreationDataInput {
            parent_handle: primary_handle,
            name_alg,
            locality,
            creation_pcr: &cmd.creation_pcr,
            outside_info: cmd.outside_info,
        },
        &mut cd_buf,
        &mut ch_buf,
    )?;

    let mut name_bytes_buf = [0u8; Name::MAX_BYTES];
    let name_bytes = loaded.name.as_name().to_bytes(&mut name_bytes_buf);
    let (ticket_buf, ticket_len) =
        engine.compute_creation_ticket(primary_handle, name_bytes, &ch_buf[..ch_len])?;

    engine.state.objects.insert(loaded)?;

    let mut param_buf = Zeroizing::new([0u8; responses::CreatePrimary::MAX_SIZE]);
    let param_len = {
        let stored = engine
            .state
            .objects
            .get(object_handle)
            .ok_or(TpmRc::FAILURE)?;
        let mut pub_buf = PublicKeyExportBuf::default();
        let out_public = stored.export_public(&mut pub_buf)?;
        let mut cd_slice = &cd_buf[..cd_len];
        let creation_data =
            TpmsCreationData::unmarshal(&mut cd_slice).map_err(|_| TpmRc::FAILURE)?;
        let creation_hash = Tpm2bDigest::new(&ch_buf[..ch_len]).ok_or(TpmRc::FAILURE)?;
        let ticket_digest = Tpm2bDigest::new(&ticket_buf[..ticket_len]).ok_or(TpmRc::FAILURE)?;
        let creation_ticket = TpmtTkCreation::Creation(primary_handle, ticket_digest);

        responses::CreatePrimary {
            object_handle,
            out_public: Tpm2b(out_public),
            creation_data: Tpm2b(creation_data),
            creation_hash,
            creation_ticket,
            name: stored.name.as_name(),
        }
        .marshal(&mut param_buf)
    };
    write_response_bytes(
        engine,
        Some(object_handle),
        &mut param_buf[..param_len],
        &sessions,
        rsp_body,
    )
}
