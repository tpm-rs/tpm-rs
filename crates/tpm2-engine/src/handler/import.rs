//! Handler for `TPM2_Import` (`0x00000156`, Part 3 §13.3).

use tpm2::commands::{Import, responses};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Locality, Marshal, Name, PublicParmsAndId, Tpm2bData, Tpm2bEncryptedSecret, Tpm2bPrivate,
    TpmaObject, TpmiAlgHash, TpmiStCommandTag, TpmtKeyedHashScheme, TpmtSensitive, Unmarshal,
    UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::crypto_ops::authorize_object_user;
use crate::object::ObjectKey;
use crate::object_protection::{
    ParentProtection, compute_public_name, duplicate_to_sensitive_bytes, sensitive_to_private,
};
use crate::object_validation::{
    attach_position, load_object_key, unmarshal_and_validate_sym_def_object,
    unmarshal_and_validate_tpm2b_public, validate_public_attributes,
};
use crate::platform::Platform;
use crate::session::{
    marshal_response_with_sessions, parse_sessions, require_single_auth, strip_trailing_zeros,
};

/// Handles `TPM2_Import` (Part 3, Section 13.3).
pub(crate) fn import<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = Import::unmarshal_handles(&mut body)?;
    let parent_handle = raw_handles[0];
    engine.ensure_object_loaded(parent_handle, Position::handle(1), false)?;
    let parent = engine.resolve_object(parent_handle, Position::handle(1))?;

    let sessions = parse_sessions(tag, &mut body, 1, &engine.state.sessions)?;
    let auth = require_single_auth(&sessions)?;
    authorize_object_user::<P>(parent, auth)?;

    // Unmarshal and validate command parameters in strict wire order
    // (P1: `encryptionKey`, P2: `objectPublic`, P3: `duplicate`,
    // P4: `inSymSeed`, P5: `symmetricAlg`, Part 3 §5.8.2).
    let encryption_key =
        Tpm2bData::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(1)))?;
    let object_public =
        unmarshal_and_validate_tpm2b_public::<P::Crypto>(&mut body, Position::parameter(2))?;
    let duplicate =
        Tpm2bPrivate::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(3)))?;
    let in_sym_seed =
        Tpm2bEncryptedSecret::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(4)))?;
    let symmetric_alg = unmarshal_and_validate_sym_def_object::<P::Crypto>(
        &mut body,
        Position::parameter(5),
        true,
    )?;
    if !body.is_empty() {
        return Err(TpmRc::SIZE.to_rc());
    }

    let public = &object_public.0;
    // #364: Derivation Parents (`KEYEDHASH` + `XOR`) are prohibited in
    // `tpm2-engine`, including under non-`fixedTPM` parents.
    if matches!(
        public.parms_and_id,
        PublicParmsAndId::KeyedHash(Some(TpmtKeyedHashScheme::Xor(_)), _)
    ) {
        return Err(TpmRc::SCHEME.with(Position::parameter(2)));
    }
    let attrs = public.object_attributes;

    // 1. `fixedTPM` and `fixedParent` must be CLEAR in `objectPublic` (Part 3 §13.3).
    if attrs.intersects(TpmaObject::FIXED_TPM | TpmaObject::FIXED_PARENT) {
        return Err(TpmRc::ATTRIBUTES.with(Position::parameter(2)));
    }

    // 2. Parent must be a Storage Key (restricted decrypt key with private part).
    if !parent.is_storage_parent() {
        return Err(TpmRc::TYPE.with(Position::handle(1)));
    }

    // 3. Validate inner wrapper parameters (`symmetricAlg` P5 and `encryptionKey` P1).
    //    Part 2 Table 152 allows `None` or any cipher mode on `symmetricAlg`;
    //    inner wrapper encryption/decryption unconditionally uses CFB.
    let inner_sym = if let Some(sym_def) = symmetric_alg {
        if encryption_key.as_slice().len() != sym_def.alg.key_bytes() {
            return Err(TpmRc::SIZE.with(Position::parameter(1)));
        }
        Some((sym_def, encryption_key.as_slice()))
    } else {
        if !encryption_key.as_slice().is_empty() {
            return Err(TpmRc::SIZE.with(Position::parameter(1)));
        }
        if attrs.contains(TpmaObject::ENCRYPTED_DUPLICATION) {
            return Err(TpmRc::ATTRIBUTES.with(Position::parameter(1)));
        }
        None
    };

    // 4. Validate optional outer wrapper (`inSymSeed` P4) and recover seed.
    let parent_name_alg = parent.name_alg;
    let parent_sym = parent.key.symmetric_params().ok_or(TpmRc::FAILURE)?;
    let parent_fixed_tpm = parent.object_attributes.contains(TpmaObject::FIXED_TPM);
    let parent_enc_dup = parent
        .object_attributes
        .contains(TpmaObject::ENCRYPTED_DUPLICATION);
    let parent_is_sym = matches!(parent.key, ObjectKey::Sym { .. });
    let parent_seed = parent.seed_value.clone();

    let has_outer = !in_sym_seed.as_slice().is_empty();
    let mut outer_seed = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
    let outer_seed_len = if has_outer {
        // Symmetric storage parents cannot perform asymmetric key exchange (`Import.c`).
        if parent_is_sym {
            return Err(TpmRc::TYPE.with(Position::handle(1)));
        }
        engine
            .crypt_secret_decrypt(
                parent_handle,
                c"DUPLICATE",
                in_sym_seed.as_slice(),
                &mut outer_seed,
            )
            .map_err(|e| {
                if let Some((
                    fmt1 @ (TpmRc::HASH | TpmRc::CURVE | TpmRc::SCHEME | TpmRc::KEY_SIZE),
                    _,
                )) = e.to_fmt1()
                {
                    fmt1.with(Position::handle(1))
                } else if let Some((fmt1, _)) = e.to_fmt1() {
                    fmt1.with(Position::parameter(4))
                } else {
                    e
                }
            })?
    } else {
        if attrs.contains(TpmaObject::ENCRYPTED_DUPLICATION) {
            return Err(TpmRc::ATTRIBUTES.with(Position::parameter(4)));
        }
        0
    };

    // 5. Compute `objectName` (`nameAlg` was validated during streaming unmarshal).
    let name_alg = public.name_alg;

    let obj_name = compute_public_name::<P::Crypto>(public, name_alg)?;
    let mut name_bytes_buf = [0u8; Name::MAX_BYTES];
    let obj_name_bytes = obj_name.as_name().to_bytes(&mut name_bytes_buf);

    // 6. Unwrap duplication blob (`DuplicateToSensitive`). Key outer wrapper
    //    presence on `has_outer` (non-empty `inSymSeed`), never `outer_seed_len > 0`,
    //    so a zero-length decrypted seed still verifies `integrityOuter`.
    let parent_outer = has_outer.then_some(ParentProtection {
        name_alg: parent_name_alg,
        sym: parent_sym,
        seed: &outer_seed[..outer_seed_len],
    });
    let mut plain_buf = Zeroizing::new([0u8; TpmtSensitive::MAX_SIZE]);
    let plain_len = duplicate_to_sensitive_bytes::<P::Crypto>(
        duplicate.as_slice(),
        name_alg,
        obj_name_bytes,
        parent_outer,
        inner_sym,
        &mut plain_buf,
    )
    .map_err(|rc| attach_position(rc, Position::parameter(3)))?;

    let mut sens_slice = &plain_buf[..plain_len];
    let sensitive = TpmtSensitive::unmarshal(&mut sens_slice)
        .map_err(|e| attach_position(e.to_rc(), Position::parameter(3)))?;
    if !sens_slice.is_empty() {
        return Err(TpmRc::SIZE.with(Position::parameter(3)));
    }

    // Strip trailing zeros from `authValue` before validating its length and
    // loading/re-wrapping (Part 3 §13.3 / `Import.c`).
    let stripped_auth = strip_trailing_zeros(sensitive.auth_value.as_slice());
    if stripped_auth.len() > name_alg.digest_size() {
        return Err(TpmRc::SIZE.with(Position::parameter(3)));
    }
    let rewrapped_sens = TpmtSensitive {
        auth_value: tpm2::Tpm2bAuth::new(stripped_auth).ok_or(TpmRc::FAILURE)?,
        seed_value: sensitive.seed_value,
        sensitive: sensitive.sensitive,
    };

    // 7. If parent has `fixedTPM` SET, validate attributes, schemes, and
    //    public/sensitive cryptographic binding now (Part 3 §13.3 / `Import.c`).
    //    If parent has `encryptedDuplication` SET, also reject CLEAR child.
    if parent_fixed_tpm {
        if rewrapped_sens.seed_value.as_slice().len() > name_alg.digest_size() {
            return Err(TpmRc::KEY_SIZE.with(Position::parameter(3)));
        }
        let parent_ref = engine
            .state
            .objects
            .get(parent_handle)
            .ok_or(TpmRc::FAILURE)?;
        validate_public_attributes::<P::Crypto>(Some(parent_ref), None, public)
            .map_err(|rc| attach_position(rc, Position::parameter(2)))?;
        let _validated = load_object_key::<P::Crypto>(
            public,
            name_alg,
            Some(&rewrapped_sens),
            Position::parameter(2),
            Position::parameter(3),
        )?;
    } else if parent_enc_dup && !attrs.contains(TpmaObject::ENCRYPTED_DUPLICATION) {
        return Err(TpmRc::ATTRIBUTES.with(Position::parameter(2)));
    }

    // 8. Re-wrap `sensitive` under `parent`'s storage protection seed.
    let mut priv_buf = [0u8; Tpm2bPrivate::CAP];
    let priv_len = sensitive_to_private::<P::Crypto>(
        &rewrapped_sens,
        name_alg,
        obj_name_bytes,
        ParentProtection {
            name_alg: parent_name_alg,
            sym: parent_sym,
            seed: parent_seed.as_slice(),
        },
        &mut engine.state.rng,
        &mut priv_buf,
    )?;

    let out_private = Tpm2bPrivate::new(&priv_buf[..priv_len]).ok_or(TpmRc::FAILURE)?;
    marshal_response_with_sessions(&responses::Import { out_private }, &sessions, rsp_body)
}
