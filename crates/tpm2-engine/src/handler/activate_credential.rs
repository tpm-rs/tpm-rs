//! Handler for `TPM2_ActivateCredential` (`0x00000147`).

use tpm2::commands::{ActivateCredential, responses};
use tpm2::crypto::{Block, CipherInput, Crypto, Direction, SymmetricKey, hmac, kdfa};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    AlgSym, Locality, Name, Tpm2bDigest, Tpm2bIdObject, TpmaObject, TpmiAlgHash, TpmiStCommandTag,
    TpmtRsaScheme, Unmarshal, UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::object::ObjectKey;
use crate::platform::Platform;
use crate::session::{
    authorize_object_admin_at, authorize_object_user_at, marshal_response_with_sessions,
    parse_sessions, require_two_auths,
};

/// Handles `TPM2_ActivateCredential` (Part 3, Section 12.5).
pub(crate) fn activate_credential<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = ActivateCredential::unmarshal_handles(&mut body)?;
    let [activate_handle, key_handle] = raw_handles;

    // Handle area load-status checks in wire order (Part 3 §5.4) before
    // authorization checks and parameter unmarshaling.
    engine.ensure_object_loaded(activate_handle, Position::handle(1), false)?;
    let _ = engine.resolve_object(activate_handle, Position::handle(1))?;
    engine.ensure_object_loaded(key_handle, Position::handle(2), false)?;
    let activate_obj = engine.resolve_object(activate_handle, Position::handle(1))?;
    let key_obj = engine.resolve_object(key_handle, Position::handle(2))?;

    // Authorization checks (Part 3 §5.5 & §5.6): `@activateHandle` requires
    // ADMIN role (session 1) and `@keyHandle` requires USER role (session 2).
    let sessions = parse_sessions(tag, &mut body, 2, &engine.state.sessions)?;
    let (activate_auth, key_auth) = require_two_auths(&sessions)?;
    authorize_object_admin_at::<P::Crypto>(activate_obj, activate_auth, 1)?;
    authorize_object_user_at::<P::Crypto>(key_obj, key_auth, 2)?;

    let handles = to_entity_handles(raw_handles);
    let cmd: ActivateCredential<'_> = unmarshal_command(&handles, body)?;

    // 1. Validate decryption (protector) object.
    if key_obj.sequence.is_some() {
        return Err(TpmRc::TYPE.with(Position::handle(2)));
    }
    let attrs = key_obj.object_attributes;
    if !key_obj.key.is_asymmetric()
        || !attrs.contains(TpmaObject::DECRYPT)
        || !attrs.contains(TpmaObject::RESTRICTED)
    {
        return Err(TpmRc::TYPE.with(Position::handle(2)));
    }
    if attrs.contains(TpmaObject::SIGN_ENCRYPT) || attrs.contains(TpmaObject::X509_SIGN) {
        return Err(TpmRc::ATTRIBUTES.with(Position::handle(2)));
    }
    if let ObjectKey::Rsa { parms, .. } = &key_obj.key
        && !matches!(parms.scheme, None | Some(TpmtRsaScheme::Oaep(_)))
    {
        return Err(TpmRc::VALUE.with(Position::handle(2)));
    }
    let name_alg = key_obj.name_alg;
    let key_sym = key_obj
        .key
        .symmetric_params()
        .ok_or(TpmRc::TYPE.with(Position::handle(2)))?;
    let digest_size = name_alg.digest_size();

    // 2. Validate activated object (rejecting sequence objects and #364
    //    disallowed attributes) and capture its Name.
    if activate_obj.sequence.is_some() {
        return Err(TpmRc::TYPE.with(Position::handle(1)));
    }
    let act_attrs = activate_obj.object_attributes;
    if act_attrs.contains(TpmaObject::X509_SIGN)
        || (act_attrs.contains(TpmaObject::SIGN_ENCRYPT) && act_attrs.contains(TpmaObject::DECRYPT))
    {
        return Err(TpmRc::ATTRIBUTES.with(Position::handle(1)));
    }
    let mut activate_name_buf = [0u8; Name::MAX_BYTES];
    let activate_name_len = activate_obj
        .name
        .as_name()
        .to_bytes(&mut activate_name_buf)
        .len();
    let activate_name = &activate_name_buf[..activate_name_len];

    // 3. Decrypt secret to recover seed (`CryptSecretDecrypt`).
    let mut seed = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
    let seed_len = engine
        .crypt_secret_decrypt(key_handle, c"IDENTITY", cmd.secret.as_slice(), &mut seed)
        .map_err(|e| match e.to_fmt1() {
            Some((TpmRc::KEY, _)) => TpmRc::FAILURE,
            Some((fmt1, _)) => fmt1.with(Position::parameter(2)),
            None => e,
        })?;

    // 4. Derive symmetric key (always CFB mode per Part 1 "Credential Protection")
    //    and integrity HMAC key via KDFa.
    let sym_key_len = key_sym.alg.key_bytes();
    let mut sym_key_buf = Zeroizing::new([0u8; AlgSym::MAX_KEY_BYTES]);
    let mut integrity_key = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);

    kdfa::<P::Crypto>(
        name_alg,
        &seed[..seed_len],
        c"STORAGE",
        (activate_name, &[]),
        &mut sym_key_buf[..sym_key_len],
    )
    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    kdfa::<P::Crypto>(
        name_alg,
        &seed[..seed_len],
        c"INTEGRITY",
        (&[], &[]),
        &mut integrity_key[..digest_size],
    )
    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;

    // 5. Unmarshal integrity HMAC and ciphertext from `credential_blob`.
    let mut blob_slice = cmd.credential_blob.as_slice();
    let integrity_hmac =
        Tpm2bDigest::unmarshal(&mut blob_slice).map_err(|e| e.with(Position::parameter(1)))?;
    let encrypted_enc_identity = blob_slice;

    // 6. Verify integrity HMAC.
    let mut hmac_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let expected_hmac = hmac::<P::Crypto>(
        name_alg,
        &integrity_key[..digest_size],
        &[encrypted_enc_identity, activate_name],
        &mut hmac_buf,
    )
    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    if !P::Crypto::ct_eq(integrity_hmac.as_slice(), expected_hmac.digest()) {
        return Err(TpmRc::INTEGRITY.with(Position::parameter(1)));
    }

    // 7. Decrypt credential in CFB mode with zero IV.
    let mut decrypted = Zeroizing::new([0u8; Tpm2bIdObject::CAP]);
    let enc_len = encrypted_enc_identity.len();
    if enc_len > decrypted.len() {
        return Err(TpmRc::SIZE.with(Position::parameter(1)));
    }
    decrypted[..enc_len].copy_from_slice(encrypted_enc_identity);

    let sym_key =
        SymmetricKey::new(key_sym.alg, &sym_key_buf[..sym_key_len]).ok_or(TpmRc::FAILURE)?;
    let mut iv = Block::default();
    sym_key
        .crypt::<P::Crypto>(
            Direction::Decrypt,
            CipherInput::Cfb(&mut iv, &mut decrypted[..enc_len]),
        )
        .map_err(|e| e.map_unsupported(TpmRc::SYMMETRIC.to_rc()))?;

    // 8. Unmarshal `cert_info`, ensuring all decrypted bytes are consumed.
    let mut dec_slice = &decrypted[..enc_len];
    let cert_info =
        Tpm2bDigest::unmarshal(&mut dec_slice).map_err(|e| e.with(Position::parameter(1)))?;
    if !dec_slice.is_empty() {
        return Err(TpmRc::SIZE.with(Position::parameter(1)));
    }

    marshal_response_with_sessions(
        &responses::ActivateCredential { cert_info },
        &sessions,
        rsp_body,
    )
}
