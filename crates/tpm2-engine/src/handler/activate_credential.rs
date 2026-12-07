//! Handler for `TPM2_ActivateCredential` (`0x00000147`).

use tpm2::commands::{ActivateCredential, responses};
use tpm2::crypto::{Block, CipherInput, Crypto, Direction, SymmetricKey, hmac, kdfa};
use tpm2::errors::{Position, TpmRc};
use tpm2::{AlgSym, Tpm2bDigest, Tpm2bIdObject, TpmaObject, TpmiAlgHash, Unmarshal};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::attest::map_crypto_err;
use crate::handler::{
    HandleKind, check_handle, marshal_response, unmarshal_command, unmarshal_handles,
};
use crate::platform::Platform;

/// Handles `TPM2_ActivateCredential` (Part 3, Section 12.5).
pub(crate) fn activate_credential<P: Platform>(
    engine: &mut Engine<'_, P>,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = unmarshal_handles::<2>(&mut body)?;
    check_handle(
        handles[0].handle(),
        HandleKind::DhObject,
        Position::handle(1),
    )?;
    check_handle(
        handles[1].handle(),
        HandleKind::DhObject,
        Position::handle(2),
    )?;
    let cmd: ActivateCredential<'_> = unmarshal_command(&handles, body)?;

    let activate_handle = cmd.activate_handle.handle;
    let key_handle = cmd.key_handle.handle;

    // 1. Validate decryption (protector) object.
    let key_obj = engine.resolve_object(key_handle, Position::handle(2))?;
    if key_obj.is_sequence {
        return Err(TpmRc::TYPE.with(Position::handle(2)));
    }
    let attrs = key_obj.object_attributes;
    if !key_obj.key.is_asymmetric()
        || !attrs.contains(TpmaObject::DECRYPT)
        || !attrs.contains(TpmaObject::RESTRICTED)
    {
        return Err(TpmRc::TYPE.with(Position::handle(2)));
    }
    let name_alg = key_obj
        .name_alg
        .ok_or(TpmRc::TYPE.with(Position::handle(2)))?;
    let key_sym = key_obj
        .key
        .symmetric()
        .ok_or(TpmRc::TYPE.with(Position::handle(2)))?;
    let digest_size = name_alg.digest_size();

    // Reject a sequence object as `activateHandle` after the protector key checks.
    if let Some(obj) = engine.state.objects.get(activate_handle)
        && obj.is_sequence
    {
        return Err(TpmRc::TYPE.with(Position::handle(1)));
    }

    // 2. Decrypt secret to recover seed (`CryptSecretDecrypt`).
    let mut seed = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let seed_len = engine
        .crypt_secret_decrypt(key_handle, c"IDENTITY", cmd.secret.as_slice(), &mut seed)
        .map_err(|e| {
            if e == TpmRc::KEY.to_rc() {
                TpmRc::FAILURE
            } else if let Some((fmt1, _)) = e.to_fmt1() {
                fmt1.with(Position::parameter(2))
            } else {
                e
            }
        })?;

    // 3. Resolve activated object for its Name (deliberately late, after secret decryption).
    let activate_obj = engine.resolve_object(activate_handle, Position::handle(1))?;
    let activate_name = activate_obj.name.as_bytes();

    // 4. Derive symmetric key (always CFB mode per Part 1 "Credential Protection")
    //    and integrity HMAC key via KDFa.
    let sym_key_len = key_sym.alg.key_bytes();
    let mut sym_key_buf = [0u8; AlgSym::MAX_KEY_BYTES];
    let mut integrity_key = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];

    kdfa::<P::Crypto>(
        name_alg,
        &seed[..seed_len],
        c"STORAGE",
        (activate_name, &[]),
        &mut sym_key_buf[..sym_key_len],
    )
    .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
    kdfa::<P::Crypto>(
        name_alg,
        &seed[..seed_len],
        c"INTEGRITY",
        (&[], &[]),
        &mut integrity_key[..digest_size],
    )
    .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;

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
    .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
    if !P::Crypto::ct_eq(integrity_hmac.as_slice(), expected_hmac.digest()) {
        return Err(TpmRc::INTEGRITY.with(Position::parameter(1)));
    }

    // 7. Decrypt credential in CFB mode with zero IV.
    let mut decrypted = [0u8; Tpm2bIdObject::CAP];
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
        .map_err(|e| map_crypto_err(e, TpmRc::SYMMETRIC.to_rc()))?;

    // 8. Unmarshal `cert_info`, ensuring all decrypted bytes are consumed.
    let mut dec_slice = &decrypted[..enc_len];
    let cert_info =
        Tpm2bDigest::unmarshal(&mut dec_slice).map_err(|e| e.with(Position::parameter(1)))?;
    if !dec_slice.is_empty() {
        return Err(TpmRc::SIZE.with(Position::parameter(1)));
    }

    Ok(marshal_response(
        &responses::ActivateCredential { cert_info },
        rsp_body,
    ))
}
