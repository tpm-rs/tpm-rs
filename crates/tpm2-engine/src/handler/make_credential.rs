//! Handler for `TPM2_MakeCredential` (`0x00000168`).

use tpm2::commands::{MakeCredential, responses};
use tpm2::crypto::{Block, CipherInput, Direction, SymmetricKey, hmac, kdfa};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    AlgSym, Locality, Marshal, Name, Tpm2bDigest, Tpm2bEncryptedSecret, Tpm2bIdObject, TpmaObject,
    TpmiAlgHash, TpmiStCommandTag, TpmtRsaScheme, UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::object::ObjectKey;
use crate::platform::Platform;
use crate::session::{marshal_response_with_sessions, parse_sessions};

/// Handles `TPM2_MakeCredential` (Part 3, Section 12.6).
pub(crate) fn make_credential<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = MakeCredential::unmarshal_handles(&mut body)?;
    let [handle] = raw_handles;

    // Handle area load-status check (Part 3 §5.4) before session parsing and
    // parameter unmarshaling.
    engine.ensure_object_loaded(handle, Position::handle(1), false)?;
    let protector = engine.resolve_object(handle, Position::handle(1))?;

    let sessions = parse_sessions(tag, &mut body, 0, &engine.state.sessions)?;

    let handles = to_entity_handles(raw_handles);
    let cmd: MakeCredential<'_> = unmarshal_command(&handles, body)?;

    // 1. Validate protector key: must be asymmetric, restricted decryption key.
    if protector.sequence.is_some() {
        return Err(TpmRc::TYPE.with(Position::handle(1)));
    }
    let attrs = protector.object_attributes;
    if !protector.key.is_asymmetric()
        || !attrs.contains(TpmaObject::DECRYPT)
        || !attrs.contains(TpmaObject::RESTRICTED)
    {
        return Err(TpmRc::TYPE.with(Position::handle(1)));
    }
    if attrs.contains(TpmaObject::SIGN_ENCRYPT) || attrs.contains(TpmaObject::X509_SIGN) {
        return Err(TpmRc::ATTRIBUTES.with(Position::handle(1)));
    }
    if let ObjectKey::Rsa { parms, .. } = &protector.key
        && !matches!(parms.scheme, None | Some(TpmtRsaScheme::Oaep(_)))
    {
        return Err(TpmRc::VALUE.with(Position::handle(1)));
    }
    let name_alg = protector.name_alg;
    let protector_sym = protector
        .key
        .symmetric_params()
        .ok_or(TpmRc::TYPE.with(Position::handle(1)))?;
    let digest_size = name_alg.digest_size();

    // Credential may not exceed the protector key's nameAlg digest size.
    let cred_bytes = cmd.credential.as_slice();
    if cred_bytes.len() > digest_size {
        return Err(TpmRc::SIZE.with(Position::parameter(1)));
    }

    // 2. Generate and encrypt seed (`CryptSecretEncrypt`).
    let mut seed = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
    let mut secret_buf = [0u8; Tpm2bEncryptedSecret::CAP];
    let (seed_len, secret_len) =
        engine.crypt_secret_encrypt(handle, c"IDENTITY", &mut seed, &mut secret_buf)?;
    let secret = Tpm2bEncryptedSecret::new(&secret_buf[..secret_len]).ok_or(TpmRc::FAILURE)?;

    // 3. Derive symmetric key (always CFB mode) and integrity HMAC key via KDFa.
    let sym_key_len = protector_sym.alg.key_bytes();
    let mut sym_key_buf = Zeroizing::new([0u8; AlgSym::MAX_KEY_BYTES]);
    let mut integrity_key = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);

    let mut obj_name_buf = [0u8; Name::MAX_BYTES];
    let obj_name_bytes = cmd.object_name.to_bytes(&mut obj_name_buf);

    kdfa::<P::Crypto>(
        name_alg,
        &seed[..seed_len],
        c"STORAGE",
        (obj_name_bytes, &[]),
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

    // 4. Marshal `credential` (2-byte size prefix + bytes) and encrypt in CFB mode.
    let mut cred_to_encrypt = Zeroizing::new([0u8; Tpm2bDigest::MAX_SIZE]);
    let encrypt_len = cmd.credential.marshal(&mut cred_to_encrypt);

    let sym_key =
        SymmetricKey::new(protector_sym.alg, &sym_key_buf[..sym_key_len]).ok_or(TpmRc::FAILURE)?;
    let mut iv = Block::default();
    sym_key
        .crypt::<P::Crypto>(
            Direction::Encrypt,
            CipherInput::Cfb(&mut iv, &mut cred_to_encrypt[..encrypt_len]),
        )
        .map_err(|e| e.map_unsupported(TpmRc::SYMMETRIC.to_rc()))?;

    // 5. Compute integrity HMAC over encrypted credential || objectName.
    let mut hmac_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let mac = hmac::<P::Crypto>(
        name_alg,
        &integrity_key[..digest_size],
        &[&cred_to_encrypt[..encrypt_len], obj_name_bytes],
        &mut hmac_buf,
    )
    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    let integrity_hmac = Tpm2bDigest::new(mac.digest()).ok_or(TpmRc::FAILURE)?;

    // 6. Assemble `TPMS_ID_OBJECT` (`integrityHMAC || encIdentity`) into `Tpm2bIdObject`.
    let mut id_obj_buf = [0u8; Tpm2bIdObject::CAP];
    let mut hmac_wire = [0u8; Tpm2bDigest::MAX_SIZE];
    let hmac_wire_len = integrity_hmac.marshal(&mut hmac_wire);
    let total_len = hmac_wire_len + encrypt_len;
    if total_len > id_obj_buf.len() {
        return Err(TpmRc::FAILURE);
    }
    id_obj_buf[..hmac_wire_len].copy_from_slice(&hmac_wire[..hmac_wire_len]);
    id_obj_buf[hmac_wire_len..total_len].copy_from_slice(&cred_to_encrypt[..encrypt_len]);
    let credential_blob = Tpm2bIdObject::new(&id_obj_buf[..total_len]).ok_or(TpmRc::FAILURE)?;

    marshal_response_with_sessions(
        &responses::MakeCredential {
            credential_blob,
            secret,
        },
        &sessions,
        rsp_body,
    )
}
