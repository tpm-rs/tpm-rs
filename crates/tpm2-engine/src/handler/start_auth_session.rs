//! Handler for `TPM2_StartAuthSession` (`0x00000176`).

use tpm2::commands::{StartAuthSession, responses};
use tpm2::crypto::{
    Crypto, CryptoError, HmacContext, Rng, SymmetricContext, SymmetricKey, check_hash_supported,
    kdfa,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Alg, AlgSym, Handle, Locality, Name, Tpm2bNonce, TpmCc, TpmNt, TpmSe, TpmaNv, TpmaObject,
    TpmiAlgCipherMode, TpmiAlgHash, TpmiAlgSymMode, TpmiStCommandTag, TpmtRsaScheme, TpmtSymDef,
    UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::{MAX_COMMAND_SIZE, MAX_RESPONSE_BODY};
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::object::{AuthBuf, ObjectKey};
use crate::platform::Platform;
use crate::policy::{ResolvedEntity, compute_bound_entity};
use crate::session::{marshal_handle_response_with_sessions, parse_sessions, strip_trailing_zeros};
use crate::state::{PolicyState, Session, SessionKind};

/// Minimum allowed byte length of `nonceCaller` (`16` bytes, Part 3 §11.1).
const MIN_NONCE_CALLER_BYTES: usize = 16;

/// Returns whether `C` supports at least one key size in symmetric cipher
/// family `alg` (`Alg::AES`, `Alg::SM4`, `Alg::CAMELLIA`).
fn sym_family_supported<C: Crypto>(alg: Alg) -> Result<bool, CryptoError> {
    let zero_key = [0u8; AlgSym::MAX_KEY_BYTES];
    for &a in AlgSym::ALL.iter().filter(|a| a.algorithm() == alg) {
        if let Some(key) = SymmetricKey::new(a, &zero_key[..a.key_bytes()]) {
            match SymmetricContext::<C>::new(key) {
                Ok(_) => return Ok(true),
                Err(CryptoError::Unsupported) => {}
                Err(CryptoError::Internal) => return Err(CryptoError::Internal),
            }
        }
    }
    Ok(false)
}

/// Verifies that `C` supports both hashing and HMAC for `alg`.
fn check_hash_and_hmac_supported<C: Crypto>(alg: TpmiAlgHash, pos: Position) -> Result<(), TpmRc> {
    check_hash_supported::<C>(alg).map_err(|e| e.map_unsupported(TpmRc::HASH.with(pos)))?;
    HmacContext::<C>::new(alg, &[]).map_err(|e| e.map_unsupported(TpmRc::HASH.with(pos)))?;
    Ok(())
}

/// Handles `TPM2_StartAuthSession` (Part 3, Section 11.1).
pub(crate) fn start_auth_session<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = StartAuthSession::unmarshal_handles(&mut body)?;
    let [tpm_key, bind] = raw_handles;

    // Handle load-status checks in wire order (Part 3 §5.4) before session
    // parsing and parameter unmarshaling.
    if tpm_key != Handle::RH_NULL {
        engine.ensure_object_loaded(tpm_key, Position::handle(1), false)?;
        let _ = engine.resolve_object(tpm_key, Position::handle(1))?;
    }
    let resolved_bind = if bind != Handle::RH_NULL {
        Some(engine.resolve_entity(bind, Position::handle(2))?)
    } else {
        None
    };

    let mut sessions = parse_sessions(
        TpmCc::StartAuthSession,
        tag,
        &mut body,
        &raw_handles,
        0,
        &engine.state.sessions,
    )?;
    let mut decrypt_buf = Zeroizing::new([0u8; MAX_COMMAND_SIZE]);
    let body = engine.finish_command_sessions(&mut sessions, body, &mut decrypt_buf)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: StartAuthSession<'_> = unmarshal_command(&handles, body)?;

    // Validate backend support for `symmetric` (P4) and `authHash` (P5) in wire
    // order (Part 3 §5.8.2) before command action validation.
    if let Some(sym) = cmd.symmetric {
        match sym {
            TpmtSymDef::Obj(sym_obj) => {
                let zero_key = [0u8; AlgSym::MAX_KEY_BYTES];
                let key = SymmetricKey::new(sym_obj.alg, &zero_key[..sym_obj.alg.key_bytes()])
                    .ok_or(TpmRc::FAILURE)?;
                match SymmetricContext::<P::Crypto>::new(key) {
                    Ok(_) => {}
                    Err(CryptoError::Unsupported) => {
                        let rc = if sym_family_supported::<P::Crypto>(sym_obj.alg.algorithm())
                            .map_err(|_| TpmRc::FAILURE)?
                        {
                            TpmRc::VALUE
                        } else {
                            TpmRc::SYMMETRIC
                        };
                        return Err(rc.with(Position::parameter(4)));
                    }
                    Err(CryptoError::Internal) => return Err(TpmRc::FAILURE),
                }
                if matches!(sym_obj.mode, Some(TpmiAlgSymMode::Cmac)) {
                    return Err(TpmRc::MODE.with(Position::parameter(4)));
                }
            }
            TpmtSymDef::Xor(xor_hash) => {
                check_hash_and_hmac_supported::<P::Crypto>(xor_hash, Position::parameter(4))?;
            }
        }
    }
    check_hash_and_hmac_supported::<P::Crypto>(cmd.auth_hash, Position::parameter(5))?;
    // Validate `nonceCaller` length (16..=digest_size).
    let digest_size = cmd.auth_hash.digest_size();
    let nonce_caller = cmd.nonce_caller.as_slice();
    if nonce_caller.len() < MIN_NONCE_CALLER_BYTES || nonce_caller.len() > digest_size {
        return Err(TpmRc::SIZE.with(Position::parameter(1)));
    }

    // Validate `tpmKey` and decrypt `encryptedSalt` (Part 3 §11.1).
    let mut decrypted_salt = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
    let decrypted_salt_len = if tpm_key != Handle::RH_NULL {
        let key_obj = engine.resolve_object(tpm_key, Position::handle(1))?;
        if key_obj.sequence.is_some() || !key_obj.key.is_asymmetric() {
            return Err(TpmRc::KEY.with(Position::handle(1)));
        }
        if cmd.encrypted_salt.as_slice().is_empty() {
            return Err(TpmRc::VALUE.with(Position::parameter(2)));
        }
        if !key_obj.key.has_private() {
            return Err(TpmRc::HANDLE.with(Position::handle(1)));
        }
        let attrs = key_obj.object_attributes;
        if !attrs.contains(TpmaObject::DECRYPT)
            || attrs.intersects(TpmaObject::SIGN_ENCRYPT | TpmaObject::X509_SIGN)
        {
            return Err(TpmRc::ATTRIBUTES.with(Position::handle(1)));
        }
        match &key_obj.key {
            ObjectKey::Rsa { parms, .. } => {
                if !matches!(parms.scheme, None | Some(TpmtRsaScheme::Oaep(_))) {
                    return Err(TpmRc::VALUE.with(Position::handle(1)));
                }
            }
            ObjectKey::Ecc { .. } | ObjectKey::Mlkem { .. } => {}
            _ => return Err(TpmRc::KEY.with(Position::handle(1))),
        }
        engine
            .crypt_secret_decrypt(
                tpm_key,
                c"SECRET",
                cmd.encrypted_salt.as_slice(),
                &mut decrypted_salt,
            )
            .map_err(|e| {
                if e == TpmRc::FAILURE {
                    TpmRc::FAILURE
                } else if let Some((
                    fmt1 @ (TpmRc::HASH | TpmRc::CURVE | TpmRc::SCHEME | TpmRc::KEY_SIZE),
                    _,
                )) = e.to_fmt1()
                {
                    fmt1.with(Position::handle(1))
                } else {
                    TpmRc::VALUE.with(Position::parameter(2))
                }
            })?
    } else {
        if !cmd.encrypted_salt.as_slice().is_empty() {
            return Err(TpmRc::VALUE.with(Position::parameter(2)));
        }
        0
    };

    // Retrieve `bind` authorization value, DA flags, and Name (for bound HMAC sessions).
    let mut bind_auth_buf = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
    let mut bind_auth_len = 0usize;
    let mut is_da_bound = false;
    let mut is_lockout_bound = false;
    if let Some(ref entity) = resolved_bind {
        let auth_slice: &[u8] = match entity {
            ResolvedEntity::Object(h) => {
                let obj = engine.state.objects.get(*h).ok_or(TpmRc::FAILURE)?;
                if !obj.has_auth_available() {
                    return Err(TpmRc::HANDLE.with(Position::handle(2)));
                }
                is_da_bound =
                    obj.sequence.is_none() && !obj.object_attributes.contains(TpmaObject::NO_DA);
                obj.auth_value.as_slice()
            }
            ResolvedEntity::NvIndex(hdr) => {
                if matches!(
                    hdr.attributes.get_index_type(),
                    Some(TpmNt::PinPass | TpmNt::PinFail)
                ) {
                    return Err(TpmRc::HANDLE.with(Position::handle(2)));
                }
                is_da_bound = !hdr.attributes.contains(TpmaNv::NO_DA);
                hdr.auth_slice()
            }
            ResolvedEntity::Pcr(_) => &[],
            ResolvedEntity::Permanent(h) => match *h {
                Handle::RH_OWNER => engine.state.nv.persistent.owner_auth(),
                Handle::RH_ENDORSEMENT => engine.state.nv.persistent.endorsement_auth(),
                Handle::RH_PLATFORM => engine.state.nv.clear.platform_auth(),
                Handle::RH_LOCKOUT => {
                    is_da_bound = true;
                    is_lockout_bound = true;
                    engine.state.nv.persistent.lockout_auth()
                }
                _ => return Err(TpmRc::HANDLE.with(Position::handle(2))),
            },
        };
        let stripped = strip_trailing_zeros(auth_slice);
        if stripped.len() > bind_auth_buf.len() {
            return Err(TpmRc::FAILURE);
        }
        bind_auth_buf[..stripped.len()].copy_from_slice(stripped);
        bind_auth_len = stripped.len();
    }

    // Validate `symmetric` mode (Part 3 §11.1): block ciphers must use CFB mode.
    if let Some(TpmtSymDef::Obj(sym_obj)) = cmd.symmetric
        && sym_obj.mode != Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb))
    {
        return Err(TpmRc::MODE.with(Position::parameter(4)));
    }

    // Allocate handle before drawing `nonceTPM` so a full table or context gap consumes no RNG.
    let session_handle = engine
        .state
        .sessions
        .allocate_active_handle(cmd.session_type, &engine.state.nv.reset)?;

    let mut nonce_tpm_bytes = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
    engine
        .state
        .rng
        .fill_bytes(&mut nonce_tpm_bytes[..nonce_caller.len()])
        .map_err(|_| TpmRc::FAILURE)?;
    let nonce_tpm_slice = &nonce_tpm_bytes[..nonce_caller.len()];

    // Derive `sessionKey` for non-trial salted or bound sessions (Part 1 §16.6.8).
    let mut session_key = AuthBuf::default();
    if cmd.session_type != TpmSe::Trial && (tpm_key != Handle::RH_NULL || bind != Handle::RH_NULL) {
        let mut secret = Zeroizing::new([0u8; 2 * TpmiAlgHash::MAX_DIGEST_BYTES]);
        let secret_len = bind_auth_len + decrypted_salt_len;
        secret[..bind_auth_len].copy_from_slice(&bind_auth_buf[..bind_auth_len]);
        secret[bind_auth_len..secret_len].copy_from_slice(&decrypted_salt[..decrypted_salt_len]);

        let mut derived = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
        kdfa::<P::Crypto>(
            cmd.auth_hash,
            &secret[..secret_len],
            c"ATH",
            (nonce_tpm_slice, nonce_caller),
            &mut derived[..digest_size],
        )
        .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(5))))?;
        session_key = AuthBuf::from_slice(&derived[..digest_size]).ok_or(TpmRc::FAILURE)?;
    }

    // Only HMAC sessions are bound to an entity (`SessionCreate`, Part 1 §16.6.10).
    let bound_entity = if let Some(ref entity) = resolved_bind
        && cmd.session_type == TpmSe::HMAC
    {
        let (bind_name, _) = engine.entity_name_and_hierarchy(entity)?;
        let mut name_buf = [0u8; Name::MAX_BYTES];
        let name_bytes = bind_name.as_name().to_bytes(&mut name_buf);
        Some(compute_bound_entity(
            name_bytes,
            &bind_auth_buf[..bind_auth_len],
        )?)
    } else {
        None
    };

    let kind = match cmd.session_type {
        TpmSe::HMAC => SessionKind::Hmac {
            auth_hash: cmd.auth_hash,
        },
        TpmSe::Policy => SessionKind::Policy(PolicyState::new(
            cmd.auth_hash,
            engine.state.time_ms,
            engine.state.nv.persistent.time_epoch,
        )),
        TpmSe::Trial => SessionKind::Trial(PolicyState::new(
            cmd.auth_hash,
            engine.state.time_ms,
            engine.state.nv.persistent.time_epoch,
        )),
    };

    let session = Session {
        handle: session_handle,
        kind,
        nonce_tpm: AuthBuf::from_slice(nonce_tpm_slice).ok_or(TpmRc::FAILURE)?,
        session_key,
        symmetric: cmd.symmetric,
        bound_entity,
        is_da_bound,
        is_lockout_bound,
    };
    engine.state.sessions.insert(session)?;

    let nonce_tpm = Tpm2bNonce::new(nonce_tpm_slice).ok_or(TpmRc::FAILURE)?;
    marshal_handle_response_with_sessions(
        engine,
        &responses::StartAuthSession {
            session_handle,
            nonce_tpm,
        },
        &sessions,
        rsp_body,
    )
}
