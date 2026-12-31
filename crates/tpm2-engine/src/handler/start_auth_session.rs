//! Handler for `TPM2_StartAuthSession` (`0x00000176`).

use tpm2::commands::{StartAuthSession, responses};
use tpm2::crypto::{Rng, kdfa};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Locality, Name, Tpm2bEncryptedSecret, Tpm2bNonce, TpmNt, TpmSe, TpmaNv, TpmaObject,
    TpmiAlgCipherMode, TpmiAlgHash, TpmiStCommandTag, TpmtRsaScheme, TpmtSymDef, Unmarshal,
    UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::object::{AuthBuf, ObjectKey};
use crate::object_validation::{
    attach_position, check_hash_and_hmac_supported, unmarshal_and_validate_sym_def,
};
use crate::platform::Platform;
use crate::policy::{ResolvedEntity, compute_bound_entity};
use crate::session::{marshal_handle_response_with_sessions, parse_sessions, strip_trailing_zeros};
use crate::state::{PolicyState, Session, SessionKind};

/// Minimum allowed byte length of `nonceCaller` (`16` bytes, Part 3 §11.1).
const MIN_NONCE_CALLER_BYTES: usize = 16;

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

    let sessions = parse_sessions(tag, &mut body, 0, &engine.state.sessions)?;

    // Unmarshal and validate command parameters in strict wire order
    // (P1: `nonceCaller`, P2: `encryptedSalt`, P3: `sessionType`,
    // P4: `symmetric`, P5: `authHash`, Part 2 §9.33 & §11.1.6, Part 3 §5.8.2).
    let nonce_caller_param =
        Tpm2bNonce::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(1)))?;
    let encrypted_salt =
        Tpm2bEncryptedSecret::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(2)))?;
    let session_type = TpmSe::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(3)))?;
    let symmetric = unmarshal_and_validate_sym_def::<P::Crypto>(&mut body, Position::parameter(4))?;
    let auth_hash =
        TpmiAlgHash::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(5)))?;
    check_hash_and_hmac_supported::<P::Crypto>(auth_hash)
        .map_err(|rc| attach_position(rc, Position::parameter(5)))?;
    if !body.is_empty() {
        return Err(TpmRc::SIZE.to_rc());
    }

    // Validate `nonceCaller` length (16..=digest_size).
    let digest_size = auth_hash.digest_size();
    let nonce_caller = nonce_caller_param.as_slice();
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
        if encrypted_salt.as_slice().is_empty() {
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
                encrypted_salt.as_slice(),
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
        if !encrypted_salt.as_slice().is_empty() {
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
    if let Some(TpmtSymDef::Obj(sym_obj)) = symmetric
        && sym_obj.mode != Some(TpmiAlgCipherMode::Cfb)
    {
        return Err(TpmRc::MODE.with(Position::parameter(4)));
    }

    // Allocate handle before drawing `nonceTPM` so a full table or context gap consumes no RNG.
    let session_handle = engine
        .state
        .sessions
        .allocate_active_handle(session_type, &engine.state.nv.reset)?;

    let mut nonce_tpm_bytes = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
    engine
        .state
        .rng
        .fill_bytes(&mut nonce_tpm_bytes[..nonce_caller.len()])
        .map_err(|_| TpmRc::FAILURE)?;
    let nonce_tpm_slice = &nonce_tpm_bytes[..nonce_caller.len()];

    // Derive `sessionKey` for non-trial salted or bound sessions (Part 1 §16.6.8).
    let mut session_key = AuthBuf::default();
    if session_type != TpmSe::Trial && (tpm_key != Handle::RH_NULL || bind != Handle::RH_NULL) {
        let mut secret = Zeroizing::new([0u8; 2 * TpmiAlgHash::MAX_DIGEST_BYTES]);
        let secret_len = bind_auth_len + decrypted_salt_len;
        secret[..bind_auth_len].copy_from_slice(&bind_auth_buf[..bind_auth_len]);
        secret[bind_auth_len..secret_len].copy_from_slice(&decrypted_salt[..decrypted_salt_len]);

        let mut derived = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
        kdfa::<P::Crypto>(
            auth_hash,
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
        && session_type == TpmSe::HMAC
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

    let kind = match session_type {
        TpmSe::HMAC => SessionKind::Hmac { auth_hash },
        TpmSe::Policy => SessionKind::Policy(PolicyState::new(
            auth_hash,
            engine.state.time_ms,
            engine.state.nv.persistent.time_epoch,
        )),
        TpmSe::Trial => SessionKind::Trial(PolicyState::new(
            auth_hash,
            engine.state.time_ms,
            engine.state.nv.persistent.time_epoch,
        )),
    };

    let session = Session {
        handle: session_handle,
        kind,
        nonce_tpm: AuthBuf::from_slice(nonce_tpm_slice).ok_or(TpmRc::FAILURE)?,
        session_key,
        symmetric,
        bound_entity,
        is_da_bound,
        is_lockout_bound,
    };
    engine.state.sessions.insert(session)?;

    let nonce_tpm = Tpm2bNonce::new(nonce_tpm_slice).ok_or(TpmRc::FAILURE)?;
    marshal_handle_response_with_sessions(
        &responses::StartAuthSession {
            session_handle,
            nonce_tpm,
        },
        &sessions,
        rsp_body,
    )
}
