//! Standard-tier Crypto Ops handlers (`TPM2_HMAC`, `TPM2_Unseal`,
//! `TPM2_Encapsulate`, and `TPM2_Decapsulate`).

use tpm2::commands::{Decapsulate, Encapsulate, HMAC, Unseal, responses};
use tpm2::crypto::{
    CryptoError, HmacContext, MlkemCiphertextBuffer, MlkemSharedSecretBuffer, check_hash_supported,
    hmac,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::limits::{SensitiveData, Tag};
use tpm2::{
    Handle, Locality, Tpm2bDigest, Tpm2bSensitiveData, TpmCc, TpmaObject, TpmiAlgHash,
    TpmiMlkemParms, TpmiStCommandTag, TpmtKeyedHashScheme, UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::{MAX_COMMAND_SIZE, MAX_RESPONSE_BODY};
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::object::{LoadedObject, ObjectKey, resolve_object_with};
use crate::platform::Platform;
use crate::session::{ParsedSessions, marshal_response_with_sessions, parse_sessions};

/// Authorizes USER-role access (password or HMAC session) to `obj` on
/// `session_idx` (0-based).
pub(crate) fn authorize_object_user<P: Platform>(
    engine: &Engine<'_, P>,
    sessions: &mut ParsedSessions<'_>,
    session_idx: usize,
    obj: &LoadedObject<P::Crypto>,
) -> Result<(), TpmRc> {
    let session_pos = Position::session((session_idx + 1) as u8);
    if sessions.as_slice().get(session_idx).is_none() {
        return Err(TpmRc::AUTH_MISSING);
    }
    if obj.sequence.is_none() {
        if !obj.has_auth_available() {
            return Err(TpmRc::AUTH_UNAVAILABLE);
        }
        // Part 3 §5.6 item 7.1: USER role with `userWithAuth` clear requires a
        // policy session (`TPM_RC_POLICY_FAIL`).
        if !obj.object_attributes.contains(TpmaObject::USER_WITH_AUTH) {
            return Err(TpmRc::POLICY_FAIL.with(session_pos));
        }
    }
    let da_exempt = obj.sequence.is_some() || obj.object_attributes.contains(TpmaObject::NO_DA);
    engine.verify_auth_session(sessions, session_idx, obj.auth_value.as_slice(), da_exempt)
}

/// Handles `TPM2_HMAC` (Part 3, Section 15.5).
pub(crate) fn hmac_cmd<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = HMAC::unmarshal_handles(&mut body)?;
    engine.ensure_object_loaded(raw_handles[0], Position::handle(1), false)?;
    let obj = engine.resolve_object(raw_handles[0], Position::handle(1))?;

    let mut sessions = parse_sessions(
        TpmCc::HMAC,
        tag,
        &mut body,
        &raw_handles,
        1,
        &engine.state.sessions,
    )?;
    authorize_object_user(engine, &mut sessions, 0, obj)?;
    let mut decrypt_buf = Zeroizing::new([0u8; MAX_COMMAND_SIZE]);
    let body = engine.finish_command_sessions(&mut sessions, body, &mut decrypt_buf)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: HMAC<'_> = unmarshal_command(&handles, body)?;
    if let Some(h) = cmd.hash_alg {
        check_hash_supported::<P::Crypto>(h)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(2))))?;
        HmacContext::<P::Crypto>::new(h, &[])
            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(2))))?;
    }

    if obj.sequence.is_some() {
        return Err(TpmRc::TYPE.with(Position::handle(1)));
    }
    let ObjectKey::KeyedHash { scheme, secret, .. } = &obj.key else {
        return Err(TpmRc::TYPE.with(Position::handle(1)));
    };
    let Some(secret) = secret else {
        return Err(TpmRc::AUTH_UNAVAILABLE);
    };

    // Part 3, Section 15.5 check order: key type, `restricted`, `sign`, then
    // #364 disallowed attributes (`DECRYPT` / `X509_SIGN`) and scheme checks.
    if obj.object_attributes.contains(TpmaObject::RESTRICTED) {
        return Err(TpmRc::ATTRIBUTES.with(Position::handle(1)));
    }
    if !obj.object_attributes.contains(TpmaObject::SIGN_ENCRYPT) {
        return Err(TpmRc::KEY.with(Position::handle(1)));
    }
    if obj
        .object_attributes
        .intersects(TpmaObject::DECRYPT | TpmaObject::X509_SIGN)
    {
        return Err(TpmRc::ATTRIBUTES.with(Position::handle(1)));
    }

    // #364: HMAC keys must declare `TPM_ALG_HMAC` (wildcard `None` and `Xor`
    // are rejected).
    let Some(TpmtKeyedHashScheme::Hmac(key_hash)) = scheme else {
        return Err(TpmRc::SCHEME.with(Position::handle(1)));
    };
    if let Some(cmd_hash) = cmd.hash_alg
        && cmd_hash != *key_hash
    {
        return Err(TpmRc::VALUE.with(Position::parameter(2)));
    }
    let hash_alg = *key_hash;

    let hash_pos = if cmd.hash_alg.is_some() {
        Position::parameter(2)
    } else {
        Position::handle(1)
    };
    let mut out_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let mac = hmac::<P::Crypto>(
        hash_alg,
        secret.as_slice(),
        &[cmd.buffer.as_slice()],
        &mut out_buf,
    )
    .map_err(|e| e.map_unsupported(TpmRc::HASH.with(hash_pos)))?;

    let out_hmac = Tpm2bDigest::new(mac.digest()).ok_or(TpmRc::FAILURE)?;
    marshal_response_with_sessions(engine, &responses::HMAC { out_hmac }, &sessions, rsp_body)
}

/// Handles `TPM2_Unseal` (Part 3, Section 12.7).
pub(crate) fn unseal<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = Unseal::unmarshal_handles(&mut body)?;
    engine.ensure_object_loaded(raw_handles[0], Position::handle(1), false)?;
    let obj = engine.resolve_object(raw_handles[0], Position::handle(1))?;

    let mut sessions = parse_sessions(
        TpmCc::Unseal,
        tag,
        &mut body,
        &raw_handles,
        1,
        &engine.state.sessions,
    )?;
    authorize_object_user(engine, &mut sessions, 0, obj)?;
    engine.verify_non_auth_sessions(&mut sessions)?;
    let handles = to_entity_handles(raw_handles);
    let _cmd: Unseal<'_> = unmarshal_command(&handles, body)?;

    if obj.sequence.is_some() {
        return Err(TpmRc::TYPE.with(Position::handle(1)));
    }
    let ObjectKey::KeyedHash { scheme, secret, .. } = &obj.key else {
        return Err(TpmRc::TYPE.with(Position::handle(1)));
    };
    let Some(secret) = secret else {
        return Err(TpmRc::AUTH_UNAVAILABLE);
    };

    // Part 3 §12.7 + #364: Sealed Data must have `restricted`, `decrypt`,
    // `sign`, and deprecated `x509sign` clear, and `scheme == TPM_ALG_NULL`.
    if obj.object_attributes.intersects(
        TpmaObject::RESTRICTED
            | TpmaObject::DECRYPT
            | TpmaObject::SIGN_ENCRYPT
            | TpmaObject::X509_SIGN,
    ) || scheme.is_some()
    {
        return Err(TpmRc::ATTRIBUTES.with(Position::handle(1)));
    }

    let mut secret_copy = Zeroizing::new([0u8; SensitiveData::CAP]);
    let secret_len = secret.as_slice().len();
    secret_copy[..secret_len].copy_from_slice(secret.as_slice());

    let out_data = Tpm2bSensitiveData::new(&secret_copy[..secret_len]).ok_or(TpmRc::FAILURE)?;
    marshal_response_with_sessions(engine, &responses::Unseal { out_data }, &sessions, rsp_body)
}

/// Handles `TPM2_Encapsulate` (Part 3, v185, Section 14.10).
///
/// Implements Standard-tier ML-KEM (`ML-KEM-512/768/1024`). Per TPM 2.0 Part 3,
/// this command uses only the public key and does not require authorization or
/// check `objectAttributes`.
pub(crate) fn encapsulate<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = Encapsulate::unmarshal_handles(&mut body)?;
    engine.ensure_object_loaded(raw_handles[0], Position::handle(1), false)?;
    let _ = engine.resolve_object(raw_handles[0], Position::handle(1))?;
    let mut sessions = parse_sessions(
        TpmCc::Encapsulate,
        tag,
        &mut body,
        &raw_handles,
        0,
        &engine.state.sessions,
    )?;
    engine.verify_non_auth_sessions(&mut sessions)?;
    let handles = to_entity_handles(raw_handles);
    let _cmd: Encapsulate<'_> = unmarshal_command(&handles, body)?;

    let sh_enable = engine.state.nv.clear.sh_enable;
    let eh_enable = engine.state.nv.clear.eh_enable;
    let ph_enable = engine.state.ph_enable;
    let obj = resolve_object_with(
        &engine.state.objects,
        raw_handles[0],
        Position::handle(1),
        |h| match h.normalize_hierarchy() {
            Handle::RH_OWNER => sh_enable,
            Handle::RH_ENDORSEMENT => eh_enable,
            Handle::RH_PLATFORM => ph_enable,
            Handle::RH_NULL => true,
            _ => false,
        },
    )?;

    if obj.sequence.is_some() {
        return Err(TpmRc::KEY.with(Position::handle(1)));
    }
    let ObjectKey::Mlkem { public, .. } = &obj.key else {
        return Err(TpmRc::KEY.with(Position::handle(1)));
    };

    let mut ct_buf: MlkemCiphertextBuffer = [0u8; TpmiMlkemParms::MAX_CT_BYTES];
    let mut ss_buf: Zeroizing<MlkemSharedSecretBuffer> =
        Zeroizing::new([0u8; TpmiMlkemParms::SHARED_SECRET_BYTES]);
    let (ciphertext, shared_secret) = public
        .encapsulate(&mut engine.state.rng, &mut ct_buf, &mut *ss_buf)
        .map_err(|e| match e {
            CryptoError::Unsupported => TpmRc::PARMS.with(Position::handle(1)),
            CryptoError::Internal => TpmRc::FAILURE,
        })?;

    marshal_response_with_sessions(
        engine,
        &responses::Encapsulate {
            shared_secret,
            ciphertext,
        },
        &sessions,
        rsp_body,
    )
}

/// Handles `TPM2_Decapsulate` (Part 3, v185, Section 14.11).
///
/// Implements Standard-tier ML-KEM (`ML-KEM-512/768/1024`). Requires an
/// unrestricted decryption ML-KEM private key with USER authorization.
pub(crate) fn decapsulate<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = Decapsulate::unmarshal_handles(&mut body)?;
    engine.ensure_object_loaded(raw_handles[0], Position::handle(1), false)?;
    let obj = engine.resolve_object(raw_handles[0], Position::handle(1))?;

    let mut sessions = parse_sessions(
        TpmCc::Decapsulate,
        tag,
        &mut body,
        &raw_handles,
        1,
        &engine.state.sessions,
    )?;
    authorize_object_user(engine, &mut sessions, 0, obj)?;
    let mut decrypt_buf = Zeroizing::new([0u8; MAX_COMMAND_SIZE]);
    let body = engine.finish_command_sessions(&mut sessions, body, &mut decrypt_buf)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: Decapsulate<'_> = unmarshal_command(&handles, body)?;

    if obj.sequence.is_some() {
        return Err(TpmRc::KEY.with(Position::handle(1)));
    }
    let ObjectKey::Mlkem { private, .. } = &obj.key else {
        return Err(TpmRc::KEY.with(Position::handle(1)));
    };
    if !obj.object_attributes.contains(TpmaObject::DECRYPT)
        || obj
            .object_attributes
            .intersects(TpmaObject::RESTRICTED | TpmaObject::SIGN_ENCRYPT | TpmaObject::X509_SIGN)
    {
        return Err(TpmRc::ATTRIBUTES.with(Position::handle(1)));
    }
    let Some(private) = private else {
        return Err(TpmRc::AUTH_UNAVAILABLE);
    };

    let mut ss_buf: Zeroizing<MlkemSharedSecretBuffer> =
        Zeroizing::new([0u8; TpmiMlkemParms::SHARED_SECRET_BYTES]);
    let shared_secret = private
        .decapsulate(cmd.ciphertext, &mut *ss_buf)
        .map_err(|e| match e {
            CryptoError::Unsupported => TpmRc::PARMS.with(Position::handle(1)),
            CryptoError::Internal => TpmRc::FAILURE,
        })?
        .ok_or_else(|| TpmRc::PARMS.with(Position::parameter(1)))?;

    marshal_response_with_sessions(
        engine,
        &responses::Decapsulate { shared_secret },
        &sessions,
        rsp_body,
    )
}
