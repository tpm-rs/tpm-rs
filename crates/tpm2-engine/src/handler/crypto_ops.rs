//! Standard-tier Crypto Ops handlers (`TPM2_HMAC`, `TPM2_Unseal`,
//! `TPM2_Encapsulate`, and `TPM2_Decapsulate`).

use tpm2::commands::{Decapsulate, Encapsulate, HMAC, Unseal, responses};
use tpm2::crypto::{
    CryptoError, HmacContext, MlkemCiphertextBuffer, MlkemSharedSecretBuffer, check_hash_supported,
    hmac,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Locality, Tpm2bDigest, Tpm2bSensitiveData, TpmaObject, TpmiAlgHash, TpmiMlkemParms,
    TpmiStCommandTag, TpmsAuthCommand, TpmtKeyedHashScheme, UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::object::{LoadedObject, ObjectKey, resolve_object_with};
use crate::platform::Platform;
use crate::session::{
    marshal_response_with_sessions, parse_sessions, require_single_auth, verify_password_auth,
};

/// Authorizes USER-role password access to `obj` on session 1.
pub(crate) fn authorize_object_user<P: Platform>(
    obj: &LoadedObject<P::Crypto>,
    auth: &TpmsAuthCommand<'_>,
) -> Result<(), TpmRc> {
    if obj.sequence.is_none() {
        if !obj.has_auth_available() {
            return Err(TpmRc::AUTH_UNAVAILABLE);
        }
        // Part 3 §5.6 item 7.1: USER role with `userWithAuth` clear requires a
        // policy session (`TPM_RC_POLICY_FAIL`).
        if !obj.object_attributes.contains(TpmaObject::USER_WITH_AUTH) {
            return Err(TpmRc::POLICY_FAIL.with(Position::session(1)));
        }
    }
    if !verify_password_auth::<P::Crypto>(auth, obj.auth_value.as_slice()) {
        let rc = if obj.sequence.is_some() || obj.object_attributes.contains(TpmaObject::NO_DA) {
            TpmRc::BAD_AUTH
        } else {
            TpmRc::AUTH_FAIL
        };
        return Err(rc.with(Position::session(1)));
    }
    Ok(())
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

    let sessions = parse_sessions(tag, &mut body, 1, &engine.state.sessions)?;
    let auth = require_single_auth(&sessions)?;
    authorize_object_user::<P>(obj, auth)?;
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
    marshal_response_with_sessions(&responses::HMAC { out_hmac }, &sessions, rsp_body)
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

    let sessions = parse_sessions(tag, &mut body, 1, &engine.state.sessions)?;
    let auth = require_single_auth(&sessions)?;
    authorize_object_user::<P>(obj, auth)?;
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

    let out_data = Tpm2bSensitiveData::new(secret.as_slice()).ok_or(TpmRc::FAILURE)?;
    marshal_response_with_sessions(&responses::Unseal { out_data }, &sessions, rsp_body)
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
    let sessions = parse_sessions(tag, &mut body, 0, &engine.state.sessions)?;
    let handles = to_entity_handles(raw_handles);
    let _cmd: Encapsulate<'_> = unmarshal_command(&handles, body)?;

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
            CryptoError::Unsupported => TpmRc::PARMS.to_rc(),
            CryptoError::Internal => TpmRc::FAILURE,
        })?;

    marshal_response_with_sessions(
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

    let sessions = parse_sessions(tag, &mut body, 1, &engine.state.sessions)?;
    let auth = require_single_auth(&sessions)?;
    authorize_object_user::<P>(obj, auth)?;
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
            CryptoError::Unsupported => TpmRc::PARMS.to_rc(),
            CryptoError::Internal => TpmRc::FAILURE,
        })?
        .ok_or_else(|| TpmRc::PARMS.to_rc())?;

    marshal_response_with_sessions(
        &responses::Decapsulate { shared_secret },
        &sessions,
        rsp_body,
    )
}
