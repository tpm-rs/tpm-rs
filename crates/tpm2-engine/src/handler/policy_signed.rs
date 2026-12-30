//! Handler for `TPM2_PolicySigned` (`0x00000160`).
//!
//! Per #364, `TPM2_PolicySigned` is restricted to asymmetric signing keys with
//! an explicit non-null signing scheme (no `KEYEDHASH`/`SYMCIPHER`/`MLKEM`, no
//! dual-use `sign | decrypt`, no `x509sign`, and no wildcard `TPM_ALG_NULL`
//! asymmetric schemes).

use tpm2::commands::{PolicySigned, responses};
use tpm2::crypto::backend::{EccCurve, PrivateKey, Random};
use tpm2::crypto::{Crypto, CryptoError, HmacContext, check_hash_supported, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Locality, Name, Tpm2bDigest, Tpm2bTimeout, TpmCc, TpmEccCurve, TpmSt, TpmaObject,
    TpmiAlgHash, TpmiStCommandTag, TpmtEccScheme, TpmtHaBuf, TpmtRsaScheme, TpmtSignature,
    TpmtTkAuth, UnmarshalCommand,
};

use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::{MAX_COMMAND_SIZE, MAX_RESPONSE_BODY};
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::object::{LoadedObject, ObjectKey};
use crate::platform::Platform;
use crate::policy::{
    AUTH_TIMEOUT_SIZE, compute_auth_timeout, encode_auth_timeout, extend_policy_digest_two_step,
};
use crate::session::{marshal_response_with_sessions, parse_sessions};

/// Zero buffer in `.bss` used to probe backend `PrivateKey::load_public`
/// support without stack overhead (sized to the largest `PUB_SIZE`: ML-DSA-87,
/// 2592 bytes).
static ZERO_KEY_PROBE: [u8; 2592] = [0u8; 2592];

/// Standard GB/T 32918.5-2017 `SM2_P256` generator point `G = (x_G || y_G)`
/// used to probe whether a backend implements `SM2` signature verification.
const SM2_P256_G: [u8; 64] = [
    // x_G
    0x32, 0xC4, 0xAE, 0x2C, 0x1F, 0x19, 0x81, 0x19, 0x5F, 0x99, 0x04, 0x46, 0x6A, 0x39, 0xC9, 0x94,
    0x8F, 0xE3, 0x0B, 0xBF, 0xF2, 0x66, 0x0B, 0xE1, 0x71, 0x5A, 0x45, 0x89, 0x33, 0x4C, 0x74, 0xC7,
    // y_G
    0xBC, 0x37, 0x36, 0xA2, 0xF4, 0xF6, 0x77, 0x9C, 0x59, 0xBD, 0xCE, 0xE3, 0x6B, 0x69, 0x21, 0x53,
    0xD0, 0xA9, 0x87, 0x7C, 0xC6, 0x2A, 0x47, 0x40, 0x02, 0xDF, 0x32, 0xE5, 0x21, 0x39, 0xF0, 0xA0,
];

fn probe_key_supported<const PUB: usize, const PRIV: usize, R, Params, K>(
    params: Params,
) -> Result<bool, CryptoError>
where
    R: Random + ?Sized,
    K: PrivateKey<PUB, PRIV, R, Params>,
{
    let zero: &[u8; PUB] = ZERO_KEY_PROBE[..PUB]
        .try_into()
        .map_err(|_| CryptoError::Internal)?;
    match K::load_public(params, zero) {
        Ok(_) => Ok(true),
        Err(CryptoError::Unsupported) => Ok(false),
        Err(CryptoError::Internal) => Err(CryptoError::Internal),
    }
}

fn rsa_supported<C: Crypto>() -> Result<bool, CryptoError> {
    Ok(probe_key_supported::<256, 128, C, u32, C::Rsa2048>(65537)?
        || probe_key_supported::<384, 192, C, u32, C::Rsa3072>(65537)?
        || probe_key_supported::<512, 256, C, u32, C::Rsa4096>(65537)?
        || probe_key_supported::<128, 64, C, u32, C::Rsa1024>(65537)?)
}

fn ecdsa_supported<C: Crypto>() -> Result<bool, CryptoError> {
    if probe_key_supported::<64, 32, C, (), C::NistP256>(())?
        || probe_key_supported::<96, 48, C, (), C::NistP384>(())?
        || probe_key_supported::<132, 66, C, (), C::NistP521>(())?
        || probe_key_supported::<56, 28, C, (), C::NistP224>(())?
        || probe_key_supported::<48, 24, C, (), C::NistP192>(())?
        || probe_key_supported::<64, 32, C, (), C::BpP256R1>(())?
        || probe_key_supported::<96, 48, C, (), C::BpP384R1>(())?
        || probe_key_supported::<128, 64, C, (), C::BpP512R1>(())?
        || probe_key_supported::<64, 32, C, (), C::BNP256>(())?
        || probe_key_supported::<160, 80, C, (), C::BNP638>(())?
    {
        return Ok(true);
    }
    match C::SM2P256::load_public((), &SM2_P256_G) {
        Ok(Some(pk)) => match C::SM2P256::verify(&pk, &[0u8; 32], &[0u8; 32], &[0u8; 32]) {
            Ok(_) => Ok(true),
            Err(CryptoError::Unsupported) => Ok(false),
            Err(CryptoError::Internal) => Err(CryptoError::Internal),
        },
        Ok(None) | Err(CryptoError::Unsupported) => Ok(false),
        Err(CryptoError::Internal) => Err(CryptoError::Internal),
    }
}

fn sm2_supported<C: Crypto>() -> Result<bool, CryptoError> {
    match C::SM2P256::load_public((), &SM2_P256_G) {
        Ok(Some(pk)) => match C::SM2P256::sm2_verify(&pk, &[0u8; 32], &[0u8; 32], &[0u8; 32]) {
            Ok(_) => Ok(true),
            Err(CryptoError::Unsupported) => Ok(false),
            Err(CryptoError::Internal) => Err(CryptoError::Internal),
        },
        Ok(None) | Err(CryptoError::Unsupported) => Ok(false),
        Err(CryptoError::Internal) => Err(CryptoError::Internal),
    }
}

fn mldsa_supported<C: Crypto>() -> Result<bool, CryptoError> {
    Ok(probe_key_supported::<1312, 32, C, (), C::Mldsa44>(())?
        || probe_key_supported::<1952, 32, C, (), C::Mldsa65>(())?
        || probe_key_supported::<2592, 32, C, (), C::Mldsa87>(())?)
}

/// Validates backend support for `cmd.auth` (`TPMT_SIGNATURE`) at
/// parameter-unmarshaling time, including on trial sessions (Part 2 §9.37 &
/// §11.3.6, Part 3 §5.8.2): checks `sigAlg` (`TPM_RC_SCHEME + P5`) first, then
/// any embedded `TPMI_ALG_HASH` (`TPM_RC_HASH + P5`).
fn validate_signature_params<C: Crypto>(auth: TpmtSignature<'_>) -> Result<(), TpmRc> {
    let scheme_err = TpmRc::SCHEME.with(Position::parameter(5));
    let hash_err = TpmRc::HASH.with(Position::parameter(5));

    match auth {
        TpmtSignature::Ecdaa(_) | TpmtSignature::Ecschnorr(_) => return Err(scheme_err),
        TpmtSignature::Hmac(ha) => {
            let h = ha.hash_alg();
            match HmacContext::<C>::new(h, &[]) {
                Ok(_) => {
                    check_hash_supported::<C>(h).map_err(|e| e.map_unsupported(hash_err))?;
                }
                Err(CryptoError::Internal) => return Err(TpmRc::FAILURE),
                Err(CryptoError::Unsupported) => {
                    let mut any_hmac = false;
                    for &cand in TpmiAlgHash::ALL {
                        match HmacContext::<C>::new(cand, &[]) {
                            Ok(_) => {
                                any_hmac = true;
                                break;
                            }
                            Err(CryptoError::Unsupported) => {}
                            Err(CryptoError::Internal) => return Err(TpmRc::FAILURE),
                        }
                    }
                    return Err(if any_hmac { hash_err } else { scheme_err });
                }
            }
        }
        TpmtSignature::Rsassa(sig) | TpmtSignature::Rsapss(sig) => {
            if !rsa_supported::<C>().map_err(|_| TpmRc::FAILURE)? {
                return Err(scheme_err);
            }
            check_hash_supported::<C>(sig.hash).map_err(|e| e.map_unsupported(hash_err))?;
        }
        TpmtSignature::Ecdsa(sig) => {
            if !ecdsa_supported::<C>().map_err(|_| TpmRc::FAILURE)? {
                return Err(scheme_err);
            }
            check_hash_supported::<C>(sig.hash).map_err(|e| e.map_unsupported(hash_err))?;
        }
        TpmtSignature::Sm2(sig) => {
            if !sm2_supported::<C>().map_err(|_| TpmRc::FAILURE)? {
                return Err(scheme_err);
            }
            check_hash_supported::<C>(sig.hash).map_err(|e| e.map_unsupported(hash_err))?;
        }
        TpmtSignature::Eddsa(_) => {
            let ok = probe_key_supported::<32, 32, C, (), C::Ed25519>(())
                .map_err(|_| TpmRc::FAILURE)?
                || probe_key_supported::<57, 57, C, (), C::Ed448>(())
                    .map_err(|_| TpmRc::FAILURE)?;
            if !ok {
                return Err(scheme_err);
            }
        }
        TpmtSignature::HashEddsa(_) => {
            if !probe_key_supported::<32, 32, C, (), C::Ed25519>(()).map_err(|_| TpmRc::FAILURE)? {
                return Err(scheme_err);
            }
            check_hash_supported::<C>(TpmiAlgHash::Sha512)
                .map_err(|e| e.map_unsupported(scheme_err))?;
        }
        TpmtSignature::Mldsa(_) => {
            if !mldsa_supported::<C>().map_err(|_| TpmRc::FAILURE)? {
                return Err(scheme_err);
            }
        }
        TpmtSignature::HashMldsa(sig) => {
            if !mldsa_supported::<C>().map_err(|_| TpmRc::FAILURE)? {
                return Err(scheme_err);
            }
            check_hash_supported::<C>(sig.hash).map_err(|e| e.map_unsupported(hash_err))?;
        }
    }
    Ok(())
}

/// Validated asymmetric signing plan for `TPM2_PolicySigned`.
enum PolicySignedScheme {
    RsaRsassa(TpmiAlgHash),
    RsaRsapss(TpmiAlgHash),
    EccEcdsa(TpmiAlgHash),
    EccEddsa,
    EccHashEddsa,
    Mldsa,
    HashMldsa(TpmiAlgHash),
}

/// Validates that `obj` is an asymmetric signing key with an explicit non-null
/// signing scheme (#364) and returns its expected signature scheme.
fn validate_policy_signed_key<C: Crypto>(
    obj: &LoadedObject<C>,
) -> Result<PolicySignedScheme, TpmRc> {
    if obj.sequence.is_some()
        || !matches!(
            obj.key,
            ObjectKey::Rsa { .. }
                | ObjectKey::Ecc { .. }
                | ObjectKey::Mldsa { .. }
                | ObjectKey::HashMldsa { .. }
        )
    {
        return Err(TpmRc::KEY.with(Position::handle(1)));
    }
    let attrs = obj.object_attributes;
    if !attrs.contains(TpmaObject::SIGN_ENCRYPT)
        || attrs.intersects(TpmaObject::DECRYPT | TpmaObject::X509_SIGN)
    {
        return Err(TpmRc::ATTRIBUTES.with(Position::handle(1)));
    }

    let scheme = match &obj.key {
        ObjectKey::Rsa { parms, .. } => match parms.scheme {
            Some(TpmtRsaScheme::Rsassa(h)) => PolicySignedScheme::RsaRsassa(h),
            Some(TpmtRsaScheme::Rsapss(h)) => PolicySignedScheme::RsaRsapss(h),
            None | Some(_) => return Err(TpmRc::SCHEME.with(Position::handle(1))),
        },
        ObjectKey::Ecc { parms, .. } => match (parms.curve_id, parms.scheme) {
            (TpmEccCurve::Curve25519, Some(TpmtEccScheme::Eddsa))
            | (TpmEccCurve::Curve448, Some(TpmtEccScheme::Eddsa)) => PolicySignedScheme::EccEddsa,
            (TpmEccCurve::Curve25519, Some(TpmtEccScheme::HashEddsa)) => {
                PolicySignedScheme::EccHashEddsa
            }
            (TpmEccCurve::Curve25519 | TpmEccCurve::Curve448, _) => {
                return Err(TpmRc::SCHEME.with(Position::handle(1)));
            }
            (_, Some(TpmtEccScheme::Ecdsa(h))) => PolicySignedScheme::EccEcdsa(h),
            // Part 1 §45.2.2.1–§45.2.2.3 & Part 3 §23.3.1: SM2 is a message-signing
            // scheme requiring `Z_A` (with empty `ID_A`) over curve domain parameters
            // `(a, b, x_G, y_G)`; reject until curve constants and `TPM2_SignSequence*`
            // support are added rather than verifying `H(toBeSigned)` without `Z_A`.
            _ => return Err(TpmRc::SCHEME.with(Position::handle(1))),
        },
        ObjectKey::Mldsa { .. } => PolicySignedScheme::Mldsa,
        ObjectKey::HashMldsa { parms, .. } => PolicySignedScheme::HashMldsa(parms.hash_alg),
        _ => return Err(TpmRc::KEY.with(Position::handle(1))),
    };

    // Validate any hash algorithm configured on the key.
    let hash_alg = match scheme {
        PolicySignedScheme::RsaRsassa(h)
        | PolicySignedScheme::RsaRsapss(h)
        | PolicySignedScheme::EccEcdsa(h)
        | PolicySignedScheme::HashMldsa(h) => Some(h),
        PolicySignedScheme::EccHashEddsa => Some(TpmiAlgHash::Sha512),
        PolicySignedScheme::EccEddsa | PolicySignedScheme::Mldsa => None,
    };
    if let Some(h) = hash_alg {
        check_hash_supported::<C>(h)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::handle(1))))?;
    }

    Ok(scheme)
}

/// Verifies `signature` over `to_be_signed_parts` (`nonceTPM || expiration ||
/// cpHashA || policyRef`) using `obj` and its validated `scheme`.
fn verify_policy_signature<C: Crypto>(
    obj: &LoadedObject<C>,
    scheme: &PolicySignedScheme,
    to_be_signed_parts: &[&[u8]],
    signature: TpmtSignature<'_>,
) -> Result<(), TpmRc> {
    let scheme_err = || TpmRc::SCHEME.with(Position::parameter(5));
    let key_scheme_err = || TpmRc::SCHEME.with(Position::handle(1));

    let valid = match (&obj.key, scheme, signature) {
        (
            ObjectKey::Rsa { public, .. },
            PolicySignedScheme::RsaRsassa(key_hash),
            TpmtSignature::Rsassa(sig),
        )
        | (
            ObjectKey::Rsa { public, .. },
            PolicySignedScheme::RsaRsapss(key_hash),
            TpmtSignature::Rsapss(sig),
        ) => {
            if sig.hash != *key_hash {
                return Err(scheme_err());
            }
            let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
            let digest = hash::<C>(*key_hash, to_be_signed_parts, &mut digest_buf)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::handle(1))))?;
            public
                .verify(digest.digest(), signature)
                .map_err(|e| e.map_unsupported(key_scheme_err()))?
        }
        (
            ObjectKey::Ecc { public, .. },
            PolicySignedScheme::EccEcdsa(key_hash),
            TpmtSignature::Ecdsa(sig),
        ) => {
            if sig.hash != *key_hash {
                return Err(scheme_err());
            }
            let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
            let digest = hash::<C>(*key_hash, to_be_signed_parts, &mut digest_buf)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::handle(1))))?;
            public
                .verify(digest.digest(), signature)
                .map_err(|e| e.map_unsupported(key_scheme_err()))?
        }
        (ObjectKey::Ecc { public, .. }, PolicySignedScheme::EccEddsa, TpmtSignature::Eddsa(_)) => {
            public
                .verify_message(to_be_signed_parts, signature)
                .map_err(|e| e.map_unsupported(key_scheme_err()))?
        }
        (
            ObjectKey::Ecc { public, .. },
            PolicySignedScheme::EccHashEddsa,
            TpmtSignature::HashEddsa(_),
        ) => {
            let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
            let digest = hash::<C>(TpmiAlgHash::Sha512, to_be_signed_parts, &mut digest_buf)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::handle(1))))?;
            public
                .verify(digest.digest(), signature)
                .map_err(|e| e.map_unsupported(key_scheme_err()))?
        }
        (ObjectKey::Mldsa { public, .. }, PolicySignedScheme::Mldsa, TpmtSignature::Mldsa(_)) => {
            public
                .verify_message(&[], to_be_signed_parts, signature)
                .map_err(|e| e.map_unsupported(key_scheme_err()))?
        }
        (
            ObjectKey::HashMldsa { public, .. },
            PolicySignedScheme::HashMldsa(key_hash),
            TpmtSignature::HashMldsa(sig),
        ) => {
            if sig.hash != *key_hash {
                return Err(scheme_err());
            }
            let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
            let digest = hash::<C>(*key_hash, to_be_signed_parts, &mut digest_buf)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::handle(1))))?;
            public
                .verify(&[], digest.digest(), signature)
                .map_err(|e| e.map_unsupported(key_scheme_err()))?
        }
        _ => return Err(scheme_err()),
    };

    if !valid {
        return Err(TpmRc::POLICY_FAIL.to_rc());
    }
    Ok(())
}

/// Handles `TPM2_PolicySigned` (Part 3, Section 23.3).
pub(crate) fn policy_signed<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = PolicySigned::unmarshal_handles(&mut body)?;
    let [auth_object, policy_session] = raw_handles;

    // Handle load-status checks in wire order (Part 3 §5.4).
    engine.ensure_object_loaded(auth_object, Position::handle(1), false)?;
    let _ = engine.resolve_object(auth_object, Position::handle(1))?;
    let session = engine.resolve_policy_session(policy_session, Position::handle(2))?;
    let auth_hash = session.auth_hash();
    let is_trial = session.is_trial();

    let mut sessions = parse_sessions(
        TpmCc::PolicySigned,
        tag,
        &mut body,
        &raw_handles,
        0,
        &engine.state.sessions,
    )?;
    let mut decrypt_buf = Zeroizing::new([0u8; MAX_COMMAND_SIZE]);
    let body = engine.finish_command_sessions(&mut sessions, body, &mut decrypt_buf)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: PolicySigned<'_> = unmarshal_command(&handles, body)?;

    // Validate backend signature-scheme and hash support for `cmd.auth` at
    // parameter-unmarshaling time, including on trial sessions (Part 3 §5.8.2).
    validate_signature_params::<P::Crypto>(cmd.auth)?;

    let obj = engine
        .state
        .objects
        .get(auth_object)
        .ok_or(TpmRc::FAILURE)?;
    let key_hierarchy = obj.hierarchy;
    let mut name_buf = [0u8; Name::MAX_BYTES];
    let auth_name_len = obj.name.as_name().to_bytes(&mut name_buf).len();

    let mut auth_timeout = 0u64;
    if !is_trial {
        let session = engine.resolve_policy_session(policy_session, Position::handle(2))?;
        let policy = session.policy().ok_or(TpmRc::FAILURE)?;
        auth_timeout = compute_auth_timeout(
            engine.state.time_ms,
            policy.start_time,
            cmd.expiration,
            cmd.nonce_tpm.as_slice(),
        );
        engine.policy_parameter_checks(
            session,
            auth_timeout,
            cmd.cp_hash_a.as_slice(),
            cmd.nonce_tpm.as_slice(),
            (
                Position::parameter(1),
                Position::parameter(2),
                Position::parameter(4),
            ),
        )?;

        // Validate `authObject` is an asymmetric signing key with an explicit
        // non-null signing scheme (#364) after parameter checks succeed
        // (Part 3 §23.1 & §23.3.1).
        let obj = engine
            .state
            .objects
            .get(auth_object)
            .ok_or(TpmRc::FAILURE)?;
        let key_scheme = validate_policy_signed_key(obj)?;

        // toBeSigned = nonceTPM || expiration || cpHashA || policyRef
        let exp_bytes = cmd.expiration.to_be_bytes();
        let to_be_signed: [&[u8]; 4] = [
            cmd.nonce_tpm.as_slice(),
            &exp_bytes,
            cmd.cp_hash_a.as_slice(),
            cmd.policy_ref.as_slice(),
        ];
        verify_policy_signature(obj, &key_scheme, &to_be_signed, cmd.auth)?;
    }

    let auth_name_bytes = &name_buf[..auth_name_len];

    // Precompute ticket before mutating session state so unsupported hierarchies
    // (e.g. FW/SVN-limited) fail cleanly without partial state mutation.
    let mut ticket_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let timeout_bytes: [u8; AUTH_TIMEOUT_SIZE];
    let (timeout, policy_ticket) = if cmd.expiration < 0 && !is_trial {
        let expires_on_reset = cmd.nonce_tpm.as_slice().is_empty();
        let ticket_digest = engine.compute_auth_ticket(
            TpmSt::AUTH_SIGNED,
            key_hierarchy,
            Position::handle(1),
            cmd.cp_hash_a.as_slice(),
            cmd.policy_ref.as_slice(),
            auth_name_bytes,
            auth_timeout,
            expires_on_reset,
            &mut ticket_buf,
        )?;
        timeout_bytes = encode_auth_timeout(auth_timeout, expires_on_reset);
        (
            Tpm2bTimeout::new(&timeout_bytes).ok_or(TpmRc::FAILURE)?,
            TpmtTkAuth::Signed(key_hierarchy, ticket_digest),
        )
    } else {
        (
            Tpm2bTimeout::default(),
            TpmtTkAuth::Signed(Handle::RH_NULL, Tpm2bDigest::default()),
        )
    };

    // Two-step extend: H(H(old || CC_PolicySigned || authName) || policyRef).
    let session = engine.resolve_policy_session_mut(policy_session, Position::handle(2))?;
    let policy = session.policy_mut().ok_or(TpmRc::FAILURE)?;
    let new_digest = extend_policy_digest_two_step::<P::Crypto>(
        policy.digest.digest(),
        auth_hash,
        TpmCc::PolicySigned,
        auth_name_bytes,
        cmd.policy_ref.as_slice(),
    )?;
    policy.digest = new_digest;
    if !is_trial {
        if !cmd.cp_hash_a.as_slice().is_empty() {
            policy.cp_hash =
                Some(TpmtHaBuf::new(auth_hash, cmd.cp_hash_a.as_slice()).ok_or(TpmRc::FAILURE)?);
        }
        if auth_timeout != 0 && (policy.timeout == 0 || policy.timeout > auth_timeout) {
            policy.timeout = auth_timeout;
        }
    }

    marshal_response_with_sessions(
        engine,
        &responses::PolicySigned {
            timeout,
            policy_ticket,
        },
        &sessions,
        rsp_body,
    )
}
