//! Handler for `TPM2_PolicySigned` (`0x00000160`).
//!
//! Per #364, `TPM2_PolicySigned` is restricted to asymmetric signing keys with
//! an explicit non-null signing scheme (no `KEYEDHASH`/`SYMCIPHER`/`MLKEM`, no
//! dual-use `sign | decrypt`, no `x509sign`, and no wildcard `TPM_ALG_NULL`
//! asymmetric schemes).

use tpm2::commands::{PolicySigned, responses};
use tpm2::crypto::{Crypto, check_hash_supported, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Locality, Name, Tpm2bDigest, Tpm2bNonce, Tpm2bTimeout, TpmCc, TpmEccCurve, TpmSt,
    TpmaObject, TpmiAlgHash, TpmiStCommandTag, TpmtEccScheme, TpmtHaBuf, TpmtRsaScheme,
    TpmtSignature, TpmtTkAuth, Unmarshal, UnmarshalCommand,
};

use crate::Engine;
use crate::attest::unmarshal_and_validate_signature;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::object::{LoadedObject, ObjectKey};
use crate::platform::Platform;
use crate::policy::{
    AUTH_TIMEOUT_SIZE, compute_auth_timeout, encode_auth_timeout, extend_policy_digest_two_step,
};
use crate::session::{marshal_response_with_sessions, parse_sessions};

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

    let sessions = parse_sessions(tag, &mut body, 0, &engine.state.sessions)?;

    // Unmarshal and validate command parameters in strict wire order
    // (P1: `nonceTPM`, P2: `cpHashA`, P3: `policyRef`, P4: `expiration`,
    // P5: `auth`, Part 2 §9.37 & §11.3.6, Part 3 §5.8.2), including on trial
    // sessions.
    let nonce_tpm = Tpm2bNonce::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(1)))?;
    let cp_hash_a =
        Tpm2bDigest::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(2)))?;
    let policy_ref =
        Tpm2bNonce::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(3)))?;
    let expiration = i32::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(4)))?;
    let auth = unmarshal_and_validate_signature::<P::Crypto>(&mut body, Position::parameter(5))?;
    if !body.is_empty() {
        return Err(TpmRc::SIZE.to_rc());
    }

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
            expiration,
            nonce_tpm.as_slice(),
        );
        engine.policy_parameter_checks(
            session,
            auth_timeout,
            cp_hash_a.as_slice(),
            nonce_tpm.as_slice(),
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
        let exp_bytes = expiration.to_be_bytes();
        let to_be_signed: [&[u8]; 4] = [
            nonce_tpm.as_slice(),
            &exp_bytes,
            cp_hash_a.as_slice(),
            policy_ref.as_slice(),
        ];
        verify_policy_signature(obj, &key_scheme, &to_be_signed, auth)?;
    }

    let auth_name_bytes = &name_buf[..auth_name_len];

    // Precompute ticket before mutating session state so unsupported hierarchies
    // (e.g. FW/SVN-limited) fail cleanly without partial state mutation.
    let mut ticket_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let timeout_bytes: [u8; AUTH_TIMEOUT_SIZE];
    let (timeout, policy_ticket) = if expiration < 0 && !is_trial {
        let expires_on_reset = nonce_tpm.as_slice().is_empty();
        let ticket_digest = engine.compute_auth_ticket(
            TpmSt::AUTH_SIGNED,
            key_hierarchy,
            Position::handle(1),
            cp_hash_a.as_slice(),
            policy_ref.as_slice(),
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
        policy_ref.as_slice(),
    )?;
    policy.digest = new_digest;
    if !is_trial {
        if !cp_hash_a.as_slice().is_empty() {
            policy.cp_hash =
                Some(TpmtHaBuf::new(auth_hash, cp_hash_a.as_slice()).ok_or(TpmRc::FAILURE)?);
        }
        if auth_timeout != 0 && (policy.timeout == 0 || policy.timeout > auth_timeout) {
            policy.timeout = auth_timeout;
        }
    }

    marshal_response_with_sessions(
        &responses::PolicySigned {
            timeout,
            policy_ticket,
        },
        &sessions,
        rsp_body,
    )
}
