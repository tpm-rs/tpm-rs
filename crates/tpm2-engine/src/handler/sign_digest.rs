//! Digest signing and verification handlers (`TPM2_SignDigest` and
//! `TPM2_VerifyDigestSignature`, TPM 2.0 v185).

use tpm2::commands::{SignDigest, VerifyDigestSignature, responses};
use tpm2::crypto::{Crypto, MAX_SIGNATURE_BYTES, SignatureBuffer, check_hash_supported, hmac};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Alg, Handle, Locality, Name, NameBuf, Ticket, Tpm2bDigest, TpmEccCurve, TpmSt, TpmaObject,
    TpmiAlgHash, TpmiMldsaParms, TpmiStCommandTag, TpmtEccScheme, TpmtRsaScheme, TpmtSigScheme,
    TpmtSignature, TpmtTkHashcheck, TpmtTkVerified, UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::{MAX_COMMAND_SIZE, MAX_RESPONSE_BODY};
use crate::handler::crypto_ops::authorize_object_user;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::object::ObjectKey;
use crate::platform::Platform;
use crate::session::{marshal_response_with_sessions, parse_sessions};

/// Validated digest-signing operation to perform after handle, authorization,
/// parameter, and ticket checks succeed.
enum SignPlan {
    Mldsa,
    HashMldsa(TpmiAlgHash),
    Rsa(TpmtSigScheme),
    Ecc(TpmtSigScheme),
}

/// Returns `true` if `validation` is a NULL `TPMT_TK_HASHCHECK` ticket
/// (`hierarchy == TPM_RH_NULL` and empty `digest`, Part 2 §10.6.2).
fn is_null_hashcheck(validation: &TpmtTkHashcheck<'_>) -> bool {
    validation.hierarchy() == Handle::RH_NULL && validation.digest().as_slice().is_empty()
}

/// Attaches `pos` to unpositioned `TPM_RC_FW_LIMITED` / `TPM_RC_SVN_LIMITED`
/// errors returned by [`Engine::resolve_hierarchy_proof`].
fn position_limited_hierarchy(rc: TpmRc, pos: Position) -> TpmRc {
    if rc == TpmRc::FW_LIMITED.to_rc() {
        TpmRc::FW_LIMITED.with(pos)
    } else if rc == TpmRc::SVN_LIMITED.to_rc() {
        TpmRc::SVN_LIMITED.with(pos)
    } else {
        rc
    }
}

/// Returns the embedded `TPMI_ALG_HASH` carried by `sig`, if any
/// (Part 2 §11.3.5–§11.3.6).
fn signature_hash_alg(sig: TpmtSignature<'_>) -> Option<TpmiAlgHash> {
    match sig {
        TpmtSignature::Hmac(ha) => Some(ha.hash_alg()),
        TpmtSignature::Rsassa(s) | TpmtSignature::Rsapss(s) => Some(s.hash),
        TpmtSignature::Ecdsa(s)
        | TpmtSignature::Ecdaa(s)
        | TpmtSignature::Sm2(s)
        | TpmtSignature::Ecschnorr(s) => Some(s.hash),
        TpmtSignature::HashMldsa(s) => Some(s.hash),
        TpmtSignature::Eddsa(_) | TpmtSignature::HashEddsa(_) | TpmtSignature::Mldsa(_) => None,
    }
}

/// Validates a `TPMT_TK_HASHCHECK` ticket over `(hash_alg, digest)` in constant
/// time (`TicketComputeHashCheck`).
///
/// Includes `hash_alg` between `TPM_ST_HASHCHECK` and `digest` to enforce
/// Part 3 §20.5's requirement that the digest's hash algorithm match the key's
/// signing scheme (`TPM_RC_TICKET`), matching the TPM 2.0 reference
/// implementation (`TicketComputeHashCheck`, Part 2 §10.6.7 omits `hashAlg`
/// from the formula).
fn verify_hashcheck_ticket<P: Platform>(
    engine: &Engine<'_, P>,
    validation: &TpmtTkHashcheck<'_>,
    hash_alg: TpmiAlgHash,
    digest: &[u8],
) -> Result<(), TpmRc> {
    if validation.digest().as_slice().is_empty() {
        return Err(TpmRc::TICKET.with(Position::parameter(3)));
    }
    let proof = engine
        .resolve_hierarchy_proof(validation.hierarchy())
        .map_err(|rc| position_limited_hierarchy(rc, Position::parameter(3)))?;
    // Part 1 §11.5 ("Hierarchy Proofs"): a ticket cannot be used when its
    // associated hierarchy is disabled. Checked after `resolve_hierarchy_proof`
    // so unsupported FW/SVN-limited hierarchies fail consistently with
    // `FW_LIMITED`/`SVN_LIMITED` even when the base hierarchy is disabled.
    if !engine.state.is_hierarchy_enabled(validation.hierarchy()) {
        return Err(TpmRc::TICKET.with(Position::parameter(3)));
    }
    let tag_bytes = TpmSt::HASHCHECK.id().to_be_bytes();
    let alg_bytes = Alg::from(hash_alg).id().to_be_bytes();
    let mut hmac_buf = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
    let expected = hmac::<P::Crypto>(
        P::CONTEXT_INTEGRITY_HASH_ALG,
        proof,
        &[&tag_bytes, &alg_bytes, digest],
        &mut *hmac_buf,
    )
    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;

    if !P::Crypto::ct_eq(validation.digest().as_slice(), expected.digest()) {
        return Err(TpmRc::TICKET.with(Position::parameter(3)));
    }
    Ok(())
}

/// Computes the HMAC digest for a `TPM_ST_DIGEST_VERIFIED` ticket (Part 2
/// §10.6.5): `HMAC(proof, TPM_ST_DIGEST_VERIFIED || digest || keyName || hashAlg)`.
fn compute_digest_verified_ticket<'a, P: Platform>(
    engine: &Engine<'_, P>,
    hierarchy: Handle,
    hash_alg: TpmiAlgHash,
    digest: &[u8],
    key_name: &[u8],
    out_buf: &'a mut [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
) -> Result<Tpm2bDigest<'a>, TpmRc> {
    let proof = engine
        .resolve_hierarchy_proof(hierarchy)
        .map_err(|rc| position_limited_hierarchy(rc, Position::handle(1)))?;
    let tag_bytes = TpmSt::DIGEST_VERIFIED.id().to_be_bytes();
    let alg_bytes = Alg::from(hash_alg).id().to_be_bytes();
    let mac = hmac::<P::Crypto>(
        P::CONTEXT_INTEGRITY_HASH_ALG,
        proof,
        &[&tag_bytes, digest, key_name, &alg_bytes],
        out_buf,
    )
    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    Tpm2bDigest::new(mac.digest()).ok_or(TpmRc::FAILURE)
}

/// Builds a `TPM_ST_DIGEST_VERIFIED` ticket for `hierarchy`, or a NULL
/// `TPM_ST_VERIFIED` ticket when `hierarchy == Handle::RH_NULL`.
///
/// Firmware- and SVN-limited NULL hierarchies (`TPM_RH_FW_NULL`,
/// `TPM_RH_SVN_NULL_BASE + svn`) are distinct hierarchies with derived proofs
/// (Part 1 §41.6, Table 43) and must not normalize to `TPM_RH_NULL`; they
/// route through [`compute_digest_verified_ticket`] and fail closed with
/// `TPM_RC_FW_LIMITED + H1` / `TPM_RC_SVN_LIMITED + H1`.
fn build_verified_ticket<'a, P: Platform>(
    engine: &Engine<'_, P>,
    hierarchy: Handle,
    key_name: &NameBuf,
    hash_alg: TpmiAlgHash,
    digest: &[u8],
    ticket_buf: &'a mut [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
) -> Result<TpmtTkVerified<'a>, TpmRc> {
    if hierarchy == Handle::RH_NULL {
        Ok(TpmtTkVerified::Verified(
            Handle::RH_NULL,
            Tpm2bDigest::default(),
        ))
    } else {
        let mut name_buf = [0u8; Name::MAX_BYTES];
        let name_bytes = key_name.as_name().to_bytes(&mut name_buf);
        let ticket_digest = compute_digest_verified_ticket(
            engine, hierarchy, hash_alg, digest, name_bytes, ticket_buf,
        )?;
        Ok(TpmtTkVerified::DigestVerified(
            hierarchy,
            hash_alg,
            ticket_digest,
        ))
    }
}

/// Handles `TPM2_SignDigest` (Part 3, Section 20.7, v185).
///
/// Implements v185 digest signing for pure ML-DSA (`allowExternalMu`),
/// HashML-DSA (with optional `context`), RSA (`RSASSA` / `RSAPSS`), and ECC
/// (`ECDSA`, `SM2`, and Curve25519 `Hash-EdDSA`).
pub(crate) fn sign_digest<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = SignDigest::unmarshal_handles(&mut body)?;
    let handle = raw_handles[0];
    engine.ensure_object_loaded(handle, Position::handle(1), false)?;
    let obj = engine.resolve_object(handle, Position::handle(1))?;

    let mut sessions = parse_sessions(
        tpm2::TpmCc::SignDigest,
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
    let cmd: SignDigest<'_> = unmarshal_command(&handles, body)?;

    // `IsSigningObject()`: must have `sign` set, not be a sequence, and not be
    // `SYMCIPHER` or `MLKEM`.
    if obj.sequence.is_some()
        || !obj.object_attributes.contains(TpmaObject::SIGN_ENCRYPT)
        || matches!(obj.key, ObjectKey::Sym { .. } | ObjectKey::Mlkem { .. })
    {
        return Err(TpmRc::KEY.with(Position::handle(1)));
    }
    // Prohibit dual-use (`sign | decrypt`) and `x509sign` keys.
    if obj
        .object_attributes
        .intersects(TpmaObject::DECRYPT | TpmaObject::X509_SIGN)
    {
        return Err(TpmRc::ATTRIBUTES.with(Position::handle(1)));
    }

    let restricted = obj.object_attributes.contains(TpmaObject::RESTRICTED);
    let digest = cmd.digest.as_slice();

    let plan = match &obj.key {
        ObjectKey::Mldsa { parms, .. } => {
            // Part 3 §20.7: unrestricted ML-DSA keys require `allowExternalMu`;
            // restricted pure ML-DSA keys cannot be used with `TPM2_SignDigest`.
            if !parms.allow_external_mu || restricted {
                return Err(TpmRc::ATTRIBUTES.with(Position::handle(1)));
            }
            if !cmd.context.as_slice().is_empty() {
                return Err(TpmRc::VALUE.with(Position::parameter(1)));
            }
            // Part 2 §10.6.2 / Part 3 §20.5 / §20.7: any non-NULL validation
            // ticket is checked even for unrestricted keys, and no
            // `TPMT_TK_HASHCHECK` can be produced for ML-DSA external `mu`.
            // Checked before `digest` length to match the ECC arm.
            if !is_null_hashcheck(&cmd.validation) {
                return Err(TpmRc::TICKET.with(Position::parameter(3)));
            }
            if digest.len() != TpmiMldsaParms::MU_BYTES {
                return Err(TpmRc::SIZE.with(Position::parameter(2)));
            }
            SignPlan::Mldsa
        }
        ObjectKey::HashMldsa { parms, .. } => {
            let hash_alg = parms.hash_alg;
            check_hash_supported::<P::Crypto>(hash_alg)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::handle(1))))?;
            if !is_null_hashcheck(&cmd.validation) || restricted {
                verify_hashcheck_ticket(engine, &cmd.validation, hash_alg, digest)?;
            }
            if digest.len() != hash_alg.digest_size() {
                return Err(TpmRc::SIZE.with(Position::parameter(2)));
            }
            SignPlan::HashMldsa(hash_alg)
        }
        ObjectKey::Rsa { parms, .. } => {
            let (sig_scheme, hash_alg) = match parms.scheme {
                Some(TpmtRsaScheme::Rsassa(h)) => (TpmtSigScheme::Rsassa(h), h),
                Some(TpmtRsaScheme::Rsapss(h)) => (TpmtSigScheme::Rsapss(h), h),
                _ => return Err(TpmRc::SCHEME.with(Position::handle(1))),
            };
            check_hash_supported::<P::Crypto>(hash_alg)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::handle(1))))?;
            if !cmd.context.as_slice().is_empty() {
                return Err(TpmRc::VALUE.with(Position::parameter(1)));
            }
            if !is_null_hashcheck(&cmd.validation) || restricted {
                verify_hashcheck_ticket(engine, &cmd.validation, hash_alg, digest)?;
            }
            if digest.len() != hash_alg.digest_size() {
                return Err(TpmRc::SIZE.with(Position::parameter(2)));
            }
            SignPlan::Rsa(sig_scheme)
        }
        ObjectKey::Ecc { parms, .. } => {
            let (sig_scheme, hash_alg) = match parms.scheme {
                Some(TpmtEccScheme::Ecdsa(h)) => (TpmtSigScheme::Ecdsa(h), h),
                Some(TpmtEccScheme::Sm2(h)) => (TpmtSigScheme::Sm2(h), h),
                Some(TpmtEccScheme::HashEddsa) => {
                    // Part 1 §44.3.2: Curve25519 Hash-EdDSA uses 64-byte SHA-512;
                    // Curve448 Hash-EdDSA uses SHAKE256-512 which has no
                    // `TPM_ALG_ID` in v185 (matching `attest.rs`).
                    if parms.curve_id != TpmEccCurve::Curve25519 {
                        return Err(TpmRc::SCHEME.with(Position::handle(1)));
                    }
                    (TpmtSigScheme::HashEddsa, TpmiAlgHash::Sha512)
                }
                _ => return Err(TpmRc::SCHEME.with(Position::handle(1))),
            };
            check_hash_supported::<P::Crypto>(hash_alg)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::handle(1))))?;
            if !cmd.context.as_slice().is_empty() {
                return Err(TpmRc::VALUE.with(Position::parameter(1)));
            }
            if !is_null_hashcheck(&cmd.validation) || restricted {
                verify_hashcheck_ticket(engine, &cmd.validation, hash_alg, digest)?;
            }
            if digest.len() != hash_alg.digest_size() {
                return Err(TpmRc::SIZE.with(Position::parameter(2)));
            }
            SignPlan::Ecc(sig_scheme)
        }
        _ => return Err(TpmRc::SCHEME.with(Position::handle(1))),
    };

    let state = &mut *engine.state;
    let obj = state.objects.get(handle).ok_or(TpmRc::FAILURE)?;
    let mut sig_buf: SignatureBuffer = [0u8; MAX_SIGNATURE_BYTES];

    let signature = match (&obj.key, plan) {
        (ObjectKey::Mldsa { private, .. }, SignPlan::Mldsa) => {
            let private = private.as_ref().ok_or(TpmRc::AUTH_UNAVAILABLE)?;
            // Errata v1 calls for `TPM_RC_NO_RESULT` if ML-DSA rejection
            // sampling exceeds its iteration limit; `CryptoError` does not
            // currently carry a distinct variant for that case.
            private
                .sign_mu(&mut state.rng, digest, &mut sig_buf)
                .map_err(|e| e.map_unsupported(TpmRc::EXT_MU.with(Position::parameter(2))))?
        }
        (ObjectKey::HashMldsa { private, .. }, SignPlan::HashMldsa(hash_alg)) => {
            let private = private.as_ref().ok_or(TpmRc::AUTH_UNAVAILABLE)?;
            private
                .sign_prehash(
                    &mut state.rng,
                    hash_alg,
                    cmd.context.as_slice(),
                    digest,
                    &mut sig_buf,
                )
                .map_err(|e| e.map_unsupported(TpmRc::SCHEME.with(Position::handle(1))))?
        }
        (ObjectKey::Rsa { private, .. }, SignPlan::Rsa(sig_scheme)) => {
            let private = private.as_ref().ok_or(TpmRc::AUTH_UNAVAILABLE)?;
            private
                .sign(&mut state.rng, sig_scheme, digest, &mut sig_buf)
                .map_err(|e| e.map_unsupported(TpmRc::SCHEME.with(Position::handle(1))))?
        }
        (ObjectKey::Ecc { private, .. }, SignPlan::Ecc(sig_scheme)) => {
            let private = private.as_ref().ok_or(TpmRc::AUTH_UNAVAILABLE)?;
            private
                .sign(&mut state.rng, sig_scheme, digest, &mut sig_buf)
                .map_err(|e| e.map_unsupported(TpmRc::SCHEME.with(Position::handle(1))))?
        }
        _ => return Err(TpmRc::FAILURE),
    };

    marshal_response_with_sessions(
        engine,
        &responses::SignDigest { signature },
        &sessions,
        rsp_body,
    )
}

/// Handles `TPM2_VerifyDigestSignature` (Part 3, Section 20.4, v185).
///
/// Implements v185 digest signature verification for pure ML-DSA
/// (`allowExternalMu`, returning a NULL `TPM_ST_VERIFIED` ticket per v185
/// errata), HashML-DSA (with optional `context`, returning a NULL
/// `TPM_ST_VERIFIED` ticket when `context` is non-empty), RSA (`RSASSA` /
/// `RSAPSS`), and ECC (`ECDSA`, `SM2`, and Curve25519 `Hash-EdDSA`), returning
/// an HMAC-signed `TPM_ST_DIGEST_VERIFIED` ticket unless in `TPM_RH_NULL`
/// (which returns a NULL `TPM_ST_VERIFIED` ticket).
pub(crate) fn verify_digest_signature<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = VerifyDigestSignature::unmarshal_handles(&mut body)?;
    engine.ensure_object_loaded(raw_handles[0], Position::handle(1), false)?;
    let obj = engine.resolve_object(raw_handles[0], Position::handle(1))?;
    let mut sessions = parse_sessions(
        tpm2::TpmCc::VerifyDigestSignature,
        tag,
        &mut body,
        &raw_handles,
        0,
        &engine.state.sessions,
    )?;
    let mut decrypt_buf = Zeroizing::new([0u8; MAX_COMMAND_SIZE]);
    let body = engine.finish_command_sessions(&mut sessions, body, &mut decrypt_buf)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: VerifyDigestSignature<'_> = unmarshal_command(&handles, body)?;
    // Part 2 §9.31, §11.3.6 / Part 3 §5.8.2: validate that any `TPMI_ALG_HASH`
    // embedded in `cmd.signature` (Parameter 3) is supported by `P::Crypto::Hash`
    // during parameter unmarshaling, before command actions.
    if let Some(sig_hash) = signature_hash_alg(cmd.signature) {
        check_hash_supported::<P::Crypto>(sig_hash)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(3))))?;
    }

    if obj.sequence.is_some() || !obj.object_attributes.contains(TpmaObject::SIGN_ENCRYPT) {
        return Err(TpmRc::ATTRIBUTES.with(Position::handle(1)));
    }
    if matches!(obj.key, ObjectKey::Sym { .. } | ObjectKey::Mlkem { .. }) {
        return Err(TpmRc::KEY.with(Position::handle(1)));
    }
    // #364: prohibit dual-use (`sign | decrypt`) and deprecated `x509sign` keys.
    if obj
        .object_attributes
        .intersects(TpmaObject::DECRYPT | TpmaObject::X509_SIGN)
    {
        return Err(TpmRc::ATTRIBUTES.with(Position::handle(1)));
    }

    let digest = cmd.digest.as_slice();
    let mut ticket_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];

    let validation = match &obj.key {
        ObjectKey::Mldsa { parms, public, .. } => {
            // Part 3 §20.1 / §20.4: `allowExternalMu` must be SET (which
            // implies `restricted` is CLEAR).
            if !parms.allow_external_mu || obj.object_attributes.contains(TpmaObject::RESTRICTED) {
                return Err(TpmRc::ATTRIBUTES.with(Position::handle(1)));
            }
            if !cmd.context.as_slice().is_empty() {
                return Err(TpmRc::VALUE.with(Position::parameter(1)));
            }
            if digest.len() != TpmiMldsaParms::MU_BYTES {
                return Err(TpmRc::SIZE.with(Position::parameter(2)));
            }
            if !matches!(cmd.signature, TpmtSignature::Mldsa(_)) {
                return Err(TpmRc::SCHEME.with(Position::parameter(3)));
            }
            let valid = public
                .verify(&[], digest, cmd.signature)
                .map_err(|e| e.map_unsupported(TpmRc::EXT_MU.with(Position::parameter(2))))?;
            if !valid {
                return Err(TpmRc::SIGNATURE.with(Position::parameter(3)));
            }

            // Per TPM 2.0 v185 Errata v1 §2.5 ("Ticket produced by
            // TPM2_VerifyDigestSignature() for ML-DSA") and Part 2 §10.6.5,
            // external-mu verification returns a NULL `TPM_ST_VERIFIED` ticket.
            TpmtTkVerified::Verified(Handle::RH_NULL, Tpm2bDigest::default())
        }
        ObjectKey::HashMldsa { parms, public, .. } => {
            let hash_alg = parms.hash_alg;
            check_hash_supported::<P::Crypto>(hash_alg)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::handle(1))))?;
            if digest.len() != hash_alg.digest_size() {
                return Err(TpmRc::SIZE.with(Position::parameter(2)));
            }
            match cmd.signature {
                TpmtSignature::HashMldsa(sig) if sig.hash == hash_alg => {}
                _ => return Err(TpmRc::SCHEME.with(Position::parameter(3))),
            }
            let valid = public
                .verify(cmd.context.as_slice(), digest, cmd.signature)
                .map_err(|e| e.map_unsupported(TpmRc::SCHEME.with(Position::handle(1))))?;
            if !valid {
                return Err(TpmRc::SIGNATURE.with(Position::parameter(3)));
            }
            if cmd.context.as_slice().is_empty() {
                build_verified_ticket(
                    engine,
                    obj.hierarchy,
                    &obj.name,
                    hash_alg,
                    digest,
                    &mut ticket_buf,
                )?
            } else {
                // Part 2 §10.6.4–§10.6.5 omits `context` from
                // `TPM_ST_DIGEST_VERIFIED`, and Part 3 §23.16.1 requires
                // zero-length `context` for `TPM2_PolicyAuthorize()`. Following
                // Errata v1 §2.5, return a NULL `TPM_ST_VERIFIED` ticket so
                // non-empty-context signatures cannot bypass FIPS 204 §5.4
                // context domain separation.
                TpmtTkVerified::Verified(Handle::RH_NULL, Tpm2bDigest::default())
            }
        }
        ObjectKey::Rsa { parms, public, .. } => {
            let hash_alg = match parms.scheme {
                Some(TpmtRsaScheme::Rsassa(h) | TpmtRsaScheme::Rsapss(h)) => h,
                _ => return Err(TpmRc::SCHEME.with(Position::handle(1))),
            };
            check_hash_supported::<P::Crypto>(hash_alg)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::handle(1))))?;
            if !cmd.context.as_slice().is_empty() {
                return Err(TpmRc::VALUE.with(Position::parameter(1)));
            }
            if digest.len() != hash_alg.digest_size() {
                return Err(TpmRc::SIZE.with(Position::parameter(2)));
            }
            let sig_matches = matches!(
                (parms.scheme, cmd.signature),
                (Some(TpmtRsaScheme::Rsassa(h)), TpmtSignature::Rsassa(sig))
                    | (Some(TpmtRsaScheme::Rsapss(h)), TpmtSignature::Rsapss(sig))
                    if sig.hash == h
            );
            if !sig_matches {
                return Err(TpmRc::SCHEME.with(Position::parameter(3)));
            }
            let valid = public
                .verify(digest, cmd.signature)
                .map_err(|e| e.map_unsupported(TpmRc::SCHEME.with(Position::handle(1))))?;
            if !valid {
                return Err(TpmRc::SIGNATURE.with(Position::parameter(3)));
            }
            build_verified_ticket(
                engine,
                obj.hierarchy,
                &obj.name,
                hash_alg,
                digest,
                &mut ticket_buf,
            )?
        }
        ObjectKey::Ecc { parms, public, .. } => {
            let hash_alg = match parms.scheme {
                Some(TpmtEccScheme::Ecdsa(h) | TpmtEccScheme::Sm2(h)) => h,
                Some(TpmtEccScheme::HashEddsa) => {
                    if parms.curve_id != TpmEccCurve::Curve25519 {
                        return Err(TpmRc::SCHEME.with(Position::handle(1)));
                    }
                    TpmiAlgHash::Sha512
                }
                _ => return Err(TpmRc::SCHEME.with(Position::handle(1))),
            };
            check_hash_supported::<P::Crypto>(hash_alg)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::handle(1))))?;
            if !cmd.context.as_slice().is_empty() {
                return Err(TpmRc::VALUE.with(Position::parameter(1)));
            }
            if digest.len() != hash_alg.digest_size() {
                return Err(TpmRc::SIZE.with(Position::parameter(2)));
            }
            let sig_matches = matches!(
                (parms.scheme, cmd.signature),
                (Some(TpmtEccScheme::Ecdsa(h)), TpmtSignature::Ecdsa(sig))
                    | (Some(TpmtEccScheme::Sm2(h)), TpmtSignature::Sm2(sig))
                    if sig.hash == h
            ) || matches!(
                (parms.scheme, cmd.signature),
                (Some(TpmtEccScheme::HashEddsa), TpmtSignature::HashEddsa(_))
            );
            if !sig_matches {
                return Err(TpmRc::SCHEME.with(Position::parameter(3)));
            }
            let valid = public
                .verify(digest, cmd.signature)
                .map_err(|e| e.map_unsupported(TpmRc::SCHEME.with(Position::handle(1))))?;
            if !valid {
                return Err(TpmRc::SIGNATURE.with(Position::parameter(3)));
            }
            build_verified_ticket(
                engine,
                obj.hierarchy,
                &obj.name,
                hash_alg,
                digest,
                &mut ticket_buf,
            )?
        }
        _ => return Err(TpmRc::SCHEME.with(Position::handle(1))),
    };

    marshal_response_with_sessions(
        engine,
        &responses::VerifyDigestSignature { validation },
        &sessions,
        rsp_body,
    )
}
