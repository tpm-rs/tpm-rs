//! Shared attestation, credential protection, PCR digest, and ticket helpers.
//!
//! Ported from the `exp` branch and adapted to `tpm2::crypto` and the
//! allocation-free `tpm2-engine` architecture.

use core::ffi::CStr;

use tpm2::crypto::backend::{EccCurve, PrivateKey, Random};
use tpm2::crypto::{
    Crypto, CryptoError, EccCoordBuffer, EccPrivateKey, EccPublicKey, HashContext, HmacContext,
    MlkemPubKeyBuffer, MlkemSharedSecretBuffer, Rng, RsaEncryptScheme, RsaModulusBuffer,
    SignatureBuffer, check_hash_supported, hash, hmac, kdfa, kdfe,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Alg, Handle, Marshal, Name, Tpm2bData, Tpm2bEncryptedSecret, Tpm2bKemCiphertext, TpmEccCurve,
    TpmGenerated, TpmaObject, TpmiAlgHash, TpmiMlkemParms, TpmiRsaKeyBits, TpmlPcrSelection,
    TpmsAttest, TpmsEccParms, TpmsEccPoint, TpmsPcrSelect, TpmsPcrSelection, TpmtEccScheme,
    TpmtKeyedHashScheme, TpmtRsaScheme, TpmtSigScheme, TpmtSignature, Unmarshal,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::object::{LoadedObject, ObjectKey};
use crate::pcr::PcrState;
use crate::platform::Platform;
use crate::state::PROOF_SIZE;

/// Returns the hash algorithm of the digest an attestation command computes
/// (the PCR digest of `TPM2_Quote`, C `AttestHashAlg()`): the hash of the
/// selected `scheme` or, for a scheme without one, the pre-hash algorithm
/// (`HashML-DSA` `hashAlg`, or `SHA-512` for `Curve25519` `HashEdDSA`), or the
/// signing key's `nameAlg` (v185 errata).
pub(crate) const fn attest_hash_alg<C: Crypto>(
    signer: Option<&LoadedObject<C>>,
    scheme: Option<TpmtSigScheme>,
) -> Option<TpmiAlgHash> {
    if let Some(s) = scheme
        && let Some(hash) = s.hash_alg()
    {
        return Some(hash);
    }
    let Some(signer) = signer else {
        return None;
    };
    match (&signer.key, scheme) {
        (ObjectKey::HashMldsa { parms, .. }, _) => Some(parms.hash_alg),
        (ObjectKey::Ecc { parms, .. }, Some(TpmtSigScheme::HashEddsa))
        | (
            ObjectKey::Ecc {
                parms:
                    parms @ TpmsEccParms {
                        scheme: Some(TpmtEccScheme::HashEddsa),
                        ..
                    },
                ..
            },
            None,
        ) => match parms.curve_id {
            TpmEccCurve::Curve25519 => Some(TpmiAlgHash::Sha512),
            _ => None,
        },
        _ => Some(signer.name_alg),
    }
}

/// Zero-filled probe buffer large enough for any key type's public key
/// (`ML-DSA-87` = 2592 bytes). Used to distinguish `PrivateKey::load_public`
/// returning `Err(CryptoError::Unsupported)` (disabled backend type `!`) from
/// `Ok(_)` (supported backend type).
static ZERO_KEY_PROBE: [u8; 2592] = [0u8; 2592];

/// Standard SM2P256 generator point `G = (Gx, Gy)` (GB/T 32918.5), used to
/// probe whether `SM2P256` supports `ECDSA` or `SM2` verification.
const SM2_P256_G: [u8; 64] = [
    0x32, 0xC4, 0xAE, 0x2C, 0x1F, 0x19, 0x81, 0x19, 0x5F, 0x99, 0x04, 0x46, 0x6A, 0x39, 0xC9, 0x94,
    0x8F, 0xE3, 0x0B, 0xBF, 0xF2, 0x66, 0x0B, 0xE1, 0x71, 0x5A, 0x45, 0x89, 0x33, 0x4C, 0x74, 0xC7,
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

fn any_hmac_supported<C: Crypto>() -> Result<bool, TpmRc> {
    for &cand in TpmiAlgHash::ALL {
        match HmacContext::<C>::new(cand, &[]) {
            Ok(_) => return Ok(true),
            Err(CryptoError::Unsupported) => {}
            Err(CryptoError::Internal) => return Err(TpmRc::FAILURE),
        }
    }
    Ok(false)
}

fn rsa_scheme_supported<C: Crypto>() -> Result<bool, TpmRc> {
    (|| -> Result<bool, CryptoError> {
        Ok(probe_key_supported::<256, 128, C, u32, C::Rsa2048>(65537)?
            || probe_key_supported::<384, 192, C, u32, C::Rsa3072>(65537)?
            || probe_key_supported::<512, 256, C, u32, C::Rsa4096>(65537)?
            || probe_key_supported::<128, 64, C, u32, C::Rsa1024>(65537)?)
    })()
    .map_err(|_| TpmRc::FAILURE)
}

fn ecdsa_scheme_supported<C: Crypto>() -> Result<bool, TpmRc> {
    (|| -> Result<bool, CryptoError> {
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
    })()
    .map_err(|_| TpmRc::FAILURE)
}

fn sm2_scheme_supported<C: Crypto>() -> Result<bool, TpmRc> {
    match C::SM2P256::load_public((), &SM2_P256_G) {
        Ok(Some(pk)) => match C::SM2P256::sm2_verify(&pk, &[0u8; 32], &[0u8; 32], &[0u8; 32]) {
            Ok(_) => Ok(true),
            Err(CryptoError::Unsupported) => Ok(false),
            Err(CryptoError::Internal) => Err(TpmRc::FAILURE),
        },
        Ok(None) | Err(CryptoError::Unsupported) => Ok(false),
        Err(CryptoError::Internal) => Err(TpmRc::FAILURE),
    }
}

fn eddsa_scheme_supported<C: Crypto>() -> Result<bool, TpmRc> {
    (|| -> Result<bool, CryptoError> {
        Ok(probe_key_supported::<32, 32, C, (), C::Ed25519>(())?
            || probe_key_supported::<57, 57, C, (), C::Ed448>(())?)
    })()
    .map_err(|_| TpmRc::FAILURE)
}

fn hash_eddsa_scheme_supported<C: Crypto>() -> Result<bool, TpmRc> {
    if !probe_key_supported::<32, 32, C, (), C::Ed25519>(()).map_err(|_| TpmRc::FAILURE)? {
        return Ok(false);
    }
    match check_hash_supported::<C>(TpmiAlgHash::Sha512) {
        Ok(()) => Ok(true),
        Err(CryptoError::Unsupported) => Ok(false),
        Err(CryptoError::Internal) => Err(TpmRc::FAILURE),
    }
}

fn mldsa_scheme_supported<C: Crypto>() -> Result<bool, TpmRc> {
    (|| -> Result<bool, CryptoError> {
        Ok(probe_key_supported::<1312, 32, C, (), C::Mldsa44>(())?
            || probe_key_supported::<1952, 32, C, (), C::Mldsa65>(())?
            || probe_key_supported::<2592, 32, C, (), C::Mldsa87>(())?)
    })()
    .map_err(|_| TpmRc::FAILURE)
}

/// Unmarshals and validates `inScheme` (`TPMT_SIG_SCHEME`) in strict wire
/// order (Part 2 §9.37, Part 3 §5.8.2): validates the 16-bit scheme selector
/// against implemented and backend-supported signing schemes (`TPM_RC_SCHEME +
/// scheme_pos`) before reading scheme details, then validates any embedded
/// `TPMI_ALG_HASH` (`TPM_RC_HASH + scheme_pos`).
pub(crate) fn unmarshal_and_validate_in_scheme<C: Crypto>(
    src: &mut &[u8],
    scheme_pos: Position,
) -> Result<Option<TpmtSigScheme>, TpmRc> {
    let scheme_err = TpmRc::SCHEME.with(scheme_pos);
    let hash_err = TpmRc::HASH.with(scheme_pos);
    let alg = Alg::unmarshal(src).map_err(|e| e.with(scheme_pos))?;
    if alg == Alg::NULL {
        return Ok(None);
    }
    let scheme = match alg {
        Alg::HMAC => {
            if !any_hmac_supported::<C>()? {
                return Err(scheme_err);
            }
            let h = TpmiAlgHash::unmarshal(src).map_err(|e| e.with(scheme_pos))?;
            HmacContext::<C>::new(h, &[]).map_err(|e| e.map_unsupported(hash_err))?;
            check_hash_supported::<C>(h).map_err(|e| e.map_unsupported(hash_err))?;
            TpmtSigScheme::Hmac(h)
        }
        Alg::RSASSA | Alg::RSAPSS => {
            if !rsa_scheme_supported::<C>()? {
                return Err(scheme_err);
            }
            let h = TpmiAlgHash::unmarshal(src).map_err(|e| e.with(scheme_pos))?;
            check_hash_supported::<C>(h).map_err(|e| e.map_unsupported(hash_err))?;
            if alg == Alg::RSASSA {
                TpmtSigScheme::Rsassa(h)
            } else {
                TpmtSigScheme::Rsapss(h)
            }
        }
        Alg::ECDSA => {
            if !ecdsa_scheme_supported::<C>()? {
                return Err(scheme_err);
            }
            let h = TpmiAlgHash::unmarshal(src).map_err(|e| e.with(scheme_pos))?;
            check_hash_supported::<C>(h).map_err(|e| e.map_unsupported(hash_err))?;
            TpmtSigScheme::Ecdsa(h)
        }
        Alg::SM2 => {
            if !sm2_scheme_supported::<C>()? {
                return Err(scheme_err);
            }
            let h = TpmiAlgHash::unmarshal(src).map_err(|e| e.with(scheme_pos))?;
            check_hash_supported::<C>(h).map_err(|e| e.map_unsupported(hash_err))?;
            TpmtSigScheme::Sm2(h)
        }
        Alg::EDDSA => {
            if !eddsa_scheme_supported::<C>()? {
                return Err(scheme_err);
            }
            TpmtSigScheme::Eddsa
        }
        Alg::HASH_EDDSA => {
            if !hash_eddsa_scheme_supported::<C>()? {
                return Err(scheme_err);
            }
            TpmtSigScheme::HashEddsa
        }
        Alg::MLDSA => {
            if !mldsa_scheme_supported::<C>()? {
                return Err(scheme_err);
            }
            TpmtSigScheme::Mldsa
        }
        Alg::HASH_MLDSA => {
            if !mldsa_scheme_supported::<C>()? {
                return Err(scheme_err);
            }
            TpmtSigScheme::HashMldsa
        }
        // Unimplemented (`ECDAA`, `ECSCHNORR`) and unknown selectors fail
        // immediately before reading scheme details.
        _ => return Err(scheme_err),
    };
    Ok(Some(scheme))
}

/// Validates that `in_scheme` (when `Some`) uses an implemented,
/// backend-supported signing scheme (`TPM_RC_SCHEME + scheme_pos`) and hash
/// algorithm (`TPM_RC_HASH + scheme_pos`).
pub(crate) fn validate_in_scheme<C: Crypto>(
    in_scheme: Option<TpmtSigScheme>,
    scheme_pos: Position,
) -> Result<(), TpmRc> {
    let Some(scheme) = in_scheme else {
        return Ok(());
    };
    let scheme_err = TpmRc::SCHEME.with(scheme_pos);
    let hash_err = TpmRc::HASH.with(scheme_pos);

    match scheme {
        TpmtSigScheme::Ecdaa(_) | TpmtSigScheme::Ecschnorr(_) => return Err(scheme_err),
        TpmtSigScheme::Hmac(h) => match HmacContext::<C>::new(h, &[]) {
            Ok(_) => {
                check_hash_supported::<C>(h).map_err(|e| e.map_unsupported(hash_err))?;
            }
            Err(CryptoError::Internal) => return Err(TpmRc::FAILURE),
            Err(CryptoError::Unsupported) => {
                return Err(if any_hmac_supported::<C>()? {
                    hash_err
                } else {
                    scheme_err
                });
            }
        },
        TpmtSigScheme::Rsassa(h) | TpmtSigScheme::Rsapss(h) => {
            if !rsa_scheme_supported::<C>()? {
                return Err(scheme_err);
            }
            check_hash_supported::<C>(h).map_err(|e| e.map_unsupported(hash_err))?;
        }
        TpmtSigScheme::Ecdsa(h) => {
            if !ecdsa_scheme_supported::<C>()? {
                return Err(scheme_err);
            }
            check_hash_supported::<C>(h).map_err(|e| e.map_unsupported(hash_err))?;
        }
        TpmtSigScheme::Sm2(h) => {
            if !sm2_scheme_supported::<C>()? {
                return Err(scheme_err);
            }
            check_hash_supported::<C>(h).map_err(|e| e.map_unsupported(hash_err))?;
        }
        TpmtSigScheme::Eddsa => {
            if !eddsa_scheme_supported::<C>()? {
                return Err(scheme_err);
            }
        }
        TpmtSigScheme::HashEddsa => {
            if !hash_eddsa_scheme_supported::<C>()? {
                return Err(scheme_err);
            }
        }
        TpmtSigScheme::Mldsa | TpmtSigScheme::HashMldsa => {
            if !mldsa_scheme_supported::<C>()? {
                return Err(scheme_err);
            }
        }
    }
    Ok(())
}

enum KeySignScheme {
    Sign(TpmtSigScheme),
    NonSign,
}

/// Validates that `signer` (when `Some`) is a signing object (`IsSigningObject`)
/// and selects the signing scheme (`CryptSelectSignScheme`).
///
/// - If `in_scheme` carries a hash algorithm unsupported by `C`, returns
///   `TPM_RC_HASH + scheme_pos` (even when `signer` is `None`).
/// - If `signer` is `None` (`TPM_RH_NULL`), returns `Ok(None)`.
/// - If `signer` lacks authorization material, returns `TPM_RC_AUTH_UNAVAILABLE`.
/// - If `signer` has disallowed attributes per #364 (dual-use `SIGN_ENCRYPT | DECRYPT`
///   or `X509_SIGN`), returns `TPM_RC_ATTRIBUTES + sign_pos`.
/// - If `signer` is not a signing object, returns `TPM_RC_KEY + sign_pos`.
/// - If `in_scheme` or the key's scheme is unsupported/invalid (including wildcard
///   `scheme == None` per #364), returns `TPM_RC_SCHEME + scheme_pos`.
pub(crate) fn resolve_attest_scheme<C: Crypto>(
    signer: Option<&LoadedObject<C>>,
    in_scheme: Option<TpmtSigScheme>,
    sign_pos: Position,
    scheme_pos: Position,
) -> Result<Option<TpmtSigScheme>, TpmRc> {
    let Some(signer) = signer else {
        validate_in_scheme::<C>(in_scheme, scheme_pos)?;
        return Ok(None);
    };

    if !signer.has_auth_available() {
        return Err(TpmRc::AUTH_UNAVAILABLE);
    }

    validate_in_scheme::<C>(in_scheme, scheme_pos)?;

    // IsSigningObject()
    if signer.sequence.is_some()
        || !signer.object_attributes.contains(TpmaObject::SIGN_ENCRYPT)
        || matches!(signer.key, ObjectKey::Sym { .. } | ObjectKey::Mlkem { .. })
    {
        return Err(TpmRc::KEY.with(sign_pos));
    }

    // #364: prohibit dual-use keys (`SIGN_ENCRYPT | DECRYPT`) and deprecated `X509_SIGN`.
    if signer.object_attributes.contains(TpmaObject::DECRYPT)
        || signer.object_attributes.contains(TpmaObject::X509_SIGN)
    {
        return Err(TpmRc::ATTRIBUTES.with(sign_pos));
    }

    let scheme_err = TpmRc::SCHEME.with(scheme_pos);

    // ML-DSA and HashML-DSA keys have an immutable signing scheme.
    let immutable = match &signer.key {
        ObjectKey::Mldsa { .. } => Some((TpmtSigScheme::Mldsa, None)),
        ObjectKey::HashMldsa { parms, .. } => {
            Some((TpmtSigScheme::HashMldsa, Some(parms.hash_alg)))
        }
        _ => None,
    };
    if let Some((key_scheme, prehash)) = immutable {
        if let Some(input) = in_scheme
            && input.scheme() != key_scheme.scheme()
        {
            return Err(scheme_err);
        }
        if let Some(h) = prehash {
            check_hash_supported::<C>(h)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(scheme_pos)))?;
        }
        return Ok(Some(key_scheme));
    }

    let key_scheme = match &signer.key {
        ObjectKey::Rsa { parms, .. } => match parms.scheme {
            Some(TpmtRsaScheme::Rsassa(h)) => KeySignScheme::Sign(TpmtSigScheme::Rsassa(h)),
            Some(TpmtRsaScheme::Rsapss(h)) => KeySignScheme::Sign(TpmtSigScheme::Rsapss(h)),
            None | Some(_) => KeySignScheme::NonSign,
        },
        ObjectKey::Ecc { parms, .. } => match parms.scheme {
            Some(TpmtEccScheme::Ecdsa(h)) => KeySignScheme::Sign(TpmtSigScheme::Ecdsa(h)),
            Some(TpmtEccScheme::Sm2(h)) => KeySignScheme::Sign(TpmtSigScheme::Sm2(h)),
            Some(TpmtEccScheme::Eddsa) => KeySignScheme::Sign(TpmtSigScheme::Eddsa),
            Some(TpmtEccScheme::HashEddsa) => KeySignScheme::Sign(TpmtSigScheme::HashEddsa),
            // ECDAA/ECSchnorr signing is not yet implemented, and wildcard `None`
            // is excluded per #364.
            None | Some(_) => KeySignScheme::NonSign,
        },
        ObjectKey::KeyedHash { scheme, .. } => match scheme {
            Some(TpmtKeyedHashScheme::Hmac(h)) => KeySignScheme::Sign(TpmtSigScheme::Hmac(*h)),
            None | Some(_) => KeySignScheme::NonSign,
        },
        _ => return Err(scheme_err),
    };

    let selected = match (key_scheme, in_scheme) {
        // A non-signing or wildcard default cannot be used or overridden (#364).
        (KeySignScheme::NonSign, _) => return Err(scheme_err),
        (KeySignScheme::Sign(default), None) => default,
        (KeySignScheme::Sign(default), Some(input)) => {
            if default.scheme() != input.scheme() || default.hash_alg() != input.hash_alg() {
                return Err(scheme_err);
            }
            input
        }
    };

    let valid_for_type = match (&signer.key, selected) {
        (ObjectKey::Rsa { .. }, TpmtSigScheme::Rsassa(_) | TpmtSigScheme::Rsapss(_))
        | (ObjectKey::KeyedHash { .. }, TpmtSigScheme::Hmac(_)) => true,
        (ObjectKey::Ecc { parms, .. }, scheme) => match parms.curve_id {
            TpmEccCurve::Curve25519 => {
                matches!(scheme, TpmtSigScheme::Eddsa | TpmtSigScheme::HashEddsa)
            }
            TpmEccCurve::Curve448 => matches!(scheme, TpmtSigScheme::Eddsa),
            _ => matches!(scheme, TpmtSigScheme::Ecdsa(_) | TpmtSigScheme::Sm2(_)),
        },
        _ => false,
    };
    if !valid_for_type {
        return Err(scheme_err);
    }

    if let Some(h) = selected.hash_alg() {
        check_hash_supported::<C>(h)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(scheme_pos)))?;
    } else if matches!(selected, TpmtSigScheme::HashEddsa) {
        check_hash_supported::<C>(TpmiAlgHash::Sha512)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(scheme_pos)))?;
    }

    Ok(Some(selected))
}

impl<P: Platform> Engine<'_, P> {
    /// Resolves the proof value for `hierarchy` (`HierarchyGetProof`).
    ///
    /// Supports only the four base hierarchies (`RH_OWNER`, `RH_ENDORSEMENT`,
    /// `RH_PLATFORM`, and `RH_NULL`). Firmware-limited (`RH_FW_*`) and
    /// SVN-limited (`RH_SVN_*`) hierarchies are rejected with unpositioned
    /// `TPM_RC_FW_LIMITED` / `TPM_RC_SVN_LIMITED` because limited-hierarchy
    /// proof derivation is not supported; non-hierarchy handles fail closed
    /// with `TPM_RC_VALUE`.
    pub(crate) fn resolve_hierarchy_proof(
        &self,
        hierarchy: Handle,
    ) -> Result<&[u8; PROOF_SIZE], TpmRc> {
        match hierarchy {
            Handle::RH_OWNER => Ok(&self.state.nv.persistent.sh_proof),
            Handle::RH_ENDORSEMENT => Ok(&self.state.nv.persistent.eh_proof),
            Handle::RH_PLATFORM => Ok(&self.state.nv.persistent.ph_proof),
            Handle::RH_NULL => Ok(&self.state.nv.reset.null_proof),
            Handle::RH_FW_OWNER
            | Handle::RH_FW_ENDORSEMENT
            | Handle::RH_FW_PLATFORM
            | Handle::RH_FW_NULL => Err(TpmRc::FW_LIMITED.to_rc()),
            h if (Handle::RH_SVN_OWNER_BASE.0..=Handle::RH_SVN_NULL_BASE.0 + Handle::SVN_MAX)
                .contains(&h.0) =>
            {
                Err(TpmRc::SVN_LIMITED.to_rc())
            }
            _ => Err(TpmRc::VALUE.to_rc()),
        }
    }

    /// Computes the creation ticket digest (`TicketComputeCreation`):
    /// `HMAC(CONTEXT_INTEGRITY_HASH_ALG, proof, TPM_ST_CREATION || objectName || creationHash)`.
    pub(crate) fn compute_creation_ticket(
        &self,
        hierarchy: Handle,
        object_name: &[u8],
        creation_hash: &[u8],
    ) -> Result<([u8; TpmiAlgHash::MAX_DIGEST_BYTES], usize), TpmRc> {
        let proof = self.resolve_hierarchy_proof(hierarchy)?;
        let tag_bytes = 0x8021u16.to_be_bytes();
        let mut mac_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let mac = hmac::<P::Crypto>(
            P::CONTEXT_INTEGRITY_HASH_ALG,
            proof,
            &[&tag_bytes, object_name, creation_hash],
            &mut mac_buf,
        )
        .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
        let len = mac.digest().len();
        Ok((mac_buf, len))
    }

    /// Populates the common [`TpmsAttest`] header fields in place
    /// (`FillInAttestInfo`).
    ///
    /// When the signer is `TPM_RH_NULL` or outside the Endorsement/Platform
    /// hierarchies, obfuscates `firmware_version`, `reset_count`, and
    /// `restart_count` via [`TpmsAttest::obfuscate`].
    pub(crate) fn fill_in_attest_info<'c>(
        &self,
        attest: &mut TpmsAttest<'c>,
        signer: Option<&'c LoadedObject<P::Crypto>>,
        scheme: Option<TpmtSigScheme>,
        qualifying_data: Tpm2bData<'c>,
    ) -> Result<(), TpmRc> {
        let is_anonymous = matches!(scheme, Some(TpmtSigScheme::Ecdaa(_)));
        attest.magic = TpmGenerated;
        attest.qualified_signer = match signer {
            None => Name::Handle(Handle::RH_NULL),
            Some(_) if is_anonymous => Name::Empty,
            Some(s) => s.qualified_name.as_name(),
        };
        attest.extra_data = if is_anonymous {
            Tpm2bData::default()
        } else {
            qualifying_data
        };
        attest.clock_info = self.clock_info();
        attest.firmware_version = self.platform.firmware_version();

        let needs_obfuscation = match signer {
            None => true,
            Some(s) => !matches!(
                s.hierarchy.normalize_hierarchy(),
                Handle::RH_ENDORSEMENT | Handle::RH_PLATFORM
            ),
        };
        let (obf_hash, signer_qn) = match signer {
            None => (P::CONTEXT_INTEGRITY_HASH_ALG, Name::Handle(Handle::RH_NULL)),
            Some(s) => (s.name_alg, s.qualified_name.as_name()),
        };
        if needs_obfuscation {
            attest
                .obfuscate::<P::Crypto>(obf_hash, &self.state.nv.persistent.sh_proof, signer_qn)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
        }

        Ok(())
    }

    /// Signs a marshaled `TPMS_ATTEST` block (`SignAttestInfo`).
    ///
    /// Returns `Ok(None)` when `signer_handle` is `None` (`TPM_RH_NULL`).
    /// Clears `orderly_state` (including on unsigned attestations) because the
    /// returned attestation exposes the current clock (Part 1 §9.2.4, §33.3.3).
    pub(crate) fn sign_attestation_block<'a>(
        &mut self,
        signer_handle: Option<Handle>,
        scheme: Option<TpmtSigScheme>,
        scheme_pos: Position,
        attest_bytes: &[u8],
        sig_buf: &'a mut SignatureBuffer,
    ) -> Result<Option<TpmtSignature<'a>>, TpmRc> {
        let Some(handle) = signer_handle else {
            self.state.nv.persistent.orderly_state = None;
            return Ok(None);
        };
        let scheme = scheme.ok_or_else(|| TpmRc::SCHEME.with(scheme_pos))?;
        let state = &mut *self.state;
        let signer = state.objects.get(handle).ok_or(TpmRc::FAILURE)?;

        let scheme_err = || TpmRc::SCHEME.with(scheme_pos);
        let hash_err = || TpmRc::HASH.with(scheme_pos);

        let signature = match (&signer.key, scheme) {
            (ObjectKey::KeyedHash { secret, .. }, TpmtSigScheme::Hmac(hash_alg)) => {
                let secret = secret.as_ref().ok_or(TpmRc::AUTH_UNAVAILABLE)?;
                let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
                let digest = hash::<P::Crypto>(hash_alg, &[attest_bytes], &mut digest_buf)
                    .map_err(|e| e.map_unsupported(hash_err()))?;
                let mac =
                    hmac::<P::Crypto>(hash_alg, secret.as_slice(), &[digest.digest()], sig_buf)
                        .map_err(|e| e.map_unsupported(hash_err()))?;
                TpmtSignature::Hmac(mac)
            }
            (ObjectKey::Mldsa { private, .. }, TpmtSigScheme::Mldsa) => {
                let priv_key = private.as_ref().ok_or(TpmRc::AUTH_UNAVAILABLE)?;
                priv_key
                    .sign_message(&mut state.rng, &[], &[attest_bytes], sig_buf)
                    .map_err(|e| e.map_unsupported(scheme_err()))?
            }
            (ObjectKey::HashMldsa { parms, private, .. }, TpmtSigScheme::HashMldsa) => {
                let priv_key = private.as_ref().ok_or(TpmRc::AUTH_UNAVAILABLE)?;
                let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
                let digest = hash::<P::Crypto>(parms.hash_alg, &[attest_bytes], &mut digest_buf)
                    .map_err(|e| e.map_unsupported(hash_err()))?;
                priv_key
                    .sign_prehash(
                        &mut state.rng,
                        parms.hash_alg,
                        &[],
                        digest.digest(),
                        sig_buf,
                    )
                    .map_err(|e| e.map_unsupported(scheme_err()))?
            }
            (
                ObjectKey::Rsa { private, .. },
                TpmtSigScheme::Rsassa(hash_alg) | TpmtSigScheme::Rsapss(hash_alg),
            ) => {
                let priv_key = private.as_ref().ok_or(TpmRc::AUTH_UNAVAILABLE)?;
                let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
                let digest = hash::<P::Crypto>(hash_alg, &[attest_bytes], &mut digest_buf)
                    .map_err(|e| e.map_unsupported(hash_err()))?;
                priv_key
                    .sign(&mut state.rng, scheme, digest.digest(), sig_buf)
                    .map_err(|e| e.map_unsupported(scheme_err()))?
            }
            (
                ObjectKey::Ecc { private, .. },
                TpmtSigScheme::Ecdsa(hash_alg) | TpmtSigScheme::Sm2(hash_alg),
            ) => {
                let priv_key = private.as_ref().ok_or(TpmRc::AUTH_UNAVAILABLE)?;
                let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
                let digest = hash::<P::Crypto>(hash_alg, &[attest_bytes], &mut digest_buf)
                    .map_err(|e| e.map_unsupported(hash_err()))?;
                priv_key
                    .sign(&mut state.rng, scheme, digest.digest(), sig_buf)
                    .map_err(|e| e.map_unsupported(scheme_err()))?
            }
            (ObjectKey::Ecc { private, .. }, TpmtSigScheme::Eddsa) => {
                let priv_key = private.as_ref().ok_or(TpmRc::AUTH_UNAVAILABLE)?;
                priv_key
                    .sign_message(&[attest_bytes], sig_buf)
                    .map_err(|e| e.map_unsupported(scheme_err()))?
            }
            (ObjectKey::Ecc { parms, private, .. }, TpmtSigScheme::HashEddsa) => {
                if parms.curve_id != TpmEccCurve::Curve25519 {
                    return Err(scheme_err());
                }
                let priv_key = private.as_ref().ok_or(TpmRc::AUTH_UNAVAILABLE)?;
                let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
                let digest =
                    hash::<P::Crypto>(TpmiAlgHash::Sha512, &[attest_bytes], &mut digest_buf)
                        .map_err(|e| e.map_unsupported(hash_err()))?;
                priv_key
                    .sign(
                        &mut state.rng,
                        TpmtSigScheme::HashEddsa,
                        digest.digest(),
                        sig_buf,
                    )
                    .map_err(|e| e.map_unsupported(scheme_err()))?
            }
            _ => return Err(scheme_err()),
        };

        // Signed attestations expose the current clock, so NV is no longer orderly.
        state.nv.persistent.orderly_state = None;
        Ok(Some(signature))
    }

    /// Generates a fresh seed and encrypts it to `protector_handle`
    /// (`CryptSecretEncrypt`).
    ///
    /// Supports RSA-OAEP, ECC (ephemeral ECDH + `KDFe`), and ML-KEM (Labeled KEM).
    /// Returns `(seed_len, secret_len)`.
    pub(crate) fn crypt_secret_encrypt(
        &mut self,
        protector_handle: Handle,
        label: &CStr,
        seed: &mut [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
        secret_out: &mut [u8; Tpm2bEncryptedSecret::CAP],
    ) -> Result<(usize, usize), TpmRc> {
        let state = &mut *self.state;
        let protector = state.objects.get(protector_handle).ok_or(TpmRc::FAILURE)?;
        let name_alg = protector.name_alg;
        let digest_size = name_alg.digest_size();

        match &protector.key {
            ObjectKey::Rsa { parms, public, .. } => {
                let hash_alg = match parms.scheme {
                    None => name_alg,
                    Some(TpmtRsaScheme::Oaep(h)) => h,
                    Some(_) => return Err(TpmRc::VALUE.to_rc()),
                };
                let hash_digest_size = hash_alg.digest_size();
                state
                    .rng
                    .fill_bytes(&mut seed[..hash_digest_size])
                    .map_err(|_| TpmRc::FAILURE)?;
                let mut ct_buf: RsaModulusBuffer = [0u8; TpmiRsaKeyBits::MAX_PUB_KEY_BYTES];
                let ct = public
                    .encrypt(
                        &mut state.rng,
                        RsaEncryptScheme::Oaep {
                            hash: hash_alg,
                            label: Some(label),
                        },
                        &seed[..hash_digest_size],
                        &mut ct_buf,
                    )
                    .map_err(|e| e.map_unsupported(TpmRc::SCHEME.to_rc()))?
                    .ok_or(TpmRc::VALUE.to_rc())?;
                let ct_bytes = ct.as_slice();
                if ct_bytes.len() > secret_out.len() {
                    return Err(TpmRc::FAILURE);
                }
                secret_out[..ct_bytes.len()].copy_from_slice(ct_bytes);
                Ok((hash_digest_size, ct_bytes.len()))
            }
            ObjectKey::Ecc { parms, public, .. } => {
                let mut parent_x: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
                let mut parent_y: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
                let parent_point = public
                    .point(&mut parent_x, &mut parent_y)
                    .map_err(|e| e.map_unsupported(TpmRc::CURVE.to_rc()))?;
                let eph_priv =
                    EccPrivateKey::<P::Crypto>::generate(&mut state.rng, parms.curve_id, None)
                        .map_err(|e| e.map_unsupported(TpmRc::CURVE.to_rc()))?;
                let mut eph_x: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
                let mut eph_y: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
                let eph_point = eph_priv
                    .point(&mut eph_x, &mut eph_y)
                    .map_err(|e| e.map_unsupported(TpmRc::CURVE.to_rc()))?;
                let mut z_x = Zeroizing::new([0u8; tpm2::crypto::MAX_ECC_COORD_BYTES]);
                let mut z_y = Zeroizing::new([0u8; tpm2::crypto::MAX_ECC_COORD_BYTES]);
                let z = eph_priv
                    .ecdh(public, &mut *z_x, &mut *z_y)
                    .map_err(|e| e.map_unsupported(TpmRc::CURVE.to_rc()))?
                    .ok_or(TpmRc::KEY.to_rc())?;
                kdfe::<P::Crypto>(
                    name_alg,
                    z.x.as_slice(),
                    label,
                    (eph_point.x.as_slice(), parent_point.x.as_slice()),
                    &mut seed[..digest_size],
                )
                .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                let mut point_buf = [0u8; TpmsEccPoint::MAX_SIZE];
                let len = eph_point.marshal(&mut point_buf);
                if len > secret_out.len() {
                    return Err(TpmRc::FAILURE);
                }
                secret_out[..len].copy_from_slice(&point_buf[..len]);
                Ok((digest_size, len))
            }
            ObjectKey::Mlkem { public, .. } => {
                let mut pk_buf: MlkemPubKeyBuffer = [0u8; TpmiMlkemParms::MAX_PUB_KEY_BYTES];
                let pub_bytes = public
                    .public(&mut pk_buf)
                    .map_err(|e| e.map_unsupported(TpmRc::PARMS.to_rc()))?;
                let mut ss_buf: Zeroizing<MlkemSharedSecretBuffer> =
                    Zeroizing::new([0u8; TpmiMlkemParms::SHARED_SECRET_BYTES]);
                let (ct, ss) = public
                    .encapsulate(&mut state.rng, secret_out, &mut *ss_buf)
                    .map_err(|e| e.map_unsupported(TpmRc::PARMS.to_rc()))?;
                let ct_len = ct.as_slice().len();
                kdfa::<P::Crypto>(
                    name_alg,
                    ss.as_slice(),
                    label,
                    (ct.as_slice(), pub_bytes.as_slice()),
                    &mut seed[..digest_size],
                )
                .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                Ok((digest_size, ct_len))
            }
            _ => Err(TpmRc::TYPE.to_rc()),
        }
    }

    /// Recovers a seed from `secret` using `protector_handle`'s private key
    /// (`CryptSecretDecrypt`).
    ///
    /// Errors carry no position; callers attach the parameter position of `secret`.
    pub(crate) fn crypt_secret_decrypt(
        &mut self,
        protector_handle: Handle,
        label: &CStr,
        secret: &[u8],
        seed: &mut [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    ) -> Result<usize, TpmRc> {
        let state = &mut *self.state;
        let protector = state.objects.get(protector_handle).ok_or(TpmRc::FAILURE)?;
        let name_alg = protector.name_alg;
        let digest_size = name_alg.digest_size();

        match &protector.key {
            ObjectKey::Rsa {
                parms,
                public,
                private,
            } => {
                let hash_alg = match parms.scheme {
                    None => name_alg,
                    Some(TpmtRsaScheme::Oaep(h)) => h,
                    Some(_) => return Err(TpmRc::VALUE.to_rc()),
                };
                let hash_digest_size = hash_alg.digest_size();
                let mut mod_buf: RsaModulusBuffer = [0u8; TpmiRsaKeyBits::MAX_PUB_KEY_BYTES];
                let modulus = public
                    .modulus(&mut mod_buf)
                    .map_err(|e| e.map_unsupported(TpmRc::KEY_SIZE.to_rc()))?;
                // Distinguish wrong length (`TPM_RC_SIZE`) from `>= modulus`
                // and OAEP decode errors (`TPM_RC_VALUE`), since
                // `RsaPrivateKey::decrypt` collapses both into `Ok(None)`.
                if secret.len() != modulus.as_slice().len() {
                    return Err(TpmRc::SIZE.to_rc());
                }
                if secret >= modulus.as_slice() {
                    return Err(TpmRc::VALUE.to_rc());
                }
                let priv_key = private.as_ref().ok_or(TpmRc::AUTH_UNAVAILABLE)?;
                let mut plaintext: Zeroizing<RsaModulusBuffer> =
                    Zeroizing::new([0u8; TpmiRsaKeyBits::MAX_PUB_KEY_BYTES]);
                let decrypted = priv_key
                    .decrypt(
                        &mut state.rng,
                        RsaEncryptScheme::Oaep {
                            hash: hash_alg,
                            label: Some(label),
                        },
                        secret,
                        &mut *plaintext,
                    )
                    .map_err(|e| e.map_unsupported(TpmRc::SCHEME.to_rc()))?
                    .ok_or(TpmRc::VALUE.to_rc())?;
                let pt = decrypted.as_slice();
                if pt.len() > hash_digest_size || pt.len() > seed.len() {
                    return Err(TpmRc::VALUE.to_rc());
                }
                seed[..pt.len()].copy_from_slice(pt);
                Ok(pt.len())
            }
            ObjectKey::Ecc {
                parms,
                public,
                private,
            } => {
                let parent_priv = private.as_ref().ok_or(TpmRc::AUTH_UNAVAILABLE)?;
                let mut parent_x: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
                let mut parent_y: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
                let parent_point = public
                    .point(&mut parent_x, &mut parent_y)
                    .map_err(|e| e.map_unsupported(TpmRc::CURVE.to_rc()))?;
                // Unmarshal the ephemeral point from the front of `secret`,
                // ignoring trailing bytes (matching C `CryptSecretDecrypt`).
                let mut slice = secret;
                let eph_point = TpmsEccPoint::unmarshal(&mut slice).map_err(|e| e.to_rc())?;
                let eph_pub = EccPublicKey::<P::Crypto>::load(parms.curve_id, None, eph_point)
                    .map_err(|e| e.map_unsupported(TpmRc::CURVE.to_rc()))?
                    .ok_or(TpmRc::ECC_POINT.to_rc())?;
                let mut eph_x: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
                let mut eph_y: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
                let eph_canon = eph_pub
                    .point(&mut eph_x, &mut eph_y)
                    .map_err(|e| e.map_unsupported(TpmRc::CURVE.to_rc()))?;
                let mut z_x = Zeroizing::new([0u8; tpm2::crypto::MAX_ECC_COORD_BYTES]);
                let mut z_y = Zeroizing::new([0u8; tpm2::crypto::MAX_ECC_COORD_BYTES]);
                let low_order_rc = match parms.curve_id {
                    // Per Spec Bug 5, an all-zero X25519/X448 shared secret is
                    // treated as an off-curve point (`TPM_RC_ECC_POINT`).
                    TpmEccCurve::Curve25519 | TpmEccCurve::Curve448 => TpmRc::ECC_POINT.to_rc(),
                    _ => TpmRc::NO_RESULT,
                };
                let z = parent_priv
                    .ecdh(&eph_pub, &mut *z_x, &mut *z_y)
                    .map_err(|e| e.map_unsupported(TpmRc::CURVE.to_rc()))?
                    .ok_or(low_order_rc)?;
                kdfe::<P::Crypto>(
                    name_alg,
                    z.x.as_slice(),
                    label,
                    (eph_canon.x.as_slice(), parent_point.x.as_slice()),
                    &mut seed[..digest_size],
                )
                .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                Ok(digest_size)
            }
            ObjectKey::Mlkem {
                public, private, ..
            } => {
                let priv_key = private.as_ref().ok_or(TpmRc::AUTH_UNAVAILABLE)?;
                let ct = Tpm2bKemCiphertext::new(secret).ok_or(TpmRc::VALUE.to_rc())?;
                let mut ss_buf: Zeroizing<MlkemSharedSecretBuffer> =
                    Zeroizing::new([0u8; TpmiMlkemParms::SHARED_SECRET_BYTES]);
                let ss = priv_key
                    .decapsulate(ct, &mut *ss_buf)
                    .map_err(|e| e.map_unsupported(TpmRc::PARMS.to_rc()))?
                    .ok_or(TpmRc::PARMS.to_rc())?;
                let mut pk_buf: MlkemPubKeyBuffer = [0u8; TpmiMlkemParms::MAX_PUB_KEY_BYTES];
                let pub_bytes = public
                    .public(&mut pk_buf)
                    .map_err(|e| e.map_unsupported(TpmRc::PARMS.to_rc()))?;
                kdfa::<P::Crypto>(
                    name_alg,
                    ss.as_slice(),
                    label,
                    (secret, pub_bytes.as_slice()),
                    &mut seed[..digest_size],
                )
                .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                Ok(digest_size)
            }
            _ => Err(TpmRc::TYPE.to_rc()),
        }
    }

    /// Filters `pcr_select` against the TPM's active PCR allocation (`FilterPcr`).
    ///
    /// Preserves the caller's bank order and `sizeofSelect`, clearing bits for
    /// unallocated banks or PCRs.
    pub(crate) fn filter_pcr_selection(&self, pcr_select: &TpmlPcrSelection) -> TpmlPcrSelection {
        let mut out = [TpmsPcrSelection {
            hash: TpmiAlgHash::Sha256,
            selection: TpmsPcrSelect::default(),
        }; TpmlPcrSelection::CAP];
        let mut count = 0;

        for in_sel in pcr_select.as_slice() {
            let requested = in_sel.selection.pcrs();
            let mut bytes = [0u8; TpmsPcrSelect::MAX];
            for pcr in 0..TpmsPcrSelect::MAX_PCRS {
                if self.state.pcrs.attributes(pcr).is_none() {
                    break;
                }
                let byte_idx = pcr / 8;
                if byte_idx >= requested.len() {
                    break;
                }
                let bit = 1u8 << (pcr % 8);
                if (requested[byte_idx] & bit) != 0
                    && self.state.pcrs.read(in_sel.hash, pcr).is_some()
                {
                    bytes[byte_idx] |= bit;
                }
            }
            if let Some(sel) = TpmsPcrSelect::new(&bytes[..requested.len()])
                && count < out.len()
            {
                out[count] = TpmsPcrSelection {
                    hash: in_sel.hash,
                    selection: sel,
                };
                count += 1;
            }
        }
        TpmlPcrSelection::new(&out[..count]).unwrap_or_default()
    }

    /// Computes the composite PCR digest over `pcr_select` using `hash_alg`
    /// (`PCRComputeCurrentDigest`).
    pub(crate) fn compute_pcr_digest(
        &self,
        pcr_select: &TpmlPcrSelection,
        hash_alg: TpmiAlgHash,
    ) -> Result<([u8; TpmiAlgHash::MAX_DIGEST_BYTES], usize), TpmRc> {
        let mut ctx = HashContext::<P::Crypto>::new(hash_alg)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
        let filtered = self.filter_pcr_selection(pcr_select);

        for in_sel in filtered.as_slice() {
            let selected = in_sel.selection.pcrs();
            for pcr in 0..TpmsPcrSelect::MAX_PCRS {
                if self.state.pcrs.attributes(pcr).is_none() {
                    break;
                }
                let byte_idx = pcr / 8;
                let bit_idx = pcr % 8;
                if byte_idx < selected.len() && (selected[byte_idx] & (1 << bit_idx)) != 0 {
                    let digest = self
                        .state
                        .pcrs
                        .read(in_sel.hash, pcr)
                        .ok_or(TpmRc::HASH.to_rc())?;
                    ctx.update(digest.digest())
                        .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                }
            }
        }

        let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let digest = ctx
            .finalize(&mut digest_buf)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
        let len = digest.digest().len();
        Ok((digest_buf, len))
    }
}

#[cfg(test)]
mod tests {
    use tpm2::crypto::backend::{
        Cmac, Ecc, EdwardsCurve, Hash, HashState, Hmac, Mldsa, Mlkem, PrivateKey, Random, Rsa,
        Symmetric,
    };
    use tpm2::crypto::{Crypto, CryptoError, Drbg, EccPrivateKey, EccPublicKey, Rng};
    use tpm2::errors::{Position, TpmRc};
    use tpm2::{
        Handle, NameBuf, TpmEccCurve, TpmaObject, TpmiAlgHash, TpmsEccParms, TpmtEccScheme,
        TpmtSigScheme,
    };

    use super::{attest_hash_alg, resolve_attest_scheme};
    use crate::object::{LoadedObject, ObjectKey};

    #[derive(Default)]
    struct StubRng;

    impl Rng for StubRng {
        fn fill_bytes(&mut self, _: &mut [u8]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn stir_bytes(&mut self, _: &[u8]) -> Result<(), CryptoError> {
            Ok(())
        }
    }

    impl Drbg for StubRng {
        fn from_seed(_: &[u8]) -> Result<Self, CryptoError> {
            Err(CryptoError::Unsupported)
        }
    }

    struct StubEdwards<const N: usize>;

    impl<const N: usize, R: Random + ?Sized> PrivateKey<N, N, R> for StubEdwards<N> {
        type PublicKey = Self;

        fn generate(_: &mut R::Rng, _: ()) -> Result<Self, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn generate_deterministic(_: &mut R::Drbg, _: ()) -> Result<Self, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn load(_: Self, _: &[u8; N]) -> Result<Option<Self>, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn store(&self, _: &mut [u8; N]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn as_public(&self) -> &Self {
            self
        }
        fn load_public(_: (), _: &[u8; N]) -> Result<Option<Self>, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn store_public(_: &Self, _: &mut [u8; N]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
    }

    impl<const N: usize, R: Random + ?Sized> EdwardsCurve<N, R> for StubEdwards<N> {
        fn sign_message(
            &self,
            _: &[&[u8]],
            _: &mut [u8; N],
            _: &mut [u8; N],
        ) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn sign_prehash(
            &self,
            _: &[u8; 64],
            _: &mut [u8; N],
            _: &mut [u8; N],
        ) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn verify_message(
            _: &Self,
            _: &[&[u8]],
            _: &[u8; N],
            _: &[u8; N],
        ) -> Result<bool, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn verify_prehash(
            _: &Self,
            _: &[u8; 64],
            _: &[u8; N],
            _: &[u8; N],
        ) -> Result<bool, CryptoError> {
            Err(CryptoError::Unsupported)
        }
    }

    struct StubSha512;

    impl HashState<64> for StubSha512 {
        fn init() -> Result<Self, CryptoError> {
            Ok(Self)
        }
        fn update(&mut self, _: &[u8]) -> Result<(), CryptoError> {
            Ok(())
        }
        fn finalize(&mut self, out: &mut [u8; 64]) -> Result<(), CryptoError> {
            *out = [0u8; 64];
            Ok(())
        }
    }

    struct StubCrypto;

    impl Random for StubCrypto {
        type Rng = StubRng;
        type Drbg = StubRng;
    }

    impl Hash for StubCrypto {
        type Sha1 = !;
        type Sha256 = !;
        type Sha384 = !;
        type Sha512 = StubSha512;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }

    impl Hmac for StubCrypto {
        type Sha1 = !;
        type Sha256 = !;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }

    impl Cmac for StubCrypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }

    impl Symmetric for StubCrypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }

    impl Rsa for StubCrypto {
        type Rsa1024 = !;
        type Rsa2048 = !;
        type Rsa3072 = !;
        type Rsa4096 = !;
    }

    impl Ecc for StubCrypto {
        type NistP192 = !;
        type NistP224 = !;
        type NistP256 = !;
        type NistP384 = !;
        type NistP521 = !;
        type BNP256 = !;
        type BNP638 = !;
        type SM2P256 = !;
        type BpP256R1 = !;
        type BpP384R1 = !;
        type BpP512R1 = !;
        type Ed25519 = StubEdwards<32>;
        type Ed448 = StubEdwards<57>;
        type X25519 = !;
        type X448 = !;
    }

    impl Mldsa for StubCrypto {
        type Mldsa44 = !;
        type Mldsa65 = !;
        type Mldsa87 = !;
    }

    impl Mlkem for StubCrypto {
        type Mlkem512 = !;
        type Mlkem768 = !;
        type Mlkem1024 = !;
    }

    impl Crypto for StubCrypto {
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            a == b
        }
    }

    fn edwards_signer(
        curve_id: TpmEccCurve,
        scheme: Option<TpmtEccScheme>,
    ) -> LoadedObject<StubCrypto> {
        let (public, private) = match curve_id {
            TpmEccCurve::Curve25519 => (
                EccPublicKey::Ed25519(StubEdwards),
                EccPrivateKey::Ed25519(StubEdwards),
            ),
            TpmEccCurve::Curve448 => (
                EccPublicKey::Ed448(StubEdwards),
                EccPrivateKey::Ed448(StubEdwards),
            ),
            _ => unreachable!(),
        };
        LoadedObject {
            handle: Handle(0x8000_0001),
            hierarchy: Handle::RH_ENDORSEMENT,
            object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::RESTRICTED,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::default(),
            qualified_name: NameBuf::default(),
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Ecc {
                parms: TpmsEccParms {
                    symmetric: None,
                    scheme,
                    curve_id,
                    kdf: None,
                },
                public,
                private: Some(private),
            },
        }
    }

    #[test]
    fn curve448_hasheddsa_rejected_with_scheme_position() {
        let sign_pos = Position::handle(1);
        let scheme_pos = Position::parameter(2);

        let key_with_hasheddsa =
            edwards_signer(TpmEccCurve::Curve448, Some(TpmtEccScheme::HashEddsa));
        assert_eq!(
            resolve_attest_scheme(Some(&key_with_hasheddsa), None, sign_pos, scheme_pos),
            Err(TpmRc::SCHEME.with(scheme_pos))
        );
        assert_eq!(
            resolve_attest_scheme(
                Some(&key_with_hasheddsa),
                Some(TpmtSigScheme::HashEddsa),
                sign_pos,
                scheme_pos,
            ),
            Err(TpmRc::SCHEME.with(scheme_pos))
        );

        let key_with_null_scheme = edwards_signer(TpmEccCurve::Curve448, None);
        assert_eq!(
            resolve_attest_scheme(
                Some(&key_with_null_scheme),
                Some(TpmtSigScheme::HashEddsa),
                sign_pos,
                scheme_pos,
            ),
            Err(TpmRc::SCHEME.with(scheme_pos))
        );

        let key_with_eddsa = edwards_signer(TpmEccCurve::Curve448, Some(TpmtEccScheme::Eddsa));
        assert_eq!(
            resolve_attest_scheme(Some(&key_with_eddsa), None, sign_pos, scheme_pos),
            Ok(Some(TpmtSigScheme::Eddsa))
        );

        let ed25519_hasheddsa =
            edwards_signer(TpmEccCurve::Curve25519, Some(TpmtEccScheme::HashEddsa));
        assert_eq!(
            resolve_attest_scheme(Some(&ed25519_hasheddsa), None, sign_pos, scheme_pos),
            Ok(Some(TpmtSigScheme::HashEddsa))
        );
    }

    #[test]
    fn attest_hash_alg_edwards_schemes() {
        let ed25519_hasheddsa =
            edwards_signer(TpmEccCurve::Curve25519, Some(TpmtEccScheme::HashEddsa));
        assert_eq!(
            attest_hash_alg(Some(&ed25519_hasheddsa), Some(TpmtSigScheme::HashEddsa)),
            Some(TpmiAlgHash::Sha512)
        );
        assert_eq!(
            attest_hash_alg(Some(&ed25519_hasheddsa), None),
            Some(TpmiAlgHash::Sha512)
        );

        let ed25519_eddsa = edwards_signer(TpmEccCurve::Curve25519, Some(TpmtEccScheme::Eddsa));
        assert_eq!(
            attest_hash_alg(Some(&ed25519_eddsa), Some(TpmtSigScheme::Eddsa)),
            Some(TpmiAlgHash::Sha256)
        );
        assert_eq!(
            attest_hash_alg(Some(&ed25519_eddsa), None),
            Some(TpmiAlgHash::Sha256)
        );

        let ed448_eddsa = edwards_signer(TpmEccCurve::Curve448, Some(TpmtEccScheme::Eddsa));
        assert_eq!(
            attest_hash_alg(Some(&ed448_eddsa), Some(TpmtSigScheme::Eddsa)),
            Some(TpmiAlgHash::Sha256)
        );

        let ed448_hasheddsa = edwards_signer(TpmEccCurve::Curve448, Some(TpmtEccScheme::HashEddsa));
        assert_eq!(
            attest_hash_alg(Some(&ed448_hasheddsa), Some(TpmtSigScheme::HashEddsa)),
            None
        );
    }
}
