//! Shared attestation, credential protection, PCR digest, and ticket helpers.
//!
//! Ported from the `exp` branch and adapted to `tpm2::crypto` and the
//! allocation-free `tpm2-engine` architecture.

use core::ffi::CStr;

use tpm2::crypto::{
    Crypto, CryptoError, EccCoordBuffer, EccPrivateKey, EccPublicKey, HashContext,
    MlkemPubKeyBuffer, MlkemSharedSecretBuffer, Rng, RsaEncryptScheme, RsaModulusBuffer,
    SignatureBuffer, hash, hmac, kdfa, kdfe,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Marshal, Name, Tpm2bData, Tpm2bEncryptedSecret, Tpm2bKemCiphertext, TpmEccCurve,
    TpmaObject, TpmiAlgHash, TpmiMlkemParms, TpmiRsaKeyBits, TpmlPcrSelection, TpmsClockInfo,
    TpmsEccPoint, TpmsPcrSelect, TpmsPcrSelection, TpmtEccScheme, TpmtKeyedHashScheme,
    TpmtRsaScheme, TpmtSigScheme, TpmtSignature, Unmarshal,
};

use crate::Engine;
use crate::object::{LoadedObject, ObjectKey};
use crate::platform::Platform;
use crate::state::PROOF_SIZE;

/// Hash algorithm used for context/ticket integrity HMACs and attestation
/// obfuscation (`CONTEXT_INTEGRITY_HASH_ALG`).
pub(crate) const CONTEXT_INTEGRITY_HASH_ALG: TpmiAlgHash = TpmiAlgHash::Sha256;

/// Maps a [`CryptoError`] to `unsupported` when the backend does not implement
/// the requested algorithm/mode/scheme, or [`TpmRc::FAILURE`] on an internal
/// cryptographic error.
pub(crate) const fn map_crypto_err(err: CryptoError, unsupported: TpmRc) -> TpmRc {
    match err {
        CryptoError::Unsupported => unsupported,
        CryptoError::Internal => TpmRc::FAILURE,
    }
}

/// Header fields shared by all `TPMS_ATTEST` structures.
pub(crate) struct AttestHeader<'a> {
    pub(crate) qualified_signer: Name<'a>,
    pub(crate) extra_data: Tpm2bData<'a>,
    pub(crate) clock_info: TpmsClockInfo,
    pub(crate) firmware_version: u64,
}

/// Normalizes a firmware-limited or SVN-limited hierarchy handle to its base
/// hierarchy handle (`RH_OWNER`, `RH_ENDORSEMENT`, `RH_PLATFORM`, or `RH_NULL`).
pub(crate) const fn normalize_hierarchy(h: Handle) -> Handle {
    match h {
        Handle::RH_FW_OWNER => Handle::RH_OWNER,
        Handle::RH_FW_ENDORSEMENT => Handle::RH_ENDORSEMENT,
        Handle::RH_FW_PLATFORM => Handle::RH_PLATFORM,
        Handle::RH_FW_NULL => Handle::RH_NULL,
        _ if h.0 >= Handle::RH_SVN_OWNER_BASE.0 && h.0 <= Handle::RH_SVN_OWNER_BASE.0 + 0xFFFF => {
            Handle::RH_OWNER
        }
        _ if h.0 >= Handle::RH_SVN_ENDORSEMENT_BASE.0
            && h.0 <= Handle::RH_SVN_ENDORSEMENT_BASE.0 + 0xFFFF =>
        {
            Handle::RH_ENDORSEMENT
        }
        _ if h.0 >= Handle::RH_SVN_PLATFORM_BASE.0
            && h.0 <= Handle::RH_SVN_PLATFORM_BASE.0 + 0xFFFF =>
        {
            Handle::RH_PLATFORM
        }
        _ if h.0 >= Handle::RH_SVN_NULL_BASE.0 && h.0 <= Handle::RH_SVN_NULL_BASE.0 + 0xFFFF => {
            Handle::RH_NULL
        }
        _ => h,
    }
}

/// Returns the hash algorithm carried by a [`TpmtSigScheme`], if any.
pub(crate) const fn sig_scheme_hash(scheme: TpmtSigScheme) -> Option<TpmiAlgHash> {
    match scheme {
        TpmtSigScheme::Hmac(h)
        | TpmtSigScheme::Rsassa(h)
        | TpmtSigScheme::Rsapss(h)
        | TpmtSigScheme::Ecdsa(h)
        | TpmtSigScheme::Sm2(h)
        | TpmtSigScheme::Ecschnorr(h) => Some(h),
        TpmtSigScheme::Ecdaa(s) => Some(s.hash_alg),
        TpmtSigScheme::Eddsa
        | TpmtSigScheme::HashEddsa
        | TpmtSigScheme::Mldsa
        | TpmtSigScheme::HashMldsa => None,
    }
}

/// Returns the hash algorithm of the digest an attestation command computes
/// (the PCR digest of `TPM2_Quote`, C `AttestHashAlg()`): the hash of the
/// selected `scheme` or, for a scheme without one, the HashML-DSA key's
/// pre-hash algorithm or the signing key's `nameAlg` (v185 errata).
pub(crate) const fn attest_hash_alg<C: Crypto>(
    signer: Option<&LoadedObject<C>>,
    scheme: Option<TpmtSigScheme>,
) -> Option<TpmiAlgHash> {
    if let Some(s) = scheme
        && let Some(hash) = sig_scheme_hash(s)
    {
        return Some(hash);
    }
    let Some(signer) = signer else {
        return None;
    };
    match &signer.key {
        ObjectKey::HashMldsa { parms, .. } => Some(parms.hash_alg),
        _ => signer.name_alg,
    }
}

enum KeySignScheme {
    Null,
    Sign(TpmtSigScheme),
    NonSign,
}

/// Validates that `alg` is implemented by `C`, returning `TPM_RC_HASH + pos` if
/// unsupported or `TPM_RC_FAILURE` on an internal crypto error.
pub(crate) fn check_hash_supported<C: Crypto>(
    alg: TpmiAlgHash,
    pos: Position,
) -> Result<(), TpmRc> {
    HashContext::<C>::new(alg)
        .map(|_| ())
        .map_err(|e| map_crypto_err(e, TpmRc::HASH.with(pos)))
}

/// Validates that `signer` (when `Some`) is a signing object (`IsSigningObject`)
/// and selects the signing scheme (`CryptSelectSignScheme`).
///
/// - If `in_scheme` carries a hash algorithm unsupported by `C`, returns
///   `TPM_RC_HASH + scheme_pos` (even when `signer` is `None`).
/// - If `signer` is `None` (`TPM_RH_NULL`), returns `Ok(None)`.
/// - If `signer` is not a signing object, returns `TPM_RC_KEY + sign_pos`.
/// - If `in_scheme` conflicts with the key's default scheme or key type,
///   returns `TPM_RC_SCHEME + scheme_pos`.
pub(crate) fn resolve_attest_scheme<C: Crypto>(
    signer: Option<&LoadedObject<C>>,
    in_scheme: Option<TpmtSigScheme>,
    sign_pos: Position,
    scheme_pos: Position,
) -> Result<Option<TpmtSigScheme>, TpmRc> {
    if let Some(h) = in_scheme.and_then(sig_scheme_hash) {
        check_hash_supported::<C>(h, scheme_pos)?;
    }

    let Some(signer) = signer else {
        return Ok(None);
    };

    // IsSigningObject()
    if !signer.object_attributes.contains(TpmaObject::SIGN_ENCRYPT)
        || matches!(signer.key, ObjectKey::Sym | ObjectKey::Mlkem { .. })
    {
        return Err(TpmRc::KEY.with(sign_pos));
    }

    let scheme_err = TpmRc::SCHEME.with(scheme_pos);

    // ML-DSA and HashML-DSA keys have an immutable signing scheme.
    let immutable = match &signer.key {
        ObjectKey::Mldsa { .. } => Some(TpmtSigScheme::Mldsa),
        ObjectKey::HashMldsa { .. } => Some(TpmtSigScheme::HashMldsa),
        _ => None,
    };
    if let Some(key_scheme) = immutable {
        return match in_scheme {
            Some(input) if input.scheme() != key_scheme.scheme() => Err(scheme_err),
            _ => Ok(Some(key_scheme)),
        };
    }

    let key_scheme = match &signer.key {
        ObjectKey::Rsa { parms, .. } => match parms.scheme {
            None => KeySignScheme::Null,
            Some(TpmtRsaScheme::Rsassa(h)) => KeySignScheme::Sign(TpmtSigScheme::Rsassa(h)),
            Some(TpmtRsaScheme::Rsapss(h)) => KeySignScheme::Sign(TpmtSigScheme::Rsapss(h)),
            Some(_) => KeySignScheme::NonSign,
        },
        ObjectKey::Ecc { parms, .. } => match parms.scheme {
            None => KeySignScheme::Null,
            Some(TpmtEccScheme::Ecdsa(h)) => KeySignScheme::Sign(TpmtSigScheme::Ecdsa(h)),
            Some(TpmtEccScheme::Ecdaa(s)) => KeySignScheme::Sign(TpmtSigScheme::Ecdaa(s)),
            Some(TpmtEccScheme::Sm2(h)) => KeySignScheme::Sign(TpmtSigScheme::Sm2(h)),
            Some(TpmtEccScheme::Ecschnorr(h)) => KeySignScheme::Sign(TpmtSigScheme::Ecschnorr(h)),
            Some(TpmtEccScheme::Eddsa) => KeySignScheme::Sign(TpmtSigScheme::Eddsa),
            Some(TpmtEccScheme::HashEddsa) => KeySignScheme::Sign(TpmtSigScheme::HashEddsa),
            Some(_) => KeySignScheme::NonSign,
        },
        ObjectKey::KeyedHash { scheme, .. } => match scheme {
            None => KeySignScheme::Null,
            Some(TpmtKeyedHashScheme::Hmac(h)) => KeySignScheme::Sign(TpmtSigScheme::Hmac(*h)),
            Some(_) => KeySignScheme::NonSign,
        },
        _ => return Err(scheme_err),
    };

    let selected = match (key_scheme, in_scheme) {
        // Input and default cannot both be NULL.
        (KeySignScheme::Null, None) => return Err(scheme_err),
        (KeySignScheme::Null, Some(input)) => input,
        // A non-signing default cannot be overridden or matched.
        (KeySignScheme::NonSign, _) => return Err(scheme_err),
        // Split-signing default requires caller-provided commit count.
        (KeySignScheme::Sign(TpmtSigScheme::Ecdaa(_)), None) => return Err(scheme_err),
        (KeySignScheme::Sign(default), None) => default,
        (KeySignScheme::Sign(default), Some(input)) => {
            if default.scheme() != input.scheme()
                || sig_scheme_hash(default) != sig_scheme_hash(input)
            {
                return Err(scheme_err);
            }
            input
        }
    };

    let valid_for_type = match (&signer.key, selected) {
        (ObjectKey::Rsa { .. }, TpmtSigScheme::Rsassa(_) | TpmtSigScheme::Rsapss(_))
        | (ObjectKey::KeyedHash { .. }, TpmtSigScheme::Hmac(_)) => true,
        (ObjectKey::Ecc { parms, .. }, scheme) => match parms.curve_id {
            TpmEccCurve::Curve25519 | TpmEccCurve::Curve448 => {
                matches!(scheme, TpmtSigScheme::Eddsa | TpmtSigScheme::HashEddsa)
            }
            _ => matches!(
                scheme,
                TpmtSigScheme::Ecdsa(_)
                    | TpmtSigScheme::Ecdaa(_)
                    | TpmtSigScheme::Sm2(_)
                    | TpmtSigScheme::Ecschnorr(_)
            ),
        },
        _ => false,
    };
    if !valid_for_type {
        return Err(scheme_err);
    }

    Ok(Some(selected))
}

impl<P: Platform> Engine<'_, P> {
    /// Looks up a loaded object by `handle`, returning `TPM_RC_HANDLE + pos` if
    /// not loaded.
    pub(crate) fn resolve_object(
        &self,
        handle: Handle,
        pos: Position,
    ) -> Result<&LoadedObject<P::Crypto>, TpmRc> {
        self.state
            .objects
            .get(handle)
            .ok_or_else(|| TpmRc::HANDLE.with(pos))
    }

    /// Returns the hierarchy proof for `hierarchy` (normalized for limited
    /// hierarchies).
    pub(crate) fn resolve_hierarchy_proof(&self, hierarchy: Handle) -> &[u8; PROOF_SIZE] {
        match normalize_hierarchy(hierarchy) {
            Handle::RH_OWNER => &self.state.nv.persistent.sh_proof,
            Handle::RH_ENDORSEMENT => &self.state.nv.persistent.eh_proof,
            Handle::RH_PLATFORM => &self.state.nv.persistent.ph_proof,
            _ => &self.state.null_proof,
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
        let proof = self.resolve_hierarchy_proof(hierarchy);
        let tag_bytes = 0x8021u16.to_be_bytes();
        let mut mac_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let mac = hmac::<P::Crypto>(
            CONTEXT_INTEGRITY_HASH_ALG,
            proof,
            &[&tag_bytes, object_name, creation_hash],
            &mut mac_buf,
        )
        .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
        let len = mac.digest().len();
        Ok((mac_buf, len))
    }

    /// Returns the current [`TpmsClockInfo`].
    pub(crate) fn clock_info(&self) -> TpmsClockInfo {
        TpmsClockInfo {
            clock: self.state.nv.orderly.clock,
            reset_count: self.state.nv.persistent.reset_count,
            restart_count: self.state.nv.reset.restart_count,
            safe: self.state.nv.orderly.clock_safe,
        }
    }

    /// Populates the common [`TpmsAttest`] header fields (`FillInAttestInfo`).
    ///
    /// When the signer is `TPM_RH_NULL` or outside the Endorsement/Platform
    /// hierarchies, obfuscates `firmware_version`, `reset_count`, and
    /// `restart_count` via `KDFa(CONTEXT_INTEGRITY_HASH_ALG, shProof, "OBFUSCATE",
    /// qualifiedSigner, NULL, 128)`.
    pub(crate) fn compute_attest_fields<'c>(
        &self,
        signer: Option<&'c LoadedObject<P::Crypto>>,
        scheme: Option<TpmtSigScheme>,
        qualifying_data: Tpm2bData<'c>,
    ) -> Result<AttestHeader<'c>, TpmRc> {
        let is_anonymous = matches!(scheme, Some(TpmtSigScheme::Ecdaa(_)));
        let qualified_signer = match signer {
            None => Name::Handle(Handle::RH_NULL),
            Some(_) if is_anonymous => Name::Empty,
            Some(s) => s.qualified_name.as_name(),
        };

        let extra_data = if is_anonymous {
            Tpm2bData::new(&[]).ok_or(TpmRc::FAILURE)?
        } else {
            qualifying_data
        };

        let mut clock_info = self.clock_info();
        let mut firmware_version = self.platform.firmware_version();

        let needs_obfuscation = match signer {
            None => true,
            Some(s) => {
                let base = normalize_hierarchy(s.hierarchy);
                base != Handle::RH_ENDORSEMENT && base != Handle::RH_PLATFORM
            }
        };
        if needs_obfuscation {
            let mut signer_name_buf = [0u8; Name::MAX_BYTES];
            let signer_name = qualified_signer.to_bytes(&mut signer_name_buf);
            let mut obfuscation = [0u8; 16];
            kdfa::<P::Crypto>(
                CONTEXT_INTEGRITY_HASH_ALG,
                &self.state.nv.persistent.sh_proof,
                c"OBFUSCATE",
                (signer_name, &[]),
                &mut obfuscation,
            )
            .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
            let obf0 = u64::from_le_bytes(obfuscation[..8].try_into().unwrap());
            let obf1 = u64::from_le_bytes(obfuscation[8..].try_into().unwrap());
            firmware_version = firmware_version.wrapping_add(obf0);
            clock_info.reset_count = clock_info.reset_count.wrapping_add((obf1 >> 32) as u32);
            clock_info.restart_count = clock_info.restart_count.wrapping_add(obf1 as u32);
        }

        Ok(AttestHeader {
            qualified_signer,
            extra_data,
            clock_info,
            firmware_version,
        })
    }

    /// Signs a marshaled `TPMS_ATTEST` block (`SignAttestInfo`).
    ///
    /// Returns `Ok(None)` when `signer_handle` is `None` (`TPM_RH_NULL`). On a
    /// signed attestation, clears `orderly_state` because the attestation
    /// exposes the current clock.
    pub(crate) fn sign_attestation_block<'a>(
        &mut self,
        signer_handle: Option<Handle>,
        scheme: Option<TpmtSigScheme>,
        attest_bytes: &[u8],
        sig_buf: &'a mut SignatureBuffer,
    ) -> Result<Option<TpmtSignature<'a>>, TpmRc> {
        let Some(handle) = signer_handle else {
            return Ok(None);
        };
        let scheme = scheme.ok_or_else(|| TpmRc::SCHEME.to_rc())?;
        let state = &mut *self.state;
        let signer = state.objects.get(handle).ok_or(TpmRc::FAILURE)?;

        let signature = match (&signer.key, scheme) {
            (
                ObjectKey::KeyedHash {
                    secret, secret_len, ..
                },
                TpmtSigScheme::Hmac(hash_alg),
            ) => {
                let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
                let digest = hash::<P::Crypto>(hash_alg, &[attest_bytes], &mut digest_buf)
                    .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
                let mac = hmac::<P::Crypto>(
                    hash_alg,
                    &secret[..*secret_len],
                    &[digest.digest()],
                    sig_buf,
                )
                .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
                TpmtSignature::Hmac(mac)
            }
            (ObjectKey::Mldsa { private, .. }, TpmtSigScheme::Mldsa) => {
                let priv_key = private.as_ref().ok_or(TpmRc::KEY.to_rc())?;
                priv_key
                    .sign_message(&mut state.rng, &[], &[attest_bytes], sig_buf)
                    .map_err(|e| map_crypto_err(e, TpmRc::SCHEME.to_rc()))?
            }
            (ObjectKey::HashMldsa { parms, private, .. }, TpmtSigScheme::HashMldsa) => {
                let priv_key = private.as_ref().ok_or(TpmRc::KEY.to_rc())?;
                let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
                let digest = hash::<P::Crypto>(parms.hash_alg, &[attest_bytes], &mut digest_buf)
                    .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
                priv_key
                    .sign_prehash(
                        &mut state.rng,
                        parms.hash_alg,
                        &[],
                        digest.digest(),
                        sig_buf,
                    )
                    .map_err(|e| map_crypto_err(e, TpmRc::SCHEME.to_rc()))?
            }
            (
                ObjectKey::Rsa { private, .. },
                TpmtSigScheme::Rsassa(hash_alg) | TpmtSigScheme::Rsapss(hash_alg),
            ) => {
                let priv_key = private.as_ref().ok_or(TpmRc::KEY.to_rc())?;
                let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
                let digest = hash::<P::Crypto>(hash_alg, &[attest_bytes], &mut digest_buf)
                    .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
                priv_key
                    .sign(&mut state.rng, scheme, digest.digest(), sig_buf)
                    .map_err(|e| map_crypto_err(e, TpmRc::SCHEME.to_rc()))?
            }
            (
                ObjectKey::Ecc { private, .. },
                TpmtSigScheme::Ecdsa(hash_alg) | TpmtSigScheme::Sm2(hash_alg),
            ) => {
                let priv_key = private.as_ref().ok_or(TpmRc::KEY.to_rc())?;
                let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
                let digest = hash::<P::Crypto>(hash_alg, &[attest_bytes], &mut digest_buf)
                    .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
                priv_key
                    .sign(&mut state.rng, scheme, digest.digest(), sig_buf)
                    .map_err(|e| map_crypto_err(e, TpmRc::SCHEME.to_rc()))?
            }
            (ObjectKey::Ecc { private, .. }, TpmtSigScheme::Eddsa) => {
                let priv_key = private.as_ref().ok_or(TpmRc::KEY.to_rc())?;
                priv_key
                    .sign_message(&[attest_bytes], sig_buf)
                    .map_err(|e| map_crypto_err(e, TpmRc::SCHEME.to_rc()))?
            }
            (ObjectKey::Ecc { parms, private, .. }, TpmtSigScheme::HashEddsa) => {
                if parms.curve_id != TpmEccCurve::Curve25519 {
                    return Err(TpmRc::SCHEME.to_rc());
                }
                let priv_key = private.as_ref().ok_or(TpmRc::KEY.to_rc())?;
                let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
                let digest =
                    hash::<P::Crypto>(TpmiAlgHash::Sha512, &[attest_bytes], &mut digest_buf)
                        .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
                priv_key
                    .sign(
                        &mut state.rng,
                        TpmtSigScheme::HashEddsa,
                        digest.digest(),
                        sig_buf,
                    )
                    .map_err(|e| map_crypto_err(e, TpmRc::SCHEME.to_rc()))?
            }
            _ => return Err(TpmRc::SCHEME.to_rc()),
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
        let name_alg = protector.name_alg.ok_or(TpmRc::HASH.to_rc())?;
        let digest_size = name_alg.digest_size();

        match &protector.key {
            ObjectKey::Rsa { parms, public, .. } => {
                let hash_alg = match parms.scheme {
                    None => name_alg,
                    Some(TpmtRsaScheme::Oaep(h)) => h,
                    Some(_) => return Err(TpmRc::SCHEME.to_rc()),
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
                    .map_err(|e| map_crypto_err(e, TpmRc::SCHEME.to_rc()))?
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
                    .map_err(|e| map_crypto_err(e, TpmRc::CURVE.to_rc()))?;
                let eph_priv =
                    EccPrivateKey::<P::Crypto>::generate(&mut state.rng, parms.curve_id, None)
                        .map_err(|e| map_crypto_err(e, TpmRc::CURVE.to_rc()))?;
                let mut eph_x: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
                let mut eph_y: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
                let eph_point = eph_priv
                    .point(&mut eph_x, &mut eph_y)
                    .map_err(|e| map_crypto_err(e, TpmRc::CURVE.to_rc()))?;
                let mut z_x: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
                let mut z_y: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
                let z = eph_priv
                    .ecdh(public, &mut z_x, &mut z_y)
                    .map_err(|e| map_crypto_err(e, TpmRc::CURVE.to_rc()))?
                    .ok_or(TpmRc::KEY.to_rc())?;
                kdfe::<P::Crypto>(
                    name_alg,
                    z.x.as_slice(),
                    label,
                    (eph_point.x.as_slice(), parent_point.x.as_slice()),
                    &mut seed[..digest_size],
                )
                .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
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
                    .map_err(|e| map_crypto_err(e, TpmRc::PARMS.to_rc()))?;
                let mut ss_buf: MlkemSharedSecretBuffer =
                    [0u8; TpmiMlkemParms::SHARED_SECRET_BYTES];
                let (ct, ss) = public
                    .encapsulate(&mut state.rng, secret_out, &mut ss_buf)
                    .map_err(|e| map_crypto_err(e, TpmRc::PARMS.to_rc()))?;
                let ct_len = ct.as_slice().len();
                kdfa::<P::Crypto>(
                    name_alg,
                    ss.as_slice(),
                    label,
                    (ct.as_slice(), pub_bytes.as_slice()),
                    &mut seed[..digest_size],
                )
                .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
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
        let name_alg = protector.name_alg.ok_or(TpmRc::HASH.to_rc())?;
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
                    Some(_) => return Err(TpmRc::SCHEME.to_rc()),
                };
                let hash_digest_size = hash_alg.digest_size();
                let mut mod_buf: RsaModulusBuffer = [0u8; TpmiRsaKeyBits::MAX_PUB_KEY_BYTES];
                let modulus = public
                    .modulus(&mut mod_buf)
                    .map_err(|e| map_crypto_err(e, TpmRc::KEY_SIZE.to_rc()))?;
                // Distinguish wrong length / >= modulus (`TPM_RC_SIZE`) from OAEP
                // decode errors (`TPM_RC_VALUE`), since `RsaPrivateKey::decrypt`
                // collapses both into `Ok(None)`.
                if secret.len() != modulus.as_slice().len() || secret >= modulus.as_slice() {
                    return Err(TpmRc::SIZE.to_rc());
                }
                let priv_key = private.as_ref().ok_or(TpmRc::KEY.to_rc())?;
                let mut plaintext: RsaModulusBuffer = [0u8; TpmiRsaKeyBits::MAX_PUB_KEY_BYTES];
                let decrypted = priv_key
                    .decrypt(
                        &mut state.rng,
                        RsaEncryptScheme::Oaep {
                            hash: hash_alg,
                            label: Some(label),
                        },
                        secret,
                        &mut plaintext,
                    )
                    .map_err(|e| map_crypto_err(e, TpmRc::SCHEME.to_rc()))?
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
                let parent_priv = private.as_ref().ok_or(TpmRc::KEY.to_rc())?;
                let mut parent_x: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
                let mut parent_y: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
                let parent_point = public
                    .point(&mut parent_x, &mut parent_y)
                    .map_err(|e| map_crypto_err(e, TpmRc::CURVE.to_rc()))?;
                // Unmarshal the ephemeral point from the front of `secret`,
                // ignoring trailing bytes (matching C `CryptSecretDecrypt`).
                let mut slice = secret;
                let eph_point = TpmsEccPoint::unmarshal(&mut slice).map_err(|e| e.to_rc())?;
                let eph_pub = EccPublicKey::<P::Crypto>::load(parms.curve_id, None, eph_point)
                    .map_err(|e| map_crypto_err(e, TpmRc::CURVE.to_rc()))?
                    .ok_or(TpmRc::ECC_POINT.to_rc())?;
                let mut z_x: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
                let mut z_y: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
                let low_order_rc = match parms.curve_id {
                    // Per Spec Bug 5, an all-zero X25519/X448 shared secret is
                    // treated as an off-curve point (`TPM_RC_ECC_POINT`).
                    TpmEccCurve::Curve25519 | TpmEccCurve::Curve448 => TpmRc::ECC_POINT.to_rc(),
                    _ => TpmRc::NO_RESULT,
                };
                let z = parent_priv
                    .ecdh(&eph_pub, &mut z_x, &mut z_y)
                    .map_err(|e| map_crypto_err(e, TpmRc::CURVE.to_rc()))?
                    .ok_or(low_order_rc)?;
                kdfe::<P::Crypto>(
                    name_alg,
                    z.x.as_slice(),
                    label,
                    (eph_point.x.as_slice(), parent_point.x.as_slice()),
                    &mut seed[..digest_size],
                )
                .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
                Ok(digest_size)
            }
            ObjectKey::Mlkem {
                public, private, ..
            } => {
                let priv_key = private.as_ref().ok_or(TpmRc::KEY.to_rc())?;
                let ct = Tpm2bKemCiphertext::new(secret).ok_or(TpmRc::VALUE.to_rc())?;
                let mut ss_buf: MlkemSharedSecretBuffer =
                    [0u8; TpmiMlkemParms::SHARED_SECRET_BYTES];
                let ss = priv_key
                    .decapsulate(ct, &mut ss_buf)
                    .map_err(|e| map_crypto_err(e, TpmRc::PARMS.to_rc()))?
                    .ok_or(TpmRc::PARMS.to_rc())?;
                let mut pk_buf: MlkemPubKeyBuffer = [0u8; TpmiMlkemParms::MAX_PUB_KEY_BYTES];
                let pub_bytes = public
                    .public(&mut pk_buf)
                    .map_err(|e| map_crypto_err(e, TpmRc::PARMS.to_rc()))?;
                kdfa::<P::Crypto>(
                    name_alg,
                    ss.as_slice(),
                    label,
                    (secret, pub_bytes.as_slice()),
                    &mut seed[..digest_size],
                )
                .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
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
        let allocation = self.state.nv.persistent.pcr_allocated.as_slice();
        let mut out = [TpmsPcrSelection {
            hash: TpmiAlgHash::Sha256,
            selection: TpmsPcrSelect::default(),
        }; TpmlPcrSelection::CAP];
        let mut count = 0;

        for in_sel in pcr_select.as_slice() {
            let requested = in_sel.selection.pcrs();
            let mut bytes = [0u8; TpmsPcrSelect::MAX];
            if let Some(alloc) = allocation.iter().find(|a| a.hash == in_sel.hash) {
                let alloc_bits = alloc.selection.pcrs();
                for (i, byte) in bytes.iter_mut().enumerate().take(requested.len()) {
                    *byte = requested[i] & alloc_bits.get(i).copied().unwrap_or(0);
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
            .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
        let filtered = self.filter_pcr_selection(pcr_select);

        for in_sel in filtered.as_slice() {
            let selected = in_sel.selection.pcrs();
            for pcr in 0..TpmsPcrSelect::PLATFORM_PCRS {
                let byte_idx = pcr / 8;
                let bit_idx = pcr % 8;
                if byte_idx < selected.len() && (selected[byte_idx] & (1 << bit_idx)) != 0 {
                    let digest_bytes = self
                        .state
                        .pcrs
                        .pcr_value(in_sel.hash, pcr)
                        .ok_or(TpmRc::HASH.to_rc())?;
                    ctx.update(digest_bytes)
                        .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
                }
            }
        }

        let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let digest = ctx
            .finalize(&mut digest_buf)
            .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
        let len = digest.digest().len();
        Ok((digest_buf, len))
    }
}
