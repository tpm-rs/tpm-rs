//! Shared attestation signing helpers used by `TPM2_NV_Certify`.

use tpm2::crypto::{Crypto, CryptoError, HashContext, SignatureBuffer, hash, hmac, kdfa};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Name, Tpm2bData, TpmEccCurve, TpmaObject, TpmiAlgHash, TpmsClockInfo, TpmtEccScheme,
    TpmtKeyedHashScheme, TpmtRsaScheme, TpmtSigScheme, TpmtSignature,
};

use crate::Engine;
use crate::object::{LoadedObject, ObjectKey};
use crate::platform::Platform;

/// Hash algorithm used for attestation obfuscation (`CONTEXT_INTEGRITY_HASH_ALG`).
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

/// Header fields shared by `TPMS_ATTEST` structures.
pub(crate) struct AttestHeader<'a> {
    pub(crate) qualified_signer: Name<'a>,
    pub(crate) extra_data: Tpm2bData<'a>,
    pub(crate) clock_info: TpmsClockInfo,
    pub(crate) firmware_version: u64,
}

const fn normalize_hierarchy(h: Handle) -> Handle {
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

/// Returns the hash algorithm of an attestation digest (`AttestHashAlg`): the
/// hash of `scheme`, or for hashless schemes the HashML-DSA pre-hash algorithm
/// or the signer's `nameAlg` (v185 errata §2.7).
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

enum KeySignScheme {
    Null,
    Sign(TpmtSigScheme),
    NonSign,
}

/// Validates that `signer` (when `Some`) is a signing object (`IsSigningObject`)
/// and selects the signing scheme (`SelectAttestSignScheme`).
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

    if !signer.object_attributes.contains(TpmaObject::SIGN_ENCRYPT)
        || matches!(signer.key, ObjectKey::Sym | ObjectKey::Mlkem { .. })
    {
        return Err(TpmRc::KEY.with(sign_pos));
    }

    let scheme_err = TpmRc::SCHEME.with(scheme_pos);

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
        (KeySignScheme::Null, None) => return Err(scheme_err),
        (KeySignScheme::Null, Some(input)) => input,
        (KeySignScheme::NonSign, _) => return Err(scheme_err),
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
    /// Looks up a loaded object by `handle`, returning `TPM_RC_HANDLE + pos` if absent.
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

    fn clock_info(&self) -> TpmsClockInfo {
        TpmsClockInfo {
            clock: self.state.nv.orderly.clock,
            reset_count: self.state.nv.persistent.reset_count,
            restart_count: self.state.nv.reset.restart_count,
            safe: self.state.nv.orderly.clock_safe,
        }
    }

    /// Populates the common [`TpmsAttest`](tpm2::TpmsAttest) header fields (`FillInAttestInfo`).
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

        state.nv.persistent.orderly_state = None;
        Ok(Some(signature))
    }
}
