//! Shared attestation signing helpers used by `TPM2_NV_Certify`.

use tpm2::crypto::{Crypto, SignatureBuffer, check_hash_supported, hash, hmac};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Name, Tpm2bData, TpmEccCurve, TpmGenerated, TpmaObject, TpmiAlgHash, TpmsAttest,
    TpmsClockInfo, TpmsEccParms, TpmtEccScheme, TpmtKeyedHashScheme, TpmtRsaScheme, TpmtSigScheme,
    TpmtSignature,
};

use crate::Engine;
use crate::object::{LoadedObject, ObjectKey};
use crate::platform::Platform;

/// Returns the hash algorithm of an attestation digest (`AttestHashAlg`): the
/// hash of `scheme`, or for hashless schemes the pre-hash algorithm
/// (`HashML-DSA` `hashAlg`, or `SHA-512` for `Curve25519` `HashEdDSA`), or the
/// signer's `nameAlg` (v185 errata §2.7).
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
        _ => signer.name_alg,
    }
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
    if let Some(h) = in_scheme.and_then(TpmtSigScheme::hash_alg) {
        check_hash_supported::<C>(h)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(scheme_pos)))?;
    }

    let Some(signer) = signer else {
        return Ok(None);
    };

    if signer.sequence.is_some()
        || !signer.object_attributes.contains(TpmaObject::SIGN_ENCRYPT)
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
    fn clock_info(&self) -> TpmsClockInfo {
        TpmsClockInfo {
            clock: self.state.nv.orderly.clock,
            reset_count: self.state.nv.persistent.reset_count,
            restart_count: self.state.nv.reset.restart_count,
            safe: self.state.nv.orderly.clock_safe,
        }
    }

    /// Populates the common [`TpmsAttest`] header fields in place
    /// (`FillInAttestInfo`).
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
        if needs_obfuscation {
            attest
                .obfuscate::<P::Crypto>(
                    P::CONTEXT_INTEGRITY_HASH_ALG,
                    &self.state.nv.persistent.sh_proof,
                )
                .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
        }

        Ok(())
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
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                let mac = hmac::<P::Crypto>(
                    hash_alg,
                    &secret[..*secret_len],
                    &[digest.digest()],
                    sig_buf,
                )
                .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                TpmtSignature::Hmac(mac)
            }
            (ObjectKey::Mldsa { private, .. }, TpmtSigScheme::Mldsa) => {
                let priv_key = private.as_ref().ok_or(TpmRc::KEY.to_rc())?;
                priv_key
                    .sign_message(&mut state.rng, &[], &[attest_bytes], sig_buf)
                    .map_err(|e| e.map_unsupported(TpmRc::SCHEME.to_rc()))?
            }
            (ObjectKey::HashMldsa { parms, private, .. }, TpmtSigScheme::HashMldsa) => {
                let priv_key = private.as_ref().ok_or(TpmRc::KEY.to_rc())?;
                let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
                let digest = hash::<P::Crypto>(parms.hash_alg, &[attest_bytes], &mut digest_buf)
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                priv_key
                    .sign_prehash(
                        &mut state.rng,
                        parms.hash_alg,
                        &[],
                        digest.digest(),
                        sig_buf,
                    )
                    .map_err(|e| e.map_unsupported(TpmRc::SCHEME.to_rc()))?
            }
            (
                ObjectKey::Rsa { private, .. },
                TpmtSigScheme::Rsassa(hash_alg) | TpmtSigScheme::Rsapss(hash_alg),
            ) => {
                let priv_key = private.as_ref().ok_or(TpmRc::KEY.to_rc())?;
                let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
                let digest = hash::<P::Crypto>(hash_alg, &[attest_bytes], &mut digest_buf)
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                priv_key
                    .sign(&mut state.rng, scheme, digest.digest(), sig_buf)
                    .map_err(|e| e.map_unsupported(TpmRc::SCHEME.to_rc()))?
            }
            (
                ObjectKey::Ecc { private, .. },
                TpmtSigScheme::Ecdsa(hash_alg) | TpmtSigScheme::Sm2(hash_alg),
            ) => {
                let priv_key = private.as_ref().ok_or(TpmRc::KEY.to_rc())?;
                let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
                let digest = hash::<P::Crypto>(hash_alg, &[attest_bytes], &mut digest_buf)
                    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                priv_key
                    .sign(&mut state.rng, scheme, digest.digest(), sig_buf)
                    .map_err(|e| e.map_unsupported(TpmRc::SCHEME.to_rc()))?
            }
            (ObjectKey::Ecc { private, .. }, TpmtSigScheme::Eddsa) => {
                let priv_key = private.as_ref().ok_or(TpmRc::KEY.to_rc())?;
                priv_key
                    .sign_message(&[attest_bytes], sig_buf)
                    .map_err(|e| e.map_unsupported(TpmRc::SCHEME.to_rc()))?
            }
            (ObjectKey::Ecc { parms, private, .. }, TpmtSigScheme::HashEddsa) => {
                if parms.curve_id != TpmEccCurve::Curve25519 {
                    return Err(TpmRc::SCHEME.to_rc());
                }
                let priv_key = private.as_ref().ok_or(TpmRc::KEY.to_rc())?;
                let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
                let digest =
                    hash::<P::Crypto>(TpmiAlgHash::Sha512, &[attest_bytes], &mut digest_buf)
                        .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                priv_key
                    .sign(
                        &mut state.rng,
                        TpmtSigScheme::HashEddsa,
                        digest.digest(),
                        sig_buf,
                    )
                    .map_err(|e| e.map_unsupported(TpmRc::SCHEME.to_rc()))?
            }
            _ => return Err(TpmRc::SCHEME.to_rc()),
        };

        state.nv.persistent.orderly_state = None;
        Ok(Some(signature))
    }
}

#[cfg(test)]
mod tests {
    use tpm2::crypto::backend::{
        Cmac, Ecc, EdwardsCurve, Hash, Hmac, Mldsa, Mlkem, PrivateKey, Random, Rsa, Symmetric,
    };
    use tpm2::crypto::{Crypto, CryptoError, Drbg, EccPublicKey, Rng};
    use tpm2::errors::{Position, TpmRc};
    use tpm2::{
        Handle, NameBuf, TpmEccCurve, TpmaObject, TpmiAlgHash, TpmsEccParms, TpmtEccScheme,
        TpmtSigScheme,
    };

    use super::{attest_hash_alg, resolve_attest_scheme};
    use crate::object::{LoadedObject, ObjectKey};
    use crate::state::AuthBuf;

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

    struct StubCrypto;

    impl Random for StubCrypto {
        type Rng = StubRng;
        type Drbg = StubRng;
    }

    impl Hash for StubCrypto {
        type Sha1 = !;
        type Sha256 = !;
        type Sha384 = !;
        type Sha512 = !;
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
        let public = match curve_id {
            TpmEccCurve::Curve25519 => EccPublicKey::Ed25519(StubEdwards),
            TpmEccCurve::Curve448 => EccPublicKey::Ed448(StubEdwards),
            _ => unreachable!(),
        };
        LoadedObject {
            handle: Handle(0x8000_0001),
            hierarchy: Handle::RH_ENDORSEMENT,
            object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::RESTRICTED,
            name_alg: Some(TpmiAlgHash::Sha256),
            name: NameBuf::default(),
            qualified_name: NameBuf::default(),
            auth_value: AuthBuf::default(),
            sequence: None,
            key: ObjectKey::Ecc {
                parms: TpmsEccParms {
                    symmetric: None,
                    scheme,
                    curve_id,
                    kdf: None,
                },
                public,
                private: None,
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
