//! Object template validation, key loading, cryptographic binding checks, and
//! key generation shared across `TPM2_CreatePrimary`, `TPM2_Create`,
//! `TPM2_Load`, `TPM2_LoadExternal`, and `TPM2_Import`.

use tpm2::crypto::backend::{PrivateKey, Random, Symmetric, SymmetricState};
use tpm2::crypto::{
    Crypto, CryptoError, EccCoordBuffer, EccPrivateKey, EccPublicKey, HmacContext,
    MAX_ECC_COORD_BYTES, MldsaPrivateKey, MldsaPubKeyBuffer, MldsaPublicKey, MlkemPrivateKey,
    MlkemPubKeyBuffer, MlkemPublicKey, Rng, RsaModulusBuffer, RsaPrivateKey, RsaPublicKey,
    any_ecdsa_supported, any_hash_mldsa_supported, any_weierstrass_ecc_supported,
    check_hash_supported, ecc_curve_supported, ecdsa_supported, eddsa_supported, hash,
    hash_supported, hmac_supported, mldsa_ext_mu_supported, mldsa_prehash_supported,
    montgomery_supported,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::limits::{SensitiveData, Tag};
use tpm2::{
    Alg, AlgSym, Handle, PublicParmsAndId, Tpm2b, Tpm2bDigest, Tpm2bPublic, Tpm2bPublicKeyMldsa,
    Tpm2bPublicKeyMlkem, Tpm2bPublicKeyRsa, Tpm2bSensitive, TpmEccCurve, TpmaObject,
    TpmiAlgCipherMode, TpmiAlgHash, TpmiMldsaParms, TpmiMlkemParms, TpmiRsaKeyBits,
    TpmlDigestValues, TpmlElement, TpmlPcrSelection, TpmsEccParms, TpmsEccPoint,
    TpmsHashMldsaParms, TpmsMldsaParms, TpmsMlkemParms, TpmsPcrSelect, TpmsPcrSelection,
    TpmsRsaParms, TpmtEccScheme, TpmtHa, TpmtKeyedHashScheme, TpmtPublic, TpmtRsaScheme,
    TpmtSensitive, TpmtSymDef, TpmtSymDefObject, TpmuSensitiveComposite, Unmarshal,
};
use zeroize::Zeroizing;

use crate::object::{DigestBuf, KeyedHashSecret, LoadedObject, ObjectKey, SeedBuf, SymKeySecret};

/// Entropy source for object key generation: non-deterministic RNG for
/// `TPM2_Create` or deterministic seeded DRBG for `TPM2_CreatePrimary`.
pub(crate) enum EntropySource<'a, C: Crypto> {
    Rng(&'a mut <C as Random>::Rng),
    Drbg(&'a mut <C as Random>::Drbg),
}

impl<C: Crypto> EntropySource<'_, C> {
    pub(crate) fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        match self {
            Self::Rng(r) => r.fill_bytes(out),
            Self::Drbg(d) => d.fill_bytes(out),
        }
    }

    pub(crate) fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        match self {
            Self::Rng(r) => r.stir_bytes(data),
            Self::Drbg(d) => d.stir_bytes(data),
        }
    }

    fn gen_rsa(
        &mut self,
        bits: TpmiRsaKeyBits,
        exponent: u32,
    ) -> Result<RsaPrivateKey<C>, CryptoError> {
        match self {
            Self::Rng(r) => RsaPrivateKey::generate(*r, bits, exponent),
            Self::Drbg(d) => RsaPrivateKey::generate_deterministic(*d, bits, exponent),
        }
    }

    fn gen_ecc(
        &mut self,
        curve: TpmEccCurve,
        scheme: Option<TpmtEccScheme>,
    ) -> Result<EccPrivateKey<C>, CryptoError> {
        match self {
            Self::Rng(r) => EccPrivateKey::generate(*r, curve, scheme),
            Self::Drbg(d) => EccPrivateKey::generate_deterministic(*d, curve, scheme),
        }
    }

    fn gen_mldsa(&mut self, parms: TpmiMldsaParms) -> Result<MldsaPrivateKey<C>, CryptoError> {
        match self {
            Self::Rng(r) => MldsaPrivateKey::generate(*r, parms),
            Self::Drbg(d) => MldsaPrivateKey::generate_deterministic(*d, parms),
        }
    }

    fn gen_mlkem(&mut self, parms: TpmiMlkemParms) -> Result<MlkemPrivateKey<C>, CryptoError> {
        match self {
            Self::Rng(r) => MlkemPrivateKey::generate(*r, parms),
            Self::Drbg(d) => MlkemPrivateKey::generate_deterministic(*d, parms),
        }
    }
}

/// Returns whether `C` supports symmetric cipher `alg` at compile time.
pub(crate) const fn sym_alg_supported<C: Symmetric>(alg: AlgSym) -> bool {
    match alg {
        AlgSym::Aes128 => <C as Symmetric>::Aes128::IS_SUPPORTED,
        AlgSym::Aes256 => <C as Symmetric>::Aes256::IS_SUPPORTED,
    }
}

/// Returns whether `C` supports at least one key size in symmetric cipher
/// family `alg` (`Alg::AES`).
const fn sym_family_supported<C: Symmetric>(alg: Alg) -> bool {
    match alg {
        Alg::AES => {
            <C as Symmetric>::Aes128::IS_SUPPORTED || <C as Symmetric>::Aes256::IS_SUPPORTED
        }
        _ => false,
    }
}

/// Validates that `C` supports symmetric cipher `alg`.
///
/// Maps an unsupported cipher family to `TPM_RC_SYMMETRIC` and an unsupported
/// key size within a supported family to `TPM_RC_VALUE` (Part 2 §11.1.1).
pub(crate) const fn check_sym_alg_supported<C: Crypto>(alg: AlgSym) -> Result<(), TpmRc> {
    if sym_alg_supported::<C>(alg) {
        Ok(())
    } else if sym_family_supported::<C>(alg.algorithm()) {
        Err(TpmRc::VALUE.to_rc())
    } else {
        Err(TpmRc::SYMMETRIC.to_rc())
    }
}

/// Returns whether `C` supports at least one hash algorithm for both `Hash`
/// and `Hmac`.
pub(crate) fn any_hash_and_hmac_supported<C: Crypto>() -> bool {
    TpmiAlgHash::ALL
        .iter()
        .copied()
        .any(|alg| hash_supported::<C>(alg) && hmac_supported::<C>(alg))
}

const fn rsa_key_bits_supported<C: Crypto>(key_bits: TpmiRsaKeyBits) -> bool {
    match key_bits {
        TpmiRsaKeyBits::Rsa2048 => C::Rsa2048::IS_SUPPORTED,
        TpmiRsaKeyBits::Rsa3072 => C::Rsa3072::IS_SUPPORTED,
        TpmiRsaKeyBits::Rsa4096 => C::Rsa4096::IS_SUPPORTED,
    }
}

const fn mldsa_parms_supported<C: Crypto>(parms: TpmiMldsaParms) -> bool {
    match parms {
        TpmiMldsaParms::Mldsa44 => C::Mldsa44::IS_SUPPORTED,
        TpmiMldsaParms::Mldsa65 => C::Mldsa65::IS_SUPPORTED,
        TpmiMldsaParms::Mldsa87 => C::Mldsa87::IS_SUPPORTED,
    }
}

const fn mlkem_parms_supported<C: Crypto>(parms: TpmiMlkemParms) -> bool {
    match parms {
        TpmiMlkemParms::Mlkem512 => C::Mlkem512::IS_SUPPORTED,
        TpmiMlkemParms::Mlkem768 => C::Mlkem768::IS_SUPPORTED,
        TpmiMlkemParms::Mlkem1024 => C::Mlkem1024::IS_SUPPORTED,
    }
}

/// Returns whether `C` supports at least one instantiation of the public
/// algorithm family `alg` (`TPMI_ALG_PUBLIC`, Part 2 §12.2.2).
pub(crate) fn public_type_supported<C: Crypto>(alg: Alg) -> bool {
    match alg {
        Alg::KEYEDHASH => true,
        Alg::SYMCIPHER => sym_family_supported::<C>(Alg::AES),
        Alg::RSA => {
            C::Rsa2048::IS_SUPPORTED || C::Rsa3072::IS_SUPPORTED || C::Rsa4096::IS_SUPPORTED
        }
        Alg::ECC => {
            C::NistP256::IS_SUPPORTED
                || C::NistP384::IS_SUPPORTED
                || C::NistP521::IS_SUPPORTED
                || C::Ed25519::IS_SUPPORTED
                || C::Ed448::IS_SUPPORTED
                || C::X25519::IS_SUPPORTED
                || C::X448::IS_SUPPORTED
        }
        Alg::MLDSA => {
            C::Mldsa44::IS_SUPPORTED || C::Mldsa65::IS_SUPPORTED || C::Mldsa87::IS_SUPPORTED
        }
        Alg::HASH_MLDSA => any_hash_mldsa_supported::<C>(),
        Alg::MLKEM => {
            C::Mlkem512::IS_SUPPORTED || C::Mlkem768::IS_SUPPORTED || C::Mlkem1024::IS_SUPPORTED
        }
        _ => false,
    }
}

/// Unmarshals a `TPM2B` length-prefixed structure using streaming parser `f`,
/// preserving `Tpm2b::unmarshal`'s `Insufficient -> Size` mapping and trailing
/// byte rejection.
pub(crate) fn unmarshal_tpm2b<'a, T>(
    src: &mut &'a [u8],
    pos: Position,
    f: impl FnOnce(&mut &'a [u8]) -> Result<T, TpmRc>,
) -> Result<Tpm2b<T>, TpmRc> {
    let len: usize = u16::unmarshal(src).map_err(|e| e.with(pos))?.into();
    let mut buf: &'a [u8];
    (buf, *src) = src
        .split_at_checked(len)
        .ok_or_else(|| TpmRc::INSUFFICIENT.with(pos))?;
    let val = f(&mut buf).map_err(|rc| match rc.to_fmt1() {
        Some((TpmRc::INSUFFICIENT, _)) => TpmRc::SIZE.with(pos),
        _ => rc,
    })?;
    if !buf.is_empty() {
        return Err(TpmRc::SIZE.with(pos));
    }
    Ok(Tpm2b(val))
}

/// Unmarshals and validates `TPMT_SYM_DEF_OBJECT` in strict wire order
/// (Part 2 §9.34 & §11.1.7): validates `algorithm` (`TPM_RC_SYMMETRIC`), then
/// `keyBits` (`TPM_RC_VALUE`), then `mode` (`TPM_RC_MODE`).
pub(crate) fn unmarshal_and_validate_sym_def_object<C: Crypto>(
    src: &mut &[u8],
    pos: Position,
    allow_null: bool,
) -> Result<Option<TpmtSymDefObject>, TpmRc> {
    let alg = Alg::unmarshal(src).map_err(|e| e.with(pos))?;
    if alg == Alg::NULL {
        return if allow_null {
            Ok(None)
        } else {
            Err(TpmRc::SYMMETRIC.with(pos))
        };
    }
    if alg != Alg::AES || !sym_family_supported::<C>(alg) {
        return Err(TpmRc::SYMMETRIC.with(pos));
    }
    let bits = u16::unmarshal(src).map_err(|e| e.with(pos))?;
    let alg_sym = match bits {
        128 => AlgSym::Aes128,
        256 => AlgSym::Aes256,
        _ => return Err(TpmRc::VALUE.with(pos)),
    };
    if !sym_alg_supported::<C>(alg_sym) {
        return Err(TpmRc::VALUE.with(pos));
    }
    let mode = Option::<TpmiAlgCipherMode>::unmarshal(src).map_err(|e| e.with(pos))?;
    Ok(Some(TpmtSymDefObject { alg: alg_sym, mode }))
}

/// Unmarshals and validates `TPMT_SYM_DEF+` in strict wire order
/// (Part 2 §9.33 & §11.1.6): validates `algorithm` (`TPM_RC_SYMMETRIC`), then
/// `keyBits` (`TPM_RC_VALUE`) or `XOR` hash (`TPM_RC_HASH`), then `mode`
/// (`TPM_RC_MODE`).
pub(crate) fn unmarshal_and_validate_sym_def<C: Crypto>(
    src: &mut &[u8],
    pos: Position,
) -> Result<Option<TpmtSymDef>, TpmRc> {
    let alg = Alg::unmarshal(src).map_err(|e| e.with(pos))?;
    match alg {
        Alg::NULL => Ok(None),
        Alg::XOR => {
            if !any_hash_and_hmac_supported::<C>() {
                return Err(TpmRc::SYMMETRIC.with(pos));
            }
            let h = TpmiAlgHash::unmarshal(src).map_err(|e| e.with(pos))?;
            check_hash_and_hmac_supported::<C>(h).map_err(|rc| attach_position(rc, pos))?;
            Ok(Some(TpmtSymDef::Xor(h)))
        }
        Alg::AES => {
            if !sym_family_supported::<C>(alg) {
                return Err(TpmRc::SYMMETRIC.with(pos));
            }
            let bits = u16::unmarshal(src).map_err(|e| e.with(pos))?;
            let alg_sym = match bits {
                128 => AlgSym::Aes128,
                256 => AlgSym::Aes256,
                _ => return Err(TpmRc::VALUE.with(pos)),
            };
            if !sym_alg_supported::<C>(alg_sym) {
                return Err(TpmRc::VALUE.with(pos));
            }
            let mode = Option::<TpmiAlgCipherMode>::unmarshal(src).map_err(|e| e.with(pos))?;
            Ok(Some(TpmtSymDef::Obj(TpmtSymDefObject {
                alg: alg_sym,
                mode,
            })))
        }
        _ => Err(TpmRc::SYMMETRIC.with(pos)),
    }
}

/// Unmarshals and validates `TPMT_ECC_SCHEME+` in strict wire order
/// (Part 2 §11.2.5.4 & §11.2.5.7): validates scheme selector (`TPM_RC_SCHEME`)
/// before any embedded `TPMI_ALG_HASH` (`TPM_RC_HASH`).
pub(crate) fn unmarshal_and_validate_ecc_scheme<C: Crypto>(
    src: &mut &[u8],
    pos: Position,
) -> Result<Option<TpmtEccScheme>, TpmRc> {
    let scheme = match Alg::unmarshal(src).map_err(|e| e.with(pos))? {
        Alg::NULL => return Ok(None),
        Alg::ECDSA => {
            if !any_ecdsa_supported::<C>() {
                return Err(TpmRc::SCHEME.with(pos));
            }
            let h = TpmiAlgHash::unmarshal(src).map_err(|e| e.with(pos))?;
            check_hash_supported::<C>(h).map_err(|e| e.map_unsupported(TpmRc::HASH.with(pos)))?;
            TpmtEccScheme::Ecdsa(h)
        }
        Alg::ECDH => {
            let any_montgomery = TpmEccCurve::ALL
                .iter()
                .copied()
                .any(montgomery_supported::<C>);
            if !any_weierstrass_ecc_supported::<C>() && !any_montgomery {
                return Err(TpmRc::SCHEME.with(pos));
            }
            let h = TpmiAlgHash::unmarshal(src).map_err(|e| e.with(pos))?;
            check_hash_supported::<C>(h).map_err(|e| e.map_unsupported(TpmRc::HASH.with(pos)))?;
            TpmtEccScheme::Ecdh(h)
        }
        Alg::EDDSA => {
            if !TpmEccCurve::ALL.iter().copied().any(eddsa_supported::<C>) {
                return Err(TpmRc::SCHEME.with(pos));
            }
            TpmtEccScheme::Eddsa
        }
        Alg::HASH_EDDSA => {
            // Spec Bug 2: Curve25519 HashEdDSA requires SHA-512; Curve448
            // HashEdDSA is currently rejected until SHAKE256-512 is exposed.
            if !eddsa_supported::<C>(TpmEccCurve::Curve25519)
                || !hash_supported::<C>(TpmiAlgHash::Sha512)
            {
                return Err(TpmRc::SCHEME.with(pos));
            }
            TpmtEccScheme::HashEddsa
        }
        _ => return Err(TpmRc::SCHEME.with(pos)),
    };
    Ok(Some(scheme))
}

/// Validates ECC `curve_id` (`TPM_RC_CURVE`) and per-curve `scheme`
/// compatibility (`TPM_RC_SCHEME`).
pub(crate) fn validate_ecc_curve_and_scheme<C: Crypto>(
    curve_id: TpmEccCurve,
    scheme: Option<TpmtEccScheme>,
    pos: Position,
) -> Result<(), TpmRc> {
    if !ecc_curve_supported::<C>(curve_id) {
        return Err(TpmRc::CURVE.with(pos));
    }

    // Spec Bug 2: Curve25519/Curve448 only allow EdDSA, HashEdDSA, ECDH, or
    // TPM_ALG_NULL (Storage Keys, Montgomery form); Weierstrass curves reject
    // EdDSA / HashEdDSA and require per-curve ECDSA support.
    if matches!(curve_id, TpmEccCurve::Curve25519 | TpmEccCurve::Curve448) {
        match scheme {
            None => {
                if !montgomery_supported::<C>(curve_id) {
                    return Err(TpmRc::SCHEME.with(pos));
                }
            }
            Some(TpmtEccScheme::Eddsa) => {
                if !eddsa_supported::<C>(curve_id) {
                    return Err(TpmRc::SCHEME.with(pos));
                }
            }
            Some(TpmtEccScheme::HashEddsa) => {
                if curve_id == TpmEccCurve::Curve448
                    || !eddsa_supported::<C>(curve_id)
                    || !hash_supported::<C>(TpmiAlgHash::Sha512)
                {
                    return Err(TpmRc::SCHEME.with(pos));
                }
            }
            Some(TpmtEccScheme::Ecdh(_)) => {
                if !montgomery_supported::<C>(curve_id) {
                    return Err(TpmRc::SCHEME.with(pos));
                }
            }
            Some(_) => return Err(TpmRc::SCHEME.with(pos)),
        }
    } else {
        match scheme {
            Some(TpmtEccScheme::Eddsa | TpmtEccScheme::HashEddsa) => {
                return Err(TpmRc::SCHEME.with(pos));
            }
            Some(TpmtEccScheme::Ecdsa(_)) if !ecdsa_supported::<C>(curve_id) => {
                return Err(TpmRc::SCHEME.with(pos));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Unmarshals and validates `TPMT_PUBLIC` in strict wire order (Part 2 §12.2.4,
/// Part 3 §5.8.2): validates every `TPMI_*` algorithm, hash, symmetric cipher,
/// scheme, curve, parameter set, `allowExternalMu`, and KDF selector against
/// `C` immediately as bytes are read.
pub(crate) fn unmarshal_and_validate_public<'a, C: Crypto>(
    src: &mut &'a [u8],
    pos: Position,
) -> Result<TpmtPublic<'a>, TpmRc> {
    let alg = Alg::unmarshal(src).map_err(|e| e.with(pos))?;
    if !public_type_supported::<C>(alg) {
        return Err(TpmRc::TYPE.with(pos));
    }

    let name_alg = TpmiAlgHash::unmarshal(src).map_err(|e| e.with(pos))?;
    check_hash_supported::<C>(name_alg).map_err(|e| e.map_unsupported(TpmRc::HASH.with(pos)))?;

    let object_attributes = TpmaObject::unmarshal(src).map_err(|e| e.with(pos))?;
    let auth_policy = Tpm2bDigest::unmarshal(src).map_err(|e| e.with(pos))?;

    let parms_and_id = match alg {
        Alg::KEYEDHASH => {
            let scheme = match Alg::unmarshal(src).map_err(|e| e.with(pos))? {
                Alg::NULL => None,
                Alg::HMAC => {
                    if !any_hash_and_hmac_supported::<C>() {
                        return Err(TpmRc::VALUE.with(pos));
                    }
                    let h = TpmiAlgHash::unmarshal(src).map_err(|e| e.with(pos))?;
                    check_hash_and_hmac_supported::<C>(h).map_err(|rc| attach_position(rc, pos))?;
                    Some(TpmtKeyedHashScheme::Hmac(h))
                }
                Alg::XOR => {
                    if !any_hash_and_hmac_supported::<C>() {
                        return Err(TpmRc::VALUE.with(pos));
                    }
                    let h = TpmiAlgHash::unmarshal(src).map_err(|e| e.with(pos))?;
                    check_hash_and_hmac_supported::<C>(h).map_err(|rc| attach_position(rc, pos))?;
                    if Alg::unmarshal(src).map_err(|e| e.with(pos))? != Alg::KDF1_SP800_108 {
                        return Err(TpmRc::KDF.with(pos));
                    }
                    Some(TpmtKeyedHashScheme::Xor(h))
                }
                _ => return Err(TpmRc::VALUE.with(pos)),
            };
            let unique = Tpm2bDigest::unmarshal(src).map_err(|e| e.with(pos))?;
            PublicParmsAndId::KeyedHash(scheme, unique)
        }
        Alg::SYMCIPHER => {
            let sym = unmarshal_and_validate_sym_def_object::<C>(src, pos, false)?
                .ok_or_else(|| TpmRc::SYMMETRIC.with(pos))?;
            let unique = Tpm2bDigest::unmarshal(src).map_err(|e| e.with(pos))?;
            PublicParmsAndId::Sym(sym, unique)
        }
        Alg::RSA => {
            let symmetric = unmarshal_and_validate_sym_def_object::<C>(src, pos, true)?;
            let scheme = Option::<TpmtRsaScheme>::unmarshal(src).map_err(|e| e.with(pos))?;
            if let Some(s) = scheme {
                match s {
                    TpmtRsaScheme::Rsassa(h)
                    | TpmtRsaScheme::Rsapss(h)
                    | TpmtRsaScheme::Oaep(h) => {
                        check_hash_supported::<C>(h)
                            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(pos)))?;
                    }
                }
            }
            let key_bits = TpmiRsaKeyBits::unmarshal(src).map_err(|e| e.with(pos))?;
            if !rsa_key_bits_supported::<C>(key_bits) {
                return Err(TpmRc::VALUE.with(pos));
            }
            let exponent = u32::unmarshal(src).map_err(|e| e.with(pos))?;
            let unique = Tpm2bPublicKeyRsa::unmarshal(src).map_err(|e| e.with(pos))?;
            PublicParmsAndId::Rsa(
                TpmsRsaParms {
                    symmetric,
                    scheme,
                    key_bits,
                    exponent,
                },
                unique,
            )
        }
        Alg::ECC => {
            let symmetric = unmarshal_and_validate_sym_def_object::<C>(src, pos, true)?;
            let scheme = unmarshal_and_validate_ecc_scheme::<C>(src, pos)?;
            let curve_id = TpmEccCurve::unmarshal(src).map_err(|e| e.with(pos))?;
            validate_ecc_curve_and_scheme::<C>(curve_id, scheme, pos)?;
            // Spec Bug 6: ECC key encapsulation is not implemented yet; reject
            // any non-null `kdf` selector immediately (`TPM_RC_KDF`).
            if Alg::unmarshal(src).map_err(|e| e.with(pos))? != Alg::NULL {
                return Err(TpmRc::KDF.with(pos));
            }
            let unique = TpmsEccPoint::unmarshal(src).map_err(|e| e.with(pos))?;
            PublicParmsAndId::Ecc(
                TpmsEccParms {
                    symmetric,
                    scheme,
                    curve_id,
                    kdf: None,
                },
                unique,
            )
        }
        Alg::MLDSA => {
            let parameter_set = TpmiMldsaParms::unmarshal(src).map_err(|e| e.with(pos))?;
            if !mldsa_parms_supported::<C>(parameter_set) {
                return Err(TpmRc::PARMS.with(pos));
            }
            let allow_external_mu = bool::unmarshal(src).map_err(|e| e.with(pos))?;
            if allow_external_mu && !mldsa_ext_mu_supported::<C>(parameter_set) {
                return Err(TpmRc::EXT_MU.with(pos));
            }
            let unique = Tpm2bPublicKeyMldsa::unmarshal(src).map_err(|e| e.with(pos))?;
            PublicParmsAndId::Mldsa(
                TpmsMldsaParms {
                    parameter_set,
                    allow_external_mu,
                },
                unique,
            )
        }
        Alg::HASH_MLDSA => {
            let parameter_set = TpmiMldsaParms::unmarshal(src).map_err(|e| e.with(pos))?;
            if !mldsa_parms_supported::<C>(parameter_set) {
                return Err(TpmRc::PARMS.with(pos));
            }
            let hash_alg = TpmiAlgHash::unmarshal(src).map_err(|e| e.with(pos))?;
            check_hash_supported::<C>(hash_alg)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(pos)))?;
            if !mldsa_prehash_supported::<C>(parameter_set, hash_alg) {
                return Err(TpmRc::HASH.with(pos));
            }
            let unique = Tpm2bPublicKeyMldsa::unmarshal(src).map_err(|e| e.with(pos))?;
            PublicParmsAndId::HashMldsa(
                TpmsHashMldsaParms {
                    parameter_set,
                    hash_alg,
                },
                unique,
            )
        }
        Alg::MLKEM => {
            let symmetric = unmarshal_and_validate_sym_def_object::<C>(src, pos, true)?;
            let parameter_set = TpmiMlkemParms::unmarshal(src).map_err(|e| e.with(pos))?;
            if !mlkem_parms_supported::<C>(parameter_set) {
                return Err(TpmRc::PARMS.with(pos));
            }
            let unique = Tpm2bPublicKeyMlkem::unmarshal(src).map_err(|e| e.with(pos))?;
            PublicParmsAndId::Mlkem(
                TpmsMlkemParms {
                    symmetric,
                    parameter_set,
                },
                unique,
            )
        }
        _ => return Err(TpmRc::TYPE.with(pos)),
    };

    Ok(TpmtPublic {
        name_alg,
        object_attributes,
        auth_policy,
        parms_and_id,
    })
}

/// Unmarshals and validates `TPM2B_PUBLIC` in strict wire order.
pub(crate) fn unmarshal_and_validate_tpm2b_public<'a, C: Crypto>(
    src: &mut &'a [u8],
    pos: Position,
) -> Result<Tpm2bPublic<'a>, TpmRc> {
    unmarshal_tpm2b(src, pos, |buf| unmarshal_and_validate_public::<C>(buf, pos))
}

/// Unmarshals and validates `Option<TPM2B_SENSITIVE>` (`TPM2_LoadExternal` P1)
/// in strict wire order, checking `sensitiveType` (`TPM_RC_TYPE`) before
/// reading the remaining sensitive fields.
pub(crate) fn unmarshal_and_validate_tpm2b_sensitive<'a, C: Crypto>(
    src: &mut &'a [u8],
    pos: Position,
) -> Result<Option<Tpm2bSensitive<'a>>, TpmRc> {
    let len: usize = u16::unmarshal(src).map_err(|e| e.with(pos))?.into();
    if len == 0 {
        return Ok(None);
    }
    let mut buf: &'a [u8];
    (buf, *src) = src
        .split_at_checked(len)
        .ok_or_else(|| TpmRc::INSUFFICIENT.with(pos))?;
    let mut peek = buf;
    let sensitive_type = Alg::unmarshal(&mut peek).map_err(|e| match e {
        tpm2::errors::UnmarshalError::Insufficient => TpmRc::SIZE.with(pos),
        other => other.with(pos),
    })?;
    if !public_type_supported::<C>(sensitive_type) {
        return Err(TpmRc::TYPE.with(pos));
    }
    let sens = TpmtSensitive::unmarshal(&mut buf).map_err(|e| match e {
        tpm2::errors::UnmarshalError::Insufficient => TpmRc::SIZE.with(pos),
        other => other.with(pos),
    })?;
    if !buf.is_empty() {
        return Err(TpmRc::SIZE.with(pos));
    }
    Ok(Some(Tpm2b(sens)))
}

/// Unmarshals and validates `TPML_PCR_SELECTION` in strict wire order
/// (Part 2 §9.31 & §10.5.2, Part 3 §5.8.2): validates each bank's
/// `TPMI_ALG_HASH` against `C` (`TPM_RC_HASH + pos`) before reading
/// `sizeofSelect` and `pcrSelect`.
pub(crate) fn unmarshal_and_validate_pcr_selection<C: Crypto>(
    src: &mut &[u8],
    pos: Position,
) -> Result<TpmlPcrSelection, TpmRc> {
    let count: usize = u32::unmarshal(src)
        .map_err(|e| e.with(pos))?
        .try_into()
        .map_err(|_| TpmRc::SIZE.with(pos))?;
    if count > TpmlPcrSelection::CAP {
        return Err(TpmRc::SIZE.with(pos));
    }
    let mut arr = [TpmsPcrSelection::DEFAULT; TpmlPcrSelection::CAP];
    for slot in &mut arr[..count] {
        let hash = TpmiAlgHash::unmarshal(src).map_err(|e| e.with(pos))?;
        check_hash_supported::<C>(hash).map_err(|e| e.map_unsupported(TpmRc::HASH.with(pos)))?;
        let selection = TpmsPcrSelect::unmarshal(src).map_err(|e| e.with(pos))?;
        *slot = TpmsPcrSelection { hash, selection };
    }
    TpmlPcrSelection::new(&arr[..count]).ok_or(TpmRc::FAILURE)
}

/// Unmarshals and validates `TPML_DIGEST_VALUES` in strict wire order
/// (Part 2 §9.31 & §10.5.7, Part 3 §5.8.2): validates each digest's
/// `TPMI_ALG_HASH` against `C` (`TPM_RC_HASH + pos`) before reading its
/// digest bytes.
pub(crate) fn unmarshal_and_validate_digest_values<'a, C: Crypto>(
    src: &mut &'a [u8],
    pos: Position,
) -> Result<TpmlDigestValues<'a>, TpmRc> {
    let count: usize = u32::unmarshal(src)
        .map_err(|e| e.with(pos))?
        .try_into()
        .map_err(|_| TpmRc::SIZE.with(pos))?;
    if count > TpmlDigestValues::CAP {
        return Err(TpmRc::SIZE.with(pos));
    }
    let mut arr = [TpmtHa::DEFAULT; TpmlDigestValues::CAP];
    for slot in &mut arr[..count] {
        let hash = TpmiAlgHash::unmarshal(src).map_err(|e| e.with(pos))?;
        check_hash_supported::<C>(hash).map_err(|e| e.map_unsupported(TpmRc::HASH.with(pos)))?;
        let (digest, rest) = src
            .split_at_checked(hash.digest_size())
            .ok_or_else(|| TpmRc::INSUFFICIENT.with(pos))?;
        *src = rest;
        *slot = TpmtHa::new(hash, digest).ok_or(TpmRc::FAILURE)?;
    }
    TpmlDigestValues::new(&arr[..count]).ok_or(TpmRc::FAILURE)
}

/// Validates that `C` supports both hashing and HMAC for `alg`.
pub(crate) fn check_hash_and_hmac_supported<C: Crypto>(alg: TpmiAlgHash) -> Result<(), TpmRc> {
    check_hash_supported::<C>(alg).map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    HmacContext::<C>::new(alg, &[]).map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    Ok(())
}

/// Computes the canonical `unique` digest for a `KeyedHash` or `Sym` object:
/// `H_nameAlg(seed_value || sensitive_bytes)` (Part 1 §24.5.3).
pub(crate) fn compute_symmetric_unique<C: Crypto>(
    name_alg: TpmiAlgHash,
    seed_value: &[u8],
    sensitive_bytes: &[u8],
) -> Result<DigestBuf, TpmRc> {
    let mut out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let digest = hash::<C>(name_alg, &[seed_value, sensitive_bytes], &mut out)
        .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    DigestBuf::from_slice(digest.digest()).ok_or(TpmRc::FAILURE)
}

/// Attaches `pos` to format-1 response codes while leaving format-0 codes
/// (such as `TPM_RC_FAILURE`) unmodified.
pub(crate) fn attach_position(rc: TpmRc, pos: Position) -> TpmRc {
    match rc.to_fmt1() {
        Some((base, _)) => base.with(pos),
        None => rc,
    }
}

/// Validates object schemes, parameters, and `#364` / Spec Bug 2–6 restrictions
/// (`SchemeChecks`).
///
/// Returned errors carry no position; callers attach the parameter position of
/// `public`.
pub(crate) fn validate_scheme_checks<C: Crypto>(
    parent: Option<&LoadedObject<C>>,
    public: &TpmtPublic<'_>,
) -> Result<(), TpmRc> {
    let attrs = public.object_attributes;

    // #364 & Part 0 (v185): prohibit deprecated `x509sign`, and prohibit
    // dual-use (`sign | decrypt`) keys on all non-`SYMCIPHER` object types
    // (unrestricted `TPM_ALG_SYMCIPHER` keys may set both `sign` and `decrypt`
    // to encrypt and decrypt; restricted symmetric keys cannot set both).
    if attrs.contains(TpmaObject::X509_SIGN) {
        return Err(TpmRc::ATTRIBUTES.to_rc());
    }
    let is_sym = matches!(public.parms_and_id, PublicParmsAndId::Sym(..));
    if attrs.contains(TpmaObject::SIGN_ENCRYPT | TpmaObject::DECRYPT)
        && (!is_sym || attrs.contains(TpmaObject::RESTRICTED))
    {
        return Err(TpmRc::ATTRIBUTES.to_rc());
    }

    let is_sign = attrs.contains(TpmaObject::SIGN_ENCRYPT);
    let is_decrypt = attrs.contains(TpmaObject::DECRYPT);
    let is_restricted = attrs.contains(TpmaObject::RESTRICTED);

    let mut sym_algs: Option<TpmtSymDefObject> = None;

    match public.parms_and_id {
        PublicParmsAndId::Sym(sym, _) => {
            if !is_sign && !is_decrypt {
                return Err(TpmRc::ATTRIBUTES.to_rc());
            }
            check_sym_alg_supported::<C>(sym.alg)?;
            sym_algs = Some(sym);
        }
        PublicParmsAndId::KeyedHash(scheme, _) => {
            // #364: derivation parents / XOR scheme are excluded.
            if matches!(scheme, Some(TpmtKeyedHashScheme::Xor(_))) {
                return Err(TpmRc::SCHEME.to_rc());
            }
            if is_decrypt {
                return Err(TpmRc::ATTRIBUTES.to_rc());
            }
            if !is_sign {
                // Sealed data object.
                if is_restricted {
                    return Err(TpmRc::ATTRIBUTES.to_rc());
                }
                if scheme.is_some() {
                    return Err(TpmRc::SCHEME.to_rc());
                }
            } else {
                // HMAC signing key (#364: wildcard `scheme == None` disallowed).
                let Some(TpmtKeyedHashScheme::Hmac(h)) = scheme else {
                    return Err(TpmRc::SCHEME.to_rc());
                };
                check_hash_and_hmac_supported::<C>(h)?;
            }
        }
        PublicParmsAndId::Rsa(parms, _) => {
            if !is_sign && !is_decrypt {
                return Err(TpmRc::ATTRIBUTES.to_rc());
            }
            if parms.exponent != 0 && (parms.exponent < 3 || parms.exponent % 2 == 0) {
                return Err(TpmRc::VALUE.to_rc());
            }
            if is_sign {
                match parms.scheme {
                    Some(TpmtRsaScheme::Rsassa(h) | TpmtRsaScheme::Rsapss(h)) => {
                        check_hash_supported::<C>(h)
                            .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                    }
                    // #364: wildcard `None` and decrypt schemes rejected for signing keys.
                    _ => return Err(TpmRc::SCHEME.to_rc()),
                }
                if parms.symmetric.is_some() {
                    return Err(TpmRc::SYMMETRIC.to_rc());
                }
            } else if is_restricted {
                // Storage Key: scheme must be `TPM_ALG_NULL`.
                if parms.scheme.is_some() {
                    return Err(TpmRc::SCHEME.to_rc());
                }
            } else {
                // Unrestricted decrypt key: `symmetric` must be `TPM_ALG_NULL`,
                // and `#364` requires an explicit `OAEP` decrypt scheme.
                if parms.symmetric.is_some() {
                    return Err(TpmRc::SYMMETRIC.to_rc());
                }
                match parms.scheme {
                    Some(TpmtRsaScheme::Oaep(h)) => {
                        check_hash_supported::<C>(h)
                            .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                    }
                    _ => return Err(TpmRc::SCHEME.to_rc()),
                }
            }
            sym_algs = parms.symmetric;
        }
        PublicParmsAndId::Ecc(parms, _) => {
            if !is_sign && !is_decrypt {
                return Err(TpmRc::ATTRIBUTES.to_rc());
            }
            // Spec Bug 6: ECC DHKEM is not yet supported; `kdf` must be `TPM_ALG_NULL`.
            if parms.kdf.is_some() {
                return Err(TpmRc::KDF.to_rc());
            }
            let is_ed_mont = matches!(
                parms.curve_id,
                TpmEccCurve::Curve25519 | TpmEccCurve::Curve448
            );
            if is_sign {
                if is_ed_mont {
                    // Spec Bug 2: Curve25519/448 signing keys allow only `EdDSA`
                    // (and `HashEdDSA` on Curve25519 until SHAKE256-512 lands).
                    match (parms.curve_id, parms.scheme) {
                        (
                            TpmEccCurve::Curve25519 | TpmEccCurve::Curve448,
                            Some(TpmtEccScheme::Eddsa),
                        ) => {}
                        (TpmEccCurve::Curve25519, Some(TpmtEccScheme::HashEddsa)) => {
                            check_hash_supported::<C>(TpmiAlgHash::Sha512)
                                .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                        }
                        _ => return Err(TpmRc::SCHEME.to_rc()),
                    }
                } else {
                    // Weierstrass signing key (#364: explicit `ECDSA` scheme required).
                    match parms.scheme {
                        Some(TpmtEccScheme::Ecdsa(h)) => {
                            check_hash_supported::<C>(h)
                                .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                        }
                        _ => return Err(TpmRc::SCHEME.to_rc()),
                    }
                }
                if parms.symmetric.is_some() {
                    return Err(TpmRc::SYMMETRIC.to_rc());
                }
            } else if is_restricted {
                // Storage Key: scheme must be `TPM_ALG_NULL`.
                if parms.scheme.is_some() {
                    return Err(TpmRc::SCHEME.to_rc());
                }
            } else {
                // Unrestricted decrypt key: `symmetric` must be `TPM_ALG_NULL`.
                if parms.symmetric.is_some() {
                    return Err(TpmRc::SYMMETRIC.to_rc());
                }
                // Both Curve25519/448 (Spec Bug 2) and Weierstrass unrestricted
                // decrypt keys support `ECDH` only.
                match parms.scheme {
                    Some(TpmtEccScheme::Ecdh(h)) => {
                        check_hash_supported::<C>(h)
                            .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                    }
                    _ => return Err(TpmRc::SCHEME.to_rc()),
                }
            }
            sym_algs = parms.symmetric;
        }
        PublicParmsAndId::Mldsa(parms, _) => {
            if !is_sign || is_decrypt {
                return Err(TpmRc::ATTRIBUTES.to_rc());
            }
            if is_restricted && parms.allow_external_mu {
                return Err(TpmRc::ATTRIBUTES.to_rc());
            }
        }
        PublicParmsAndId::HashMldsa(parms, _) => {
            if !is_sign || is_decrypt {
                return Err(TpmRc::ATTRIBUTES.to_rc());
            }
            check_hash_supported::<C>(parms.hash_alg)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
        }
        PublicParmsAndId::Mlkem(parms, _) => {
            if !is_decrypt || is_sign {
                return Err(TpmRc::ATTRIBUTES.to_rc());
            }
            if !is_restricted && parms.symmetric.is_some() {
                return Err(TpmRc::SYMMETRIC.to_rc());
            }
            sym_algs = parms.symmetric;
        }
    }

    // Storage Key (`RESTRICTED | DECRYPT`) symmetric protection parameter checks.
    if is_restricted && is_decrypt {
        // Storage Keys use `KDFa(nameAlg)` and `HMAC(nameAlg)` for child
        // protection and credential operations, so HMAC must be supported.
        check_hash_and_hmac_supported::<C>(public.name_alg)?;
        let Some(sym) = sym_algs else {
            return Err(TpmRc::SYMMETRIC.to_rc());
        };
        // Part 2 Table 152 (`TPMT_SYM_DEF_OBJECT`): parent mode shall be CFB.
        if sym.mode != Some(TpmiAlgCipherMode::Cfb) {
            return Err(TpmRc::MODE.to_rc());
        }
        check_sym_alg_supported::<C>(sym.alg)?;

        // Part 3 §12.1: non-duplicable Storage Key child must match parent's
        // `nameAlg` and `symmetric` parameters.
        if attrs.contains(TpmaObject::FIXED_PARENT)
            && let Some(parent) = parent
        {
            if public.name_alg != parent.name_alg {
                return Err(TpmRc::HASH.to_rc());
            }
            if parent.key.symmetric_params() != Some(sym) {
                return Err(TpmRc::SYMMETRIC.to_rc());
            }
        }
    }

    Ok(())
}

/// Validates public area attributes and schemes (`PublicAttributesValidation`,
/// Part 2 §8.3, Part 3 §12.1 / §12.2 / §12.3 / §24.1).
///
/// Returns the validated `nameAlg` on success. Returned errors carry
/// no position; callers attach the parameter position of `public`.
pub(crate) fn validate_public_attributes<C: Crypto>(
    parent: Option<&LoadedObject<C>>,
    primary_hierarchy: Option<Handle>,
    public: &TpmtPublic<'_>,
) -> Result<TpmiAlgHash, TpmRc> {
    let name_alg = public.name_alg;
    check_hash_supported::<C>(name_alg).map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;

    let policy_len = public.auth_policy.as_slice().len();
    if policy_len != 0 && policy_len != name_alg.digest_size() {
        return Err(TpmRc::SIZE.to_rc());
    }

    let attrs = public.object_attributes;
    if attrs.contains(TpmaObject::X509_SIGN) {
        return Err(TpmRc::ATTRIBUTES.to_rc());
    }
    if attrs.contains(TpmaObject::SIGN_ENCRYPT | TpmaObject::DECRYPT)
        && !matches!(public.parms_and_id, PublicParmsAndId::Sym(..))
    {
        return Err(TpmRc::ATTRIBUTES.to_rc());
    }

    // `fixedTPM` / `fixedParent` consistency with parent (or primary seed).
    let parent_fixed_tpm = match parent {
        None => true,
        Some(p) => p.object_attributes.contains(TpmaObject::FIXED_TPM),
    };
    if parent_fixed_tpm {
        if attrs.contains(TpmaObject::FIXED_PARENT) != attrs.contains(TpmaObject::FIXED_TPM) {
            return Err(TpmRc::ATTRIBUTES.to_rc());
        }
    } else if attrs.contains(TpmaObject::FIXED_TPM) {
        return Err(TpmRc::ATTRIBUTES.to_rc());
    }

    // `sign` / `decrypt` / `restricted` consistency.
    if attrs.contains(TpmaObject::SIGN_ENCRYPT) == attrs.contains(TpmaObject::DECRYPT) {
        if attrs.contains(TpmaObject::RESTRICTED) {
            return Err(TpmRc::ATTRIBUTES.to_rc());
        }
        if !matches!(public.parms_and_id, PublicParmsAndId::KeyedHash(..))
            && !attrs.contains(TpmaObject::SIGN_ENCRYPT)
        {
            return Err(TpmRc::ATTRIBUTES.to_rc());
        }
    }

    // `encryptedDuplication` consistency.
    if attrs.contains(TpmaObject::FIXED_TPM) && attrs.contains(TpmaObject::ENCRYPTED_DUPLICATION) {
        return Err(TpmRc::ATTRIBUTES.to_rc());
    }
    if let Some(p) = parent
        && !p.object_attributes.contains(TpmaObject::FIXED_TPM)
        && attrs.contains(TpmaObject::ENCRYPTED_DUPLICATION)
            != p.object_attributes
                .contains(TpmaObject::ENCRYPTED_DUPLICATION)
    {
        return Err(TpmRc::ATTRIBUTES.to_rc());
    }

    // `firmwareLimited` and `svnLimited` require `fixedTPM` and a matching
    // parent/primary hierarchy.
    if attrs.intersects(TpmaObject::FIRMWARE_LIMITED | TpmaObject::SVN_LIMITED)
        && !attrs.contains(TpmaObject::FIXED_TPM)
    {
        return Err(TpmRc::ATTRIBUTES.to_rc());
    }
    if attrs.contains(TpmaObject::FIRMWARE_LIMITED) {
        let allowed = match (parent, primary_hierarchy) {
            (Some(p), _) => p.object_attributes.contains(TpmaObject::FIRMWARE_LIMITED),
            (None, Some(h)) => matches!(
                h,
                Handle::RH_FW_OWNER
                    | Handle::RH_FW_ENDORSEMENT
                    | Handle::RH_FW_PLATFORM
                    | Handle::RH_FW_NULL
            ),
            (None, None) => false,
        };
        if !allowed {
            return Err(TpmRc::ATTRIBUTES.to_rc());
        }
    }
    if attrs.contains(TpmaObject::SVN_LIMITED) {
        let allowed = match (parent, primary_hierarchy) {
            (Some(p), _) => p.object_attributes.contains(TpmaObject::SVN_LIMITED),
            (None, Some(h)) => (Handle::RH_SVN_OWNER_BASE.0
                ..=Handle::RH_SVN_NULL_BASE.0 + Handle::SVN_MAX)
                .contains(&h.0),
            (None, None) => false,
        };
        if !allowed {
            return Err(TpmRc::ATTRIBUTES.to_rc());
        }
    }

    validate_scheme_checks(parent, public)?;
    Ok(name_alg)
}

/// Creation-specific attribute checks followed by [`validate_public_attributes`]
/// (`CreateChecks`, Part 3 §12.1 / §24.1).
///
/// Returned errors carry no position; callers attach the parameter position of
/// `public`.
pub(crate) fn validate_create_checks<C: Crypto>(
    parent: Option<&LoadedObject<C>>,
    primary_hierarchy: Option<Handle>,
    public: &TpmtPublic<'_>,
    sensitive_data_len: usize,
) -> Result<TpmiAlgHash, TpmRc> {
    let attrs = public.object_attributes;
    let origin = attrs.contains(TpmaObject::SENSITIVE_DATA_ORIGIN);

    if !origin && sensitive_data_len == 0 {
        return Err(TpmRc::ATTRIBUTES.to_rc());
    }
    // For ordinary child objects (`TPM2_Create`), `inSensitive.data` may only
    // be provided when `sensitiveDataOrigin` is CLEAR. For `TPM2_CreatePrimary`
    // (`parent.is_none()`), `inSensitive.data` is allowed even when
    // `sensitiveDataOrigin` is SET (it mixes extra entropy into the primary DRBG).
    if parent.is_some() && origin && sensitive_data_len != 0 {
        return Err(TpmRc::ATTRIBUTES.to_rc());
    }

    match public.parms_and_id {
        PublicParmsAndId::KeyedHash(..) => {
            if !attrs.contains(TpmaObject::SIGN_ENCRYPT)
                && !attrs.contains(TpmaObject::DECRYPT)
                && origin
            {
                return Err(TpmRc::ATTRIBUTES.to_rc());
            }
            if attrs.contains(TpmaObject::RESTRICTED)
                && !origin
                && attrs.intersects(TpmaObject::FIXED_PARENT | TpmaObject::FIXED_TPM)
            {
                return Err(TpmRc::ATTRIBUTES.to_rc());
            }
        }
        PublicParmsAndId::Sym(..) => {
            if attrs.contains(TpmaObject::RESTRICTED)
                && !origin
                && attrs.intersects(TpmaObject::FIXED_PARENT | TpmaObject::FIXED_TPM)
            {
                return Err(TpmRc::ATTRIBUTES.to_rc());
            }
        }
        // Asymmetric keys cannot have their private key injected via `Create`/`CreatePrimary`.
        _ => {
            if !origin {
                return Err(TpmRc::ATTRIBUTES.to_rc());
            }
        }
    }

    validate_public_attributes(parent, primary_hierarchy, public)
}

/// Validates and loads the public key (and optional private key + binding)
/// from `public` and `sensitive` (`CryptoCommon_ValidateKeys`).
#[inline(never)]
pub(crate) fn load_object_key<C: Crypto>(
    public: &TpmtPublic<'_>,
    name_alg: TpmiAlgHash,
    sensitive: Option<&TpmtSensitive<'_>>,
    blame_public: Position,
    blame_sensitive: Position,
) -> Result<ObjectKey<C>, TpmRc> {
    let digest_size = name_alg.digest_size();
    let attrs = public.object_attributes;

    if let Some(sens) = sensitive {
        if public.algorithm() != sens.sensitive_type() {
            return Err(TpmRc::TYPE.with(blame_sensitive));
        }
        if sens.auth_value.as_slice().len() > digest_size {
            return Err(TpmRc::SIZE.with(blame_sensitive));
        }
    }

    let key = match public.parms_and_id {
        PublicParmsAndId::Rsa(parms, modulus) => {
            let key_bytes = usize::from(parms.key_bits.as_u16() / 8);
            let mod_slice = modulus.as_slice();
            if mod_slice.len() != key_bytes || (mod_slice[0] & 0x80) == 0 {
                return Err(TpmRc::KEY.with(blame_public));
            }
            if parms.exponent != 0 && (parms.exponent < 3 || parms.exponent % 2 == 0) {
                return Err(TpmRc::VALUE.with(blame_public));
            }
            let pub_key = RsaPublicKey::<C>::load(parms.key_bits, parms.exponent, modulus)
                .map_err(|e| e.map_unsupported(TpmRc::VALUE.with(blame_public)))?
                .ok_or_else(|| TpmRc::KEY.with(blame_public))?;
            let priv_key = if let Some(sens) = sensitive {
                let TpmuSensitiveComposite::Rsa(prime_p) = sens.sensitive else {
                    return Err(TpmRc::TYPE.with(blame_sensitive));
                };
                let p_slice = prime_p.as_slice();
                if p_slice.len() * 2 != key_bytes || (p_slice[0] & 0x80) == 0 {
                    return Err(TpmRc::KEY_SIZE.with(blame_sensitive));
                }
                let pub_for_priv = RsaPublicKey::<C>::load(parms.key_bits, parms.exponent, modulus)
                    .map_err(|e| e.map_unsupported(TpmRc::VALUE.with(blame_public)))?
                    .ok_or_else(|| TpmRc::KEY.with(blame_public))?;
                let loaded = RsaPrivateKey::<C>::load(pub_for_priv, prime_p)
                    .map_err(|e| e.map_unsupported(TpmRc::VALUE.with(blame_public)))?
                    .ok_or_else(|| TpmRc::BINDING.to_rc())?;
                Some(loaded)
            } else {
                None
            };
            ObjectKey::Rsa {
                parms,
                public: pub_key,
                private: priv_key,
            }
        }
        PublicParmsAndId::Ecc(parms, point) => {
            let is_ed_mont = matches!(
                parms.curve_id,
                TpmEccCurve::Curve25519 | TpmEccCurve::Curve448
            );
            let expected_coord_len = match (parms.curve_id, parms.scheme) {
                (TpmEccCurve::Curve448, Some(TpmtEccScheme::Eddsa | TpmtEccScheme::HashEddsa)) => {
                    57
                }
                _ => parms.curve_id.key_bytes(),
            };
            if is_ed_mont {
                if point.x.as_slice().len() != expected_coord_len || !point.y.as_slice().is_empty()
                {
                    return Err(TpmRc::KEY.with(blame_public));
                }
            } else if point.x.as_slice().len() != expected_coord_len
                || point.y.as_slice().len() != expected_coord_len
            {
                return Err(TpmRc::KEY.with(blame_public));
            }
            let pub_key = EccPublicKey::<C>::load(parms.curve_id, parms.scheme, point)
                .map_err(|e| e.map_unsupported(TpmRc::CURVE.with(blame_public)))?
                .ok_or_else(|| TpmRc::ECC_POINT.with(blame_public))?;
            let priv_key = if let Some(sens) = sensitive {
                let TpmuSensitiveComposite::Ecc(scalar) = sens.sensitive else {
                    return Err(TpmRc::TYPE.with(blame_sensitive));
                };
                let s_slice = scalar.as_slice();
                if is_ed_mont {
                    if s_slice.len() != expected_coord_len {
                        return Err(TpmRc::KEY_SIZE.with(blame_sensitive));
                    }
                } else if s_slice.is_empty() || s_slice.len() > expected_coord_len {
                    return Err(TpmRc::KEY_SIZE.with(blame_sensitive));
                }
                let pub_for_priv = EccPublicKey::<C>::load(parms.curve_id, parms.scheme, point)
                    .map_err(|e| e.map_unsupported(TpmRc::CURVE.with(blame_public)))?
                    .ok_or_else(|| TpmRc::ECC_POINT.with(blame_public))?;
                let loaded = EccPrivateKey::<C>::load(pub_for_priv, scalar)
                    .map_err(|e| e.map_unsupported(TpmRc::CURVE.with(blame_public)))?
                    .ok_or_else(|| TpmRc::BINDING.to_rc())?;
                Some(loaded)
            } else {
                None
            };
            ObjectKey::Ecc {
                parms,
                public: pub_key,
                private: priv_key,
            }
        }
        PublicParmsAndId::Mldsa(parms, pk) => {
            if pk.as_slice().len() != parms.parameter_set.pub_key_bytes() {
                return Err(TpmRc::KEY.with(blame_public));
            }
            let pub_key = MldsaPublicKey::<C>::load(parms.parameter_set, pk)
                .map_err(|e| e.map_unsupported(TpmRc::PARMS.with(blame_public)))?
                .ok_or_else(|| TpmRc::KEY.with(blame_public))?;
            let priv_key = if let Some(sens) = sensitive {
                let TpmuSensitiveComposite::Mldsa(seed) = sens.sensitive else {
                    return Err(TpmRc::TYPE.with(blame_sensitive));
                };
                let pub_for_priv = MldsaPublicKey::<C>::load(parms.parameter_set, pk)
                    .map_err(|e| e.map_unsupported(TpmRc::PARMS.with(blame_public)))?
                    .ok_or_else(|| TpmRc::KEY.with(blame_public))?;
                let loaded = MldsaPrivateKey::<C>::load(pub_for_priv, seed)
                    .map_err(|e| e.map_unsupported(TpmRc::PARMS.with(blame_public)))?
                    .ok_or_else(|| TpmRc::BINDING.to_rc())?;
                Some(loaded)
            } else {
                None
            };
            ObjectKey::Mldsa {
                parms,
                public: pub_key,
                private: priv_key,
            }
        }
        PublicParmsAndId::HashMldsa(parms, pk) => {
            if pk.as_slice().len() != parms.parameter_set.pub_key_bytes() {
                return Err(TpmRc::KEY.with(blame_public));
            }
            let pub_key = MldsaPublicKey::<C>::load(parms.parameter_set, pk)
                .map_err(|e| e.map_unsupported(TpmRc::PARMS.with(blame_public)))?
                .ok_or_else(|| TpmRc::KEY.with(blame_public))?;
            let priv_key = if let Some(sens) = sensitive {
                let TpmuSensitiveComposite::HashMldsa(seed) = sens.sensitive else {
                    return Err(TpmRc::TYPE.with(blame_sensitive));
                };
                let pub_for_priv = MldsaPublicKey::<C>::load(parms.parameter_set, pk)
                    .map_err(|e| e.map_unsupported(TpmRc::PARMS.with(blame_public)))?
                    .ok_or_else(|| TpmRc::KEY.with(blame_public))?;
                let loaded = MldsaPrivateKey::<C>::load(pub_for_priv, seed)
                    .map_err(|e| e.map_unsupported(TpmRc::PARMS.with(blame_public)))?
                    .ok_or_else(|| TpmRc::BINDING.to_rc())?;
                Some(loaded)
            } else {
                None
            };
            ObjectKey::HashMldsa {
                parms,
                public: pub_key,
                private: priv_key,
            }
        }
        PublicParmsAndId::Mlkem(parms, pk) => {
            if pk.as_slice().len() != parms.parameter_set.pub_key_bytes() {
                return Err(TpmRc::KEY.with(blame_public));
            }
            let pub_key = MlkemPublicKey::<C>::load(parms.parameter_set, pk)
                .map_err(|e| e.map_unsupported(TpmRc::PARMS.with(blame_public)))?
                .ok_or_else(|| TpmRc::KEY.with(blame_public))?;
            let priv_key = if let Some(sens) = sensitive {
                let TpmuSensitiveComposite::Mlkem(seed) = sens.sensitive else {
                    return Err(TpmRc::TYPE.with(blame_sensitive));
                };
                let pub_for_priv = MlkemPublicKey::<C>::load(parms.parameter_set, pk)
                    .map_err(|e| e.map_unsupported(TpmRc::PARMS.with(blame_public)))?
                    .ok_or_else(|| TpmRc::KEY.with(blame_public))?;
                let loaded = MlkemPrivateKey::<C>::load(pub_for_priv, seed)
                    .map_err(|e| e.map_unsupported(TpmRc::PARMS.with(blame_public)))?
                    .ok_or_else(|| TpmRc::BINDING.to_rc())?;
                Some(loaded)
            } else {
                None
            };
            ObjectKey::Mlkem {
                parms,
                public: pub_key,
                private: priv_key,
            }
        }
        PublicParmsAndId::Sym(parms, unique) => {
            check_sym_alg_supported::<C>(parms.alg)
                .map_err(|rc| attach_position(rc, blame_public))?;
            let key_secret = if let Some(sens) = sensitive {
                let TpmuSensitiveComposite::Sym(sym_key) = sens.sensitive else {
                    return Err(TpmRc::TYPE.with(blame_sensitive));
                };
                if sym_key.as_slice().len() != parms.alg.key_bytes() {
                    return Err(TpmRc::KEY_SIZE.with(blame_sensitive));
                }
                if sens.seed_value.as_slice().len() != digest_size {
                    return Err(TpmRc::KEY_SIZE.with(blame_sensitive));
                }
                let expected = compute_symmetric_unique::<C>(
                    name_alg,
                    sens.seed_value.as_slice(),
                    sym_key.as_slice(),
                )?;
                if !C::ct_eq(unique.as_slice(), expected.as_slice()) {
                    return Err(TpmRc::BINDING.to_rc());
                }
                Some(SymKeySecret::new(sym_key.as_slice()).ok_or(TpmRc::FAILURE)?)
            } else {
                if unique.as_slice().len() != digest_size {
                    return Err(TpmRc::KEY.with(blame_public));
                }
                None
            };
            let unique_buf = DigestBuf::from_slice(unique.as_slice()).ok_or(TpmRc::FAILURE)?;
            ObjectKey::Sym {
                parms,
                unique: unique_buf,
                key: key_secret,
            }
        }
        PublicParmsAndId::KeyedHash(scheme, unique) => {
            let secret = if let Some(sens) = sensitive {
                let TpmuSensitiveComposite::KeyedHash(bits) = sens.sensitive else {
                    return Err(TpmRc::TYPE.with(blame_sensitive));
                };
                let max_len = match scheme {
                    Some(TpmtKeyedHashScheme::Hmac(h)) => h.block_size().min(SensitiveData::CAP),
                    None => SensitiveData::CAP,
                    Some(TpmtKeyedHashScheme::Xor(_)) => {
                        return Err(TpmRc::SCHEME.with(blame_public));
                    }
                };
                if bits.as_slice().len() > max_len {
                    return Err(TpmRc::KEY_SIZE.with(blame_sensitive));
                }
                if sens.seed_value.as_slice().len() != digest_size {
                    return Err(TpmRc::KEY_SIZE.with(blame_sensitive));
                }
                let expected = compute_symmetric_unique::<C>(
                    name_alg,
                    sens.seed_value.as_slice(),
                    bits.as_slice(),
                )?;
                if !C::ct_eq(unique.as_slice(), expected.as_slice()) {
                    return Err(TpmRc::BINDING.to_rc());
                }
                Some(KeyedHashSecret::new(bits.as_slice()).ok_or(TpmRc::FAILURE)?)
            } else {
                if unique.as_slice().len() != digest_size {
                    return Err(TpmRc::KEY.with(blame_public));
                }
                None
            };
            let unique_buf = DigestBuf::from_slice(unique.as_slice()).ok_or(TpmRc::FAILURE)?;
            ObjectKey::KeyedHash {
                scheme,
                unique: unique_buf,
                secret,
            }
        }
    };

    // Part 1 §24.7.4 / `CryptUtil.c:1572`: Storage Key `seedValue` must be at
    // least half the digest size and at most the full digest size of `nameAlg`.
    if let Some(sens) = sensitive
        && attrs.contains(TpmaObject::RESTRICTED | TpmaObject::DECRYPT)
    {
        let seed_len = sens.seed_value.as_slice().len();
        if seed_len < digest_size / 2 || seed_len > digest_size {
            return Err(TpmRc::SIZE.with(blame_sensitive));
        }
    }

    Ok(key)
}

/// Generates object key material and `seedValue` for `TPM2_Create` or
/// `TPM2_CreatePrimary` (`CryptoCommon_CreateObject`).
///
/// For Endorsement primary keys, `endorsement_proofs` carries
/// `Some((sh_proof, eh_proof))`, which are stirred into the DRBG *after*
/// generating the keypair and *before* drawing `seedValue` (Part 1 §24.7.4).
#[inline(never)]
pub(crate) fn generate_object_key<C: Crypto>(
    template: &TpmtPublic<'_>,
    name_alg: TpmiAlgHash,
    in_sensitive_data: &[u8],
    entropy: &mut EntropySource<'_, C>,
    endorsement_proofs: Option<(&[u8], &[u8])>,
    blame_sensitive: Position,
    blame_public: Position,
) -> Result<(ObjectKey<C>, SeedBuf), TpmRc> {
    let attrs = template.object_attributes;
    let origin = attrs.contains(TpmaObject::SENSITIVE_DATA_ORIGIN);
    let digest_size = name_alg.digest_size();

    // Helper to draw `seedValue` after optional Endorsement DRBG stir.
    let draw_seed = |entropy: &mut EntropySource<'_, C>| -> Result<SeedBuf, TpmRc> {
        if let Some((sh_proof, eh_proof)) = endorsement_proofs {
            entropy.stir_bytes(sh_proof).map_err(|_| TpmRc::FAILURE)?;
            entropy.stir_bytes(eh_proof).map_err(|_| TpmRc::FAILURE)?;
        }
        let mut raw = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
        entropy
            .fill_bytes(&mut raw[..digest_size])
            .map_err(|_| TpmRc::FAILURE)?;
        SeedBuf::from_slice(&raw[..digest_size]).ok_or(TpmRc::FAILURE)
    };

    let is_asym_storage = attrs.contains(TpmaObject::RESTRICTED | TpmaObject::DECRYPT)
        && !attrs.contains(TpmaObject::SIGN_ENCRYPT);

    match template.parms_and_id {
        PublicParmsAndId::Rsa(parms, _) => {
            let priv_key = entropy
                .gen_rsa(parms.key_bits, parms.exponent)
                .map_err(|e| e.map_unsupported(TpmRc::VALUE.with(blame_public)))?;
            let mut mod_buf: RsaModulusBuffer = [0u8; TpmiRsaKeyBits::MAX_PUB_KEY_BYTES];
            let modulus = priv_key.modulus(&mut mod_buf).map_err(|_| TpmRc::FAILURE)?;
            let pub_key = RsaPublicKey::<C>::load(parms.key_bits, parms.exponent, modulus)
                .map_err(|_| TpmRc::FAILURE)?
                .ok_or(TpmRc::FAILURE)?;
            let seed_value = if is_asym_storage {
                draw_seed(entropy)?
            } else {
                SeedBuf::default()
            };
            Ok((
                ObjectKey::Rsa {
                    parms,
                    public: pub_key,
                    private: Some(priv_key),
                },
                seed_value,
            ))
        }
        PublicParmsAndId::Ecc(parms, _) => {
            let priv_key = entropy
                .gen_ecc(parms.curve_id, parms.scheme)
                .map_err(|e| e.map_unsupported(TpmRc::CURVE.with(blame_public)))?;
            let mut x: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
            let mut y: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
            let point = priv_key.point(&mut x, &mut y).map_err(|_| TpmRc::FAILURE)?;
            let pub_key = EccPublicKey::<C>::load(parms.curve_id, parms.scheme, point)
                .map_err(|_| TpmRc::FAILURE)?
                .ok_or(TpmRc::FAILURE)?;
            let seed_value = if is_asym_storage {
                draw_seed(entropy)?
            } else {
                SeedBuf::default()
            };
            Ok((
                ObjectKey::Ecc {
                    parms,
                    public: pub_key,
                    private: Some(priv_key),
                },
                seed_value,
            ))
        }
        PublicParmsAndId::Mldsa(parms, _) => {
            let priv_key = entropy
                .gen_mldsa(parms.parameter_set)
                .map_err(|e| e.map_unsupported(TpmRc::PARMS.with(blame_public)))?;
            let mut pk_buf: MldsaPubKeyBuffer = [0u8; TpmiMldsaParms::MAX_PUB_KEY_BYTES];
            let pk = priv_key.public(&mut pk_buf).map_err(|_| TpmRc::FAILURE)?;
            let pub_key = MldsaPublicKey::<C>::load(parms.parameter_set, pk)
                .map_err(|_| TpmRc::FAILURE)?
                .ok_or(TpmRc::FAILURE)?;
            Ok((
                ObjectKey::Mldsa {
                    parms,
                    public: pub_key,
                    private: Some(priv_key),
                },
                SeedBuf::default(),
            ))
        }
        PublicParmsAndId::HashMldsa(parms, _) => {
            let priv_key = entropy
                .gen_mldsa(parms.parameter_set)
                .map_err(|e| e.map_unsupported(TpmRc::PARMS.with(blame_public)))?;
            let mut pk_buf: MldsaPubKeyBuffer = [0u8; TpmiMldsaParms::MAX_PUB_KEY_BYTES];
            let pk = priv_key.public(&mut pk_buf).map_err(|_| TpmRc::FAILURE)?;
            let pub_key = MldsaPublicKey::<C>::load(parms.parameter_set, pk)
                .map_err(|_| TpmRc::FAILURE)?
                .ok_or(TpmRc::FAILURE)?;
            Ok((
                ObjectKey::HashMldsa {
                    parms,
                    public: pub_key,
                    private: Some(priv_key),
                },
                SeedBuf::default(),
            ))
        }
        PublicParmsAndId::Mlkem(parms, _) => {
            let priv_key = entropy
                .gen_mlkem(parms.parameter_set)
                .map_err(|e| e.map_unsupported(TpmRc::PARMS.with(blame_public)))?;
            let mut pk_buf: MlkemPubKeyBuffer = [0u8; TpmiMlkemParms::MAX_PUB_KEY_BYTES];
            let pk = priv_key.public(&mut pk_buf).map_err(|_| TpmRc::FAILURE)?;
            let pub_key = MlkemPublicKey::<C>::load(parms.parameter_set, pk)
                .map_err(|_| TpmRc::FAILURE)?
                .ok_or(TpmRc::FAILURE)?;
            let seed_value = if is_asym_storage {
                draw_seed(entropy)?
            } else {
                SeedBuf::default()
            };
            Ok((
                ObjectKey::Mlkem {
                    parms,
                    public: pub_key,
                    private: Some(priv_key),
                },
                seed_value,
            ))
        }
        PublicParmsAndId::Sym(parms, _) => {
            let key_len = parms.alg.key_bytes();
            let mut key_buf = Zeroizing::new([0u8; AlgSym::MAX_KEY_BYTES]);
            if !origin {
                if in_sensitive_data.len() != key_len {
                    return Err(TpmRc::KEY_SIZE.with(blame_sensitive));
                }
                key_buf[..key_len].copy_from_slice(in_sensitive_data);
            } else {
                entropy
                    .fill_bytes(&mut key_buf[..key_len])
                    .map_err(|_| TpmRc::FAILURE)?;
            }
            let seed_value = draw_seed(entropy)?;
            let unique = compute_symmetric_unique::<C>(
                name_alg,
                seed_value.as_slice(),
                &key_buf[..key_len],
            )?;
            let key = SymKeySecret::new(&key_buf[..key_len]).ok_or(TpmRc::FAILURE)?;
            Ok((
                ObjectKey::Sym {
                    parms,
                    unique,
                    key: Some(key),
                },
                seed_value,
            ))
        }
        PublicParmsAndId::KeyedHash(scheme, _) => {
            let mut data_buf = Zeroizing::new([0u8; SensitiveData::CAP]);
            let data_len = if !origin {
                if attrs.contains(TpmaObject::SIGN_ENCRYPT) {
                    let Some(TpmtKeyedHashScheme::Hmac(h)) = scheme else {
                        return Err(TpmRc::SCHEME.with(blame_public));
                    };
                    if in_sensitive_data.len() > h.block_size().min(SensitiveData::CAP) {
                        return Err(TpmRc::SIZE.with(blame_sensitive));
                    }
                }
                if in_sensitive_data.len() > SensitiveData::CAP {
                    return Err(TpmRc::SIZE.with(blame_sensitive));
                }
                data_buf[..in_sensitive_data.len()].copy_from_slice(in_sensitive_data);
                in_sensitive_data.len()
            } else {
                // Part 3 §12.1 item 4: TPM-generated HMAC key is the size of
                // `nameAlg`'s digest.
                entropy
                    .fill_bytes(&mut data_buf[..digest_size])
                    .map_err(|_| TpmRc::FAILURE)?;
                digest_size
            };
            let seed_value = draw_seed(entropy)?;
            let unique = compute_symmetric_unique::<C>(
                name_alg,
                seed_value.as_slice(),
                &data_buf[..data_len],
            )?;
            let secret = KeyedHashSecret::new(&data_buf[..data_len]).ok_or(TpmRc::FAILURE)?;
            Ok((
                ObjectKey::KeyedHash {
                    scheme,
                    unique,
                    secret: Some(secret),
                },
                seed_value,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tpm2::crypto::backend::{
        Ecc, Hash, HashState, Hmac, HmacState, Mldsa, Mlkem, Rsa, Symmetric, SymmetricState,
    };
    use tpm2::crypto::{Block, Direction, Drbg};
    use tpm2::{
        Hkdf, Tpm2bDigest, Tpm2bEccParameter, Tpm2bPublicKeyMldsa, Tpm2bPublicKeyMlkem,
        Tpm2bPublicKeyRsa, TpmsEccParms, TpmsEccPoint, TpmsMldsaParms, TpmsMlkemParms,
        TpmsRsaParms,
    };

    #[derive(Default)]
    struct DummyRng;
    impl Rng for DummyRng {
        fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
            for (i, b) in out.iter_mut().enumerate() {
                *b = (i as u8).wrapping_add(1);
            }
            Ok(())
        }
        fn stir_bytes(&mut self, _: &[u8]) -> Result<(), CryptoError> {
            Ok(())
        }
    }
    impl Drbg for DummyRng {
        fn from_seed(_: &[u8]) -> Result<Self, CryptoError> {
            Ok(Self)
        }
    }

    struct DummyHash;
    impl HashState<32> for DummyHash {
        fn init() -> Result<Self, CryptoError> {
            Ok(Self)
        }
        fn update(&mut self, _: &[u8]) -> Result<(), CryptoError> {
            Ok(())
        }
        fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
            out.fill(0xAA);
            Ok(())
        }
    }

    struct DummyHash64;
    impl HashState<64> for DummyHash64 {
        fn init() -> Result<Self, CryptoError> {
            Ok(Self)
        }
        fn update(&mut self, _: &[u8]) -> Result<(), CryptoError> {
            Ok(())
        }
        fn finalize(&mut self, out: &mut [u8; 64]) -> Result<(), CryptoError> {
            out.fill(0xBB);
            Ok(())
        }
    }

    struct DummyHmac;
    impl HmacState<32> for DummyHmac {
        fn init(_: &[u8]) -> Result<Self, CryptoError> {
            Ok(Self)
        }
        fn update(&mut self, _: &[u8]) -> Result<(), CryptoError> {
            Ok(())
        }
        fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
            out.fill(0xCC);
            Ok(())
        }
    }

    struct DummyAes128;
    impl SymmetricState<16> for DummyAes128 {
        fn init(_: &[u8; 16]) -> Result<Self, CryptoError> {
            Ok(Self)
        }
        fn ctr(&self, _: &mut Block, _: &mut [u8]) -> Result<(), CryptoError> {
            Ok(())
        }
        fn ofb(&self, _: &mut Block, _: &mut [u8]) -> Result<(), CryptoError> {
            Ok(())
        }
        fn cbc(&self, _: Direction, _: &mut Block, _: &mut [Block]) -> Result<(), CryptoError> {
            Ok(())
        }
        fn cfb(&self, _: Direction, _: &mut Block, _: &mut [u8]) -> Result<(), CryptoError> {
            Ok(())
        }
        fn ecb(&self, _: Direction, _: &mut [Block]) -> Result<(), CryptoError> {
            Ok(())
        }
    }

    struct ValCrypto;
    impl Random for ValCrypto {
        type Rng = DummyRng;
        type Drbg = DummyRng;
    }
    impl Hash for ValCrypto {
        type Sha256 = DummyHash;
        type Sha384 = !;
        type Sha512 = DummyHash64;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Hmac for ValCrypto {
        type Sha256 = DummyHmac;
        type Sha384 = !;
        type Sha512 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Symmetric for ValCrypto {
        type Aes128 = DummyAes128;
        type Aes256 = !;
    }
    impl Rsa for ValCrypto {
        type Rsa2048 = !;
        type Rsa3072 = !;
        type Rsa4096 = !;
    }
    impl Ecc for ValCrypto {
        type NistP256 = !;
        type NistP384 = !;
        type NistP521 = !;
        type Ed25519 = !;
        type Ed448 = !;
        type X25519 = !;
        type X448 = !;
    }
    impl Mldsa for ValCrypto {
        type Mldsa44 = !;
        type Mldsa65 = !;
        type Mldsa87 = !;
    }
    impl Mlkem for ValCrypto {
        type Mlkem512 = !;
        type Mlkem768 = !;
        type Mlkem1024 = !;
    }
    impl Crypto for ValCrypto {
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            a == b
        }
    }

    fn ecc_pub(
        attrs: TpmaObject,
        curve_id: TpmEccCurve,
        scheme: Option<TpmtEccScheme>,
        symmetric: Option<TpmtSymDefObject>,
        kdf: Option<Hkdf>,
    ) -> TpmtPublic<'static> {
        TpmtPublic {
            name_alg: TpmiAlgHash::Sha256,
            object_attributes: attrs,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::Ecc(
                TpmsEccParms {
                    symmetric,
                    scheme,
                    curve_id,
                    kdf,
                },
                TpmsEccPoint {
                    x: Tpm2bEccParameter::default(),
                    y: Tpm2bEccParameter::default(),
                },
            ),
        }
    }

    #[test]
    fn issue_364_bans_enforced_across_types() {
        let base_sign = TpmaObject::SIGN_ENCRYPT | TpmaObject::SENSITIVE_DATA_ORIGIN;

        // 1. X509_SIGN rejected.
        let p = ecc_pub(
            base_sign | TpmaObject::X509_SIGN,
            TpmEccCurve::NistP256,
            Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
            None,
            None,
        );
        assert_eq!(
            validate_public_attributes::<ValCrypto>(None, Some(Handle::RH_OWNER), &p),
            Err(TpmRc::ATTRIBUTES.to_rc())
        );

        // 2. Dual-use SIGN_ENCRYPT | DECRYPT rejected for asymmetric keys,
        //    allowed for unrestricted `TPM_ALG_SYMCIPHER` (Part 0 v185), and
        //    rejected for restricted `TPM_ALG_SYMCIPHER`.
        let p = ecc_pub(
            base_sign | TpmaObject::DECRYPT,
            TpmEccCurve::NistP256,
            None,
            None,
            None,
        );
        assert_eq!(
            validate_public_attributes::<ValCrypto>(None, Some(Handle::RH_OWNER), &p),
            Err(TpmRc::ATTRIBUTES.to_rc())
        );
        let p_sym_dual = TpmtPublic {
            name_alg: TpmiAlgHash::Sha256,
            object_attributes: base_sign | TpmaObject::DECRYPT,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::Sym(
                TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgCipherMode::Cfb),
                },
                Tpm2bDigest::default(),
            ),
        };
        assert!(
            validate_public_attributes::<ValCrypto>(None, Some(Handle::RH_OWNER), &p_sym_dual)
                .is_ok()
        );
        let mut p_sym_restricted_dual = p_sym_dual;
        p_sym_restricted_dual.object_attributes |= TpmaObject::RESTRICTED;
        assert_eq!(
            validate_public_attributes::<ValCrypto>(
                None,
                Some(Handle::RH_OWNER),
                &p_sym_restricted_dual
            ),
            Err(TpmRc::ATTRIBUTES.to_rc())
        );

        // 2. Wildcard asymmetric scheme (`scheme == None`) rejected for non-storage keys.
        let p = ecc_pub(base_sign, TpmEccCurve::NistP256, None, None, None);
        assert_eq!(
            validate_public_attributes::<ValCrypto>(None, Some(Handle::RH_OWNER), &p),
            Err(TpmRc::SCHEME.to_rc())
        );
        let p_rsa = TpmtPublic {
            name_alg: TpmiAlgHash::Sha256,
            object_attributes: base_sign,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::Rsa(
                TpmsRsaParms {
                    symmetric: None,
                    scheme: None,
                    key_bits: TpmiRsaKeyBits::Rsa2048,
                    exponent: 0,
                },
                Tpm2bPublicKeyRsa::default(),
            ),
        };
        assert_eq!(
            validate_public_attributes::<ValCrypto>(None, Some(Handle::RH_OWNER), &p_rsa),
            Err(TpmRc::SCHEME.to_rc())
        );

        // 4. Derivation parent (`KeyedHash` with `XOR` scheme) rejected.
        let p_kh_xor = TpmtPublic {
            name_alg: TpmiAlgHash::Sha256,
            object_attributes: TpmaObject::RESTRICTED
                | TpmaObject::DECRYPT
                | TpmaObject::SENSITIVE_DATA_ORIGIN,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::KeyedHash(
                Some(TpmtKeyedHashScheme::Xor(TpmiAlgHash::Sha256)),
                Tpm2bDigest::default(),
            ),
        };
        assert_eq!(
            validate_public_attributes::<ValCrypto>(None, Some(Handle::RH_OWNER), &p_kh_xor),
            Err(TpmRc::SCHEME.to_rc())
        );

        // 5. Derivation parent (`KeyedHash` with `DECRYPT`) rejected.
        let p_kh_decrypt = TpmtPublic {
            name_alg: TpmiAlgHash::Sha256,
            object_attributes: TpmaObject::RESTRICTED
                | TpmaObject::DECRYPT
                | TpmaObject::SENSITIVE_DATA_ORIGIN,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::KeyedHash(None, Tpm2bDigest::default()),
        };
        assert_eq!(
            validate_public_attributes::<ValCrypto>(None, Some(Handle::RH_OWNER), &p_kh_decrypt),
            Err(TpmRc::ATTRIBUTES.to_rc())
        );
    }

    #[test]
    fn spec_bugs_2_and_6_and_pqc_scheme_rules() {
        let sign = TpmaObject::SIGN_ENCRYPT | TpmaObject::SENSITIVE_DATA_ORIGIN;
        let decrypt = TpmaObject::DECRYPT | TpmaObject::SENSITIVE_DATA_ORIGIN;
        let storage = TpmaObject::RESTRICTED | decrypt;
        let aes128_cfb = Some(TpmtSymDefObject {
            alg: AlgSym::Aes128,
            mode: Some(TpmiAlgCipherMode::Cfb),
        });

        // Spec Bug 2: Curve25519 allows EdDSA, HashEdDSA, ECDH (unrestricted decrypt), None (storage).
        assert!(
            validate_public_attributes::<ValCrypto>(
                None,
                Some(Handle::RH_OWNER),
                &ecc_pub(
                    sign,
                    TpmEccCurve::Curve25519,
                    Some(TpmtEccScheme::Eddsa),
                    None,
                    None
                )
            )
            .is_ok()
        );
        assert!(
            validate_public_attributes::<ValCrypto>(
                None,
                Some(Handle::RH_OWNER),
                &ecc_pub(
                    sign,
                    TpmEccCurve::Curve25519,
                    Some(TpmtEccScheme::HashEddsa),
                    None,
                    None
                )
            )
            .is_ok()
        );
        assert!(
            validate_public_attributes::<ValCrypto>(
                None,
                Some(Handle::RH_OWNER),
                &ecc_pub(
                    decrypt,
                    TpmEccCurve::Curve25519,
                    Some(TpmtEccScheme::Ecdh(TpmiAlgHash::Sha256)),
                    None,
                    None
                )
            )
            .is_ok()
        );
        assert!(
            validate_public_attributes::<ValCrypto>(
                None,
                Some(Handle::RH_OWNER),
                &ecc_pub(storage, TpmEccCurve::Curve25519, None, aes128_cfb, None)
            )
            .is_ok()
        );
        // Curve25519 rejects ECDSA; Curve448 rejects HashEdDSA until SHAKE256-512 lands.
        assert_eq!(
            validate_public_attributes::<ValCrypto>(
                None,
                Some(Handle::RH_OWNER),
                &ecc_pub(
                    sign,
                    TpmEccCurve::Curve25519,
                    Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
                    None,
                    None
                )
            ),
            Err(TpmRc::SCHEME.to_rc())
        );
        assert_eq!(
            validate_public_attributes::<ValCrypto>(
                None,
                Some(Handle::RH_OWNER),
                &ecc_pub(
                    sign,
                    TpmEccCurve::Curve448,
                    Some(TpmtEccScheme::HashEddsa),
                    None,
                    None
                )
            ),
            Err(TpmRc::SCHEME.to_rc())
        );

        // Spec Bug 6: non-null ECC kdf -> KDF.
        assert_eq!(
            validate_public_attributes::<ValCrypto>(
                None,
                Some(Handle::RH_OWNER),
                &ecc_pub(
                    decrypt,
                    TpmEccCurve::NistP256,
                    Some(TpmtEccScheme::Ecdh(TpmiAlgHash::Sha256)),
                    None,
                    Some(Hkdf(TpmiAlgHash::Sha256))
                )
            ),
            Err(TpmRc::KDF.to_rc())
        );

        // ML-DSA restricted + allowExternalMu -> ATTRIBUTES.
        let p_mldsa = TpmtPublic {
            name_alg: TpmiAlgHash::Sha256,
            object_attributes: sign | TpmaObject::RESTRICTED,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::Mldsa(
                TpmsMldsaParms {
                    parameter_set: TpmiMldsaParms::Mldsa44,
                    allow_external_mu: true,
                },
                Tpm2bPublicKeyMldsa::default(),
            ),
        };
        assert_eq!(
            validate_public_attributes::<ValCrypto>(None, Some(Handle::RH_OWNER), &p_mldsa),
            Err(TpmRc::ATTRIBUTES.to_rc())
        );

        // ML-KEM non-storage with symmetric != NULL -> SYMMETRIC.
        let p_mlkem = TpmtPublic {
            name_alg: TpmiAlgHash::Sha256,
            object_attributes: decrypt,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::Mlkem(
                TpmsMlkemParms {
                    symmetric: aes128_cfb,
                    parameter_set: TpmiMlkemParms::Mlkem512,
                },
                Tpm2bPublicKeyMlkem::default(),
            ),
        };
        assert_eq!(
            validate_public_attributes::<ValCrypto>(None, Some(Handle::RH_OWNER), &p_mlkem),
            Err(TpmRc::SYMMETRIC.to_rc())
        );

        // Storage key with non-CFB mode -> MODE.
        let aes128_cbc = Some(TpmtSymDefObject {
            alg: AlgSym::Aes128,
            mode: Some(TpmiAlgCipherMode::Cbc),
        });
        assert_eq!(
            validate_public_attributes::<ValCrypto>(
                None,
                Some(Handle::RH_OWNER),
                &ecc_pub(storage, TpmEccCurve::NistP256, None, aes128_cbc, None)
            ),
            Err(TpmRc::MODE.to_rc())
        );
    }
}
