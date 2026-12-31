//! Object template validation, key loading, cryptographic binding checks, and
//! key generation shared across `TPM2_CreatePrimary`, `TPM2_Create`,
//! `TPM2_Load`, `TPM2_LoadExternal`, and `TPM2_Import`.

use tpm2::crypto::backend::{EccCurve, PrivateKey, Random, Symmetric, SymmetricState};
use tpm2::crypto::{
    Crypto, CryptoError, EccCoordBuffer, EccPrivateKey, EccPublicKey, HmacContext,
    MAX_ECC_COORD_BYTES, MldsaPrivateKey, MldsaPubKeyBuffer, MldsaPublicKey, MlkemPrivateKey,
    MlkemPubKeyBuffer, MlkemPublicKey, Rng, RsaModulusBuffer, RsaPrivateKey, RsaPublicKey,
    check_hash_supported, hash, hmac, mldsa_prehash_supported,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::limits::{SensitiveData, Tag};
use tpm2::{
    Alg, AlgSym, Handle, PublicParmsAndId, TpmEccCurve, TpmaObject, TpmiAlgCipherMode, TpmiAlgHash,
    TpmiAlgSymMode, TpmiMldsaParms, TpmiMlkemParms, TpmiRsaKeyBits, TpmtEccScheme,
    TpmtKeyedHashScheme, TpmtPublic, TpmtRsaScheme, TpmtSensitive, TpmtSymDefObject,
    TpmuSensitiveComposite,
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
        AlgSym::Aes192 => <C as Symmetric>::Aes192::IS_SUPPORTED,
        AlgSym::Aes256 => <C as Symmetric>::Aes256::IS_SUPPORTED,
        AlgSym::Sm4_128 => <C as Symmetric>::Sm4_128::IS_SUPPORTED,
        AlgSym::Camellia128 => <C as Symmetric>::Camellia128::IS_SUPPORTED,
        AlgSym::Camellia192 => <C as Symmetric>::Camellia192::IS_SUPPORTED,
        AlgSym::Camellia256 => <C as Symmetric>::Camellia256::IS_SUPPORTED,
    }
}

/// Returns whether `C` supports at least one key size in symmetric cipher
/// family `alg` (`Alg::AES`, `Alg::SM4`, `Alg::CAMELLIA`).
const fn sym_family_supported<C: Symmetric>(alg: Alg) -> bool {
    match alg {
        Alg::AES => {
            <C as Symmetric>::Aes128::IS_SUPPORTED
                || <C as Symmetric>::Aes192::IS_SUPPORTED
                || <C as Symmetric>::Aes256::IS_SUPPORTED
        }
        Alg::SM4 => <C as Symmetric>::Sm4_128::IS_SUPPORTED,
        Alg::CAMELLIA => {
            <C as Symmetric>::Camellia128::IS_SUPPORTED
                || <C as Symmetric>::Camellia192::IS_SUPPORTED
                || <C as Symmetric>::Camellia256::IS_SUPPORTED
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

const fn rsa_key_bits_supported<C: Crypto>(key_bits: TpmiRsaKeyBits) -> bool {
    match key_bits {
        TpmiRsaKeyBits::Rsa1024 => C::Rsa1024::IS_SUPPORTED,
        TpmiRsaKeyBits::Rsa2048 => C::Rsa2048::IS_SUPPORTED,
        TpmiRsaKeyBits::Rsa3072 => C::Rsa3072::IS_SUPPORTED,
        TpmiRsaKeyBits::Rsa4096 => C::Rsa4096::IS_SUPPORTED,
    }
}

const fn ecc_weierstrass_supported<C: Crypto>(curve: TpmEccCurve) -> bool {
    match curve {
        TpmEccCurve::NistP192 => C::NistP192::IS_SUPPORTED,
        TpmEccCurve::NistP224 => C::NistP224::IS_SUPPORTED,
        TpmEccCurve::NistP256 => C::NistP256::IS_SUPPORTED,
        TpmEccCurve::NistP384 => C::NistP384::IS_SUPPORTED,
        TpmEccCurve::NistP521 => C::NistP521::IS_SUPPORTED,
        TpmEccCurve::BNP256 => C::BNP256::IS_SUPPORTED,
        TpmEccCurve::BNP638 => C::BNP638::IS_SUPPORTED,
        TpmEccCurve::SM2P256 => C::SM2P256::IS_SUPPORTED,
        TpmEccCurve::BpP256R1 => C::BpP256R1::IS_SUPPORTED,
        TpmEccCurve::BpP384R1 => C::BpP384R1::IS_SUPPORTED,
        TpmEccCurve::BpP512R1 => C::BpP512R1::IS_SUPPORTED,
        TpmEccCurve::Curve25519 | TpmEccCurve::Curve448 => false,
    }
}

const fn ecc_curve_supports_ecdsa<C: Crypto>(curve: TpmEccCurve) -> bool {
    match curve {
        TpmEccCurve::NistP192 => C::NistP192::ECDSA_SUPPORTED,
        TpmEccCurve::NistP224 => C::NistP224::ECDSA_SUPPORTED,
        TpmEccCurve::NistP256 => C::NistP256::ECDSA_SUPPORTED,
        TpmEccCurve::NistP384 => C::NistP384::ECDSA_SUPPORTED,
        TpmEccCurve::NistP521 => C::NistP521::ECDSA_SUPPORTED,
        TpmEccCurve::BNP256 => C::BNP256::ECDSA_SUPPORTED,
        TpmEccCurve::BNP638 => C::BNP638::ECDSA_SUPPORTED,
        TpmEccCurve::SM2P256 => C::SM2P256::ECDSA_SUPPORTED,
        TpmEccCurve::BpP256R1 => C::BpP256R1::ECDSA_SUPPORTED,
        TpmEccCurve::BpP384R1 => C::BpP384R1::ECDSA_SUPPORTED,
        TpmEccCurve::BpP512R1 => C::BpP512R1::ECDSA_SUPPORTED,
        TpmEccCurve::Curve25519 | TpmEccCurve::Curve448 => false,
    }
}

const fn ecc_curve_supports_sm2<C: Crypto>(curve: TpmEccCurve) -> bool {
    match curve {
        TpmEccCurve::NistP192 => C::NistP192::SM2_SUPPORTED,
        TpmEccCurve::NistP224 => C::NistP224::SM2_SUPPORTED,
        TpmEccCurve::NistP256 => C::NistP256::SM2_SUPPORTED,
        TpmEccCurve::NistP384 => C::NistP384::SM2_SUPPORTED,
        TpmEccCurve::NistP521 => C::NistP521::SM2_SUPPORTED,
        TpmEccCurve::BNP256 => C::BNP256::SM2_SUPPORTED,
        TpmEccCurve::BNP638 => C::BNP638::SM2_SUPPORTED,
        TpmEccCurve::SM2P256 => C::SM2P256::SM2_SUPPORTED,
        TpmEccCurve::BpP256R1 => C::BpP256R1::SM2_SUPPORTED,
        TpmEccCurve::BpP384R1 => C::BpP384R1::SM2_SUPPORTED,
        TpmEccCurve::BpP512R1 => C::BpP512R1::SM2_SUPPORTED,
        TpmEccCurve::Curve25519 | TpmEccCurve::Curve448 => false,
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
pub(crate) const fn public_type_supported<C: Crypto>(alg: Alg) -> bool {
    match alg {
        Alg::KEYEDHASH => true,
        Alg::SYMCIPHER => {
            sym_family_supported::<C>(Alg::AES)
                || sym_family_supported::<C>(Alg::SM4)
                || sym_family_supported::<C>(Alg::CAMELLIA)
        }
        Alg::RSA => {
            C::Rsa1024::IS_SUPPORTED
                || C::Rsa2048::IS_SUPPORTED
                || C::Rsa3072::IS_SUPPORTED
                || C::Rsa4096::IS_SUPPORTED
        }
        Alg::ECC => {
            C::NistP192::IS_SUPPORTED
                || C::NistP224::IS_SUPPORTED
                || C::NistP256::IS_SUPPORTED
                || C::NistP384::IS_SUPPORTED
                || C::NistP521::IS_SUPPORTED
                || C::BNP256::IS_SUPPORTED
                || C::BNP638::IS_SUPPORTED
                || C::SM2P256::IS_SUPPORTED
                || C::BpP256R1::IS_SUPPORTED
                || C::BpP384R1::IS_SUPPORTED
                || C::BpP512R1::IS_SUPPORTED
                || C::Ed25519::IS_SUPPORTED
                || C::Ed448::IS_SUPPORTED
                || C::X25519::IS_SUPPORTED
                || C::X448::IS_SUPPORTED
        }
        Alg::MLDSA | Alg::HASH_MLDSA => {
            C::Mldsa44::IS_SUPPORTED || C::Mldsa65::IS_SUPPORTED || C::Mldsa87::IS_SUPPORTED
        }
        Alg::MLKEM => {
            C::Mlkem512::IS_SUPPORTED || C::Mlkem768::IS_SUPPORTED || C::Mlkem1024::IS_SUPPORTED
        }
        _ => false,
    }
}

/// Validates that `sensitive`'s `sensitiveType` (`TPMI_ALG_PUBLIC`, Part 2
/// §12.3.2.4) has at least one supported instantiation in `C` before command
/// actions execute (Part 3 §5.8.2).
pub(crate) fn validate_sensitive_backend_support<C: Crypto>(
    sensitive: &TpmtSensitive<'_>,
    pos: Position,
) -> Result<(), TpmRc> {
    if !public_type_supported::<C>(sensitive.sensitive.sensitive_type()) {
        return Err(TpmRc::TYPE.with(pos));
    }
    Ok(())
}

/// Validates that every algorithm, key size, curve, parameter set, and scheme
/// referenced in `public` is supported by `C` (and not excluded by `#364`),
/// before any command actions execute (Part 3 §5.8.2).
pub(crate) fn validate_public_backend_support<C: Crypto>(
    public: &TpmtPublic<'_>,
    pos: Position,
) -> Result<(), TpmRc> {
    // Part 2 §12.2.2 (`TPMI_ALG_PUBLIC`) & §12.2.4 (`TPMT_PUBLIC`): `type`
    // precedes `nameAlg` and `parameters` in wire order (`TPM_RC_TYPE`).
    let public_alg = match public.parms_and_id {
        PublicParmsAndId::KeyedHash(..) => Alg::KEYEDHASH,
        PublicParmsAndId::Sym(..) => Alg::SYMCIPHER,
        PublicParmsAndId::Rsa(..) => Alg::RSA,
        PublicParmsAndId::Ecc(..) => Alg::ECC,
        PublicParmsAndId::Mldsa(..) => Alg::MLDSA,
        PublicParmsAndId::HashMldsa(..) => Alg::HASH_MLDSA,
        PublicParmsAndId::Mlkem(..) => Alg::MLKEM,
    };
    if !public_type_supported::<C>(public_alg) {
        return Err(TpmRc::TYPE.with(pos));
    }

    // Part 2 / Conflict 1 / #364: `nameAlg` must be non-null and supported.
    let name_alg = public.name_alg.ok_or_else(|| TpmRc::HASH.with(pos))?;
    check_hash_supported::<C>(name_alg).map_err(|e| e.map_unsupported(TpmRc::HASH.with(pos)))?;

    let attrs = public.object_attributes;
    let check_sym = |sym: TpmtSymDefObject| -> Result<(), TpmRc> {
        check_sym_alg_supported::<C>(sym.alg).map_err(|rc| attach_position(rc, pos))?;
        if matches!(sym.mode, Some(TpmiAlgSymMode::Cmac)) {
            return Err(TpmRc::MODE.with(pos));
        }
        Ok(())
    };

    match public.parms_and_id {
        PublicParmsAndId::Sym(sym, _) => check_sym(sym)?,
        PublicParmsAndId::KeyedHash(scheme, _) => match scheme {
            None => {}
            Some(TpmtKeyedHashScheme::Hmac(h)) => {
                check_hash_and_hmac_supported::<C>(h).map_err(|rc| attach_position(rc, pos))?;
            }
            Some(TpmtKeyedHashScheme::Xor(_)) => return Err(TpmRc::SCHEME.with(pos)),
        },
        PublicParmsAndId::Rsa(parms, _) => {
            if let Some(sym) = parms.symmetric {
                check_sym(sym)?;
            }
            if let Some(scheme) = parms.scheme {
                match scheme {
                    TpmtRsaScheme::Rsassa(h)
                    | TpmtRsaScheme::Rsapss(h)
                    | TpmtRsaScheme::Oaep(h) => {
                        check_hash_supported::<C>(h)
                            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(pos)))?;
                    }
                    TpmtRsaScheme::Rsaes => {}
                }
            }
            if !rsa_key_bits_supported::<C>(parms.key_bits) {
                return Err(TpmRc::VALUE.with(pos));
            }
        }
        PublicParmsAndId::Ecc(parms, _) => {
            // Wire order (Part 2 Table 196 `TPMS_ECC_PARMS`):
            // `symmetric` -> `scheme` -> `curveID` -> `kdf`.
            if let Some(sym) = parms.symmetric {
                check_sym(sym)?;
            }
            if let Some(scheme) = parms.scheme {
                match scheme {
                    TpmtEccScheme::Ecdsa(h) | TpmtEccScheme::Sm2(h) | TpmtEccScheme::Ecdh(h) => {
                        check_hash_supported::<C>(h)
                            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(pos)))?;
                    }
                    TpmtEccScheme::Eddsa | TpmtEccScheme::HashEddsa => {}
                    // Unimplemented ECC schemes are rejected at parameter validation.
                    TpmtEccScheme::Ecdaa(_)
                    | TpmtEccScheme::Ecschnorr(_)
                    | TpmtEccScheme::Ecmqv(_) => return Err(TpmRc::SCHEME.with(pos)),
                }
            }
            let curve_ok = match parms.curve_id {
                TpmEccCurve::Curve25519 => {
                    if attrs.contains(TpmaObject::SIGN_ENCRYPT)
                        || matches!(
                            parms.scheme,
                            Some(TpmtEccScheme::Eddsa | TpmtEccScheme::HashEddsa)
                        )
                    {
                        C::Ed25519::IS_SUPPORTED
                    } else if attrs.contains(TpmaObject::DECRYPT)
                        || matches!(parms.scheme, Some(TpmtEccScheme::Ecdh(_)))
                    {
                        C::X25519::IS_SUPPORTED
                    } else {
                        C::Ed25519::IS_SUPPORTED || C::X25519::IS_SUPPORTED
                    }
                }
                TpmEccCurve::Curve448 => {
                    if attrs.contains(TpmaObject::SIGN_ENCRYPT)
                        || matches!(
                            parms.scheme,
                            Some(TpmtEccScheme::Eddsa | TpmtEccScheme::HashEddsa)
                        )
                    {
                        C::Ed448::IS_SUPPORTED
                    } else if attrs.contains(TpmaObject::DECRYPT)
                        || matches!(parms.scheme, Some(TpmtEccScheme::Ecdh(_)))
                    {
                        C::X448::IS_SUPPORTED
                    } else {
                        C::Ed448::IS_SUPPORTED || C::X448::IS_SUPPORTED
                    }
                }
                c => ecc_weierstrass_supported::<C>(c),
            };
            if !curve_ok {
                return Err(TpmRc::CURVE.with(pos));
            }
            // Per-curve scheme backend support checks.
            if let Some(scheme) = parms.scheme {
                match scheme {
                    TpmtEccScheme::Ecdsa(_) => {
                        if !ecc_curve_supports_ecdsa::<C>(parms.curve_id) {
                            return Err(TpmRc::SCHEME.with(pos));
                        }
                    }
                    TpmtEccScheme::Sm2(_) => {
                        if !ecc_curve_supports_sm2::<C>(parms.curve_id) {
                            return Err(TpmRc::SCHEME.with(pos));
                        }
                    }
                    TpmtEccScheme::HashEddsa => match parms.curve_id {
                        TpmEccCurve::Curve25519 => {
                            check_hash_supported::<C>(TpmiAlgHash::Sha512)
                                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(pos)))?;
                        }
                        _ => return Err(TpmRc::SCHEME.with(pos)),
                    },
                    _ => {}
                }
            }
        }
        PublicParmsAndId::Mldsa(parms, _) => {
            if !mldsa_parms_supported::<C>(parms.parameter_set) {
                return Err(TpmRc::PARMS.with(pos));
            }
        }
        PublicParmsAndId::HashMldsa(parms, _) => {
            if !mldsa_parms_supported::<C>(parms.parameter_set) {
                return Err(TpmRc::PARMS.with(pos));
            }
            check_hash_supported::<C>(parms.hash_alg)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(pos)))?;
            if !mldsa_prehash_supported::<C>(parms.parameter_set, parms.hash_alg) {
                return Err(TpmRc::HASH.with(pos));
            }
        }
        PublicParmsAndId::Mlkem(parms, _) => {
            if let Some(sym) = parms.symmetric {
                check_sym(sym)?;
            }
            if !mlkem_parms_supported::<C>(parms.parameter_set) {
                return Err(TpmRc::PARMS.with(pos));
            }
        }
    }
    Ok(())
}

/// Validates that `C` supports both hashing and HMAC for `alg`.
pub(crate) fn check_hash_and_hmac_supported<C: Crypto>(alg: TpmiAlgHash) -> Result<(), TpmRc> {
    check_hash_supported::<C>(alg).map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    HmacContext::<C>::new(alg, &[]).map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    Ok(())
}

/// Computes the canonical `unique` digest for a `KeyedHash` or `Sym` object:
/// - `HMAC_nameAlg(seed_value, sensitive_bytes)` when `RESTRICTED | DECRYPT`
///   is set (symmetric storage parent, matching `tcgtpm` `CryptUtil.c:881-892`;
///   see `docs/specs/SpecBugs.md`);
/// - `H_nameAlg(seed_value || sensitive_bytes)` otherwise (Part 1 §24.5.3).
pub(crate) fn compute_symmetric_unique<C: Crypto>(
    name_alg: TpmiAlgHash,
    attrs: TpmaObject,
    seed_value: &[u8],
    sensitive_bytes: &[u8],
) -> Result<DigestBuf, TpmRc> {
    let mut out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let digest = if attrs.contains(TpmaObject::RESTRICTED | TpmaObject::DECRYPT) {
        hmac::<C>(name_alg, seed_value, &[sensitive_bytes], &mut out)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?
    } else {
        hash::<C>(name_alg, &[seed_value, sensitive_bytes], &mut out)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?
    };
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
            // #364: CMAC/SMAC modes are excluded.
            if matches!(sym.mode, Some(TpmiAlgSymMode::Cmac)) {
                return Err(TpmRc::MODE.to_rc());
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
                // and `#364` requires an explicit decrypt scheme (`OAEP` or `RSAES`).
                if parms.symmetric.is_some() {
                    return Err(TpmRc::SYMMETRIC.to_rc());
                }
                match parms.scheme {
                    Some(TpmtRsaScheme::Oaep(h)) => {
                        check_hash_supported::<C>(h)
                            .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
                    }
                    Some(TpmtRsaScheme::Rsaes) => {}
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
                    // Weierstrass signing key (#364: explicit scheme required;
                    // unimplemented `ECDAA`/`ECSchnorr` rejected).
                    match parms.scheme {
                        Some(TpmtEccScheme::Ecdsa(h) | TpmtEccScheme::Sm2(h)) => {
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
                // decrypt keys support `ECDH` only (`ECMQV` and `SM2` decrypt
                // are unimplemented).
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
        if let Some(name_alg) = public.name_alg {
            check_hash_and_hmac_supported::<C>(name_alg)?;
        }
        let Some(sym) = sym_algs else {
            return Err(TpmRc::SYMMETRIC.to_rc());
        };
        // Part 2 Table 152 (`TPMT_SYM_DEF_OBJECT`): parent mode shall be CFB.
        if sym.mode != Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)) {
            return Err(TpmRc::MODE.to_rc());
        }
        check_sym_alg_supported::<C>(sym.alg)?;

        // Part 3 §12.1: non-duplicable Storage Key child must match parent's
        // `nameAlg` and `symmetric` parameters.
        if attrs.contains(TpmaObject::FIXED_PARENT)
            && let Some(parent) = parent
        {
            if public.name_alg != Some(parent.name_alg) {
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
/// Returns the validated non-null `nameAlg` on success. Returned errors carry
/// no position; callers attach the parameter position of `public`.
pub(crate) fn validate_public_attributes<C: Crypto>(
    parent: Option<&LoadedObject<C>>,
    primary_hierarchy: Option<Handle>,
    public: &TpmtPublic<'_>,
) -> Result<TpmiAlgHash, TpmRc> {
    let name_alg = public.name_alg.ok_or_else(|| TpmRc::HASH.to_rc())?;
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
                    attrs,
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
                    attrs,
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
                attrs,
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
                attrs,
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
        Cmac, Ecc, Hash, HashState, Hmac, HmacState, Mldsa, Mlkem, Rsa, Symmetric, SymmetricState,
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
        type Sha1 = !;
        type Sha256 = DummyHash;
        type Sha384 = !;
        type Sha512 = DummyHash64;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Hmac for ValCrypto {
        type Sha1 = !;
        type Sha256 = DummyHmac;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Cmac for ValCrypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Symmetric for ValCrypto {
        type Aes128 = DummyAes128;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Rsa for ValCrypto {
        type Rsa1024 = !;
        type Rsa2048 = !;
        type Rsa3072 = !;
        type Rsa4096 = !;
    }
    impl Ecc for ValCrypto {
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
            name_alg: Some(TpmiAlgHash::Sha256),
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
        let aes128_cfb = Some(TpmtSymDefObject {
            alg: AlgSym::Aes128,
            mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
        });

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
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: base_sign | TpmaObject::DECRYPT,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::Sym(
                TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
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

        // 3. Wildcard asymmetric scheme (`scheme == None`) rejected for non-storage keys.
        let p = ecc_pub(base_sign, TpmEccCurve::NistP256, None, None, None);
        assert_eq!(
            validate_public_attributes::<ValCrypto>(None, Some(Handle::RH_OWNER), &p),
            Err(TpmRc::SCHEME.to_rc())
        );
        let p_rsa = TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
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

        // 4. Derivation parent (`KeyedHash` with `Xor` / `DECRYPT`) rejected.
        let p_xor = TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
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
            validate_public_attributes::<ValCrypto>(None, Some(Handle::RH_OWNER), &p_xor),
            Err(TpmRc::SCHEME.to_rc())
        );

        // 5. CMAC mode rejected on SymCipher.
        let p_cmac = TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: base_sign,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::Sym(
                TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cmac),
                },
                Tpm2bDigest::default(),
            ),
        };
        assert_eq!(
            validate_public_attributes::<ValCrypto>(None, Some(Handle::RH_OWNER), &p_cmac),
            Err(TpmRc::MODE.to_rc())
        );

        // 6. NULL `nameAlg` rejected.
        let mut p_null = ecc_pub(
            TpmaObject::RESTRICTED | TpmaObject::DECRYPT | TpmaObject::SENSITIVE_DATA_ORIGIN,
            TpmEccCurve::NistP256,
            None,
            aes128_cfb,
            None,
        );
        p_null.name_alg = None;
        assert_eq!(
            validate_public_attributes::<ValCrypto>(None, Some(Handle::RH_OWNER), &p_null),
            Err(TpmRc::HASH.to_rc())
        );
    }

    #[test]
    fn spec_bugs_2_and_6_and_pqc_scheme_rules() {
        let sign = TpmaObject::SIGN_ENCRYPT | TpmaObject::SENSITIVE_DATA_ORIGIN;
        let decrypt = TpmaObject::DECRYPT | TpmaObject::SENSITIVE_DATA_ORIGIN;
        let storage = TpmaObject::RESTRICTED | decrypt;
        let aes128_cfb = Some(TpmtSymDefObject {
            alg: AlgSym::Aes128,
            mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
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
            name_alg: Some(TpmiAlgHash::Sha256),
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
            name_alg: Some(TpmiAlgHash::Sha256),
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
            mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cbc)),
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
