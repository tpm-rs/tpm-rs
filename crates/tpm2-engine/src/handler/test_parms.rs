use tpm2::crypto::{
    Crypto, any_ecc_supported, any_ecdsa_supported, any_hash_mldsa_supported, any_mldsa_supported,
    any_mlkem_supported, any_rsa_supported, any_sm2_supported, any_weierstrass_ecc_supported,
    ecc_curve_supported, ecdsa_supported, eddsa_supported, hash_supported, hmac_supported,
    mldsa_ext_mu_supported, mldsa_prehash_supported, mldsa_supported, mlkem_supported,
    montgomery_supported, rsa_supported, sm2_supported, sym_supported,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Alg, AlgSym, Hkdf, Locality, TpmCc, TpmEccCurve, TpmiAlgHash, TpmiAlgSymMode, TpmiMldsaParms,
    TpmiMlkemParms, TpmiRsaKeyBits, TpmiStCommandTag, TpmtEccScheme, TpmtRsaScheme,
    TpmtSymDefObject, Unmarshal,
};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::platform::Platform;
use crate::session::{marshal_empty_response_with_sessions, parse_sessions};

const P1: Position = Position::parameter(1);

/// Handles `TPM2_TestParms` (`0x0000018A`, Part 3 §30.3).
///
/// Unmarshals and validates `TPMT_PUBLIC_PARMS` in strict wire order against
/// both the `P::Crypto` backend's supported algorithms/key-sizes/curves and
/// `tpm-rs#364` / `SpecBugs.md` restrictions.
pub(crate) fn test_parms<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let mut sessions = parse_sessions(
        TpmCc::TestParms,
        tag,
        &mut body,
        &[],
        0,
        &engine.state.sessions,
    )?;
    engine.verify_non_auth_sessions(&mut sessions)?;

    unmarshal_and_validate_public_parms::<P::Crypto>(&mut body)?;
    if !body.is_empty() {
        return Err(TpmRc::SIZE.to_rc());
    }

    marshal_empty_response_with_sessions(engine, &sessions, rsp_body)
}

fn unmarshal_p1<'a, T: Unmarshal<'a>>(src: &mut &'a [u8]) -> Result<T, TpmRc> {
    T::unmarshal(src).map_err(|e| e.with(P1))
}

fn unmarshal_and_validate_public_parms<C: Crypto>(src: &mut &[u8]) -> Result<(), TpmRc> {
    match unmarshal_p1::<Alg>(src)? {
        Alg::KEYEDHASH => {
            match unmarshal_p1::<Alg>(src)? {
                Alg::NULL => {}
                Alg::HMAC => {
                    if !TpmiAlgHash::ALL
                        .iter()
                        .copied()
                        .any(|h| hash_supported::<C>(h) && hmac_supported::<C>(h))
                    {
                        return Err(TpmRc::VALUE.with(P1));
                    }
                    let hash_alg: TpmiAlgHash = unmarshal_p1(src)?;
                    if !hash_supported::<C>(hash_alg) || !hmac_supported::<C>(hash_alg) {
                        return Err(TpmRc::HASH.with(P1));
                    }
                }
                // #364: Derivation Parents (`KEYEDHASH` + `XOR`) are intentionally removed;
                // reject the scheme selector before reading union details.
                _ => return Err(TpmRc::VALUE.with(P1)),
            }
        }
        Alg::SYMCIPHER => {
            if !AlgSym::ALL.iter().copied().any(sym_supported::<C>) {
                return Err(TpmRc::TYPE.with(P1));
            }
            let sym: TpmtSymDefObject = unmarshal_p1(src)?;
            validate_symmetric::<C>(Some(sym))?;
        }
        Alg::RSA => {
            if !any_rsa_supported::<C>() {
                return Err(TpmRc::TYPE.with(P1));
            }
            let symmetric: Option<TpmtSymDefObject> = unmarshal_p1(src)?;
            validate_symmetric::<C>(symmetric)?;
            let scheme: Option<TpmtRsaScheme> = unmarshal_p1(src)?;
            if let Some(scheme) = scheme {
                match scheme {
                    TpmtRsaScheme::Rsassa(hash)
                    | TpmtRsaScheme::Rsapss(hash)
                    | TpmtRsaScheme::Oaep(hash) => validate_hash::<C>(hash)?,
                    TpmtRsaScheme::Rsaes => {}
                }
            }
            let key_bits: TpmiRsaKeyBits = unmarshal_p1(src)?;
            if !rsa_supported::<C>(key_bits) {
                return Err(TpmRc::VALUE.with(P1));
            }
            let exponent: u32 = unmarshal_p1(src)?;
            if exponent != 0 && (exponent < 3 || exponent.is_multiple_of(2)) {
                return Err(TpmRc::VALUE.with(P1));
            }
        }
        Alg::ECC => {
            if !any_ecc_supported::<C>() {
                return Err(TpmRc::TYPE.with(P1));
            }
            let symmetric: Option<TpmtSymDefObject> = unmarshal_p1(src)?;
            validate_symmetric::<C>(symmetric)?;
            let scheme = unmarshal_and_validate_ecc_scheme::<C>(src)?;
            let curve_id: TpmEccCurve = unmarshal_p1(src)?;
            validate_ecc_curve_and_scheme::<C>(curve_id, scheme)?;
            let kdf: Option<Hkdf> = unmarshal_p1(src)?;
            // Spec Bug 6: ECC key encapsulation is not implemented yet; reject non-null KDF.
            if kdf.is_some() {
                return Err(TpmRc::KDF.with(P1));
            }
        }
        Alg::MLDSA => {
            if !any_mldsa_supported::<C>() {
                return Err(TpmRc::TYPE.with(P1));
            }
            let parameter_set: TpmiMldsaParms = unmarshal_p1(src)?;
            if !mldsa_supported::<C>(parameter_set) {
                return Err(TpmRc::PARMS.with(P1));
            }
            let allow_external_mu: bool = unmarshal_p1(src)?;
            if allow_external_mu && !mldsa_ext_mu_supported::<C>(parameter_set) {
                return Err(TpmRc::EXT_MU.with(P1));
            }
        }
        Alg::HASH_MLDSA => {
            if !any_hash_mldsa_supported::<C>() {
                return Err(TpmRc::TYPE.with(P1));
            }
            let parameter_set: TpmiMldsaParms = unmarshal_p1(src)?;
            if !mldsa_supported::<C>(parameter_set) {
                return Err(TpmRc::PARMS.with(P1));
            }
            let hash_alg: TpmiAlgHash = unmarshal_p1(src)?;
            if !hash_supported::<C>(hash_alg)
                || !mldsa_prehash_supported::<C>(parameter_set, hash_alg)
            {
                return Err(TpmRc::HASH.with(P1));
            }
        }
        Alg::MLKEM => {
            if !any_mlkem_supported::<C>() {
                return Err(TpmRc::TYPE.with(P1));
            }
            let symmetric: Option<TpmtSymDefObject> = unmarshal_p1(src)?;
            validate_symmetric::<C>(symmetric)?;
            let parameter_set: TpmiMlkemParms = unmarshal_p1(src)?;
            if !mlkem_supported::<C>(parameter_set) {
                return Err(TpmRc::PARMS.with(P1));
            }
        }
        _ => return Err(TpmRc::TYPE.with(P1)),
    }
    Ok(())
}

fn validate_hash<C: Crypto>(hash_alg: TpmiAlgHash) -> Result<(), TpmRc> {
    if !hash_supported::<C>(hash_alg) {
        return Err(TpmRc::HASH.with(P1));
    }
    Ok(())
}

fn any_sym_in_family_supported<C: Crypto>(family: Alg) -> bool {
    AlgSym::ALL
        .iter()
        .copied()
        .any(|alg| alg.algorithm() == family && sym_supported::<C>(alg))
}

fn validate_symmetric<C: Crypto>(symmetric: Option<TpmtSymDefObject>) -> Result<(), TpmRc> {
    let Some(sym) = symmetric else {
        return Ok(());
    };
    if !sym_supported::<C>(sym.alg) {
        if any_sym_in_family_supported::<C>(sym.alg.algorithm()) {
            return Err(TpmRc::VALUE.with(P1));
        }
        return Err(TpmRc::SYMMETRIC.with(P1));
    }
    // #364: CMAC is intentionally removed.
    if matches!(sym.mode, Some(TpmiAlgSymMode::Cmac)) {
        return Err(TpmRc::MODE.with(P1));
    }
    Ok(())
}

fn is_edwards_or_montgomery(curve: TpmEccCurve) -> bool {
    matches!(curve, TpmEccCurve::Curve25519 | TpmEccCurve::Curve448)
}

fn unmarshal_and_validate_ecc_scheme<C: Crypto>(
    src: &mut &[u8],
) -> Result<Option<TpmtEccScheme>, TpmRc> {
    let scheme = match unmarshal_p1::<Alg>(src)? {
        Alg::NULL => return Ok(None),
        Alg::ECDSA => {
            if !any_ecdsa_supported::<C>() {
                return Err(TpmRc::SCHEME.with(P1));
            }
            let hash: TpmiAlgHash = unmarshal_p1(src)?;
            validate_hash::<C>(hash)?;
            TpmtEccScheme::Ecdsa(hash)
        }
        Alg::ECDH => {
            let any_montgomery = TpmEccCurve::ALL
                .iter()
                .copied()
                .any(montgomery_supported::<C>);
            if !any_weierstrass_ecc_supported::<C>() && !any_montgomery {
                return Err(TpmRc::SCHEME.with(P1));
            }
            let hash: TpmiAlgHash = unmarshal_p1(src)?;
            validate_hash::<C>(hash)?;
            TpmtEccScheme::Ecdh(hash)
        }
        Alg::SM2 => {
            if !any_sm2_supported::<C>() {
                return Err(TpmRc::SCHEME.with(P1));
            }
            let hash: TpmiAlgHash = unmarshal_p1(src)?;
            validate_hash::<C>(hash)?;
            TpmtEccScheme::Sm2(hash)
        }
        Alg::EDDSA => {
            if !TpmEccCurve::ALL.iter().copied().any(eddsa_supported::<C>) {
                return Err(TpmRc::SCHEME.with(P1));
            }
            TpmtEccScheme::Eddsa
        }
        Alg::HASH_EDDSA => {
            // Spec Bug 2: Curve25519 HashEdDSA requires SHA-512; Curve448 HashEdDSA is
            // currently rejected until SHAKE256-512 is exposed.
            if !eddsa_supported::<C>(TpmEccCurve::Curve25519)
                || !hash_supported::<C>(TpmiAlgHash::Sha512)
            {
                return Err(TpmRc::SCHEME.with(P1));
            }
            TpmtEccScheme::HashEddsa
        }
        // Unimplemented schemes (`ECDAA`, `ECSCHNORR`, `ECMQV`) and unknown
        // selectors fail immediately before reading union details.
        _ => return Err(TpmRc::SCHEME.with(P1)),
    };
    Ok(Some(scheme))
}

fn validate_ecc_curve_and_scheme<C: Crypto>(
    curve_id: TpmEccCurve,
    scheme: Option<TpmtEccScheme>,
) -> Result<(), TpmRc> {
    if !ecc_curve_supported::<C>(curve_id) {
        return Err(TpmRc::CURVE.with(P1));
    }

    // Spec Bug 2: Curve25519/Curve448 only allow EdDSA, HashEdDSA, ECDH, or
    // TPM_ALG_NULL (Storage Keys, Montgomery form); Weierstrass curves reject
    // EdDSA / HashEdDSA and require per-curve ECDSA / SM2 support.
    if is_edwards_or_montgomery(curve_id) {
        match scheme {
            None => {
                if !montgomery_supported::<C>(curve_id) {
                    return Err(TpmRc::SCHEME.with(P1));
                }
            }
            Some(TpmtEccScheme::Eddsa) => {
                if !eddsa_supported::<C>(curve_id) {
                    return Err(TpmRc::SCHEME.with(P1));
                }
            }
            Some(TpmtEccScheme::HashEddsa) => {
                if curve_id == TpmEccCurve::Curve448
                    || !eddsa_supported::<C>(curve_id)
                    || !hash_supported::<C>(TpmiAlgHash::Sha512)
                {
                    return Err(TpmRc::SCHEME.with(P1));
                }
            }
            Some(TpmtEccScheme::Ecdh(_)) => {
                if !montgomery_supported::<C>(curve_id) {
                    return Err(TpmRc::SCHEME.with(P1));
                }
            }
            Some(_) => return Err(TpmRc::SCHEME.with(P1)),
        }
    } else {
        match scheme {
            Some(TpmtEccScheme::Eddsa | TpmtEccScheme::HashEddsa) => {
                return Err(TpmRc::SCHEME.with(P1));
            }
            Some(TpmtEccScheme::Ecdsa(_)) if !ecdsa_supported::<C>(curve_id) => {
                return Err(TpmRc::SCHEME.with(P1));
            }
            Some(TpmtEccScheme::Sm2(_)) if !sm2_supported::<C>(curve_id) => {
                return Err(TpmRc::SCHEME.with(P1));
            }
            _ => {}
        }
    }

    Ok(())
}
