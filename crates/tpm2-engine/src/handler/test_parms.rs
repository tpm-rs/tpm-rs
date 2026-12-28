use tpm2::commands::TestParms;
use tpm2::crypto::{
    Crypto, any_ecc_supported, any_mldsa_supported, any_mlkem_supported, any_rsa_supported,
    ecc_curve_supported, eddsa_supported, hash_supported, hmac_supported, mldsa_supported,
    mlkem_supported, montgomery_supported, rsa_supported, sym_supported,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Alg, AlgSym, Locality, TpmEccCurve, TpmiAlgHash, TpmiAlgSymMode, TpmiStCommandTag,
    TpmsEccParms, TpmtEccScheme, TpmtKeyedHashScheme, TpmtPublicParms, TpmtRsaScheme,
    TpmtSymDefObject,
};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::unmarshal_command;
use crate::platform::Platform;
use crate::session::{marshal_empty_response_with_sessions, parse_sessions};

const P1: Position = Position::parameter(1);

/// Handles `TPM2_TestParms` (`0x0000018A`, Part 3 §30.3).
///
/// Validates `TPMT_PUBLIC_PARMS` against both the `P::Crypto` backend's
/// supported algorithms/key-sizes/curves and `tpm-rs#364` / `SpecBugs.md`
/// restrictions.
pub(crate) fn test_parms<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let sessions = parse_sessions(tag, &mut body, 0, &engine.state.sessions)?;
    let cmd: TestParms = unmarshal_command(&[], body)?;

    validate_public_parms::<P::Crypto>(cmd.parameters)?;

    marshal_empty_response_with_sessions(&sessions, rsp_body)
}

fn validate_public_parms<C: Crypto>(parameters: TpmtPublicParms) -> Result<(), TpmRc> {
    match parameters {
        TpmtPublicParms::KeyedHash(scheme) => {
            if let Some(scheme) = scheme {
                match scheme {
                    TpmtKeyedHashScheme::Hmac(hash_alg) => {
                        if !hash_supported::<C>(hash_alg) || !hmac_supported::<C>(hash_alg) {
                            return Err(TpmRc::HASH.with(P1));
                        }
                    }
                    // #364: Derivation Parents (`KEYEDHASH` + `XOR`) are intentionally removed.
                    TpmtKeyedHashScheme::Xor(_) => {
                        return Err(TpmRc::SCHEME.with(P1));
                    }
                }
            }
        }
        TpmtPublicParms::Sym(sym) => {
            validate_symmetric::<C>(Some(sym))?;
        }
        TpmtPublicParms::Rsa(parms) => {
            if !any_rsa_supported::<C>() {
                return Err(TpmRc::TYPE.with(P1));
            }
            validate_symmetric::<C>(parms.symmetric)?;
            if let Some(scheme) = parms.scheme {
                match scheme {
                    TpmtRsaScheme::Rsassa(hash)
                    | TpmtRsaScheme::Rsapss(hash)
                    | TpmtRsaScheme::Oaep(hash) => validate_hash::<C>(hash)?,
                    TpmtRsaScheme::Rsaes => {}
                }
            }
            if !rsa_supported::<C>(parms.key_bits) {
                return Err(TpmRc::VALUE.with(P1));
            }
        }
        TpmtPublicParms::Ecc(parms) => {
            if !any_ecc_supported::<C>() {
                return Err(TpmRc::TYPE.with(P1));
            }
            validate_symmetric::<C>(parms.symmetric)?;
            validate_ecc_scheme_and_curve::<C>(parms)?;
            // Spec Bug 6: ECC key encapsulation is not implemented yet; reject non-null KDF.
            if parms.kdf.is_some() {
                return Err(TpmRc::KDF.with(P1));
            }
        }
        TpmtPublicParms::Mldsa(parms) => {
            if !any_mldsa_supported::<C>() {
                return Err(TpmRc::TYPE.with(P1));
            }
            if !mldsa_supported::<C>(parms.parameter_set) {
                return Err(TpmRc::VALUE.with(P1));
            }
        }
        TpmtPublicParms::HashMldsa(parms) => {
            if !any_mldsa_supported::<C>() {
                return Err(TpmRc::TYPE.with(P1));
            }
            if !mldsa_supported::<C>(parms.parameter_set) {
                return Err(TpmRc::VALUE.with(P1));
            }
            validate_hash::<C>(parms.hash_alg)?;
        }
        TpmtPublicParms::Mlkem(parms) => {
            if !any_mlkem_supported::<C>() {
                return Err(TpmRc::TYPE.with(P1));
            }
            validate_symmetric::<C>(parms.symmetric)?;
            if !mlkem_supported::<C>(parms.parameter_set) {
                return Err(TpmRc::VALUE.with(P1));
            }
        }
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

fn validate_ecc_scheme_and_curve<C: Crypto>(parms: TpmsEccParms) -> Result<(), TpmRc> {
    // Wire order in `TPMS_ECC_PARMS` is `symmetric`, `scheme`, `curveID`, `kdf`.
    // Validate scheme hash first (matching unmarshal order), then curve support,
    // then curve/scheme compatibility (Spec Bug 2).
    if let Some(scheme) = parms.scheme {
        match scheme {
            TpmtEccScheme::Ecdsa(hash)
            | TpmtEccScheme::Ecdh(hash)
            | TpmtEccScheme::Sm2(hash)
            | TpmtEccScheme::Ecschnorr(hash)
            | TpmtEccScheme::Ecmqv(hash) => validate_hash::<C>(hash)?,
            TpmtEccScheme::Ecdaa(s) => validate_hash::<C>(s.hash_alg)?,
            TpmtEccScheme::Eddsa | TpmtEccScheme::HashEddsa => {}
        }
    }

    if !ecc_curve_supported::<C>(parms.curve_id) {
        return Err(TpmRc::CURVE.with(P1));
    }

    // Spec Bug 2: Curve25519/Curve448 only allow EdDSA, HashEdDSA, ECDH, or
    // TPM_ALG_NULL; Weierstrass curves reject EdDSA / HashEdDSA.
    if is_edwards_or_montgomery(parms.curve_id) {
        match parms.scheme {
            None => {}
            Some(TpmtEccScheme::Eddsa) => {
                if !eddsa_supported::<C>(parms.curve_id) {
                    return Err(TpmRc::SCHEME.with(P1));
                }
            }
            Some(TpmtEccScheme::HashEddsa) => {
                // Spec Bug 2: Curve448 HashEdDSA is currently rejected until SHAKE256-512 is exposed.
                if parms.curve_id == TpmEccCurve::Curve448 || !eddsa_supported::<C>(parms.curve_id)
                {
                    return Err(TpmRc::SCHEME.with(P1));
                }
            }
            Some(TpmtEccScheme::Ecdh(_)) => {
                if !montgomery_supported::<C>(parms.curve_id) {
                    return Err(TpmRc::SCHEME.with(P1));
                }
            }
            Some(_) => return Err(TpmRc::SCHEME.with(P1)),
        }
    } else if matches!(
        parms.scheme,
        Some(TpmtEccScheme::Eddsa | TpmtEccScheme::HashEddsa)
    ) {
        return Err(TpmRc::SCHEME.with(P1));
    }

    Ok(())
}
