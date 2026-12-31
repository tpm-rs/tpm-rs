use tpm2::crypto::{
    Crypto, any_ecc_supported, any_hash_mldsa_supported, any_mldsa_supported, any_mlkem_supported,
    any_rsa_supported, hash_supported, hmac_supported, mldsa_ext_mu_supported,
    mldsa_prehash_supported, mldsa_supported, mlkem_supported, rsa_supported, sym_supported,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Alg, AlgSym, Locality, TpmEccCurve, TpmiAlgHash, TpmiMldsaParms, TpmiMlkemParms,
    TpmiRsaKeyBits, TpmiStCommandTag, TpmtRsaScheme, Unmarshal,
};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::object_validation::{
    unmarshal_and_validate_ecc_scheme, unmarshal_and_validate_sym_def_object,
    validate_ecc_curve_and_scheme,
};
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
    let sessions = parse_sessions(tag, &mut body, 0, &engine.state.sessions)?;

    unmarshal_and_validate_public_parms::<P::Crypto>(&mut body)?;
    if !body.is_empty() {
        return Err(TpmRc::SIZE.to_rc());
    }

    marshal_empty_response_with_sessions(&sessions, rsp_body)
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
            let _ = unmarshal_and_validate_sym_def_object::<C>(src, P1, false)?;
        }
        Alg::RSA => {
            if !any_rsa_supported::<C>() {
                return Err(TpmRc::TYPE.with(P1));
            }
            let _ = unmarshal_and_validate_sym_def_object::<C>(src, P1, true)?;
            let scheme: Option<TpmtRsaScheme> = unmarshal_p1(src)?;
            if let Some(scheme) = scheme {
                match scheme {
                    TpmtRsaScheme::Rsassa(hash)
                    | TpmtRsaScheme::Rsapss(hash)
                    | TpmtRsaScheme::Oaep(hash) => validate_hash::<C>(hash)?,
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
            let _ = unmarshal_and_validate_sym_def_object::<C>(src, P1, true)?;
            let scheme = unmarshal_and_validate_ecc_scheme::<C>(src, P1)?;
            let curve_id: TpmEccCurve = unmarshal_p1(src)?;
            validate_ecc_curve_and_scheme::<C>(curve_id, scheme, P1)?;
            // Spec Bug 6: ECC key encapsulation is not implemented yet; reject
            // any non-null KDF selector before reading union details.
            if unmarshal_p1::<Alg>(src)? != Alg::NULL {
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
            let _ = unmarshal_and_validate_sym_def_object::<C>(src, P1, true)?;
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
