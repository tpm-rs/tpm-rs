//! KDF scheme wire types replacing `TPMT_KDF_SCHEME` and `TPMI_ALG_KDF`.
//!
//! Every `TPMT_KDF_SCHEME` site in TPM 2.0 v185 allows at most one KDF (or
//! `TPM_ALG_NULL`), so each is modeled as its own newtype over [`TpmiAlgHash`]:
//! - [`Hkdf`] — `TpmsEccParms.kdf` (RFC 9180 DHKEM)
//! - [`Kdf2`] — `TPM2_ECC_Encrypt` / `TPM2_ECC_Decrypt` `inScheme`
//! - [`Kdf1Sp800_56a`] — `TpmsAlgorithmDetailEcc.kdf` (deprecated in v185)
//!
//! `TPM_ALG_KDF1_SP800_108` and `TPM_ALG_MGF1` are never valid in a
//! `TPMT_KDF_SCHEME`; the former is fixed in
//! [`TpmtKeyedHashScheme::Xor`](crate::TpmtKeyedHashScheme::Xor) and the latter
//! is implicit in RSA-OAEP and RSAPSS.

use crate::{
    Alg, Marshal, TpmiAlgHash, Unmarshal, errors::UnmarshalError, marshal::marshal_helper,
};

macro_rules! impl_kdf_scheme {
    ($name:ident, $alg:expr) => {
        impl Marshal for Option<$name> {
            const MAX_SIZE: usize = Alg::MAX_SIZE + TpmiAlgHash::MAX_SIZE;
            type MaxBuffer = [u8; Self::MAX_SIZE];

            fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
                match self {
                    None => marshal_helper(&Alg::NULL, dst, 0),
                    Some($name(hash)) => {
                        let count = marshal_helper(&$alg, dst, 0);
                        marshal_helper(hash, dst, count)
                    }
                }
            }
        }

        impl<'a> Unmarshal<'a> for Option<$name> {
            fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
                match Alg::unmarshal(src)? {
                    Alg::NULL => Ok(None),
                    alg if alg == $alg => Ok(Some($name(Unmarshal::unmarshal(src)?))),
                    _ => Err(UnmarshalError::Kdf),
                }
            }
        }
    };
}

/// `TPMT_KDF_SCHEME` restricted to `TPM_ALG_HKDF` (`TPMS_KDF_SCHEME_HKDF`),
/// defined in TPM 2.0 Part 2: Structures, Section 11.2.3.3 (Table 177).
///
/// Used in `TpmsEccParms` for RFC 9180 DHKEM (`TPM2_Encapsulate` / `TPM2_Decapsulate`).
/// Uninhabited when the `hkdf` feature is disabled.
#[doc(alias = "TPMT_KDF_SCHEME")]
#[doc(alias = "TPMU_KDF_SCHEME")]
#[doc(alias = "TPMS_KDF_SCHEME_HKDF")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hkdf(
    #[cfg(feature = "hkdf")] pub TpmiAlgHash,
    #[cfg(not(feature = "hkdf"))] pub !,
);

#[cfg(feature = "hkdf")]
impl_kdf_scheme!(Hkdf, Alg::HKDF);

#[cfg(not(feature = "hkdf"))]
impl Marshal for Option<Hkdf> {
    const MAX_SIZE: usize = Alg::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        match *self {
            None => marshal_helper(&Alg::NULL, dst, 0),
            Some(Hkdf(never)) => never,
        }
    }
}

#[cfg(not(feature = "hkdf"))]
impl<'a> Unmarshal<'a> for Option<Hkdf> {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        match Alg::unmarshal(src)? {
            Alg::NULL => Ok(None),
            _ => Err(UnmarshalError::Kdf),
        }
    }
}

/// `TPMT_KDF_SCHEME` restricted to `TPM_ALG_KDF2` (`TPMS_KDF_SCHEME_KDF2`),
/// defined in TPM 2.0 Part 2: Structures, Section 11.2.3.3 (Table 177).
///
/// Used in `TPM2_ECC_Encrypt` and `TPM2_ECC_Decrypt`.
#[doc(alias = "TPMT_KDF_SCHEME")]
#[doc(alias = "TPMU_KDF_SCHEME")]
#[doc(alias = "TPMS_KDF_SCHEME_KDF2")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Kdf2(pub TpmiAlgHash);

impl_kdf_scheme!(Kdf2, Alg::KDF2);

/// `TPMT_KDF_SCHEME` restricted to `TPM_ALG_KDF1_SP800_56A` (`TPMS_KDF_SCHEME_KDF1_SP800_56A`),
/// defined in TPM 2.0 Part 2: Structures, Section 11.2.3.3 (Table 177).
///
/// Used in [`TpmsAlgorithmDetailEcc`](crate::TpmsAlgorithmDetailEcc) (returned
/// by `TPM2_ECC_Parameters`, deprecated in v185).
/// Uninhabited when the `ecc` feature is disabled.
#[doc(alias = "TPMT_KDF_SCHEME")]
#[doc(alias = "TPMU_KDF_SCHEME")]
#[doc(alias = "TPMS_KDF_SCHEME_KDF1_SP800_56A")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Kdf1Sp800_56a(
    #[cfg(feature = "ecc")] pub TpmiAlgHash,
    #[cfg(not(feature = "ecc"))] pub !,
);

#[cfg(feature = "ecc")]
impl_kdf_scheme!(Kdf1Sp800_56a, Alg::KDF1_SP800_56A);

#[cfg(not(feature = "ecc"))]
impl Marshal for Option<Kdf1Sp800_56a> {
    const MAX_SIZE: usize = Alg::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        match *self {
            None => marshal_helper(&Alg::NULL, dst, 0),
            Some(Kdf1Sp800_56a(never)) => never,
        }
    }
}

#[cfg(not(feature = "ecc"))]
impl<'a> Unmarshal<'a> for Option<Kdf1Sp800_56a> {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        match Alg::unmarshal(src)? {
            Alg::NULL => Ok(None),
            _ => Err(UnmarshalError::Kdf),
        }
    }
}
