//! TPM 2.0 Structures and Specification Types
//!
//! This module groups all data structures, unions, interfaces, lists, buffers,
//! and attribute definitions defined in "Part 2: Structures" of the TPM 2.0 Specification.
//!
//! Internally, the types are partitioned into submodules according to their
//! naming prefixes in the specification:
//!
//! - [`tpm2b`]: Buffer types (`TPM2B_` prefix). Size-prefixed byte arrays which
//!   are either used for fixed-capacity buffers (e.g. [`Tpm2bDigest`]), or to
//!   wrap other types for encryption/decryption (e.g. [`Tpm2bPublic`]).
//! - [`tpma`]: Attribute types (`TPMA_` prefix). Represented via the
//!   `bitflags` crate (e.g., [`TpmaObject`], [`TpmaNv`]).
//! - [`tpmi`]: Interface types (`TPMI_` prefix). Constrained subsets of larger
//!   types (e.g. [`TpmiAlgHash`], [`TpmiAlgCipherMode`]), which support conversion to
//!   and from the larger type.
//! - [`tpml`]: List types (`TPML_` prefix). Counted arrays containing lists of
//!   handles, digests, algorithms, etc... which have a fixed maximum capacity
//!   (e.g., [`TpmlPcrSelection`], [`TpmlDigest`]).
//! - [`tpms`]: Structure types (`TPMS_` prefix). Plain-old-data structs for
//!   fixed parameter bundles (e.g., [`TpmsClockInfo`], [`TpmsPcrSelection`]).
//! - [`tpmt`]: Template/Tagged Union types (`TPMT_` prefix). Modeled directly
//!   as Rust enums carrying data variants (e.g., [`TpmtPublic`], [`TpmtSignature`]).
//! - [`tpmu`]: Union types (`TPMU_` prefix). Unions which need special handling
//!   not done for [`tpmt`], just [`TpmuAttest`] and [`TpmuSensitiveComposite`].
//!
//! We also define the special [`PublicParmsAndId`] type below in this file
//! which has similar handling to [`tpmu`], but contains _two_ unions.
//!
//! The [`headers`] submodule exports [`CommandHeader`] and [`ResponseHeader`].
//!
//! All types are re-exported flatly from this module, making them accessible
//! via `tpm2::*`.

mod headers;
mod tpm2b;
mod tpma;
mod tpmi;
mod tpml;
mod tpms;
mod tpmt;
mod tpmu;

pub use headers::*;
pub use tpm2b::*;
pub use tpma::*;
pub use tpmi::*;
pub use tpml::*;
pub use tpms::*;
pub use tpmt::*;
pub use tpmu::*;

use crate::{Alg, Marshal, Unmarshal, errors::UnmarshalError, marshal::marshal_helper};

/// Internal union representing public object parameters and unique identifier.
///
/// We use this custom type in [`TpmtPublic`] to enforce at the type level that
/// the parameters (i.e. `TPMU_PUBLIC_PARMS`) and unique identifier (i.e.
/// `TPMU_PUBLIC_ID`) use the same algorithm.
#[doc(alias = "TPMU_PUBLIC_PARMS")]
#[doc(alias = "TPMU_PUBLIC_ID")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PublicParmsAndId<'a> {
    KeyedHash(Option<TpmtKeyedHashScheme>, Tpm2bDigest<'a>),
    #[cfg(feature = "symcipher")]
    Sym(TpmtSymDefObject, Tpm2bDigest<'a>),
    #[cfg(feature = "rsa")]
    Rsa(TpmsRsaParms, Tpm2bPublicKeyRsa<'a>),
    #[cfg(feature = "ecc")]
    Ecc(TpmsEccParms, TpmsEccPoint<'a>),
    #[cfg(feature = "mldsa")]
    Mldsa(TpmsMldsaParms, Tpm2bPublicKeyMldsa<'a>),
    #[cfg(feature = "hash_mldsa")]
    HashMldsa(TpmsHashMldsaParms, Tpm2bPublicKeyMldsa<'a>),
    #[cfg(feature = "mlkem")]
    Mlkem(TpmsMlkemParms, Tpm2bPublicKeyMlkem<'a>),
}

impl PublicParmsAndId<'_> {
    /// Maximum byte size of the public key material in `TPMU_PUBLIC_ID` across
    /// all enabled algorithms (digest, RSA modulus, ECC coordinates, ML-DSA, ML-KEM).
    #[doc(alias = "TPMU_PUBLIC_ID")]
    pub const MAX_UNIQUE_BYTES: usize = max!(
        TpmiAlgHash::MAX_DIGEST_BYTES,
        #[cfg(feature = "rsa")]
        TpmiRsaKeyBits::MAX_PUB_KEY_BYTES,
        #[cfg(feature = "ecc")]
        crate::TpmEccCurve::MAX_ECC_KEY_BYTES
            * 2,
        #[cfg(feature = "mldsa")]
        TpmiMldsaParms::MAX_PUB_KEY_BYTES,
        #[cfg(feature = "mlkem")]
        TpmiMlkemParms::MAX_PUB_KEY_BYTES,
    );

    pub const fn parms(self) -> TpmtPublicParms {
        match self {
            Self::KeyedHash(p, _) => TpmtPublicParms::KeyedHash(p),
            #[cfg(feature = "symcipher")]
            Self::Sym(p, _) => TpmtPublicParms::Sym(p),
            #[cfg(feature = "rsa")]
            Self::Rsa(p, _) => TpmtPublicParms::Rsa(p),
            #[cfg(feature = "ecc")]
            Self::Ecc(p, _) => TpmtPublicParms::Ecc(p),
            #[cfg(feature = "mldsa")]
            Self::Mldsa(p, _) => TpmtPublicParms::Mldsa(p),
            #[cfg(feature = "hash_mldsa")]
            Self::HashMldsa(p, _) => TpmtPublicParms::HashMldsa(p),
            #[cfg(feature = "mlkem")]
            Self::Mlkem(p, _) => TpmtPublicParms::Mlkem(p),
        }
    }
}

impl PublicParmsAndId<'_> {
    #[doc(alias = "TPMI_ALG_PUBLIC")]
    pub const fn algorithm(self) -> Alg {
        self.parms().algorithm()
    }
}
impl<'a> PublicParmsAndId<'a> {
    pub(crate) fn is_valid_selector(selector: Alg) -> bool {
        match selector {
            Alg::KEYEDHASH => true,
            #[cfg(feature = "symcipher")]
            Alg::SYMCIPHER => true,
            #[cfg(feature = "rsa")]
            Alg::RSA => true,
            #[cfg(feature = "ecc")]
            Alg::ECC => true,
            #[cfg(feature = "mldsa")]
            Alg::MLDSA => true,
            #[cfg(feature = "hash_mldsa")]
            Alg::HASH_MLDSA => true,
            #[cfg(feature = "mlkem")]
            Alg::MLKEM => true,
            _ => false,
        }
    }

    fn unmarshal_variant(selector: Alg, src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(match selector {
            Alg::KEYEDHASH => {
                Self::KeyedHash(Unmarshal::unmarshal(src)?, Unmarshal::unmarshal(src)?)
            }
            #[cfg(feature = "symcipher")]
            Alg::SYMCIPHER => Self::Sym(Unmarshal::unmarshal(src)?, Unmarshal::unmarshal(src)?),
            #[cfg(feature = "rsa")]
            Alg::RSA => Self::Rsa(Unmarshal::unmarshal(src)?, Unmarshal::unmarshal(src)?),
            #[cfg(feature = "ecc")]
            Alg::ECC => Self::Ecc(Unmarshal::unmarshal(src)?, Unmarshal::unmarshal(src)?),
            #[cfg(feature = "mldsa")]
            Alg::MLDSA => Self::Mldsa(Unmarshal::unmarshal(src)?, Unmarshal::unmarshal(src)?),
            #[cfg(feature = "hash_mldsa")]
            Alg::HASH_MLDSA => {
                Self::HashMldsa(Unmarshal::unmarshal(src)?, Unmarshal::unmarshal(src)?)
            }
            #[cfg(feature = "mlkem")]
            Alg::MLKEM => Self::Mlkem(Unmarshal::unmarshal(src)?, Unmarshal::unmarshal(src)?),
            _ => return Err(UnmarshalError::Type),
        })
    }
}

impl Marshal for PublicParmsAndId<'_> {
    const MAX_SIZE: usize = max!(
        <Option<TpmtKeyedHashScheme>>::MAX_SIZE + Tpm2bDigest::MAX_SIZE,
        #[cfg(feature = "symcipher")]
        TpmtSymDefObject::MAX_SIZE
            + Tpm2bDigest::MAX_SIZE,
        #[cfg(feature = "rsa")]
        TpmsRsaParms::MAX_SIZE
            + Tpm2bPublicKeyRsa::MAX_SIZE,
        #[cfg(feature = "ecc")]
        TpmsEccParms::MAX_SIZE
            + TpmsEccPoint::MAX_SIZE,
        #[cfg(feature = "mldsa")]
        TpmsMldsaParms::MAX_SIZE
            + Tpm2bPublicKeyMldsa::MAX_SIZE,
        #[cfg(feature = "hash_mldsa")]
        TpmsHashMldsaParms::MAX_SIZE
            + Tpm2bPublicKeyMldsa::MAX_SIZE,
        #[cfg(feature = "mlkem")]
        TpmsMlkemParms::MAX_SIZE
            + Tpm2bPublicKeyMlkem::MAX_SIZE,
    );
    type MaxBuffer = [u8; PublicParmsAndId::MAX_SIZE];

    fn marshal(&self, dst: &mut [u8; PublicParmsAndId::MAX_SIZE]) -> usize {
        match self {
            Self::KeyedHash(parms, id) => {
                let count = marshal_helper(parms, dst, 0);
                marshal_helper(id, dst, count)
            }
            #[cfg(feature = "symcipher")]
            Self::Sym(parms, id) => {
                let count = marshal_helper(parms, dst, 0);
                marshal_helper(id, dst, count)
            }
            #[cfg(feature = "rsa")]
            Self::Rsa(parms, id) => {
                let count = marshal_helper(parms, dst, 0);
                marshal_helper(id, dst, count)
            }
            #[cfg(feature = "ecc")]
            Self::Ecc(parms, point) => {
                let count = marshal_helper(parms, dst, 0);
                marshal_helper(point, dst, count)
            }
            #[cfg(feature = "mldsa")]
            Self::Mldsa(parms, id) => {
                let count = marshal_helper(parms, dst, 0);
                marshal_helper(id, dst, count)
            }
            #[cfg(feature = "hash_mldsa")]
            Self::HashMldsa(parms, id) => {
                let count = marshal_helper(parms, dst, 0);
                marshal_helper(id, dst, count)
            }
            #[cfg(feature = "mlkem")]
            Self::Mlkem(parms, id) => {
                let count = marshal_helper(parms, dst, 0);
                marshal_helper(id, dst, count)
            }
        }
    }
}
