//! Tagged hash-agile digest types (`TPMT_HA`).
use crate::{
    Alg, Marshal, TpmiAlgHash, Unmarshal, errors::UnmarshalError, marshal::marshal_helper,
};
use TpmiAlgHash::*;

/// `TPMT_HA` structure defined in TPM 2.0 Part 2: Structures, Section 10.2.2 (Table 86).
///
/// A borrowed, tagged hash-agile structure containing a hash algorithm identifier
/// (`TPMI_ALG_HASH`) and a reference to the corresponding hash digest. Used throughout
/// the TPM stack to provide hash agility without copying.
///
/// Use [`TpmtHaBuf`] when you need an owned digest.
#[doc(alias = "TPMT_HA")]
#[doc(alias = "TPMU_HA")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TpmtHa<'a> {
    #[cfg(feature = "sha1")]
    Sha1(&'a [u8; Sha1.digest_size()]),
    #[cfg(feature = "sha256")]
    Sha256(&'a [u8; Sha256.digest_size()]),
    #[cfg(feature = "sha384")]
    Sha384(&'a [u8; Sha384.digest_size()]),
    #[cfg(feature = "sha512")]
    Sha512(&'a [u8; Sha512.digest_size()]),
    #[cfg(feature = "sm3_256")]
    Sm3_256(&'a [u8; Sm3_256.digest_size()]),
    #[cfg(feature = "sha3_256")]
    Sha3_256(&'a [u8; Sha3_256.digest_size()]),
    #[cfg(feature = "sha3_384")]
    Sha3_384(&'a [u8; Sha3_384.digest_size()]),
    #[cfg(feature = "sha3_512")]
    Sha3_512(&'a [u8; Sha3_512.digest_size()]),
}

impl<'a> TpmtHa<'a> {
    /// The maximum digest size (in bytes) across all supported TPM2 hash algorithms.
    ///
    /// Alias of [`TpmiAlgHash::MAX_DIGEST_BYTES`].
    pub const MAX_DIGEST_SIZE: usize = TpmiAlgHash::MAX_DIGEST_BYTES;
    /// The maximum number of implemented hash algorithms (`HASH_COUNT`).
    ///
    /// Computed dynamically from the enabled hash algorithm features, matching
    /// `TPM2_NUM_PCR_BANKS`. Bounds `TPML_DIGEST_VALUES` and `TPML_PCR_SELECTION` counts.
    #[doc(alias = "TPM2_NUM_PCR_BANKS")]
    pub const HASH_COUNT: usize = crate::TPM2_NUM_PCR_BANKS as usize;

    /// Default zero-initialized tagged hash digest selected from the enabled hash
    /// algorithm features via [`TpmiAlgHash::DEFAULT_HASH`].
    pub const DEFAULT_HA: Self = match Self::new(
        TpmiAlgHash::DEFAULT_HASH,
        &[0u8; TpmiAlgHash::DEFAULT_HASH.digest_size()],
    ) {
        Some(ha) => ha,
        None => unreachable!(),
    };

    /// Creates a borrowed digest from `alg` and `slice`, or returns `None` if
    /// `slice.len()` does not match `alg.digest_size()`.
    pub const fn new(alg: TpmiAlgHash, slice: &'a [u8]) -> Option<Self> {
        match alg {
            #[cfg(feature = "sha1")]
            Sha1 => match slice.first_chunk() {
                Some(b) if slice.len() == Sha1.digest_size() => Some(Self::Sha1(b)),
                _ => None,
            },
            #[cfg(feature = "sha256")]
            Sha256 => match slice.first_chunk() {
                Some(b) if slice.len() == Sha256.digest_size() => Some(Self::Sha256(b)),
                _ => None,
            },
            #[cfg(feature = "sha384")]
            Sha384 => match slice.first_chunk() {
                Some(b) if slice.len() == Sha384.digest_size() => Some(Self::Sha384(b)),
                _ => None,
            },
            #[cfg(feature = "sha512")]
            Sha512 => match slice.first_chunk() {
                Some(b) if slice.len() == Sha512.digest_size() => Some(Self::Sha512(b)),
                _ => None,
            },
            #[cfg(feature = "sm3_256")]
            Sm3_256 => match slice.first_chunk() {
                Some(b) if slice.len() == Sm3_256.digest_size() => Some(Self::Sm3_256(b)),
                _ => None,
            },
            #[cfg(feature = "sha3_256")]
            Sha3_256 => match slice.first_chunk() {
                Some(b) if slice.len() == Sha3_256.digest_size() => Some(Self::Sha3_256(b)),
                _ => None,
            },
            #[cfg(feature = "sha3_384")]
            Sha3_384 => match slice.first_chunk() {
                Some(b) if slice.len() == Sha3_384.digest_size() => Some(Self::Sha3_384(b)),
                _ => None,
            },
            #[cfg(feature = "sha3_512")]
            Sha3_512 => match slice.first_chunk() {
                Some(b) if slice.len() == Sha3_512.digest_size() => Some(Self::Sha3_512(b)),
                _ => None,
            },
        }
    }

    /// Creates a new `TpmtHa` from an [`Alg`] and a digest slice.
    pub fn from_alg(alg: Alg, digest: &'a [u8]) -> Option<Self> {
        let hash_alg = Option::<TpmiAlgHash>::try_from(alg).ok().flatten()?;
        Self::new(hash_alg, digest)
    }

    /// Non-`const` counterpart of [`Self::new`].
    pub fn from_slice(alg: TpmiAlgHash, slice: &'a [u8]) -> Option<Self> {
        Self::new(alg, slice)
    }

    const fn split(self) -> (TpmiAlgHash, &'a [u8]) {
        match self {
            #[cfg(feature = "sha1")]
            Self::Sha1(b) => (Sha1, b),
            #[cfg(feature = "sha256")]
            Self::Sha256(b) => (Sha256, b),
            #[cfg(feature = "sha384")]
            Self::Sha384(b) => (Sha384, b),
            #[cfg(feature = "sha512")]
            Self::Sha512(b) => (Sha512, b),
            #[cfg(feature = "sm3_256")]
            Self::Sm3_256(b) => (Sm3_256, b),
            #[cfg(feature = "sha3_256")]
            Self::Sha3_256(b) => (Sha3_256, b),
            #[cfg(feature = "sha3_384")]
            Self::Sha3_384(b) => (Sha3_384, b),
            #[cfg(feature = "sha3_512")]
            Self::Sha3_512(b) => (Sha3_512, b),
        }
    }

    /// Returns the hash algorithm identifying this digest.
    pub const fn hash_alg(self) -> TpmiAlgHash {
        self.split().0
    }

    /// Returns the raw digest bytes.
    pub const fn digest(self) -> &'a [u8] {
        self.split().1
    }

    /// Copies the digest into an owned [`TpmtHaBuf`].
    pub const fn to_buf(self) -> TpmtHaBuf {
        match self {
            #[cfg(feature = "sha1")]
            Self::Sha1(b) => TpmtHaBuf::Sha1(*b),
            #[cfg(feature = "sha256")]
            Self::Sha256(b) => TpmtHaBuf::Sha256(*b),
            #[cfg(feature = "sha384")]
            Self::Sha384(b) => TpmtHaBuf::Sha384(*b),
            #[cfg(feature = "sha512")]
            Self::Sha512(b) => TpmtHaBuf::Sha512(*b),
            #[cfg(feature = "sm3_256")]
            Self::Sm3_256(b) => TpmtHaBuf::Sm3_256(*b),
            #[cfg(feature = "sha3_256")]
            Self::Sha3_256(b) => TpmtHaBuf::Sha3_256(*b),
            #[cfg(feature = "sha3_384")]
            Self::Sha3_384(b) => TpmtHaBuf::Sha3_384(*b),
            #[cfg(feature = "sha3_512")]
            Self::Sha3_512(b) => TpmtHaBuf::Sha3_512(*b),
        }
    }

    fn unmarshal_digest(alg: TpmiAlgHash, src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        let (digest, rest) = src
            .split_at_checked(alg.digest_size())
            .ok_or(UnmarshalError::INSUFFICIENT)?;
        *src = rest;
        Self::new(alg, digest).ok_or(UnmarshalError::INSUFFICIENT)
    }
}

impl Default for TpmtHa<'_> {
    #[inline(always)]
    fn default() -> Self {
        Self::DEFAULT_HA
    }
}

impl<'a> From<&'a TpmtHaBuf> for TpmtHa<'a> {
    fn from(buf: &'a TpmtHaBuf) -> Self {
        buf.as_tpmt_ha()
    }
}

impl Marshal for TpmtHa<'_> {
    const MAX_SIZE: usize = TpmiAlgHash::MAX_SIZE + TpmiAlgHash::MAX_DIGEST_BYTES;
    type MaxBuffer = [u8; TpmtHa::MAX_SIZE];

    fn marshal(&self, dst: &mut [u8; TpmtHa::MAX_SIZE]) -> usize {
        let count = marshal_helper(&self.hash_alg(), dst, 0);
        let digest = self.digest();
        dst[count..][..digest.len()].copy_from_slice(digest);
        count + digest.len()
    }
}

impl Marshal for Option<TpmtHa<'_>> {
    const MAX_SIZE: usize = TpmtHa::MAX_SIZE;
    type MaxBuffer = [u8; TpmtHa::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let Some(h) = self else {
            return marshal_helper(&Alg::NULL, dst, 0);
        };
        h.marshal(dst)
    }
}

impl PartialEq<TpmtHaBuf> for TpmtHa<'_> {
    fn eq(&self, other: &TpmtHaBuf) -> bool {
        *self == other.as_tpmt_ha()
    }
}

impl<'a> Unmarshal<'a> for TpmtHa<'a> {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        let alg = TpmiAlgHash::unmarshal(src)?;
        Self::unmarshal_digest(alg, src)
    }
}

impl<'a> Unmarshal<'a> for Option<TpmtHa<'a>> {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        match Option::<TpmiAlgHash>::unmarshal(src)? {
            Some(alg) => TpmtHa::unmarshal_digest(alg, src).map(Some),
            None => Ok(None),
        }
    }
}

/// Owned counterpart to [`TpmtHa`], storing the digest inline.
///
/// Mirrors [`TpmtHa`] variant-for-variant without borrowing from an external
/// buffer. Borrow as a [`TpmtHa`] with [`as_tpmt_ha`](Self::as_tpmt_ha).
#[doc(alias = "TPMT_HA")]
#[doc(alias = "TPMU_HA")]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TpmtHaBuf {
    #[cfg(feature = "sha1")]
    Sha1([u8; Sha1.digest_size()]),
    #[cfg(feature = "sha256")]
    Sha256([u8; Sha256.digest_size()]),
    #[cfg(feature = "sha384")]
    Sha384([u8; Sha384.digest_size()]),
    #[cfg(feature = "sha512")]
    Sha512([u8; Sha512.digest_size()]),
    #[cfg(feature = "sm3_256")]
    Sm3_256([u8; Sm3_256.digest_size()]),
    #[cfg(feature = "sha3_256")]
    Sha3_256([u8; Sha3_256.digest_size()]),
    #[cfg(feature = "sha3_384")]
    Sha3_384([u8; Sha3_384.digest_size()]),
    #[cfg(feature = "sha3_512")]
    Sha3_512([u8; Sha3_512.digest_size()]),
}

impl TpmtHaBuf {
    /// Creates an owned digest by copying `slice`, or returns `None` if its
    /// length does not match `alg.digest_size()`.
    pub fn new(alg: TpmiAlgHash, slice: &[u8]) -> Option<Self> {
        TpmtHa::new(alg, slice).map(TpmtHa::to_buf)
    }

    /// Creates an all-zero digest for `alg`.
    pub const fn zeroed(alg: TpmiAlgHash) -> Self {
        match alg {
            #[cfg(feature = "sha1")]
            Sha1 => Self::Sha1([0; Sha1.digest_size()]),
            #[cfg(feature = "sha256")]
            Sha256 => Self::Sha256([0; Sha256.digest_size()]),
            #[cfg(feature = "sha384")]
            Sha384 => Self::Sha384([0; Sha384.digest_size()]),
            #[cfg(feature = "sha512")]
            Sha512 => Self::Sha512([0; Sha512.digest_size()]),
            #[cfg(feature = "sm3_256")]
            Sm3_256 => Self::Sm3_256([0; Sm3_256.digest_size()]),
            #[cfg(feature = "sha3_256")]
            Sha3_256 => Self::Sha3_256([0; Sha3_256.digest_size()]),
            #[cfg(feature = "sha3_384")]
            Sha3_384 => Self::Sha3_384([0; Sha3_384.digest_size()]),
            #[cfg(feature = "sha3_512")]
            Sha3_512 => Self::Sha3_512([0; Sha3_512.digest_size()]),
        }
    }

    /// Borrows this buffer as a [`TpmtHa`].
    pub const fn as_tpmt_ha(&self) -> TpmtHa<'_> {
        match self {
            #[cfg(feature = "sha1")]
            Self::Sha1(b) => TpmtHa::Sha1(b),
            #[cfg(feature = "sha256")]
            Self::Sha256(b) => TpmtHa::Sha256(b),
            #[cfg(feature = "sha384")]
            Self::Sha384(b) => TpmtHa::Sha384(b),
            #[cfg(feature = "sha512")]
            Self::Sha512(b) => TpmtHa::Sha512(b),
            #[cfg(feature = "sm3_256")]
            Self::Sm3_256(b) => TpmtHa::Sm3_256(b),
            #[cfg(feature = "sha3_256")]
            Self::Sha3_256(b) => TpmtHa::Sha3_256(b),
            #[cfg(feature = "sha3_384")]
            Self::Sha3_384(b) => TpmtHa::Sha3_384(b),
            #[cfg(feature = "sha3_512")]
            Self::Sha3_512(b) => TpmtHa::Sha3_512(b),
        }
    }

    /// Returns the hash algorithm identifying this digest.
    pub const fn hash_alg(&self) -> TpmiAlgHash {
        self.as_tpmt_ha().hash_alg()
    }

    /// Returns the raw digest bytes.
    pub const fn digest(&self) -> &[u8] {
        self.as_tpmt_ha().digest()
    }

    /// Returns a mutable slice over the digest bytes.
    pub const fn digest_mut(&mut self) -> &mut [u8] {
        match self {
            #[cfg(feature = "sha1")]
            Self::Sha1(b) => b,
            #[cfg(feature = "sha256")]
            Self::Sha256(b) => b,
            #[cfg(feature = "sha384")]
            Self::Sha384(b) => b,
            #[cfg(feature = "sha512")]
            Self::Sha512(b) => b,
            #[cfg(feature = "sm3_256")]
            Self::Sm3_256(b) => b,
            #[cfg(feature = "sha3_256")]
            Self::Sha3_256(b) => b,
            #[cfg(feature = "sha3_384")]
            Self::Sha3_384(b) => b,
            #[cfg(feature = "sha3_512")]
            Self::Sha3_512(b) => b,
        }
    }
}

impl From<TpmtHa<'_>> for TpmtHaBuf {
    fn from(ha: TpmtHa<'_>) -> Self {
        ha.to_buf()
    }
}

impl PartialEq<TpmtHa<'_>> for TpmtHaBuf {
    fn eq(&self, other: &TpmtHa<'_>) -> bool {
        self.as_tpmt_ha() == *other
    }
}
