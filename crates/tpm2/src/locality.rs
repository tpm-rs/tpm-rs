//! TPM 2.0 command locality types ([`Locality`] and [`TpmaLocality`]).

use core::{fmt, num::NonZero};

use crate::{Marshal, Unmarshal, errors::UnmarshalError};

/// A single TPM 2.0 command locality (Part 1, "Locality").
///
/// Valid localities are the standard localities `0..=4` and extended localities
/// `32..=255`; values `5..=31` cannot be selected.
///
/// Internally stores the non-zero [`TpmaLocality`] wire encoding (`1 << id` for
/// standard localities `0..=4`, `id` for extended localities `32..=255`),
/// giving [`Option<Locality>`] the same 1-byte size as `Locality`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Locality(NonZero<u8>);

impl Locality {
    #[doc(alias = "TPM_LOC_ZERO")]
    pub const ZERO: Self = Self::from_id(0).unwrap();
    #[doc(alias = "TPM_LOC_ONE")]
    pub const ONE: Self = Self::from_id(1).unwrap();
    #[doc(alias = "TPM_LOC_TWO")]
    pub const TWO: Self = Self::from_id(2).unwrap();
    #[doc(alias = "TPM_LOC_THREE")]
    pub const THREE: Self = Self::from_id(3).unwrap();
    #[doc(alias = "TPM_LOC_FOUR")]
    pub const FOUR: Self = Self::from_id(4).unwrap();

    /// Constructs a [`Locality`] from an integer locality identifier.
    ///
    /// Accepts standard localities `0..=4` and extended localities `32..=255`;
    /// returns `None` for the reserved range `5..=31`.
    pub const fn from_id(id: u8) -> Option<Self> {
        let raw = match id {
            0..=4 => 1 << id,
            5..=31 => return None,
            32..=255 => id,
        };
        match NonZero::new(raw) {
            Some(n) => Some(Self(n)),
            None => None,
        }
    }

    /// Returns the integer locality identifier (`0..=4` or `32..=255`).
    pub const fn id(self) -> u8 {
        if self.is_extended() {
            self.0.get()
        } else {
            self.0.trailing_zeros() as u8
        }
    }

    /// Returns whether this locality is an extended locality (`32..=255`).
    pub const fn is_extended(self) -> bool {
        self.0.get() >= 32
    }
}

impl fmt::Debug for Locality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Locality").field(&self.id()).finish()
    }
}

impl Default for Locality {
    fn default() -> Self {
        Self::ZERO
    }
}

impl fmt::Display for Locality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.id())
    }
}

impl TryFrom<TpmaLocality> for Locality {
    type Error = UnmarshalError;

    fn try_from(tpma: TpmaLocality) -> Result<Self, Self::Error> {
        if tpma.is_extended() || tpma.0.is_power_of_two() {
            // Will always succeed, but avoid panic code.
            if let Some(n) = NonZero::new(tpma.0) {
                return Ok(Self(n));
            }
        }
        Err(UnmarshalError::Value)
    }
}

impl From<Locality> for TpmaLocality {
    fn from(locality: Locality) -> Self {
        TpmaLocality(locality.0.get())
    }
}

/// `TPMA_LOCALITY` attribute structure defined in TPM 2.0 Part 2: Structures, Section 8.5.
///
/// Represents either a bitmask of standard localities (`0..=4`, bits `0..=4`) or a single
/// extended locality (`32..=255`, when any of bits `5..=7` is set).
#[doc(alias = "TPMA_LOCALITY")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct TpmaLocality(pub u8);

impl TpmaLocality {
    /// Select none of the localities.
    pub const NONE: Self = Self(0);
    /// Select all of the standard localities (`0..=4`, bits `0..=4`).
    pub const ALL: Self = Self(0b0001_1111);

    #[doc(alias = "TPM_LOC_ZERO")]
    pub const ZERO: Self = Self(1 << 0);
    #[doc(alias = "TPM_LOC_ONE")]
    pub const ONE: Self = Self(1 << 1);
    #[doc(alias = "TPM_LOC_TWO")]
    pub const TWO: Self = Self(1 << 2);
    #[doc(alias = "TPM_LOC_THREE")]
    pub const THREE: Self = Self(1 << 3);
    #[doc(alias = "TPM_LOC_FOUR")]
    pub const FOUR: Self = Self(1 << 4);

    /// Returns whether this attribute indicates an extended locality (`32..=255`).
    pub const fn is_extended(self) -> bool {
        self.0 >= 32
    }

    /// Returns whether `locality` is permitted by this attribute.
    ///
    /// For standard locality bitmasks (`0..=31`), checks whether `locality`'s bit is set
    /// (`TpmaLocality(0)` permits no localities). For extended values (`32..=255`), checks
    /// for an exact match.
    pub const fn contains(self, locality: Locality) -> bool {
        let loc = locality.0.get();
        if self.is_extended() || locality.is_extended() {
            self.0 == loc
        } else {
            (self.0 & loc) != 0
        }
    }
}

impl Marshal for TpmaLocality {
    const MAX_SIZE: usize = u8::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.0.marshal(dst)
    }
}

impl<'a> Unmarshal<'a> for TpmaLocality {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Unmarshal::unmarshal(src).map(Self)
    }
}
