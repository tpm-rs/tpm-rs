//! TPM 2.0 Error Types
//!
//! This module implements the TPM 2.0 Response Codes (TPM_RC) defined in
//! **Part 2: Structures, Section 6** of the TPM 2.0 Specification, as well as
//! [`UnmarshalError`] for unmarshaling failures:
//!
//! - [`TpmRc`]: TPM 2.0 response codes (`TPM_RC`) returned by the TPM device itself.
//! - [`UnmarshalError`]: Error returned when unmarshaling data fails.
//!
//! When a TPM command fails, the TPM returns a 32-bit response code (`TPM_RC`) that
//! describes the failure. The specification defines two formats for response codes:
//!
//! - **Format 0 (Simple)**: Standard error codes that indicate general TPM failures
//!   (e.g., initialization state, resource exhaustion, self-test failures).
//! - **Format 1 (Format-On-Error)**: Detailed error codes that pinpoint the exact
//!   position (parameter, handle, or session) and reason for failure
//!   (e.g., parameter value out of range, invalid handle, session authorization failure).
use core::{error, fmt, num::NonZero};

mod tpm_rc;
pub use tpm_rc::{Fmt1, Position, TpmRc};

/// Error returned when unmarshaling TPM 2.0 data fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[repr(u8)]
pub enum UnmarshalError {
    /// Not enough bytes in the input buffer (`TPM_RC_INSUFFICIENT`).
    Insufficient = TpmRc::INSUFFICIENT.0.get(),
    /// Size field, count, or buffer length is invalid (`TPM_RC_SIZE`).
    Size = TpmRc::SIZE.0.get(),
    /// Value is out of range or invalid for the context (`TPM_RC_VALUE`).
    Value = TpmRc::VALUE.0.get(),
    /// Reserved bits are not zero (`TPM_RC_RESERVED_BITS`).
    ReservedBits = TpmRc::RESERVED_BITS.0.get(),
    /// Elliptic curve is not supported (`TPM_RC_CURVE`).
    Curve = TpmRc::CURVE.0.get(),
    /// Hash algorithm is not supported or not appropriate (`TPM_RC_HASH`).
    Hash = TpmRc::HASH.0.get(),
    /// Key derivation function is not supported or not appropriate (`TPM_RC_KDF`).
    Kdf = TpmRc::KDF.0.get(),
    /// Symmetric mode is not supported (`TPM_RC_MODE`).
    Mode = TpmRc::MODE.0.get(),
    /// Parameter set is not supported (`TPM_RC_PARMS`).
    Parms = TpmRc::PARMS.0.get(),
    /// Scheme is not supported or not compatible (`TPM_RC_SCHEME`).
    Scheme = TpmRc::SCHEME.0.get(),
    /// Union selector is invalid (`TPM_RC_SELECTOR`).
    Selector = TpmRc::SELECTOR.0.get(),
    /// Symmetric algorithm is not supported (`TPM_RC_SYMMETRIC`).
    Symmetric = TpmRc::SYMMETRIC.0.get(),
    /// Structure tag is invalid (`TPM_RC_TAG`).
    Tag = TpmRc::TAG.0.get(),
    /// Object or structure type is invalid (`TPM_RC_TYPE`).
    Type = TpmRc::TYPE.0.get(),
    /// Handle kind does not match the command slot (`TPM_RC_HANDLE`).
    Handle = TpmRc::HANDLE.0.get(),
}

impl UnmarshalError {
    /// Converts to a [`TpmRc`] without [`Position`] information.
    pub const fn to_rc(self) -> TpmRc {
        TpmRc::new(self as u32).unwrap()
    }

    /// Converts to a [`TpmRc`] with `pos` attached.
    pub const fn with(self, pos: Position) -> TpmRc {
        Fmt1(NonZero::new(self as u8).unwrap()).with(pos)
    }
}

impl fmt::Display for UnmarshalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?} ({})", self.to_rc())
    }
}

impl error::Error for UnmarshalError {}

impl From<UnmarshalError> for TpmRc {
    #[inline]
    fn from(err: UnmarshalError) -> Self {
        err.to_rc()
    }
}
