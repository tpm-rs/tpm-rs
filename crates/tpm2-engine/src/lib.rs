//! # TPM 2.0 Command Execution Engine
//!
//! This crate provides [`Engine`], a `no_std`, allocation-free TPM 2.0 command
//! execution engine parameterized over a [`Platform`].
#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod act;
pub mod asymmetric;
mod bignum;
pub mod cmac;
pub mod command_audit;
mod dispatch;
mod ecc_curves;
mod ecc_schemes;
mod error;
mod handle_checks;
pub mod handler;
pub mod hash_state;
mod hierarchy;
#[cfg(feature = "mldsa")]
pub(crate) mod mldsa;
mod modular;
pub mod owned;
pub mod physical_presence;
pub mod platform;
pub mod platform_connection;
mod read_only;
pub mod self_test;
#[cfg_attr(not(feature = "mldsa"), allow(dead_code))]
pub(crate) mod shake256;
pub mod storage;
#[cfg(test)]
pub mod test_support;
pub mod timer;
mod util;

mod engine;
pub mod state;
pub use state::{ClearState, Nv, OrderlyState, PersistentState, ResetState, State};
mod req_resp;
mod rng;
mod rsa;
mod rsa_keygen;
#[cfg(feature = "sec-channel")]
mod sec_channel;
mod secret_sizes;
pub use engine::{
    ActiveSequence, DRBG_MAGIC, DRBG_STATE_SIZE, DrbgState, ImplementedCommands,
    MAX_ACTIVE_SEQUENCES, MAX_COMMAND_SIZE, MAX_LOADED_OBJECTS, MAX_LOADED_SESSIONS,
    MAX_RESPONSE_SIZE, ResponseBufferTooSmall, SequenceType, SignatureSequence, TpmEngine,
    command_handles_count, command_returns_handle, get_command_attribute, handle_requires_auth,
};
pub use error::InternalError;
pub use hash_state::StreamingHashState;
pub use platform_connection::SimulatorPlatformSignal;
#[cfg(feature = "std")]
pub use platform_connection::{NO_STREAM, PlatformConnection};

pub use platform::{
    DeserializeError, Firmware, MAX_PLATFORM_VENDOR_COMMANDS, Platform, PlatformInfo,
    SerializeError, VendorCommand,
};

/// Whether `TPM2_ECC_Parameters` reports a recommended KDF for the NIST curves
/// (`KDF1_SP800_56A` with the hash of the curve's strength); without (the
/// `ecc-parameters-null-kdf` feature) it reports `TPM_ALG_NULL` for every curve.
pub const ECC_PARAMETERS_REPORT_KDF: bool = !cfg!(feature = "ecc-parameters-null-kdf");

/// Whether the TPM implements `TPM2_NV_DefineSpace2` (the `cc-nv-define-space2` feature).
pub const CC_NV_DEFINE_SPACE2: bool = cfg!(feature = "cc-nv-define-space2");

/// Whether the TPM implements `TPM2_NV_ReadPublic2` (the `cc-nv-read-public2` feature).
pub const CC_NV_READ_PUBLIC2: bool = cfg!(feature = "cc-nv-read-public2");

/// Whether the TPM implements `TPM2_ReadOnlyControl` and the Read-Only mode of operation (the
/// `cc-read-only-control` feature).
pub const CC_READ_ONLY_CONTROL: bool = cfg!(feature = "cc-read-only-control");

/// Whether the TPM implements the vendor-specific permanent authorization handle
/// `TPM_RH_AUTH_00` (the `vendor-permanent-auth` feature, a default feature).
pub const VENDOR_PERMANENT_AUTH: bool = cfg!(feature = "vendor-permanent-auth");

pub mod pcr {
    pub use tpm2::platform::PcrState;
}
