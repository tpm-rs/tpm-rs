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
//! - [`tpma`]: Attribute types (`TPMA_` prefix). Typically represented via the
//!   `bitflags` crate (e.g., [`TpmaLocality`], [`TpmaNv`]).
//! - [`tpmi`]: Interface types (`TPMI_` prefix). Constrained subsets of larger
//!   types (e.g. [`TpmiAlgHash`], [`TpmiAlgKdf`]), which support conversion to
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
