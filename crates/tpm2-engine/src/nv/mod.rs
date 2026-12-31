//! NV storage abstractions and storage manager for [`Engine`](crate::Engine).
//!
//! The TPM stores NV Indices, persistent objects, and internal engine records in an
//! [`IndexState`] (kept in [`Nv::index`](crate::state::Nv::index)). Every byte-addressable
//! [`NvStorage`] medium implements [`IndexState`] through [`manager`].

pub(crate) mod index;
pub mod manager;
pub mod nv_capacity;
pub mod orderly_ram;
pub(crate) mod persistent;
pub mod ram_storage_mock;
pub mod record;
pub mod types;

use core::fmt;

use manager::MAX_ITEMS;
use tpm2::errors::TpmRc;
use types::{Handle, ItemMetadata};

/// Error conditions that can occur during NV storage operations.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum StorageError {
    /// The requested operation addresses memory outside the physical boundaries
    /// of the NV indices or medium capacity.
    OutOfBounds,
    /// A failure originating from the physical storage hardware (I/O fault,
    /// flash wear-out, interrupted power, or corrupted metadata).
    HardwareError,
    /// The caller lacks physical or logical permissions to access the medium,
    /// or the addressed item does not exist / already exists.
    AccessDenied,
    /// External NV storage is temporarily inaccessible (`TPM_RC_NV_UNAVAILABLE`).
    Unavailable,
    /// NV writes are temporarily rate-limited to protect endurance (`TPM_RC_NV_RATE`).
    RateLimited,
}

/// Maps a pre-mutation or cleanly rolled-back [`StorageError`] to its TPM
/// response code, preserving recoverable `TPM_RC_NV_UNAVAILABLE` and
/// `TPM_RC_NV_RATE` errors without latching Failure Mode.
///
/// Callers where [`StorageError::AccessDenied`] or [`StorageError::OutOfBounds`]
/// has a command-specific meaning (such as `TPM_RC_HANDLE`, `TPM_RC_NV_DEFINED`,
/// or `TPM_RC_NV_SPACE`) should match those variants before delegating here.
pub(crate) fn map_nv_storage_err(err: StorageError) -> TpmRc {
    match err {
        StorageError::Unavailable => TpmRc::NV_UNAVAILABLE,
        StorageError::RateLimited => TpmRc::NV_RATE,
        StorageError::AccessDenied | StorageError::HardwareError | StorageError::OutOfBounds => {
            TpmRc::FAILURE
        }
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OutOfBounds => "NV storage access out of bounds",
            Self::HardwareError => "NV storage hardware error",
            Self::AccessDenied => "NV storage access denied",
            Self::Unavailable => "NV storage temporarily unavailable",
            Self::RateLimited => "NV storage write rate-limited",
        })
    }
}

impl core::error::Error for StorageError {}

/// Byte-addressable Non-Volatile (NV) state storage medium.
///
/// Backends used with [`manager`] must provide transactional power-loss
/// semantics:
/// - [`Self::write_nv`] calls must remain staged and invisible to durable
///   storage until [`Self::flush`] succeeds atomically.
/// - Uncommitted staged writes must be discarded on reset or error (and callers
///   must enter TPM Failure Mode if a mutating [`IndexState`] operation fails
///   mid-update).
pub trait NvStorage {
    /// Returns the total capacity of the storage medium in bytes.
    fn capacity(&self) -> usize;

    /// Reads `buffer.len()` bytes starting at `offset` into `buffer`.
    fn read_nv(&self, offset: usize, buffer: &mut [u8]) -> Result<usize, StorageError>;

    /// Writes `buffer` to storage starting at `offset`.
    fn write_nv(&mut self, offset: usize, buffer: &[u8]) -> Result<usize, StorageError>;

    /// Triggers an atomic commit or flush of pending writes.
    fn flush(&mut self) -> Result<(), StorageError>;
}

impl<S: NvStorage + ?Sized> NvStorage for &mut S {
    fn capacity(&self) -> usize {
        (**self).capacity()
    }

    fn read_nv(&self, offset: usize, buffer: &mut [u8]) -> Result<usize, StorageError> {
        (**self).read_nv(offset, buffer)
    }

    fn write_nv(&mut self, offset: usize, buffer: &[u8]) -> Result<usize, StorageError> {
        (**self).write_nv(offset, buffer)
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        (**self).flush()
    }
}

/// Structure holding the NV data of the TPM: the `Handle -> [u8]` mapping of
/// NV Indices, persistent objects, and internal records, plus a small reserved
/// header ([`manager::RESERVED_SIZE`] bytes).
///
/// Every [`NvStorage`] medium implements [`IndexState`] via [`manager`]; a
/// platform may also implement it directly for another representation.
pub trait IndexState {
    /// Total size of the NV memory in octets.
    fn nv_capacity(&self) -> usize;

    /// Reads `buf.len()` octets of the reserved header starting at `offset`.
    fn read_reserved(&self, offset: usize, buf: &mut [u8]) -> Result<(), StorageError>;

    /// Writes `data` to the reserved header starting at `offset`.
    fn write_reserved(&mut self, offset: usize, data: &[u8]) -> Result<(), StorageError>;

    /// Returns the metadata of every defined item, in storage order, followed
    /// by unused (`in_use == 0`) entries.
    fn items(&self) -> Result<[ItemMetadata; MAX_ITEMS], StorageError>;

    /// Defines the item `handle` with `size` octets and `attributes`.
    ///
    /// Fails with [`StorageError::AccessDenied`] if `handle` already exists and
    /// [`StorageError::OutOfBounds`] if there is no room.
    fn define_space(
        &mut self,
        handle: Handle,
        size: u16,
        attributes: u32,
    ) -> Result<(), StorageError>;

    /// Removes `handle` ([`StorageError::AccessDenied`] if it does not exist).
    fn undefine_space(&mut self, handle: Handle) -> Result<(), StorageError>;

    /// Changes the size of `handle` to `new_size` octets, preserving the first
    /// `min(old, new)` octets.
    fn resize_item(&mut self, handle: Handle, new_size: u16) -> Result<(), StorageError>;

    /// Writes `data` to `handle` starting at `offset`.
    fn write_item(&mut self, handle: Handle, offset: u16, data: &[u8]) -> Result<(), StorageError>;

    /// Reads `buf.len()` octets of `handle` starting at `offset`.
    fn read_item(&self, handle: Handle, offset: u16, buf: &mut [u8]) -> Result<(), StorageError>;

    /// Returns the metadata of `handle` ([`StorageError::AccessDenied`] if absent).
    fn get_metadata(&self, handle: Handle) -> Result<ItemMetadata, StorageError>;
}
