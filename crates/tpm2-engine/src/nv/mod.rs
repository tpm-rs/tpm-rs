//! NV storage abstractions and storage manager for [`Engine`](crate::Engine).
//!
//! The TPM stores NV Indices, persistent objects, and internal engine records in an
//! [`IndexState`] (kept in [`Nv::index`](crate::state::Nv::index)). Every byte-addressable
//! [`NvStorage`] medium implements [`IndexState`] through [`manager`].

pub mod manager;
pub mod nv_capacity;
pub mod orderly_ram;
pub mod ram_storage_mock;
pub mod record;
pub mod types;

use manager::MAX_ITEMS;
use types::{Handle, ItemMetadata};

pub use tpm2::platform::{NvStorage, StorageError};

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
