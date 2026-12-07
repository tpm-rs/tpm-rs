//! Platform NV storage abstractions.

use core::fmt;

/// Error conditions that can occur during NV storage operations.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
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
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OutOfBounds => "NV storage access out of bounds",
            Self::HardwareError => "NV storage hardware error",
            Self::AccessDenied => "NV storage access denied",
        })
    }
}

impl core::error::Error for StorageError {}

/// Byte-addressable Non-Volatile (NV) state storage medium.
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
