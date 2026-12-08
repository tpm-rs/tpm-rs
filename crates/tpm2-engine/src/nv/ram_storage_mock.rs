//! In-memory [`NvStorage`] implementation backed by a fixed-size byte array.

use super::{NvStorage, StorageError};

/// Fixed-size in-memory NV storage block (allocation-free, suitable for tests
/// and RAM-backed platforms).
pub struct RamStorageMock<const N: usize> {
    data: [u8; N],
    /// Set whenever [`NvStorage::write_nv`] modifies the buffer.
    pub dirty: bool,
}

impl<const N: usize> RamStorageMock<N> {
    /// Creates a zero-initialized RAM storage block.
    pub const fn new() -> Self {
        Self {
            data: [0; N],
            dirty: false,
        }
    }

    /// Returns a shared slice over the backing bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Returns a mutable slice over the backing bytes.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data
    }
}

impl<const N: usize> NvStorage for RamStorageMock<N> {
    fn capacity(&self) -> usize {
        N
    }

    fn read_nv(&self, offset: usize, buffer: &mut [u8]) -> Result<usize, StorageError> {
        if offset.checked_add(buffer.len()).is_none_or(|end| end > N) {
            return Err(StorageError::OutOfBounds);
        }
        buffer.copy_from_slice(&self.data[offset..offset + buffer.len()]);
        Ok(buffer.len())
    }

    fn write_nv(&mut self, offset: usize, buffer: &[u8]) -> Result<usize, StorageError> {
        if offset.checked_add(buffer.len()).is_none_or(|end| end > N) {
            return Err(StorageError::OutOfBounds);
        }
        self.data[offset..offset + buffer.len()].copy_from_slice(buffer);
        self.dirty = true;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        Ok(())
    }
}

impl<const N: usize> Default for RamStorageMock<N> {
    fn default() -> Self {
        Self::new()
    }
}
