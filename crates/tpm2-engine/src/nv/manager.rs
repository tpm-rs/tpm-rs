//! Contiguous TOC + packed-payload storage manager over any [`NvStorage`].

use super::types::{Handle, ItemMetadata};
use super::{IndexState, NvStorage, StorageError};

/// Maximum number of items (NV Indices, persistent objects, and internal
/// records) stored simultaneously, sized so the TOC never fills before NV space
/// accounting ([`super::nv_capacity`]) does.
pub const MAX_ITEMS: usize = {
    use super::nv_capacity::{
        NV_USER_DYNAMIC, NV_USER_DYNAMIC_END, SIZEOF_NV_INDEX, SIZEOF_UINT32,
    };
    let smallest = (SIZEOF_UINT32 + SIZEOF_NV_INDEX) as usize;
    let dynamic = (NV_USER_DYNAMIC_END - NV_USER_DYNAMIC) as usize;
    dynamic.div_ceil(smallest) + INTERNAL_RECORDS
};

/// Number of internal records reserved by the engine.
const INTERNAL_RECORDS: usize = 5;

/// Serialized byte size of the Table of Contents (`MAX_ITEMS * ItemMetadata::SIZE`).
pub const TOC_SIZE: usize = MAX_ITEMS * ItemMetadata::SIZE;

/// Reserved header bytes at the beginning of NV storage.
pub const RESERVED_SIZE: usize = 128;

// Verify that physical payload (`NV_MEMORY_SIZE - RESERVED_SIZE - TOC_SIZE`)
// exceeds logical `FREE` by at least `2 * RAM_INDEX_SPACE` plus 1 KiB of
// headroom for the remaining `INTERNAL_RECORDS` so `define_space` never runs
// out of physical space when `nv_capacity` admits an index.
const _: () = {
    use super::nv_capacity::{NV_MEMORY_SIZE, NV_USER_DYNAMIC, NV_USER_DYNAMIC_END};
    use super::orderly_ram::RAM_INDEX_SPACE;
    let physical = (NV_MEMORY_SIZE as usize) - RESERVED_SIZE - TOC_SIZE;
    let logical = (NV_USER_DYNAMIC_END - NV_USER_DYNAMIC) as usize;
    assert!(physical >= logical + 2 * RAM_INDEX_SPACE + 1024);
};

fn read_exact<S: NvStorage + ?Sized>(
    storage: &S,
    offset: usize,
    buf: &mut [u8],
) -> Result<(), StorageError> {
    if storage.read_nv(offset, buf)? != buf.len() {
        return Err(StorageError::HardwareError);
    }
    Ok(())
}

fn write_all<S: NvStorage + ?Sized>(
    storage: &mut S,
    offset: usize,
    data: &[u8],
) -> Result<(), StorageError> {
    if storage.write_nv(offset, data)? != data.len() {
        return Err(StorageError::HardwareError);
    }
    Ok(())
}

impl<S: NvStorage + ?Sized> IndexState for S {
    fn nv_capacity(&self) -> usize {
        self.capacity()
    }

    fn read_reserved(&self, offset: usize, buf: &mut [u8]) -> Result<(), StorageError> {
        if offset
            .checked_add(buf.len())
            .is_none_or(|end| end > RESERVED_SIZE)
        {
            return Err(StorageError::OutOfBounds);
        }
        read_exact(self, offset, buf)
    }

    fn write_reserved(&mut self, offset: usize, data: &[u8]) -> Result<(), StorageError> {
        if offset
            .checked_add(data.len())
            .is_none_or(|end| end > RESERVED_SIZE)
        {
            return Err(StorageError::OutOfBounds);
        }
        write_all(self, offset, data)?;
        self.flush()
    }

    fn items(&self) -> Result<[ItemMetadata; MAX_ITEMS], StorageError> {
        read_toc(self)
    }

    fn define_space(
        &mut self,
        handle: Handle,
        size: u16,
        attributes: u32,
    ) -> Result<(), StorageError> {
        let mut toc = read_toc(self)?;

        if find_item(handle, &toc).is_some() {
            return Err(StorageError::AccessDenied);
        }

        let free_idx = toc
            .iter()
            .position(|item| item.in_use == 0)
            .ok_or(StorageError::OutOfBounds)?;

        let current_usage = total_used_bytes(&toc);
        if current_usage + usize::from(size) > self.capacity() {
            return Err(StorageError::OutOfBounds);
        }

        zero_range(self, current_usage, current_usage + usize::from(size))?;

        toc[free_idx] = ItemMetadata {
            handle,
            data_size: size,
            attributes,
            in_use: 1,
        };

        write_toc(self, &toc)
    }

    fn undefine_space(&mut self, handle: Handle) -> Result<(), StorageError> {
        let mut toc = read_toc(self)?;
        let (idx, offset, item) = find_item(handle, &toc).ok_or(StorageError::AccessDenied)?;

        let size = usize::from(item.data_size);
        let end_of_data = total_used_bytes(&toc);

        let mut shift_src = offset + size;
        let mut shift_dst = offset;
        let mut chunk = [0u8; 64];

        while shift_src < end_of_data {
            let bytes_to_copy = core::cmp::min(chunk.len(), end_of_data - shift_src);
            read_exact(self, shift_src, &mut chunk[..bytes_to_copy])?;
            write_all(self, shift_dst, &chunk[..bytes_to_copy])?;
            shift_src += bytes_to_copy;
            shift_dst += bytes_to_copy;
        }
        zero_range(self, shift_dst, end_of_data)?;

        for i in idx..(MAX_ITEMS - 1) {
            toc[i] = toc[i + 1];
        }
        toc[MAX_ITEMS - 1] = ItemMetadata::empty();

        write_toc(self, &toc)
    }

    fn resize_item(&mut self, handle: Handle, new_size: u16) -> Result<(), StorageError> {
        let mut toc = read_toc(self)?;
        let (idx, offset, item) = find_item(handle, &toc).ok_or(StorageError::AccessDenied)?;

        let old_size = usize::from(item.data_size);
        let new_size_usize = usize::from(new_size);
        if old_size == new_size_usize {
            return Ok(());
        }

        let end_of_data = total_used_bytes(&toc);

        if new_size_usize > old_size {
            let diff = new_size_usize - old_size;
            if end_of_data + diff > self.capacity() {
                return Err(StorageError::OutOfBounds);
            }
            let mut shift_src = end_of_data;
            let mut chunk = [0u8; 64];
            while shift_src > offset + old_size {
                let bytes_to_copy = core::cmp::min(chunk.len(), shift_src - (offset + old_size));
                shift_src -= bytes_to_copy;
                read_exact(self, shift_src, &mut chunk[..bytes_to_copy])?;
                write_all(self, shift_src + diff, &chunk[..bytes_to_copy])?;
            }
            zero_range(self, offset + old_size, offset + new_size_usize)?;
        } else {
            let mut shift_src = offset + old_size;
            let mut shift_dst = offset + new_size_usize;
            let mut chunk = [0u8; 64];
            while shift_src < end_of_data {
                let bytes_to_copy = core::cmp::min(chunk.len(), end_of_data - shift_src);
                read_exact(self, shift_src, &mut chunk[..bytes_to_copy])?;
                write_all(self, shift_dst, &chunk[..bytes_to_copy])?;
                shift_src += bytes_to_copy;
                shift_dst += bytes_to_copy;
            }
            zero_range(self, shift_dst, end_of_data)?;
        }

        toc[idx].data_size = new_size;
        write_toc(self, &toc)
    }

    fn write_item(
        &mut self,
        handle: Handle,
        item_offset: u16,
        data: &[u8],
    ) -> Result<(), StorageError> {
        let toc = read_toc(self)?;
        let (_, base_offset, item) = find_item(handle, &toc).ok_or(StorageError::AccessDenied)?;

        if usize::from(item_offset) + data.len() > usize::from(item.data_size) {
            return Err(StorageError::OutOfBounds);
        }

        write_all(self, base_offset + usize::from(item_offset), data)?;
        self.flush()
    }

    fn read_item(
        &self,
        handle: Handle,
        item_offset: u16,
        buf: &mut [u8],
    ) -> Result<(), StorageError> {
        let toc = read_toc(self)?;
        let (_, base_offset, item) = find_item(handle, &toc).ok_or(StorageError::AccessDenied)?;

        if usize::from(item_offset) + buf.len() > usize::from(item.data_size) {
            return Err(StorageError::OutOfBounds);
        }

        read_exact(self, base_offset + usize::from(item_offset), buf)
    }

    fn get_metadata(&self, handle: Handle) -> Result<ItemMetadata, StorageError> {
        let toc = read_toc(self)?;
        let (_, _, item) = find_item(handle, &toc).ok_or(StorageError::AccessDenied)?;
        Ok(item)
    }
}

fn read_toc<S: NvStorage + ?Sized>(storage: &S) -> Result<[ItemMetadata; MAX_ITEMS], StorageError> {
    let mut toc = [ItemMetadata::empty(); MAX_ITEMS];
    let mut buf = [0u8; ItemMetadata::SIZE];
    for (i, item) in toc.iter_mut().enumerate() {
        read_exact(storage, RESERVED_SIZE + i * ItemMetadata::SIZE, &mut buf)?;
        *item = ItemMetadata::from_bytes(&buf);
    }
    Ok(toc)
}

fn find_item(
    handle: Handle,
    toc: &[ItemMetadata; MAX_ITEMS],
) -> Option<(usize, usize, ItemMetadata)> {
    let mut offset = RESERVED_SIZE + TOC_SIZE;
    for (i, item) in toc.iter().enumerate() {
        if item.in_use == 0 {
            break;
        }
        if item.handle == handle {
            return Some((i, offset, *item));
        }
        offset += usize::from(item.data_size);
    }
    None
}

fn total_used_bytes(toc: &[ItemMetadata; MAX_ITEMS]) -> usize {
    let mut total = RESERVED_SIZE + TOC_SIZE;
    for item in toc.iter() {
        if item.in_use == 0 {
            break;
        }
        total += usize::from(item.data_size);
    }
    total
}

fn zero_range<S: NvStorage + ?Sized>(
    storage: &mut S,
    mut offset: usize,
    end: usize,
) -> Result<(), StorageError> {
    const ZEROS: [u8; 64] = [0u8; 64];
    while offset < end {
        let len = core::cmp::min(ZEROS.len(), end - offset);
        write_all(storage, offset, &ZEROS[..len])?;
        offset += len;
    }
    Ok(())
}

fn write_toc<S: NvStorage + ?Sized>(
    storage: &mut S,
    toc: &[ItemMetadata; MAX_ITEMS],
) -> Result<(), StorageError> {
    for (i, item) in toc.iter().enumerate() {
        write_all(
            storage,
            RESERVED_SIZE + i * ItemMetadata::SIZE,
            &item.to_bytes(),
        )?;
    }
    storage.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nv::ram_storage_mock::RamStorageMock;

    #[test]
    fn undefine_resize_and_define_zero_nv_backing_bytes() {
        let mut storage =
            RamStorageMock::<{ crate::nv::nv_capacity::NV_MEMORY_SIZE as usize }>::new();
        let data_base = RESERVED_SIZE + TOC_SIZE;

        // Pre-dirty the unallocated region to simulate non-zeroized flash.
        storage.write_nv(data_base, &[0xCC; 128]).unwrap();

        let h1 = 0x0100_0001;
        let h2 = 0x0100_0002;

        // 1. `define_space` zeroes newly allocated bytes even on dirty storage.
        storage.define_space(h1, 32, 0).unwrap();
        let mut buf = [0xAA; 32];
        storage.read_item(h1, 0, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 32]);

        storage.write_item(h1, 0, &[0x11; 32]).unwrap();
        storage.define_space(h2, 40, 0).unwrap();
        storage.write_item(h2, 0, &[0x22; 40]).unwrap();

        // 2. `undefine_space(h1)` shifts `h2` down and zeroes the reclaimed tail
        //    (where `h2`'s live secret previously resided).
        storage.undefine_space(h1).unwrap();
        let mut h2_after = [0u8; 40];
        storage.read_item(h2, 0, &mut h2_after).unwrap();
        assert_eq!(h2_after, [0x22; 40]);
        let mut tail = [0xAA; 32];
        storage.read_nv(data_base + 40, &mut tail).unwrap();
        assert_eq!(tail, [0u8; 32]);

        // 3. `resize_item` grow opens a zeroed gap without leaking prior tail bytes.
        let h3 = 0x0100_0003;
        storage.define_space(h3, 24, 0).unwrap();
        storage.write_item(h3, 0, &[0x33; 24]).unwrap();

        storage.resize_item(h2, 56).unwrap();
        let mut h2_grown = [0xAA; 56];
        storage.read_item(h2, 0, &mut h2_grown).unwrap();
        assert_eq!(&h2_grown[..40], &[0x22; 40]);
        assert_eq!(&h2_grown[40..], &[0u8; 16]);
        let mut h3_shifted = [0u8; 24];
        storage.read_item(h3, 0, &mut h3_shifted).unwrap();
        assert_eq!(h3_shifted, [0x33; 24]);

        // 4. `resize_item` shrink compacts `h3` down and zeroes the reclaimed tail.
        storage.resize_item(h2, 20).unwrap();
        let mut h2_shrunk = [0u8; 20];
        storage.read_item(h2, 0, &mut h2_shrunk).unwrap();
        assert_eq!(h2_shrunk, [0x22; 20]);
        storage.read_item(h3, 0, &mut h3_shifted).unwrap();
        assert_eq!(h3_shifted, [0x33; 24]);
        let mut shrunk_tail = [0xAA; 36];
        storage.read_nv(data_base + 44, &mut shrunk_tail).unwrap();
        assert_eq!(shrunk_tail, [0u8; 36]);
    }
}
