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
        self.read_nv(offset, buf).map(|_| ())
    }

    fn write_reserved(&mut self, offset: usize, data: &[u8]) -> Result<(), StorageError> {
        if offset
            .checked_add(data.len())
            .is_none_or(|end| end > RESERVED_SIZE)
        {
            return Err(StorageError::OutOfBounds);
        }
        self.write_nv(offset, data).map(|_| ())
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
            self.read_nv(shift_src, &mut chunk[..bytes_to_copy])?;
            self.write_nv(shift_dst, &chunk[..bytes_to_copy])?;
            shift_src += bytes_to_copy;
            shift_dst += bytes_to_copy;
        }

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
                self.read_nv(shift_src, &mut chunk[..bytes_to_copy])?;
                self.write_nv(shift_src + diff, &chunk[..bytes_to_copy])?;
            }
        } else {
            let mut shift_src = offset + old_size;
            let mut shift_dst = offset + new_size_usize;
            let mut chunk = [0u8; 64];
            while shift_src < end_of_data {
                let bytes_to_copy = core::cmp::min(chunk.len(), end_of_data - shift_src);
                self.read_nv(shift_src, &mut chunk[..bytes_to_copy])?;
                self.write_nv(shift_dst, &chunk[..bytes_to_copy])?;
                shift_src += bytes_to_copy;
                shift_dst += bytes_to_copy;
            }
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

        self.write_nv(base_offset + usize::from(item_offset), data)?;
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

        self.read_nv(base_offset + usize::from(item_offset), buf)?;
        Ok(())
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
        storage.read_nv(RESERVED_SIZE + i * ItemMetadata::SIZE, &mut buf)?;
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

fn write_toc<S: NvStorage + ?Sized>(
    storage: &mut S,
    toc: &[ItemMetadata; MAX_ITEMS],
) -> Result<(), StorageError> {
    for (i, item) in toc.iter().enumerate() {
        storage.write_nv(RESERVED_SIZE + i * ItemMetadata::SIZE, &item.to_bytes())?;
    }
    storage.flush()
}
