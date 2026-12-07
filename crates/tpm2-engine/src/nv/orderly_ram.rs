//! Orderly-Index RAM image and its NV copy (`s_indexOrderlyRam` /
//! `NV_INDEX_RAM_DATA` in `tcgtpm` `NvDynamic.c`).
//!
//! Orderly NV Indices keep their current attributes and data in their NV Index
//! items while the TPM is running, and [`save`] snapshots them into the
//! [`ORDERLY_RAM_HANDLE`] internal record (on define/undefine, orderly counter
//! rollover, and `TPM2_Shutdown`). [`restore`] reloads them at `TPM2_Startup`,
//! reverting any unsaved orderly writes after an unorderly power loss.

use tpm2::TpmaNv;

use crate::nv::nv_capacity::{SIZEOF_NV_RAM_HEADER, parse_index_record};
use crate::nv::record::ORDERLY_RAM_HANDLE;
use crate::nv::{IndexState, StorageError};

/// `RAM_INDEX_SPACE`: size of the orderly-Index RAM image in bytes.
pub const RAM_INDEX_SPACE: usize = crate::nv::nv_capacity::RAM_INDEX_SPACE as usize;

const RAM_HEADER: usize = SIZEOF_NV_RAM_HEADER as usize;

/// Fixed-size image of the orderly-Index RAM area (`s_indexOrderlyRam`).
pub type RamImage = [u8; RAM_INDEX_SPACE];

struct IndexLayout {
    attributes_at: usize,
    data_at: usize,
    attributes: u32,
    data_size: u16,
}

const MAX_HEADER: usize = 66 + 80;

fn index_layout(
    storage: &(impl IndexState + ?Sized),
    handle: u32,
) -> Result<IndexLayout, StorageError> {
    let meta = storage.get_metadata(handle)?;
    let mut header = [0u8; MAX_HEADER];
    let len = usize::from(meta.data_size).min(MAX_HEADER);
    storage.read_item(handle, 0, &mut header[..len])?;
    let header = &header[..len];
    let (attributes, data_size) = parse_index_record(header).ok_or(StorageError::HardwareError)?;
    let auth_size = usize::from(u16::from_be_bytes([header[0], header[1]]));
    let public_at = 2 + auth_size;
    let public_size = header
        .get(public_at..public_at + 2)
        .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
        .ok_or(StorageError::HardwareError)?;
    Ok(IndexLayout {
        attributes_at: public_at + 2 + 6,
        data_at: public_at + 2 + public_size,
        attributes,
        data_size,
    })
}

/// Iterates over the `(handle, attributes, data)` entries of an orderly RAM
/// image (`NvRamNext`).
pub fn entries(image: &RamImage) -> impl Iterator<Item = (u32, u32, &[u8])> {
    let le32 =
        |at: usize| u32::from_le_bytes([image[at], image[at + 1], image[at + 2], image[at + 3]]);
    let mut at = 0usize;
    core::iter::from_fn(move || {
        if at + RAM_HEADER > RAM_INDEX_SPACE {
            return None;
        }
        let size = le32(at) as usize;
        if size < RAM_HEADER || at + size > RAM_INDEX_SPACE {
            return None;
        }
        let entry = (
            le32(at + 4),
            le32(at + 8),
            &image[at + RAM_HEADER..at + size],
        );
        at += size;
        Some(entry)
    })
}

/// Builds the orderly-Index RAM image from all `TPMA_NV_ORDERLY` Indices
/// currently defined in `storage`.
pub fn ram_image(storage: &(impl IndexState + ?Sized)) -> Result<RamImage, StorageError> {
    let mut image = [0u8; RAM_INDEX_SPACE];
    let mut at = 0usize;
    for item in storage.items()?.iter().take_while(|item| item.in_use != 0) {
        if item.handle >> 24 != tpm2::TpmHt::NVIndex as u32 {
            continue;
        }
        let layout = index_layout(storage, item.handle)?;
        if layout.attributes & TpmaNv::ORDERLY.bits() == 0 {
            continue;
        }
        let size = RAM_HEADER + usize::from(layout.data_size);
        let entry = image
            .get_mut(at..at + size)
            .ok_or(StorageError::OutOfBounds)?;
        entry[..4].copy_from_slice(&(size as u32).to_le_bytes());
        entry[4..8].copy_from_slice(&item.handle.to_le_bytes());
        entry[8..12].copy_from_slice(&layout.attributes.to_le_bytes());
        storage.read_item(item.handle, layout.data_at as u16, &mut entry[RAM_HEADER..])?;
        at += size;
    }
    Ok(image)
}

/// Reads the saved NV copy of the orderly-Index RAM image, if present.
pub fn saved_image(storage: &(impl IndexState + ?Sized)) -> Option<RamImage> {
    let meta = storage.get_metadata(ORDERLY_RAM_HANDLE).ok()?;
    if usize::from(meta.data_size) != RAM_INDEX_SPACE {
        return None;
    }
    let mut image = [0u8; RAM_INDEX_SPACE];
    storage.read_item(ORDERLY_RAM_HANDLE, 0, &mut image).ok()?;
    Some(image)
}

/// Replaces the saved NV copy of the orderly-Index RAM image with `image`.
pub fn write_saved_image(
    storage: &mut (impl IndexState + ?Sized),
    image: &RamImage,
) -> Result<(), StorageError> {
    match storage.get_metadata(ORDERLY_RAM_HANDLE) {
        Ok(meta) if usize::from(meta.data_size) == RAM_INDEX_SPACE => {}
        Ok(_) => {
            storage.undefine_space(ORDERLY_RAM_HANDLE)?;
            storage.define_space(ORDERLY_RAM_HANDLE, RAM_INDEX_SPACE as u16, 0)?;
        }
        Err(_) => storage.define_space(ORDERLY_RAM_HANDLE, RAM_INDEX_SPACE as u16, 0)?,
    }
    storage.write_item(ORDERLY_RAM_HANDLE, 0, image)
}

/// Saves the orderly-Index RAM area to its NV copy (`NvUpdateIndexOrderlyData`).
pub fn save(storage: &mut (impl IndexState + ?Sized)) -> Result<(), StorageError> {
    let image = ram_image(storage)?;
    write_saved_image(storage, &image)
}

/// Reloads all orderly NV Indices from the saved NV copy at `TPM2_Startup`
/// (`NvEntityStartup`).
pub fn restore(storage: &mut (impl IndexState + ?Sized)) -> Result<(), StorageError> {
    let Some(image) = saved_image(storage) else {
        return Ok(());
    };
    for (handle, attributes, data) in entries(&image) {
        let Ok(layout) = index_layout(storage, handle) else {
            continue;
        };
        if layout.attributes & TpmaNv::ORDERLY.bits() == 0
            || usize::from(layout.data_size) != data.len()
        {
            continue;
        }
        storage.write_item(
            handle,
            layout.attributes_at as u16,
            &attributes.to_be_bytes(),
        )?;
        storage.write_item(handle, layout.data_at as u16, data)?;
    }
    Ok(())
}
