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
use crate::nv::record::{NV_INDEX_HEADER_BUF_SIZE, ORDERLY_RAM_HANDLE};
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

fn index_layout(
    storage: &(impl IndexState + ?Sized),
    handle: u32,
) -> Result<IndexLayout, StorageError> {
    let meta = storage.get_metadata(handle)?;
    let mut header = [0u8; NV_INDEX_HEADER_BUF_SIZE];
    let len = usize::from(meta.data_size).min(NV_INDEX_HEADER_BUF_SIZE);
    storage.read_item(handle, 0, &mut header[..len])?;
    let header = &header[..len];
    let (attributes, data_size) = parse_index_record(header).ok_or(StorageError::HardwareError)?;
    let auth_size = usize::from(u16::from_be_bytes([header[0], header[1]]));
    let public_at = 2 + auth_size;
    let public_size = header
        .get(public_at..public_at + 2)
        .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
        .ok_or(StorageError::HardwareError)?;
    let data_at = public_at + 2 + public_size;
    if data_at.checked_add(usize::from(data_size)) != Some(usize::from(meta.data_size)) {
        return Err(StorageError::HardwareError);
    }
    Ok(IndexLayout {
        attributes_at: public_at + 2 + 6,
        data_at,
        attributes,
        data_size,
    })
}

/// Fallible iterator over `(handle, attributes, data)` entries of an orderly
/// RAM image (`NvRamNext`), yielding [`StorageError::HardwareError`] on corrupt
/// non-zero entry sizes instead of stopping silently.
pub fn checked_entries(
    image: &RamImage,
) -> impl Iterator<Item = Result<(u32, u32, &[u8]), StorageError>> {
    let le32 =
        |at: usize| u32::from_le_bytes([image[at], image[at + 1], image[at + 2], image[at + 3]]);
    let mut at = 0usize;
    let mut done = false;
    core::iter::from_fn(move || {
        if done || at + RAM_HEADER > RAM_INDEX_SPACE {
            return None;
        }
        let size = le32(at) as usize;
        if size == 0 {
            done = true;
            return None;
        }
        if size < RAM_HEADER || at.checked_add(size).is_none_or(|end| end > RAM_INDEX_SPACE) {
            done = true;
            return Some(Err(StorageError::HardwareError));
        }
        let entry = (
            le32(at + 4),
            le32(at + 8),
            &image[at + RAM_HEADER..at + size],
        );
        at += size;
        Some(Ok(entry))
    })
}

/// Iterates over the valid `(handle, attributes, data)` entries of an orderly
/// RAM image (`NvRamNext`).
pub fn entries(image: &RamImage) -> impl Iterator<Item = (u32, u32, &[u8])> {
    checked_entries(image).map_while(Result::ok)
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
///
/// Returns `Ok(None)` only when [`ORDERLY_RAM_HANDLE`] has not been created yet
/// (`StorageError::AccessDenied`); storage failures and mismatched record
/// lengths return `Err`.
pub fn saved_image(storage: &(impl IndexState + ?Sized)) -> Result<Option<RamImage>, StorageError> {
    let meta = match storage.get_metadata(ORDERLY_RAM_HANDLE) {
        Ok(meta) => meta,
        Err(StorageError::AccessDenied) => return Ok(None),
        Err(err) => return Err(err),
    };
    if usize::from(meta.data_size) != RAM_INDEX_SPACE {
        return Err(StorageError::HardwareError);
    }
    let mut image = [0u8; RAM_INDEX_SPACE];
    storage.read_item(ORDERLY_RAM_HANDLE, 0, &mut image)?;
    Ok(Some(image))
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
        Err(StorageError::AccessDenied) => {
            storage.define_space(ORDERLY_RAM_HANDLE, RAM_INDEX_SPACE as u16, 0)?;
        }
        Err(err) => return Err(err),
    }
    storage.write_item(ORDERLY_RAM_HANDLE, 0, image)
}

/// Saves the orderly-Index RAM area to its NV copy (`NvUpdateIndexOrderlyData`).
pub fn save(storage: &mut (impl IndexState + ?Sized)) -> Result<(), StorageError> {
    let image = ram_image(storage)?;
    if entries(&image).next().is_none() {
        match storage.get_metadata(ORDERLY_RAM_HANDLE) {
            Err(StorageError::AccessDenied) => return Ok(()),
            Err(err) => return Err(err),
            Ok(_) => {}
        }
    }
    write_saved_image(storage, &image)
}

/// Reloads all orderly NV Indices from the saved NV copy at `TPM2_Startup`
/// (`NvEntityStartup`).
///
/// Reconciles the two crash windows inherent in two-step TOC vs.
/// [`ORDERLY_RAM_HANDLE`] updates:
/// - An entry in [`ORDERLY_RAM_HANDLE`] whose handle no longer exists in the
///   TOC (power loss between `undefine_space` and `orderly_ram::save`) is
///   pruned.
/// - A defined orderly NV Index absent from [`ORDERLY_RAM_HANDLE`] whose
///   mutable bits (`WRITTEN`, `WRITELOCKED`, `READLOCKED`) are all clear
///   (power loss between `NV_DefineSpace`'s header write and
///   `orderly_ram::save`) is kept in its initial unwritten zeroed state and
///   recorded into [`ORDERLY_RAM_HANDLE`].
///
/// Genuine corruption (missing snapshot for a written or locked orderly index,
/// wrong `ORDERLY_RAM_HANDLE` size, bad entry length, duplicate or non-NVIndex
/// handles, immutable attribute changes, or data-size mismatches) returns
/// [`StorageError::HardwareError`] without mutating any NV Index.
pub fn restore(storage: &mut (impl IndexState + ?Sized)) -> Result<(), StorageError> {
    const MUTABLE_BITS: u32 =
        TpmaNv::WRITTEN.bits() | TpmaNv::WRITELOCKED.bits() | TpmaNv::READLOCKED.bits();
    const MAX_ENTRIES: usize = RAM_INDEX_SPACE / RAM_HEADER;
    const ZERO_CHUNK: [u8; 64] = [0u8; 64];

    let maybe_image = saved_image(storage)?;
    let mut needs_resave = false;

    let mut image_handles = [0u32; MAX_ENTRIES];
    let mut image_handle_count = 0usize;
    let mut matched = [(0u32, 0usize, 0usize); MAX_ENTRIES];
    let mut matched_count = 0usize;

    if let Some(ref image) = maybe_image {
        for entry in checked_entries(image) {
            let (handle, attributes, data) = entry?;
            if handle >> 24 != tpm2::TpmHt::NVIndex as u32 {
                return Err(StorageError::HardwareError);
            }
            if image_handles[..image_handle_count].contains(&handle) {
                return Err(StorageError::HardwareError);
            }
            if image_handle_count >= MAX_ENTRIES {
                return Err(StorageError::HardwareError);
            }
            image_handles[image_handle_count] = handle;
            image_handle_count += 1;

            let layout = match index_layout(storage, handle) {
                Ok(layout) => layout,
                Err(StorageError::AccessDenied) => {
                    // Crash-interrupted `NV_UndefineSpace` / `TPM2_Clear` after
                    // TOC removal and before `orderly_ram::save`.
                    needs_resave = true;
                    continue;
                }
                Err(err) => return Err(err),
            };
            if layout.attributes & TpmaNv::ORDERLY.bits() == 0
                || (attributes ^ layout.attributes) & !MUTABLE_BITS != 0
                || usize::from(layout.data_size) != data.len()
            {
                return Err(StorageError::HardwareError);
            }
            matched[matched_count] = (handle, layout.attributes_at, layout.data_at);
            matched_count += 1;
        }
    }

    // Verify every defined orderly NV Index in the TOC: any index absent from
    // `ORDERLY_RAM_HANDLE` is only admissible if it is still in its initial
    // unwritten, unlocked state from a crash-interrupted `NV_DefineSpace`.
    let mut unwritten_missing = [(0u32, 0usize, 0usize); MAX_ENTRIES];
    let mut unwritten_missing_count = 0usize;
    for item in storage.items()?.iter().take_while(|item| item.in_use != 0) {
        if item.handle >> 24 != tpm2::TpmHt::NVIndex as u32 {
            continue;
        }
        let layout = index_layout(storage, item.handle)?;
        if layout.attributes & TpmaNv::ORDERLY.bits() == 0 {
            continue;
        }
        if matched[..matched_count]
            .iter()
            .any(|&(h, _, _)| h == item.handle)
        {
            continue;
        }
        if layout.attributes & MUTABLE_BITS != 0 || unwritten_missing_count >= MAX_ENTRIES {
            return Err(StorageError::HardwareError);
        }
        unwritten_missing[unwritten_missing_count] =
            (item.handle, layout.data_at, usize::from(layout.data_size));
        unwritten_missing_count += 1;
        needs_resave = true;
    }

    if let Some(ref image) = maybe_image {
        let mut match_idx = 0usize;
        for entry in checked_entries(image) {
            let (handle, attributes, data) = entry?;
            let Some(&(matched_handle, attributes_at, data_at)) =
                matched[..matched_count].get(match_idx)
            else {
                break;
            };
            if handle != matched_handle {
                continue;
            }
            storage.write_item(handle, attributes_at as u16, &attributes.to_be_bytes())?;
            storage.write_item(handle, data_at as u16, data)?;
            match_idx += 1;
        }
    }

    for &(handle, data_at, data_size) in &unwritten_missing[..unwritten_missing_count] {
        let mut pos = 0usize;
        while pos < data_size {
            let chunk_len = (data_size - pos).min(ZERO_CHUNK.len());
            storage.write_item(handle, (data_at + pos) as u16, &ZERO_CHUNK[..chunk_len])?;
            pos += chunk_len;
        }
    }

    if needs_resave {
        save(storage)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nv::manager::{RESERVED_SIZE, TOC_SIZE};
    use crate::nv::nv_capacity::NV_MEMORY_SIZE;
    use crate::nv::ram_storage_mock::RamStorageMock;

    type TestRam = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;

    fn define<const N: usize>(
        storage: &mut RamStorageMock<N>,
        handle: u32,
        attributes: u32,
        data: &[u8],
    ) {
        let mut item = [0u8; 2 + 2 + 14 + 32];
        let mut at = 2;
        item[at..at + 2].copy_from_slice(&14u16.to_be_bytes());
        at += 2;
        item[at..at + 4].copy_from_slice(&handle.to_be_bytes());
        item[at + 4..at + 6].copy_from_slice(&0x000Bu16.to_be_bytes());
        item[at + 6..at + 10].copy_from_slice(&attributes.to_be_bytes());
        item[at + 12..at + 14].copy_from_slice(&(data.len() as u16).to_be_bytes());
        at += 14;
        item[at..at + data.len()].copy_from_slice(data);
        let len = at + data.len();
        storage.define_space(handle, len as u16, 0).unwrap();
        storage.write_item(handle, 0, &item[..len]).unwrap();
    }

    fn data_of(storage: &TestRam, handle: u32) -> ([u8; 8], u32) {
        let layout = index_layout(storage, handle).unwrap();
        let mut data = [0u8; 8];
        storage
            .read_item(
                handle,
                layout.data_at as u16,
                &mut data[..usize::from(layout.data_size)],
            )
            .unwrap();
        (data, layout.attributes)
    }

    #[test]
    fn save_and_restore_revert_orderly_indices_only() {
        let mut storage = TestRam::new();
        let orderly = (TpmaNv::ORDERLY | TpmaNv::AUTHWRITE | TpmaNv::AUTHREAD).bits();
        define(&mut storage, 0x0100_0001, orderly, &[1; 8]);
        define(&mut storage, 0x0100_0002, TpmaNv::AUTHWRITE.bits(), &[2; 4]);
        define(&mut storage, 0x0100_0003, orderly, &[3; 2]);
        save(&mut storage).unwrap();

        let image = saved_image(&storage).unwrap().unwrap();
        let listed: [(u32, u32, usize); 2] = {
            let mut it = entries(&image).map(|(h, a, d)| (h, a, d.len()));
            [it.next().unwrap(), it.next().unwrap()]
        };
        assert_eq!(
            listed,
            [(0x0100_0001, orderly, 8), (0x0100_0003, orderly, 2)]
        );
        assert_eq!(entries(&image).count(), 2);

        let written = orderly | TpmaNv::WRITTEN.bits();
        for handle in [0x0100_0001, 0x0100_0002, 0x0100_0003] {
            let layout = index_layout(&storage, handle).unwrap();
            let attributes = layout.attributes | TpmaNv::WRITTEN.bits();
            storage
                .write_item(
                    handle,
                    layout.attributes_at as u16,
                    &attributes.to_be_bytes(),
                )
                .unwrap();
            storage
                .write_item(handle, layout.data_at as u16, &[9; 2])
                .unwrap();
        }
        assert_eq!(data_of(&storage, 0x0100_0001).1, written);
        restore(&mut storage).unwrap();
        assert_eq!(data_of(&storage, 0x0100_0001), ([1; 8], orderly));
        assert_eq!(
            data_of(&storage, 0x0100_0003),
            ([3, 3, 0, 0, 0, 0, 0, 0], orderly)
        );
        assert_eq!(
            data_of(&storage, 0x0100_0002),
            (
                [9, 9, 2, 2, 0, 0, 0, 0],
                (TpmaNv::AUTHWRITE | TpmaNv::WRITTEN).bits()
            )
        );
    }

    #[test]
    fn restore_without_a_saved_copy_changes_nothing() {
        let mut storage = TestRam::new();
        define(&mut storage, 0x0100_0001, TpmaNv::AUTHWRITE.bits(), &[1; 8]);
        restore(&mut storage).unwrap();
        assert_eq!(
            data_of(&storage, 0x0100_0001),
            ([1; 8], TpmaNv::AUTHWRITE.bits())
        );
        assert!(saved_image(&storage).unwrap().is_none());

        // Missing ORDERLY_RAM_HANDLE while a WRITTEN orderly index exists must fail.
        define(
            &mut storage,
            0x0100_0002,
            (TpmaNv::ORDERLY | TpmaNv::WRITTEN).bits(),
            &[2; 4],
        );
        assert_eq!(restore(&mut storage), Err(StorageError::HardwareError));

        // Missing ORDERLY_RAM_HANDLE with only an unwritten orderly index
        // (crash-interrupted first NV_DefineSpace) reconciles cleanly and zeroes payload.
        storage.undefine_space(0x0100_0002).unwrap();
        define(&mut storage, 0x0100_0002, TpmaNv::ORDERLY.bits(), &[2; 4]);
        restore(&mut storage).unwrap();
        assert_eq!(
            data_of(&storage, 0x0100_0002),
            ([0; 8], TpmaNv::ORDERLY.bits())
        );
        let img = saved_image(&storage).unwrap().unwrap();
        assert_eq!(entries(&img).count(), 1);
    }

    #[test]
    fn save_without_orderly_indices_skips_allocating_ram_record() {
        let mut storage = RamStorageMock::<{ RESERVED_SIZE + TOC_SIZE + 64 }>::new();
        define(&mut storage, 0x0100_0001, TpmaNv::AUTHWRITE.bits(), &[7; 8]);
        save(&mut storage).unwrap();
        assert!(saved_image(&storage).unwrap().is_none());
    }

    #[test]
    fn restore_reconciles_crash_interrupted_define_and_undefine() {
        let orderly = (TpmaNv::ORDERLY | TpmaNv::AUTHWRITE | TpmaNv::AUTHREAD).bits();

        // Crash between NV_UndefineSpace (undefine_space) and orderly_ram::save:
        // stale entry in ORDERLY_RAM_HANDLE is pruned cleanly without bricking startup.
        let mut storage = TestRam::new();
        define(&mut storage, 0x0100_0001, orderly, &[1; 8]);
        define(&mut storage, 0x0100_0002, orderly, &[2; 4]);
        save(&mut storage).unwrap();
        storage.undefine_space(0x0100_0001).unwrap();
        restore(&mut storage).unwrap();
        assert_eq!(
            storage.get_metadata(0x0100_0001).unwrap_err(),
            StorageError::AccessDenied
        );
        assert_eq!(
            data_of(&storage, 0x0100_0002),
            ([2, 2, 2, 2, 0, 0, 0, 0], orderly)
        );
        let img = saved_image(&storage).unwrap().unwrap();
        assert_eq!(entries(&img).count(), 1);
        assert_eq!(entries(&img).next().unwrap().0, 0x0100_0002);

        // Crash between NV_DefineSpace (header write) and orderly_ram::save:
        // unwritten orderly index is zeroed and added to ORDERLY_RAM_HANDLE.
        define(&mut storage, 0x0100_0003, orderly, &[5; 4]);
        restore(&mut storage).unwrap();
        assert_eq!(data_of(&storage, 0x0100_0003), ([0; 8], orderly));
        let img = saved_image(&storage).unwrap().unwrap();
        assert_eq!(entries(&img).count(), 2);
    }

    #[test]
    fn restore_propagates_corrupt_orderly_image_and_missing_entry() {
        // Wrong-sized ORDERLY_RAM_HANDLE record must return Err rather than None.
        let mut storage = TestRam::new();
        storage.define_space(ORDERLY_RAM_HANDLE, 16, 0).unwrap();
        assert_eq!(restore(&mut storage), Err(StorageError::HardwareError));

        // Mismatched index data size must fail restore.
        let mut storage = TestRam::new();
        let orderly = (TpmaNv::ORDERLY | TpmaNv::AUTHWRITE | TpmaNv::AUTHREAD).bits();
        define(&mut storage, 0x0100_0001, orderly, &[1; 8]);
        save(&mut storage).unwrap();
        storage.undefine_space(0x0100_0001).unwrap();
        define(&mut storage, 0x0100_0001, orderly, &[1; 4]);
        assert_eq!(restore(&mut storage), Err(StorageError::HardwareError));

        // Corrupt non-zero entry length (too small or out-of-bounds) must fail restore.
        let mut storage = TestRam::new();
        define(&mut storage, 0x0100_0001, orderly, &[1; 8]);
        save(&mut storage).unwrap();
        for bad_len in [4u32, 0xFFFF_FFFFu32] {
            storage
                .write_item(ORDERLY_RAM_HANDLE, 0, &bad_len.to_le_bytes())
                .unwrap();
            assert_eq!(restore(&mut storage), Err(StorageError::HardwareError));
        }

        // Truncated snapshot missing a WRITTEN orderly index must fail restore.
        let mut storage = TestRam::new();
        define(&mut storage, 0x0100_0001, orderly, &[1; 8]);
        save(&mut storage).unwrap();
        define(
            &mut storage,
            0x0100_0002,
            orderly | TpmaNv::WRITTEN.bits(),
            &[2; 4],
        );
        assert_eq!(restore(&mut storage), Err(StorageError::HardwareError));

        // Duplicate handle in snapshot must fail restore.
        let mut storage = TestRam::new();
        define(&mut storage, 0x0100_0001, orderly, &[1; 8]);
        define(&mut storage, 0x0100_0002, orderly, &[2; 8]);
        save(&mut storage).unwrap();
        let mut img = saved_image(&storage).unwrap().unwrap();
        let entry_size = RAM_HEADER + 8;
        img.copy_within(0..entry_size, entry_size);
        write_saved_image(&mut storage, &img).unwrap();
        assert_eq!(restore(&mut storage), Err(StorageError::HardwareError));

        // Immutable attribute bit flip in snapshot must fail restore.
        let mut storage = TestRam::new();
        define(&mut storage, 0x0100_0001, orderly, &[1; 8]);
        save(&mut storage).unwrap();
        let mut img = saved_image(&storage).unwrap().unwrap();
        let tampered_attrs = (orderly ^ TpmaNv::ORDERLY.bits()).to_le_bytes();
        img[8..12].copy_from_slice(&tampered_attrs);
        write_saved_image(&mut storage, &img).unwrap();
        assert_eq!(restore(&mut storage), Err(StorageError::HardwareError));

        // Non-NVIndex handle in snapshot must fail restore without overwriting that item.
        let mut storage = TestRam::new();
        define(&mut storage, 0x0100_0001, orderly, &[1; 8]);
        define(&mut storage, 0x8100_0001, orderly, &[9; 8]);
        save(&mut storage).unwrap();
        let mut img = saved_image(&storage).unwrap().unwrap();
        img[4..8].copy_from_slice(&0x8100_0001u32.to_le_bytes());
        write_saved_image(&mut storage, &img).unwrap();
        assert_eq!(restore(&mut storage), Err(StorageError::HardwareError));
        assert_eq!(data_of(&storage, 0x8100_0001), ([9; 8], orderly));

        // Failed restore on a later entry must not mutate earlier orderly indices.
        let mut storage = TestRam::new();
        define(&mut storage, 0x0100_0001, orderly, &[1; 8]);
        define(&mut storage, 0x0100_0002, orderly, &[2; 8]);
        save(&mut storage).unwrap();
        for handle in [0x0100_0001, 0x0100_0002] {
            let layout = index_layout(&storage, handle).unwrap();
            storage
                .write_item(
                    handle,
                    layout.attributes_at as u16,
                    &(orderly | TpmaNv::WRITTEN.bits()).to_be_bytes(),
                )
                .unwrap();
            storage
                .write_item(handle, layout.data_at as u16, &[9; 8])
                .unwrap();
        }
        // Duplicate the first entry over the second so entry #2 fails validation.
        let mut img = saved_image(&storage).unwrap().unwrap();
        let entry_size = RAM_HEADER + 8;
        img.copy_within(0..entry_size, entry_size);
        write_saved_image(&mut storage, &img).unwrap();
        assert_eq!(restore(&mut storage), Err(StorageError::HardwareError));
        assert_eq!(
            data_of(&storage, 0x0100_0001),
            ([9; 8], orderly | TpmaNv::WRITTEN.bits())
        );
    }
}
