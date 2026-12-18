//! NV space accounting matching `tcgtpm` (`NvDynamic.c`), so `TPM_RC_NV_SPACE`
//! is reported consistently with the TCG reference implementation.

use super::{IndexState, StorageError};

/// `NV_MEMORY_SIZE`: 32 KiB NV image (sufficient for PQC `SIZEOF_OBJECT`
/// reservations plus multiple `MAX_NV_INDEX_SIZE` ordinary indices while
/// keeping `MAX_ITEMS` and the stack-allocated TOC compact for `no_std`).
pub const NV_MEMORY_SIZE: u32 = 32768;

/// Whether SHA-512 is enabled (enlarging digest-sized fields from 48 to 64 bytes).
const SHA512: bool = tpm2::TpmiAlgHash::MAX_DIGEST_BYTES == 64;

/// `NV_INDEX_RAM_DATA`: offset of the orderly Index RAM image in NV.
///
/// Sized to `4644` regardless of `SHA512` so `manager`'s physical payload
/// keeps >1 KiB of headroom beyond `FREE + 2 * RAM_INDEX_SPACE` for the
/// remaining `INTERNAL_RECORDS` even when `SHA512` is disabled.
pub const NV_INDEX_RAM_DATA: u32 = 4644;

/// `RAM_INDEX_SPACE`: size of `s_indexOrderlyRam`, the RAM backing of orderly Indices.
pub const RAM_INDEX_SPACE: u32 = 512;

/// `NV_USER_DYNAMIC`: start of the dynamic area of NV Indices and persistent objects.
pub const NV_USER_DYNAMIC: u32 = NV_INDEX_RAM_DATA + RAM_INDEX_SPACE;

/// `s_evictNvEnd` (`NV_USER_DYNAMIC_END`): end of the dynamic area.
pub const NV_USER_DYNAMIC_END: u32 = NV_MEMORY_SIZE;

/// `sizeof(UINT32)`: forward pointer in front of every dynamic entry.
pub const SIZEOF_UINT32: u32 = 4;

/// `sizeof(TPM_HANDLE)`: handle stored in front of an evict object.
pub const SIZEOF_TPM_HANDLE: u32 = 4;

/// `sizeof(UINT64)`: counter value of a counter Index.
pub const SIZEOF_UINT64: u32 = 8;

/// `sizeof(OBJECT)`: dynamic space of an evict object.
pub const SIZEOF_OBJECT: u32 = {
    let rsa_bytes = tpm2::TpmiRsaKeyBits::MAX_PUB_KEY_BITS as u32 / 8;
    let (classical_base, baseline_unique) = match rsa_bytes * 8 {
        4096 => (2176, 512),
        3072 => (1728, 384),
        _ => (1280, 256),
    };
    let classical = classical_base - if SHA512 { 0 } else { 80 };
    let unique = tpm2::PublicParmsAndId::MAX_UNIQUE_BYTES as u32;
    if unique > baseline_unique {
        classical + unique - baseline_unique
    } else {
        classical
    }
};

/// `sizeof(NV_INDEX)`: descriptor (public area + authValue) of an Index.
pub const SIZEOF_NV_INDEX: u32 = if SHA512 { 148 } else { 116 };

/// `sizeof(NV_LIST_TERMINATOR)`: end marker of the dynamic list.
pub const SIZEOF_NV_LIST_TERMINATOR: u32 = 12;

/// `sizeof(NV_RAM_HEADER)`: header of an orderly Index in `s_indexOrderlyRam`.
pub const SIZEOF_NV_RAM_HEADER: u32 = 12;

/// `MIN_EVICT_OBJECTS`: persistent objects the TPM reserves room for.
pub const MIN_EVICT_OBJECTS: u32 = 2;

/// `MIN_COUNTER_INDICES`: counter Indices the TPM reserves room for.
pub const MIN_COUNTER_INDICES: u32 = 8;

/// `NV_EVICT_OBJECT_SIZE`: dynamic space of one evict object.
pub const NV_EVICT_OBJECT_SIZE: u32 = SIZEOF_UINT32 + SIZEOF_TPM_HANDLE + SIZEOF_OBJECT;

/// `NV_INDEX_COUNTER_SIZE`: dynamic space of one counter Index.
pub const NV_INDEX_COUNTER_SIZE: u32 = SIZEOF_UINT32 + SIZEOF_NV_INDEX + SIZEOF_UINT64;

// Guarantee that an empty TPM can always define at least one `MAX_NV_INDEX_SIZE`
// non-orderly Ordinary index alongside the reserved evict objects and counters.
pub(crate) const MAX_NV_INDEX_SIZE: u16 = 2048;

const _: () = {
    let free = NV_USER_DYNAMIC_END - NV_USER_DYNAMIC;
    let reserved = SIZEOF_UINT32
        + SIZEOF_NV_LIST_TERMINATOR
        + MIN_EVICT_OBJECTS * NV_EVICT_OBJECT_SIZE
        + MIN_COUNTER_INDICES * NV_INDEX_COUNTER_SIZE;
    assert!(free > reserved + SIZEOF_NV_INDEX);
    assert!(free - reserved - SIZEOF_NV_INDEX >= MAX_NV_INDEX_SIZE as u32);
};

const TPMA_NV_ORDERLY: u32 = 1 << 26;
const TPMA_NV_TPM_NT_SHIFT: u32 = 4;
const TPM_NT_COUNTER: u32 = 1;

/// Returns whether `attributes` denotes a counter Index (`IsNvCounterIndex`).
pub fn is_counter(attributes: u32) -> bool {
    (attributes >> TPMA_NV_TPM_NT_SHIFT) & 0xF == TPM_NT_COUNTER
}

/// Returns whether `attributes` has `TPMA_NV_ORDERLY` set.
pub fn is_orderly(attributes: u32) -> bool {
    attributes & TPMA_NV_ORDERLY != 0
}

/// Dynamic area entry size for an Index (`NvDefineIndex`'s `entrySize`).
pub fn index_entry_size(attributes: u32, data_size: u16) -> u32 {
    SIZEOF_NV_INDEX
        + if is_orderly(attributes) {
            0
        } else {
            u32::from(data_size)
        }
}

/// Current usage of the NV dynamic area and orderly RAM.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NvUsage {
    /// Bytes of the dynamic area in use.
    pub dynamic_bytes: u32,
    /// Bytes of `s_indexOrderlyRam` in use.
    pub orderly_ram_bytes: u32,
    /// Number of persistent objects.
    pub persistent: u32,
    /// Number of counter Indices.
    pub counters: u32,
}

impl NvUsage {
    /// Accounts for a defined NV Index with `attributes` and `data_size`.
    pub fn add_index(&mut self, attributes: u32, data_size: u16) {
        self.dynamic_bytes += SIZEOF_UINT32 + index_entry_size(attributes, data_size);
        if is_orderly(attributes) {
            self.orderly_ram_bytes += SIZEOF_NV_RAM_HEADER + u32::from(data_size);
        }
        if is_counter(attributes) {
            self.counters += 1;
        }
    }

    /// Accounts for a persistent object.
    pub fn add_evict_object(&mut self) {
        self.dynamic_bytes += NV_EVICT_OBJECT_SIZE;
        self.persistent += 1;
    }

    /// Free bytes remaining in the dynamic area (`NvGetFreeBytes`).
    pub fn free_bytes(&self) -> u32 {
        (NV_USER_DYNAMIC_END - NV_USER_DYNAMIC).saturating_sub(self.dynamic_bytes)
    }

    /// Returns whether an entity of `size` bytes fits (`NvTestSpace`).
    pub fn test_space(&self, size: u32, is_index: bool, is_counter: bool) -> bool {
        let remain = self.free_bytes();
        let mut reserved = SIZEOF_UINT32 + SIZEOF_NV_LIST_TERMINATOR;
        if is_index && self.persistent < MIN_EVICT_OBJECTS {
            reserved += (MIN_EVICT_OBJECTS - self.persistent) * NV_EVICT_OBJECT_SIZE;
        }
        if (!is_index || !is_counter) && self.counters < MIN_COUNTER_INDICES {
            reserved += (MIN_COUNTER_INDICES - self.counters) * NV_INDEX_COUNTER_SIZE;
        }
        reserved < remain && size <= remain && size + reserved <= remain
    }

    /// Returns whether one more persistent object fits (`NvAddEvictObject`).
    pub fn can_add_evict_object(&self) -> bool {
        self.test_space(SIZEOF_OBJECT + SIZEOF_TPM_HANDLE, false, false)
    }

    /// Estimate of additional persistent objects (`TPM_PT_HR_PERSISTENT_AVAIL`).
    pub fn persistent_avail(&self) -> u32 {
        let mut avail = self.free_bytes();
        let mut reserved = SIZEOF_NV_LIST_TERMINATOR;
        if self.counters < MIN_COUNTER_INDICES {
            reserved += (MIN_COUNTER_INDICES - self.counters) * NV_INDEX_COUNTER_SIZE;
        }
        avail = avail.saturating_sub(reserved);
        avail / NV_EVICT_OBJECT_SIZE
    }

    /// Estimate of additional orderly counter Indices (`TPM_PT_NV_COUNTERS_AVAIL`).
    pub fn counter_avail(&self) -> u32 {
        const NV_RAM_INDEX_COUNTER_SIZE: u32 = SIZEOF_NV_RAM_HEADER + SIZEOF_UINT64;
        let mut avail = self.free_bytes();
        let mut reserved = SIZEOF_NV_LIST_TERMINATOR;
        if self.persistent < MIN_EVICT_OBJECTS {
            reserved += (MIN_EVICT_OBJECTS - self.persistent) * NV_EVICT_OBJECT_SIZE;
        }
        avail = avail.saturating_sub(reserved);
        let ram = RAM_INDEX_SPACE.saturating_sub(self.orderly_ram_bytes);
        (avail / NV_INDEX_COUNTER_SIZE).min(ram / NV_RAM_INDEX_COUNTER_SIZE)
    }

    /// Returns whether an NV Index with `attributes` and `data_size` fits.
    pub fn can_define_index(&self, attributes: u32, data_size: u16) -> bool {
        if !self.test_space(
            index_entry_size(attributes, data_size),
            true,
            is_counter(attributes),
        ) {
            return false;
        }
        !is_orderly(attributes)
            || RAM_INDEX_SPACE.saturating_sub(self.orderly_ram_bytes)
                >= SIZEOF_NV_RAM_HEADER + u32::from(data_size)
    }
}

/// Parses `(attributes, data_size)` from the start of a stored NV Index record
/// (`TPM2B_AUTH || TPM2B_NV_PUBLIC`).
pub fn parse_index_record(record: &[u8]) -> Option<(u32, u16)> {
    let be16 = |at: usize| {
        record
            .get(at..at.checked_add(2)?)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
    };
    let auth_size = usize::from(be16(0)?);
    let public_at = 2usize.checked_add(auth_size)?;
    let public_size = usize::from(be16(public_at)?);
    // TPM2B_NV_PUBLIC: size (2), nvIndex (4), nameAlg (2), attributes (4), authPolicy, dataSize.
    let public = public_at.checked_add(2)?;
    let attributes = record
        .get(public + 6..public + 10)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))?;
    let policy_size = usize::from(be16(public + 10)?);
    if public_size != 14usize.checked_add(policy_size)? {
        return None;
    }
    let data_size = be16(public + 12 + policy_size)?;
    Some((attributes, data_size))
}

/// Scans defined NV Indices (`0x01xx_xxxx`) and persistent objects
/// (`0x81xx_xxxx`) in `storage` into an [`NvUsage`].
pub fn scan(storage: &(impl IndexState + ?Sized)) -> Result<NvUsage, StorageError> {
    if storage.nv_capacity() < NV_MEMORY_SIZE as usize {
        return Err(StorageError::OutOfBounds);
    }
    let mut usage = NvUsage::default();
    for item in storage.items()?.iter().take_while(|item| item.in_use != 0) {
        match item.handle >> 24 {
            0x01 => {
                let mut record = [0u8; super::record::NV_INDEX_HEADER_BUF_SIZE];
                let len = usize::from(item.data_size).min(record.len());
                storage.read_item(item.handle, 0, &mut record[..len])?;
                let (attributes, data_size) =
                    parse_index_record(&record[..len]).ok_or(StorageError::HardwareError)?;
                usage.add_index(attributes, data_size);
            }
            0x81 => usage.add_evict_object(),
            _ => {}
        }
    }
    Ok(usage)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Free dynamic area of an empty TPM.
    const FREE: u32 = NV_USER_DYNAMIC_END - NV_USER_DYNAMIC;

    /// Persistent objects that fit into empty NV after reserving counter space.
    const PERSISTENT: u32 = (FREE
        - SIZEOF_UINT32
        - SIZEOF_NV_LIST_TERMINATOR
        - MIN_COUNTER_INDICES * NV_INDEX_COUNTER_SIZE)
        / NV_EVICT_OBJECT_SIZE;

    #[test]
    fn persistent_objects_fit_into_empty_nv() {
        let mut usage = NvUsage::default();
        for _ in 0..PERSISTENT {
            assert!(usage.can_add_evict_object());
            usage.add_evict_object();
        }
        assert!(!usage.can_add_evict_object());
        assert_eq!(usage.free_bytes(), FREE - PERSISTENT * NV_EVICT_OBJECT_SIZE);
    }

    #[test]
    fn index_reservations_and_orderly_ram() {
        let ordinary = 0u32;
        let counter = TPM_NT_COUNTER << TPMA_NV_TPM_NT_SHIFT;
        let usage = NvUsage::default();
        let reserved = SIZEOF_UINT32
            + SIZEOF_NV_LIST_TERMINATOR
            + MIN_EVICT_OBJECTS * NV_EVICT_OBJECT_SIZE
            + MIN_COUNTER_INDICES * NV_INDEX_COUNTER_SIZE;
        let max_ordinary = u16::try_from(FREE - reserved - SIZEOF_NV_INDEX).unwrap();
        assert!(max_ordinary >= MAX_NV_INDEX_SIZE);
        assert!(usage.can_define_index(ordinary, MAX_NV_INDEX_SIZE));
        assert!(usage.can_define_index(ordinary, max_ordinary));
        assert!(!usage.can_define_index(ordinary, max_ordinary + 1));

        // A counter reserves no counter space.
        assert!(usage.can_define_index(counter, 8));

        let mut orderly = NvUsage::default();
        assert!(orderly.can_define_index(TPMA_NV_ORDERLY, 500));
        assert!(!orderly.can_define_index(TPMA_NV_ORDERLY, 501));
        orderly.add_index(TPMA_NV_ORDERLY, 100);
        assert_eq!(orderly.dynamic_bytes, SIZEOF_UINT32 + SIZEOF_NV_INDEX);
        assert_eq!(orderly.orderly_ram_bytes, SIZEOF_NV_RAM_HEADER + 100);
        assert!(!orderly.can_define_index(TPMA_NV_ORDERLY, 389));
        assert!(orderly.can_define_index(TPMA_NV_ORDERLY, 388));
    }

    #[test]
    fn availability_estimates_match_the_reference() {
        let counters = |usage: &NvUsage, ram: u32| {
            let mut avail = usage.free_bytes() - SIZEOF_NV_LIST_TERMINATOR;
            if usage.persistent < MIN_EVICT_OBJECTS {
                avail = avail
                    .saturating_sub((MIN_EVICT_OBJECTS - usage.persistent) * NV_EVICT_OBJECT_SIZE);
            }
            (avail / NV_INDEX_COUNTER_SIZE).min(ram)
        };
        let mut usage = NvUsage::default();
        assert_eq!(
            (usage.persistent_avail(), usage.counter_avail()),
            (PERSISTENT, counters(&usage, 25))
        );
        assert_eq!(usage.counter_avail(), 25);

        usage.add_index(
            TPMA_NV_ORDERLY | (TPM_NT_COUNTER << TPMA_NV_TPM_NT_SHIFT),
            8,
        );
        assert_eq!(
            (usage.persistent_avail(), usage.counter_avail()),
            (PERSISTENT, counters(&usage, 24))
        );

        let first = PERSISTENT.min(3);
        for _ in 0..first {
            usage.add_evict_object();
        }
        assert_eq!(
            (usage.persistent_avail(), usage.counter_avail()),
            (PERSISTENT - first, counters(&usage, 24))
        );

        for _ in 0..PERSISTENT - first {
            usage.add_evict_object();
        }
        assert_eq!(usage.persistent_avail(), 0);
    }

    #[test]
    fn counts_reduce_reservations() {
        let mut usage = NvUsage::default();
        for _ in 0..MIN_COUNTER_INDICES {
            usage.add_index(TPM_NT_COUNTER << TPMA_NV_TPM_NT_SHIFT, 8);
        }
        for _ in 0..MIN_EVICT_OBJECTS {
            usage.add_evict_object();
        }
        assert_eq!(
            (usage.counters, usage.persistent),
            (MIN_COUNTER_INDICES, MIN_EVICT_OBJECTS)
        );
        let free = usage.free_bytes();
        assert!(usage.test_space(free - 16, true, false));
        assert!(!usage.test_space(free - 15, true, false));
    }

    #[test]
    fn index_records_parse() {
        // TPM2B_AUTH (2 bytes) || TPM2B_NV_PUBLIC (14-byte TPMS_NV_PUBLIC: nvIndex, nameAlg,
        // attributes, empty authPolicy, dataSize 32).
        let record: [u8; 22] = [
            0, 2, 0xAA, 0xBB, 0, 14, 0x01, 0x50, 0, 0, 0x00, 0x0B, 0x04, 0x06, 0x00, 0x04, 0, 0, 0,
            32, 0xEE, 0xEE,
        ];
        assert_eq!(parse_index_record(&record), Some((0x0406_0004, 32)));
        assert_eq!(parse_index_record(&record[..19]), None);
        // Mismatched outer TPM2B_NV_PUBLIC.size must be rejected.
        let mut bad = record;
        bad[5] = 16;
        assert_eq!(parse_index_record(&bad), None);
        assert!(is_orderly(0x0406_0004));
        assert!(!is_counter(0x0406_0004));
    }

    #[test]
    fn avail_guarantees_hold_when_reservations_are_satisfied() {
        let mut usage = NvUsage::default();
        for _ in 0..MIN_COUNTER_INDICES {
            usage.add_index(TPM_NT_COUNTER << TPMA_NV_TPM_NT_SHIFT, 8);
        }
        // Leave enough room for one evict object if terminator wasn't subtracted,
        // but 1 byte too short once terminator is included.
        let need_evict = SIZEOF_NV_LIST_TERMINATOR + NV_EVICT_OBJECT_SIZE;
        usage.dynamic_bytes = FREE - (need_evict - 1);
        assert!(!usage.can_add_evict_object());
        assert_eq!(usage.persistent_avail(), 0);
        usage.dynamic_bytes = FREE - need_evict;
        assert!(usage.can_add_evict_object());
        assert_eq!(usage.persistent_avail(), 1);

        let mut usage2 = NvUsage::default();
        for _ in 0..MIN_EVICT_OBJECTS {
            usage2.add_evict_object();
        }
        let need_counter = SIZEOF_NV_LIST_TERMINATOR + NV_INDEX_COUNTER_SIZE;
        usage2.dynamic_bytes = FREE - (need_counter - 1);
        assert_eq!(usage2.counter_avail(), 0);
        usage2.dynamic_bytes = FREE - need_counter;
        assert_eq!(usage2.counter_avail(), 1);
        assert!(usage2.can_define_index(
            TPMA_NV_ORDERLY | (TPM_NT_COUNTER << TPMA_NV_TPM_NT_SHIFT),
            8
        ));
    }

    #[test]
    fn scan_rejects_undersized_storage() {
        let small = crate::nv::ram_storage_mock::RamStorageMock::<1024>::new();
        assert_eq!(scan(&small), Err(StorageError::OutOfBounds));
    }
}
