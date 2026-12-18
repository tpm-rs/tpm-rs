//! Fixed-size metadata types for the NV storage manager.

/// Raw 32-bit TPM handle stored in NV TOC entries.
pub type Handle = u32;

/// Coarse TPM handle category identified by the most-significant byte.
///
/// Note: only `TPM_HT_NV_INDEX` (`0x01`) and `TPM_HT_PERSISTENT` (`0x81`) are
/// recognized here; `TPM2_NV_DefineSpace2` handle types (`TPM_HT_EXTERNAL_NV`
/// `0x11` and `TPM_HT_PERMANENT_NV` `0x12`) are not supported yet.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum HandleType {
    /// NV Index handle (`0x01xx_xxxx`).
    NvIndex,
    /// Persistent object handle (`0x81xx_xxxx`).
    PersistentObject,
    /// Internal record or other handle type.
    Unknown,
}

impl From<u32> for HandleType {
    fn from(handle: u32) -> Self {
        match handle >> 24 {
            0x01 => Self::NvIndex,
            0x81 => Self::PersistentObject,
            _ => Self::Unknown,
        }
    }
}

/// Fixed-size, allocation-free TOC metadata for an NV item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct ItemMetadata {
    /// Item handle (`0x01xx_xxxx` for NV Indices, `0x81xx_xxxx` for persistent
    /// objects, or an internal record handle).
    pub handle: Handle,
    /// Byte length of the item payload in storage.
    pub data_size: u16,
    /// Stored `TPMA_NV` attributes (or 0 for internal records).
    pub attributes: u32,
    /// Non-zero when this TOC slot is occupied.
    pub in_use: u8,
}

impl ItemMetadata {
    /// Serialized byte size of [`ItemMetadata`] (`handle`: 4, `data_size`: 2,
    /// `attributes`: 4, `in_use`: 1).
    pub const SIZE: usize = 11;

    /// Returns an unused TOC entry.
    pub const fn empty() -> Self {
        Self {
            handle: 0,
            data_size: 0,
            attributes: 0,
            in_use: 0,
        }
    }

    /// Serializes this metadata entry in big-endian wire order.
    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut buf = [0u8; Self::SIZE];
        buf[0..4].copy_from_slice(&self.handle.to_be_bytes());
        buf[4..6].copy_from_slice(&self.data_size.to_be_bytes());
        buf[6..10].copy_from_slice(&self.attributes.to_be_bytes());
        buf[10] = self.in_use;
        buf
    }

    /// Deserializes a metadata entry from [`Self::SIZE`] big-endian bytes.
    pub fn from_bytes(buf: &[u8]) -> Self {
        let handle = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let data_size = u16::from_be_bytes([buf[4], buf[5]]);
        let attributes = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]);
        Self {
            handle,
            data_size,
            attributes,
            in_use: buf[10],
        }
    }
}
