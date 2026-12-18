//! Structured NV Index record layout (`TPM2B_AUTH || TPM2B_NV_PUBLIC || data`)
//! and internal NV record handle definitions.

use tpm2::errors::TpmRc;
use tpm2::{Marshal, Tpm2bAuth, Tpm2bNvPublic, TpmsNvPublic, Unmarshal};

/// Handle of the NV copy of the orderly-Index RAM (`NV_INDEX_RAM_DATA`).
///
/// Uses an unassigned `TPM_HT` prefix (`0xFF`) so it cannot collide with
/// `TPM_HT_PCR` (`0x00`) or any architectural handle range.
pub const ORDERLY_RAM_HANDLE: u32 = 0xFFFF_FFFB;

/// Size of a buffer large enough to hold the largest NV Index header
/// (`TPM2B_AUTH || TPM2B_NV_PUBLIC`).
pub const NV_INDEX_HEADER_BUF_SIZE: usize =
    Tpm2bAuth::<'static>::MAX_SIZE + Tpm2bNvPublic::<'static>::MAX_SIZE;

/// Decoded header of a stored NV Index item (`TPM2B_AUTH || TPM2B_NV_PUBLIC || data`).
#[derive(Clone, Copy, Debug)]
pub struct NvIndexRecord<'a> {
    /// Index authorization value (`TPM2B_AUTH`).
    pub auth: Tpm2bAuth<'a>,
    /// Public area (`TPMS_NV_PUBLIC`).
    pub public: TpmsNvPublic<'a>,
    /// Wrapped public area (`TPM2B_NV_PUBLIC`).
    pub public_info: Tpm2bNvPublic<'a>,
    /// Raw bytes of `TPMS_NV_PUBLIC` inside `public_info` (hashed to compute Name).
    pub public_bytes: &'a [u8],
    /// Byte offset where the index data begins.
    pub metadata_size: usize,
}

impl<'a> NvIndexRecord<'a> {
    /// Decodes the header prefix of an NV Index item.
    pub fn decode(buf: &'a [u8]) -> Result<Self, TpmRc> {
        let mut slice = buf;
        let auth = Tpm2bAuth::unmarshal(&mut slice).map_err(|_| TpmRc::FAILURE)?;
        if slice.len() < 2 {
            return Err(TpmRc::FAILURE);
        }
        let pub_len = usize::from(u16::from_be_bytes([slice[0], slice[1]]));
        let public_bytes = slice.get(2..2 + pub_len).ok_or(TpmRc::FAILURE)?;
        let public_info = Tpm2bNvPublic::unmarshal(&mut slice).map_err(|_| TpmRc::FAILURE)?;
        let metadata_size = buf.len() - slice.len();
        Ok(Self {
            auth,
            public: public_info.0,
            public_info,
            public_bytes,
            metadata_size,
        })
    }
}

/// Encodes an NV Index header (`TPM2B_AUTH || TPM2B_NV_PUBLIC`) into `buf`
/// (at least [`NV_INDEX_HEADER_BUF_SIZE`] bytes) and returns its length.
#[allow(dead_code)] // Used by `nv::index` in a follow-up PR.
pub(crate) fn encode_nv_index_header(
    auth: &Tpm2bAuth<'_>,
    public_info: &Tpm2bNvPublic<'_>,
    buf: &mut [u8],
) -> Result<usize, TpmRc> {
    if buf.len() < NV_INDEX_HEADER_BUF_SIZE {
        return Err(TpmRc::FAILURE);
    }
    let auth_len = auth.marshal((&mut buf[..Tpm2bAuth::MAX_SIZE]).try_into().unwrap());
    let pub_len = public_info.marshal(
        (&mut buf[auth_len..auth_len + Tpm2bNvPublic::MAX_SIZE])
            .try_into()
            .unwrap(),
    );
    Ok(auth_len + pub_len)
}
