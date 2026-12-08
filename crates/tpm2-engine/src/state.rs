//! Volatile and non-volatile TPM state.

use tpm2::Locality;
use tpm2::crypto::backend::Random;
use tpm2::{TpmiAlgHash, TpmlPcrSelection, TpmsPcrSelect, TpmsPcrSelection};

use crate::platform::Platform;

/// Number of state-saved PCRs (PCRs 0–15, saved on `TPM2_Shutdown(STATE)`).
pub const STATE_SAVED_PCRS: usize = 16;

/// Diagnostic data recorded when the TPM enters failure mode.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FailureData {}

/// Volatile PCR bank values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcrState {
    /// SHA-1 PCR bank (24 PCRs × 20 bytes).
    pub sha1: [[u8; 20]; TpmsPcrSelect::PLATFORM_PCRS],
    /// SHA-256 PCR bank (24 PCRs × 32 bytes).
    pub sha256: [[u8; 32]; TpmsPcrSelect::PLATFORM_PCRS],
    /// SHA-384 PCR bank (24 PCRs × 48 bytes).
    pub sha384: [[u8; 48]; TpmsPcrSelect::PLATFORM_PCRS],
    /// SHA-512 PCR bank (24 PCRs × 64 bytes).
    pub sha512: [[u8; 64]; TpmsPcrSelect::PLATFORM_PCRS],
}

impl Default for PcrState {
    fn default() -> Self {
        let mut state = Self {
            sha1: [[0u8; 20]; TpmsPcrSelect::PLATFORM_PCRS],
            sha256: [[0u8; 32]; TpmsPcrSelect::PLATFORM_PCRS],
            sha384: [[0u8; 48]; TpmsPcrSelect::PLATFORM_PCRS],
            sha512: [[0u8; 64]; TpmsPcrSelect::PLATFORM_PCRS],
        };
        state.reset_values(Locality::ZERO);
        state
    }
}

impl PcrState {
    /// Hash banks supported by [`PcrState`], in ascending algorithm-ID order.
    pub const IMPLEMENTED_BANKS: &[TpmiAlgHash] = &[
        TpmiAlgHash::Sha1,
        TpmiAlgHash::Sha256,
        TpmiAlgHash::Sha384,
        TpmiAlgHash::Sha512,
    ];

    /// Resets all PCR values to their startup defaults: `0x00` for PCRs 0–16
    /// and 23 (with PCR 0's last byte set to `startup_locality` per PC Client
    /// PTP / `HCRTM_PCR`), and `0xFF` for DRTM PCRs 17–22.
    pub fn reset_values(&mut self, startup_locality: Locality) {
        let loc = startup_locality.id();
        for pcr in 0..TpmsPcrSelect::PLATFORM_PCRS {
            let fill = if (17..=22).contains(&pcr) { 0xFF } else { 0x00 };
            self.sha1[pcr].fill(fill);
            self.sha256[pcr].fill(fill);
            self.sha384[pcr].fill(fill);
            self.sha512[pcr].fill(fill);
        }
        self.sha1[0][19] = loc;
        self.sha256[0][31] = loc;
        self.sha384[0][47] = loc;
        self.sha512[0][63] = loc;
    }

    /// Returns the stored digest slice for `(bank, pcr)`, or `None` if unsupported.
    pub fn value(&self, bank: TpmiAlgHash, pcr: usize) -> Option<&[u8]> {
        if pcr >= TpmsPcrSelect::PLATFORM_PCRS {
            return None;
        }
        match bank {
            TpmiAlgHash::Sha1 => Some(&self.sha1[pcr]),
            TpmiAlgHash::Sha256 => Some(&self.sha256[pcr]),
            TpmiAlgHash::Sha384 => Some(&self.sha384[pcr]),
            TpmiAlgHash::Sha512 => Some(&self.sha512[pcr]),
            _ => None,
        }
    }

    /// Returns a mutable digest slice for `(bank, pcr)`, or `None` if unsupported.
    pub fn value_mut(&mut self, bank: TpmiAlgHash, pcr: usize) -> Option<&mut [u8]> {
        if pcr >= TpmsPcrSelect::PLATFORM_PCRS {
            return None;
        }
        match bank {
            TpmiAlgHash::Sha1 => Some(&mut self.sha1[pcr]),
            TpmiAlgHash::Sha256 => Some(&mut self.sha256[pcr]),
            TpmiAlgHash::Sha384 => Some(&mut self.sha384[pcr]),
            TpmiAlgHash::Sha512 => Some(&mut self.sha512[pcr]),
            _ => None,
        }
    }
}

/// Saved values of state-saved PCRs 0–15 persisted across `TPM2_Shutdown(STATE)`
/// and `TPM2_Startup(STATE)` (TPM Resume).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcrSaveData {
    pub sha1: [[u8; 20]; STATE_SAVED_PCRS],
    pub sha256: [[u8; 32]; STATE_SAVED_PCRS],
    pub sha384: [[u8; 48]; STATE_SAVED_PCRS],
    pub sha512: [[u8; 64]; STATE_SAVED_PCRS],
}

impl Default for PcrSaveData {
    fn default() -> Self {
        Self {
            sha1: [[0u8; 20]; STATE_SAVED_PCRS],
            sha256: [[0u8; 32]; STATE_SAVED_PCRS],
            sha384: [[0u8; 48]; STATE_SAVED_PCRS],
            sha512: [[0u8; 64]; STATE_SAVED_PCRS],
        }
    }
}

/// Top-level TPM state passed to [`Engine::init`](crate::Engine::init).
///
/// Holds all non-stack memory used by `tpm2-engine` (there are no globals or
/// heap allocations).
pub struct State<P: Platform> {
    /// Non-volatile state retained across power cycles.
    pub nv: Nv<P>,
    /// Set when the TPM has entered failure mode.
    pub failure: Option<FailureData>,
    /// Startup locality of the current boot cycle, or `None` before `TPM2_Startup`.
    pub(crate) startup_locality: Option<Locality>,
    /// Non-deterministic TPM RNG (not the deterministic `TPM2_CreatePrimary`
    /// DRBG, which is created per command via [`Drbg::from_seed`](tpm2::crypto::Drbg::from_seed)).
    pub(crate) rng: <P::Crypto as Random>::Rng,
    /// Volatile PCR bank values.
    pub pcrs: PcrState,
}

impl<P: Platform> Default for State<P> {
    fn default() -> Self {
        Self {
            nv: Nv::default(),
            failure: None,
            startup_locality: None,
            rng: Default::default(),
            pcrs: PcrState::default(),
        }
    }
}

/// In-memory representation of non-volatile TPM state (Part 1, "NV Memory").
///
/// Platforms are free to serialize and store this state in any on-flash format.
pub struct Nv<P: Platform> {
    /// NV Index values.
    pub index: P::IndexData,
    /// Objects made persistent by `TPM2_EvictControl`.
    pub evict: P::EvictData,
    /// State saved on any `TPM2_Shutdown`.
    pub orderly: OrderlyData,
    /// State saved by `TPM2_Shutdown(STATE)` and cleared on TPM Reset or TPM Restart.
    pub clear: ClearData,
    /// State saved by `TPM2_Shutdown(STATE)` and cleared on TPM Reset.
    pub reset: ResetData,
    /// Immediately persisted data always present in the TPM.
    pub persistent: PersistentData,
}

impl<P: Platform> Default for Nv<P> {
    fn default() -> Self {
        Self {
            index: P::IndexData::default(),
            evict: P::EvictData::default(),
            orderly: OrderlyData::default(),
            clear: ClearData::default(),
            reset: ResetData::default(),
            persistent: PersistentData::default(),
        }
    }
}

/// Data saved on any `TPM2_Shutdown` and restored on any `TPM2_Startup`.
#[doc(alias("ORDERLY_DATA", "go"))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrderlyData {}

/// Data saved by `TPM2_Shutdown(STATE)` and cleared on TPM Reset or TPM Restart.
#[doc(alias("STATE_CLEAR_DATA", "gc"))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClearData {
    /// Saved values of state-saved PCRs 0–15.
    #[doc(alias = "pcrSave")]
    pub pcr_save: PcrSaveData,
}

/// Data saved by `TPM2_Shutdown(STATE)` and cleared on TPM Reset.
#[doc(alias("STATE_RESET_DATA", "gr"))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResetData {
    /// Incremented on TPM Restart or TPM Resume; reset to zero on TPM Reset.
    #[doc(alias = "restartCount")]
    pub restart_count: u32,
    /// Incremented on TPM Restart; reset to zero on TPM Reset.
    #[doc(alias = "clearCount")]
    pub clear_count: u32,
    /// Incremented whenever a non-TCB PCR is updated; reset to zero on TPM Reset.
    #[doc(alias = "pcrUpdateCounter")]
    pub pcr_update_counter: u32,
}

/// State recorded by `TPM2_Shutdown` for the next `TPM2_Startup`.
#[doc(alias = "orderlyState")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderlyState {
    /// Saved by `TPM2_Shutdown(TPM_SU_CLEAR)`.
    Clear,
    /// Saved by `TPM2_Shutdown(TPM_SU_STATE)`, preserving the boot cycle's startup
    /// locality so `TPM2_Startup(TPM_SU_STATE)` can verify it on TPM Resume.
    State { startup_locality: Locality },
}

/// Immediately saved persistent NV data.
#[doc(alias("PERSISTENT_DATA", "gp"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistentData {
    /// Pending orderly shutdown state, or `None` when not orderly.
    #[doc(alias("orderlyState", "SU_NONE_VALUE"))]
    pub orderly_state: Option<OrderlyState>,
    /// Counter incremented on every TPM Reset.
    #[doc(alias = "resetCount")]
    pub reset_count: u32,
    /// Lifetime counter incremented on every TPM Reset; overflow enters failure mode.
    #[doc(alias = "totalResetCount")]
    pub total_reset_count: u64,
    /// Allocated PCR banks and bitmasks.
    #[doc(alias = "pcrAllocated")]
    pub pcr_allocated: TpmlPcrSelection,
}

impl Default for PersistentData {
    fn default() -> Self {
        // Default PC Client allocation: SHA-256 bank with all 24 platform PCRs.
        let sha256_sel = TpmsPcrSelection {
            hash: TpmiAlgHash::Sha256,
            selection: TpmsPcrSelect::new(&[0xFF, 0xFF, 0xFF]).unwrap(),
        };
        Self {
            orderly_state: None,
            reset_count: 0,
            total_reset_count: 0,
            pcr_allocated: TpmlPcrSelection::new(&[sha256_sel]).unwrap(),
        }
    }
}

impl PersistentData {
    /// Returns whether `(bank, pcr)` is allocated in [`Self::pcr_allocated`].
    pub fn is_pcr_allocated(&self, bank: TpmiAlgHash, pcr: usize) -> bool {
        if pcr >= TpmsPcrSelect::PLATFORM_PCRS {
            return false;
        }
        let byte_idx = pcr / 8;
        let bit_mask = 1u8 << (pcr % 8);
        self.pcr_allocated.as_slice().iter().any(|sel| {
            sel.hash == bank
                && sel
                    .selection
                    .pcrs()
                    .get(byte_idx)
                    .is_some_and(|&b| (b & bit_mask) != 0)
        })
    }

    /// Filters a single [`TpmsPcrSelection`] against [`Self::pcr_allocated`],
    /// preserving its `hash` and `sizeof_select`.
    pub fn filter_pcr_selection(&self, sel: &TpmsPcrSelection) -> TpmsPcrSelection {
        let requested = sel.selection.pcrs();
        let mut bytes = [0u8; TpmsPcrSelect::MAX];
        if let Some(alloc) = self
            .pcr_allocated
            .as_slice()
            .iter()
            .find(|a| a.hash == sel.hash)
        {
            let alloc_bits = alloc.selection.pcrs();
            for (i, byte) in bytes.iter_mut().enumerate().take(requested.len()) {
                *byte = requested[i] & alloc_bits.get(i).copied().unwrap_or(0);
            }
        }
        TpmsPcrSelection {
            hash: sel.hash,
            selection: TpmsPcrSelect::new(&bytes[..requested.len()]).unwrap_or_default(),
        }
    }
}
