//! Platform-defined PCR configuration, storage, and internal helpers.

use tpm2::crypto::{CryptoError, HashContext};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Locality, TpmaLocality, TpmiAlgHash, TpmlPcrSelection, TpmsPcrSelect, TpmsPcrSelection,
};

pub use tpm2::platform::PcrState;

use crate::Engine;
use crate::platform::Platform;

/// The DRTM PCR (`DRTM_PCR` in `TpmProfile_Misc.h`). `TPM2_PCR_Allocate` requires that at least
/// one bank keeps it allocated.
pub(crate) const DRTM_PCR: usize = 17;

/// The H-CRTM PCR (`HCRTM_PCR` in `TpmProfile_Misc.h`). `TPM2_PCR_Allocate` requires that at
/// least one bank keeps it allocated.
pub(crate) const HCRTM_PCR: usize = 0;

/// Initial value assigned to a PCR on `TPM2_Startup` when it is not restored
/// by TPM Resume (`TPM2_Startup(TPM_SU_STATE)`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PcrInitValue {
    /// All bytes initialized to `0x00`.
    #[default]
    Zero,
    /// All bytes initialized to `0x00` except the last byte, which is set to
    /// the boot cycle's startup locality (`HCRTM_PCR`, PCR 0 in PC Client PTP).
    StartupLocality,
    /// All bytes initialized to `0xFF` (DRTM PCRs 17–22 in PC Client PTP).
    Ones,
}

/// Static attributes of a single PCR (PC Client PTP Table 14 — PCR Attributes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcrAttributes {
    /// Localities permitted to extend or event this PCR.
    pub extend_locality: TpmaLocality,
    /// Localities permitted to reset this PCR via `TPM2_PCR_Reset`.
    pub reset_locality: TpmaLocality,
    /// Initial value on `TPM2_Startup` (when not restored by TPM Resume).
    pub init_value: PcrInitValue,
    /// Whether this PCR is saved by `TPM2_Shutdown(STATE)` and restored by
    /// `TPM2_Startup(STATE)` (TPM Resume).
    #[doc(alias = "TPM_PT_PCR_SAVE")]
    pub save_state: bool,
    /// Whether updates to this PCR do **not** increment `pcrUpdateCounter`
    /// (TCB group).
    #[doc(alias = "TPM_PT_PCR_NO_INCREMENT")]
    pub no_increment: bool,
}

const LOC_NONE: TpmaLocality = TpmaLocality(0x00);
const LOC_ALL: TpmaLocality = TpmaLocality(0x1F); // Localities 0–4

/// Standard 24-PCR attribute table from PC Client PTP Specification,
/// Table 14 — PCR Attributes.
pub const PC_CLIENT_PCR_ATTRIBUTES: [PcrAttributes; TpmsPcrSelect::PLATFORM_PCRS] = {
    let static_pcr = PcrAttributes {
        extend_locality: LOC_ALL,
        reset_locality: LOC_NONE,
        init_value: PcrInitValue::Zero,
        save_state: true,
        no_increment: false,
    };
    let mut table = [static_pcr; TpmsPcrSelect::PLATFORM_PCRS];

    // PCR 0: HCRTM / startup locality indicator.
    table[0].init_value = PcrInitValue::StartupLocality;

    // PCR 16: Debug.
    table[16] = PcrAttributes {
        extend_locality: LOC_ALL,
        reset_locality: LOC_ALL,
        init_value: PcrInitValue::Zero,
        save_state: false,
        no_increment: false,
    };

    // PCR 17–18: DRTM (extend localities 2–4, reset locality 4).
    let drtm_17_18 = PcrAttributes {
        extend_locality: TpmaLocality(0x1C),
        reset_locality: TpmaLocality(0x10),
        init_value: PcrInitValue::Ones,
        save_state: false,
        no_increment: false,
    };
    table[17] = drtm_17_18;
    table[18] = drtm_17_18;

    // PCR 19: DRTM (extend localities 2–3, reset locality 4).
    table[19] = PcrAttributes {
        extend_locality: TpmaLocality(0x0C),
        reset_locality: TpmaLocality(0x10),
        init_value: PcrInitValue::Ones,
        save_state: false,
        no_increment: false,
    };

    // PCR 20: DRTM / OS (TCB group; extend localities 1–3, reset localities 2, 4).
    table[20] = PcrAttributes {
        extend_locality: TpmaLocality(0x0E),
        reset_locality: TpmaLocality(0x14),
        init_value: PcrInitValue::Ones,
        save_state: false,
        no_increment: true,
    };

    // PCR 21–22: DRTM / OS (TCB group; extend locality 2, reset localities 2, 4).
    let drtm_21_22 = PcrAttributes {
        extend_locality: TpmaLocality(0x04),
        reset_locality: TpmaLocality(0x14),
        init_value: PcrInitValue::Ones,
        save_state: false,
        no_increment: true,
    };
    table[21] = drtm_21_22;
    table[22] = drtm_21_22;

    // PCR 23: Application support.
    table[23] = PcrAttributes {
        extend_locality: LOC_ALL,
        reset_locality: LOC_ALL,
        init_value: PcrInitValue::Zero,
        save_state: false,
        no_increment: false,
    };

    table
};

/// Platform-defined PCR bank storage and configuration.
///
/// Dictates the number of PCRs, their static [`PcrAttributes`], which hash
/// banks are enabled, and the fixed-size backing storage for both volatile PCR
/// values and state-saved PCR snapshots (`TPM2_Shutdown(STATE)` /
/// `TPM2_Startup(STATE)`).
pub trait PcrBanks: Default {
    /// Storage for state-saved PCR values persisted in
    /// [`ClearState::pcr_save`](crate::state::ClearState::pcr_save).
    type Saved: Default;

    /// Static attributes for each implemented PCR, indexed by PCR number
    /// (`0..Self::ATTRIBUTES.len()`).
    ///
    /// Length must be at most [`TpmsPcrSelect::MAX_PCRS`] (32).
    const ATTRIBUTES: &'static [PcrAttributes];

    /// Hash algorithms that have an enabled PCR bank on this platform, in
    /// ascending algorithm-ID order.
    ///
    /// A platform's [`Crypto`](tpm2::crypto::Crypto) backend may support
    /// additional hash algorithms that do not have a PCR bank.
    const BANKS: &'static [TpmiAlgHash];

    /// Returns the volatile digest slice for `(bank, pcr)`, or `None` if `bank`
    /// is not enabled or `pcr` is out of range.
    fn value(&self, bank: TpmiAlgHash, pcr: usize) -> Option<&[u8]>;

    /// Returns a mutable volatile digest slice for `(bank, pcr)`, or `None` if
    /// `bank` is not enabled or `pcr` is out of range.
    fn value_mut(&mut self, bank: TpmiAlgHash, pcr: usize) -> Option<&mut [u8]>;

    /// Copies all `save_state` PCRs from `self` into `saved`
    /// (`TPM2_Shutdown(TPM_SU_STATE)`).
    fn save_state(&self, saved: &mut Self::Saved);

    /// Restores all `save_state` PCRs from `saved` into `self`
    /// (`TPM2_Startup(TPM_SU_STATE)`).
    fn restore_state(&mut self, saved: &Self::Saved);

    /// Returns the default PCR allocation selection for this platform's banks
    /// and PCR count. By default, every PCR in `0..Self::ATTRIBUTES.len()` is
    /// allocated in every bank in `Self::BANKS`.
    fn default_allocation() -> TpmlPcrSelection {
        let mut selection = TpmlPcrSelection::default();
        let num_pcrs = Self::ATTRIBUTES.len();
        let sizeof_select = num_pcrs.div_ceil(8).clamp(3, TpmsPcrSelect::MAX);
        let mut bits = [0u8; TpmsPcrSelect::MAX];
        for pcr in 0..num_pcrs {
            bits[pcr / 8] |= 1u8 << (pcr % 8);
        }
        for &bank in Self::BANKS {
            if let Ok(sel) = TpmsPcrSelection::new(bank, &bits[..sizeof_select]) {
                let _ = selection.add(&sel);
            }
        }
        selection
    }
}

/// Empty PCR configuration with 0 PCRs and 0 banks, useful for minimal
/// platforms and test fixtures that do not exercise PCRs.
impl PcrBanks for () {
    type Saved = ();
    const ATTRIBUTES: &'static [PcrAttributes] = &[];
    const BANKS: &'static [TpmiAlgHash] = &[];

    fn value(&self, _bank: TpmiAlgHash, _pcr: usize) -> Option<&[u8]> {
        None
    }

    fn value_mut(&mut self, _bank: TpmiAlgHash, _pcr: usize) -> Option<&mut [u8]> {
        None
    }

    fn save_state(&self, _saved: &mut ()) {}
    fn restore_state(&mut self, _saved: &()) {}
}

/// Standard PC Client PCR configuration with 24 PCRs ([`PC_CLIENT_PCR_ATTRIBUTES`])
/// and a single SHA-256 bank.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcClientSha256Pcrs {
    /// Volatile SHA-256 digests for PCRs 0–23.
    pub sha256: [[u8; 32]; TpmsPcrSelect::PLATFORM_PCRS],
}

impl Default for PcClientSha256Pcrs {
    fn default() -> Self {
        let mut pcrs = Self {
            sha256: [[0u8; 32]; TpmsPcrSelect::PLATFORM_PCRS],
        };
        reset_values(&mut pcrs, Locality::ZERO);
        pcrs
    }
}

impl PcrBanks for PcClientSha256Pcrs {
    /// Saved SHA-256 digests for state-saved PCRs 0–15.
    type Saved = [[u8; 32]; 16];

    const ATTRIBUTES: &'static [PcrAttributes] = &PC_CLIENT_PCR_ATTRIBUTES;
    const BANKS: &'static [TpmiAlgHash] = &[TpmiAlgHash::Sha256];

    fn value(&self, bank: TpmiAlgHash, pcr: usize) -> Option<&[u8]> {
        match bank {
            TpmiAlgHash::Sha256 => self.sha256.get(pcr).map(|d| d.as_slice()),
            _ => None,
        }
    }

    fn value_mut(&mut self, bank: TpmiAlgHash, pcr: usize) -> Option<&mut [u8]> {
        match bank {
            TpmiAlgHash::Sha256 => self.sha256.get_mut(pcr).map(|d| d.as_mut_slice()),
            _ => None,
        }
    }

    fn save_state(&self, saved: &mut Self::Saved) {
        saved.copy_from_slice(&self.sha256[..16]);
    }

    fn restore_state(&mut self, saved: &Self::Saved) {
        self.sha256[..16].copy_from_slice(saved);
    }
}

/// Saved state-saved PCRs (PCRs 0–15) for [`PcrState`].
#[derive(Clone, Copy, Debug)]
pub struct PcrStateSaved {
    banks: [[[u8; TpmiAlgHash::MAX_DIGEST_BYTES]; 16]; PcrState::IMPLEMENTED_BANKS.len()],
}

impl Default for PcrStateSaved {
    fn default() -> Self {
        Self {
            banks: [[[0u8; TpmiAlgHash::MAX_DIGEST_BYTES]; 16]; PcrState::IMPLEMENTED_BANKS.len()],
        }
    }
}

impl PcrBanks for PcrState {
    type Saved = PcrStateSaved;

    const ATTRIBUTES: &'static [PcrAttributes] = &PC_CLIENT_PCR_ATTRIBUTES;
    const BANKS: &'static [TpmiAlgHash] = PcrState::IMPLEMENTED_BANKS;

    fn value(&self, bank: TpmiAlgHash, pcr: usize) -> Option<&[u8]> {
        PcrState::value(self, bank, pcr)
    }

    fn value_mut(&mut self, bank: TpmiAlgHash, pcr: usize) -> Option<&mut [u8]> {
        PcrState::value_mut(self, bank, pcr)
    }

    fn save_state(&self, saved: &mut Self::Saved) {
        for (bank_idx, &alg) in Self::BANKS.iter().enumerate() {
            let size = alg.digest_size();
            for (pcr, slot) in saved.banks[bank_idx].iter_mut().enumerate() {
                if let Some(src) = PcrState::value(self, alg, pcr) {
                    slot[..size].copy_from_slice(&src[..size]);
                }
            }
        }
    }

    fn restore_state(&mut self, saved: &Self::Saved) {
        for (bank_idx, &alg) in Self::BANKS.iter().enumerate() {
            let size = alg.digest_size();
            for (pcr, slot) in saved.banks[bank_idx].iter().enumerate() {
                if let Some(dst) = PcrState::value_mut(self, alg, pcr) {
                    dst[..size].copy_from_slice(&slot[..size]);
                }
            }
        }
    }

    fn default_allocation() -> TpmlPcrSelection {
        PcrState::default().pcr_allocation
    }
}

/// Returns `true` if PCR `pcr` of bank `alg` is allocated in `allocation`.
pub(crate) fn pcr_is_allocated(
    allocation: &TpmlPcrSelection,
    alg: TpmiAlgHash,
    pcr: usize,
) -> bool {
    let byte_idx = pcr / 8;
    let bit_mask = 1u8 << (pcr % 8);
    for sel in allocation.pcr_selections() {
        if sel.hash() == alg {
            let select = sel.pcr_select();
            return byte_idx < select.len() && (select[byte_idx] & bit_mask) != 0;
        }
    }
    false
}

/// Filters `requested` against `allocation`, preserving `requested`'s `hash` and `sizeof_select`.
pub(crate) fn pcr_filter_selection(
    allocation: &TpmlPcrSelection,
    requested: &TpmsPcrSelection,
) -> TpmsPcrSelection {
    let req_bytes = requested.pcr_select();
    let mut out_bytes = [0u8; TpmsPcrSelect::MAX];
    for sel in allocation.pcr_selections() {
        if sel.hash() == requested.hash() {
            let alloc_bytes = sel.pcr_select();
            let len = core::cmp::min(req_bytes.len(), alloc_bytes.len());
            for i in 0..len {
                out_bytes[i] = req_bytes[i] & alloc_bytes[i];
            }
            break;
        }
    }
    TpmsPcrSelection::new(requested.hash(), &out_bytes[..req_bytes.len()]).unwrap()
}

/// Returns `true` if `pcr` belongs to the PCR authorization-value group
/// (`PCRBelongsAuthGroup`: PCRs 20-22 share `gc.pcrAuthValues.auth[0]`).
pub(crate) fn pcr_belongs_auth_group(pcr: u32) -> bool {
    (20..=22).contains(&pcr)
}

/// Returns `true` if `pcr` belongs to the PCR policy group (`PCRBelongsPolicyGroup`: PCRs 20-22
/// share `gp.pcrPolicies`).
pub(crate) fn pcr_belongs_policy_group(pcr: u32) -> bool {
    (20..=22).contains(&pcr)
}

/// Returns `true` if `pcr` is state-saved on `TPM2_Shutdown(TPM_SU_STATE)` (`PCRIsStateSaved`).
pub(crate) fn pcr_is_state_saved<B: PcrBanks>(pcr: usize) -> bool {
    B::ATTRIBUTES.get(pcr).is_some_and(|a| a.save_state)
}

/// Returns the size of the PCR storage for `B`: every implemented PCR in every enabled bank.
pub(crate) fn pcr_storage_size<B: PcrBanks>() -> u32 {
    let per_pcr: usize = B::BANKS.iter().map(|alg| alg.digest_size()).sum();
    (per_pcr * B::ATTRIBUTES.len()) as u32
}

/// Resets all PCR values across all enabled banks to their configured
/// [`PcrAttributes::init_value`] for `startup_locality`.
pub(crate) fn reset_values<B: PcrBanks>(pcrs: &mut B, startup_locality: Locality) {
    let loc = startup_locality.id();
    for &bank in B::BANKS {
        for (pcr, attrs) in B::ATTRIBUTES.iter().enumerate() {
            if let Some(slot) = pcrs.value_mut(bank, pcr) {
                match attrs.init_value {
                    PcrInitValue::Zero => slot.fill(0x00),
                    PcrInitValue::StartupLocality => {
                        slot.fill(0x00);
                        if let Some(last) = slot.last_mut() {
                            *last = loc;
                        }
                    }
                    PcrInitValue::Ones => slot.fill(0xFF),
                }
            }
        }
    }
}

pub(crate) const fn map_hash_err(err: CryptoError, pos: Position) -> TpmRc {
    match err {
        CryptoError::Unsupported => TpmRc::HASH.with(pos),
        CryptoError::Internal => TpmRc::FAILURE,
    }
}

/// Validates that `alg` is implemented by `P::Crypto`.
pub(crate) fn check_hash_supported<P: Platform>(
    alg: TpmiAlgHash,
    pos: Position,
) -> Result<(), TpmRc> {
    HashContext::<P::Crypto>::new(alg)
        .map(|_| ())
        .map_err(|e| map_hash_err(e, pos))
}

impl<P: Platform> Engine<'_, P> {
    /// Increments `pcrUpdateCounter` unless `pcr` has
    /// [`PcrAttributes::no_increment`] set.
    ///
    /// Overflow enters failure mode (`FATAL_ERROR_COUNTER_OVERFLOW` in `tcgtpm`).
    pub(crate) fn pcr_changed(&mut self, pcr: usize) -> Result<(), TpmRc> {
        if !P::PcrBanks::ATTRIBUTES[pcr].no_increment {
            self.state.nv.reset.pcr_update_counter = self
                .state
                .nv
                .reset
                .pcr_update_counter
                .checked_add(1)
                .ok_or(TpmRc::FAILURE)?;
        }
        Ok(())
    }

    /// Checks that the current locality may extend `pcr` (`PCRIsExtendAllowed`).
    pub(crate) fn pcr_is_extend_allowed(&self, pcr: usize) -> bool {
        let Some(attrs) = P::PcrBanks::ATTRIBUTES.get(pcr) else {
            return false;
        };
        let Some(loc) = Locality::from_id(self.state.locality) else {
            return false;
        };
        attrs.extend_locality.contains(loc)
    }

    /// Checks that the current locality may reset `pcr` via `TPM2_PCR_Reset` (`PCRIsResetAllowed`).
    ///
    /// Because this TPM implements DRTM, `TPM2_PCR_Reset` is never allowed from locality 4.
    pub(crate) fn pcr_is_reset_allowed(&self, pcr: usize) -> bool {
        if self.state.locality == 4 {
            return false;
        }
        let Some(attrs) = P::PcrBanks::ATTRIBUTES.get(pcr) else {
            return false;
        };
        let Some(loc) = Locality::from_id(self.state.locality) else {
            return false;
        };
        attrs.reset_locality.contains(loc)
    }

    /// Extends `data` into `(alg, pcr)` if that bank/PCR is allocated
    /// (`NewValue = H_alg(OldValue || data)`). Unallocated banks are skipped.
    pub(crate) fn pcr_extend_bank(
        &mut self,
        pcr: usize,
        alg: TpmiAlgHash,
        data: &[u8],
    ) -> Result<(), TpmRc> {
        if !pcr_is_allocated(&self.state.pcr_allocation, alg, pcr) {
            return Ok(());
        }
        let Some(current) = self.state.pcrs.value(alg, pcr) else {
            return Ok(());
        };
        let size = alg.digest_size();
        if current.len() != size {
            return Err(TpmRc::FAILURE);
        }
        let mut old = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        old[..size].copy_from_slice(current);

        let (new_hash, _) = self.compute_hash(alg, &[&old[..size], data])?;
        self.state
            .pcrs
            .value_mut(alg, pcr)
            .ok_or(TpmRc::FAILURE)?
            .copy_from_slice(&new_hash[..size]);
        self.pcr_changed(pcr)
    }
}
