//! Handlers for `TPM2_PCR_Event` (`0x0000013C`), `TPM2_PCR_Read` (`0x0000017E`),
//! and `TPM2_PCR_Extend` (`0x00000182`).

use tpm2::commands::{PCREvent, PCRExtend, PCRRead, responses};
use tpm2::crypto::{CryptoError, HashContext, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Locality, Tpm2bDigest, TpmaLocality, TpmiAlgHash, TpmlDigest, TpmlDigestValues,
    TpmlElement, TpmlPcrSelection, TpmsPcrSelect, TpmsPcrSelection, TpmtHa,
};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{marshal_response, unmarshal_command, unmarshal_handles};
use crate::platform::Platform;
use crate::state::{PcrState, STATE_SAVED_PCRS};

/// Number of implemented PCRs (`IMPLEMENTATION_PCR`).
pub(crate) const IMPLEMENTATION_PCR: u32 = TpmsPcrSelect::PLATFORM_PCRS as u32;

/// Allowed localities for PCR Extend/Event operations (PC Client PTP §4.2).
///
/// Each entry corresponds to a PCR index `0..24`.
const PCR_EXTEND_LOCALITY: [TpmaLocality; TpmsPcrSelect::PLATFORM_PCRS] = [
    TpmaLocality(0x1F), // 0
    TpmaLocality(0x1F), // 1
    TpmaLocality(0x1F), // 2
    TpmaLocality(0x1F), // 3
    TpmaLocality(0x1F), // 4
    TpmaLocality(0x1F), // 5
    TpmaLocality(0x1F), // 6
    TpmaLocality(0x1F), // 7
    TpmaLocality(0x1F), // 8
    TpmaLocality(0x1F), // 9
    TpmaLocality(0x1F), // 10
    TpmaLocality(0x1F), // 11
    TpmaLocality(0x1F), // 12
    TpmaLocality(0x1F), // 13
    TpmaLocality(0x1F), // 14
    TpmaLocality(0x1F), // 15
    TpmaLocality(0x1F), // 16
    TpmaLocality(0x1C), // 17
    TpmaLocality(0x1C), // 18
    TpmaLocality(0x0C), // 19
    TpmaLocality(0x0E), // 20
    TpmaLocality(0x04), // 21
    TpmaLocality(0x04), // 22
    TpmaLocality(0x1F), // 23
];

/// Returns `true` if `pcr` belongs to the TCB group whose changes do not
/// increment `pcrUpdateCounter` (`PCRBelongsTCBGroup`, PCRs 20–22).
pub(crate) const fn pcr_belongs_tcb_group(pcr: u32) -> bool {
    pcr >= 20 && pcr <= 22
}

/// Returns `true` if `pcr` is state-saved on `TPM2_Shutdown(TPM_SU_STATE)`
/// (`PCRIsStateSaved`, PCRs 0–15). Modifying such a PCR clears `orderly_state`.
pub(crate) const fn pcr_is_state_saved(pcr: u32) -> bool {
    (pcr as usize) < STATE_SAVED_PCRS
}

const fn map_hash_err(err: CryptoError, pos: Position) -> TpmRc {
    match err {
        CryptoError::Unsupported => TpmRc::HASH.with(pos),
        CryptoError::Internal => TpmRc::FAILURE,
    }
}

/// Validates that `alg` is implemented by `P::Crypto`.
fn check_hash_supported<P: Platform>(alg: TpmiAlgHash, pos: Position) -> Result<(), TpmRc> {
    HashContext::<P::Crypto>::new(alg)
        .map(|_| ())
        .map_err(|e| map_hash_err(e, pos))
}

/// Validates a `TPMI_DH_PCR+` handle: either `TPM_RH_NULL` (`Ok(None)`) or an
/// implemented PCR index `0..IMPLEMENTATION_PCR` (`Ok(Some(idx))`).
fn check_pcr_handle_or_null(handle: Handle, pos: Position) -> Result<Option<u32>, TpmRc> {
    if handle == Handle::RH_NULL {
        return Ok(None);
    }
    if handle.0 < IMPLEMENTATION_PCR {
        return Ok(Some(handle.0));
    }
    Err(TpmRc::VALUE.with(pos))
}

/// Checks whether `locality` is permitted to extend `pcr` (`PCRIsExtendAllowed`).
const fn pcr_is_extend_allowed(pcr: u32, locality: Locality) -> bool {
    PCR_EXTEND_LOCALITY[pcr as usize].contains(locality)
}

impl<P: Platform> Engine<'_, P> {
    /// Increments `pcrUpdateCounter` unless `pcr` is in the TCB group (PCRs 20–22).
    ///
    /// Overflow enters failure mode (`FATAL_ERROR_COUNTER_OVERFLOW` in `tcgtpm`).
    pub(crate) fn pcr_changed(&mut self, pcr: u32) -> Result<(), TpmRc> {
        if !pcr_belongs_tcb_group(pcr) {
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

    /// Extends `data` into `(alg, pcr)` if that PCR is allocated in `alg`
    /// (`NewValue = H_alg(OldValue || data)`). Unallocated banks/PCRs are skipped.
    pub(crate) fn pcr_extend_bank(
        &mut self,
        pcr: u32,
        alg: TpmiAlgHash,
        data: &[u8],
    ) -> Result<(), TpmRc> {
        let idx = pcr as usize;
        if !self.state.nv.persistent.is_pcr_allocated(alg, idx) {
            return Ok(());
        }
        let size = alg.digest_size();
        let mut old = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        old[..size].copy_from_slice(self.state.pcrs.value(alg, idx).ok_or(TpmRc::FAILURE)?);

        let mut new_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let new_digest = hash::<P::Crypto>(alg, &[&old[..size], data], &mut new_buf)
            .map_err(|e| map_hash_err(e, Position::parameter(1)))?;
        self.state
            .pcrs
            .value_mut(alg, idx)
            .ok_or(TpmRc::FAILURE)?
            .copy_from_slice(new_digest.digest());
        self.pcr_changed(pcr)
    }
}

/// Handles `TPM2_PCR_Read` (Part 3, Section 22.4).
pub(crate) fn pcr_read<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PCRRead = unmarshal_command(&[], params)?;

    for in_sel in cmd.pcr_selection_in.as_slice() {
        check_hash_supported::<P>(in_sel.hash, Position::parameter(1))?;
    }

    let mut sel_out = [TpmsPcrSelection::DEFAULT; TpmlPcrSelection::CAP];
    let mut sel_count = 0usize;
    let mut digests_buf = [[0u8; TpmiAlgHash::MAX_DIGEST_BYTES]; TpmlDigest::CAP];
    let mut digest_lens = [0usize; TpmlDigest::CAP];
    let mut val_count = 0usize;
    let mut full = false;

    for in_sel in cmd.pcr_selection_in.as_slice() {
        let hash_alg = in_sel.hash;
        let filtered = engine.state.nv.persistent.filter_pcr_selection(in_sel);
        let sizeof_select = filtered.selection.pcrs().len();
        let mut out_bits = [0u8; TpmsPcrSelect::MAX];

        if !full {
            out_bits[..sizeof_select].copy_from_slice(filtered.selection.pcrs());
            for pcr in 0..IMPLEMENTATION_PCR as usize {
                let byte_idx = pcr / 8;
                let mask = 1u8 << (pcr % 8);
                if byte_idx >= sizeof_select || (out_bits[byte_idx] & mask) == 0 {
                    continue;
                }
                if val_count >= TpmlDigest::CAP {
                    // Clear remaining bits in this selection so `pcr_selection_out`
                    // matches `pcr_values` 1-to-1.
                    for rest in pcr..IMPLEMENTATION_PCR as usize {
                        if rest / 8 < sizeof_select {
                            out_bits[rest / 8] &= !(1u8 << (rest % 8));
                        }
                    }
                    full = true;
                    break;
                }
                let value = engine
                    .state
                    .pcrs
                    .value(hash_alg, pcr)
                    .ok_or(TpmRc::FAILURE)?;
                digests_buf[val_count][..value.len()].copy_from_slice(value);
                digest_lens[val_count] = value.len();
                val_count += 1;
            }
        }

        let selection = TpmsPcrSelect::new(&out_bits[..sizeof_select]).ok_or(TpmRc::FAILURE)?;
        sel_out[sel_count] = TpmsPcrSelection {
            hash: hash_alg,
            selection,
        };
        sel_count += 1;
    }

    let pcr_selection_out = TpmlPcrSelection::new(&sel_out[..sel_count]).ok_or(TpmRc::FAILURE)?;
    let mut pcr_values_arr = [Tpm2bDigest::DEFAULT; TpmlDigest::CAP];
    for i in 0..val_count {
        pcr_values_arr[i] =
            Tpm2bDigest::new(&digests_buf[i][..digest_lens[i]]).ok_or(TpmRc::FAILURE)?;
    }
    let pcr_values = TpmlDigest::new(&pcr_values_arr[..val_count]).ok_or(TpmRc::FAILURE)?;

    Ok(marshal_response(
        &responses::PCRRead {
            pcr_update_counter: engine.state.nv.reset.pcr_update_counter,
            pcr_selection_out,
            pcr_values,
        },
        rsp_body,
    ))
}

/// Handles `TPM2_PCR_Extend` (Part 3, Section 22.2).
pub(crate) fn pcr_extend<P: Platform>(
    engine: &mut Engine<'_, P>,
    locality: Locality,
    mut body: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = unmarshal_handles::<1>(&mut body)?;
    let pcr = check_pcr_handle_or_null(handles[0].handle(), Position::handle(1))?;
    let cmd: PCRExtend<'_> = unmarshal_command(&handles, body)?;

    // Part 3 §22.2: validate all hash algorithms even when `pcrHandle` is
    // `TPM_RH_NULL` (allows probing implemented hash algorithms) or when the
    // bank is not allocated.
    for digest_val in cmd.digests.as_slice() {
        check_hash_supported::<P>(digest_val.hash_alg(), Position::parameter(1))?;
    }

    let Some(pcr_idx) = pcr else {
        return Ok(0);
    };

    if !pcr_is_extend_allowed(pcr_idx, locality) {
        return Err(TpmRc::LOCALITY);
    }

    if pcr_is_state_saved(pcr_idx) {
        engine.state.nv.persistent.orderly_state = None;
    }

    for digest_val in cmd.digests.as_slice() {
        engine.pcr_extend_bank(pcr_idx, digest_val.hash_alg(), digest_val.digest())?;
    }

    Ok(0)
}

/// Handles `TPM2_PCR_Event` (Part 3, Section 22.3).
pub(crate) fn pcr_event<P: Platform>(
    engine: &mut Engine<'_, P>,
    locality: Locality,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = unmarshal_handles::<1>(&mut body)?;
    let pcr = check_pcr_handle_or_null(handles[0].handle(), Position::handle(1))?;
    let cmd: PCREvent<'_> = unmarshal_command(&handles, body)?;

    if let Some(pcr_idx) = pcr
        && !pcr_is_extend_allowed(pcr_idx, locality)
    {
        return Err(TpmRc::LOCALITY);
    }

    let event_data = cmd.event_data.as_slice();
    let mut hash_bufs = [[0u8; TpmiAlgHash::MAX_DIGEST_BYTES]; TpmlDigestValues::CAP];
    let mut algs = [TpmiAlgHash::Sha256; TpmlDigestValues::CAP];
    let mut count = 0usize;

    // Hash `event_data` with every implemented hash bank supported by `P::Crypto`
    // (aligning with `tcgtpm` `PCR_Event.c`, permitted by Part 3 §22.3). Compute
    // all digests before mutating `orderly_state` or PCRs; if an allocated bank
    // for `pcr` is unsupported by `P::Crypto`, enter failure mode.
    for &alg in PcrState::IMPLEMENTED_BANKS {
        match hash::<P::Crypto>(alg, &[event_data], &mut hash_bufs[count]) {
            Ok(_) => {
                algs[count] = alg;
                count += 1;
            }
            Err(CryptoError::Unsupported) => {
                if pcr.is_some_and(|idx| {
                    engine
                        .state
                        .nv
                        .persistent
                        .is_pcr_allocated(alg, idx as usize)
                }) {
                    return Err(TpmRc::FAILURE);
                }
            }
            Err(CryptoError::Internal) => return Err(TpmRc::FAILURE),
        }
    }

    if let Some(pcr_idx) = pcr {
        if pcr_is_state_saved(pcr_idx) {
            engine.state.nv.persistent.orderly_state = None;
        }
        for i in 0..count {
            let alg = algs[i];
            engine.pcr_extend_bank(pcr_idx, alg, &hash_bufs[i][..alg.digest_size()])?;
        }
    }

    let mut digests_arr = [TpmtHa::DEFAULT; TpmlDigestValues::CAP];
    for i in 0..count {
        let alg = algs[i];
        digests_arr[i] =
            TpmtHa::new(alg, &hash_bufs[i][..alg.digest_size()]).ok_or(TpmRc::FAILURE)?;
    }
    let digests = TpmlDigestValues::new(&digests_arr[..count]).ok_or(TpmRc::FAILURE)?;

    Ok(marshal_response(&responses::PCREvent { digests }, rsp_body))
}
