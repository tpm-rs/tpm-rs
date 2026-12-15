use crate::Platform;
use crate::handle_checks::{Tpmi, check};
use crate::pcr::{
    DRTM_PCR, HCRTM_PCR, PcrState, check_hash_supported, pcr_belongs_auth_group,
    pcr_belongs_policy_group, pcr_count, pcr_filter_selection, pcr_is_allocated,
    pcr_is_state_saved, pcr_storage_size,
};
use crate::{Engine, req_resp::RequestThenResponse};
#[allow(unused_imports)]
use tpm2::TpmCc;
use tpm2::commands::responses;
use tpm2::commands::{
    PCRAllocate, PCREvent, PCRExtend, PCRRead, PCRReset, PCRSetAuthPolicy, PCRSetAuthValue,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Tpm2bDigest, TpmiAlgHash, TpmlDigest, TpmlDigestValues, TpmlPcrSelection,
    TpmsPcrSelection, TpmtHa,
};

/// Handles the [TpmCc::PCRRead] (`0x17e`) command.
///
/// # Description
/// This command reads the current value of the selected PCR banks and indices.
///
/// As in the C reference (`PCRRead`), the selections are processed in the order given by the
/// caller, every selection is filtered against the active PCR allocation (`FilterPcr`), and at
/// most `TPML_DIGEST` capacity (8) values are returned; bits of PCRs that are not returned are
/// cleared in `pcrSelectionOut`.
///
/// # Spec Citation
/// TCG TPM 2.0 Library Specification, Part 3: Commands, Section 22.4 (TPM2_PCR_Read).
pub(crate) fn pcr_read<P: Platform>(
    engine: &mut Engine<'_, P>,
    request_response: RequestThenResponse<'_, '_>,
) -> Result<(), TpmRc> {
    let mut request = request_response;

    let handles = request.try_unmarshal_handles::<PCRRead>()?;
    let (session_responses, num_sessions) = engine.parse_and_validate_sessions(&mut request)?;
    let cmd = request.try_unmarshal_command::<PCRRead>(handles)?;

    if request.remaining_bytes() != 0 {
        return Err(TpmRc::SIZE.to_rc());
    }

    let num_pcrs = pcr_count(&engine.state.pcrs);
    let mut pcr_selection_out = TpmlPcrSelection::default();
    let mut pcr_values = TpmlDigest::default();
    let mut full = false;

    for in_sel in cmd.pcr_selection_in.pcr_selections() {
        let hash_alg = in_sel.hash();
        let filtered = pcr_filter_selection(&engine.state.pcr_allocation, in_sel);
        let sizeof_select = filtered.sizeof_select() as usize;
        let mut out_bits = [0u8; tpm2::TPM2_PCR_SELECT_MAX as usize];
        if !full {
            out_bits[..sizeof_select].copy_from_slice(filtered.pcr_select());
            for pcr in 0..num_pcrs {
                let byte_idx = pcr / 8;
                let mask = 1u8 << (pcr % 8);
                if byte_idx >= sizeof_select || out_bits[byte_idx] & mask == 0 {
                    continue;
                }
                let Some(value) = engine.state.pcrs.read(hash_alg, pcr) else {
                    out_bits[byte_idx] &= !mask;
                    continue;
                };
                if value.hash_alg() != hash_alg {
                    return Err(TpmRc::FAILURE);
                }
                if pcr_values.count() >= tpm2::TPML_DIGEST_MAX_DIGESTS {
                    // The output list is full: clear the rest of this selection (and, below,
                    // every following selection) so `pcrSelectionOut` matches the values.
                    for rest in pcr..num_pcrs {
                        if rest / 8 < sizeof_select {
                            out_bits[rest / 8] &= !(1u8 << (rest % 8));
                        }
                    }
                    full = true;
                    break;
                }
                let digest = Tpm2bDigest::from_bytes(value.digest()).map_err(|_| TpmRc::FAILURE)?;
                pcr_values.add(&digest)?;
            }
        }

        let out_sel = TpmsPcrSelection::new(hash_alg, &out_bits[..sizeof_select])
            .map_err(|_| TpmRc::FAILURE)?;
        pcr_selection_out.add(&out_sel)?;
    }

    let rsp = responses::PCRRead {
        pcr_update_counter: engine.state.nv.reset.pcr_update_counter,
        pcr_selection_out,
        pcr_values,
    };

    let response = request.into_response();
    engine.write_response_message(response, &rsp, &session_responses[..num_sessions])?;
    Ok(())
}

/// Handles the [TpmCc::PCRExtend] (`0x182`) command.
///
/// # Description
/// This command extends a PCR bank value with an input digest: `NewValue = Hash(OldValue || InputDigest)`.
/// Banks in which the PCR is not allocated are skipped (`PCRExtend`), and extending a PCR with
/// `no_increment` set (TCB group, PCRs 20-22) does not increment the PCR update counter.
///
/// # Spec Citation
/// TCG TPM 2.0 Library Specification, Part 3: Commands, Section 22.2 (TPM2_PCR_Extend).
pub(crate) fn pcr_extend<P: Platform>(
    engine: &mut Engine<'_, P>,
    request_response: RequestThenResponse<'_, '_>,
) -> Result<(), TpmRc> {
    let mut request = request_response;

    let handles = request.try_unmarshal_handles::<PCRExtend>()?;
    let [pcr] = handles;
    check(pcr, Tpmi::DhPcrOrNull, Position::handle(1))?;
    let pcr_handle = pcr.0;
    let (session_responses, num_sessions) = engine.parse_and_validate_sessions(&mut request)?;

    let cmd = request.try_unmarshal_command::<PCRExtend>(handles)?;

    if request.remaining_bytes() != 0 {
        return Err(TpmRc::SIZE.to_rc());
    }

    // Part 3 §22.2: validate all hash algorithms even when `pcrHandle` is
    // `TPM_RH_NULL` (allows probing implemented hash algorithms) or when the
    // bank is not enabled.
    for digest_val in cmd.digests.digests() {
        check_hash_supported::<P>(digest_val.hash_alg(), Position::parameter(1))?;
    }

    if pcr_handle == Handle::RH_NULL.0 {
        let response = request.into_response();
        engine.write_response_none(response, &session_responses[..num_sessions])?;
        return Ok(());
    }

    let pcr_idx = pcr_handle as usize;
    if engine.state.pcrs.attributes(pcr_idx).is_none() {
        return Err(TpmRc::VALUE.with(Position::handle(1)));
    }

    if !engine.pcr_is_extend_allowed(pcr_idx) {
        return Err(TpmRc::LOCALITY);
    }

    if pcr_is_state_saved(&engine.state.pcrs, pcr_idx) {
        engine.nv_clear_orderly()?;
    }

    for digest_val in cmd.digests.digests() {
        let alg = digest_val.hash_alg();
        engine.pcr_extend_bank(pcr_idx, alg, digest_val.digest())?;
    }

    let response = request.into_response();
    engine.write_response_none(response, &session_responses[..num_sessions])?;
    Ok(())
}

/// Handles the [TpmCc::PCREvent] (`0x13c`) command.
///
/// # Description
/// This command hashes an input event data buffer with every enabled PCR bank on the platform,
/// returns all digests, and extends each digest into the corresponding bank of the selected
/// PCR if it is allocated there (`TPM2_PCR_Event` in the C reference).
///
/// # Spec Citation
/// TCG TPM 2.0 Library Specification, Part 3: Commands, Section 22.3 (TPM2_PCR_Event).
pub(crate) fn pcr_event<P: Platform>(
    engine: &mut Engine<'_, P>,
    request_response: RequestThenResponse<'_, '_>,
) -> Result<(), TpmRc> {
    let mut request = request_response;

    let handles = request.try_unmarshal_handles::<PCREvent>()?;
    let [pcr] = handles;
    check(pcr, Tpmi::DhPcrOrNull, Position::handle(1))?;
    let pcr_handle = pcr.0;

    let (session_responses, num_sessions) = engine.parse_and_validate_sessions(&mut request)?;
    let cmd = request.try_unmarshal_command::<PCREvent>(handles)?;

    if request.remaining_bytes() != 0 {
        return Err(TpmRc::SIZE.to_rc());
    }

    let extend = pcr_handle != Handle::RH_NULL.0;
    let pcr_idx = pcr_handle as usize;
    if extend {
        if engine.state.pcrs.attributes(pcr_idx).is_none() {
            return Err(TpmRc::VALUE.with(Position::handle(1)));
        }
        if !engine.pcr_is_extend_allowed(pcr_idx) {
            return Err(TpmRc::LOCALITY);
        }
    }

    let event_data_buf = cmd.event_data.get_buffer();
    let num_pcrs = pcr_count(&engine.state.pcrs);

    let mut hashes = [[0u8; TpmiAlgHash::MAX_DIGEST_BYTES]; TpmlDigestValues::CAP];
    let mut algs = [TpmiAlgHash::DEFAULT_HASH; TpmlDigestValues::CAP];
    let mut count = 0;

    // Hash `event_data` with every enabled PCR bank before mutating
    // `orderly_state` or PCRs; if an enabled bank's hash is unsupported by
    // `P::Crypto`, enter failure mode.
    for &alg in TpmiAlgHash::ALL {
        let present = if extend {
            engine.state.pcrs.read(alg, pcr_idx).is_some()
        } else {
            (0..num_pcrs).any(|i| engine.state.pcrs.read(alg, i).is_some())
        };
        if !present {
            continue;
        }
        let (digest, _) = engine
            .compute_hash(alg, &[event_data_buf])
            .map_err(|_| TpmRc::FAILURE)?;
        hashes[count][..alg.digest_size()].copy_from_slice(&digest[..alg.digest_size()]);
        algs[count] = alg;
        count += 1;
    }

    if extend {
        if pcr_is_state_saved(&engine.state.pcrs, pcr_idx) {
            engine.nv_clear_orderly()?;
        }
        for i in 0..count {
            let alg = algs[i];
            engine.pcr_extend_bank(pcr_idx, alg, &hashes[i][..alg.digest_size()])?;
        }
    }

    let mut digests = TpmlDigestValues::default();
    for (alg, hash) in algs.iter().zip(hashes.iter()).take(count) {
        let ha = TpmtHa::new(*alg, &hash[..alg.digest_size()]).ok_or(TpmRc::FAILURE)?;
        digests.add(&ha)?;
    }

    let rsp = responses::PCREvent { digests };

    let response = request.into_response();
    engine.write_response_message(response, &rsp, &session_responses[..num_sessions])?;
    Ok(())
}

/// Handles the [TpmCc::PCRReset] (`0x13d`) command.
///
/// # Description
/// This command resets a resettable PCR index to zero in every allocated bank.
///
/// # Spec Citation
/// TCG TPM 2.0 Library Specification, Part 3: Commands, Section 22.8 (TPM2_PCR_Reset).
pub(crate) fn pcr_reset<P: Platform>(
    engine: &mut Engine<'_, P>,
    request_response: RequestThenResponse<'_, '_>,
) -> Result<(), TpmRc> {
    let mut request = request_response;

    let handles = request.try_unmarshal_handles::<PCRReset>()?;
    let [pcr] = handles;
    check(pcr, Tpmi::DhPcr, Position::handle(1))?;
    let pcr_handle = pcr.0;

    let (session_responses, num_sessions) = engine.parse_and_validate_sessions(&mut request)?;
    let _cmd = request.try_unmarshal_command::<PCRReset>(handles)?;

    if request.remaining_bytes() != 0 {
        return Err(TpmRc::SIZE.to_rc());
    }

    let pcr_idx = pcr_handle as usize;
    if engine.state.pcrs.attributes(pcr_idx).is_none() {
        return Err(TpmRc::VALUE.with(Position::handle(1)));
    }

    if !engine.pcr_is_reset_allowed(pcr_idx) {
        return Err(TpmRc::LOCALITY);
    }

    if pcr_is_state_saved(&engine.state.pcrs, pcr_idx) {
        engine.nv_clear_orderly()?;
    }

    // `PCRSetValue(pcrHandle, 0)`: zero the PCR in every bank in which it is allocated.
    let zero_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    for &alg in TpmiAlgHash::ALL {
        if pcr_is_allocated(&engine.state.pcr_allocation, alg, pcr_idx)
            && engine.state.pcrs.read(alg, pcr_idx).is_some()
            && let Some(zero) = TpmtHa::new(alg, &zero_buf[..alg.digest_size()])
        {
            engine.state.pcrs.write(pcr_idx, zero);
        }
    }

    engine.pcr_changed(pcr_idx)?;

    let response = request.into_response();
    engine.write_response_none(response, &session_responses[..num_sessions])?;
    Ok(())
}

/// Handles the [TpmCc::PCRAllocate] (`0x12B`) command.
///
/// # Description
/// This command is used to set the desired PCR allocation of PCR banks across supported hash algorithms.
///
/// # Spec Citation
/// TCG TPM 2.0 Library Specification, Part 3: Commands, Section 22.5 (TPM2_PCR_Allocate).
pub(crate) fn pcr_allocate<P: Platform>(
    engine: &mut Engine<'_, P>,
    mut request: RequestThenResponse<'_, '_>,
) -> Result<(), TpmRc> {
    let handles = request.try_unmarshal_handles::<PCRAllocate>()?;
    let [auth] = handles;
    check(auth, Tpmi::RhPlatform, Position::handle(1))?;
    let auth_handle = auth.0;

    let (session_responses, num_sessions) = engine.parse_and_validate_sessions(&mut request)?;
    let provided_auth = engine.state.parsed_auths[..engine.state.parsed_auths_len]
        .first()
        .cloned();

    engine.validate_platform_auth(auth_handle, provided_auth)?;

    let cmd = request.try_unmarshal_command::<PCRAllocate>(handles)?;

    if request.remaining_bytes() != 0 {
        return Err(TpmRc::SIZE.to_rc());
    }

    engine.return_if_nv_is_not_available()?;

    let mut selections = [TpmsPcrSelection::default(); tpm2::TPM2_NUM_PCR_BANKS as usize];
    let count = engine.state.pcr_allocation.count();
    for (i, sel) in engine.state.pcr_allocation.pcr_selections().enumerate() {
        selections[i] = *sel;
    }

    // Every enabled bank is part of the allocation (possibly empty), so every requested
    // bank replaces an existing entry; anything else is an internal inconsistency.
    for in_sel in cmd.pcr_allocation.pcr_selections() {
        let idx = selections[..count]
            .iter()
            .position(|s| s.hash() == in_sel.hash())
            .ok_or(TpmRc::FAILURE)?;
        selections[idx] = *in_sel;
    }

    let is_selected = |sel: &TpmsPcrSelection, pcr: usize| {
        sel.pcr_select()
            .get(pcr / 8)
            .is_some_and(|b| b & (1 << (pcr % 8)) != 0)
    };
    let mut size_needed = 0u32;
    let mut has_hcrtm = false;
    let mut has_drtm = false;
    for sel in &selections[..count] {
        has_drtm |= is_selected(sel, DRTM_PCR);
        has_hcrtm |= is_selected(sel, HCRTM_PCR);
        let bits: u32 = sel.pcr_select().iter().map(|b| b.count_ones()).sum();
        size_needed += bits * sel.hash().digest_size() as u32;
    }
    if !has_hcrtm || !has_drtm {
        return Err(TpmRc::PCR);
    }

    let new_allocation =
        TpmlPcrSelection::from_slice(&selections[..count]).ok_or(TpmRc::FAILURE)?;
    crate::storage::nv::NvPcrAllocationRecord {
        allocation: new_allocation,
    }
    .write(&mut engine.state.nv.index)?;
    engine.state.pcr_reconfig = true;

    let resp = responses::PCRAllocate {
        allocation_success: true,
        max_pcr: pcr_count(&engine.state.pcrs) as u32,
        size_needed,
        size_available: pcr_storage_size(&engine.state.pcrs),
    };

    let response = request.into_response();
    engine.write_response_message(response, &resp, &session_responses[..num_sessions])?;
    Ok(())
}

/// Handles the [TpmCc::PCRSetAuthValue] (`0x183`) command.
///
/// # Spec Citation
/// TCG TPM 2.0 Library Specification, Part 3: Commands, Section 22.7 (TPM2_PCR_SetAuthValue).
pub(crate) fn pcr_set_auth_value<P: Platform>(
    engine: &mut Engine<'_, P>,
    request_response: RequestThenResponse<'_, '_>,
) -> Result<(), TpmRc> {
    let mut request = request_response;

    let handles = request.try_unmarshal_handles::<PCRSetAuthValue>()?;
    let [pcr] = handles;
    check(pcr, Tpmi::DhPcr, Position::handle(1))?;
    let pcr_handle = pcr.0;

    let (session_responses, num_sessions) = engine.parse_and_validate_sessions(&mut request)?;
    let cmd = request.try_unmarshal_command::<PCRSetAuthValue>(handles)?;

    if request.remaining_bytes() != 0 {
        return Err(TpmRc::SIZE.to_rc());
    }

    if engine.state.pcrs.attributes(pcr_handle as usize).is_none() {
        return Err(TpmRc::VALUE.with(Position::handle(1)));
    }

    // Only PCRs belonging to an authorization group (PCR 20-22) allow an authValue; the C
    // reference returns a bare `TPM_RC_VALUE` here.
    if !pcr_belongs_auth_group(pcr_handle) {
        return Err(TpmRc::VALUE.to_rc());
    }

    engine.nv_clear_orderly()?;

    let stripped = crate::util::strip_trailing_zeros(cmd.auth.get_buffer());
    engine.state.nv.clear.pcr_auth_value =
        crate::owned::OwnedAuth::from_bytes(stripped).map_err(|_| TpmRc::SIZE.to_rc())?;

    engine.save_hierarchy_auths();

    let response = request.into_response();
    engine.write_response_none(response, &session_responses[..num_sessions])?;
    Ok(())
}

/// Handles the [TpmCc::PCRSetAuthPolicy] (`0x12c`) command.
///
/// # Spec Citation
/// TCG TPM 2.0 Library Specification, Part 3: Commands, Section 22.6 (TPM2_PCR_SetAuthPolicy).
pub(crate) fn pcr_set_auth_policy<P: Platform>(
    engine: &mut Engine<'_, P>,
    request_response: RequestThenResponse<'_, '_>,
) -> Result<(), TpmRc> {
    let mut request = request_response;

    let handles = request.try_unmarshal_handles::<PCRSetAuthPolicy>()?;
    let [auth] = handles;
    check(auth, Tpmi::RhPlatform, Position::handle(1))?;
    let auth_handle = auth.0;

    let (session_responses, num_sessions) = engine.parse_and_validate_sessions(&mut request)?;
    let provided_auth = engine.state.parsed_auths[..engine.state.parsed_auths_len]
        .first()
        .cloned();
    engine.validate_platform_auth(auth_handle, provided_auth)?;

    let cmd = request.try_unmarshal_command::<PCRSetAuthPolicy>(handles)?;

    if request.remaining_bytes() != 0 {
        return Err(TpmRc::SIZE.to_rc());
    }

    engine.return_if_nv_is_not_available()?;

    let expected_size = match cmd.hash_alg {
        Some(alg) => alg.digest_size(),
        None => 0,
    };
    if cmd.auth_policy.get_size() as usize != expected_size {
        return Err(TpmRc::SIZE.with(Position::parameter(1)));
    }

    // Only PCRs belonging to a policy group (PCR 20-22) allow a policy.
    if !pcr_belongs_policy_group(cmd.pcr_num.0) {
        return Err(TpmRc::VALUE.with(Position::parameter(3)));
    }

    engine.state.nv.persistent.pcr_policy_alg = cmd.hash_alg;
    engine.state.nv.persistent.pcr_policy = crate::owned::OwnedDigest::from(cmd.auth_policy);
    engine.save_hierarchy_auths();

    let response = request.into_response();
    engine.write_response_none(response, &session_responses[..num_sessions])?;
    Ok(())
}
