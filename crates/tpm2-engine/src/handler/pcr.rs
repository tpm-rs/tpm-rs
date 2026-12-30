//! Handlers for `TPM2_PCR_Event` (`0x0000013C`), `TPM2_PCR_Read` (`0x0000017E`),
//! and `TPM2_PCR_Extend` (`0x00000182`).

use tpm2::commands::{PCREvent, PCRExtend, PCRRead, responses};
use tpm2::crypto::hash;
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Locality, Marshal, Tpm2bDigest, TpmCc, TpmiAlgHash, TpmiStCommandTag, TpmlDigest,
    TpmlDigestValues, TpmlElement, TpmlPcrSelection, TpmsPcrSelect, TpmsPcrSelection, TpmtHa,
    UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::{MAX_COMMAND_SIZE, MAX_RESPONSE_BODY};
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::pcr::{PcrState, check_hash_supported, check_pcr_handle_or_null};
use crate::platform::Platform;
use crate::session::{
    marshal_empty_response_with_sessions, marshal_response_with_sessions, parse_sessions,
    write_response_bytes,
};

/// Returns whether `alg` has `pcr` allocated (or has at least one allocated
/// PCR when `pcr` is `None`, i.e., `TPM_RH_NULL`).
fn bank_present(pcrs: &impl PcrState, alg: TpmiAlgHash, pcr: Option<usize>) -> bool {
    match pcr {
        Some(idx) => pcrs.read(alg, idx).is_some(),
        None => (0..TpmsPcrSelect::MAX_PCRS)
            .take_while(|&i| pcrs.attributes(i).is_some())
            .any(|i| pcrs.read(alg, i).is_some()),
    }
}

/// Handles `TPM2_PCR_Read` (Part 3, Section 22.4).
pub(crate) fn pcr_read<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let mut sessions = parse_sessions(
        TpmCc::PCRRead,
        tag,
        &mut body,
        &[],
        0,
        &engine.state.sessions,
    )?;
    engine.verify_non_auth_sessions(&mut sessions)?;
    let cmd: PCRRead = unmarshal_command(&[], body)?;

    // Part 1 §17.6 / `tcgtpm` `TPMS_PCR_SELECTION_Unmarshal`: validate every
    // requested bank's hash algorithm against `P::Crypto` upfront.
    for in_sel in cmd.pcr_selection_in.as_slice() {
        check_hash_supported::<P>(in_sel.hash, Position::parameter(1))?;
    }

    let mut param_buf = Zeroizing::new([0u8; responses::PCRRead::MAX_SIZE]);
    let param_len = {
        let mut sel_out = [TpmsPcrSelection::DEFAULT; TpmlPcrSelection::CAP];
        let mut sel_count = 0usize;
        let mut pcr_values_arr = [Tpm2bDigest::DEFAULT; TpmlDigest::CAP];
        let mut val_count = 0usize;
        let mut full = false;

        for in_sel in cmd.pcr_selection_in.as_slice() {
            let hash_alg = in_sel.hash;
            let requested = in_sel.selection.pcrs();
            let sizeof_select = requested.len();
            let mut out_bits = [0u8; TpmsPcrSelect::MAX];

            if !full {
                for pcr in 0..TpmsPcrSelect::MAX_PCRS {
                    if engine.state.pcrs.attributes(pcr).is_none() {
                        break;
                    }
                    let byte_idx = pcr / 8;
                    let mask = 1u8 << (pcr % 8);
                    if byte_idx >= sizeof_select || (requested[byte_idx] & mask) == 0 {
                        continue;
                    }
                    let Some(value) = engine.state.pcrs.read(hash_alg, pcr) else {
                        continue;
                    };
                    if value.hash_alg() != hash_alg {
                        return Err(TpmRc::FAILURE);
                    }
                    if val_count >= TpmlDigest::CAP {
                        full = true;
                        break;
                    }
                    pcr_values_arr[val_count] =
                        Tpm2bDigest::new(value.digest()).ok_or(TpmRc::FAILURE)?;
                    out_bits[byte_idx] |= mask;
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

        let pcr_selection_out =
            TpmlPcrSelection::new(&sel_out[..sel_count]).ok_or(TpmRc::FAILURE)?;
        let pcr_values = TpmlDigest::new(&pcr_values_arr[..val_count]).ok_or(TpmRc::FAILURE)?;

        responses::PCRRead {
            pcr_update_counter: engine.state.nv.reset.pcr_update_counter,
            pcr_selection_out,
            pcr_values,
        }
        .marshal(&mut param_buf)
    };

    write_response_bytes(
        engine,
        None,
        &mut param_buf[..param_len],
        &sessions,
        rsp_body,
    )
}

/// Handles `TPM2_PCR_Extend` (Part 3, Section 22.2).
pub(crate) fn pcr_extend<P: Platform>(
    engine: &mut Engine<'_, P>,
    locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = PCRExtend::unmarshal_handles(&mut body)?;
    let handles = to_entity_handles(raw_handles);
    let pcr =
        check_pcr_handle_or_null(&engine.state.pcrs, handles[0].handle(), Position::handle(1))?;

    let mut sessions = parse_sessions(
        TpmCc::PCRExtend,
        tag,
        &mut body,
        &raw_handles,
        1,
        &engine.state.sessions,
    )?;
    // PCRs (and `TPM_RH_NULL`) are exempt from DA protection and currently use
    // an empty authorization value (`PCR_SetAuthValue` is not implemented).
    engine.verify_auth_session(&mut sessions, 0, &[], true)?;
    engine.verify_non_auth_sessions(&mut sessions)?;
    let cmd: PCRExtend<'_> = unmarshal_command(&handles, body)?;

    // Part 3 §22.2: validate all hash algorithms even when `pcrHandle` is
    // `TPM_RH_NULL` (allows probing implemented hash algorithms) or when the
    // bank is not enabled.
    for digest_val in cmd.digests.as_slice() {
        check_hash_supported::<P>(digest_val.hash_alg(), Position::parameter(1))?;
    }

    let Some((pcr_idx, attrs)) = pcr else {
        return marshal_empty_response_with_sessions(engine, &sessions, rsp_body);
    };

    if !attrs.extend_locality.contains(locality) {
        return Err(TpmRc::LOCALITY);
    }

    // Part 3 §9.4: `TPM2_Shutdown(STATE)` saves both `save_state` PCRs and
    // `pcrUpdateCounter`, so extending any PCR that either saves state or
    // increments `pcrUpdateCounter` (such as PCR 17–20) invalidates orderly state.
    if attrs.save_state || !attrs.no_increment {
        engine.state.nv.persistent.orderly_state = None;
    }

    for digest_val in cmd.digests.as_slice() {
        engine.pcr_extend_bank(pcr_idx, digest_val.hash_alg(), digest_val.digest())?;
    }

    marshal_empty_response_with_sessions(engine, &sessions, rsp_body)
}

/// Handles `TPM2_PCR_Event` (Part 3, Section 22.3).
pub(crate) fn pcr_event<P: Platform>(
    engine: &mut Engine<'_, P>,
    locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = PCREvent::unmarshal_handles(&mut body)?;
    let handles = to_entity_handles(raw_handles);
    let pcr =
        check_pcr_handle_or_null(&engine.state.pcrs, handles[0].handle(), Position::handle(1))?;

    let mut sessions = parse_sessions(
        TpmCc::PCREvent,
        tag,
        &mut body,
        &raw_handles,
        1,
        &engine.state.sessions,
    )?;
    engine.verify_auth_session(&mut sessions, 0, &[], true)?;
    let mut decrypt_buf = Zeroizing::new([0u8; MAX_COMMAND_SIZE]);
    let body = engine.finish_command_sessions(&mut sessions, body, &mut decrypt_buf)?;
    let cmd: PCREvent<'_> = unmarshal_command(&handles, body)?;

    if let Some((_, attrs)) = pcr
        && !attrs.extend_locality.contains(locality)
    {
        return Err(TpmRc::LOCALITY);
    }

    let event_data = cmd.event_data.as_slice();
    let mut hash_bufs = [[0u8; TpmiAlgHash::MAX_DIGEST_BYTES]; TpmlDigestValues::CAP];
    let mut algs = [None; TpmlDigestValues::CAP];
    let mut count = 0usize;
    let pcr_idx = pcr.map(|(idx, _)| idx);

    // Hash `event_data` with every allocated PCR bank before mutating
    // `orderly_state` or PCRs; if an allocated bank's hash is unsupported by
    // `P::Crypto`, enter failure mode.
    for &alg in TpmiAlgHash::ALL {
        if !bank_present(&engine.state.pcrs, alg, pcr_idx) {
            continue;
        }
        hash::<P::Crypto>(alg, &[event_data], &mut hash_bufs[count]).map_err(|_| TpmRc::FAILURE)?;
        algs[count] = Some(alg);
        count += 1;
    }

    if let Some((pcr_idx, attrs)) = pcr {
        if attrs.save_state || !attrs.no_increment {
            engine.state.nv.persistent.orderly_state = None;
        }
        for i in 0..count {
            let alg = algs[i].ok_or(TpmRc::FAILURE)?;
            engine.pcr_extend_bank(pcr_idx, alg, &hash_bufs[i][..alg.digest_size()])?;
        }
    }

    let mut digests_arr = [TpmtHa::DEFAULT; TpmlDigestValues::CAP];
    for i in 0..count {
        let alg = algs[i].ok_or(TpmRc::FAILURE)?;
        digests_arr[i] =
            TpmtHa::new(alg, &hash_bufs[i][..alg.digest_size()]).ok_or(TpmRc::FAILURE)?;
    }
    let digests = TpmlDigestValues::new(&digests_arr[..count]).ok_or(TpmRc::FAILURE)?;

    marshal_response_with_sessions(
        engine,
        &responses::PCREvent { digests },
        &sessions,
        rsp_body,
    )
}
