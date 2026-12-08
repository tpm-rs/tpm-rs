//! Handlers for `TPM2_PCR_Event` (`0x0000013C`), `TPM2_PCR_Read` (`0x0000017E`),
//! and `TPM2_PCR_Extend` (`0x00000182`).

use tpm2::commands::{PCREvent, PCRExtend, PCRRead, responses};
use tpm2::crypto::{CryptoError, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Locality, Tpm2bDigest, TpmiAlgHash, TpmlDigest, TpmlDigestValues, TpmlElement,
    TpmlPcrSelection, TpmsPcrSelect, TpmsPcrSelection, TpmtHa,
};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{marshal_response, unmarshal_command, unmarshal_handles};
use crate::pcr::{PcrBanks, check_hash_supported, check_pcr_handle_or_null};
use crate::platform::Platform;

/// Handles `TPM2_PCR_Read` (Part 3, Section 22.4).
pub(crate) fn pcr_read<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PCRRead = unmarshal_command(&[], params)?;
    let num_pcrs = P::PcrBanks::ATTRIBUTES.len();

    let mut sel_out = [TpmsPcrSelection::DEFAULT; TpmlPcrSelection::CAP];
    let mut sel_count = 0usize;
    let mut digests_buf = [[0u8; TpmiAlgHash::MAX_DIGEST_BYTES]; TpmlDigest::CAP];
    let mut digest_lens = [0usize; TpmlDigest::CAP];
    let mut val_count = 0usize;
    let mut full = false;

    for in_sel in cmd.pcr_selection_in.as_slice() {
        let hash_alg = in_sel.hash;
        let requested = in_sel.selection.pcrs();
        let sizeof_select = requested.len();
        let mut out_bits = [0u8; TpmsPcrSelect::MAX];

        if !full {
            for pcr in 0..num_pcrs {
                let byte_idx = pcr / 8;
                let mask = 1u8 << (pcr % 8);
                if byte_idx >= sizeof_select || (requested[byte_idx] & mask) == 0 {
                    continue;
                }
                let Some(value) = engine.state.pcrs.value(hash_alg, pcr) else {
                    continue;
                };
                if val_count >= TpmlDigest::CAP {
                    full = true;
                    break;
                }
                if value.len() > TpmiAlgHash::MAX_DIGEST_BYTES {
                    return Err(TpmRc::FAILURE);
                }
                digests_buf[val_count][..value.len()].copy_from_slice(value);
                digest_lens[val_count] = value.len();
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
    let pcr = check_pcr_handle_or_null::<P>(handles[0].handle(), Position::handle(1))?;
    let cmd: PCRExtend<'_> = unmarshal_command(&handles, body)?;

    // Part 3 §22.2: validate all hash algorithms even when `pcrHandle` is
    // `TPM_RH_NULL` (allows probing implemented hash algorithms) or when the
    // bank is not enabled.
    for digest_val in cmd.digests.as_slice() {
        check_hash_supported::<P>(digest_val.hash_alg(), Position::parameter(1))?;
    }

    let Some(pcr_idx) = pcr else {
        return Ok(0);
    };

    let attrs = P::PcrBanks::ATTRIBUTES[pcr_idx];
    if !attrs.extend_locality.contains(locality) {
        return Err(TpmRc::LOCALITY);
    }

    if attrs.save_state {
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
    const {
        assert!(
            P::PcrBanks::BANKS.len() <= TpmlDigestValues::CAP,
            "platform defines more PCR banks than TpmlDigestValues::CAP"
        );
    }

    let handles = unmarshal_handles::<1>(&mut body)?;
    let pcr = check_pcr_handle_or_null::<P>(handles[0].handle(), Position::handle(1))?;
    let cmd: PCREvent<'_> = unmarshal_command(&handles, body)?;

    if let Some(pcr_idx) = pcr
        && !P::PcrBanks::ATTRIBUTES[pcr_idx]
            .extend_locality
            .contains(locality)
    {
        return Err(TpmRc::LOCALITY);
    }

    let event_data = cmd.event_data.as_slice();
    let mut hash_bufs = [[0u8; TpmiAlgHash::MAX_DIGEST_BYTES]; TpmlDigestValues::CAP];
    let mut algs = [TpmiAlgHash::Sha256; TpmlDigestValues::CAP];
    let mut count = 0usize;

    // Hash `event_data` with every enabled PCR bank before mutating
    // `orderly_state` or PCRs; if an enabled bank's hash is unsupported by
    // `P::Crypto`, enter failure mode.
    for &alg in P::PcrBanks::BANKS {
        match hash::<P::Crypto>(alg, &[event_data], &mut hash_bufs[count]) {
            Ok(_) => {
                algs[count] = alg;
                count += 1;
            }
            Err(CryptoError::Unsupported | CryptoError::Internal) => return Err(TpmRc::FAILURE),
        }
    }

    if let Some(pcr_idx) = pcr {
        if P::PcrBanks::ATTRIBUTES[pcr_idx].save_state {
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
