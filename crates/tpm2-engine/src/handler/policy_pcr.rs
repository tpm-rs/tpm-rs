//! Handler for `TPM2_PolicyPCR` (`0x0000017F`).

use tpm2::commands::PolicyPCR;
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Locality, Marshal, Tpm2bDigest, TpmCc, TpmiAlgHash, TpmiStCommandTag, TpmlPcrSelection,
    Unmarshal, UnmarshalCommand,
};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::object_validation::unmarshal_and_validate_pcr_selection;
use crate::platform::Platform;
use crate::policy::extend_policy_digest;
use crate::session::{marshal_empty_response_with_sessions, parse_sessions};

/// Handles `TPM2_PolicyPCR` (Part 3, Section 23.7).
pub(crate) fn policy_pcr<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = PolicyPCR::unmarshal_handles(&mut body)?;
    let session = engine.resolve_policy_session(raw_handles[0], Position::handle(1))?;
    let auth_hash = session.auth_hash();
    let is_trial = session.is_trial();
    let session_pcr_counter = session.policy().ok_or(TpmRc::FAILURE)?.pcr_counter;

    let sessions = parse_sessions(tag, &mut body, 0, &engine.state.sessions)?;

    // Unmarshal and validate parameters in strict wire order (P1: `pcrDigest`,
    // P2: `pcrs`, Part 2 §9.31 & Part 3 §5.8.2).
    let pcr_digest =
        Tpm2bDigest::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(1)))?;
    let pcrs =
        unmarshal_and_validate_pcr_selection::<P::Crypto>(&mut body, Position::parameter(2))?;
    if !body.is_empty() {
        return Err(TpmRc::SIZE.to_rc());
    }

    let current_pcr_counter = engine.state.nv.reset.pcr_update_counter;
    let mut current_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let mut pcrs_bytes = [0u8; TpmlPcrSelection::MAX_SIZE];

    let (pcrs_len, digest_to_extend) = if !is_trial {
        // Filter `pcrs` against allocated banks, preserving the caller's bank
        // order and `sizeofSelect`, then compute the composite PCR digest
        // (`PCRComputeCurrentDigest`, Part 3 §23.7.1).
        let filtered = engine.filter_pcr_selection(&pcrs);
        let (buf, len) = engine.compute_pcr_digest(&filtered, auth_hash)?;
        current_buf[..len].copy_from_slice(&buf[..len]);
        let current_digest = &current_buf[..len];

        if let Some(saved_counter) = session_pcr_counter
            && saved_counter != current_pcr_counter
        {
            return Err(TpmRc::PCR_CHANGED);
        }
        if !pcr_digest.as_slice().is_empty() && pcr_digest.as_slice() != current_digest {
            return Err(TpmRc::VALUE.with(Position::parameter(1)));
        }
        let pcrs_len = filtered.marshal(&mut pcrs_bytes);
        (pcrs_len, current_digest)
    } else {
        // Part 3 §23.7.1: on a trial session, hash unmodified input `pcrs`.
        let pcrs_len = pcrs.marshal(&mut pcrs_bytes);
        if !pcr_digest.as_slice().is_empty() {
            (pcrs_len, pcr_digest.as_slice())
        } else {
            let filtered = engine.filter_pcr_selection(&pcrs);
            let (buf, len) = engine.compute_pcr_digest(&filtered, auth_hash)?;
            current_buf[..len].copy_from_slice(&buf[..len]);
            (pcrs_len, &current_buf[..len])
        }
    };

    let session = engine.resolve_policy_session_mut(raw_handles[0], Position::handle(1))?;
    let policy = session.policy_mut().ok_or(TpmRc::FAILURE)?;
    policy.digest = extend_policy_digest::<P::Crypto>(
        &policy.digest,
        TpmCc::PolicyPCR,
        &[&pcrs_bytes[..pcrs_len], digest_to_extend],
    )?;
    if !is_trial {
        policy.pcr_counter = Some(current_pcr_counter);
    }

    marshal_empty_response_with_sessions(&sessions, rsp_body)
}
