//! Handler for `TPM2_PolicyPCR` (`0x0000017F`).

use tpm2::commands::PolicyPCR;
use tpm2::errors::{Position, TpmRc};
use tpm2::{Locality, Marshal, TpmCc, TpmiStCommandTag, TpmlPcrSelection, UnmarshalCommand};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{to_entity_handles, unmarshal_command};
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

    let sessions = parse_sessions(tag, &mut body, 0)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: PolicyPCR<'_> = unmarshal_command(&handles, body)?;

    // Filter `pcrs` against allocated banks, preserving the caller's bank order
    // and `sizeofSelect`, then compute the composite PCR digest (`PCRComputeCurrentDigest`).
    let filtered = engine.filter_pcr_selection(&cmd.pcrs);
    let (current_buf, current_len) = engine.compute_pcr_digest(&filtered, auth_hash)?;
    let current_digest = &current_buf[..current_len];

    let current_pcr_counter = engine.state.nv.reset.pcr_update_counter;
    let digest_to_extend = if !is_trial {
        if let Some(saved_counter) = session_pcr_counter
            && saved_counter != current_pcr_counter
        {
            return Err(TpmRc::PCR_CHANGED);
        }
        if !cmd.pcr_digest.as_slice().is_empty() && cmd.pcr_digest.as_slice() != current_digest {
            return Err(TpmRc::VALUE.with(Position::parameter(1)));
        }
        current_digest
    } else if !cmd.pcr_digest.as_slice().is_empty() {
        cmd.pcr_digest.as_slice()
    } else {
        current_digest
    };

    let mut pcrs_bytes = [0u8; TpmlPcrSelection::MAX_SIZE];
    let pcrs_len = filtered.marshal(&mut pcrs_bytes);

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
