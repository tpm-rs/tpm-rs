//! Handler for `TPM2_PolicyGetDigest` (`0x00000189`).

use tpm2::commands::{PolicyGetDigest, responses};
use tpm2::errors::{Position, TpmRc};
use tpm2::{Locality, Tpm2bDigest, TpmiStCommandTag, UnmarshalCommand};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::platform::Platform;
use crate::session::{marshal_response_with_sessions, parse_sessions};

/// Handles `TPM2_PolicyGetDigest` (Part 3, Section 23.19).
pub(crate) fn policy_get_digest<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = PolicyGetDigest::unmarshal_handles(&mut body)?;
    let session = engine.resolve_policy_session(raw_handles[0], Position::handle(1))?;
    let sessions = parse_sessions(tag, &mut body, 0, &engine.state.sessions)?;
    let handles = to_entity_handles(raw_handles);
    let _cmd: PolicyGetDigest = unmarshal_command(&handles, body)?;

    let policy = session.policy().ok_or(TpmRc::FAILURE)?;
    let policy_digest = Tpm2bDigest::new(policy.digest.digest()).ok_or(TpmRc::FAILURE)?;

    marshal_response_with_sessions(
        &responses::PolicyGetDigest { policy_digest },
        &sessions,
        rsp_body,
    )
}
