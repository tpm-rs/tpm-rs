use tpm2::commands::SelfTest;
use tpm2::errors::TpmRc;
use tpm2::{Locality, TpmCc, TpmiStCommandTag};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::unmarshal_command;
use crate::platform::Platform;
use crate::session::{marshal_empty_response_with_sessions, parse_sessions};

/// Handles `TPM2_SelfTest` (`0x00000143`, Part 3 §10.2).
///
/// Runs synchronous self-tests (option b of Part 3 §10.2, matching the PC
/// Client profile): when `full_test` is `true` or self-tests have not yet
/// completed since `_TPM_Init`, delegates to [`Platform::self_test`]. Any
/// failure returns [`TpmRc::FAILURE`] and latches failure mode.
pub(crate) fn self_test<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let mut sessions = parse_sessions(
        TpmCc::SelfTest,
        tag,
        &mut body,
        &[],
        0,
        &engine.state.sessions,
    )?;
    engine.verify_non_auth_sessions(&mut sessions)?;
    let cmd: SelfTest = unmarshal_command(&[], body)?;

    if cmd.full_test || !engine.state.self_test_done {
        engine
            .platform
            .self_test(cmd.full_test)
            .map_err(|_| TpmRc::FAILURE)?;
        engine.state.self_test_done = true;
    }

    marshal_empty_response_with_sessions(engine, &sessions, rsp_body)
}
