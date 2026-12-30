use tpm2::commands::{GetTestResult, responses};
use tpm2::errors::TpmRc;
use tpm2::{Locality, Tpm2bMaxBuffer, TpmCc, TpmiStCommandTag};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{marshal_response, unmarshal_command};
use crate::platform::Platform;
use crate::session::{marshal_response_with_sessions, parse_sessions};

/// Handles `TPM2_GetTestResult` (`0x0000017C`, Part 3 §10.4) in normal mode.
///
/// Self-tests are synchronous (`TPM2_SelfTest` completes before returning), so
/// `test_result` is `Ok(())` once `TPM2_SelfTest` has succeeded since
/// `_TPM_Init` and `Err(TpmRc::NEEDS_TEST)` beforehand.
pub(crate) fn get_test_result<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let mut sessions = parse_sessions(
        TpmCc::GetTestResult,
        tag,
        &mut body,
        &[],
        0,
        &engine.state.sessions,
    )?;
    engine.verify_non_auth_sessions(&mut sessions)?;
    let _cmd: GetTestResult = unmarshal_command(&[], body)?;

    let rsp = responses::GetTestResult {
        out_data: Tpm2bMaxBuffer::default(),
        test_result: if engine.state.self_test_done {
            Ok(())
        } else {
            Err(TpmRc::NEEDS_TEST)
        },
    };
    marshal_response_with_sessions(engine, &rsp, &sessions, rsp_body)
}

/// Handles `TPM2_GetTestResult` in Failure mode (Part 1 §9.4 & Part 3 §10.4).
///
/// Caller has already verified `tag == TPM_ST_NO_SESSIONS`.
pub(crate) fn get_test_result_failure_mode<P: Platform>(
    _engine: &Engine<'_, P>,
    body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let _cmd: GetTestResult = unmarshal_command(&[], body).map_err(|_| TpmRc::FAILURE)?;
    let rsp = responses::GetTestResult {
        out_data: Tpm2bMaxBuffer::default(),
        test_result: Err(TpmRc::FAILURE),
    };
    Ok(marshal_response(&rsp, rsp_body))
}
