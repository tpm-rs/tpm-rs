use crate::Platform;
#[allow(unused_imports)]
use tpm2::TpmCc;
use tpm2::commands::responses;
use tpm2::errors::TpmRc;

use crate::{Engine, req_resp::RequestThenResponse};
use tpm2::commands::ReadClock;

/// Handles the [tpm2::TpmCc::ReadClock] (`0x00000181`) command.
///
/// # Description
/// This command reads the current TPMS_TIME_INFO structure that contains the current
/// setting of Time, Clock, resetCount, and restartCount.
///
/// # Spec Citation
/// TCG TPM 2.0 Library Specification, Part 3: Commands, Section 31.1 (TPM2_ReadClock).
pub(crate) fn read_clock<P: Platform>(
    engine: &mut Engine<'_, P>,
    request_response: RequestThenResponse<'_, '_>,
) -> Result<(), TpmRc> {
    let mut request = request_response;

    let handles = request.try_unmarshal_handles::<ReadClock>()?;
    let (session_responses, num_sessions) = engine.parse_and_validate_sessions(&mut request)?;
    let _cmd = request.try_unmarshal_command::<ReadClock>(handles)?;

    if request.remaining_bytes() != 0 {
        return Err(TpmRc::SIZE.to_rc());
    }

    // TPM 2.0 Part 1, Section 33.3.3 ("Orderly State"): reading the clock requires
    // transitioning out of an orderly shutdown state so a subsequent Restart cannot reuse the
    // saved clock value.
    engine.nv_clear_orderly()?;

    let current_time = engine.get_time_info();

    let rsp = responses::ReadClock { current_time };

    let response = request.into_response();
    engine.write_response_message(response, &rsp, &session_responses[..num_sessions])?;
    Ok(())
}
