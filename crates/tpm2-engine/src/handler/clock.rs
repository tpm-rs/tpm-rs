use tpm2::commands::{ReadClock, responses};
use tpm2::errors::TpmRc;
use tpm2::{Locality, TpmiStCommandTag};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{marshal_response, unmarshal_command};
use crate::platform::Platform;

/// Handles `TPM2_ReadClock`.
pub(crate) fn read_clock<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    _tag: TpmiStCommandTag,
    params: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let _cmd: ReadClock = unmarshal_command(&[], params)?;
    // Part 1 §33.3.3: any command that uses `Clock` after `TPM2_Shutdown`
    // clears the orderly-shutdown indicator so a subsequent power loss cannot
    // reload an older `Clock` with `safe == true`.
    engine.state.nv.persistent.orderly_state = None;
    let current_time = engine.time_info();
    Ok(marshal_response(
        &responses::ReadClock { current_time },
        rsp_body,
    ))
}
