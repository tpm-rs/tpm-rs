use tpm2::commands::{ReadClock, responses};
use tpm2::errors::TpmRc;
use tpm2::{Locality, TpmCc, TpmiStCommandTag};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::unmarshal_command;
use crate::platform::Platform;
use crate::session::{marshal_response_with_sessions, parse_sessions};

/// Handles `TPM2_ReadClock`.
pub(crate) fn read_clock<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let mut sessions = parse_sessions(
        TpmCc::ReadClock,
        tag,
        &mut body,
        &[],
        0,
        &engine.state.sessions,
    )?;
    engine.verify_non_auth_sessions(&mut sessions)?;
    let _cmd: ReadClock = unmarshal_command(&[], body)?;
    // Part 1 §33.3.3: any command that uses `Clock` after `TPM2_Shutdown`
    // clears the orderly-shutdown indicator so a subsequent power loss cannot
    // reload an older `Clock` with `safe == true`.
    engine.state.nv.persistent.orderly_state = None;
    let current_time = engine.time_info();
    marshal_response_with_sessions(
        engine,
        &responses::ReadClock { current_time },
        &sessions,
        rsp_body,
    )
}
