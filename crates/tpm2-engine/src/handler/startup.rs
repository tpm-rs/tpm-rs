use tpm2::commands::{Shutdown, Startup};
use tpm2::errors::{Position, TpmRc};
use tpm2::{Locality, TpmSu};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::unmarshal_command;
use crate::platform::Platform;
use crate::state::{ClearData, ResetData};

enum StartupKind {
    Reset(u64),
    Restart,
    Resume,
}

/// Handles `TPM2_Startup` (implicitly locality 0 until locality tracking is added).
pub(crate) fn startup<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: Startup = unmarshal_command(&[], params)?;

    let prev_orderly = engine.state.nv.persistent.orderly_state;
    let kind = match (prev_orderly, cmd.startup_type) {
        (Some(TpmSu::State), TpmSu::State) => StartupKind::Resume,
        (Some(TpmSu::State), TpmSu::Clear) => StartupKind::Restart,
        (None | Some(TpmSu::Clear), TpmSu::Clear) => {
            // Leave `total_reset_count` untouched on overflow so subsequent
            // resets also enter failure mode.
            let next = engine
                .state
                .nv
                .persistent
                .total_reset_count
                .checked_add(1)
                .ok_or(TpmRc::FAILURE)?;
            StartupKind::Reset(next)
        }
        (None | Some(TpmSu::Clear), TpmSu::State) => {
            return Err(TpmRc::VALUE.with(Position::parameter(1)));
        }
    };

    // Reseed before committing NV transitions so failures leave state intact.
    engine
        .platform
        .reseed(&mut engine.state.rng)
        .map_err(|_| TpmRc::FAILURE)?;

    match kind {
        StartupKind::Reset(next_total_reset_count) => {
            engine.state.nv.reset = ResetData::default();
            engine.state.nv.clear = ClearData::default();
            engine.state.nv.persistent.reset_count =
                engine.state.nv.persistent.reset_count.wrapping_add(1);
            engine.state.nv.persistent.total_reset_count = next_total_reset_count;
        }
        StartupKind::Restart => {
            engine.state.nv.clear = ClearData::default();
            engine.state.nv.reset.clear_count = engine.state.nv.reset.clear_count.wrapping_add(1);
            engine.state.nv.reset.restart_count =
                engine.state.nv.reset.restart_count.wrapping_add(1);
        }
        StartupKind::Resume => {
            engine.state.nv.reset.restart_count =
                engine.state.nv.reset.restart_count.wrapping_add(1);
        }
    }

    engine.state.nv.persistent.orderly_state = None;
    engine.state.is_started = true;
    Ok(0)
}

/// Handles `TPM2_Shutdown`.
pub(crate) fn shutdown<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: Shutdown = unmarshal_command(&[], params)?;
    engine.state.nv.persistent.orderly_state = Some(cmd.shutdown_type);
    Ok(0)
}
