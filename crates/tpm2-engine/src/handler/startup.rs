use tpm2::TpmSu;
use tpm2::commands::{Shutdown, Startup};
use tpm2::errors::{Position, TpmRc};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::pcr::{IMPLEMENTATION_PCR, pcr_is_state_saved};
use crate::handler::unmarshal_command;
use crate::platform::Platform;
use crate::state::{ClearData, ResetData, STATE_SAVED_PCRS};

enum StartupKind {
    Reset(u64),
    Restart,
    Resume,
}

/// Handles `TPM2_Startup`.
pub(crate) fn startup<P: Platform>(
    engine: &mut Engine<'_, P>,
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

    let is_resume = matches!(kind, StartupKind::Resume);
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

    // Reinitialize PCRs: restore state-saved PCRs 0–15 on TPM Resume, and
    // increment `pcr_update_counter` for every non-state-saved PCR reset.
    engine.state.pcrs.reset_values(engine.state.locality);
    if is_resume {
        engine.state.pcrs.sha1[..STATE_SAVED_PCRS]
            .copy_from_slice(&engine.state.nv.clear.pcr_save.sha1);
        engine.state.pcrs.sha256[..STATE_SAVED_PCRS]
            .copy_from_slice(&engine.state.nv.clear.pcr_save.sha256);
        engine.state.pcrs.sha384[..STATE_SAVED_PCRS]
            .copy_from_slice(&engine.state.nv.clear.pcr_save.sha384);
        engine.state.pcrs.sha512[..STATE_SAVED_PCRS]
            .copy_from_slice(&engine.state.nv.clear.pcr_save.sha512);
    }
    for pcr in 0..IMPLEMENTATION_PCR {
        if !(is_resume && pcr_is_state_saved(pcr)) {
            engine.pcr_changed(pcr)?;
        }
    }

    engine.state.nv.persistent.orderly_state = None;
    engine.state.is_started = true;
    Ok(0)
}

/// Handles `TPM2_Shutdown`.
pub(crate) fn shutdown<P: Platform>(
    engine: &mut Engine<'_, P>,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: Shutdown = unmarshal_command(&[], params)?;
    if cmd.shutdown_type == TpmSu::State {
        engine
            .state
            .nv
            .clear
            .pcr_save
            .sha1
            .copy_from_slice(&engine.state.pcrs.sha1[..STATE_SAVED_PCRS]);
        engine
            .state
            .nv
            .clear
            .pcr_save
            .sha256
            .copy_from_slice(&engine.state.pcrs.sha256[..STATE_SAVED_PCRS]);
        engine
            .state
            .nv
            .clear
            .pcr_save
            .sha384
            .copy_from_slice(&engine.state.pcrs.sha384[..STATE_SAVED_PCRS]);
        engine
            .state
            .nv
            .clear
            .pcr_save
            .sha512
            .copy_from_slice(&engine.state.pcrs.sha512[..STATE_SAVED_PCRS]);
    }
    engine.state.nv.persistent.orderly_state = Some(cmd.shutdown_type);
    Ok(0)
}
