use tpm2::commands::{Shutdown, Startup};
use tpm2::crypto::Rng;
use tpm2::errors::{Position, TpmRc};
use tpm2::{Locality, TpmCc, TpmSu, TpmiStCommandTag, TpmsPcrSelect};
use zeroize::{Zeroize, Zeroizing};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::unmarshal_command;
use crate::pcr::PcrState;
use crate::platform::Platform;
use crate::session::{marshal_empty_response_with_sessions, parse_sessions};
use crate::state::{ClearData, OrderlyState, PRIMARY_SEED_SIZE, PROOF_SIZE, ResetData};

enum StartupKind {
    Reset(u64),
    Restart,
    Resume,
}

/// Handles `TPM2_Startup`.
///
/// Follows the PC Client restriction that only localities 0 and 3 may execute
/// `TPM2_Startup`, and requires `TPM2_Startup(TPM_SU_STATE)` (TPM Resume) to
/// match the startup locality of the previous boot cycle.
pub(crate) fn startup<P: Platform>(
    engine: &mut Engine<'_, P>,
    locality: Locality,
    _tag: TpmiStCommandTag,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: Startup = unmarshal_command(&[], params)?;

    if !matches!(locality, Locality::ZERO | Locality::THREE) {
        return Err(TpmRc::LOCALITY);
    }

    let prev_orderly = engine.state.nv.persistent.orderly_state;
    let kind = match (prev_orderly, cmd.startup_type) {
        (Some(OrderlyState::State { startup_locality }), TpmSu::State) => {
            if locality != startup_locality {
                return Err(TpmRc::LOCALITY);
            }
            StartupKind::Resume
        }
        (Some(OrderlyState::State { .. }), TpmSu::Clear) => StartupKind::Restart,
        (None | Some(OrderlyState::Clear), TpmSu::Clear) => {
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
        (None | Some(OrderlyState::Clear), TpmSu::State) => {
            return Err(TpmRc::VALUE.with(Position::parameter(1)));
        }
    };

    // Reseed before committing NV transitions so failures leave state intact.
    engine
        .platform
        .reseed(&mut engine.state.rng)
        .map_err(|_| TpmRc::FAILURE)?;

    let is_reset = matches!(kind, StartupKind::Reset(_));
    let is_resume = matches!(kind, StartupKind::Resume);

    match kind {
        StartupKind::Reset(next_total_reset_count) => {
            // Draw fresh `nullProof` and `nullSeed` before mutating NV state so
            // an RNG failure enters failure mode without partial NV transitions.
            let mut new_null_proof = Zeroizing::new([0u8; PROOF_SIZE]);
            let mut new_null_seed = Zeroizing::new([0u8; PRIMARY_SEED_SIZE]);
            engine
                .state
                .rng
                .fill_bytes(&mut *new_null_proof)
                .map_err(|_| TpmRc::FAILURE)?;
            engine
                .state
                .rng
                .fill_bytes(&mut *new_null_seed)
                .map_err(|_| TpmRc::FAILURE)?;

            engine.state.nv.reset.null_proof.zeroize();
            engine.state.nv.reset.null_seed.zeroize();
            engine.state.nv.reset = ResetData::default();
            engine.state.nv.reset.null_proof = *new_null_proof;
            engine.state.nv.reset.null_seed = *new_null_seed;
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

    // `NvEntityStartup`: reload orderly NV Indices from their NV copy on every
    // startup, then apply per-boot attribute and orderly-counter rules on Reset/Restart.
    crate::nv::orderly_ram::restore(&mut engine.state.nv.index).map_err(|_| TpmRc::FAILURE)?;
    if !is_resume {
        engine.nv_entity_startup(is_reset, prev_orderly.is_none())?;
    }

    // Reinitialize PCRs: restore state-saved PCRs on TPM Resume, and
    // increment `pcr_update_counter` for every non-state-saved PCR reset.
    engine.state.pcrs.reset(locality);
    if is_resume {
        engine.state.pcrs.restore(&engine.state.nv.clear.pcr_save);
    }
    for pcr in 0..TpmsPcrSelect::MAX_PCRS {
        let Some(attrs) = engine.state.pcrs.attributes(pcr) else {
            break;
        };
        if !(is_resume && attrs.save_state) {
            engine.pcr_changed(pcr)?;
        }
    }

    // Part 1 §33.3 ("Clock"): after a non-orderly shutdown, clear `safe` before
    // advancing time so an NV clock boundary crossed before startup sets it
    // again. Done after all fallible RNG/NV/PCR startup checks so a failure
    // enters failure mode without partially mutating `nv.orderly`.
    if prev_orderly.is_none() {
        engine.state.nv.orderly.clock_safe = false;
    }
    engine.update_time();

    engine.state.objects.clear();
    if is_reset {
        engine
            .state
            .sessions
            .startup_reset(&mut engine.state.nv.reset);
    } else {
        engine
            .state
            .sessions
            .startup_preserve_saved(&engine.state.nv.reset);
    }
    engine.state.ph_enable = true;
    engine.state.prev_orderly_state = prev_orderly;
    engine.state.nv.persistent.orderly_state = None;
    engine.state.startup_locality = Some(locality);
    Ok(0)
}

/// Handles `TPM2_Shutdown`.
pub(crate) fn shutdown<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let mut sessions = parse_sessions(
        TpmCc::Shutdown,
        tag,
        &mut body,
        &[],
        0,
        &engine.state.sessions,
    )?;
    engine.verify_non_auth_sessions(&mut sessions)?;
    let cmd: Shutdown = unmarshal_command(&[], body)?;
    let startup_locality = engine.state.startup_locality.ok_or(TpmRc::INITIALIZE)?;
    crate::nv::orderly_ram::save(&mut engine.state.nv.index)
        .map_err(crate::nv::map_nv_storage_err)?;
    if cmd.shutdown_type == TpmSu::State {
        engine.state.pcrs.save(&mut engine.state.nv.clear.pcr_save);
    }
    // Part 1 §33.3.3: if `Safe` is not set when `TPM2_Shutdown()` is received,
    // `NV Clock` must not be updated from volatile `Clock`.
    if engine.state.nv.orderly.clock_safe {
        engine.state.nv.orderly.clock = engine.state.clock_ms;
    }
    engine.state.nv.persistent.orderly_state = Some(match cmd.shutdown_type {
        TpmSu::Clear => OrderlyState::Clear,
        TpmSu::State => OrderlyState::State { startup_locality },
    });
    marshal_empty_response_with_sessions(engine, &sessions, rsp_body)
}
