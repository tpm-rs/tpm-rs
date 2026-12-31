//! Hierarchy management command handlers (`TPM2_HierarchyChangeAuth`,
//! `TPM2_SetPrimaryPolicy`, and `TPM2_Clear`).

use tpm2::commands::{Clear, HierarchyChangeAuth, SetPrimaryPolicy};
use tpm2::crypto::{Rng, check_hash_supported};
use tpm2::errors::{Position, TpmRc};
use tpm2::{Handle, Locality, TpmCc, TpmiStCommandTag, TpmtHaBuf, UnmarshalCommand};
use zeroize::{Zeroize, Zeroizing};

use crate::Engine;
use crate::dispatch::{MAX_COMMAND_SIZE, MAX_RESPONSE_BODY};
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::platform::Platform;
use crate::session::{marshal_empty_response_with_sessions, parse_sessions, strip_trailing_zeros};
use crate::state::{PRIMARY_SEED_SIZE, PROOF_SIZE};

/// Verifies that `handle` is an enabled management hierarchy and returns its
/// current authorization bytes along with whether it is DA-exempt (`true` for
/// Owner/Endorsement/Platform, `false` for `RH_LOCKOUT`).
fn hierarchy_auth_info<'a, P: Platform>(
    engine: &'a Engine<'_, P>,
    handle: Handle,
    allow_owner_endorsement: bool,
) -> Result<(&'a [u8], bool), TpmRc> {
    match handle {
        Handle::RH_OWNER if allow_owner_endorsement => {
            if !engine.state.nv.clear.sh_enable {
                return Err(TpmRc::HIERARCHY.with(Position::handle(1)));
            }
            Ok((engine.state.nv.persistent.owner_auth(), true))
        }
        Handle::RH_ENDORSEMENT if allow_owner_endorsement => {
            if !engine.state.nv.clear.eh_enable {
                return Err(TpmRc::HIERARCHY.with(Position::handle(1)));
            }
            Ok((engine.state.nv.persistent.endorsement_auth(), true))
        }
        Handle::RH_PLATFORM => {
            if !engine.state.ph_enable {
                return Err(TpmRc::HIERARCHY.with(Position::handle(1)));
            }
            Ok((engine.state.nv.clear.platform_auth(), true))
        }
        Handle::RH_LOCKOUT => Ok((engine.state.nv.persistent.lockout_auth(), false)),
        _ => Err(TpmRc::VALUE.with(Position::handle(1))),
    }
}

/// Handles `TPM2_HierarchyChangeAuth` (Part 3, Section 24.8).
pub(crate) fn hierarchy_change_auth<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = HierarchyChangeAuth::unmarshal_handles(&mut body)?;
    let handle = raw_handles[0];
    let (expected_auth, da_exempt) = hierarchy_auth_info(engine, handle, true)?;

    let mut sessions = parse_sessions(
        TpmCc::HierarchyChangeAuth,
        tag,
        &mut body,
        &raw_handles,
        1,
        &engine.state.sessions,
    )?;
    engine.verify_auth_session(&mut sessions, 0, expected_auth, da_exempt)?;
    let mut decrypt_buf = Zeroizing::new([0u8; MAX_COMMAND_SIZE]);
    let body = engine.finish_command_sessions(&mut sessions, body, &mut decrypt_buf)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: HierarchyChangeAuth<'_> = unmarshal_command(&handles, body)?;

    let stripped = strip_trailing_zeros(cmd.new_auth.as_slice());
    if stripped.len() > P::CONTEXT_INTEGRITY_HASH_ALG.digest_size() {
        return Err(TpmRc::SIZE.with(Position::parameter(1)));
    }

    let ok = match handle {
        Handle::RH_OWNER => engine.state.nv.persistent.set_owner_auth(stripped),
        Handle::RH_ENDORSEMENT => engine.state.nv.persistent.set_endorsement_auth(stripped),
        Handle::RH_LOCKOUT => engine.state.nv.persistent.set_lockout_auth(stripped),
        Handle::RH_PLATFORM => {
            engine.state.nv.persistent.orderly_state = None;
            engine.state.nv.clear.set_platform_auth(stripped)
        }
        _ => unreachable!(),
    };
    ok.ok_or_else(|| TpmRc::SIZE.with(Position::parameter(1)))?;

    marshal_empty_response_with_sessions(engine, &sessions, rsp_body)
}

/// Handles `TPM2_SetPrimaryPolicy` (Part 3, Section 24.3).
pub(crate) fn set_primary_policy<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = SetPrimaryPolicy::unmarshal_handles(&mut body)?;
    let handle = raw_handles[0];
    let (expected_auth, da_exempt) = hierarchy_auth_info(engine, handle, true)?;

    let mut sessions = parse_sessions(
        TpmCc::SetPrimaryPolicy,
        tag,
        &mut body,
        &raw_handles,
        1,
        &engine.state.sessions,
    )?;
    engine.verify_auth_session(&mut sessions, 0, expected_auth, da_exempt)?;
    let mut decrypt_buf = Zeroizing::new([0u8; MAX_COMMAND_SIZE]);
    let body = engine.finish_command_sessions(&mut sessions, body, &mut decrypt_buf)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: SetPrimaryPolicy<'_> = unmarshal_command(&handles, body)?;

    let policy = match cmd.hash_alg {
        None => {
            if !cmd.auth_policy.as_slice().is_empty() {
                return Err(TpmRc::SIZE.with(Position::parameter(1)));
            }
            None
        }
        Some(alg) => {
            check_hash_supported::<P::Crypto>(alg)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(2))))?;
            Some(
                TpmtHaBuf::new(alg, cmd.auth_policy.as_slice())
                    .ok_or_else(|| TpmRc::SIZE.with(Position::parameter(1)))?,
            )
        }
    };

    match handle {
        Handle::RH_OWNER => engine.state.nv.persistent.owner_policy = policy,
        Handle::RH_ENDORSEMENT => engine.state.nv.persistent.endorsement_policy = policy,
        Handle::RH_LOCKOUT => engine.state.nv.persistent.lockout_policy = policy,
        Handle::RH_PLATFORM => {
            engine.state.nv.persistent.orderly_state = None;
            engine.state.nv.clear.platform_policy = policy;
        }
        _ => unreachable!(),
    }

    marshal_empty_response_with_sessions(engine, &sessions, rsp_body)
}

/// Handles `TPM2_Clear` (Part 3, Section 24.6).
pub(crate) fn clear<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = Clear::unmarshal_handles(&mut body)?;
    let handle = raw_handles[0];
    let (expected_auth, da_exempt) = hierarchy_auth_info(engine, handle, false)?;

    let mut sessions = parse_sessions(
        TpmCc::Clear,
        tag,
        &mut body,
        &raw_handles,
        1,
        &engine.state.sessions,
    )?;
    engine.verify_auth_session(&mut sessions, 0, expected_auth, da_exempt)?;
    engine.verify_non_auth_sessions(&mut sessions)?;
    let handles = to_entity_handles(raw_handles);
    let _cmd: Clear = unmarshal_command(&handles, body)?;

    if engine.state.nv.persistent.disable_clear {
        return Err(TpmRc::DISABLED);
    }

    // Compute `pcrUpdateCounter + 1` and generate all replacement secrets
    // before mutating state so counter overflow or an RNG failure latches
    // failure mode without leaving partially cleared state behind.
    let next_pcr_counter = engine
        .state
        .nv
        .reset
        .pcr_update_counter
        .checked_add(1)
        .ok_or(TpmRc::FAILURE)?;
    let mut new_sp_seed = Zeroizing::new([0u8; PRIMARY_SEED_SIZE]);
    let mut new_sh_proof = Zeroizing::new([0u8; PROOF_SIZE]);
    let mut new_eh_proof = Zeroizing::new([0u8; PROOF_SIZE]);
    engine
        .state
        .rng
        .fill_bytes(&mut *new_sp_seed)
        .map_err(|_| TpmRc::FAILURE)?;
    engine
        .state
        .rng
        .fill_bytes(&mut *new_sh_proof)
        .map_err(|_| TpmRc::FAILURE)?;
    engine
        .state
        .rng
        .fill_bytes(&mut *new_eh_proof)
        .map_err(|_| TpmRc::FAILURE)?;

    // Pre-validate all NV Index and persistent object headers before deleting
    // anything so `NV_UNAVAILABLE` / `NV_RATE` or a pre-mutation storage fault
    // leaves NV and in-memory state completely untouched (Part 3 §24.6.1).
    engine.nv_precheck_owner_indices()?;
    engine.nv_precheck_owner_persistent_objects()?;
    engine.nv_delete_owner_indices()?;
    engine.nv_delete_owner_persistent_objects()?;

    // Commit TPM2_Clear state transitions (Part 3, Section 24.6). Note that
    // `clearCount` is preserved (it only resets on TPM Reset).
    engine.state.nv.persistent.orderly_state = None;
    engine.state.nv.clear.sh_enable = true;
    engine.state.nv.clear.eh_enable = true;

    engine.state.nv.persistent.reset_count = 0;
    engine.state.nv.reset.restart_count = 0;
    engine.state.nv.reset.pcr_update_counter = next_pcr_counter;

    engine.state.clock_ms = 0;
    engine.state.nv.orderly.clock = 0;
    engine.state.nv.orderly.clock_safe = true;

    engine.state.nv.persistent.sp_seed.zeroize();
    engine.state.nv.persistent.sh_proof.zeroize();
    engine.state.nv.persistent.eh_proof.zeroize();
    engine.state.nv.persistent.sp_seed = *new_sp_seed;
    engine.state.nv.persistent.sh_proof = *new_sh_proof;
    engine.state.nv.persistent.eh_proof = *new_eh_proof;

    let _ = engine.state.nv.persistent.set_owner_auth(&[]);
    let _ = engine.state.nv.persistent.set_endorsement_auth(&[]);
    let _ = engine.state.nv.persistent.set_lockout_auth(&[]);
    engine.state.nv.persistent.owner_policy = None;
    engine.state.nv.persistent.endorsement_policy = None;
    engine.state.nv.persistent.lockout_policy = None;

    engine.state.objects.retain(|obj| {
        !matches!(
            obj.hierarchy.normalize_hierarchy(),
            Handle::RH_OWNER | Handle::RH_ENDORSEMENT
        )
    });

    // TODO: reset `audit_counter` and dictionary-attack (DA) lockout parameters
    // (`failedTries`, `lockoutRecovery`, `recoveryTime`, `maxTries`).

    marshal_empty_response_with_sessions(engine, &sessions, rsp_body)
}
