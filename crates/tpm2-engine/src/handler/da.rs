//! Dictionary Attack command handlers (`TPM2_DictionaryAttackLockReset` and
//! `TPM2_DictionaryAttackParameters`, Part 3 Section 25).

use tpm2::commands::{DictionaryAttackLockReset, DictionaryAttackParameters};
use tpm2::errors::TpmRc;
use tpm2::{Locality, TpmiStCommandTag, UnmarshalCommand};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::platform::Platform;
use crate::session::{marshal_empty_response_with_sessions, parse_sessions, require_single_auth};

/// Handles `TPM2_DictionaryAttackLockReset` (Part 3, Section 25.2).
pub(crate) fn dictionary_attack_lock_reset<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = DictionaryAttackLockReset::unmarshal_handles(&mut body)?;
    let lock_handle = raw_handles[0];

    let sessions = parse_sessions(tag, &mut body, 1, &engine.state.sessions)?;
    let auth = require_single_auth(&sessions)?;
    engine.authorize_hierarchy_password(lock_handle, auth, 1)?;

    let handles = to_entity_handles(raw_handles);
    let _cmd: DictionaryAttackLockReset = unmarshal_command(&handles, body)?;

    engine.state.nv.persistent.failed_tries = 0;

    marshal_empty_response_with_sessions(&sessions, rsp_body)
}

/// Handles `TPM2_DictionaryAttackParameters` (Part 3, Section 25.3).
pub(crate) fn dictionary_attack_parameters<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = DictionaryAttackParameters::unmarshal_handles(&mut body)?;
    let lock_handle = raw_handles[0];

    let sessions = parse_sessions(tag, &mut body, 1, &engine.state.sessions)?;
    let auth = require_single_auth(&sessions)?;
    engine.authorize_hierarchy_password(lock_handle, auth, 1)?;

    let handles = to_entity_handles(raw_handles);
    let cmd: DictionaryAttackParameters = unmarshal_command(&handles, body)?;

    // Per TPM 2.0 Errata (`DictionaryAttackParameters.c`): update DA
    // parameters while leaving `failed_tries` unchanged.
    let persistent = &mut engine.state.nv.persistent;
    persistent.max_tries = cmd.new_max_tries;
    persistent.recovery_time = cmd.new_recovery_time;
    persistent.lockout_recovery = cmd.lockout_recovery;

    marshal_empty_response_with_sessions(&sessions, rsp_body)
}
