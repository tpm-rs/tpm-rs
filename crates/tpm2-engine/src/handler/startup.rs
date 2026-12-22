use crate::Platform;
use crate::secret_sizes::{PRIMARY_SEED_SIZE, PROOF_SIZE};
use crate::storage::IndexState;
use crate::{Engine, req_resp::RequestThenResponse};
#[allow(unused_imports)]
use tpm2::TpmCc;
use tpm2::errors::{Position, TpmRc};

/// Custom value matching the TCG reference code implementation indicating that no orderly shutdown
/// state is currently saved.
const SU_NONE_VALUE: u16 = 0xFFFF;

/// Custom value matching the TCG reference code implementation indicating that the dictionary attack
/// lockout parameters were updated before shutdown.
const SU_DA_USED_VALUE: u16 = 0xFFFF - 1;

/// Flag bit matching the TCG reference code implementation. It is combined with the orderly
/// state representation in NV storage to indicate that the TPM has not yet received a startup
/// command (`_TPM_Init`).
const PRE_STARTUP_FLAG: u16 = 0x8000;

/// Flag bit matching the TCG reference code implementation. It is combined with the orderly
/// state representation in NV storage to indicate that the startup command was processed at Locality 3.
const STARTUP_LOCALITY_3: u16 = 0x4000;

/// `TPM_SU_CLEAR`.
const TPM_SU_CLEAR: u16 = 0x0000;

/// `TPM_SU_STATE`.
const TPM_SU_STATE: u16 = 0x0001;

fn is_orderly(value: u16) -> bool {
    value < SU_DA_USED_VALUE
}

/// Handles `TPM2_Startup`.
///
/// Follows the PC Client restriction that only localities 0 and 3 may execute
/// `TPM2_Startup`, and requires `TPM2_Startup(TPM_SU_STATE)` (TPM Resume) to
/// match the startup locality of the previous boot cycle.
pub(crate) fn startup<P: Platform>(
    engine: &mut Engine<'_, P>,
    request_response: RequestThenResponse<'_, '_>,
) -> Result<(), TpmRc> {
    // A second TPM2_Startup is rejected before its parameters are examined (`ExecCommand.c`).
    if engine.state.initialized {
        return Err(TpmRc::INITIALIZE);
    }

    let mut request = request_response;
    let startup_type = request
        .try_unmarshal::<u16>()
        .map_err(|e| e.with_position(Position::parameter(1)))?;
    // `TPM_SU_Unmarshal` only accepts TPM_SU_CLEAR and TPM_SU_STATE; this is a parameter
    // unmarshaling error, reported before any NV or locality check of the command action.
    if startup_type != TPM_SU_CLEAR && startup_type != TPM_SU_STATE {
        return Err(TpmRc::VALUE.with(Position::parameter(1)));
    }
    if request.remaining_bytes() != 0 {
        return Err(TpmRc::SIZE.to_rc());
    }

    // 1. Validate startup rules & handle flags/localities
    let prev_orderly_state = engine.validate_startup_state(startup_type)?;

    engine.state.nv.persistent.orderly_state = prev_orderly_state;
    engine.state.prev_orderly_state = prev_orderly_state;

    // Select the startup kind (`Startup.c`): TPM Restart / Resume require a previous
    // Shutdown(STATE) whose saved state was recovered (`g_nvOk`); Shutdown(CLEAR) followed by
    // Startup(CLEAR), no orderly shutdown, or unrecoverable state data is a TPM Reset.
    let kind = if prev_orderly_state == TPM_SU_STATE && engine.state.g_nv_ok {
        if startup_type == TPM_SU_STATE {
            StartupKind::Resume
        } else {
            StartupKind::Restart
        }
    } else {
        StartupKind::Reset
    };

    engine.nv_load_persistent_max_counter()?;

    if is_orderly(prev_orderly_state) {
        engine.nv_load_persistent_da_timers()?;
    }

    // `TimeStartup`: after an unorderly shutdown the clock may have rolled back. TPM 2.0 Part
    // 1, "Clock": "To indicate that a value reported in Clock may be a repeat of a previously
    // reported value, a flag (*safe*) is CLEAR after a non-orderly shutdown. After the next NV
    // update of *Clock,* safe is SET to indicate that *Clock* is not a repeat." As in the
    // references (`TimeStartup()` before `DAStartup()`), this is done before the time update
    // of the state transition below, whose NV update of Clock (e.g. after a long power-on
    // before TPM2_Startup) SETs it again.
    if !is_orderly(prev_orderly_state) {
        engine.state.nv.orderly.clock_safe = false;
    }

    // 2. Perform state updates on reset/restart counters
    engine.perform_startup_state_transition(kind, prev_orderly_state)?;

    // 3. As in the reference code: `CryptStartup()` reseeds the DRBG restored from NV at
    // `_TPM_Init` (whatever the shutdown was) or instantiates it (`CryptRandStartup()`) and,
    // on TPM Reset, draws a new commit nonce; `HierarchyStartup()` then draws nullProof and
    // nullSeed. The DRBG state is not written to NV here.
    {
        engine.crypt_rand_startup()?;
        if kind == StartupKind::Reset {
            let mut nonce = [0u8; crate::engine::COMMIT_NONCE_SIZE];
            engine.crypt_random_generate(&mut nonce)?;
            engine.state.nv.reset.commit_nonce = nonce;
            let mut value = [0u8; 64];
            engine.crypt_random_generate(&mut value[..PROOF_SIZE])?;
            engine.state.nv.reset.null_proof = value;
            engine.state.nv.reset.null_proof_size = PROOF_SIZE as u16;
            let mut value = [0u8; 64];
            engine.crypt_random_generate(&mut value[..PRIMARY_SEED_SIZE])?;
            engine.state.nv.reset.null_seed = value;
            engine.state.nv.reset.null_seed_size = PRIMARY_SEED_SIZE as u16;
        }
    }

    engine.state.nv.persistent.orderly_state = SU_NONE_VALUE;
    engine.nv_sync_persistent_orderly_state()?;
    engine.state.pcr_reconfig = false;

    engine.state.initialized = true;

    // `HierarchyStartup`: phEnable is SET on any startup. On TPM Reset / Restart the
    // platform authorization is cleared and the other hierarchies are enabled; on TPM Resume
    // the saved `STATE_CLEAR_DATA` values are kept.
    engine.state.ph_enable = true;
    if kind != StartupKind::Resume {
        engine.state.nv.clear.sh_enable = true;
        engine.state.nv.clear.eh_enable = true;
        engine.state.nv.clear.ph_enable_nv = true;
        // Part 1, "Read-Only Mode of Operation": "A TPM exits Read-Only mode if the TPM
        // receives a `TPM2_Startup()` for TPM Reset or TPM Restart. However Read-Only mode
        // will remain enabled during TPM Resume."
        engine.state.nv.clear.read_only = false;
        engine.state.nv.clear.platform_auth = crate::owned::OwnedAuth::default();
        engine.state.nv.clear.platform_policy = crate::owned::OwnedDigest::default();
        engine.state.nv.clear.platform_alg = None;

        // `PCRStartup`: PCR authValues are only preserved on TPM Resume.
        engine.state.nv.clear.pcr_auth_value = crate::owned::OwnedAuth::default();
    }
    engine.pcr_startup(kind)?;
    // `ActStartup()`: TPM Reset/Restart zero the ACTs and their policies, TPM Resume restores
    // the state saved by TPM2_Shutdown(TPM_SU_STATE); from now on the ACTs count down.
    engine.state.act.startup(if kind == StartupKind::Resume {
        crate::act::ActStartupKind::Resume
    } else {
        crate::act::ActStartupKind::ResetOrRestart
    });
    // `SessionStartup`: saved session contexts survive TPM Restart and Resume, but not a
    // TPM Reset. Loaded sessions never survive.
    if kind == StartupKind::Reset {
        for sess in engine.state.nv.reset.saved_sessions.iter_mut() {
            *sess = None;
        }
    }
    // `CommandAuditStartup`: the command audit digest survives TPM Restart and Resume (it is
    // part of the saved `STATE_RESET_DATA`) and is cleared on TPM Reset.
    if kind == StartupKind::Reset {
        engine.state.nv.reset.command_audit_digest = crate::owned::OwnedDigest::default();
    }
    for obj in engine.state.transient_objects.iter_mut() {
        *obj = None;
    }
    for sess in engine.state.active_sessions.iter_mut() {
        *sess = None;
    }
    for seq in engine.state.active_sequences.iter_mut() {
        *seq = None;
    }
    engine.state.drtm_handle = tpm2::Handle::RH_UNASSIGNED.0;

    // `NvEntityStartup`: reload the orderly-Index RAM from its NV copy on every startup (the
    // orderly Indices revert to their state at the last save, e.g. the last TPM2_Shutdown),
    // then, except on TPM Resume, clear the per-boot NV index attributes.
    crate::storage::orderly_ram::restore(&mut engine.state.nv.index).map_err(|_| TpmRc::FAILURE)?;
    if kind != StartupKind::Resume {
        engine.nv_entity_startup(
            kind == StartupKind::Reset,
            prev_orderly_state == SU_NONE_VALUE,
        )?;
    }

    // The saved TPM_SU_STATE data has been consumed (or is stale): release its NV space.
    engine.delete_state_data();

    // Read the platform unique value that is used as VENDOR_PERMANENT (`g_platformUniqueDetails`).
    // Matches `_plat__GetUnique(1, sizeof(g_platformUniqueDetails.t.buffer), g_platformUniqueDetails.t.buffer)` in `StartupCommands.c` / `Unique.c`.
    if engine.state.platform_unique_details.get_size() == 0 {
        const NOT_REALLY_UNIQUE: &[u8] = b"This is not really a unique value. A real unique value should be generated by the platform.";
        let mut buf = [0u8; 48];
        let mut i = 0;
        while i < 48 {
            buf[47 - i] = NOT_REALLY_UNIQUE[i];
            i += 1;
        }
        if let Ok(auth) = crate::owned::OwnedAuth::from_bytes(&buf) {
            engine.state.platform_unique_details = auth;
        }
    }

    // C `TPM2_Startup()`: "This can be reset after the first completion of a TPM2_Startup()
    // after a power loss."
    engine.state.power_was_lost = false;

    let _response = request.into_response();
    Ok(())
}

impl<P: Platform> Engine<'_, P> {
    pub(crate) fn nv_sync_persistent_reset_count(&mut self) -> Result<(), TpmRc> {
        self.state
            .nv
            .index
            .write_reserved(
                crate::storage::nv::NvHeader::RESET_COUNT_OFFSET,
                &self.state.nv.persistent.reset_count.to_be_bytes(),
            )
            .map_err(|_| TpmRc::FAILURE)?;
        Ok(())
    }
    fn nv_sync_persistent_total_reset_count(&mut self) -> Result<(), TpmRc> {
        self.state
            .nv
            .index
            .write_reserved(
                crate::storage::nv::NvHeader::TOTAL_RESET_COUNT_OFFSET,
                &self.state.nv.persistent.total_reset_count.to_be_bytes(),
            )
            .map_err(|_| TpmRc::FAILURE)?;
        Ok(())
    }
    pub(crate) fn nv_sync_persistent_orderly_state(&mut self) -> Result<(), TpmRc> {
        self.state
            .nv
            .index
            .write_reserved(
                crate::storage::nv::NvHeader::ORDERLY_STATE_OFFSET,
                &self.state.nv.persistent.orderly_state.to_be_bytes(),
            )
            .map_err(|_| TpmRc::FAILURE)?;
        Ok(())
    }

    /// Persists the monotonic NV `max_counter` (`s_maxCounter`, 8 bytes at offset 16) to non-volatile storage.
    pub(crate) fn nv_sync_persistent_max_counter(&mut self) -> Result<(), TpmRc> {
        self.state
            .nv
            .index
            .write_reserved(
                crate::storage::nv::NvHeader::MAX_COUNTER_OFFSET,
                &self.state.nv.persistent.max_counter.to_be_bytes(),
            )
            .map_err(|_| TpmRc::FAILURE)?;
        Ok(())
    }

    /// Loads the monotonic NV `max_counter` (`s_maxCounter`, 8 bytes at offset 16) from non-volatile storage.
    pub(crate) fn nv_load_persistent_max_counter(&mut self) -> Result<(), TpmRc> {
        let mut buf = [0u8; 8];
        if self
            .state
            .nv
            .index
            .read_reserved(crate::storage::nv::NvHeader::MAX_COUNTER_OFFSET, &mut buf)
            .is_ok()
        {
            let nv_val = u64::from_be_bytes(buf);
            if nv_val > self.state.nv.persistent.max_counter {
                self.state.nv.persistent.max_counter = nv_val;
            }
        }
        Ok(())
    }

    /// Marks the TPM orderly state (`gp.orderlyState`) to be cleared at the end of command execution
    /// (`NvClearOrderly()` in `NV_spt.c`). Fails with `TPM_RC_NV_UNAVAILABLE` if the TPM is currently
    /// in an orderly state (`< SU_DA_USED_VALUE`) and NV storage is unavailable.
    pub(crate) fn nv_clear_orderly(&mut self) -> Result<(), TpmRc> {
        if self.state.nv.persistent.orderly_state < SU_DA_USED_VALUE && !self.state.nv_available {
            return Err(TpmRc::NV_UNAVAILABLE);
        }
        self.state.clear_orderly = true;
        Ok(())
    }

    /// Fails with `TPM_RC_NV_UNAVAILABLE` if NV storage is currently unavailable, regardless of the
    /// orderly state (`RETURN_IF_NV_IS_NOT_AVAILABLE` in `NV.h`).
    ///
    /// Unlike [`Self::nv_clear_orderly`] (`RETURN_IF_ORDERLY`), which only needs NV when the orderly
    /// flag still has to be cleared, this check must be used by every command that writes persistent
    /// state to NV (hierarchy auths/policies/seeds, DA parameters, `disableClear`, the clock, ...).
    /// It does not modify the orderly state.
    pub(crate) fn return_if_nv_is_not_available(&self) -> Result<(), TpmRc> {
        if !self.state.nv_available {
            return Err(TpmRc::NV_UNAVAILABLE);
        }
        Ok(())
    }

    /// Persists the dictionary attack `failed_tries` counter (4 bytes at offset 32) to non-volatile storage.
    pub(crate) fn nv_sync_persistent_failed_tries(&mut self) -> Result<(), TpmRc> {
        self.state
            .nv
            .index
            .write_reserved(
                crate::storage::nv::NvHeader::FAILED_TRIES_OFFSET,
                &self.state.nv.persistent.failed_tries.to_be_bytes(),
            )
            .map_err(|_| TpmRc::FAILURE)?;
        Ok(())
    }

    /// Persists the dictionary attack recovery timers (`go.selfHealTimer`, `go.lockoutTimer`, 16 bytes at offset 112) to non-volatile storage.
    pub(crate) fn nv_sync_persistent_da_timers(&mut self) -> Result<(), TpmRc> {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&self.state.nv.orderly.self_heal_timer.to_be_bytes());
        buf[8..16].copy_from_slice(&self.state.nv.orderly.lockout_timer.to_be_bytes());
        self.state
            .nv
            .index
            .write_reserved(crate::storage::nv::NvHeader::SELF_HEAL_TIMER_OFFSET, &buf)
            .map_err(|_| TpmRc::FAILURE)?;
        Ok(())
    }

    /// Loads the dictionary attack recovery timers (`go.selfHealTimer`, `go.lockoutTimer`, 16 bytes at offset 112) from non-volatile storage.
    pub(crate) fn nv_load_persistent_da_timers(&mut self) -> Result<(), TpmRc> {
        let mut buf = [0u8; 16];
        if self
            .state
            .nv
            .index
            .read_reserved(
                crate::storage::nv::NvHeader::SELF_HEAL_TIMER_OFFSET,
                &mut buf,
            )
            .is_ok()
        {
            let mut sh_bytes = [0u8; 8];
            let mut lo_bytes = [0u8; 8];
            sh_bytes.copy_from_slice(&buf[0..8]);
            lo_bytes.copy_from_slice(&buf[8..16]);
            self.state.nv.orderly.self_heal_timer = i64::from_be_bytes(sh_bytes);
            self.state.nv.orderly.lockout_timer = i64::from_be_bytes(lo_bytes);
        }
        Ok(())
    }

    /// Validates NV availability, locality, and orderly flags (the input validation of
    /// `TPM2_Startup` in `Startup.c`) and returns the previous orderly state with the startup
    /// modifier flags removed (`g_prevOrderlyState`).
    fn validate_startup_state(&mut self, startup_type: u16) -> Result<u16, TpmRc> {
        // The command needs NV update (`RETURN_IF_NV_IS_NOT_AVAILABLE`).
        self.return_if_nv_is_not_available()?;

        let mut locality = self.state.locality;

        if locality != 0 && locality != 3 {
            return Err(TpmRc::LOCALITY);
        }
        // If there was an H-CRTM, treat the startup as being at locality 0.
        if self.state.drtm_pre_startup {
            locality = 0;
        }
        self.state.startup_locality_3 = locality == 3;

        self.state.da_used = self.state.nv.persistent.orderly_state == SU_DA_USED_VALUE;
        if self.state.da_used {
            self.state.nv.persistent.orderly_state = SU_NONE_VALUE;
        }

        let mut prev_orderly_state = self.state.nv.persistent.orderly_state;

        if is_orderly(prev_orderly_state) {
            prev_orderly_state &= !(PRE_STARTUP_FLAG | STARTUP_LOCALITY_3);
        }

        if startup_type == TPM_SU_STATE {
            // There must have been a prior TPM2_Shutdown(STATE).
            if prev_orderly_state != TPM_SU_STATE {
                return Err(TpmRc::VALUE.with(Position::parameter(1)));
            }
            // The state saved by TPM2_Shutdown(STATE) must have been recovered.
            if !self.state.g_nv_ok {
                return Err(TpmRc::NV_UNINITIALIZED);
            }
            // For Resume, the H-CRTM has to be the same as the previous boot.
            if self.state.drtm_pre_startup
                != ((self.state.nv.persistent.orderly_state & PRE_STARTUP_FLAG) != 0)
            {
                return Err(TpmRc::VALUE.with(Position::parameter(1)));
            }
            if self.state.startup_locality_3
                != ((self.state.nv.persistent.orderly_state & STARTUP_LOCALITY_3) != 0)
            {
                return Err(TpmRc::LOCALITY);
            }
        }

        Ok(prev_orderly_state)
    }

    /// Transitions reset_count, restart_count, and total_reset_count based on the startup kind.
    fn perform_startup_state_transition(
        &mut self,
        kind: StartupKind,
        prev_orderly_state: u16,
    ) -> Result<(), TpmRc> {
        // `DAStartup()` (`ACCUMULATE_SELF_HEAL_TIMER`): only when the timer was reset by a power
        // on (`if(_plat__TimerWasReset())`) are the timers rebased onto the new *Time*: to 0 after
        // an unorderly shutdown, else by the *Time* of the shutdown (`s_selfHealTimer -=
        // go.time;`). Otherwise *Time* kept running and the timers stay valid.
        if self.state.timer_was_reset {
            self.state.timer_was_reset = false;
            if !is_orderly(prev_orderly_state) {
                self.state.nv.orderly.self_heal_timer = 0;
                self.state.nv.orderly.lockout_timer = 0;
            } else {
                let shutdown_time = self.state.nv.orderly.shutdown_time_ms as i64;
                self.state.nv.orderly.self_heal_timer = self
                    .state
                    .nv
                    .orderly
                    .self_heal_timer
                    .saturating_sub(shutdown_time);
                self.state.nv.orderly.lockout_timer = self
                    .state
                    .nv
                    .orderly
                    .lockout_timer
                    .saturating_sub(shutdown_time);
            }
        }

        if self.state.nv.persistent.lockout_recovery == 0
            && !self.state.nv.persistent.lockout_auth_enabled
        {
            self.state.nv.persistent.lockout_auth_enabled = true;
            // NV_SYNC_PERSISTENT(lockOutAuthEnabled)
            self.save_hierarchy_auths();
        }

        if self.state.nv.persistent.recovery_time != 0
            && self.state.nv.persistent.failed_tries < self.state.nv.persistent.max_tries
            && !is_orderly(prev_orderly_state)
            && self.state.da_used
        {
            self.state.nv.persistent.failed_tries =
                self.state.nv.persistent.failed_tries.saturating_add(1);
            self.state.da_used = false;
            self.nv_sync_persistent_failed_tries()?;
        }
        // "Before Startup, the TPM will not do clock updates. At startup, need to do a time
        // update which will do the DA update." (`DAStartup()` ends with `TimeUpdate()`, which
        // also starts a new time epoch if the timer was stopped by a power on.)
        self.time_update();

        match kind {
            StartupKind::Resume => {
                self.state.nv.reset.restart_count += 1;
            }
            StartupKind::Restart => {
                self.state.nv.reset.clear_count += 1;
                self.state.nv.reset.restart_count += 1;
            }
            StartupKind::Reset => {
                // `HierarchyStartup`: nullProof and nullSeed are regenerated on every TPM Reset.
                // `CryptStartup(SU_RESET)`: a new secret commit nonce is generated and all
                // outstanding commitments are dropped, so commit values (`r`) are
                // unpredictable and never repeat across TPM Resets. These values are drawn
                // after `CryptRandStartup()`, in the order of the reference code (see
                // `Self::startup`).
                self.state.nv.reset.commit_counter = 0;
                self.state.nv.reset.commit_array = [0u8; 16];

                self.state.nv.reset.clear_count = 0;
                self.state.nv.persistent.reset_count += 1;
                self.nv_sync_persistent_reset_count()?;

                self.state.nv.persistent.total_reset_count = self
                    .state
                    .nv
                    .persistent
                    .total_reset_count
                    .checked_add(1)
                    .ok_or(TpmRc::FAILURE)?;
                self.nv_sync_persistent_total_reset_count()?;
                self.state.nv.reset.restart_count = 0;
            }
        }
        Ok(())
    }

    /// Initializes the PCRs at `TPM2_Startup` (`PCRStartup` in `PCR.c`).
    ///
    /// - The PCR update counter (`pcrUpdateCounter`) is cleared on TPM Reset only. It survives
    ///   TPM Restart and TPM Resume because saved policy sessions do (TPM 2.0 Part 1, "Other
    ///   Volatile State": *pcrUpdateCounter* "is not reset until the context protections for
    ///   saved session contexts are changed").
    /// - Every PCR that is not restored from saved state is reinitialized, and that counts as a
    ///   PCR change ([`Self::pcr_changed`]). A policy session that ran `TPM2_PolicyPCR` before
    ///   a TPM Restart therefore sees `TPM_RC_PCR_CHANGED` afterwards.
    /// - On TPM Resume only the state-saved PCRs (0-15) keep their values.
    /// - After an H-CRTM event before Startup, the H-CRTM PCR keeps its value on TPM Reset and
    ///   TPM Restart (it still counts as changed, as in the C reference).
    fn pcr_startup(&mut self, kind: StartupKind) -> Result<(), TpmRc> {
        use crate::pcr::{HCRTM_PCR, PcrState, pcr_count};
        use tpm2::{Locality, TpmiAlgHash, TpmlDigestValues, TpmtHa};

        if kind == StartupKind::Reset {
            self.state.nv.reset.pcr_update_counter = 0;
        }
        let is_resume = kind == StartupKind::Resume;
        let keep_hcrtm = !is_resume && self.state.drtm_pre_startup;
        let mut hcrtm_saved = [[0u8; TpmiAlgHash::MAX_DIGEST_BYTES]; TpmlDigestValues::CAP];
        let mut hcrtm_lens = [0usize; TpmlDigestValues::CAP];
        if keep_hcrtm {
            for (i, &alg) in TpmiAlgHash::ALL.iter().enumerate() {
                if let Some(src) = self.state.pcrs.read(alg, HCRTM_PCR) {
                    let digest = src.digest();
                    let len = digest.len().min(TpmiAlgHash::MAX_DIGEST_BYTES);
                    hcrtm_saved[i][..len].copy_from_slice(&digest[..len]);
                    hcrtm_lens[i] = len;
                }
            }
        }

        let startup_locality = if self.state.startup_locality_3 {
            Locality::THREE
        } else {
            Locality::ZERO
        };
        self.state.pcrs.reset(startup_locality);
        if is_resume {
            self.state.pcrs.restore(&self.state.nv.clear.pcr_save);
        } else if keep_hcrtm {
            for (i, &alg) in TpmiAlgHash::ALL.iter().enumerate() {
                let len = hcrtm_lens[i];
                if len > 0
                    && let Some(ha) = TpmtHa::new(alg, &hcrtm_saved[i][..len])
                {
                    let _ = self.state.pcrs.write(HCRTM_PCR, ha);
                }
            }
        }

        let num_pcrs = pcr_count(&self.state.pcrs);
        for pcr in 0..num_pcrs {
            let Some(attrs) = self.state.pcrs.attributes(pcr) else {
                break;
            };
            if !(is_resume && attrs.save_state) {
                self.pcr_changed(pcr)?;
            }
        }
        Ok(())
    }

    /// Applies the per-boot NV index attribute rules to every defined NV index
    /// (`NvEntityStartup` / `NvSetStartupAttributes` in `NvDynamic.c`); called on TPM Reset and
    /// TPM Restart, not on TPM Resume:
    /// - `TPMA_NV_READLOCKED` is cleared;
    /// - for non-counter indices, `TPMA_NV_WRITTEN` is cleared if `TPMA_NV_CLEAR_STCLEAR` is SET,
    ///   or if `TPMA_NV_ORDERLY` is SET and this is a TPM Reset;
    /// - `TPMA_NV_WRITELOCKED` is cleared if the index is unwritten or lacks
    ///   `TPMA_NV_WRITEDEFINE`;
    /// - after a startup without a preceding `TPM2_Shutdown` (`unorderly`: `g_prevOrderlyState ==
    ///   SU_NONE_VALUE`), the low `ORDERLY_BITS` of every orderly counter are set ("Set the lower
    ///   bits in an orderly counter to 1 for a non-orderly startup"): its value was just restored
    ///   from the NV copy, which is saved at least every `MAX_ORDERLY_COUNT + 1` increments, so
    ///   the counter stays above every value it reported. The NV copy is not written.
    fn nv_entity_startup(&mut self, is_reset: bool, unorderly: bool) -> Result<(), TpmRc> {
        use crate::storage::IndexState;
        use tpm2::{Marshal, TpmaNv};
        const HEADER_MAX: usize = tpm2::Tpm2bAuth::MAX_SIZE + tpm2::Tpm2bNvPublic::MAX_SIZE;
        let storage = &mut self.state.nv.index;
        let toc = storage.items().map_err(|_| TpmRc::FAILURE)?;
        for item in toc.iter().filter(|item| item.in_use != 0) {
            if (item.handle >> 24) != tpm2::TpmHt::NVIndex as u32 {
                continue;
            }
            let read_len = core::cmp::min(item.data_size as usize, HEADER_MAX);
            let mut buf = [0u8; HEADER_MAX];
            if storage
                .read_item(item.handle, 0, &mut buf[..read_len])
                .is_err()
            {
                continue;
            }
            let Ok((data_at, nv_public, nv_auth, _)) =
                crate::handler::nv_storage::unmarshal_nv_header(&buf[..read_len])
            else {
                continue;
            };
            let original = nv_public.attributes;
            let mut attributes = original;
            attributes.remove(TpmaNv::READLOCKED);
            let is_counter = attributes.get_index_type() == Ok(tpm2::TpmNt::Counter);
            if !is_counter
                && (attributes.contains(TpmaNv::CLEAR_STCLEAR)
                    || (attributes.contains(TpmaNv::ORDERLY) && is_reset))
            {
                attributes.remove(TpmaNv::WRITTEN);
            }
            if !attributes.contains(TpmaNv::WRITTEN) || !attributes.contains(TpmaNv::WRITEDEFINE) {
                attributes.remove(TpmaNv::WRITELOCKED);
            }
            if unorderly
                && is_counter
                && attributes.contains(TpmaNv::ORDERLY)
                && attributes.contains(TpmaNv::WRITTEN)
            {
                // `counter |= MAX_ORDERLY_COUNT` on the value restored from the NV copy.
                let mut counter = [0u8; 8];
                storage
                    .read_item(item.handle, data_at as u16, &mut counter)
                    .map_err(|_| TpmRc::FAILURE)?;
                let value =
                    u64::from_be_bytes(counter) | crate::handler::nv_storage::MAX_ORDERLY_COUNT;
                storage
                    .write_item(item.handle, data_at as u16, &value.to_be_bytes())
                    .map_err(|_| TpmRc::FAILURE)?;
            }
            if attributes == original {
                continue;
            }
            let mut updated_public = nv_public;
            updated_public.attributes = attributes;
            let mut write_buf = [0u8; HEADER_MAX];
            let len = crate::handler::nv_storage::marshal_nv_header(
                &nv_auth,
                &updated_public.as_tpm2b(),
                &mut write_buf,
            )?;
            storage
                .write_item(item.handle, 0, &write_buf[..len])
                .map_err(|_| TpmRc::FAILURE)?;
        }
        Ok(())
    }
}

/// The three kinds of `TPM2_Startup` (`STARTUP_TYPE` in the C reference).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartupKind {
    /// TPM Reset (`SU_RESET`): no orderly `TPM_SU_STATE` shutdown preceded this startup.
    Reset,
    /// TPM Restart (`SU_RESTART`): `TPM2_Shutdown(TPM_SU_STATE)` + `TPM2_Startup(TPM_SU_CLEAR)`.
    Restart,
    /// TPM Resume (`SU_RESUME`): `TPM2_Shutdown(TPM_SU_STATE)` + `TPM2_Startup(TPM_SU_STATE)`.
    Resume,
}
