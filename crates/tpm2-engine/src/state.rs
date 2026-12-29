//! Volatile and non-volatile TPM state.

use tpm2::crypto::{CryptoError, Rng, backend::Random};
use tpm2::errors::TpmRc;
use tpm2::{
    AlgSym, Handle, Locality, Name, TpmCc, TpmHt, TpmSe, TpmiAlgHash, TpmtHa, TpmtHaBuf, TpmtSymDef,
};
use zeroize::{Zeroize, Zeroizing};

use crate::object::{AuthBuf, ObjectStore};
use crate::pcr::PcrState;
use crate::platform::{Platform, SlotStorage};

/// Byte length of hierarchy proofs (`shProof`, `ehProof`, `phProof`, `nullProof`),
/// sized to the larger of the largest enabled hash digest or twice the largest
/// enabled symmetric key size (Part 1 §11.5).
pub const PROOF_SIZE: usize = if TpmiAlgHash::MAX_DIGEST_BYTES >= 2 * AlgSym::MAX_KEY_BYTES {
    TpmiAlgHash::MAX_DIGEST_BYTES
} else {
    2 * AlgSym::MAX_KEY_BYTES
};

/// Byte length of primary seeds (`SPSeed`, `EPSeed`, `PPSeed`), sized to
/// [`PROOF_SIZE`] (`max(TpmiAlgHash::MAX_DIGEST_BYTES, 2 * AlgSym::MAX_KEY_BYTES)`,
/// Part 1 §11.4.1).
pub const PRIMARY_SEED_SIZE: usize = PROOF_SIZE;

const _: () = assert!(
    PRIMARY_SEED_SIZE >= TpmiAlgHash::MAX_DIGEST_BYTES
        && PRIMARY_SEED_SIZE >= 2 * AlgSym::MAX_KEY_BYTES
);

pub(crate) const SESSION_INDEX_MASK: u32 = 0x00FF_FFFF;

/// Non-volatile clock update granularity in milliseconds (`TPM_PT_CLOCK_UPDATE`,
/// `2^22` ms ≈ 69.9 minutes).
///
/// Whenever `Clock` crosses a multiple of this interval, the engine updates
/// [`OrderlyData::clock`] and sets [`OrderlyData::clock_safe`] to `true`.
pub const NV_CLOCK_UPDATE_INTERVAL: u64 = 1 << 22;

/// Diagnostic data recorded when the TPM enters failure mode.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FailureData {}

/// Policy-session state maintained for [`SessionKind::Policy`] and
/// [`SessionKind::Trial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyState {
    /// Running `policyDigest` tagged with the session's `authHash`.
    pub digest: TpmtHaBuf,
    /// Command code bound by `TPM2_PolicyCommandCode`, if any.
    pub command_code: Option<TpmCc>,
    /// Command parameter hash (`cpHashA`) bound by `TPM2_PolicySigned` /
    /// `TPM2_PolicySecret`, if any.
    pub cp_hash: Option<TpmtHaBuf>,
    /// Elapsed milliseconds since `_TPM_Init` when the policy session started.
    pub start_time: u64,
    /// Expiration timestamp in milliseconds (`0` = no timeout set).
    pub timeout: u64,
    /// `time_epoch` when the policy session's timing interval started.
    pub epoch: u32,
    /// Set by `TPM2_PolicyAuthValue` (clears `is_password_needed`).
    pub is_auth_value_needed: bool,
    /// Set by `TPM2_PolicyPassword` (clears `is_auth_value_needed`).
    pub is_password_needed: bool,
    /// `pcrUpdateCounter` captured by `TPM2_PolicyPCR` on non-trial sessions.
    pub pcr_counter: Option<u32>,
}

impl PolicyState {
    /// Creates a fresh policy state with a zeroed `policyDigest` for `auth_hash`.
    pub const fn new(auth_hash: TpmiAlgHash, start_time: u64, epoch: u32) -> Self {
        Self {
            digest: TpmtHaBuf::zeroed(auth_hash),
            command_code: None,
            cp_hash: None,
            start_time,
            timeout: 0,
            epoch,
            is_auth_value_needed: false,
            is_password_needed: false,
            pcr_counter: None,
        }
    }

    /// Resets policy evaluation state (`SessionResetPolicyData`, `TPM2_PolicyRestart`),
    /// zeroizing `policyDigest` and clearing bound constraints while preserving
    /// `start_time` and `epoch`.
    pub fn reset(&mut self) {
        self.digest.digest_mut().zeroize();
        self.command_code = None;
        if let Some(cp_hash) = &mut self.cp_hash {
            cp_hash.digest_mut().zeroize();
        }
        self.cp_hash = None;
        self.timeout = 0;
        self.is_auth_value_needed = false;
        self.is_password_needed = false;
        self.pcr_counter = None;
    }
}

impl Drop for PolicyState {
    fn drop(&mut self) {
        self.digest.digest_mut().zeroize();
        if let Some(cp_hash) = &mut self.cp_hash {
            cp_hash.digest_mut().zeroize();
        }
    }
}

/// Kind of active TPM session and its associated running digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionKind {
    /// HMAC session without the `audit` attribute.
    Hmac {
        /// Session authorization hash algorithm (`authHash`).
        auth_hash: TpmiAlgHash,
    },
    /// HMAC session with the `audit` attribute set.
    Audit {
        /// Running audit digest tagged with the session's `authHash`.
        digest: TpmtHaBuf,
        /// Whether this session is currently the TPM's exclusive audit session.
        exclusive: bool,
    },
    /// Policy session with its running `policyDigest` and policy state.
    Policy(PolicyState),
    /// Trial policy session with its running `policyDigest` and policy state.
    Trial(PolicyState),
}

/// Active TPM session stored in [`SessionStore`].
#[derive(Clone, Debug)]
pub struct Session {
    /// Session handle (`0x02xx_xxxx` for HMAC/audit, `0x03xx_xxxx` for policy/trial).
    pub handle: Handle,
    /// Session kind and running digest state.
    pub kind: SessionKind,
    /// Latest TPM-generated nonce (`nonceTPM`), zeroized on drop.
    pub nonce_tpm: AuthBuf,
    /// Derived session key (`sessionKey`), zeroized on drop.
    pub session_key: AuthBuf,
    /// Optional symmetric cipher parameters for parameter encryption/decryption.
    pub symmetric: Option<TpmtSymDef>,
    /// Bind value (`u1.boundEntity`) for bound HMAC sessions, zeroized on drop.
    pub bound_entity: Option<[u8; Name::MAX_BYTES]>,
    /// Whether the session was started with a DA-protected bind entity (`isDaBound`).
    pub is_da_bound: bool,
    /// Whether the session is DA-bound to `TPM_RH_LOCKOUT` (`isLockoutBound`).
    pub is_lockout_bound: bool,
}

impl Session {
    /// Constructs a [`Session`] with empty nonce/key and no bind or symmetric parameters.
    pub fn new(handle: Handle, kind: SessionKind) -> Self {
        Self {
            handle,
            kind,
            nonce_tpm: AuthBuf::default(),
            session_key: AuthBuf::default(),
            symmetric: None,
            bound_entity: None,
            is_da_bound: false,
            is_lockout_bound: false,
        }
    }

    /// Returns the session's authorization hash algorithm (`authHash`).
    pub const fn auth_hash(&self) -> TpmiAlgHash {
        match &self.kind {
            SessionKind::Hmac { auth_hash } => *auth_hash,
            SessionKind::Audit { digest, .. } => digest.hash_alg(),
            SessionKind::Policy(p) | SessionKind::Trial(p) => p.digest.hash_alg(),
        }
    }

    /// Returns whether this session is a trial policy session.
    pub const fn is_trial(&self) -> bool {
        matches!(self.kind, SessionKind::Trial(_))
    }

    /// Returns the policy state if this is a policy or trial session.
    pub const fn policy(&self) -> Option<&PolicyState> {
        match &self.kind {
            SessionKind::Policy(p) | SessionKind::Trial(p) => Some(p),
            _ => None,
        }
    }

    /// Returns a mutable reference to the policy state if this is a policy or trial session.
    pub fn policy_mut(&mut self) -> Option<&mut PolicyState> {
        match &mut self.kind {
            SessionKind::Policy(p) | SessionKind::Trial(p) => Some(p),
            _ => None,
        }
    }

    /// Returns the running audit digest if this is an audit session.
    pub const fn audit_digest(&self) -> Option<TpmtHa<'_>> {
        match &self.kind {
            SessionKind::Audit { digest, .. } => Some(digest.as_tpmt_ha()),
            _ => None,
        }
    }

    /// Returns whether this session is currently the exclusive audit session.
    pub const fn is_exclusive_audit(&self) -> bool {
        matches!(
            self.kind,
            SessionKind::Audit {
                exclusive: true,
                ..
            }
        )
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let SessionKind::Audit { digest, .. } = &mut self.kind {
            digest.digest_mut().zeroize();
        }
        self.nonce_tpm.clear();
        self.session_key.clear();
        if let Some(bound) = &mut self.bound_entity {
            bound.zeroize();
        }
    }
}

/// Platform-sized table of active TPM sessions.
pub struct SessionStore<S> {
    slots: S,
}

impl<S: SlotStorage> Default for SessionStore<S> {
    fn default() -> Self {
        Self { slots: S::empty() }
    }
}

impl<S: SlotStorage<Item = Session>> SessionStore<S> {
    /// Returns the maximum number of active session slots (`MAX_ACTIVE_SESSIONS`).
    pub fn capacity(&self) -> usize {
        self.slots.as_slice().len()
    }

    /// Returns the number of currently active sessions.
    pub fn len(&self) -> usize {
        self.slots.as_slice().iter().flatten().count()
    }

    /// Returns `true` if no sessions are currently active.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Iterates over all currently active sessions.
    pub fn iter(&self) -> impl Iterator<Item = &Session> {
        self.slots.as_slice().iter().flatten()
    }

    /// Clears all active sessions, dropping every slot in place so sensitive
    /// session material is zeroized.
    pub fn clear(&mut self) {
        for slot in self.slots.as_mut_slice() {
            *slot = None;
        }
    }

    /// Inserts or replaces the session entry matching `session.handle`'s 24-bit
    /// session index (`handle.0 & 0x00FF_FFFF`).
    ///
    /// If `session` is marked as the exclusive audit session, clears the
    /// exclusive flag on any previously exclusive audit session so at most one
    /// session is exclusive at any time.
    ///
    /// Returns [`TpmRc::SESSION_MEMORY`] if the table is full and no slot
    /// matches `session.handle`'s 24-bit index.
    pub fn insert(&mut self, session: Session) -> Result<(), TpmRc> {
        let expected_ht = match session.kind {
            SessionKind::Hmac { .. } | SessionKind::Audit { .. } => TpmHt::HMACSession,
            SessionKind::Policy { .. } | SessionKind::Trial { .. } => TpmHt::PolicySession,
        };
        if session.handle.handle_type() != Some(expected_ht) {
            return Err(TpmRc::HANDLE.to_rc());
        }

        let inserted_handle = session.handle;
        let inserted_index = inserted_handle.0 & SESSION_INDEX_MASK;
        let is_exclusive = session.is_exclusive_audit();
        let mut target = None;

        for slot in self.slots.as_mut_slice() {
            match slot {
                Some(existing) if (existing.handle.0 & SESSION_INDEX_MASK) == inserted_index => {
                    target = Some(slot);
                    break;
                }
                None if target.is_none() => target = Some(slot),
                _ => {}
            }
        }

        *target.ok_or(TpmRc::SESSION_MEMORY)? = Some(session);

        if is_exclusive {
            for existing in self.slots.as_mut_slice().iter_mut().flatten() {
                if (existing.handle.0 & SESSION_INDEX_MASK) != inserted_index
                    && let SessionKind::Audit { exclusive, .. } = &mut existing.kind
                {
                    *exclusive = false;
                }
            }
        }

        Ok(())
    }

    /// Looks up a session by the 24-bit session index (`handle.0 & 0x00FF_FFFF`).
    ///
    /// Callers must verify `session.handle == handle` if an exact MSO match
    /// (`TPM_HT_HMAC_SESSION` vs `TPM_HT_POLICY_SESSION`) is required.
    pub fn get(&self, handle: Handle) -> Option<&Session> {
        if !matches!(
            handle.handle_type(),
            Some(TpmHt::HMACSession | TpmHt::PolicySession)
        ) {
            return None;
        }
        let target_index = handle.0 & SESSION_INDEX_MASK;
        self.slots
            .as_slice()
            .iter()
            .flatten()
            .find(|s| (s.handle.0 & SESSION_INDEX_MASK) == target_index)
    }

    /// Looks up a mutable session reference by the 24-bit session index
    /// (`handle.0 & 0x00FF_FFFF`).
    ///
    /// Callers must verify `session.handle == handle` if an exact MSO match
    /// (`TPM_HT_HMAC_SESSION` vs `TPM_HT_POLICY_SESSION`) is required.
    pub fn get_mut(&mut self, handle: Handle) -> Option<&mut Session> {
        if !matches!(
            handle.handle_type(),
            Some(TpmHt::HMACSession | TpmHt::PolicySession)
        ) {
            return None;
        }
        let target_index = handle.0 & SESSION_INDEX_MASK;
        self.slots
            .as_mut_slice()
            .iter_mut()
            .flatten()
            .find(|s| (s.handle.0 & SESSION_INDEX_MASK) == target_index)
    }

    /// Removes and returns the loaded session matching `handle`'s 24-bit
    /// session index (`handle.0 & 0x00FF_FFFF`), ignoring the upper MSO byte
    /// (`TPM_HT_HMAC_SESSION` vs `TPM_HT_POLICY_SESSION`, Part 3 §28.4).
    pub fn remove_by_slot(&mut self, handle: Handle) -> Option<Session> {
        if !matches!(
            handle.handle_type(),
            Some(TpmHt::HMACSession | TpmHt::PolicySession)
        ) {
            return None;
        }
        let target_index = handle.0 & SESSION_INDEX_MASK;
        for slot in self.slots.as_mut_slice() {
            if let Some(existing) = slot
                && (existing.handle.0 & SESSION_INDEX_MASK) == target_index
            {
                return slot.take();
            }
        }
        None
    }

    /// Allocates a free session handle for `session_type`, returning
    /// [`TpmRc::SESSION_HANDLES`] if no session slot is available.
    pub fn allocate_handle(&self, session_type: TpmSe) -> Result<Handle, TpmRc> {
        let slots = self.slots.as_slice();
        if slots.iter().all(Option::is_some) {
            return Err(TpmRc::SESSION_HANDLES);
        }
        let prefix = match session_type {
            TpmSe::HMAC => u32::from(u8::from(TpmHt::HMACSession)) << 24,
            TpmSe::Policy | TpmSe::Trial => u32::from(u8::from(TpmHt::PolicySession)) << 24,
        };
        for idx in 0..=SESSION_INDEX_MASK {
            let in_use = slots
                .iter()
                .flatten()
                .any(|s| (s.handle.0 & SESSION_INDEX_MASK) == idx);
            if !in_use {
                return Ok(Handle(prefix | idx));
            }
        }
        Err(TpmRc::SESSION_HANDLES)
    }

    /// Marks the audit session with `handle` as the sole exclusive audit
    /// session, clearing exclusivity on all other audit sessions.
    ///
    /// Returns [`TpmRc::HANDLE`] if `handle` is not loaded (or its 24-bit slot
    /// holds a session of a different handle type) or [`TpmRc::TYPE`] if the
    /// session is not an audit session.
    pub fn set_exclusive_audit(&mut self, handle: Handle) -> Result<(), TpmRc> {
        match self.get(handle) {
            None => return Err(TpmRc::HANDLE.to_rc()),
            Some(s) if s.handle != handle => return Err(TpmRc::HANDLE.to_rc()),
            Some(s) if !matches!(s.kind, SessionKind::Audit { .. }) => {
                return Err(TpmRc::TYPE.to_rc());
            }
            Some(_) => {}
        }
        for session in self.slots.as_mut_slice().iter_mut().flatten() {
            if let SessionKind::Audit { exclusive, .. } = &mut session.kind {
                *exclusive = session.handle == handle;
            }
        }
        Ok(())
    }

    /// Clears the exclusive audit flag on any active audit session.
    pub fn clear_exclusive_audit(&mut self) {
        for session in self.slots.as_mut_slice().iter_mut().flatten() {
            if let SessionKind::Audit { exclusive, .. } = &mut session.kind {
                *exclusive = false;
            }
        }
    }
}

/// Top-level TPM state passed to [`Engine::init`](crate::Engine::init).
///
/// Holds all non-stack memory used by `tpm2-engine` (there are no globals or
/// heap allocations).
pub struct State<P: Platform> {
    /// Non-volatile state retained across power cycles.
    pub nv: Nv<P>,
    /// Set when the TPM has entered failure mode.
    pub failure: Option<FailureData>,
    /// Startup locality of the current boot cycle, or `None` before `TPM2_Startup`.
    pub(crate) startup_locality: Option<Locality>,
    /// Previous shutdown's orderly state captured by `TPM2_Startup`
    /// (`g_prevOrderlyState`), used for `TPMA_STARTUP_CLEAR::ORDERLY`.
    pub(crate) prev_orderly_state: Option<OrderlyState>,
    /// Whether `TPM2_SelfTest` has completed without failure since `_TPM_Init`.
    pub(crate) self_test_done: bool,
    /// Platform hierarchy enable (`phEnable`, volatile, SET on every `TPM2_Startup`).
    pub ph_enable: bool,
    /// Non-deterministic TPM RNG (not the deterministic `TPM2_CreatePrimary`
    /// DRBG, which is created per command via [`Drbg::from_seed`](tpm2::crypto::Drbg::from_seed)).
    pub(crate) rng: <P::Crypto as Random>::Rng,
    /// Loaded transient and persistent objects.
    pub objects: ObjectStore<P::ObjectSlots>,
    /// Active TPM sessions (HMAC, audit, policy, and trial).
    pub sessions: SessionStore<P::SessionSlots>,
    /// Platform-defined volatile PCR state.
    pub pcrs: P::PcrState,
    /// Elapsed milliseconds since `_TPM_Init` (`TPMS_TIME_INFO::time`).
    pub(crate) time_ms: u64,
    /// Current volatile TPM clock in milliseconds (`TPMS_CLOCK_INFO::clock`).
    pub(crate) clock_ms: u64,
    /// Last reading returned by [`Platform::time_ms`].
    pub(crate) last_timer_ms: u64,
    /// Set on `_TPM_Init` so the first [`Engine::update_time`] call advances
    /// [`PersistentData::time_epoch`] (`_plat__TimerWasStopped`).
    pub(crate) timer_stopped: bool,
}

impl<P: Platform> State<P> {
    /// Creates a [`State`] backed by `nv`, with volatile state cleared and
    /// PCRs initialized in place for [`Locality::ZERO`].
    pub fn new(nv: Nv<P>) -> Self {
        let mut pcrs = P::PcrState::ZEROED;
        pcrs.reset(Locality::ZERO);
        Self {
            nv,
            failure: None,
            startup_locality: None,
            prev_orderly_state: None,
            self_test_done: false,
            ph_enable: false,
            rng: Default::default(),
            objects: ObjectStore::default(),
            sessions: SessionStore::default(),
            pcrs,
            time_ms: 0,
            clock_ms: 0,
            last_timer_ms: 0,
            timer_stopped: true,
        }
    }

    /// Returns whether `hierarchy` (normalized for FW/SVN-limited handles) is
    /// currently enabled.
    pub fn is_hierarchy_enabled(&self, hierarchy: Handle) -> bool {
        match hierarchy.normalize_hierarchy() {
            Handle::RH_OWNER => self.nv.clear.sh_enable,
            Handle::RH_ENDORSEMENT => self.nv.clear.eh_enable,
            Handle::RH_PLATFORM => self.ph_enable,
            Handle::RH_NULL => true,
            _ => false,
        }
    }
}

impl<P: Platform> Default for State<P> {
    fn default() -> Self {
        Self::new(Nv::default())
    }
}

/// In-memory representation of non-volatile TPM state (Part 1, "NV Memory").
///
/// Platforms are free to serialize and store this state in any on-flash format.
pub struct Nv<P: Platform> {
    /// NV Index values.
    pub index: P::IndexData,
    /// Objects made persistent by `TPM2_EvictControl`.
    pub evict: P::EvictData,
    /// State saved on any `TPM2_Shutdown`.
    pub orderly: OrderlyData,
    /// State saved by `TPM2_Shutdown(STATE)` and cleared on TPM Reset or TPM Restart.
    pub clear: ClearData<P>,
    /// State saved by `TPM2_Shutdown(STATE)` and cleared on TPM Reset.
    pub reset: ResetData,
    /// Immediately persisted data always present in the TPM.
    pub persistent: PersistentData,
}

impl<P: Platform> Default for Nv<P> {
    fn default() -> Self {
        Self {
            index: P::IndexData::default(),
            evict: P::EvictData::default(),
            orderly: OrderlyData::default(),
            clear: ClearData::default(),
            reset: ResetData::default(),
            persistent: PersistentData::default(),
        }
    }
}

/// Data saved on any `TPM2_Shutdown` and restored on any `TPM2_Startup`.
#[doc(alias("ORDERLY_DATA", "go"))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrderlyData {
    /// TPM clock value in milliseconds (`TPMS_CLOCK_INFO::clock`).
    pub clock: u64,
    /// Whether no value of `Clock` greater than the current value has been
    /// previously reported (`TPMS_CLOCK_INFO::safe`).
    #[doc(alias = "clockSafe")]
    pub clock_safe: bool,
}

/// Data saved by `TPM2_Shutdown(STATE)` and cleared on TPM Reset or TPM Restart.
#[doc(alias("STATE_CLEAR_DATA", "gc"))]
pub struct ClearData<P: Platform> {
    /// Platform NV enable (`phEnableNV`, defaults to `true`).
    #[doc(alias = "phEnableNV")]
    pub ph_enable_nv: bool,
    /// Platform hierarchy authorization value (`platformAuth`, cleared on TPM Reset/Restart).
    #[doc(alias = "platformAuth")]
    platform_auth: [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    /// Active byte length of `platform_auth`.
    platform_auth_len: usize,
    /// Saved values of state-saved PCRs (`PcrAttributes::save_state`).
    #[doc(alias = "pcrSave")]
    pub pcr_save: <P::PcrState as PcrState>::Saved,
    /// Storage hierarchy enable (`shEnable`), reset to `true` on Reset/Restart.
    #[doc(alias = "shEnable")]
    pub sh_enable: bool,
    /// Endorsement hierarchy enable (`ehEnable`), reset to `true` on Reset/Restart.
    #[doc(alias = "ehEnable")]
    pub eh_enable: bool,
    /// Platform hierarchy authorization policy (`platformPolicy` / `platformAlg`).
    #[doc(alias = "platformPolicy")]
    pub platform_policy: Option<TpmtHaBuf>,
}

impl<P: Platform> Default for ClearData<P> {
    fn default() -> Self {
        Self {
            ph_enable_nv: true,
            platform_auth: [0u8; TpmiAlgHash::MAX_DIGEST_BYTES],
            platform_auth_len: 0,
            pcr_save: P::PcrState::ZEROED_SAVED,
            sh_enable: true,
            eh_enable: true,
            platform_policy: None,
        }
    }
}

impl<P: Platform> ClearData<P> {
    /// Returns the active slice of `platformAuth`.
    pub fn platform_auth(&self) -> &[u8] {
        &self.platform_auth[..self.platform_auth_len.min(self.platform_auth.len())]
    }

    /// Updates `platformAuth`, zeroizing any prior bytes, or returns `None` if
    /// `auth` exceeds [`TpmiAlgHash::MAX_DIGEST_BYTES`].
    pub fn set_platform_auth(&mut self, auth: &[u8]) -> Option<()> {
        if auth.len() > self.platform_auth.len() {
            return None;
        }
        self.platform_auth.zeroize();
        self.platform_auth[..auth.len()].copy_from_slice(auth);
        self.platform_auth_len = auth.len();
        Some(())
    }
}

impl<P: Platform> Drop for ClearData<P> {
    fn drop(&mut self) {
        self.platform_auth.zeroize();
        self.platform_auth_len = 0;
    }
}

/// Data saved by `TPM2_Shutdown(STATE)` and cleared on TPM Reset.
#[doc(alias("STATE_RESET_DATA", "gr"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResetData {
    /// Incremented on TPM Restart or TPM Resume; reset to zero on TPM Reset.
    #[doc(alias = "restartCount")]
    pub restart_count: u32,
    /// Incremented on TPM Restart; reset to zero on TPM Reset.
    #[doc(alias = "clearCount")]
    pub clear_count: u32,
    /// Incremented whenever a PCR without `no_increment` is updated; reset to
    /// zero on TPM Reset.
    #[doc(alias = "pcrUpdateCounter")]
    pub pcr_update_counter: u32,
    /// Hierarchy proof for `TPM_RH_NULL` (`nullProof`), regenerated from the RNG on TPM Reset.
    #[doc(alias = "nullProof")]
    pub null_proof: [u8; PROOF_SIZE],
    /// Primary seed for `TPM_RH_NULL` (`nullSeed`), regenerated from the RNG on TPM Reset.
    #[doc(alias = "nullSeed")]
    pub null_seed: [u8; PRIMARY_SEED_SIZE],
}

impl Default for ResetData {
    fn default() -> Self {
        Self {
            restart_count: 0,
            clear_count: 0,
            pcr_update_counter: 0,
            null_proof: [0u8; PROOF_SIZE],
            null_seed: [0u8; PRIMARY_SEED_SIZE],
        }
    }
}

impl Drop for ResetData {
    fn drop(&mut self) {
        self.null_proof.zeroize();
        self.null_seed.zeroize();
    }
}

/// State recorded by `TPM2_Shutdown` for the next `TPM2_Startup`.
#[doc(alias = "orderlyState")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderlyState {
    /// Saved by `TPM2_Shutdown(TPM_SU_CLEAR)`.
    Clear,
    /// Saved by `TPM2_Shutdown(TPM_SU_STATE)`, preserving the boot cycle's startup
    /// locality so `TPM2_Startup(TPM_SU_STATE)` can verify it on TPM Resume.
    State { startup_locality: Locality },
}

/// Immediately saved persistent NV data.
#[doc(alias("PERSISTENT_DATA", "gp"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistentData {
    /// Pending orderly shutdown state, or `None` when not orderly.
    #[doc(alias("orderlyState", "SU_NONE_VALUE"))]
    pub orderly_state: Option<OrderlyState>,
    /// Counter incremented on every TPM Reset.
    #[doc(alias = "resetCount")]
    pub reset_count: u32,
    /// Lifetime counter incremented on every TPM Reset; overflow enters failure mode.
    #[doc(alias = "totalResetCount")]
    pub total_reset_count: u64,
    /// Time epoch counter (`CLOCK_NONCE`) incremented whenever the TPM timer
    /// stops across power cycles (`_TPM_Init`).
    #[doc(alias = "timeEpoch")]
    pub time_epoch: u32,
    /// Highest value reached by any deleted NV counter (`s_maxCounter`).
    #[doc(alias = "maxCounter")]
    pub max_counter: u64,
    /// Disables `TPM2_Clear` when `true` (`gp.disableClear`).
    #[doc(alias = "disableClear")]
    pub disable_clear: bool,
    /// Storage Primary Seed (`SPSeed`), replaced on `TPM2_Clear`.
    #[doc(alias = "SPSeed")]
    pub sp_seed: [u8; PRIMARY_SEED_SIZE],
    /// Endorsement Primary Seed (`EPSeed`), replaced on `TPM2_ChangeEPS`.
    #[doc(alias = "EPSeed")]
    pub ep_seed: [u8; PRIMARY_SEED_SIZE],
    /// Platform Primary Seed (`PPSeed`), replaced on `TPM2_ChangePPS`.
    #[doc(alias = "PPSeed")]
    pub pp_seed: [u8; PRIMARY_SEED_SIZE],
    /// Storage (Owner) hierarchy proof (`shProof`).
    #[doc(alias = "shProof")]
    pub sh_proof: [u8; PROOF_SIZE],
    /// Endorsement hierarchy proof (`ehProof`).
    #[doc(alias = "ehProof")]
    pub eh_proof: [u8; PROOF_SIZE],
    /// Platform hierarchy proof (`phProof`).
    #[doc(alias = "phProof")]
    pub ph_proof: [u8; PROOF_SIZE],
    /// Owner hierarchy authorization value (`ownerAuth`).
    #[doc(alias = "ownerAuth")]
    owner_auth: [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    /// Active byte length of `owner_auth`.
    owner_auth_len: usize,
    /// Endorsement hierarchy authorization value (`endorsementAuth`).
    #[doc(alias = "endorsementAuth")]
    endorsement_auth: [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    /// Active byte length of `endorsement_auth`.
    endorsement_auth_len: usize,
    /// Lockout hierarchy authorization value (`lockoutAuth`).
    #[doc(alias = "lockoutAuth")]
    lockout_auth: [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    /// Active byte length of `lockout_auth`.
    lockout_auth_len: usize,
    /// Owner hierarchy authorization policy (`ownerPolicy` / `ownerAlg`).
    #[doc(alias = "ownerPolicy")]
    pub owner_policy: Option<TpmtHaBuf>,
    /// Endorsement hierarchy authorization policy (`endorsementPolicy` / `endorsementAlg`).
    #[doc(alias = "endorsementPolicy")]
    pub endorsement_policy: Option<TpmtHaBuf>,
    /// Lockout hierarchy authorization policy (`lockoutPolicy` / `lockoutAlg`).
    #[doc(alias = "lockoutPolicy")]
    pub lockout_policy: Option<TpmtHaBuf>,
}

impl PersistentData {
    /// Provisions persistent primary seeds (`sp_seed`, `ep_seed`, `pp_seed`)
    /// and hierarchy proofs (`sh_proof`, `eh_proof`, `ph_proof`) from `rng`
    /// (analogous to `HierarchyPreInstall_Init`).
    pub fn provision(rng: &mut impl Rng) -> Result<Self, CryptoError> {
        let mut sp = Zeroizing::new([0u8; PRIMARY_SEED_SIZE]);
        let mut ep = Zeroizing::new([0u8; PRIMARY_SEED_SIZE]);
        let mut pp = Zeroizing::new([0u8; PRIMARY_SEED_SIZE]);
        let mut sh = Zeroizing::new([0u8; PROOF_SIZE]);
        let mut eh = Zeroizing::new([0u8; PROOF_SIZE]);
        let mut ph = Zeroizing::new([0u8; PROOF_SIZE]);
        rng.fill_bytes(&mut *sp)?;
        rng.fill_bytes(&mut *ep)?;
        rng.fill_bytes(&mut *pp)?;
        rng.fill_bytes(&mut *sh)?;
        rng.fill_bytes(&mut *eh)?;
        rng.fill_bytes(&mut *ph)?;
        Ok(Self {
            orderly_state: None,
            reset_count: 0,
            total_reset_count: 0,
            time_epoch: 0,
            max_counter: 0,
            disable_clear: false,
            sp_seed: *sp,
            ep_seed: *ep,
            pp_seed: *pp,
            sh_proof: *sh,
            eh_proof: *eh,
            ph_proof: *ph,
            owner_auth: [0u8; TpmiAlgHash::MAX_DIGEST_BYTES],
            owner_auth_len: 0,
            endorsement_auth: [0u8; TpmiAlgHash::MAX_DIGEST_BYTES],
            endorsement_auth_len: 0,
            lockout_auth: [0u8; TpmiAlgHash::MAX_DIGEST_BYTES],
            lockout_auth_len: 0,
            owner_policy: None,
            endorsement_policy: None,
            lockout_policy: None,
        })
    }
}

/// Initializes an unprovisioned [`PersistentData`] with all-zero seeds and proofs.
///
/// Because `tpm2-engine` is `no_std` with no global RNG, `Default` cannot draw
/// random primary seeds or hierarchy proofs; platforms must provision them via
/// [`PersistentData::provision`] (or load provisioned NV state) before
/// production use.
impl Default for PersistentData {
    fn default() -> Self {
        Self {
            orderly_state: None,
            reset_count: 0,
            total_reset_count: 0,
            time_epoch: 0,
            max_counter: 0,
            disable_clear: false,
            sp_seed: [0u8; PRIMARY_SEED_SIZE],
            ep_seed: [0u8; PRIMARY_SEED_SIZE],
            pp_seed: [0u8; PRIMARY_SEED_SIZE],
            sh_proof: [0u8; PROOF_SIZE],
            eh_proof: [0u8; PROOF_SIZE],
            ph_proof: [0u8; PROOF_SIZE],
            owner_auth: [0u8; TpmiAlgHash::MAX_DIGEST_BYTES],
            owner_auth_len: 0,
            endorsement_auth: [0u8; TpmiAlgHash::MAX_DIGEST_BYTES],
            endorsement_auth_len: 0,
            lockout_auth: [0u8; TpmiAlgHash::MAX_DIGEST_BYTES],
            lockout_auth_len: 0,
            owner_policy: None,
            endorsement_policy: None,
            lockout_policy: None,
        }
    }
}

impl PersistentData {
    /// Returns the active slice of `ownerAuth`.
    pub fn owner_auth(&self) -> &[u8] {
        &self.owner_auth[..self.owner_auth_len.min(self.owner_auth.len())]
    }

    /// Updates `ownerAuth`, zeroizing any prior bytes, or returns `None` if
    /// `auth` exceeds [`TpmiAlgHash::MAX_DIGEST_BYTES`].
    pub fn set_owner_auth(&mut self, auth: &[u8]) -> Option<()> {
        if auth.len() > self.owner_auth.len() {
            return None;
        }
        self.owner_auth.zeroize();
        self.owner_auth[..auth.len()].copy_from_slice(auth);
        self.owner_auth_len = auth.len();
        Some(())
    }

    /// Returns the active slice of `endorsementAuth`.
    pub fn endorsement_auth(&self) -> &[u8] {
        &self.endorsement_auth[..self.endorsement_auth_len.min(self.endorsement_auth.len())]
    }

    /// Updates `endorsementAuth`, zeroizing any prior bytes, or returns `None`
    /// if `auth` exceeds [`TpmiAlgHash::MAX_DIGEST_BYTES`].
    pub fn set_endorsement_auth(&mut self, auth: &[u8]) -> Option<()> {
        if auth.len() > self.endorsement_auth.len() {
            return None;
        }
        self.endorsement_auth.zeroize();
        self.endorsement_auth[..auth.len()].copy_from_slice(auth);
        self.endorsement_auth_len = auth.len();
        Some(())
    }

    /// Returns the active slice of `lockoutAuth`.
    pub fn lockout_auth(&self) -> &[u8] {
        &self.lockout_auth[..self.lockout_auth_len.min(self.lockout_auth.len())]
    }

    /// Updates `lockoutAuth`, zeroizing any prior bytes, or returns `None` if
    /// `auth` exceeds [`TpmiAlgHash::MAX_DIGEST_BYTES`].
    pub fn set_lockout_auth(&mut self, auth: &[u8]) -> Option<()> {
        if auth.len() > self.lockout_auth.len() {
            return None;
        }
        self.lockout_auth.zeroize();
        self.lockout_auth[..auth.len()].copy_from_slice(auth);
        self.lockout_auth_len = auth.len();
        Some(())
    }
}

impl Drop for PersistentData {
    fn drop(&mut self) {
        self.sp_seed.zeroize();
        self.ep_seed.zeroize();
        self.pp_seed.zeroize();
        self.sh_proof.zeroize();
        self.eh_proof.zeroize();
        self.ph_proof.zeroize();
        self.owner_auth.zeroize();
        self.owner_auth_len = 0;
        self.endorsement_auth.zeroize();
        self.endorsement_auth_len = 0;
        self.lockout_auth.zeroize();
        self.lockout_auth_len = 0;
    }
}
