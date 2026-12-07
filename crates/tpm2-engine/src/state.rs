//! Volatile and non-volatile TPM state.

use tpm2::crypto::backend::Random;
use tpm2::errors::TpmRc;
use tpm2::{Handle, TpmSu, TpmiAlgHash, TpmlPcrSelection, TpmsPcrSelect, TpmsPcrSelection};

use crate::object::ObjectStore;
use crate::platform::Platform;

/// Byte length of hierarchy proofs (`shProof`, `ehProof`, `phProof`, `nullProof`),
/// matching `CONTEXT_INTEGRITY_HASH_ALG` (`SHA-256`).
pub const PROOF_SIZE: usize = TpmiAlgHash::Sha256.digest_size();

/// Maximum number of active audit sessions tracked in [`AuditSessionStore`].
pub const MAX_AUDIT_SESSIONS: usize = 4;

/// Diagnostic data recorded when the TPM enters failure mode.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FailureData {}

/// Minimal session metadata needed by `TPM2_GetSessionAuditDigest`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditSession {
    /// HMAC session handle (`0x02xx_xxxx`).
    pub handle: Handle,
    /// Running audit digest if this session has the `audit` attribute set, or
    /// `None` for a non-audit HMAC session.
    pub audit_digest: Option<([u8; TpmiAlgHash::MAX_DIGEST_BYTES], usize)>,
}

/// Fixed-capacity table of active sessions for audit digest queries.
pub struct AuditSessionStore {
    slots: [Option<AuditSession>; MAX_AUDIT_SESSIONS],
    /// Currently active exclusive audit session, if any.
    pub exclusive_audit_session: Option<Handle>,
}

impl Default for AuditSessionStore {
    fn default() -> Self {
        Self {
            slots: [None; MAX_AUDIT_SESSIONS],
            exclusive_audit_session: None,
        }
    }
}

impl AuditSessionStore {
    /// Clears all sessions and the exclusive audit session tracker.
    pub fn clear(&mut self) {
        self.slots = [None; MAX_AUDIT_SESSIONS];
        self.exclusive_audit_session = None;
    }

    /// Inserts or replaces the session entry for `session.handle`.
    ///
    /// Returns [`TpmRc::SESSION_MEMORY`] if the table is full.
    pub fn insert(&mut self, session: AuditSession) -> Result<(), TpmRc> {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.is_some_and(|e| e.handle == session.handle))
        {
            *slot = Some(session);
            return Ok(());
        }
        if let Some(slot) = self.slots.iter_mut().find(|s| s.is_none()) {
            *slot = Some(session);
            return Ok(());
        }
        Err(TpmRc::SESSION_MEMORY)
    }

    /// Looks up a session by `handle`.
    pub fn get(&self, handle: Handle) -> Option<&AuditSession> {
        self.slots.iter().flatten().find(|s| s.handle == handle)
    }
}

/// Volatile PCR bank values.
pub struct PcrState {
    /// SHA-1 PCR bank (24 PCRs × 20 bytes).
    pub sha1: [[u8; 20]; TpmsPcrSelect::PLATFORM_PCRS],
    /// SHA-256 PCR bank (24 PCRs × 32 bytes).
    pub sha256: [[u8; 32]; TpmsPcrSelect::PLATFORM_PCRS],
    /// SHA-384 PCR bank (24 PCRs × 48 bytes).
    pub sha384: [[u8; 48]; TpmsPcrSelect::PLATFORM_PCRS],
    /// SHA-512 PCR bank (24 PCRs × 64 bytes).
    pub sha512: [[u8; 64]; TpmsPcrSelect::PLATFORM_PCRS],
}

impl Default for PcrState {
    fn default() -> Self {
        Self {
            sha1: [[0u8; 20]; TpmsPcrSelect::PLATFORM_PCRS],
            sha256: [[0u8; 32]; TpmsPcrSelect::PLATFORM_PCRS],
            sha384: [[0u8; 48]; TpmsPcrSelect::PLATFORM_PCRS],
            sha512: [[0u8; 64]; TpmsPcrSelect::PLATFORM_PCRS],
        }
    }
}

impl PcrState {
    /// Returns the stored digest slice for `(bank, index)`, or `None` if the
    /// hash bank or PCR index is unsupported.
    pub fn pcr_value(&self, bank: TpmiAlgHash, index: usize) -> Option<&[u8]> {
        if index >= TpmsPcrSelect::PLATFORM_PCRS {
            return None;
        }
        match bank {
            TpmiAlgHash::Sha1 => Some(&self.sha1[index]),
            TpmiAlgHash::Sha256 => Some(&self.sha256[index]),
            TpmiAlgHash::Sha384 => Some(&self.sha384[index]),
            TpmiAlgHash::Sha512 => Some(&self.sha512[index]),
            _ => None,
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
    /// Whether `TPM2_Startup` has completed since the last `_TPM_Init`.
    pub(crate) is_started: bool,
    /// Non-deterministic TPM RNG (not the deterministic `TPM2_CreatePrimary`
    /// DRBG, which is created per command via [`Drbg::from_seed`](tpm2::crypto::Drbg::from_seed)).
    pub(crate) rng: <P::Crypto as Random>::Rng,
    /// Loaded transient and persistent objects.
    pub objects: ObjectStore<P::Crypto>,
    /// Volatile PCR bank values.
    pub pcrs: PcrState,
    /// Active sessions tracked for `TPM2_GetSessionAuditDigest`.
    pub audit_sessions: AuditSessionStore,
    /// Volatile hierarchy proof for `TPM_RH_NULL`.
    pub null_proof: [u8; PROOF_SIZE],
}

impl<P: Platform> Default for State<P> {
    fn default() -> Self {
        Self {
            nv: Nv::default(),
            failure: None,
            is_started: false,
            rng: Default::default(),
            objects: ObjectStore::default(),
            pcrs: PcrState::default(),
            audit_sessions: AuditSessionStore::default(),
            null_proof: [0u8; PROOF_SIZE],
        }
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
    pub clear: ClearData,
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
    /// Whether `clock` is guaranteed to be greater than any previously reported value.
    pub clock_safe: bool,
}

/// Data saved by `TPM2_Shutdown(STATE)` and cleared on TPM Reset or TPM Restart.
#[doc(alias("STATE_CLEAR_DATA", "gc"))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClearData {}

/// Data saved by `TPM2_Shutdown(STATE)` and cleared on TPM Reset.
#[doc(alias("STATE_RESET_DATA", "gr"))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResetData {
    /// Incremented on TPM Restart or TPM Resume; reset to zero on TPM Reset.
    #[doc(alias = "restartCount")]
    pub restart_count: u32,
    /// Incremented on TPM Restart; reset to zero on TPM Reset.
    #[doc(alias = "clearCount")]
    pub clear_count: u32,
}

/// Immediately saved persistent NV data.
#[doc(alias("PERSISTENT_DATA", "gp"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistentData {
    /// Pending orderly shutdown type, or `None` when not orderly.
    #[doc(alias("orderlyState", "SU_NONE_VALUE"))]
    pub orderly_state: Option<TpmSu>,
    /// Counter incremented on every TPM Reset.
    #[doc(alias = "resetCount")]
    pub reset_count: u32,
    /// Lifetime counter incremented on every TPM Reset; overflow enters failure mode.
    #[doc(alias = "totalResetCount")]
    pub total_reset_count: u64,
    /// Storage (Owner) hierarchy proof (`shProof`).
    #[doc(alias = "shProof")]
    pub sh_proof: [u8; PROOF_SIZE],
    /// Endorsement hierarchy proof (`ehProof`).
    #[doc(alias = "ehProof")]
    pub eh_proof: [u8; PROOF_SIZE],
    /// Platform hierarchy proof (`phProof`).
    #[doc(alias = "phProof")]
    pub ph_proof: [u8; PROOF_SIZE],
    /// Allocated PCR banks and bitmasks.
    #[doc(alias = "pcrAllocated")]
    pub pcr_allocated: TpmlPcrSelection,
}

impl Default for PersistentData {
    fn default() -> Self {
        // Default PC Client allocation: SHA-256 bank with all 24 platform PCRs.
        let sha256_sel = TpmsPcrSelection {
            hash: TpmiAlgHash::Sha256,
            selection: TpmsPcrSelect::new(&[0xFF, 0xFF, 0xFF]).unwrap(),
        };
        Self {
            orderly_state: None,
            reset_count: 0,
            total_reset_count: 0,
            sh_proof: [0u8; PROOF_SIZE],
            eh_proof: [0u8; PROOF_SIZE],
            ph_proof: [0u8; PROOF_SIZE],
            pcr_allocated: TpmlPcrSelection::new(&[sha256_sel]).unwrap(),
        }
    }
}
