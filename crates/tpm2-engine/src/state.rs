//! Volatile and non-volatile TPM state.

use tpm2::crypto::backend::Random;
use tpm2::{Locality, TpmiAlgHash};
use zeroize::Zeroize;

use crate::object::ObjectStore;
use crate::pcr::PcrState;
use crate::platform::Platform;

/// Byte length of hierarchy proofs (`shProof`, `ehProof`, `phProof`, `nullProof`),
/// sized to the largest enabled hash digest.
pub const PROOF_SIZE: usize = TpmiAlgHash::MAX_DIGEST_BYTES;

/// Fixed-capacity buffer storing an authorization value (`TPM2B_AUTH`) up to
/// [`PROOF_SIZE`] bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthBuf {
    bytes: [u8; PROOF_SIZE],
    len: usize,
}

impl Default for AuthBuf {
    fn default() -> Self {
        Self {
            bytes: [0u8; PROOF_SIZE],
            len: 0,
        }
    }
}

impl AuthBuf {
    /// Creates an [`AuthBuf`] from `src`, returning `None` if `src.len() > PROOF_SIZE`.
    pub fn from_slice(src: &[u8]) -> Option<Self> {
        if src.len() > PROOF_SIZE {
            return None;
        }
        let mut bytes = [0u8; PROOF_SIZE];
        bytes[..src.len()].copy_from_slice(src);
        Some(Self {
            bytes,
            len: src.len(),
        })
    }

    /// Returns the stored authorization bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Returns `true` if the authorization value is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Resets the authorization value to empty and zeroes the backing buffer.
    pub fn clear(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for AuthBuf {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
        self.len = 0;
    }
}

/// Diagnostic data recorded when the TPM enters failure mode.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FailureData {}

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
    /// Non-deterministic TPM RNG (not the deterministic `TPM2_CreatePrimary`
    /// DRBG, which is created per command via [`Drbg::from_seed`](tpm2::crypto::Drbg::from_seed)).
    pub(crate) rng: <P::Crypto as Random>::Rng,
    /// Loaded transient and persistent objects (used as signers by `TPM2_NV_Certify`).
    pub objects: ObjectStore<P::ObjectSlots>,
    /// Platform-defined volatile PCR state.
    pub pcrs: P::PcrState,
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
            rng: Default::default(),
            objects: ObjectStore::default(),
            pcrs,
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
    /// Whether `clock` is guaranteed to be greater than any previously reported value.
    pub clock_safe: bool,
}

/// Data saved by `TPM2_Shutdown(STATE)` and cleared on TPM Reset or TPM Restart.
#[doc(alias("STATE_CLEAR_DATA", "gc"))]
pub struct ClearData<P: Platform> {
    /// Storage hierarchy enable (`shEnable`, defaults to `true`).
    #[doc(alias = "shEnable")]
    pub sh_enable: bool,
    /// Platform NV enable (`phEnableNV`, defaults to `true`).
    #[doc(alias = "phEnableNV")]
    pub ph_enable_nv: bool,
    /// Platform hierarchy authorization value (`platformAuth`, cleared on TPM Reset/Restart).
    #[doc(alias = "platformAuth")]
    pub platform_auth: [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    /// Active byte length of [`Self::platform_auth`].
    pub platform_auth_len: usize,
    /// Saved values of state-saved PCRs (`PcrAttributes::save_state`).
    #[doc(alias = "pcrSave")]
    pub pcr_save: <P::PcrState as PcrState>::Saved,
}

impl<P: Platform> Default for ClearData<P> {
    fn default() -> Self {
        Self {
            sh_enable: true,
            ph_enable_nv: true,
            platform_auth: [0u8; TpmiAlgHash::MAX_DIGEST_BYTES],
            platform_auth_len: 0,
            pcr_save: P::PcrState::ZEROED_SAVED,
        }
    }
}

impl<P: Platform> ClearData<P> {
    /// Returns the active slice of [`Self::platform_auth`].
    pub fn platform_auth(&self) -> &[u8] {
        &self.platform_auth[..self.platform_auth_len]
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
    /// Hierarchy proof for `TPM_RH_NULL` (`nullProof`), cleared on TPM Reset.
    #[doc(alias = "nullProof")]
    pub null_proof: [u8; PROOF_SIZE],
}

impl Default for ResetData {
    fn default() -> Self {
        Self {
            restart_count: 0,
            clear_count: 0,
            pcr_update_counter: 0,
            null_proof: [0u8; PROOF_SIZE],
        }
    }
}

impl Drop for ResetData {
    fn drop(&mut self) {
        self.null_proof.zeroize();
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
    /// Highest value reached by any deleted NV counter (`s_maxCounter`).
    #[doc(alias = "maxCounter")]
    pub max_counter: u64,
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
    pub owner_auth: [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    /// Active byte length of [`Self::owner_auth`].
    pub owner_auth_len: usize,
}

impl Default for PersistentData {
    fn default() -> Self {
        Self {
            orderly_state: None,
            reset_count: 0,
            total_reset_count: 0,
            max_counter: 0,
            sh_proof: [0u8; PROOF_SIZE],
            eh_proof: [0u8; PROOF_SIZE],
            ph_proof: [0u8; PROOF_SIZE],
            owner_auth: [0u8; TpmiAlgHash::MAX_DIGEST_BYTES],
            owner_auth_len: 0,
        }
    }
}

impl PersistentData {
    /// Returns the active slice of [`Self::owner_auth`].
    pub fn owner_auth(&self) -> &[u8] {
        &self.owner_auth[..self.owner_auth_len]
    }
}

impl Drop for PersistentData {
    fn drop(&mut self) {
        self.sh_proof.zeroize();
        self.eh_proof.zeroize();
        self.ph_proof.zeroize();
        self.owner_auth.zeroize();
        self.owner_auth_len = 0;
    }
}
