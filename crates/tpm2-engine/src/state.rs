//! Volatile and non-volatile TPM state.

use tpm2::Locality;
use tpm2::crypto::backend::Random;

use crate::pcr::PcrState;
use crate::platform::Platform;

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
pub struct OrderlyData {}

/// Data saved by `TPM2_Shutdown(STATE)` and cleared on TPM Reset or TPM Restart.
#[doc(alias("STATE_CLEAR_DATA", "gc"))]
pub struct ClearData<P: Platform> {
    /// Saved values of state-saved PCRs (`PcrAttributes::save_state`).
    #[doc(alias = "pcrSave")]
    pub pcr_save: <P::PcrState as PcrState>::Saved,
}

impl<P: Platform> Default for ClearData<P> {
    fn default() -> Self {
        Self {
            pcr_save: P::PcrState::ZEROED_SAVED,
        }
    }
}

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
    /// Incremented whenever a PCR without `no_increment` is updated; reset to
    /// zero on TPM Reset.
    #[doc(alias = "pcrUpdateCounter")]
    pub pcr_update_counter: u32,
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
#[derive(Clone, Debug, Default, PartialEq, Eq)]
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
}
