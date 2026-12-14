//! Platform abstractions for [`Engine`](crate::Engine).

use tpm2::crypto::{Crypto, CryptoError, backend::Random};

use crate::pcr::PcrState;

/// In-memory NV Index storage (placeholder until NV commands are added).
pub trait IndexData: Default {}

/// In-memory storage for persistent objects (placeholder until
/// `TPM2_EvictControl` is added).
pub trait EvictData: Default {}

/// Platform-specific dependencies for [`Engine`](crate::Engine).
pub trait Platform {
    /// Cryptography backend implementing [`Crypto`].
    type Crypto: Crypto;

    /// NV Index data, stored in [`Nv::index`](crate::state::Nv::index).
    type IndexData: IndexData;

    /// Persistent object data, stored in [`Nv::evict`](crate::state::Nv::evict).
    type EvictData: EvictData;

    /// PCR state, attributes, and backing storage, stored in
    /// [`State::pcrs`](crate::state::State::pcrs).
    type PcrState: PcrState;

    /// Reseeds the engine's non-deterministic RNG during `TPM2_Startup`.
    ///
    /// Platforms backed by a system RNG can return `Ok(())`; platforms using a
    /// fail-closed software DRBG should seed `rng` from hardware entropy via a
    /// backend-specific method here.
    fn reseed(&mut self, rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError>;
}
