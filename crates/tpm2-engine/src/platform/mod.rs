//! Platform abstractions for [`Engine`](crate::Engine).

use tpm2::crypto::{Crypto, CryptoError, backend::Random};

use crate::nv::IndexState;
use crate::state::Nv;

/// In-memory NV Index storage backing [`Nv::index`](crate::state::Nv::index).
///
/// Any [`NvStorage`](crate::nv::NvStorage) medium that implements [`Default`]
/// (such as [`RamStorageMock`](crate::nv::ram_storage_mock::RamStorageMock))
/// implements [`IndexData`] automatically.
pub trait IndexData: Default + IndexState {}

impl<T: Default + IndexState> IndexData for T {}

/// In-memory storage for persistent objects (placeholder until
/// `TPM2_EvictControl` is added).
pub trait EvictData: Default {}

/// Platform-specific dependencies for [`Engine`](crate::Engine).
pub trait Platform: Sized {
    /// Cryptography backend implementing [`Crypto`].
    type Crypto: Crypto;

    /// NV Index data, stored in [`Nv::index`](crate::state::Nv::index).
    type IndexData: IndexData;

    /// Persistent object data, stored in [`Nv::evict`](crate::state::Nv::evict).
    type EvictData: EvictData;

    /// Reseeds the engine's non-deterministic RNG during `TPM2_Startup`.
    ///
    /// Platforms backed by a system RNG can return `Ok(())`; platforms using a
    /// fail-closed software DRBG should seed `rng` from hardware entropy via a
    /// backend-specific method here.
    fn reseed(&mut self, rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError>;

    /// Returns the 64-bit firmware version reported in `TPMS_ATTEST::firmwareVersion`.
    fn firmware_version(&self) -> u64 {
        0
    }

    /// Reads NV data from external storage into `nv` on `_TPM_Init`.
    ///
    /// Platforms whose [`Self::IndexData`] is the NV medium itself have nothing to do.
    fn load_nv(&mut self, nv: &mut Nv<Self>) {
        let _ = nv;
    }

    /// Syncs NV data from `nv` back to external storage after command execution.
    ///
    /// Platforms whose [`Self::IndexData`] is the NV medium itself have nothing to do.
    fn store_nv(&mut self, nv: &Nv<Self>) {
        let _ = nv;
    }
}
