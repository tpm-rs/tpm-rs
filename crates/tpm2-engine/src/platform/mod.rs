//! Platform abstractions for [`Engine`](crate::Engine).

use tpm2::crypto::backend::{Random, Symmetric};
use tpm2::crypto::{Crypto, CryptoError};
use tpm2::{Alg, AlgSym, TpmiAlgHash};

/// Selects the strongest symmetric block cipher supported by `C` for context
/// encryption (TPM 2.0 Part 1 §27.3.1), preferring the largest supported AES
/// key size (`Aes256` -> `Aes192` -> `Aes128`), then the largest supported
/// cipher of any family, and finally falling back to the strongest
/// feature-enabled cipher in `AlgSym::ALL` so cipherless test platforms still
/// compile.
const fn default_context_encrypt_alg<C: Symmetric>() -> AlgSym {
    let mut best_supported_aes: Option<AlgSym> = None;
    let mut best_supported_any: Option<AlgSym> = None;
    let mut fallback_aes: Option<AlgSym> = None;
    let mut fallback_any: Option<AlgSym> = None;
    let mut i = 0;
    while i < AlgSym::ALL.len() {
        let alg = AlgSym::ALL[i];
        let is_aes = matches!(alg.algorithm(), Alg::AES);
        if crate::object_validation::sym_alg_supported::<C>(alg) {
            if is_aes {
                let replace = match best_supported_aes {
                    None => true,
                    Some(prev) => alg.key_bytes() > prev.key_bytes(),
                };
                if replace {
                    best_supported_aes = Some(alg);
                }
            }
            let replace_any = match best_supported_any {
                None => true,
                Some(prev) => alg.key_bytes() > prev.key_bytes(),
            };
            if replace_any {
                best_supported_any = Some(alg);
            }
        }
        if is_aes {
            let replace = match fallback_aes {
                None => true,
                Some(prev) => alg.key_bytes() > prev.key_bytes(),
            };
            if replace {
                fallback_aes = Some(alg);
            }
        }
        let replace_fallback = match fallback_any {
            None => true,
            Some(prev) => alg.key_bytes() > prev.key_bytes(),
        };
        if replace_fallback {
            fallback_any = Some(alg);
        }
        i += 1;
    }
    if let Some(alg) = best_supported_aes {
        alg
    } else if let Some(alg) = best_supported_any {
        alg
    } else if let Some(alg) = fallback_aes {
        alg
    } else if let Some(alg) = fallback_any {
        alg
    } else {
        panic!("at least one symmetric block cipher feature must be enabled in tpm2")
    }
}

use crate::nv::{IndexState, StorageError};
use crate::object::LoadedObject;
use crate::pcr::PcrState;
use crate::state::{Nv, Session};

/// In-memory NV storage for NV Indices and persistent objects, backing
/// [`Nv::index`](crate::state::Nv::index).
///
/// Any [`NvStorage`](crate::nv::NvStorage) medium that implements [`Default`]
/// (such as [`RamStorageMock`](crate::nv::ram_storage_mock::RamStorageMock))
/// implements [`IndexData`] automatically.
pub trait IndexData: Default + IndexState {}

impl<T: Default + IndexState> IndexData for T {}

/// Backing storage for a fixed-capacity table of optional entries in
/// [`State`](crate::state::State) (such as loaded objects or active sessions).
pub trait SlotStorage {
    /// Entry type stored in each slot.
    type Item;

    /// Creates an empty slot table with every slot set to `None`.
    fn empty() -> Self;

    /// Returns all slots as a shared slice.
    fn as_slice(&self) -> &[Option<Self::Item>];

    /// Returns all slots as a mutable slice.
    fn as_mut_slice(&mut self) -> &mut [Option<Self::Item>];
}

/// Fixed-capacity array storage for `N` optional entries.
pub struct FixedSlots<T, const N: usize>([Option<T>; N]);

impl<T, const N: usize> Default for FixedSlots<T, N> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<T, const N: usize> SlotStorage for FixedSlots<T, N> {
    type Item = T;

    fn empty() -> Self {
        Self([const { None }; N])
    }

    fn as_slice(&self) -> &[Option<T>] {
        &self.0
    }

    fn as_mut_slice(&mut self) -> &mut [Option<T>] {
        &mut self.0
    }
}

/// Platform-specific dependencies for [`Engine`](crate::Engine).
pub trait Platform: Sized {
    /// Cryptography backend implementing [`Crypto`].
    type Crypto: Crypto;

    /// NV Index and persistent object storage, stored in
    /// [`Nv::index`](crate::state::Nv::index).
    type IndexData: IndexData;

    /// Backing storage for simultaneously loaded objects in
    /// [`State::objects`](crate::state::State::objects) (e.g.
    /// `FixedSlots<LoadedObject<Self::Crypto>, 4>`).
    type ObjectSlots: SlotStorage<Item = LoadedObject<Self::Crypto>>;

    /// Backing storage for simultaneously active sessions in
    /// [`State::sessions`](crate::state::State::sessions) (e.g.
    /// `FixedSlots<Session, 4>`).
    type SessionSlots: SlotStorage<Item = Session>;

    /// PCR state, attributes, and backing storage, stored in
    /// [`State::pcrs`](crate::state::State::pcrs).
    type PcrState: PcrState;

    /// Hash algorithm used for context/ticket integrity HMACs and attestation
    /// obfuscation (`CONTEXT_INTEGRITY_HASH_ALG`).
    const CONTEXT_INTEGRITY_HASH_ALG: TpmiAlgHash = TpmiAlgHash::Sha256;

    /// Symmetric block cipher used to encrypt saved contexts in CFB mode
    /// (`CONTEXT_ENCRYPT_ALG`, Part 1 §27.3.1).
    const CONTEXT_ENCRYPT_ALG: AlgSym = default_context_encrypt_alg::<Self::Crypto>();

    /// Reseeds the engine's non-deterministic RNG during `TPM2_Startup`.
    ///
    /// Platforms backed by a system RNG can return `Ok(())`; platforms using a
    /// fail-closed software DRBG should seed `rng` from hardware entropy via a
    /// backend-specific method here.
    fn reseed(&mut self, rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError>;

    /// Returns the current reading of a monotonic platform millisecond timer.
    ///
    /// Used to advance TPM `Time` and `Clock` (TPM 2.0 Part 1 §33, "Timing
    /// Components", §33.2–§33.3). On `_TPM_Init`, `Time` restarts at zero and advances by the
    /// delta of subsequent readings; any backward jump is clamped to zero
    /// elapsed time.
    fn time_ms(&self) -> u64;

    /// Returns the 64-bit firmware version embedded in attestation structures
    /// (`(TPM_PT_FIRMWARE_VERSION_1 << 32) | TPM_PT_FIRMWARE_VERSION_2`).
    fn firmware_version(&self) -> u64 {
        0
    }

    /// Returns the 4-byte vendor ID reported by `TPM_PT_MANUFACTURER`.
    fn manufacturer(&self) -> u32 {
        0
    }

    /// Returns the four 4-byte vendor string words reported by
    /// `TPM_PT_VENDOR_STRING_1` through `TPM_PT_VENDOR_STRING_4`.
    fn vendor_strings(&self) -> [u32; 4] {
        [0; 4]
    }

    /// Returns the vendor-defined TPM model reported by `TPM_PT_VENDOR_TPM_TYPE`.
    fn vendor_tpm_type(&self) -> u32 {
        0
    }

    /// Returns `(TPM_PT_FIRMWARE_SVN, TPM_PT_FIRMWARE_MAX_SVN)`.
    fn firmware_svn(&self) -> (u16, u16) {
        (0, 0)
    }

    /// Executes platform-specific cryptographic / hardware self-tests for
    /// `TPM2_SelfTest` and on-demand self-testing before cryptographic
    /// commands (Part 1 §9.3, Part 3 §10.1).
    ///
    /// Returning `Err(_)` puts the TPM into failure mode (`TPM_RC_FAILURE`).
    fn self_test(&mut self, full_test: bool) -> Result<(), CryptoError>;

    /// Reads NV data from external storage into `nv` on `_TPM_Init`.
    ///
    /// Platforms whose [`Self::IndexData`] is the NV medium itself have nothing to do.
    fn load_nv(&mut self, nv: &mut Nv<Self>) -> Result<(), StorageError> {
        let _ = nv;
        Ok(())
    }

    /// Syncs NV data from `nv` back to external storage after command execution
    /// (including when a command modified NV before failing with a non-`FAILURE`
    /// response code).
    ///
    /// Platforms whose [`Self::IndexData`] is the NV medium itself have nothing to do.
    fn store_nv(&mut self, nv: &Nv<Self>) -> Result<(), StorageError> {
        let _ = nv;
        Ok(())
    }
}
