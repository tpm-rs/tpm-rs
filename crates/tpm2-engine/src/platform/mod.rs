//! Platform abstractions for [`Engine`](crate::Engine).

use tpm2::crypto::backend::{Random, Symmetric};
use tpm2::crypto::{Crypto, CryptoError};
use tpm2::{Alg, AlgSym, TpmiAlgHash};

/// Returns `true` if `candidate` has strictly stronger key size than `current`,
/// or ties on key size while preferring `Alg::AES` over non-AES families.
const fn is_stronger_sym(candidate: AlgSym, current: Option<AlgSym>) -> bool {
    match current {
        None => true,
        Some(prev) => {
            let c_bytes = candidate.key_bytes();
            let p_bytes = prev.key_bytes();
            c_bytes > p_bytes
                || (c_bytes == p_bytes
                    && matches!(candidate.algorithm(), Alg::AES)
                    && !matches!(prev.algorithm(), Alg::AES))
        }
    }
}

/// Selects the strongest symmetric block cipher supported by `C` for context
/// encryption (TPM 2.0 Part 1 §27.3.1), comparing key strength across all
/// supported block cipher families first and using `Alg::AES` only as a
/// tie-breaker for equal key sizes. Falls back to the strongest
/// feature-enabled cipher in `AlgSym::ALL` so cipherless test platforms still
/// compile.
const fn default_context_encrypt_alg<C: Symmetric>() -> AlgSym {
    let mut best_supported: Option<AlgSym> = None;
    let mut fallback: Option<AlgSym> = None;
    let mut i = 0;
    while i < AlgSym::ALL.len() {
        let alg = AlgSym::ALL[i];
        if crate::object_validation::sym_alg_supported::<C>(alg)
            && is_stronger_sym(alg, best_supported)
        {
            best_supported = Some(alg);
        }
        if is_stronger_sym(alg, fallback) {
            fallback = Some(alg);
        }
        i += 1;
    }
    if let Some(alg) = best_supported {
        alg
    } else if let Some(alg) = fallback {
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

#[cfg(test)]
mod tests {
    use tpm2::crypto::backend::{Symmetric, SymmetricState};
    use tpm2::crypto::{Block, CryptoError, Direction};

    use super::*;

    struct StubSym;

    impl<const KEY_SIZE: usize> SymmetricState<KEY_SIZE> for StubSym {
        fn init(_: &[u8; KEY_SIZE]) -> Result<Self, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn ctr(&self, _: &mut Block, _: &mut [u8]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn ofb(&self, _: &mut Block, _: &mut [u8]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn cbc(&self, _: Direction, _: &mut Block, _: &mut [Block]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn cfb(&self, _: Direction, _: &mut Block, _: &mut [u8]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn ecb(&self, _: Direction, _: &mut [Block]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
    }

    struct Aes128AndCamellia256;
    impl Symmetric for Aes128AndCamellia256 {
        type Aes128 = StubSym;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = StubSym;
    }

    struct Aes128AndCamellia192;
    impl Symmetric for Aes128AndCamellia192 {
        type Aes128 = StubSym;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = StubSym;
        type Camellia256 = !;
    }

    struct Aes256AndCamellia256;
    impl Symmetric for Aes256AndCamellia256 {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = StubSym;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = StubSym;
    }

    struct Aes128AndSm4;
    impl Symmetric for Aes128AndSm4 {
        type Aes128 = StubSym;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = StubSym;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }

    struct Sm4Only;
    impl Symmetric for Sm4Only {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = StubSym;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }

    struct NoCiphers;
    impl Symmetric for NoCiphers {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }

    #[test]
    fn default_context_encrypt_alg_picks_strongest_cipher_with_aes_tiebreaker() {
        assert_eq!(
            default_context_encrypt_alg::<Aes128AndCamellia256>(),
            AlgSym::Camellia256
        );
        assert_eq!(
            default_context_encrypt_alg::<Aes128AndCamellia192>(),
            AlgSym::Camellia192
        );
        assert_eq!(
            default_context_encrypt_alg::<Aes256AndCamellia256>(),
            AlgSym::Aes256
        );
        assert_eq!(
            default_context_encrypt_alg::<Aes128AndSm4>(),
            AlgSym::Aes128
        );
        assert_eq!(default_context_encrypt_alg::<Sm4Only>(), AlgSym::Sm4_128);
        assert_eq!(default_context_encrypt_alg::<NoCiphers>(), AlgSym::Aes256);
    }
}
