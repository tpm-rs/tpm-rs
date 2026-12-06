//! [`Random`], [`Rng`], and [`Drbg`]: zero-sized OS entropy (`getrandom`) and
//! a deterministic ChaCha20 RNG.

use core::{convert::Infallible, fmt};

use rand_chacha::{
    ChaCha20Rng,
    rand_core::{Rng as _, SeedableRng as _, TryCryptoRng, TryRng},
};
use sha2::{Digest, Sha256};
use tpm2::crypto::{CryptoError, Drbg, Rng, backend::Random};

use crate::RustCrypto;

/// Deterministic ChaCha20 DRBG for [`RustCrypto`], keyed with `SHA-256(seed)`.
///
/// [`Rng::stir_bytes`] draws 32 bytes from the current state and rekeys it with
/// `SHA-256(drawn || data)`.
///
/// Also implements `rand_core`'s [`TryRng<Error = Infallible>`] (and therefore
/// [`rand_core::Rng`] and [`rand_core::CryptoRng`]) for RustCrypto crates that
/// require an infallible RNG.
pub struct RustCryptoDrbg(ChaCha20Rng);

impl fmt::Debug for RustCryptoDrbg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Don't leak the DRBG state.
        f.debug_struct("RustCryptoDrbg").finish_non_exhaustive()
    }
}

impl Rng for RustCryptoDrbg {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.0.fill_bytes(out);
        Ok(())
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let mut drawn = [0u8; 32];
        self.0.fill_bytes(&mut drawn);
        let key = Sha256::new()
            .chain_update(drawn)
            .chain_update(data)
            .finalize();
        self.0 = ChaCha20Rng::from_seed(key.into());
        Ok(())
    }
}

impl Drbg for RustCryptoDrbg {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(ChaCha20Rng::from_seed(Sha256::digest(seed).into())))
    }
}

impl TryRng for RustCryptoDrbg {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.0.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(self.0.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.0.fill_bytes(dst);
        Ok(())
    }
}

impl TryCryptoRng for RustCryptoDrbg {}

/// Non-deterministic OS random number generator (`getrandom`) for
/// [`RustCrypto`].
///
/// Zero-sized; [`Rng::stir_bytes`] is a no-op.
#[derive(Debug, Default)]
pub struct RustCryptoRng;

impl RustCryptoRng {
    /// Seeds a temporary infallible [`ChaCha20Rng`] from `getrandom` and passes
    /// it to `f`, so OS RNG errors are propagated instead of swallowed.
    pub(crate) fn with_chacha<T>(
        &mut self,
        f: impl FnOnce(&mut ChaCha20Rng) -> T,
    ) -> Result<T, CryptoError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| CryptoError::Internal)?;
        Ok(f(&mut ChaCha20Rng::from_seed(seed)))
    }
}

impl Random for RustCrypto {
    type Rng = RustCryptoRng;
    type Drbg = RustCryptoDrbg;
}

impl Rng for RustCryptoRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        getrandom::fill(out).map_err(|_| CryptoError::Internal)
    }

    fn stir_bytes(&mut self, _data: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
}

impl TryRng for RustCryptoRng {
    type Error = CryptoError;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        getrandom::u32().map_err(|_| CryptoError::Internal)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        getrandom::u64().map_err(|_| CryptoError::Internal)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.fill_bytes(dst)
    }
}

impl TryCryptoRng for RustCryptoRng {}
