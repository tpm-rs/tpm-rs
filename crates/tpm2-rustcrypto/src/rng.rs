//! [`Random`] and [`Rng`]: OS entropy (`getrandom`) or a deterministic ChaCha20
//! RNG.

use core::fmt;

use rand_chacha::{
    ChaCha20Rng,
    rand_core::{Rng as _, SeedableRng as _, TryCryptoRng, TryRng},
};
use sha2::{Digest, Sha256};
use tpm2::crypto::{CryptoError, Rng, backend::Random};

use crate::RustCrypto;

/// Random number generator for [`RustCrypto`].
///
/// - [`Default::default`] uses the OS RNG (`getrandom`), which ignores
///   [`Rng::stir_bytes`].
/// - [`Rng::from_seed`] returns a deterministic ChaCha20 RNG keyed with
///   `SHA-256(seed)`. On a seeded instance, [`Rng::stir_bytes`] draws 32 bytes
///   from the current state and rekeys it with `SHA-256(drawn || data)`.
pub struct RustCryptoRng(Kind);

#[expect(
    clippy::large_enum_variant,
    reason = "`#![no_std]` without `alloc`; store `ChaCha20Rng` inline"
)]
enum Kind {
    GetRandom,
    ChaCha(ChaCha20Rng),
}

impl Default for RustCryptoRng {
    fn default() -> Self {
        Self(Kind::GetRandom)
    }
}

impl RustCryptoRng {
    /// Runs `f` with an infallible [`ChaCha20Rng`].
    ///
    /// For [`Kind::GetRandom`], seeds a fresh [`ChaCha20Rng`] once from
    /// `getrandom` so OS RNG errors are propagated instead of swallowed.
    pub(crate) fn with_chacha<T>(
        &mut self,
        f: impl FnOnce(&mut ChaCha20Rng) -> T,
    ) -> Result<T, CryptoError> {
        match &mut self.0 {
            Kind::ChaCha(rng) => Ok(f(rng)),
            Kind::GetRandom => {
                let mut seed = [0u8; 32];
                getrandom::fill(&mut seed).map_err(|_| CryptoError::Internal)?;
                Ok(f(&mut ChaCha20Rng::from_seed(seed)))
            }
        }
    }
}

impl fmt::Debug for RustCryptoRng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Don't leak the RNG state.
        f.debug_struct("RustCryptoRng").finish_non_exhaustive()
    }
}

impl Random for RustCrypto {
    type Rng = RustCryptoRng;
}

impl Rng for RustCryptoRng {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(Kind::ChaCha(ChaCha20Rng::from_seed(
            Sha256::digest(seed).into(),
        ))))
    }

    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        let Kind::ChaCha(rng) = &mut self.0 else {
            return getrandom::fill(out).map_err(|_| CryptoError::Internal);
        };
        rng.fill_bytes(out);
        Ok(())
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let Kind::ChaCha(rng) = &mut self.0 else {
            return Ok(());
        };
        let mut drawn = [0u8; 32];
        rng.fill_bytes(&mut drawn);
        let key = Sha256::new()
            .chain_update(drawn)
            .chain_update(data)
            .finalize();
        *rng = ChaCha20Rng::from_seed(key.into());
        Ok(())
    }

    fn is_system_rng(&self) -> bool {
        !matches!(self.0, Kind::ChaCha(_))
    }
}

impl TryRng for RustCryptoRng {
    type Error = CryptoError;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        match &mut self.0 {
            Kind::ChaCha(rng) => Ok(rng.next_u32()),
            Kind::GetRandom => getrandom::u32().map_err(|_| CryptoError::Internal),
        }
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        match &mut self.0 {
            Kind::ChaCha(rng) => Ok(rng.next_u64()),
            Kind::GetRandom => getrandom::u64().map_err(|_| CryptoError::Internal),
        }
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.fill_bytes(dst)
    }
}

impl TryCryptoRng for RustCryptoRng {}
