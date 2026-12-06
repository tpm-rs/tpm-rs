//! Generic [`Rng`] and [`Drbg`] wrappers over `rand_core` generators.

use rand_core::{SeedableRng, TryRng};
use sha2::{Digest, Sha256};
use tpm2::crypto::{CryptoError, Drbg, Rng};

/// Deterministic [`Drbg`] wrapper around any infallible [`SeedableRng`] with
/// `Seed = [u8; 32]`.
///
/// Seeded via `SHA-256(seed)`. [`Rng::stir_bytes`] draws 32 bytes from the
/// current state and rekeys with `SHA-256(drawn || data)`.
#[derive(Debug)]
pub struct DrbgWrapper<R>(pub(crate) R);

impl<R: TryRng<Error = !> + SeedableRng<Seed = [u8; 32]>> Rng for DrbgWrapper<R> {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        let Ok(()) = self.0.try_fill_bytes(out);
        Ok(())
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let mut drawn = [0u8; 32];
        let Ok(()) = self.0.try_fill_bytes(&mut drawn);

        let mut h = Sha256::new();
        h.update(drawn);
        h.update(data);
        self.0 = SeedableRng::from_seed(h.finalize().into());
        Ok(())
    }
}

impl<R: TryRng<Error = !> + SeedableRng<Seed = [u8; 32]>> Drbg for DrbgWrapper<R> {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(SeedableRng::from_seed(Sha256::digest(seed).into())))
    }
}

/// Non-deterministic [`Rng`] wrapper around any [`TryRng`].
///
/// [`Rng::stir_bytes`] is a no-op.
#[derive(Debug, Default)]
pub struct RngWrapper<R>(pub(crate) R);

impl<R: TryRng> Rng for RngWrapper<R> {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.0
            .try_fill_bytes(out)
            .map_err(|_| CryptoError::Internal)
    }

    fn stir_bytes(&mut self, _data: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
}
