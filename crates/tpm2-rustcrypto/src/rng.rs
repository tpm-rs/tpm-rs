//! Generic [`Rng`] and [`Drbg`] wrappers over `rand_core` generators.

use rand_core::{SeedableRng, TryRng};
use sha2::{Digest, Sha256};
use tpm2::crypto::{CryptoError, Drbg, Rng};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Deterministic [`Drbg`] wrapper around any infallible [`SeedableRng`] with
/// `Seed = [u8; 32]`.
///
/// Seeded via `SHA-256(seed)`. [`Rng::stir_bytes`] draws 32 bytes from the
/// current state and rekeys with `SHA-256(drawn || data)`.
#[derive(Debug)]
pub struct DrbgWrapper<R: SeedableRng<Seed = [u8; 32]>>(pub(crate) R);

impl<R: SeedableRng<Seed = [u8; 32]>> Drop for DrbgWrapper<R> {
    fn drop(&mut self) {
        self.0 = SeedableRng::from_seed([0u8; 32]);
        core::hint::black_box(&mut self.0);
    }
}

impl<R: SeedableRng<Seed = [u8; 32]>> ZeroizeOnDrop for DrbgWrapper<R> {}

impl<R: TryRng<Error = !> + SeedableRng<Seed = [u8; 32]>> Rng for DrbgWrapper<R> {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        let Ok(()) = self.0.try_fill_bytes(out);
        Ok(())
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let mut drawn = Zeroizing::new([0u8; 32]);
        let Ok(()) = self.0.try_fill_bytes(&mut *drawn);

        let mut h = Sha256::new();
        h.update(drawn.as_slice());
        h.update(data);
        let next_seed: Zeroizing<[u8; 32]> = Zeroizing::new(h.finalize().into());
        self.0 = SeedableRng::from_seed(*next_seed);
        Ok(())
    }
}

impl<R: TryRng<Error = !> + SeedableRng<Seed = [u8; 32]>> Drbg for DrbgWrapper<R> {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let derived: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(seed).into());
        Ok(Self(SeedableRng::from_seed(*derived)))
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

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, Ordering};

    static ZEROED_ON_DROP: AtomicBool = AtomicBool::new(false);

    struct SpyRng([u8; 32]);

    impl SeedableRng for SpyRng {
        type Seed = [u8; 32];

        fn from_seed(seed: [u8; 32]) -> Self {
            if seed == [0u8; 32] {
                ZEROED_ON_DROP.store(true, Ordering::SeqCst);
            }
            Self(seed)
        }
    }

    impl TryRng for SpyRng {
        type Error = !;

        fn try_next_u32(&mut self) -> Result<u32, !> {
            Ok(0)
        }

        fn try_next_u64(&mut self) -> Result<u64, !> {
            Ok(0)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), !> {
            dst.fill(self.0[0]);
            Ok(())
        }
    }

    #[test]
    fn drbg_wrapper_overwrites_state_on_drop() {
        ZEROED_ON_DROP.store(false, Ordering::SeqCst);
        let drbg = DrbgWrapper::<SpyRng>::from_seed(b"hierarchy-primary-seed").unwrap();
        assert!(!ZEROED_ON_DROP.load(Ordering::SeqCst));
        drop(drbg);
        assert!(ZEROED_ON_DROP.load(Ordering::SeqCst));
    }
}
