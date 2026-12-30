//! Random number generation: SP 800-90A AES-256 `CTR_DRBG` ([`CtrDrbg`]) and
//! generic [`Rng`] / [`Drbg`] wrappers over `rand_core` generators.

use core::fmt;

use aes::Aes256;
use cipher::{BlockCipherEncrypt, KeyInit};
use rand_core::{SeedableRng, TryCryptoRng, TryRng};
use sha2::{Digest, Sha256, Sha384};
use tpm2::crypto::{CryptoError, Drbg, Rng};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// AES-256 key length in bytes.
const KEY_LEN: usize = 32;
/// AES block length in bytes.
const BLOCK_LEN: usize = 16;
/// SP 800-90A AES-256 `CTR_DRBG` `seedlen = keylen + outlen` in bytes.
const SEED_LEN: usize = KEY_LEN + BLOCK_LEN;
/// SP 800-90A AES-256 `CTR_DRBG` maximum bytes per generate request (64 KiB).
const MAX_GENERATE_LEN: usize = 65536;
/// SP 800-90A Table 3 maximum generate requests between reseeds (`2^48`).
const MAX_RESEED_COUNT: u64 = 1 << 48;

/// Returns `SHA-384(input)` (48 bytes = AES-256 `CTR_DRBG` `seedlen`).
fn sha384(input: &[u8]) -> Zeroizing<[u8; SEED_LEN]> {
    let mut out = Zeroizing::new([0u8; SEED_LEN]);
    let mut hasher = Sha384::new();
    hasher.update(input);
    hasher.finalize_into((&mut *out).into());
    out
}

/// Internal SP 800-90A §10.2.1 AES-256 `CTR_DRBG` state implementing
/// [`TryCryptoRng`] for direct use by RustCrypto key generators.
pub(crate) struct CtrDrbgCore {
    key: [u8; KEY_LEN],
    v: [u8; BLOCK_LEN],
    reseed_counter: u64,
}

impl Zeroize for CtrDrbgCore {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.v.zeroize();
        self.reseed_counter.zeroize();
    }
}

impl Drop for CtrDrbgCore {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for CtrDrbgCore {}

impl CtrDrbgCore {
    /// Increments `V` by 1 modulo `2^128` in big-endian byte order
    /// (SP 800-90A §10.2.1).
    fn inc_v(&mut self) {
        self.v = u128::from_be_bytes(self.v).wrapping_add(1).to_be_bytes();
    }

    /// SP 800-90A §10.2.1.2 `CTR_DRBG_Update(provided_data, Key, V)`.
    fn update(&mut self, provided_data: &[u8; SEED_LEN]) {
        let cipher = Aes256::new((&self.key).into());
        let mut temp = Zeroizing::new([0u8; SEED_LEN]);
        for chunk in temp.as_chunks_mut::<BLOCK_LEN>().0 {
            self.inc_v();
            cipher.encrypt_block_b2b((&self.v).into(), chunk.into());
        }
        for (t, p) in temp.iter_mut().zip(provided_data.iter()) {
            *t ^= *p;
        }
        self.key.copy_from_slice(&temp[..KEY_LEN]);
        self.v.copy_from_slice(&temp[KEY_LEN..]);
    }

    /// SP 800-90A §10.2.1.3.1 `CTR_DRBG_Instantiate_algorithm` (no DF).
    fn from_entropy(entropy: &[u8; SEED_LEN]) -> Self {
        let mut drbg = Self {
            key: [0u8; KEY_LEN],
            v: [0u8; BLOCK_LEN],
            reseed_counter: 1,
        };
        drbg.update(entropy);
        drbg
    }

    /// SP 800-90A §10.2.1.4.1 `CTR_DRBG_Reseed_algorithm` (no DF).
    fn reseed(&mut self, entropy: &[u8; SEED_LEN]) {
        self.update(entropy);
        self.reseed_counter = 1;
    }

    /// SP 800-90A §10.2.1.5.1 `CTR_DRBG_Generate_algorithm` (no DF).
    fn generate(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        let mut block = Zeroizing::new([0u8; BLOCK_LEN]);
        for chunk in out.chunks_mut(MAX_GENERATE_LEN) {
            if self.reseed_counter > MAX_RESEED_COUNT {
                return Err(CryptoError::Internal);
            }
            let cipher = Aes256::new((&self.key).into());
            for sub in chunk.chunks_mut(BLOCK_LEN) {
                self.inc_v();
                cipher.encrypt_block_b2b((&self.v).into(), (&mut *block).into());
                sub.copy_from_slice(&block[..sub.len()]);
            }
            self.update(&[0u8; SEED_LEN]);
            self.reseed_counter += 1;
        }
        Ok(())
    }
}

impl TryRng for CtrDrbgCore {
    type Error = CryptoError;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.generate(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.generate(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.generate(dst)
    }
}

impl TryCryptoRng for CtrDrbgCore {}

/// NIST SP 800-90A §10.2.1 AES-256 `CTR_DRBG` (no derivation function,
/// `seedlen = 48`).
///
/// Instantiated from `SHA-384(seed)` and reseeded with `SHA-384(data)` by
/// [`Rng::stir_bytes`], matching `tpm2-boringssl`'s `CTR_DRBG_STATE` for
/// primary-key generation. Internal key and counter state are zeroized on drop.
pub struct CtrDrbg(pub(crate) CtrDrbgCore);

impl fmt::Debug for CtrDrbg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtrDrbg").finish_non_exhaustive()
    }
}

impl ZeroizeOnDrop for CtrDrbg {}

impl Rng for CtrDrbg {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.0.generate(out)
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let entropy = sha384(data);
        self.0.reseed(&entropy);
        Ok(())
    }
}

impl Drbg for CtrDrbg {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let entropy = sha384(seed);
        Ok(Self(CtrDrbgCore::from_entropy(&entropy)))
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    /// BoringSSL `CTRDRBGTest.Basic` / NIST SP 800-90A AES-256 `CTR_DRBG`
    /// (no DF) known-answer test vector: instantiate -> reseed -> two 64-byte
    /// generates.
    #[test]
    fn ctr_drbg_sp800_90a_kat() {
        const SEED: [u8; SEED_LEN] = [
            0xe4, 0xbc, 0x23, 0xc5, 0x08, 0x9a, 0x19, 0xd8, 0x6f, 0x41, 0x19, 0xcb, 0x3f, 0xa0,
            0x8c, 0x0a, 0x49, 0x91, 0xe0, 0xa1, 0xde, 0xf1, 0x7e, 0x10, 0x1e, 0x4c, 0x14, 0xd9,
            0xc3, 0x23, 0x46, 0x0a, 0x7c, 0x2f, 0xb5, 0x8e, 0x0b, 0x08, 0x6c, 0x6c, 0x57, 0xb5,
            0x5f, 0x56, 0xca, 0xe2, 0x5b, 0xad,
        ];
        const RESEED: [u8; SEED_LEN] = [
            0xfd, 0x85, 0xa8, 0x36, 0xbb, 0xa8, 0x50, 0x19, 0x88, 0x1e, 0x8c, 0x6b, 0xad, 0x23,
            0xc9, 0x06, 0x1a, 0xdc, 0x75, 0x47, 0x76, 0x59, 0xac, 0xae, 0xa8, 0xe4, 0xa0, 0x1d,
            0xfe, 0x07, 0xa1, 0x83, 0x2d, 0xad, 0x1c, 0x13, 0x6f, 0x59, 0xd7, 0x0f, 0x86, 0x53,
            0xa5, 0xdc, 0x11, 0x86, 0x63, 0xd6,
        ];
        const EXPECTED: [u8; 64] = [
            0xb2, 0xcb, 0x89, 0x05, 0xc0, 0x5e, 0x59, 0x50, 0xca, 0x31, 0x89, 0x50, 0x96, 0xbe,
            0x29, 0xea, 0x3d, 0x5a, 0x3b, 0x82, 0xb2, 0x69, 0x49, 0x55, 0x54, 0xeb, 0x80, 0xfe,
            0x07, 0xde, 0x43, 0xe1, 0x93, 0xb9, 0xe7, 0xc3, 0xec, 0xe7, 0x3b, 0x80, 0xe0, 0x62,
            0xb1, 0xc1, 0xf6, 0x82, 0x02, 0xfb, 0xb1, 0xc5, 0x2a, 0x04, 0x0e, 0xa2, 0x47, 0x88,
            0x64, 0x29, 0x52, 0x82, 0x23, 0x4a, 0xaa, 0xda,
        ];

        let mut drbg = CtrDrbg(CtrDrbgCore::from_entropy(&SEED));
        drbg.0.reseed(&RESEED);
        let mut out = [0u8; 64];
        drbg.fill_bytes(&mut out).unwrap();
        drbg.fill_bytes(&mut out).unwrap();
        assert_eq!(out, EXPECTED);
    }

    #[test]
    fn from_seed_determinism_and_stir_divergence() {
        let mut a = CtrDrbg::from_seed(b"primary-seed").unwrap();
        let mut b = CtrDrbg::from_seed(b"primary-seed").unwrap();
        let mut c = CtrDrbg::from_seed(b"different-seed").unwrap();

        let (mut out_a, mut out_b, mut out_c) = ([0u8; 64], [0u8; 64], [0u8; 64]);
        a.fill_bytes(&mut out_a).unwrap();
        b.fill_bytes(&mut out_b).unwrap();
        c.fill_bytes(&mut out_c).unwrap();
        assert_eq!(out_a, out_b);
        assert_ne!(out_a, out_c);

        // Stirring diverges from an unstirred instance with identical prior state.
        a.stir_bytes(b"extra-entropy").unwrap();
        a.fill_bytes(&mut out_a).unwrap();
        b.fill_bytes(&mut out_b).unwrap();
        assert_ne!(out_a, out_b);
    }

    #[test]
    fn reseed_counter_limit_enforced() {
        let mut drbg = CtrDrbg::from_seed(b"limit-test").unwrap();
        drbg.0.reseed_counter = MAX_RESEED_COUNT;
        let mut out = [0u8; 16];
        drbg.fill_bytes(&mut out).unwrap();
        assert_eq!(drbg.0.reseed_counter, MAX_RESEED_COUNT + 1);

        assert_eq!(drbg.fill_bytes(&mut out), Err(CryptoError::Internal));
        assert_eq!(drbg.0.try_next_u32(), Err(CryptoError::Internal));
        assert_eq!(drbg.0.try_next_u64(), Err(CryptoError::Internal));

        // Reseeding resets the counter and allows further generation.
        drbg.stir_bytes(b"reseed").unwrap();
        assert_eq!(drbg.0.reseed_counter, 1);
        drbg.fill_bytes(&mut out).unwrap();
    }

    #[test]
    fn zeroize_clears_state_and_traits() {
        fn assert_traits<T: ZeroizeOnDrop + Send + Sync>() {}
        fn assert_try_crypto_rng<T: TryCryptoRng>() {}
        assert_traits::<CtrDrbg>();
        assert_traits::<CtrDrbgCore>();
        assert_try_crypto_rng::<CtrDrbgCore>();

        let mut drbg = CtrDrbg::from_seed(b"secret").unwrap();
        assert_ne!(drbg.0.key, [0u8; KEY_LEN]);
        assert_ne!(drbg.0.v, [0u8; BLOCK_LEN]);
        assert_ne!(drbg.0.reseed_counter, 0);

        drbg.0.zeroize();
        assert_eq!(drbg.0.key, [0u8; KEY_LEN]);
        assert_eq!(drbg.0.v, [0u8; BLOCK_LEN]);
        assert_eq!(drbg.0.reseed_counter, 0);
    }
}
