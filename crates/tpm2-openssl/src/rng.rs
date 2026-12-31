//! Random number generation: OpenSSL's zero-sized system RNG (`RAND_bytes`),
//! and a self-contained SP 800-90A AES-256 `CTR_DRBG` built on OpenSSL's
//! AES-256-ECB cipher.

use core::ffi::{c_int, c_void};

use openssl::hash::{Hasher, MessageDigest};
use openssl::symm::{Cipher, Crypter, Mode};
use tpm2::crypto::{CryptoError, Drbg, Rng, backend::Random};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::OpensslBackend;

/// AES-256 key length in bytes.
const KEY_LEN: usize = 32;
/// AES block length in bytes.
const BLOCK_LEN: usize = 16;
/// SP 800-90A AES-256 CTR_DRBG `seedlen = keylen + outlen` in bytes.
const SEED_LEN: usize = KEY_LEN + BLOCK_LEN;
/// SP 800-90A AES-256 CTR_DRBG maximum bytes per generate request (64 KiB).
const MAX_GENERATE_LEN: usize = 65536;
/// SP 800-90A Table 3 maximum generate requests between reseeds (`2^48`).
const MAX_RESEED_COUNT: u64 = 1 << 48;

/// Returns `SHA-384(input)` (48 bytes = AES-256 CTR_DRBG `seedlen`).
fn sha384(input: &[u8]) -> Result<Zeroizing<[u8; SEED_LEN]>, CryptoError> {
    let mut hasher = Hasher::new(MessageDigest::sha384()).map_err(|_| CryptoError::Internal)?;
    hasher.update(input).map_err(|_| CryptoError::Internal)?;
    let mut digest = hasher.finish().map_err(|_| CryptoError::Internal)?;
    let mut out = Zeroizing::new([0u8; SEED_LEN]);
    out.copy_from_slice(&digest);
    digest.zeroize();
    Ok(out)
}

/// Encrypts a single 16-byte block with AES-256-ECB.
fn encrypt_block(
    key: &[u8; KEY_LEN],
    input: &[u8; BLOCK_LEN],
    out: &mut [u8; BLOCK_LEN],
) -> Result<(), CryptoError> {
    let internal = |_| CryptoError::Internal;
    let mut c = Crypter::new(Cipher::aes_256_ecb(), Mode::Encrypt, key, None).map_err(internal)?;
    c.pad(false);
    // `Crypter::update` requires `output.len() >= input.len() + block_size`.
    let mut tmp = Zeroizing::new([0u8; BLOCK_LEN * 2]);
    let count = c.update(input, &mut tmp[..]).map_err(internal)?;
    let rest = c.finalize(&mut tmp[count..]).map_err(internal)?;
    if count + rest != BLOCK_LEN {
        return Err(CryptoError::Internal);
    }
    out.copy_from_slice(&tmp[..BLOCK_LEN]);
    Ok(())
}

/// OpenSSL non-deterministic system RNG (`RAND_bytes`).
///
/// Zero-sized; [`Rng::stir_bytes`] mixes caller-supplied bytes into OpenSSL's
/// CSPRNG via `RAND_add` with zero entropy estimate (`0.0`), so untrusted
/// input (e.g. from `TPM2_StirRandom`) cannot inflate OpenSSL's entropy
/// accounting.
#[derive(Debug, Default)]
pub struct OpensslRng;

impl Rng for OpensslRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        openssl::rand::rand_bytes(out).map_err(|_| CryptoError::Internal)
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        for chunk in data.chunks(c_int::MAX as usize) {
            // SAFETY: `chunk` is a valid readable slice whose length fits in
            // `c_int`. Passing `0.0` mixes the bytes into the pool without
            // crediting untrusted entropy.
            unsafe {
                openssl_sys::RAND_add(chunk.as_ptr().cast::<c_void>(), chunk.len() as c_int, 0.0);
                openssl_sys::ERR_clear_error();
            }
        }
        Ok(())
    }
}

/// Self-contained NIST SP 800-90A §10.2.1 AES-256 `CTR_DRBG` (no derivation
/// function, `seedlen = 48`) built directly on OpenSSL's AES-256-ECB cipher.
///
/// Instantiated from `SHA-384(seed)` and reseeded with `SHA-384(data)` by
/// [`Rng::stir_bytes`], matching `tpm2-boringssl`'s `CTR_DRBG_STATE` for
/// primary-key generation without depending on OpenSSL's `TEST-RAND` provider.
pub struct OpensslDrbg {
    key: [u8; KEY_LEN],
    v: [u8; BLOCK_LEN],
    reseed_counter: u64,
}

impl Drop for OpensslDrbg {
    fn drop(&mut self) {
        self.key.zeroize();
        self.v.zeroize();
        self.reseed_counter.zeroize();
    }
}

impl ZeroizeOnDrop for OpensslDrbg {}

impl OpensslDrbg {
    /// Increments `V` by 1 modulo `2^128` in big-endian byte order
    /// (SP 800-90A §10.2.1).
    fn inc_v(&mut self) {
        self.v = u128::from_be_bytes(self.v).wrapping_add(1).to_be_bytes();
    }

    /// SP 800-90A §10.2.1.2 `CTR_DRBG_Update(provided_data, Key, V)`.
    fn update(&mut self, provided_data: &[u8; SEED_LEN]) -> Result<(), CryptoError> {
        let mut temp = Zeroizing::new([0u8; SEED_LEN]);
        let mut block = Zeroizing::new([0u8; BLOCK_LEN]);
        for chunk in temp.chunks_exact_mut(BLOCK_LEN) {
            self.inc_v();
            encrypt_block(&self.key, &self.v, &mut block)?;
            chunk.copy_from_slice(&block[..]);
        }
        for (t, p) in temp.iter_mut().zip(provided_data.iter()) {
            *t ^= *p;
        }
        self.key.copy_from_slice(&temp[..KEY_LEN]);
        self.v.copy_from_slice(&temp[KEY_LEN..]);
        Ok(())
    }

    /// SP 800-90A §10.2.1.3.1 `CTR_DRBG_Instantiate_algorithm` (no DF).
    fn from_entropy(entropy: &[u8; SEED_LEN]) -> Result<Self, CryptoError> {
        let mut drbg = Self {
            key: [0u8; KEY_LEN],
            v: [0u8; BLOCK_LEN],
            reseed_counter: 1,
        };
        drbg.update(entropy)?;
        Ok(drbg)
    }

    /// SP 800-90A §10.2.1.4.1 `CTR_DRBG_Reseed_algorithm` (no DF).
    fn reseed(&mut self, entropy: &[u8; SEED_LEN]) -> Result<(), CryptoError> {
        self.update(entropy)?;
        self.reseed_counter = 1;
        Ok(())
    }
}

impl Rng for OpensslDrbg {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        let mut block = Zeroizing::new([0u8; BLOCK_LEN]);
        for chunk in out.chunks_mut(MAX_GENERATE_LEN) {
            if self.reseed_counter > MAX_RESEED_COUNT {
                return Err(CryptoError::Internal);
            }
            for sub in chunk.chunks_mut(BLOCK_LEN) {
                self.inc_v();
                encrypt_block(&self.key, &self.v, &mut block)?;
                sub.copy_from_slice(&block[..sub.len()]);
            }
            self.update(&[0u8; SEED_LEN])?;
            self.reseed_counter += 1;
        }
        Ok(())
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let entropy = sha384(data)?;
        self.reseed(&entropy)
    }
}

impl Drbg for OpensslDrbg {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let entropy = sha384(seed)?;
        Self::from_entropy(&entropy)
    }
}

impl Random for OpensslBackend {
    type Rng = OpensslRng;
    type Drbg = OpensslDrbg;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BoringSSL `CTRDRBGTest.Basic` / NIST SP 800-90A AES-256 CTR_DRBG (no DF)
    /// known-answer test vector: instantiate -> reseed -> two 64-byte generates.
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

        let mut drbg = OpensslDrbg::from_entropy(&SEED).unwrap();
        drbg.reseed(&RESEED).unwrap();
        let mut out = [0u8; 64];
        drbg.fill_bytes(&mut out).unwrap();
        drbg.fill_bytes(&mut out).unwrap();
        assert_eq!(out, EXPECTED);
    }

    #[test]
    fn from_seed_determinism_and_stir_divergence() {
        let mut a = OpensslDrbg::from_seed(b"primary-seed").unwrap();
        let mut b = OpensslDrbg::from_seed(b"primary-seed").unwrap();
        let mut c = OpensslDrbg::from_seed(b"different-seed").unwrap();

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
        let mut drbg = OpensslDrbg::from_seed(b"limit-test").unwrap();
        drbg.reseed_counter = MAX_RESEED_COUNT;
        let mut out = [0u8; 16];
        drbg.fill_bytes(&mut out).unwrap();
        assert_eq!(drbg.reseed_counter, MAX_RESEED_COUNT + 1);

        assert_eq!(drbg.fill_bytes(&mut out), Err(CryptoError::Internal));

        // Reseeding resets the counter and allows further generation.
        drbg.stir_bytes(b"reseed").unwrap();
        assert_eq!(drbg.reseed_counter, 1);
        drbg.fill_bytes(&mut out).unwrap();
    }

    #[test]
    fn drop_zeroizes_state() {
        fn assert_traits<T: ZeroizeOnDrop + Send + Sync>() {}
        assert_traits::<OpensslDrbg>();

        let mut slot = core::mem::MaybeUninit::new(OpensslDrbg::from_seed(b"secret").unwrap());
        // SAFETY: `slot` was just initialized with a valid `OpensslDrbg`.
        let state = unsafe { slot.assume_init_ref() };
        assert_ne!(state.key, [0u8; KEY_LEN]);
        assert_ne!(state.v, [0u8; BLOCK_LEN]);
        assert_ne!(state.reseed_counter, 0);

        // SAFETY: `slot` holds an initialized `OpensslDrbg`; `drop_in_place`
        // runs `Drop::drop` once and `MaybeUninit` will not drop it again.
        unsafe { core::ptr::drop_in_place(slot.as_mut_ptr()) };

        // SAFETY: `OpensslDrbg` consists solely of byte arrays and a `u64`,
        // all overwritten with zero by `Drop::drop`.
        let ptr = slot.as_ptr();
        let (key, v, counter) = unsafe {
            (
                core::ptr::read(&raw const (*ptr).key),
                core::ptr::read(&raw const (*ptr).v),
                core::ptr::read(&raw const (*ptr).reseed_counter),
            )
        };
        assert_eq!(key, [0u8; KEY_LEN]);
        assert_eq!(v, [0u8; BLOCK_LEN]);
        assert_eq!(counter, 0);
    }

    #[test]
    fn openssl_rng_stir_bytes_and_fill() {
        let mut rng = OpensslRng;
        rng.stir_bytes(b"").unwrap();
        rng.stir_bytes(b"tpm2-stir-random-entropy-input").unwrap();

        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        rng.fill_bytes(&mut a).unwrap();
        rng.fill_bytes(&mut b).unwrap();
        assert_ne!(a, b);
    }
}
