//! Random number generation: BoringSSL's zero-sized system RNG (`RAND_bytes`),
//! and a deterministic NIST SP 800-90A AES-256 `CTR_DRBG` with
//! `Block_Cipher_df` (matching `tcgtpm`).

use core::mem::MaybeUninit;

use tpm2::crypto::{CryptoError, CtrDrbg, CtrDrbgCipher, Drbg, Rng, backend::Random};

use crate::bssl_sys;
use crate::{BoringSsl, util::Secret};

/// AES-256 single-block encryptor backed by BoringSSL's `AES_KEY`.
struct BoringSslAes256(Secret<bssl_sys::AES_KEY>);

impl CtrDrbgCipher<32> for BoringSslAes256 {
    fn new(key: &[u8; 32]) -> Result<Self, CryptoError> {
        let mut schedule = Secret(MaybeUninit::<bssl_sys::AES_KEY>::zeroed());
        let ok = unsafe {
            bssl_sys::AES_set_encrypt_key(key.as_ptr(), 256, schedule.0.as_mut_ptr()) == 0
        };
        if !ok {
            return Err(CryptoError::Internal);
        }
        // SAFETY: `AES_set_encrypt_key` initialized `schedule` on success.
        let schedule = Secret(unsafe { schedule.0.assume_init() });
        Ok(Self(schedule))
    }

    fn encrypt_block(&mut self, block: &mut [u8; 16]) -> Result<(), CryptoError> {
        let input = *block;
        unsafe { bssl_sys::AES_encrypt(input.as_ptr(), block.as_mut_ptr(), &self.0.0) };
        Ok(())
    }
}

/// BoringSSL non-deterministic system RNG (`RAND_bytes`).
///
/// Zero-sized; [`Rng::stir_bytes`] is a no-op.
#[derive(Debug, Default)]
pub struct BoringSslRng;

impl Rng for BoringSslRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        unsafe { bssl_sys::RAND_bytes(out.as_mut_ptr(), out.len()) };
        Ok(())
    }

    fn stir_bytes(&mut self, _data: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
}

/// BoringSSL deterministic SP 800-90A AES-256 `CTR_DRBG` with `Block_Cipher_df`
/// (matching `tcgtpm`'s `CryptRand.c`), for primary-key generation.
pub struct BoringSslDrbg(CtrDrbg<BoringSslAes256>);

impl Rng for BoringSslDrbg {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.0.fill_bytes(out)
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        self.0.stir_bytes(data)
    }
}

impl Drbg for BoringSslDrbg {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(CtrDrbg::from_seed(seed)?))
    }
}

impl Random for BoringSsl {
    type Rng = BoringSslRng;
    type Drbg = BoringSslDrbg;
}
