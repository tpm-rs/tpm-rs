//! Random number generation: BoringSSL's system RNG (`RAND_bytes`), or a
//! deterministic NIST SP 800-90A AES-256 `CTR_DRBG` with `Block_Cipher_df`
//! (matching `tcgtpm`).

use core::mem::MaybeUninit;

use tpm2::crypto::{CryptoError, CtrDrbg, CtrDrbgCipher, Rng, backend::Random};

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

/// BoringSSL random number generator.
///
/// [`Default::default`] returns BoringSSL's system RNG (`RAND_bytes`), which
/// ignores [`Rng::stir_bytes`]. [`Rng::from_seed`] and
/// [`Rng::instantiate_seeded`] return a deterministic SP 800-90A AES-256
/// `CTR_DRBG` with `Block_Cipher_df` (matching `tcgtpm`'s `CryptRand.c`).
pub struct BoringSslRng(Kind);

#[expect(
    clippy::large_enum_variant,
    reason = "`#![no_std]` without `alloc`; store `CtrDrbg` inline"
)]
enum Kind {
    RandBytes,
    Drbg(CtrDrbg<BoringSslAes256>),
}

impl Default for BoringSslRng {
    fn default() -> Self {
        Self(Kind::RandBytes)
    }
}

impl BoringSslRng {
    /// Checks that this is the system RNG, for operations which use BoringSSL's
    /// system RNG directly rather than drawing from `self`.
    ///
    /// Returns `Err(CryptoError::Internal)` for a seeded RNG, as the caller
    /// would otherwise silently get non-deterministic output.
    pub(crate) const fn check_system(&self) -> Result<(), CryptoError> {
        match self.0 {
            Kind::RandBytes => Ok(()),
            Kind::Drbg(_) => Err(CryptoError::Internal),
        }
    }
}

impl Random for BoringSsl {
    type Rng = BoringSslRng;
}

impl Rng for BoringSslRng {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(Kind::Drbg(CtrDrbg::from_seed(seed)?)))
    }

    fn instantiate_seeded(
        seed: &[u8],
        purpose: &[u8],
        name: &[u8],
        additional: &[u8],
    ) -> Result<Self, CryptoError> {
        Ok(Self(Kind::Drbg(CtrDrbg::instantiate_seeded(
            seed, purpose, name, additional,
        )?)))
    }

    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        let Kind::Drbg(drbg) = &mut self.0 else {
            unsafe { bssl_sys::RAND_bytes(out.as_mut_ptr(), out.len()) };
            return Ok(());
        };
        drbg.fill_bytes(out)
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let Kind::Drbg(drbg) = &mut self.0 else {
            return Ok(());
        };
        drbg.stir_bytes(data)
    }
}
