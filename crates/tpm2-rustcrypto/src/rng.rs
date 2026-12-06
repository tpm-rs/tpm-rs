//! [`Random`], [`Rng`], and [`Drbg`]: zero-sized OS entropy (`getrandom`) and
//! a deterministic SP 800-90A AES-256 `CTR_DRBG` with `Block_Cipher_df`
//! (matching `tcgtpm`).

use core::{convert::Infallible, fmt};

use aes::Aes256;
use cipher::{BlockCipherEncrypt, KeyInit};
use rand_core::{TryCryptoRng, TryRng};
use tpm2::crypto::{
    CTR_DRBG_SEED_LEN, CryptoError, CtrDrbg, CtrDrbgCipher, Drbg, Rng, backend::Random,
};

use crate::RustCrypto;

/// AES-256 single-block encryptor backed by RustCrypto's [`Aes256`].
pub(crate) struct RustCryptoAes256(Aes256);

impl CtrDrbgCipher<32> for RustCryptoAes256 {
    fn new(key: &[u8; 32]) -> Result<Self, CryptoError> {
        Ok(Self(Aes256::new(key.into())))
    }

    fn encrypt_block(&mut self, block: &mut [u8; 16]) -> Result<(), CryptoError> {
        self.0.encrypt_block(block.into());
        Ok(())
    }
}

/// Deterministic SP 800-90A AES-256 `CTR_DRBG` with `Block_Cipher_df`
/// (matching `tcgtpm`'s `CryptRand.c`) for [`RustCrypto`].
///
/// Also implements `rand_core`'s [`TryRng<Error = Infallible>`] (and therefore
/// [`rand_core::Rng`] and [`rand_core::CryptoRng`]) for RustCrypto crates that
/// require an infallible RNG.
pub struct RustCryptoDrbg(CtrDrbg<RustCryptoAes256>);

impl fmt::Debug for RustCryptoDrbg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Don't leak the DRBG state.
        f.debug_struct("RustCryptoDrbg").finish_non_exhaustive()
    }
}

impl Rng for RustCryptoDrbg {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.0.fill_bytes(out)
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        self.0.stir_bytes(data)
    }
}

impl Drbg for RustCryptoDrbg {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(CtrDrbg::from_seed(seed)?))
    }
}

impl TryRng for RustCryptoDrbg {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        // `RustCryptoAes256` is infallible; `CtrDrbg::fill_bytes` cannot fail.
        let _ = self.0.fill_bytes(dst);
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
    /// Seeds a temporary infallible [`RustCryptoDrbg`] from `getrandom` and
    /// passes it to `f`, so OS RNG errors are propagated instead of swallowed.
    #[cfg(feature = "rsa")]
    pub(crate) fn with_drbg<T>(
        &mut self,
        f: impl FnOnce(&mut RustCryptoDrbg) -> T,
    ) -> Result<T, CryptoError> {
        let mut entropy = [0u8; CTR_DRBG_SEED_LEN];
        getrandom::fill(&mut entropy).map_err(|_| CryptoError::Internal)?;
        Ok(f(&mut RustCryptoDrbg(CtrDrbg::from_entropy(&entropy)?)))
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
