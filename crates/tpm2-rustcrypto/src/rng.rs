//! [`Random`] and [`Rng`]: OS entropy (`getrandom`) or a deterministic
//! SP 800-90A AES-256 `CTR_DRBG` with `Block_Cipher_df` (matching `tcgtpm`).

use core::{convert::Infallible, fmt};

use aes::Aes256;
use cipher::{BlockCipherEncrypt, KeyInit};
use rand_core::{Rng as _, TryCryptoRng, TryRng};
use tpm2::crypto::{CTR_DRBG_SEED_LEN, CryptoError, CtrDrbg, CtrDrbgCipher, Rng, backend::Random};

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

/// Infallible wrapper around [`CtrDrbg<RustCryptoAes256>`] implementing
/// `rand_core`'s [`TryRng<Error = Infallible>`] (and therefore [`rand_core::Rng`]
/// and [`rand_core::CryptoRng`]) for RustCrypto crates that require an
/// infallible RNG.
pub(crate) struct Drbg(CtrDrbg<RustCryptoAes256>);

impl TryRng for Drbg {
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

impl TryCryptoRng for Drbg {}

/// Random number generator for [`RustCrypto`].
///
/// - [`Default::default`] uses the OS RNG (`getrandom`), which ignores
///   [`Rng::stir_bytes`].
/// - [`Rng::from_seed`] and [`Rng::instantiate_seeded`] return a deterministic
///   SP 800-90A AES-256 `CTR_DRBG` with `Block_Cipher_df` (matching `tcgtpm`'s
///   `CryptRand.c`).
pub struct RustCryptoRng(Kind);

#[expect(
    clippy::large_enum_variant,
    reason = "`#![no_std]` without `alloc`; store `Drbg` inline"
)]
enum Kind {
    GetRandom,
    Drbg(Drbg),
}

impl Default for RustCryptoRng {
    fn default() -> Self {
        Self(Kind::GetRandom)
    }
}

impl RustCryptoRng {
    /// Runs `f` with an infallible [`Drbg`].
    ///
    /// For [`Kind::GetRandom`], seeds a fresh [`Drbg`] once from `getrandom` so
    /// OS RNG errors are propagated instead of swallowed.
    pub(crate) fn with_drbg<T>(
        &mut self,
        f: impl FnOnce(&mut Drbg) -> T,
    ) -> Result<T, CryptoError> {
        match &mut self.0 {
            Kind::Drbg(drbg) => Ok(f(drbg)),
            Kind::GetRandom => {
                let mut entropy = [0u8; CTR_DRBG_SEED_LEN];
                getrandom::fill(&mut entropy).map_err(|_| CryptoError::Internal)?;
                Ok(f(&mut Drbg(CtrDrbg::from_entropy(&entropy)?)))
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
        Ok(Self(Kind::Drbg(Drbg(CtrDrbg::from_seed(seed)?))))
    }

    fn instantiate_seeded(
        seed: &[u8],
        purpose: &[u8],
        name: &[u8],
        additional: &[u8],
    ) -> Result<Self, CryptoError> {
        Ok(Self(Kind::Drbg(Drbg(CtrDrbg::instantiate_seeded(
            seed, purpose, name, additional,
        )?))))
    }

    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        let Kind::Drbg(drbg) = &mut self.0 else {
            return getrandom::fill(out).map_err(|_| CryptoError::Internal);
        };
        drbg.0.fill_bytes(out)
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let Kind::Drbg(drbg) = &mut self.0 else {
            return Ok(());
        };
        drbg.0.stir_bytes(data)
    }
}

impl TryRng for RustCryptoRng {
    type Error = CryptoError;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        match &mut self.0 {
            Kind::Drbg(drbg) => Ok(drbg.next_u32()),
            Kind::GetRandom => getrandom::u32().map_err(|_| CryptoError::Internal),
        }
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        match &mut self.0 {
            Kind::Drbg(drbg) => Ok(drbg.next_u64()),
            Kind::GetRandom => getrandom::u64().map_err(|_| CryptoError::Internal),
        }
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.fill_bytes(dst)
    }
}

impl TryCryptoRng for RustCryptoRng {}
