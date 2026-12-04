//! Random number generation: OpenSSL's system RNG (`RAND_bytes`), or a
//! deterministic NIST SP 800-90A AES-256 `CTR_DRBG` with `Block_Cipher_df`
//! (matching `tcgtpm`).

use openssl::symm::{Cipher, Crypter, Mode};
use tpm2::crypto::{CryptoError, CtrDrbg, CtrDrbgCipher, Rng, backend::Random};

use crate::OpensslBackend;

/// AES-256 single-block encryptor backed by OpenSSL's `AES-256-ECB`.
struct OpensslAes256(Crypter);

impl CtrDrbgCipher<32> for OpensslAes256 {
    fn new(key: &[u8; 32]) -> Result<Self, CryptoError> {
        let mut crypter = Crypter::new(Cipher::aes_256_ecb(), Mode::Encrypt, key, None)
            .map_err(|_| CryptoError::Internal)?;
        crypter.pad(false);
        Ok(Self(crypter))
    }

    fn encrypt_block(&mut self, block: &mut [u8; 16]) -> Result<(), CryptoError> {
        let mut out = [0u8; 32];
        let n = self
            .0
            .update(block, &mut out)
            .map_err(|_| CryptoError::Internal)?;
        if n != 16 {
            return Err(CryptoError::Internal);
        }
        block.copy_from_slice(&out[..16]);
        Ok(())
    }
}

/// OpenSSL random number generator.
///
/// [`Default::default`] returns OpenSSL's system RNG (`RAND_bytes`), which
/// ignores [`Rng::stir_bytes`]. [`Rng::from_seed`] returns a deterministic
/// SP 800-90A AES-256 `CTR_DRBG` with `Block_Cipher_df` (matching `tcgtpm`'s
/// `CryptRand.c`).
pub struct OpensslRng(Kind);

enum Kind {
    RandBytes,
    Drbg(CtrDrbg<OpensslAes256>),
}

impl Default for OpensslRng {
    fn default() -> Self {
        Self(Kind::RandBytes)
    }
}

impl Random for OpensslBackend {
    type Rng = OpensslRng;
}

impl Rng for OpensslRng {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(Kind::Drbg(CtrDrbg::from_seed(seed)?)))
    }

    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        let Kind::Drbg(drbg) = &mut self.0 else {
            return openssl::rand::rand_bytes(out).map_err(|_| CryptoError::Internal);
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
