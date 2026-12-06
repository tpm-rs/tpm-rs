//! Random number generation: OpenSSL's zero-sized system RNG (`RAND_bytes`),
//! and a deterministic NIST SP 800-90A AES-256 `CTR_DRBG` with
//! `Block_Cipher_df` (matching `tcgtpm`).

use openssl::symm::{Cipher, Crypter, Mode};
use tpm2::crypto::{CryptoError, CtrDrbg, CtrDrbgCipher, Drbg, Rng, backend::Random};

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

/// OpenSSL non-deterministic system RNG (`RAND_bytes`).
///
/// Zero-sized; [`Rng::stir_bytes`] is a no-op.
#[derive(Debug, Default)]
pub struct OpensslRng;

impl Rng for OpensslRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        openssl::rand::rand_bytes(out).map_err(|_| CryptoError::Internal)
    }

    fn stir_bytes(&mut self, _data: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
}

/// OpenSSL deterministic SP 800-90A AES-256 `CTR_DRBG` with `Block_Cipher_df`
/// (matching `tcgtpm`'s `CryptRand.c`), for primary-key generation.
pub struct OpensslDrbg(CtrDrbg<OpensslAes256>);

impl Rng for OpensslDrbg {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.0.fill_bytes(out)
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        self.0.stir_bytes(data)
    }
}

impl Drbg for OpensslDrbg {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(CtrDrbg::from_seed(seed)?))
    }
}

impl Random for OpensslBackend {
    type Rng = OpensslRng;
    type Drbg = OpensslDrbg;
}
