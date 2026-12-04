use openssl::hash::{Hasher, MessageDigest};
use openssl::symm::{Cipher, Crypter, Mode};
use tpm2::crypto::{CryptoError, Rng, backend::Random};

use crate::OpensslBackend;

/// OpenSSL random number generator.
///
/// [`Default::default`] returns OpenSSL's system RNG (`RAND_bytes`), which
/// ignores [`Rng::stir_bytes`]. [`Rng::from_seed`] returns a deterministic
/// AES-256-CTR DRBG.
pub struct OpensslRng(Kind);

enum Kind {
    RandBytes,
    AesCtr { key: [u8; 32], iv: [u8; 16] },
}

impl Default for OpensslRng {
    fn default() -> Self {
        Self(Kind::RandBytes)
    }
}

impl<R: Rng> Random for OpensslBackend<R> {
    type Rng = R;
}

impl Rng for OpensslRng {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let mut hasher = Hasher::new(MessageDigest::sha384()).map_err(|_| CryptoError::Internal)?;
        hasher.update(seed).map_err(|_| CryptoError::Internal)?;
        let digest = hasher.finish().map_err(|_| CryptoError::Internal)?;
        let mut key = [0u8; 32];
        let mut iv = [0u8; 16];
        key.copy_from_slice(&digest[0..32]);
        iv.copy_from_slice(&digest[32..48]);
        Ok(Self(Kind::AesCtr { key, iv }))
    }

    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        let Kind::AesCtr { key, iv } = &mut self.0 else {
            return openssl::rand::rand_bytes(out).map_err(|_| CryptoError::Internal);
        };
        let mut c = Crypter::new(Cipher::aes_256_ctr(), Mode::Encrypt, key, Some(iv))
            .map_err(|_| CryptoError::Internal)?;
        c.pad(false);
        let zeroes = vec![0u8; out.len()];
        let mut buf = vec![0u8; out.len() + 16];
        let count = c
            .update(&zeroes, &mut buf)
            .map_err(|_| CryptoError::Internal)?;
        let rest = c
            .finalize(&mut buf[count..])
            .map_err(|_| CryptoError::Internal)?;
        out.copy_from_slice(&buf[..count + rest]);
        // Update IV (just hash the current IV to get next IV)
        let mut hasher = Hasher::new(MessageDigest::sha256()).map_err(|_| CryptoError::Internal)?;
        hasher.update(iv).map_err(|_| CryptoError::Internal)?;
        let digest = hasher.finish().map_err(|_| CryptoError::Internal)?;
        iv.copy_from_slice(&digest[0..16]);
        Ok(())
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let Kind::AesCtr { key, iv } = &mut self.0 else {
            return Ok(());
        };
        let mut hasher = Hasher::new(MessageDigest::sha384()).map_err(|_| CryptoError::Internal)?;
        hasher.update(key).map_err(|_| CryptoError::Internal)?;
        hasher.update(iv).map_err(|_| CryptoError::Internal)?;
        hasher.update(data).map_err(|_| CryptoError::Internal)?;
        let digest = hasher.finish().map_err(|_| CryptoError::Internal)?;
        key.copy_from_slice(&digest[0..32]);
        iv.copy_from_slice(&digest[32..48]);
        Ok(())
    }

    fn is_system_rng(&self) -> bool {
        matches!(self.0, Kind::RandBytes)
    }
}
