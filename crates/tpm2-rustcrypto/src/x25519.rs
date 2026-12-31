#![allow(missing_docs)]
use crate::RustCrypto;
use tpm2::crypto::{
    CryptoError, Rng,
    backend::{MontgomeryCurve, PrivateKey, Random},
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// X25519 private key, storing both the static secret and public key.
pub struct KeyPair {
    pub private: StaticSecret,
    pub public: PublicKey,
}

impl PrivateKey<32, 32, RustCrypto> for KeyPair {
    type PublicKey = PublicKey;

    fn generate(rng: &mut <RustCrypto as Random>::Rng, _: ()) -> Result<Self, CryptoError> {
        let mut secret = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *secret)?;
        let private = StaticSecret::from(*secret);
        let public = PublicKey::from(&private);
        Ok(KeyPair { private, public })
    }

    fn generate_deterministic(
        drbg: &mut <RustCrypto as Random>::Drbg,
        _: (),
    ) -> Result<Self, CryptoError> {
        let mut secret = Zeroizing::new([0u8; 32]);
        drbg.fill_bytes(&mut *secret)?;
        let private = StaticSecret::from(*secret);
        let public = PublicKey::from(&private);
        Ok(KeyPair { private, public })
    }

    fn load_public(_: (), u: &[u8; 32]) -> Result<Option<Self::PublicKey>, CryptoError> {
        Ok(Some(PublicKey::from(*u)))
    }

    fn store_public(public: &Self::PublicKey, out_u: &mut [u8; 32]) -> Result<(), CryptoError> {
        out_u.copy_from_slice(public.as_bytes());
        Ok(())
    }

    fn load(public: Self::PublicKey, scalar: &[u8; 32]) -> Result<Option<Self>, CryptoError> {
        let private = StaticSecret::from(*scalar);
        if PublicKey::from(&private).as_bytes() != public.as_bytes() {
            return Ok(None);
        }
        Ok(Some(KeyPair { private, public }))
    }

    fn store(&self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        let bytes = Zeroizing::new(self.private.to_bytes());
        out.copy_from_slice(bytes.as_ref());
        Ok(())
    }

    fn as_public(&self) -> &Self::PublicKey {
        &self.public
    }
}

impl MontgomeryCurve<32, RustCrypto> for KeyPair {
    fn ecdh(
        &self,
        peer_public: &Self::PublicKey,
        out_u: &mut [u8; 32],
    ) -> Result<Option<()>, CryptoError> {
        let shared_secret = self.private.diffie_hellman(peer_public);
        if !shared_secret.was_contributory() {
            return Ok(None);
        }
        out_u.copy_from_slice(shared_secret.as_bytes());
        Ok(Some(()))
    }
}
