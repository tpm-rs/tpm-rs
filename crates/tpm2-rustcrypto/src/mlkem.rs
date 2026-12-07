//! ML-KEM (FIPS 203) keys, generic over the `ml-kem` parameter set.

use ml_kem::{
    ArraySize, Decapsulate, Encapsulate, Generate, Kem, KeyExport, KeyInit, KeySizeUser,
    TryKeyInit,
    array::sizes::{U32, U64},
    kem::Decapsulator as _,
};
use tpm2::crypto::{
    CryptoError,
    backend::{MlkemKey, PrivateKey, Random},
};

use crate::RustCrypto;

/// ML-KEM private key, wrapping `ml-kem`'s decapsulation key (which retains
/// both the 64-byte seed and the encapsulation key).
pub struct MlkemKeyWrapper<K: Kem>(K::DecapsulationKey);

impl<K, const PUB_SIZE: usize> PrivateKey<PUB_SIZE, 64, RustCrypto> for MlkemKeyWrapper<K>
where
    K: Kem,
    K::DecapsulationKey: KeyInit + KeyExport + KeySizeUser<KeySize = U64>,
    <K::EncapsulationKey as KeySizeUser>::KeySize: ArraySize<ArrayType<u8> = [u8; PUB_SIZE]>,
{
    type PublicKey = K::EncapsulationKey;

    fn generate(rng: &mut <RustCrypto as Random>::Rng, _: ()) -> Result<Self, CryptoError> {
        K::DecapsulationKey::try_generate_from_rng(&mut rng.0)
            .map(Self)
            .map_err(|_| CryptoError::Internal)
    }

    fn generate_deterministic(
        drbg: &mut <RustCrypto as Random>::Drbg,
        _: (),
    ) -> Result<Self, CryptoError> {
        K::DecapsulationKey::try_generate_from_rng(&mut drbg.0)
            .map(Self)
            .map_err(|_| CryptoError::Internal)
    }

    fn load_public(_: (), public: &[u8; PUB_SIZE]) -> Result<Option<Self::PublicKey>, CryptoError> {
        Ok(K::EncapsulationKey::new(public.into()).ok())
    }

    fn store_public(public: &Self::PublicKey, out: &mut [u8; PUB_SIZE]) -> Result<(), CryptoError> {
        out.copy_from_slice(&public.to_bytes());
        Ok(())
    }

    fn load(public: Self::PublicKey, seed: &[u8; 64]) -> Result<Option<Self>, CryptoError> {
        let private = K::DecapsulationKey::new(seed.into());
        Ok((private.encapsulation_key() == &public).then_some(Self(private)))
    }

    fn store(&self, out: &mut [u8; 64]) -> Result<(), CryptoError> {
        out.copy_from_slice(&self.0.to_bytes());
        Ok(())
    }

    fn as_public(&self) -> &Self::PublicKey {
        self.0.encapsulation_key()
    }
}

impl<K, const PUB_SIZE: usize, const CT_SIZE: usize> MlkemKey<PUB_SIZE, CT_SIZE, RustCrypto>
    for MlkemKeyWrapper<K>
where
    K: Kem<SharedKeySize = U32>,
    K::DecapsulationKey: Decapsulate + KeyInit + KeyExport + KeySizeUser<KeySize = U64>,
    K::CiphertextSize: ArraySize<ArrayType<u8> = [u8; CT_SIZE]>,
    <K::EncapsulationKey as KeySizeUser>::KeySize: ArraySize<ArrayType<u8> = [u8; PUB_SIZE]>,
{
    fn encapsulate(
        public: &Self::PublicKey,
        _rng: &mut <RustCrypto as Random>::Rng,
        out_ct: &mut [u8; CT_SIZE],
        out_ss: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        // Uses getrandom internally, panics on failure.
        let (ct, ss) = public.encapsulate();
        *out_ct = ct.into();
        *out_ss = ss.into();
        Ok(())
    }

    fn decapsulate(&self, ct: &[u8; CT_SIZE], out_ss: &mut [u8; 32]) -> Result<(), CryptoError> {
        *out_ss = self.0.decapsulate(ct.into()).into();
        Ok(())
    }
}
