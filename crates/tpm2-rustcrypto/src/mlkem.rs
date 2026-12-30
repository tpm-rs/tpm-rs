//! ML-KEM (FIPS 203) keys, generic over the `ml-kem` parameter set.

use core::convert::Infallible;

use ml_kem::{
    ArraySize, Decapsulate, Encapsulate, Generate, Kem, KeyExport, KeyInit, KeySizeUser,
    TryKeyInit,
    array::sizes::{U32, U64},
    kem::Decapsulator as _,
};
use rand_core::{TryCryptoRng, TryRng};
use tpm2::crypto::{
    CryptoError, Rng,
    backend::{MlkemKey, PrivateKey, Random},
};
use zeroize::Zeroize;

use crate::RustCrypto;

/// Adapts a fallible [`Rng`] to [`rand_core::CryptoRng`] by recording the
/// first RNG failure instead of panicking.
struct FallibleRng<'a, R: Rng> {
    rng: &'a mut R,
    err: Option<CryptoError>,
}

impl<R: Rng> TryRng for FallibleRng<'_, R> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut buf = [0u8; 4];
        let Ok(()) = self.try_fill_bytes(&mut buf);
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut buf = [0u8; 8];
        let Ok(()) = self.try_fill_bytes(&mut buf);
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        if self.err.is_some() {
            dst.fill(0);
            return Ok(());
        }
        if let Err(e) = self.rng.fill_bytes(dst) {
            self.err = Some(e);
            dst.fill(0);
        }
        Ok(())
    }
}

impl<R: Rng> TryCryptoRng for FallibleRng<'_, R> {}

fn encapsulate_with<K, R, const CT_SIZE: usize>(
    public: &K::EncapsulationKey,
    rng: &mut R,
    out_ct: &mut [u8; CT_SIZE],
    out_ss: &mut [u8; 32],
) -> Result<(), CryptoError>
where
    K: Kem<SharedKeySize = U32>,
    K::CiphertextSize: ArraySize<ArrayType<u8> = [u8; CT_SIZE]>,
    R: Rng,
{
    let mut adapter = FallibleRng { rng, err: None };
    let (ct, mut ss) = public.encapsulate_with_rng(&mut adapter);
    let res = if let Some(err) = adapter.err {
        Err(err)
    } else {
        *out_ct = ct.into();
        out_ss.copy_from_slice(ss.as_slice());
        Ok(())
    };
    ss.as_mut_slice().zeroize();
    res
}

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
        let mut seed = self.0.to_bytes();
        out.copy_from_slice(seed.as_slice());
        seed.as_mut_slice().zeroize();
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
        rng: &mut <RustCrypto as Random>::Rng,
        out_ct: &mut [u8; CT_SIZE],
        out_ss: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        encapsulate_with::<K, _, CT_SIZE>(public, rng, out_ct, out_ss)
    }

    fn decapsulate(&self, ct: &[u8; CT_SIZE], out_ss: &mut [u8; 32]) -> Result<(), CryptoError> {
        let mut ss = self.0.decapsulate(ct.into());
        out_ss.copy_from_slice(ss.as_slice());
        ss.as_mut_slice().zeroize();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DrbgWrapper;
    use ml_kem::MlKem512;
    use rand_chacha::ChaCha20Rng;
    use tpm2::crypto::Drbg;

    struct FailingRng;

    impl Rng for FailingRng {
        fn fill_bytes(&mut self, _out: &mut [u8]) -> Result<(), CryptoError> {
            Err(CryptoError::Internal)
        }

        fn stir_bytes(&mut self, _data: &[u8]) -> Result<(), CryptoError> {
            Ok(())
        }
    }

    #[test]
    fn encapsulate_uses_passed_rng_and_propagates_errors() {
        let mut key_drbg = DrbgWrapper::<ChaCha20Rng>::from_seed(b"mlkem-rng-test-key").unwrap();
        let key = MlkemKeyWrapper::<MlKem512>::generate_deterministic(&mut key_drbg, ()).unwrap();

        // Two encapsulations driven by identically seeded RNGs must produce the
        // exact same ciphertext and shared secret, proving that the passed RNG
        // is used rather than ambient OS `getrandom`.
        let mut rng1 = DrbgWrapper::<ChaCha20Rng>::from_seed(b"mlkem-encap-seed").unwrap();
        let mut rng2 = DrbgWrapper::<ChaCha20Rng>::from_seed(b"mlkem-encap-seed").unwrap();
        let (mut ct1, mut ss1) = ([0u8; 768], [0u8; 32]);
        let (mut ct2, mut ss2) = ([0u8; 768], [0u8; 32]);
        encapsulate_with::<MlKem512, _, 768>(key.as_public(), &mut rng1, &mut ct1, &mut ss1)
            .unwrap();
        encapsulate_with::<MlKem512, _, 768>(key.as_public(), &mut rng2, &mut ct2, &mut ss2)
            .unwrap();
        assert_eq!(ct1, ct2);
        assert_eq!(ss1, ss2);

        let mut dec_ss = [0u8; 32];
        key.decapsulate(&ct1, &mut dec_ss).unwrap();
        assert_eq!(dec_ss, ss1);

        // RNG failure must propagate `CryptoError::Internal` without panicking
        // and without modifying the caller's output buffers.
        let mut failing = FailingRng;
        let (mut ct_fail, mut ss_fail) = ([0xa5u8; 768], [0x5au8; 32]);
        assert_eq!(
            encapsulate_with::<MlKem512, _, 768>(
                key.as_public(),
                &mut failing,
                &mut ct_fail,
                &mut ss_fail,
            ),
            Err(CryptoError::Internal)
        );
        assert_eq!(ct_fail, [0xa5u8; 768]);
        assert_eq!(ss_fail, [0x5au8; 32]);
    }
}
