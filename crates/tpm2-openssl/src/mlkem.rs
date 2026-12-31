use openssl_sys::*;
use std::ffi::CStr;
use std::ptr;
use tpm2::crypto::backend::{MlkemKey, PrivateKey};
use tpm2::crypto::{CryptoError, Rng};

use crate::rng::{OpensslDrbg, OpensslRng};
use crate::util::Owned;
use crate::{EvpPkey, OpensslBackend};

/// ML-KEM encapsulation (public) key with a `PUB_SIZE`-byte encoding.
pub struct OpensslMlkemPublicKey<const PUB_SIZE: usize>(EvpPkey);

/// ML-KEM private key with a `PUB_SIZE`-byte public key and `CT_SIZE`-byte
/// ciphertexts.
pub struct OpensslMlkemKey<const PUB_SIZE: usize, const CT_SIZE: usize>(
    OpensslMlkemPublicKey<PUB_SIZE>,
);

impl<const PUB_SIZE: usize, const CT_SIZE: usize> OpensslMlkemKey<PUB_SIZE, CT_SIZE> {
    /// The OpenSSL algorithm name, which also checks the sizes are valid.
    const ALG: &CStr = match PUB_SIZE {
        800 => c"ML-KEM-512",
        1184 => c"ML-KEM-768",
        1568 => c"ML-KEM-1024",
        _ => panic!("unsupported ML-KEM parameter set"),
    };

    fn from_seed(seed: &[u8; 64]) -> Result<Option<Self>, CryptoError> {
        let _err = crate::ErrorGuard::new();
        // SAFETY: `seed` is 64 readable bytes outliving `params`, `Self::ALG`
        // and `c"seed"` are static NUL-terminated C strings, OpenSSL handles
        // are wrapped in `Owned` (checked for NULL and freed on drop), and
        // `EvpPkey::new` takes ownership of `pkey_ptr` on success.
        unsafe {
            let params = {
                let bld = Owned::new(OSSL_PARAM_BLD_new())?;
                if OSSL_PARAM_BLD_push_octet_string(
                    bld.as_ptr(),
                    c"seed".as_ptr(),
                    seed.as_ptr().cast(),
                    64,
                ) != 1
                {
                    return Err(CryptoError::Internal);
                }
                Owned::new(OSSL_PARAM_BLD_to_param(bld.as_ptr()))?
            };

            let pctx = Owned::new(EVP_PKEY_CTX_new_from_name(
                ptr::null_mut(),
                Self::ALG.as_ptr(),
                ptr::null_mut(),
            ))?;
            if EVP_PKEY_fromdata_init(pctx.as_ptr()) != 1 {
                return Err(CryptoError::Internal);
            }

            let mut pkey_ptr = ptr::null_mut();
            let res = EVP_PKEY_fromdata(
                pctx.as_ptr(),
                &mut pkey_ptr,
                EVP_PKEY_KEYPAIR,
                params.as_ptr(),
            );
            if res != 1 {
                return Ok(None);
            }
            Ok(Some(Self(OpensslMlkemPublicKey(EvpPkey::new(pkey_ptr)?))))
        }
    }
}

impl<const PUB_SIZE: usize, const CT_SIZE: usize> PrivateKey<PUB_SIZE, 64, OpensslBackend>
    for OpensslMlkemKey<PUB_SIZE, CT_SIZE>
{
    type PublicKey = OpensslMlkemPublicKey<PUB_SIZE>;

    fn load_public(
        _: (),
        encoded: &[u8; PUB_SIZE],
    ) -> Result<Option<Self::PublicKey>, CryptoError> {
        let _err = crate::ErrorGuard::new();
        // SAFETY: `encoded` is `PUB_SIZE` readable bytes outliving `params`,
        // `Self::ALG` and `c"pub"` are static NUL-terminated C strings,
        // OpenSSL handles are wrapped in `Owned` (checked for NULL and freed
        // on drop), and `EvpPkey::new` takes ownership of `pkey_ptr` on success.
        unsafe {
            let params = {
                let bld = Owned::new(OSSL_PARAM_BLD_new())?;
                if OSSL_PARAM_BLD_push_octet_string(
                    bld.as_ptr(),
                    c"pub".as_ptr(),
                    encoded.as_ptr().cast(),
                    PUB_SIZE,
                ) != 1
                {
                    return Err(CryptoError::Internal);
                }
                Owned::new(OSSL_PARAM_BLD_to_param(bld.as_ptr()))?
            };

            let pctx = Owned::new(EVP_PKEY_CTX_new_from_name(
                ptr::null_mut(),
                Self::ALG.as_ptr(),
                ptr::null_mut(),
            ))?;
            if EVP_PKEY_fromdata_init(pctx.as_ptr()) != 1 {
                return Err(CryptoError::Internal);
            }

            let mut pkey_ptr = ptr::null_mut();
            let res = EVP_PKEY_fromdata(
                pctx.as_ptr(),
                &mut pkey_ptr,
                EVP_PKEY_PUBLIC_KEY,
                params.as_ptr(),
            );
            if res != 1 {
                return Ok(None);
            }
            Ok(Some(OpensslMlkemPublicKey(EvpPkey::new(pkey_ptr)?)))
        }
    }

    fn store_public(public: &Self::PublicKey, out: &mut [u8; PUB_SIZE]) -> Result<(), CryptoError> {
        let _err = crate::ErrorGuard::new();
        // SAFETY: `public.0` is a valid `EVP_PKEY`, the first call queries the
        // length with a NULL output buffer, and the second writes `PUB_SIZE`
        // bytes into `out` after verifying `size == PUB_SIZE`.
        unsafe {
            let mut size: usize = 0;
            if EVP_PKEY_get_octet_string_param(
                public.0.as_ptr(),
                c"pub".as_ptr(),
                ptr::null_mut(),
                0,
                &mut size,
            ) != 1
                || size != PUB_SIZE
            {
                return Err(CryptoError::Internal);
            }
            if EVP_PKEY_get_octet_string_param(
                public.0.as_ptr(),
                c"pub".as_ptr(),
                out.as_mut_ptr(),
                PUB_SIZE,
                &mut size,
            ) != 1
            {
                return Err(CryptoError::Internal);
            }
            Ok(())
        }
    }

    fn load(public: Self::PublicKey, seed: &[u8; 64]) -> Result<Option<Self>, CryptoError> {
        let Some(private) = Self::from_seed(seed)? else {
            return Ok(None);
        };
        // The seed must expand to `public`.
        let mut expected = [0u8; PUB_SIZE];
        let mut actual = [0u8; PUB_SIZE];
        Self::store_public(&public, &mut expected)?;
        Self::store_public(&private.0, &mut actual)?;
        if expected != actual {
            return Ok(None);
        }
        Ok(Some(private))
    }

    fn generate(rng: &mut OpensslRng, _: ()) -> Result<Self, CryptoError> {
        let mut seed = [0u8; 64];
        rng.fill_bytes(&mut seed)
            .map_err(|_| CryptoError::Internal)?;
        Self::from_seed(&seed).and_then(|opt| opt.ok_or(CryptoError::Internal))
    }

    fn generate_deterministic(drbg: &mut OpensslDrbg, _: ()) -> Result<Self, CryptoError> {
        let mut seed = [0u8; 64];
        drbg.fill_bytes(&mut seed)
            .map_err(|_| CryptoError::Internal)?;
        Self::from_seed(&seed).and_then(|opt| opt.ok_or(CryptoError::Internal))
    }

    fn as_public(&self) -> &Self::PublicKey {
        &self.0
    }

    fn store(&self, out: &mut [u8; 64]) -> Result<(), CryptoError> {
        let _err = crate::ErrorGuard::new();
        // SAFETY: `self.0.0` is a valid `EVP_PKEY`, the first call queries the
        // length with a NULL output buffer, and the second writes 64 bytes
        // into `out` after verifying `size == 64`.
        unsafe {
            let mut size: usize = 0;
            if EVP_PKEY_get_octet_string_param(
                self.0.0.as_ptr(),
                c"seed".as_ptr(),
                ptr::null_mut(),
                0,
                &mut size,
            ) != 1
                || size != 64
            {
                return Err(CryptoError::Internal);
            }
            if EVP_PKEY_get_octet_string_param(
                self.0.0.as_ptr(),
                c"seed".as_ptr(),
                out.as_mut_ptr(),
                64,
                &mut size,
            ) != 1
            {
                return Err(CryptoError::Internal);
            }
            Ok(())
        }
    }
}

impl<const PUB_SIZE: usize, const CT_SIZE: usize> MlkemKey<PUB_SIZE, CT_SIZE, OpensslBackend>
    for OpensslMlkemKey<PUB_SIZE, CT_SIZE>
{
    fn encapsulate(
        public: &Self::PublicKey,
        _rng: &mut OpensslRng,
        out_ct: &mut [u8; CT_SIZE],
        out_ss: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        let _err = crate::ErrorGuard::new();
        // SAFETY: `public.0` is a valid `EVP_PKEY`, `pctx` is wrapped in
        // `Owned` (checked for NULL and freed on drop), and `out_ct` / `out_ss`
        // have capacities matching `ct_len` and `ss_len`.
        unsafe {
            let pctx = Owned::new(EVP_PKEY_CTX_new(public.0.as_ptr(), ptr::null_mut()))?;
            if EVP_PKEY_encapsulate_init(pctx.as_ptr(), ptr::null()) != 1 {
                return Err(CryptoError::Internal);
            }

            let mut ct_len = out_ct.len();
            let mut ss_len = out_ss.len();

            if EVP_PKEY_encapsulate(
                pctx.as_ptr(),
                out_ct.as_mut_ptr(),
                &mut ct_len,
                out_ss.as_mut_ptr(),
                &mut ss_len,
            ) != 1
            {
                return Err(CryptoError::Internal);
            }
            if ct_len != CT_SIZE || ss_len != 32 {
                return Err(CryptoError::Internal);
            }
            Ok(())
        }
    }

    fn decapsulate(&self, ct: &[u8; CT_SIZE], out_ss: &mut [u8; 32]) -> Result<(), CryptoError> {
        let _err = crate::ErrorGuard::new();
        // SAFETY: `self.0.0` is a valid `EVP_PKEY`, `pctx` is wrapped in
        // `Owned` (checked for NULL and freed on drop), `ct` is `CT_SIZE`
        // readable bytes, and `out_ss` has capacity `ss_len = 32`.
        unsafe {
            let pctx = Owned::new(EVP_PKEY_CTX_new(self.0.0.as_ptr(), ptr::null_mut()))?;
            if EVP_PKEY_decapsulate_init(pctx.as_ptr(), ptr::null()) != 1 {
                return Err(CryptoError::Internal);
            }

            let mut ss_len = out_ss.len();
            if EVP_PKEY_decapsulate(
                pctx.as_ptr(),
                out_ss.as_mut_ptr(),
                &mut ss_len,
                ct.as_ptr(),
                ct.len(),
            ) != 1
            {
                return Err(CryptoError::Internal);
            }
            if ss_len != 32 {
                return Err(CryptoError::Internal);
            }
            Ok(())
        }
    }
}

impl tpm2::crypto::backend::Mlkem for super::OpensslBackend {
    type Mlkem512 = OpensslMlkemKey<800, 768>;
    type Mlkem768 = OpensslMlkemKey<1184, 1088>;
    type Mlkem1024 = OpensslMlkemKey<1568, 1568>;
}
