use openssl_sys::*;
use std::ffi::{CStr, CString};
use std::ptr;
use tpm2::crypto::backend::{MlkemKey, PrivateKey};
use tpm2::crypto::{CryptoError, Rng};

use crate::OpensslBackend;
use crate::rng::{OpensslDrbg, OpensslRng};
use crate::sys::OSSL_PARAM_OCTET_STRING;

pub struct EvpPkey(*mut EVP_PKEY);
impl Drop for EvpPkey {
    fn drop(&mut self) {
        unsafe { EVP_PKEY_free(self.0) }
    }
}
impl EvpPkey {
    pub fn as_ptr(&self) -> *mut EVP_PKEY {
        self.0
    }
}

/// Creates an `EVP_PKEY_CTX` for the named OpenSSL 3 algorithm.
///
/// Maps a `NULL` return (algorithm unavailable in the loaded OpenSSL version or
/// providers, such as ML-KEM on OpenSSL < 3.5 or a restricted FIPS provider) to
/// [`CryptoError::Unsupported`] and clears the OpenSSL error queue.
fn new_pkey_ctx_from_name(alg: &CStr) -> Result<*mut EVP_PKEY_CTX, CryptoError> {
    let pctx =
        unsafe { EVP_PKEY_CTX_new_from_name(ptr::null_mut(), alg.as_ptr(), ptr::null_mut()) };
    if pctx.is_null() {
        unsafe { ERR_clear_error() };
        return Err(CryptoError::Unsupported);
    }
    Ok(pctx)
}

/// ML-KEM private key with a `PUB_SIZE`-byte public key and `CT_SIZE`-byte
/// ciphertexts.
pub struct OpensslMlkemKey<const PUB_SIZE: usize, const CT_SIZE: usize>(EvpPkey);

impl<const PUB_SIZE: usize, const CT_SIZE: usize> OpensslMlkemKey<PUB_SIZE, CT_SIZE> {
    /// The OpenSSL algorithm name, which also checks the sizes are valid.
    const ALG: &CStr = match PUB_SIZE {
        800 => c"ML-KEM-512",
        1184 => c"ML-KEM-768",
        1568 => c"ML-KEM-1024",
        _ => panic!("unsupported ML-KEM parameter set"),
    };

    fn from_seed(seed: &[u8; 64]) -> Result<Option<Self>, CryptoError> {
        unsafe {
            // Pass the caller's seed directly on the stack rather than through
            // `OSSL_PARAM_BLD`, whose `OSSL_PARAM_free` does not cleanse the
            // heap copy of the seed bytes.
            let mut params = [
                OSSL_PARAM {
                    key: c"seed".as_ptr(),
                    data_type: OSSL_PARAM_OCTET_STRING,
                    data: seed.as_ptr().cast_mut().cast::<core::ffi::c_void>(),
                    data_size: seed.len(),
                    return_size: 0,
                },
                OSSL_PARAM {
                    key: ptr::null(),
                    data_type: 0,
                    data: ptr::null_mut(),
                    data_size: 0,
                    return_size: 0,
                },
            ];

            let pctx = new_pkey_ctx_from_name(Self::ALG)?;

            if EVP_PKEY_fromdata_init(pctx) != 1 {
                ERR_clear_error();
                EVP_PKEY_CTX_free(pctx);
                return Err(CryptoError::Internal);
            }

            let mut pkey_ptr = ptr::null_mut();
            let res = EVP_PKEY_fromdata(pctx, &mut pkey_ptr, EVP_PKEY_KEYPAIR, params.as_mut_ptr());
            EVP_PKEY_CTX_free(pctx);

            if res != 1 {
                ERR_clear_error();
                return Ok(None);
            }
            Ok(Some(Self(EvpPkey(pkey_ptr))))
        }
    }
}

impl<const PUB_SIZE: usize, const CT_SIZE: usize> PrivateKey<PUB_SIZE, 64, OpensslBackend>
    for OpensslMlkemKey<PUB_SIZE, CT_SIZE>
{
    type PublicKey = EvpPkey;

    fn load_public(
        _: (),
        encoded: &[u8; PUB_SIZE],
    ) -> Result<Option<Self::PublicKey>, CryptoError> {
        unsafe {
            let bld = OSSL_PARAM_BLD_new();
            if bld.is_null() {
                ERR_clear_error();
                return Err(CryptoError::Internal);
            }
            let key_name = CString::new("pub").unwrap();
            if OSSL_PARAM_BLD_push_octet_string(
                bld,
                key_name.as_ptr(),
                encoded.as_ptr() as *const _,
                PUB_SIZE,
            ) != 1
            {
                OSSL_PARAM_BLD_free(bld);
                ERR_clear_error();
                return Err(CryptoError::Internal);
            }
            let params = OSSL_PARAM_BLD_to_param(bld);
            OSSL_PARAM_BLD_free(bld);
            if params.is_null() {
                ERR_clear_error();
                return Err(CryptoError::Internal);
            }

            let pctx = match new_pkey_ctx_from_name(Self::ALG) {
                Ok(pctx) => pctx,
                Err(err) => {
                    OSSL_PARAM_free(params);
                    return Err(err);
                }
            };

            if EVP_PKEY_fromdata_init(pctx) != 1 {
                EVP_PKEY_CTX_free(pctx);
                OSSL_PARAM_free(params);
                ERR_clear_error();
                return Err(CryptoError::Internal);
            }

            let mut pkey_ptr = ptr::null_mut();
            let res = EVP_PKEY_fromdata(pctx, &mut pkey_ptr, EVP_PKEY_PUBLIC_KEY, params);
            EVP_PKEY_CTX_free(pctx);
            OSSL_PARAM_free(params);

            if res != 1 {
                ERR_clear_error();
                return Ok(None);
            }
            Ok(Some(EvpPkey(pkey_ptr)))
        }
    }

    fn store_public(public: &Self::PublicKey, out: &mut [u8; PUB_SIZE]) -> Result<(), CryptoError> {
        unsafe {
            let mut size: usize = 0;
            if EVP_PKEY_get_octet_string_param(
                public.as_ptr(),
                CString::new("pub").unwrap().as_ptr(),
                std::ptr::null_mut(),
                0,
                &mut size,
            ) != 1
                || size != PUB_SIZE
            {
                ERR_clear_error();
                return Err(CryptoError::Internal);
            }
            if EVP_PKEY_get_octet_string_param(
                public.as_ptr(),
                CString::new("pub").unwrap().as_ptr(),
                out.as_mut_ptr(),
                PUB_SIZE,
                &mut size,
            ) != 1
            {
                ERR_clear_error();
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
        unsafe {
            let mut size: usize = 0;
            if EVP_PKEY_get_octet_string_param(
                self.0.as_ptr(),
                CString::new("seed").unwrap().as_ptr(),
                std::ptr::null_mut(),
                0,
                &mut size,
            ) != 1
                || size != 64
            {
                ERR_clear_error();
                return Err(CryptoError::Internal);
            }
            if EVP_PKEY_get_octet_string_param(
                self.0.as_ptr(),
                CString::new("seed").unwrap().as_ptr(),
                out.as_mut_ptr(),
                64,
                &mut size,
            ) != 1
            {
                ERR_clear_error();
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
        unsafe {
            let pctx = EVP_PKEY_CTX_new(public.as_ptr(), ptr::null_mut());
            if pctx.is_null() {
                ERR_clear_error();
                return Err(CryptoError::Internal);
            }
            if EVP_PKEY_encapsulate_init(pctx, ptr::null()) != 1 {
                EVP_PKEY_CTX_free(pctx);
                ERR_clear_error();
                return Err(CryptoError::Internal);
            }

            let mut ct_len = out_ct.len();
            let mut ss_len = out_ss.len();

            if EVP_PKEY_encapsulate(
                pctx,
                out_ct.as_mut_ptr(),
                &mut ct_len,
                out_ss.as_mut_ptr(),
                &mut ss_len,
            ) != 1
            {
                EVP_PKEY_CTX_free(pctx);
                ERR_clear_error();
                return Err(CryptoError::Internal);
            }
            EVP_PKEY_CTX_free(pctx);
            if ct_len != CT_SIZE || ss_len != 32 {
                return Err(CryptoError::Internal);
            }
            Ok(())
        }
    }

    fn decapsulate(&self, ct: &[u8; CT_SIZE], out_ss: &mut [u8; 32]) -> Result<(), CryptoError> {
        unsafe {
            let pctx = EVP_PKEY_CTX_new(self.0.as_ptr(), ptr::null_mut());
            if pctx.is_null() {
                ERR_clear_error();
                return Err(CryptoError::Internal);
            }
            if EVP_PKEY_decapsulate_init(pctx, ptr::null()) != 1 {
                EVP_PKEY_CTX_free(pctx);
                ERR_clear_error();
                return Err(CryptoError::Internal);
            }

            let mut ss_len = out_ss.len();
            if EVP_PKEY_decapsulate(
                pctx,
                out_ss.as_mut_ptr(),
                &mut ss_len,
                ct.as_ptr(),
                ct.len(),
            ) != 1
            {
                EVP_PKEY_CTX_free(pctx);
                ERR_clear_error();
                return Err(CryptoError::Internal);
            }
            EVP_PKEY_CTX_free(pctx);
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

#[cfg(test)]
mod tests {
    use super::*;
    use tpm2::crypto::backend::Mlkem;

    #[test]
    fn missing_algorithm_returns_unsupported() {
        assert_eq!(
            new_pkey_ctx_from_name(c"NONEXISTENT-TPM-RS-ALG"),
            Err(CryptoError::Unsupported)
        );
        assert!(openssl::error::ErrorStack::get().errors().is_empty());
    }

    #[test]
    fn rejected_public_key_clears_error_queue() {
        let _ = openssl::error::ErrorStack::get();
        // All-0xff bytes contain 12-bit coefficients >= q (3329), which
        // OpenSSL's ML-KEM `EVP_PKEY_fromdata` rejects with an error on the
        // thread-local queue.
        let res = <OpensslBackend as Mlkem>::Mlkem768::load_public((), &[0xff; 1184]);
        assert!(matches!(res, Ok(None) | Err(_)));
        assert!(
            openssl::error::ErrorStack::get().errors().is_empty(),
            "OpenSSL error queue must be empty after rejected ML-KEM public key"
        );
    }
}
