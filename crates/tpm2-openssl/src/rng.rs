//! Random number generation: OpenSSL's zero-sized system RNG (`RAND_bytes`),
//! and OpenSSL 3's native SP 800-90A AES-256 `CTR-DRBG` (`EVP_RAND`).

use core::{
    ffi::{c_int, c_uint, c_void},
    ptr,
};

use openssl::hash::{Hasher, MessageDigest};
use openssl_sys::OSSL_PARAM;
use tpm2::crypto::{CryptoError, Drbg, Rng, backend::Random};

use crate::{OpensslBackend, sys};

/// SP 800-90A AES-256 CTR_DRBG maximum bytes per generate request (64 KiB).
const MAX_GENERATE_LEN: usize = 65536;

/// Returns `SHA-384(input)` (48 bytes = AES-256 CTR_DRBG seedlen).
fn sha384(input: &[u8]) -> Result<[u8; 48], CryptoError> {
    let mut hasher = Hasher::new(MessageDigest::sha384()).map_err(|_| CryptoError::Internal)?;
    hasher.update(input).map_err(|_| CryptoError::Internal)?;
    let digest = hasher.finish().map_err(|_| CryptoError::Internal)?;
    let mut out = [0u8; 48];
    out.copy_from_slice(&digest);
    Ok(out)
}

const END_PARAM: OSSL_PARAM = OSSL_PARAM {
    key: ptr::null(),
    data_type: 0,
    data: ptr::null_mut(),
    data_size: 0,
    return_size: 0,
};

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

/// OpenSSL 3 native SP 800-90A AES-256 `CTR-DRBG` (`EVP_RAND`), seeded via a
/// deterministic `TEST-RAND` parent with `SHA-384(seed)` and reseeded with
/// `SHA-384(data)` by [`Rng::stir_bytes`], for primary-key generation.
pub struct OpensslDrbg {
    ctx: *mut sys::EVP_RAND_CTX,
    parent: *mut sys::EVP_RAND_CTX,
}

// SAFETY: `EVP_RAND_CTX` instances are owned exclusively by `OpensslDrbg` and
// all operations require `&mut self`.
unsafe impl Send for OpensslDrbg {}

impl Drop for OpensslDrbg {
    fn drop(&mut self) {
        // SAFETY: `self.ctx` (child) and `self.parent` are owned
        // `EVP_RAND_CTX` instances freed once here in child-before-parent order.
        unsafe {
            sys::EVP_RAND_CTX_free(self.ctx);
            sys::EVP_RAND_CTX_free(self.parent);
        }
    }
}

impl Rng for OpensslDrbg {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        let _err = crate::ErrorGuard::new();
        for chunk in out.chunks_mut(MAX_GENERATE_LEN) {
            // SAFETY: `self.ctx` is an exclusively borrowed instantiated
            // `EVP_RAND_CTX`, `chunk` is valid for `chunk.len()` writes, and
            // NULL `addin` with length 0 is permitted.
            let ok = unsafe {
                sys::EVP_RAND_generate(
                    self.ctx,
                    chunk.as_mut_ptr(),
                    chunk.len(),
                    256,
                    0,
                    ptr::null(),
                    0,
                )
            };
            if ok != 1 {
                return Err(CryptoError::Internal);
            }
        }
        Ok(())
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let _err = crate::ErrorGuard::new();
        let mut entropy = sha384(data)?;
        let params = [
            OSSL_PARAM {
                key: c"test_entropy".as_ptr(),
                data_type: sys::OSSL_PARAM_OCTET_STRING,
                data: entropy.as_mut_ptr().cast::<c_void>(),
                data_size: entropy.len(),
                return_size: 0,
            },
            END_PARAM,
        ];
        // SAFETY: `self.parent` and `self.ctx` are exclusively borrowed valid
        // `EVP_RAND_CTX` handles, `params` is terminated by `END_PARAM` and
        // points to `entropy` for the duration of `set_params`, and NULL
        // entropy/addin with length 0 are permitted for `EVP_RAND_reseed`.
        let ok = unsafe {
            sys::EVP_RAND_CTX_set_params(self.parent, params.as_ptr()) == 1
                && sys::EVP_RAND_reseed(self.ctx, 0, ptr::null(), 0, ptr::null(), 0) == 1
        };
        entropy.fill(0);
        if !ok {
            return Err(CryptoError::Internal);
        }
        Ok(())
    }
}

impl Drbg for OpensslDrbg {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let _err = crate::ErrorGuard::new();
        let mut entropy = sha384(seed)?;
        // SAFETY: Algorithm names and param keys are static NUL-terminated
        // literals, all `OSSL_PARAM` arrays are terminated by `END_PARAM` and
        // point to stack locals that outlive the instantiate calls, and all
        // OpenSSL handles are checked for NULL and freed on error.
        unsafe {
            let test_rand =
                sys::EVP_RAND_fetch(ptr::null_mut(), c"TEST-RAND".as_ptr(), ptr::null());
            if test_rand.is_null() {
                entropy.fill(0);
                return Err(CryptoError::Internal);
            }
            let parent = sys::EVP_RAND_CTX_new(test_rand, ptr::null_mut());
            sys::EVP_RAND_free(test_rand);
            if parent.is_null() {
                entropy.fill(0);
                return Err(CryptoError::Internal);
            }

            let mut strength: c_uint = 256;
            let mut max_request: usize = MAX_GENERATE_LEN;
            let parent_params = [
                OSSL_PARAM {
                    key: c"strength".as_ptr(),
                    data_type: sys::OSSL_PARAM_UNSIGNED_INTEGER,
                    data: (&raw mut strength).cast::<c_void>(),
                    data_size: size_of::<c_uint>(),
                    return_size: 0,
                },
                OSSL_PARAM {
                    key: c"max_request".as_ptr(),
                    data_type: sys::OSSL_PARAM_UNSIGNED_INTEGER,
                    data: (&raw mut max_request).cast::<c_void>(),
                    data_size: size_of::<usize>(),
                    return_size: 0,
                },
                OSSL_PARAM {
                    key: c"test_entropy".as_ptr(),
                    data_type: sys::OSSL_PARAM_OCTET_STRING,
                    data: entropy.as_mut_ptr().cast::<c_void>(),
                    data_size: entropy.len(),
                    return_size: 0,
                },
                END_PARAM,
            ];
            let ok =
                sys::EVP_RAND_instantiate(parent, 256, 0, ptr::null(), 0, parent_params.as_ptr());
            if ok != 1 {
                entropy.fill(0);
                sys::EVP_RAND_CTX_free(parent);
                return Err(CryptoError::Internal);
            }

            let ctr_drbg = sys::EVP_RAND_fetch(ptr::null_mut(), c"CTR-DRBG".as_ptr(), ptr::null());
            if ctr_drbg.is_null() {
                entropy.fill(0);
                sys::EVP_RAND_CTX_free(parent);
                return Err(CryptoError::Internal);
            }
            let ctx = sys::EVP_RAND_CTX_new(ctr_drbg, parent);
            sys::EVP_RAND_free(ctr_drbg);
            if ctx.is_null() {
                entropy.fill(0);
                sys::EVP_RAND_CTX_free(parent);
                return Err(CryptoError::Internal);
            }

            // Disable automatic time/request-based reseeding so output is
            // strictly deterministic.
            let cipher = c"AES-256-CTR";
            let mut use_df: c_int = 0;
            let mut reseed_requests: c_uint = 0;
            let mut reseed_time_interval: i64 = 0;
            let drbg_params = [
                OSSL_PARAM {
                    key: c"cipher".as_ptr(),
                    data_type: sys::OSSL_PARAM_UTF8_STRING,
                    data: cipher.as_ptr().cast_mut().cast::<c_void>(),
                    data_size: cipher.count_bytes(),
                    return_size: 0,
                },
                OSSL_PARAM {
                    key: c"use_derivation_function".as_ptr(),
                    data_type: sys::OSSL_PARAM_INTEGER,
                    data: (&raw mut use_df).cast::<c_void>(),
                    data_size: size_of::<c_int>(),
                    return_size: 0,
                },
                OSSL_PARAM {
                    key: c"reseed_requests".as_ptr(),
                    data_type: sys::OSSL_PARAM_UNSIGNED_INTEGER,
                    data: (&raw mut reseed_requests).cast::<c_void>(),
                    data_size: size_of::<c_uint>(),
                    return_size: 0,
                },
                OSSL_PARAM {
                    key: c"reseed_time_interval".as_ptr(),
                    data_type: sys::OSSL_PARAM_INTEGER,
                    data: (&raw mut reseed_time_interval).cast::<c_void>(),
                    data_size: size_of::<i64>(),
                    return_size: 0,
                },
                END_PARAM,
            ];
            let ok = sys::EVP_RAND_instantiate(ctx, 256, 0, ptr::null(), 0, drbg_params.as_ptr());
            entropy.fill(0);
            if ok != 1 {
                sys::EVP_RAND_CTX_free(ctx);
                sys::EVP_RAND_CTX_free(parent);
                return Err(CryptoError::Internal);
            }

            Ok(Self { ctx, parent })
        }
    }
}

impl Random for OpensslBackend {
    type Rng = OpensslRng;
    type Drbg = OpensslDrbg;
}
