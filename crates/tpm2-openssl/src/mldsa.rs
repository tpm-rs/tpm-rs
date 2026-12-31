use openssl_sys::*;

use crate::sys::{EVP_MD_CTX_get_pkey_ctx, OSSL_PARAM_INTEGER, OSSL_PARAM_OCTET_STRING};
use std::ffi::CStr;
use std::ptr;
use tpm2::crypto::backend::{MldsaKey, PrivateKey};
use tpm2::crypto::{CryptoError, Rng};
use tpm2::{Alg, TpmiAlgHash, TpmtHa};

use crate::rng::{OpensslDrbg, OpensslRng};
use crate::util::Owned;
use crate::{EvpPkey, OpensslBackend};

/// Returns the ASN.1 DER `OBJECT IDENTIFIER` TLV for a FIPS 204 §5.4 approved
/// `HashML-DSA` pre-hash algorithm (`SHA-256/384/512`, `SHA3-256/384/512`), or
/// `Err(CryptoError::Unsupported)` for disallowed hashes (`SHA-1`, `SM3-256`).
fn der_oid_for_hash(alg: TpmiAlgHash) -> Result<&'static [u8], CryptoError> {
    match Alg::from(alg) {
        Alg::SHA256 => Ok(&[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        ]),
        Alg::SHA384 => Ok(&[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
        ]),
        Alg::SHA512 => Ok(&[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
        ]),
        Alg::SHA3_256 => Ok(&[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08,
        ]),
        Alg::SHA3_384 => Ok(&[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09,
        ]),
        Alg::SHA3_512 => Ok(&[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0a,
        ]),
        _ => Err(CryptoError::Unsupported),
    }
}

/// Minimum FIPS 204 §5.4 pre-hash digest size (in bytes) for an ML-DSA
/// parameter set identified by its encoded public key size.
const fn min_prehash_bytes(pub_size: usize) -> usize {
    match pub_size {
        1312 => 32, // ML-DSA-44 (Category 2)
        1952 => 48, // ML-DSA-65 (Category 3)
        2592 => 64, // ML-DSA-87 (Category 5)
        _ => usize::MAX,
    }
}

/// ML-DSA verification (public) key with a `PUB_SIZE`-byte encoding.
pub struct OpensslMldsaPublicKey<const PUB_SIZE: usize>(EvpPkey);

/// ML-DSA private key with a `PUB_SIZE`-byte public key and `SIG_SIZE`-byte
/// signatures.
pub struct OpensslMldsaKey<const PUB_SIZE: usize, const SIG_SIZE: usize>(
    OpensslMldsaPublicKey<PUB_SIZE>,
);

impl<const PUB_SIZE: usize, const SIG_SIZE: usize> OpensslMldsaKey<PUB_SIZE, SIG_SIZE> {
    /// The OpenSSL algorithm name, which also checks the sizes are valid.
    const ALG: &CStr = match PUB_SIZE {
        1312 => c"ML-DSA-44",
        1952 => c"ML-DSA-65",
        2592 => c"ML-DSA-87",
        _ => panic!("unsupported ML-DSA parameter set"),
    };

    fn from_seed(seed: &[u8; 32]) -> Result<Option<Self>, CryptoError> {
        let _err = crate::ErrorGuard::new();
        // SAFETY: `seed` is 32 readable bytes that outlive `params`, `Self::ALG`
        // and `c"seed"` are static NUL-terminated C strings, OpenSSL handles are
        // wrapped in `Owned` (checked for NULL and freed on drop), and
        // `EvpPkey::new` takes ownership of `pkey_ptr` on success.
        unsafe {
            let params = {
                let bld = Owned::new(OSSL_PARAM_BLD_new())?;
                if OSSL_PARAM_BLD_push_octet_string(
                    bld.as_ptr(),
                    c"seed".as_ptr(),
                    seed.as_ptr().cast(),
                    32,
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
            Ok(Some(Self(OpensslMldsaPublicKey(EvpPkey::new(pkey_ptr)?))))
        }
    }
}

impl<const PUB_SIZE: usize, const SIG_SIZE: usize> PrivateKey<PUB_SIZE, 32, OpensslBackend>
    for OpensslMldsaKey<PUB_SIZE, SIG_SIZE>
{
    type PublicKey = OpensslMldsaPublicKey<PUB_SIZE>;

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
            Ok(Some(OpensslMldsaPublicKey(EvpPkey::new(pkey_ptr)?)))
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

    fn load(public: Self::PublicKey, seed: &[u8; 32]) -> Result<Option<Self>, CryptoError> {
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
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed)
            .map_err(|_| CryptoError::Internal)?;
        Self::from_seed(&seed).and_then(|opt| opt.ok_or(CryptoError::Internal))
    }

    fn generate_deterministic(drbg: &mut OpensslDrbg, _: ()) -> Result<Self, CryptoError> {
        let mut seed = [0u8; 32];
        drbg.fill_bytes(&mut seed)
            .map_err(|_| CryptoError::Internal)?;
        Self::from_seed(&seed).and_then(|opt| opt.ok_or(CryptoError::Internal))
    }

    fn as_public(&self) -> &Self::PublicKey {
        &self.0
    }

    fn store(&self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        let _err = crate::ErrorGuard::new();
        // SAFETY: `self.0.0` is a valid `EVP_PKEY`, the first call queries the
        // length with a NULL output buffer, and the second writes 32 bytes
        // into `out` after verifying `size == 32`.
        unsafe {
            let mut size: usize = 0;
            if EVP_PKEY_get_octet_string_param(
                self.0.0.as_ptr(),
                c"seed".as_ptr(),
                ptr::null_mut(),
                0,
                &mut size,
            ) != 1
                || size != 32
            {
                return Err(CryptoError::Internal);
            }
            if EVP_PKEY_get_octet_string_param(
                self.0.0.as_ptr(),
                c"seed".as_ptr(),
                out.as_mut_ptr(),
                32,
                &mut size,
            ) != 1
            {
                return Err(CryptoError::Internal);
            }
            Ok(())
        }
    }
}

/// Returns a valid non-null pointer suitable for C APIs (such as OpenSSL's
/// `EVP_DigestSign` / `EVP_DigestVerify`) that forward `(ptr, 0)` directly to
/// C11 `memcpy`, where Rust's `0x1` dangling empty-slice pointer is undefined
/// behavior under ISO C11 §7.24.1p2.
fn non_dangling_ptr(slice: &[u8]) -> *const u8 {
    static EMPTY: u8 = 0;
    if slice.is_empty() {
        &EMPTY
    } else {
        slice.as_ptr()
    }
}

impl<const PUB_SIZE: usize, const SIG_SIZE: usize> MldsaKey<PUB_SIZE, SIG_SIZE, OpensslBackend>
    for OpensslMldsaKey<PUB_SIZE, SIG_SIZE>
{
    fn prehash_supported(alg: TpmiAlgHash) -> bool {
        der_oid_for_hash(alg).is_ok() && alg.digest_size() >= min_prehash_bytes(PUB_SIZE)
    }

    fn sign_message(
        &self,
        _rng: &mut OpensslRng,
        context: &[u8],
        msg: &[&[u8]],
        out_sig: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        if context.len() > 255 {
            return Err(CryptoError::Internal);
        }
        let mut full_msg = Vec::new();
        for m in msg {
            full_msg.extend_from_slice(m);
        }
        let _err = crate::ErrorGuard::new();
        // SAFETY: `self.0.0` is a valid ML-DSA `EVP_PKEY`, `mctx` is wrapped
        // in `Owned` (checked for NULL and freed on drop), `params` is
        // terminated and only built when `context` is non-empty, `out_sig` has
        // capacity `SIG_SIZE`, and `non_dangling_ptr(&full_msg)` is valid for
        // reads of `full_msg.len()` bytes.
        unsafe {
            let mctx = Owned::new(EVP_MD_CTX_new())?;

            if EVP_DigestSignInit(
                mctx.as_ptr(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                self.0.0.as_ptr(),
            ) != 1
            {
                return Err(CryptoError::Internal);
            }

            // Omit `context-string` when empty (OpenSSL defaults to an empty
            // context) so we never pass Rust's `0x1` dangling slice pointer to
            // `OSSL_PARAM_get_octet_string`'s unconditional `memcpy(..., 0)`.
            if !context.is_empty() {
                let mut params = [
                    OSSL_PARAM {
                        key: c"context-string".as_ptr(),
                        data_type: OSSL_PARAM_OCTET_STRING,
                        data: context.as_ptr() as *mut core::ffi::c_void,
                        data_size: context.len(),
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
                let pctx = EVP_MD_CTX_get_pkey_ctx(mctx.as_ptr());
                if pctx.is_null() || EVP_PKEY_CTX_set_params(pctx, params.as_mut_ptr()) != 1 {
                    return Err(CryptoError::Internal);
                }
            }

            let mut sig_len = out_sig.len();
            if EVP_DigestSign(
                mctx.as_ptr(),
                out_sig.as_mut_ptr(),
                &mut sig_len,
                non_dangling_ptr(&full_msg),
                full_msg.len(),
            ) != 1
            {
                return Err(CryptoError::Internal);
            }
            if sig_len != SIG_SIZE {
                return Err(CryptoError::Internal);
            }
            Ok(())
        }
    }

    fn verify_message(
        public: &Self::PublicKey,
        context: &[u8],
        msg: &[&[u8]],
        sig: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError> {
        if context.len() > 255 {
            return Err(CryptoError::Internal);
        }
        let mut full_msg = Vec::new();
        for m in msg {
            full_msg.extend_from_slice(m);
        }
        let _err = crate::ErrorGuard::new();
        // SAFETY: `public.0` is a valid ML-DSA `EVP_PKEY`, `mctx` is wrapped
        // in `Owned` (checked for NULL and freed on drop), `params` is
        // terminated and only built when `context` is non-empty, and `sig` and
        // `non_dangling_ptr(&full_msg)` are valid for reads of their lengths.
        unsafe {
            let mctx = Owned::new(EVP_MD_CTX_new())?;

            if EVP_DigestVerifyInit(
                mctx.as_ptr(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                public.0.as_ptr(),
            ) != 1
            {
                return Err(CryptoError::Internal);
            }

            if !context.is_empty() {
                let mut params = [
                    OSSL_PARAM {
                        key: c"context-string".as_ptr(),
                        data_type: OSSL_PARAM_OCTET_STRING,
                        data: context.as_ptr() as *mut core::ffi::c_void,
                        data_size: context.len(),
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
                let pctx = EVP_MD_CTX_get_pkey_ctx(mctx.as_ptr());
                if pctx.is_null() || EVP_PKEY_CTX_set_params(pctx, params.as_mut_ptr()) != 1 {
                    return Err(CryptoError::Internal);
                }
            }

            let res = EVP_DigestVerify(
                mctx.as_ptr(),
                sig.as_ptr(),
                sig.len(),
                non_dangling_ptr(&full_msg),
                full_msg.len(),
            );
            match res {
                1 => Ok(true),
                0 => Ok(false),
                _ => Err(CryptoError::Internal),
            }
        }
    }

    fn sign_mu(
        &self,
        _rng: &mut OpensslRng,
        mu: &[u8; 64],
        out_sig: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        let _err = crate::ErrorGuard::new();
        // SAFETY: `self.0.0` is a valid ML-DSA `EVP_PKEY`, `mctx` is wrapped
        // in `Owned` (checked for NULL and freed on drop), `params` points to
        // `one` for the duration of `EVP_PKEY_CTX_set_params`, `out_sig` has
        // capacity `SIG_SIZE`, and `mu` is 64 readable bytes.
        unsafe {
            let mctx = Owned::new(EVP_MD_CTX_new())?;
            let one: core::ffi::c_int = 1;
            let mut params = [
                OSSL_PARAM {
                    key: c"mu".as_ptr(),
                    data_type: OSSL_PARAM_INTEGER,
                    data: &one as *const _ as *mut core::ffi::c_void,
                    data_size: size_of::<core::ffi::c_int>(),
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

            if EVP_DigestSignInit(
                mctx.as_ptr(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                self.0.0.as_ptr(),
            ) != 1
            {
                return Err(CryptoError::Internal);
            }

            let pctx = EVP_MD_CTX_get_pkey_ctx(mctx.as_ptr());
            if pctx.is_null() || EVP_PKEY_CTX_set_params(pctx, params.as_mut_ptr()) != 1 {
                return Err(CryptoError::Internal);
            }

            let mut sig_len = out_sig.len();
            if EVP_DigestSign(
                mctx.as_ptr(),
                out_sig.as_mut_ptr(),
                &mut sig_len,
                mu.as_ptr(),
                mu.len(),
            ) != 1
            {
                return Err(CryptoError::Internal);
            }
            if sig_len != SIG_SIZE {
                return Err(CryptoError::Internal);
            }
            Ok(())
        }
    }

    fn verify_mu(
        public: &Self::PublicKey,
        mu: &[u8; 64],
        sig: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError> {
        let _err = crate::ErrorGuard::new();
        // SAFETY: `public.0` is a valid ML-DSA `EVP_PKEY`, `mctx` is wrapped
        // in `Owned` (checked for NULL and freed on drop), `params` points to
        // `one` for the duration of `EVP_PKEY_CTX_set_params`, `sig` has
        // `SIG_SIZE` readable bytes, and `mu` is 64 readable bytes.
        unsafe {
            let mctx = Owned::new(EVP_MD_CTX_new())?;
            let one: core::ffi::c_int = 1;
            let mut params = [
                OSSL_PARAM {
                    key: c"mu".as_ptr(),
                    data_type: OSSL_PARAM_INTEGER,
                    data: &one as *const _ as *mut core::ffi::c_void,
                    data_size: size_of::<core::ffi::c_int>(),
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

            if EVP_DigestVerifyInit(
                mctx.as_ptr(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                public.0.as_ptr(),
            ) != 1
            {
                return Err(CryptoError::Internal);
            }

            let pctx = EVP_MD_CTX_get_pkey_ctx(mctx.as_ptr());
            if pctx.is_null() || EVP_PKEY_CTX_set_params(pctx, params.as_mut_ptr()) != 1 {
                return Err(CryptoError::Internal);
            }

            let res = EVP_DigestVerify(
                mctx.as_ptr(),
                sig.as_ptr(),
                sig.len(),
                mu.as_ptr(),
                mu.len(),
            );
            match res {
                1 => Ok(true),
                0 => Ok(false),
                _ => Err(CryptoError::Internal),
            }
        }
    }

    fn sign_prehash(
        &self,
        _rng: &mut OpensslRng,
        context: &[u8],
        digest: TpmtHa<'_>,
        out_sig: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        if context.len() > 255 {
            return Err(CryptoError::Internal);
        }
        let ctx_len = context.len() as u8;

        if digest.digest().len() < min_prehash_bytes(PUB_SIZE) {
            return Err(CryptoError::Unsupported);
        }
        let der_oid = der_oid_for_hash(digest.hash_alg())?;

        let d = digest.digest();

        let mut m_prime = Vec::new();
        m_prime.push(0x01);
        m_prime.push(ctx_len);
        m_prime.extend_from_slice(context);
        m_prime.extend_from_slice(der_oid);
        m_prime.extend_from_slice(d);

        let _err = crate::ErrorGuard::new();
        // SAFETY: `self.0.0` is a valid ML-DSA `EVP_PKEY`, `mctx` is wrapped
        // in `Owned` (checked for NULL and freed on drop), `params` points to
        // `zero` for the duration of `EVP_PKEY_CTX_set_params`, `out_sig` has
        // capacity `SIG_SIZE`, and `m_prime` is non-empty and valid for reads
        // of its length.
        unsafe {
            let mctx = Owned::new(EVP_MD_CTX_new())?;
            let zero: core::ffi::c_int = 0;
            let mut params = [
                OSSL_PARAM {
                    key: c"message-encoding".as_ptr(),
                    data_type: OSSL_PARAM_INTEGER,
                    data: &zero as *const _ as *mut core::ffi::c_void,
                    data_size: size_of::<core::ffi::c_int>(),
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

            if EVP_DigestSignInit(
                mctx.as_ptr(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                self.0.0.as_ptr(),
            ) != 1
            {
                return Err(CryptoError::Internal);
            }

            let pctx = EVP_MD_CTX_get_pkey_ctx(mctx.as_ptr());
            if pctx.is_null() || EVP_PKEY_CTX_set_params(pctx, params.as_mut_ptr()) != 1 {
                return Err(CryptoError::Internal);
            }

            let mut sig_len = out_sig.len();
            if EVP_DigestSign(
                mctx.as_ptr(),
                out_sig.as_mut_ptr(),
                &mut sig_len,
                m_prime.as_ptr(),
                m_prime.len(),
            ) != 1
            {
                return Err(CryptoError::Internal);
            }
            if sig_len != SIG_SIZE {
                return Err(CryptoError::Internal);
            }
            Ok(())
        }
    }

    fn verify_prehash(
        public: &Self::PublicKey,
        context: &[u8],
        digest: TpmtHa<'_>,
        sig: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError> {
        if context.len() > 255 {
            return Err(CryptoError::Internal);
        }
        let ctx_len = context.len() as u8;

        if digest.digest().len() < min_prehash_bytes(PUB_SIZE) {
            return Err(CryptoError::Unsupported);
        }
        let der_oid = der_oid_for_hash(digest.hash_alg())?;

        let d = digest.digest();

        let mut m_prime = Vec::new();
        m_prime.push(0x01);
        m_prime.push(ctx_len);
        m_prime.extend_from_slice(context);
        m_prime.extend_from_slice(der_oid);
        m_prime.extend_from_slice(d);

        let _err = crate::ErrorGuard::new();
        // SAFETY: `public.0` is a valid ML-DSA `EVP_PKEY`, `mctx` is wrapped
        // in `Owned` (checked for NULL and freed on drop), `params` points to
        // `zero` for the duration of `EVP_PKEY_CTX_set_params`, and `sig` and
        // `m_prime` are valid for reads of their lengths.
        unsafe {
            let mctx = Owned::new(EVP_MD_CTX_new())?;
            let zero: core::ffi::c_int = 0;
            let mut params = [
                OSSL_PARAM {
                    key: c"message-encoding".as_ptr(),
                    data_type: OSSL_PARAM_INTEGER,
                    data: &zero as *const _ as *mut core::ffi::c_void,
                    data_size: size_of::<core::ffi::c_int>(),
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

            if EVP_DigestVerifyInit(
                mctx.as_ptr(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                public.0.as_ptr(),
            ) != 1
            {
                return Err(CryptoError::Internal);
            }

            let pctx = EVP_MD_CTX_get_pkey_ctx(mctx.as_ptr());
            if pctx.is_null() || EVP_PKEY_CTX_set_params(pctx, params.as_mut_ptr()) != 1 {
                return Err(CryptoError::Internal);
            }

            let res = EVP_DigestVerify(
                mctx.as_ptr(),
                sig.as_ptr(),
                sig.len(),
                m_prime.as_ptr(),
                m_prime.len(),
            );
            match res {
                1 => Ok(true),
                0 => Ok(false),
                _ => Err(CryptoError::Internal),
            }
        }
    }
}

impl tpm2::crypto::backend::Mldsa for super::OpensslBackend {
    type Mldsa44 = OpensslMldsaKey<1312, 2420>;
    type Mldsa65 = OpensslMldsaKey<1952, 3309>;
    type Mldsa87 = OpensslMldsaKey<2592, 4627>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_verify_leaves_error_queue_clean() {
        let mut rng = OpensslRng;
        let key = OpensslMldsaKey::<1312, 2420>::generate(&mut rng, ()).unwrap();
        let bad_sig = [0u8; 2420];
        let _ = openssl::error::ErrorStack::get();
        let ok = OpensslMldsaKey::<1312, 2420>::verify_message(
            key.as_public(),
            b"ctx",
            &[b"msg"],
            &bad_sig,
        )
        .unwrap();
        assert!(!ok);
        assert!(openssl::error::ErrorStack::get().errors().is_empty());
    }
}
