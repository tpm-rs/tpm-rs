//! HMAC implementations for SHA-1 and SHA-2 (`SHA-256`, `SHA-384`, `SHA-512`)
//! via BoringSSL's `HMAC_*` API.

use core::{ffi::c_uint, ptr};

use tpm2::crypto::{
    CryptoError,
    backend::{Hmac, HmacState},
};

use crate::bssl_sys;
use crate::{
    BoringSsl,
    util::{ErrorGuard, Owned, check},
};

/// Streaming HMAC state backed by BoringSSL `HMAC_CTX`.
///
/// `Option<Owned<_>>` keeps the same pointer size via `NonNull` niche
/// optimization and lets `finalize` consume and free the context so spent
/// states cannot be reused through `&mut self`.
pub struct BoringSslHmacState<const DIGEST_SIZE: usize>(Option<Owned<bssl_sys::HMAC_CTX>>);

impl<const DIGEST_SIZE: usize> HmacState<DIGEST_SIZE> for BoringSslHmacState<DIGEST_SIZE> {
    #[inline(never)]
    fn init(key: &[u8]) -> Result<Self, CryptoError> {
        let _err = ErrorGuard::new();
        // SAFETY: `EVP_sha*` return pointers to static immutable digest
        // descriptors valid for the lifetime of the process.
        let md = unsafe {
            match DIGEST_SIZE {
                20 => bssl_sys::EVP_sha1(),
                32 => bssl_sys::EVP_sha256(),
                48 => bssl_sys::EVP_sha384(),
                64 => bssl_sys::EVP_sha512(),
                _ => return Err(CryptoError::Unsupported),
            }
        };
        // SAFETY: `HMAC_CTX_new` takes no arguments and returns an owned
        // pointer or NULL, which `Owned::new` checks.
        let mut ctx = Owned::new(unsafe { bssl_sys::HMAC_CTX_new() })?;
        // `key` is never NULL (which would reuse the previous key), even if empty.
        // SAFETY: `ctx` is a valid, uniquely owned `HMAC_CTX`, `key` is
        // non-null and valid for reads of `key.len()` bytes, `md` is a valid
        // digest descriptor, and NULL `engine` uses the default implementation.
        check(unsafe {
            bssl_sys::HMAC_Init_ex(
                ctx.as_mut_ptr(),
                key.as_ptr().cast(),
                key.len(),
                md,
                ptr::null_mut(),
            )
        })?;
        Ok(Self(Some(ctx)))
    }

    fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let _err = ErrorGuard::new();
        let ctx = self.0.as_mut().ok_or(CryptoError::Internal)?;
        // SAFETY: `ctx` is an initialized, exclusively borrowed `HMAC_CTX`
        // and `data` is valid for reads of `data.len()` bytes.
        check(unsafe { bssl_sys::HMAC_Update(ctx.as_mut_ptr(), data.as_ptr(), data.len()) })
    }

    fn finalize(&mut self, out: &mut [u8; DIGEST_SIZE]) -> Result<(), CryptoError> {
        let _err = ErrorGuard::new();
        // Consume the `HMAC_CTX` before calling `HMAC_Final`, because
        // `HMAC_Final` cleanses the inner digest context (`md_len = 0`);
        // calling `HMAC_Final` again would read uninitialized stack memory for
        // SHA-256/512 or abort on an assertion for SHA-384.
        let mut ctx = self.0.take().ok_or(CryptoError::Internal)?;
        let mut out_len: c_uint = 0;
        // SAFETY: `ctx` is a live, uniquely owned `HMAC_CTX` taken once from
        // `self.0`, `out` has capacity `DIGEST_SIZE` matching the initialized
        // digest, and `out_len` is valid for writes.
        check(unsafe {
            bssl_sys::HMAC_Final(ctx.as_mut_ptr(), out.as_mut_ptr(), &raw mut out_len)
        })?;
        if out_len as usize != DIGEST_SIZE {
            return Err(CryptoError::Internal);
        }
        Ok(())
    }
}

impl Hmac for BoringSsl {
    type Sha1 = BoringSslHmacState<20>;
    type Sha256 = BoringSslHmacState<32>;
    type Sha384 = BoringSslHmacState<48>;
    type Sha512 = BoringSslHmacState<64>;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
