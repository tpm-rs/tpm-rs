//! OpenSSL cryptography backend for `tpm2`.
//!
//! Note on `no_std` support: The `openssl` crate requires `std` (e.g. for `Error`,
//! `io::Read`/`Write`, and memory allocation APIs). While `openssl-sys` does not
//! strictly require `std`, writing complete safe wrappers for the entire EVP API,
//! RSA, and ECC in `#![no_std]` is beyond a reasonable effort. Thus, this crate
//! requires `std`.
//!
//! # Supported Algorithms
//!
//! | Algorithm | Supported? | Notes |
//! |---|---|---|
//! | SHA-1, SHA-2 | Yes | |
//! | SHA-3, SM3 | Yes | |
//! | HMAC | Yes | |
//! | CMAC | Yes | |
//! | AES (CTR, OFB, CBC, CFB, ECB) | Yes | |
//! | SM4 (CTR, OFB, CBC, CFB, ECB) | Yes | |
//! | Camellia (CTR, OFB, CBC, CFB, ECB) | Yes | |
//! | RSA (1024-4096) | Yes | |
//! | ECC (NIST P-192..P-521, Brainpool, SM2) | Yes | BN curves are not supported |
//! | ECDSA, ECDH, SM2 | Yes | SM2 signatures only on the SM2 curve |
//! | Ed25519/Ed448 | Yes | Pure and HashEdDSA supported |
//! | X25519/X448 | Yes | |
//! | ML-DSA, ML-KEM | Yes | |
#![cfg_attr(docsrs, feature(doc_cfg))]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

/// OpenSSL 3 declarations missing from `openssl-sys`, which declares
/// everything else this crate uses.
mod sys {
    use core::ffi::{c_char, c_int, c_uint};
    use openssl_sys::{EVP_MD_CTX, EVP_PKEY_CTX, EVP_SIGNATURE, OSSL_LIB_CTX, OSSL_PARAM};

    /// Opaque OpenSSL 3 `EVP_RAND` algorithm handle.
    #[allow(non_camel_case_types)]
    pub(crate) enum EVP_RAND {}
    /// Opaque OpenSSL 3 `EVP_RAND_CTX` instance handle.
    #[allow(non_camel_case_types)]
    pub(crate) enum EVP_RAND_CTX {}

    /// `OSSL_PARAM` data type of a native signed integer (`core_names.h`).
    pub(crate) const OSSL_PARAM_INTEGER: c_uint = 1;
    /// `OSSL_PARAM` data type of a native unsigned integer (`core_names.h`).
    pub(crate) const OSSL_PARAM_UNSIGNED_INTEGER: c_uint = 2;
    /// `OSSL_PARAM` data type of a UTF-8 string (`core_names.h`).
    pub(crate) const OSSL_PARAM_UTF8_STRING: c_uint = 4;
    /// `OSSL_PARAM` data type of a byte string (`core_names.h`).
    pub(crate) const OSSL_PARAM_OCTET_STRING: c_uint = 5;

    /// `RSAES-PKCS1-v1_5` decryption padding mode which reports invalid
    /// padding as an error, rather than OpenSSL's default implicit rejection
    /// (returning a synthetic plaintext).
    pub(crate) const RSA_PKCS1_NO_IMPLICIT_REJECT_PADDING: c_int = 8;
    /// PSS salt length which recovers the salt length from the signature when
    /// verifying.
    pub(crate) const RSA_PSS_SALTLEN_AUTO: c_int = -2;

    // SAFETY: Declarations match OpenSSL 3 `evp.h`, `rand.h`, and `err.h` C ABI
    // signatures linked via `openssl-sys`.
    unsafe extern "C" {
        /// Initializes `ctx` to sign with an explicitly fetched `signature`
        /// algorithm (e.g. `Ed25519ph`, rather than the key's default).
        pub(crate) fn EVP_PKEY_sign_init_ex2(
            ctx: *mut EVP_PKEY_CTX,
            signature: *mut EVP_SIGNATURE,
            params: *const OSSL_PARAM,
        ) -> c_int;
        /// Like [`EVP_PKEY_sign_init_ex2`], but to verify.
        pub(crate) fn EVP_PKEY_verify_init_ex2(
            ctx: *mut EVP_PKEY_CTX,
            signature: *mut EVP_SIGNATURE,
            params: *const OSSL_PARAM,
        ) -> c_int;
        /// Returns the `EVP_PKEY_CTX` of `ctx` (`EVP_MD_CTX_pkey_ctx` before
        /// OpenSSL 3).
        pub(crate) fn EVP_MD_CTX_get_pkey_ctx(ctx: *const EVP_MD_CTX) -> *mut EVP_PKEY_CTX;

        pub(crate) fn EVP_RAND_fetch(
            libctx: *mut OSSL_LIB_CTX,
            algorithm: *const c_char,
            properties: *const c_char,
        ) -> *mut EVP_RAND;
        pub(crate) fn EVP_RAND_free(rand: *mut EVP_RAND);
        pub(crate) fn EVP_RAND_CTX_new(
            rand: *mut EVP_RAND,
            parent: *mut EVP_RAND_CTX,
        ) -> *mut EVP_RAND_CTX;
        pub(crate) fn EVP_RAND_CTX_free(ctx: *mut EVP_RAND_CTX);
        pub(crate) fn EVP_RAND_CTX_set_params(
            ctx: *mut EVP_RAND_CTX,
            params: *const OSSL_PARAM,
        ) -> c_int;
        pub(crate) fn EVP_RAND_instantiate(
            ctx: *mut EVP_RAND_CTX,
            strength: c_uint,
            prediction_resistance: c_int,
            pstr: *const u8,
            pstr_len: usize,
            params: *const OSSL_PARAM,
        ) -> c_int;
        pub(crate) fn EVP_RAND_generate(
            ctx: *mut EVP_RAND_CTX,
            out: *mut u8,
            outlen: usize,
            strength: c_uint,
            prediction_resistance: c_int,
            addin: *const u8,
            addin_len: usize,
        ) -> c_int;
        pub(crate) fn EVP_RAND_reseed(
            ctx: *mut EVP_RAND_CTX,
            prediction_resistance: c_int,
            ent: *const u8,
            ent_len: usize,
            addin: *const u8,
            addin_len: usize,
        ) -> c_int;
        pub(crate) fn ERR_set_mark() -> c_int;
        pub(crate) fn ERR_pop_to_mark() -> c_int;
    }
}

/// RAII guard that marks OpenSSL's thread-local error queue on entry and pops
/// any errors pushed within the scope on drop, preserving any pre-existing
/// errors owned by the caller.
///
/// `!Send` via `PhantomData<*const ()>` so `ERR_set_mark` and `ERR_pop_to_mark`
/// always run on the same thread.
pub(crate) struct ErrorGuard(core::marker::PhantomData<*const ()>);

impl ErrorGuard {
    #[inline]
    pub(crate) fn new() -> Self {
        // SAFETY: `ERR_set_mark` is thread-local and safe to call on any thread.
        unsafe {
            sys::ERR_set_mark();
        }
        Self(core::marker::PhantomData)
    }
}

impl Drop for ErrorGuard {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: Matches `ERR_set_mark` on the same thread (`!Send`).
        unsafe {
            sys::ERR_pop_to_mark();
        }
    }
}

pub mod cmac;
pub mod ecc;
pub mod hash;
pub mod hmac;
pub mod mldsa;
pub mod mlkem;
pub mod rng;
pub mod rsa;
pub mod symmetric;
mod util;

/// Owned OpenSSL `EVP_PKEY` handle freed automatically on drop.
pub(crate) struct EvpPkey(core::ptr::NonNull<openssl_sys::EVP_PKEY>);

impl EvpPkey {
    pub(crate) fn new(ptr: *mut openssl_sys::EVP_PKEY) -> Result<Self, tpm2::crypto::CryptoError> {
        core::ptr::NonNull::new(ptr)
            .map(Self)
            .ok_or(tpm2::crypto::CryptoError::Internal)
    }

    #[inline]
    pub(crate) const fn as_ptr(&self) -> *mut openssl_sys::EVP_PKEY {
        self.0.as_ptr()
    }
}

impl Drop for EvpPkey {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned by an OpenSSL constructor and this
        // `Drop` runs at most once.
        unsafe { openssl_sys::EVP_PKEY_free(self.0.as_ptr()) }
    }
}

/// OpenSSL cryptography backend implementing [`tpm2::crypto::Crypto`].
pub struct OpensslBackend;

impl tpm2::crypto::Crypto for OpensslBackend {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        // `memcmp::eq` panics if the lengths differ.
        a.len() == b.len() && openssl::memcmp::eq(a, b)
    }
}
