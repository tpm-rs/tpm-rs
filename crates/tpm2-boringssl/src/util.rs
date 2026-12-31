//! Helpers shared by the BoringSSL key types.

use core::{
    ffi::c_int,
    marker::PhantomData,
    mem::{MaybeUninit, align_of, needs_drop, size_of},
    ptr::{self, NonNull},
};

use tpm2::crypto::CryptoError;

use crate::bssl_sys;

/// RAII guard that marks BoringSSL's thread-local error queue on entry and pops
/// any errors pushed within the scope on drop, preserving any pre-existing
/// errors owned by the caller.
///
/// `!Send` via `PhantomData<*const ()>` so `ERR_set_mark` and `ERR_pop_to_mark`
/// always run on the same thread. Do not nest `ErrorGuard` scopes in
/// `tpm2-boringssl`: BoringSSL stores the mark as a 1-bit flag rather than a
/// depth counter.
pub(crate) struct ErrorGuard(PhantomData<*const ()>);

impl ErrorGuard {
    #[inline]
    pub(crate) fn new() -> Self {
        // SAFETY: `ERR_set_mark` is thread-local and safe to call on any thread.
        unsafe {
            bssl_sys::ERR_set_mark();
        }
        Self(PhantomData)
    }
}

impl Drop for ErrorGuard {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: Matches `ERR_set_mark` on the same thread (`!Send`).
        unsafe {
            bssl_sys::ERR_pop_to_mark();
        }
    }
}

/// Converts the result of a BoringSSL function returning one on success.
pub(crate) fn check(ret: c_int) -> Result<(), CryptoError> {
    if ret == 1 {
        Ok(())
    } else {
        Err(CryptoError::Internal)
    }
}

/// A BoringSSL object type, with its destructor.
pub(crate) trait Free {
    unsafe fn free(ptr: *mut Self);
}

/// A reference-counted BoringSSL object type.
pub(crate) trait UpRef: Free {
    unsafe fn up_ref(ptr: *mut Self);
}

macro_rules! impl_free {
    ($($ty:ident => $free:ident $(, $up_ref:ident)?;)*) => {$(
        impl Free for bssl_sys::$ty {
            unsafe fn free(ptr: *mut Self) {
                // SAFETY: Caller guarantees `ptr` is an owned BoringSSL `$ty`
                // allocation not freed elsewhere.
                unsafe { bssl_sys::$free(ptr) }
            }
        }
        $(impl UpRef for bssl_sys::$ty {
            unsafe fn up_ref(ptr: *mut Self) {
                // SAFETY: Caller guarantees `ptr` is a live BoringSSL `$ty`
                // with an active reference count.
                unsafe { bssl_sys::$up_ref(ptr) };
            }
        })?
    )*};
}

impl_free! {
    BIGNUM => BN_clear_free;
    BN_CTX => BN_CTX_free;
    CMAC_CTX => CMAC_CTX_free;
    CTR_DRBG_STATE => CTR_DRBG_free;
    EC_KEY => EC_KEY_free, EC_KEY_up_ref;
    EC_POINT => EC_POINT_free;
    EVP_PKEY => EVP_PKEY_free;
    EVP_PKEY_CTX => EVP_PKEY_CTX_free;
    HMAC_CTX => HMAC_CTX_free;
    RSA => RSA_free, RSA_up_ref;
}

/// A BoringSSL object type whose operations invoked through `&self` are
/// documented thread-safe for concurrent shared access.
///
/// # Safety
/// Every BoringSSL C function called through `Owned<Self>::as_ptr(&self)` must
/// be safe to call concurrently from multiple threads without external locking.
pub(crate) unsafe trait ThreadSafe: Free {}

// SAFETY: BoringSSL documents that `EC_KEY` operations called on initialized
// keys are thread-safe (`include/openssl/ec_key.h`).
unsafe impl ThreadSafe for bssl_sys::EC_KEY {}
// SAFETY: BoringSSL documents that `RSA` operations called on initialized keys
// are thread-safe (`include/openssl/rsa.h`).
unsafe impl ThreadSafe for bssl_sys::RSA {}

/// An owned BoringSSL object: freed on drop, and (if reference-counted)
/// cloned by taking another reference.
pub(crate) struct Owned<T: Free>(NonNull<T>);

// SAFETY: None of the `Free` BoringSSL objects have thread affinity; moving
// unique ownership across threads is safe.
unsafe impl<T: Free> Send for Owned<T> {}
// SAFETY: Only `ThreadSafe` types (`RSA`, `EC_KEY`) are `Sync`; mutable
// contexts (`HMAC_CTX`, `CMAC_CTX`, `CTR_DRBG_STATE`, `BIGNUM`, `BN_CTX`,
// `EC_POINT`, `EVP_PKEY_CTX`) remain `!Sync`.
unsafe impl<T: ThreadSafe> Sync for Owned<T> {}

impl<T: Free> Owned<T> {
    /// Takes ownership of the result of a BoringSSL constructor, or returns
    /// `None` if it's NULL.
    pub(crate) fn from_ptr(ptr: *mut T) -> Option<Self> {
        NonNull::new(ptr).map(Self)
    }

    /// Like [`Owned::from_ptr`], but treats NULL as an internal error.
    pub(crate) fn new(ptr: *mut T) -> Result<Self, CryptoError> {
        Self::from_ptr(ptr).ok_or(CryptoError::Internal)
    }

    /// Returns a read-only raw pointer to the underlying BoringSSL object.
    #[inline]
    pub(crate) const fn as_const_ptr(&self) -> *const T {
        self.0.as_ptr()
    }

    /// Returns a mutable raw pointer to the underlying BoringSSL object,
    /// enforcing exclusive `&mut self` access for non-`ThreadSafe` contexts.
    #[inline]
    pub(crate) const fn as_mut_ptr(&mut self) -> *mut T {
        self.0.as_ptr()
    }
}

impl<T: ThreadSafe> Owned<T> {
    /// Returns the raw pointer for BoringSSL C APIs that take non-const
    /// pointers to thread-safe objects (such as `RSA` and `EC_KEY`).
    #[inline]
    pub(crate) const fn as_ptr(&self) -> *mut T {
        self.0.as_ptr()
    }
}

impl<T: Free> Drop for Owned<T> {
    fn drop(&mut self) {
        // SAFETY: `self.0` was created by the matching BoringSSL constructor
        // and this `Drop` runs at most once.
        unsafe { T::free(self.0.as_ptr()) }
    }
}

impl<T: UpRef> Clone for Owned<T> {
    fn clone(&self) -> Self {
        // SAFETY: `self.0` is a live reference-counted BoringSSL object.
        unsafe { T::up_ref(self.0.as_ptr()) };
        Self(self.0)
    }
}

/// A BoringSSL `BIGNUM`, cleared on drop.
pub(crate) type Bn = Owned<bssl_sys::BIGNUM>;

impl Bn {
    pub(crate) fn zero() -> Result<Self, CryptoError> {
        // SAFETY: `BN_new` takes no arguments and returns an owned `BIGNUM` or
        // NULL, which `Self::new` checks.
        Self::new(unsafe { bssl_sys::BN_new() })
    }

    pub(crate) fn from_be(bytes: &[u8]) -> Result<Self, CryptoError> {
        // SAFETY: `bytes` is valid for reads of `bytes.len()` bytes, and
        // passing NULL allocates and returns a fresh owned `BIGNUM` (or NULL).
        Self::new(unsafe { bssl_sys::BN_bin2bn(bytes.as_ptr(), bytes.len(), ptr::null_mut()) })
    }

    pub(crate) fn from_u32(val: u32) -> Result<Self, CryptoError> {
        let mut bn = Self::zero()?;
        // `BN_ULONG` is `u32` or `u64`, depending on the target.
        // SAFETY: `bn` is a valid, uniquely owned `BIGNUM`.
        check(unsafe { bssl_sys::BN_set_word(bn.as_mut_ptr(), val.into()) })?;
        Ok(bn)
    }

    pub(crate) fn to_be_padded(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        // SAFETY: `self` is a valid `BIGNUM` and `out` is valid for writes of
        // `out.len()` bytes.
        check(unsafe {
            bssl_sys::BN_bn2bin_padded(out.as_mut_ptr(), out.len(), self.as_const_ptr())
        })
    }
}

/// Returns a new `BN_CTX`. Despite `bn.h`, most `BN_*` functions don't accept
/// a NULL `BN_CTX` (the `EC_*` functions ignore it, so they get NULL).
pub(crate) fn bn_ctx() -> Result<Owned<bssl_sys::BN_CTX>, CryptoError> {
    // SAFETY: `BN_CTX_new` takes no arguments and returns an owned `BN_CTX` or
    // NULL, which `Owned::new` checks.
    Owned::new(unsafe { bssl_sys::BN_CTX_new() })
}

/// A `Copy` type for which an all-zero bit pattern is valid.
///
/// # Safety
/// Every all-zero byte representation of `Self` must satisfy Rust's validity
/// invariant for `Self`, because [`Secret::drop`] wipes `self.0` in place with
/// `OPENSSL_cleanse` while `&mut self` is live.
pub(crate) unsafe trait Zeroable: Copy {}

// SAFETY: All-zero byte arrays are valid `[u8; N]`.
unsafe impl<const N: usize> Zeroable for [u8; N] {}
// SAFETY: `AES_KEY` is a plain C struct of integer fields (`rd_key` and `rounds`).
unsafe impl Zeroable for bssl_sys::AES_KEY {}

/// A secret value, wiped with `OPENSSL_cleanse` on drop.
#[derive(Clone)]
pub(crate) struct Secret<T: Zeroable>(pub(crate) T);

impl<T: Zeroable> Drop for Secret<T> {
    fn drop(&mut self) {
        // SAFETY: `T: Zeroable` guarantees all-zero bytes remain a valid `T`
        // for the remainder of `drop`.
        unsafe { bssl_sys::OPENSSL_cleanse((&raw mut self.0).cast(), size_of::<T>()) };
    }
}

/// Returns the `N` bytes `marshal` writes to a `CBB`, e.g. via
/// `MLKEM768_marshal_public_key`.
pub(crate) fn marshal<const N: usize>(
    marshal: impl FnOnce(*mut bssl_sys::CBB) -> c_int,
) -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    let mut cbb = MaybeUninit::<bssl_sys::CBB>::uninit();
    // SAFETY: `CBB_init_fixed` initializes `cbb` against the `N`-byte `out`
    // buffer (which outlives `cbb`), and `CBB_cleanup` runs before returning.
    unsafe {
        check(bssl_sys::CBB_init_fixed(
            cbb.as_mut_ptr(),
            out.as_mut_ptr(),
            N,
        ))?;
        let ok = marshal(cbb.as_mut_ptr()) == 1 && bssl_sys::CBB_len(cbb.as_ptr()) == N;
        bssl_sys::CBB_cleanup(cbb.as_mut_ptr());
        if !ok {
            return Err(CryptoError::Internal);
        }
    }
    Ok(out)
}

/// Returns whether `parse` (e.g. `MLKEM768_parse_public_key`) succeeds on a
/// `CBS` over `bytes`, consuming all of them.
pub(crate) fn parse(bytes: &[u8], parse: impl FnOnce(*mut bssl_sys::CBS) -> c_int) -> bool {
    let mut cbs = bssl_sys::CBS {
        data: bytes.as_ptr(),
        len: bytes.len(),
    };
    parse(&raw mut cbs) == 1 && cbs.len == 0
}

/// Heap-allocated BoringSSL structure backed by `OPENSSL_malloc` and
/// `OPENSSL_free` (with `OPENSSL_cleanse` on drop), avoiding large stack frames
/// without requiring `alloc`.
pub(crate) struct BsslBox<T> {
    ptr: NonNull<T>,
}

// SAFETY: `BsslBox<T>` uniquely owns its `T`, like `Box<T>`.
unsafe impl<T: Send> Send for BsslBox<T> {}
// SAFETY: `BsslBox<T>` uniquely owns its `T` and only shares `&T` across
// threads when `T: Sync`, like `Box<T>`.
unsafe impl<T: Sync> Sync for BsslBox<T> {}

impl<T> BsslBox<T> {
    /// Compile-time layout invariants required by `OPENSSL_malloc` and `Drop`.
    ///
    /// BoringSSL's `OPENSSL_malloc` prepends an 8-byte `OPENSSL_MALLOC_PREFIX`
    /// size header (`crypto/mem.cc`), so returned pointers have at most 8-byte
    /// alignment. `BsslBox` also does not support ZSTs or running `T::drop`.
    const fn assert_layout() {
        const {
            assert!(
                align_of::<T>() <= 8,
                "OPENSSL_malloc only guarantees 8-byte alignment"
            );
            assert!(size_of::<T>() > 0, "BsslBox does not support ZSTs");
            assert!(!needs_drop::<T>(), "BsslBox does not run T::drop");
        }
    }

    /// Allocates uninitialized memory for `T` on the BoringSSL heap and runs
    /// `init(ptr)`. Frees and cleanses the allocation if `init` returns
    /// `Ok(false)` or `Err(_)`.
    ///
    /// # Safety
    /// If `init` returns `Ok(true)`, it must have initialized `ptr` to a valid
    /// `T` suitable for subsequent reads and bitwise cloning.
    pub(crate) unsafe fn try_init(
        init: impl FnOnce(*mut T) -> Result<bool, CryptoError>,
    ) -> Result<Option<Self>, CryptoError> {
        Self::assert_layout();
        // SAFETY: `size_of::<T>() > 0` and `align_of::<T>() <= 8` are enforced
        // by `assert_layout()`.
        let raw = unsafe { bssl_sys::OPENSSL_malloc(size_of::<T>()) }.cast::<T>();
        let Some(ptr) = NonNull::new(raw) else {
            return Err(CryptoError::Internal);
        };
        // Constructed before `init` runs, so `Drop` cleans up on failure.
        let this = Self { ptr };
        match init(ptr.as_ptr()) {
            Ok(true) => Ok(Some(this)),
            Ok(false) => Ok(None),
            Err(e) => Err(e),
        }
    }

    #[inline]
    pub(crate) const fn as_ptr(&self) -> *const T {
        self.ptr.as_ptr()
    }
}

impl<T: Copy> Clone for BsslBox<T> {
    fn clone(&self) -> Self {
        Self::assert_layout();
        // SAFETY: `size_of::<T>() > 0` and `align_of::<T>() <= 8` are enforced
        // by `assert_layout()`.
        let raw = unsafe { bssl_sys::OPENSSL_malloc(size_of::<T>()) }.cast::<T>();
        let ptr = NonNull::new(raw).expect("OPENSSL_malloc failed in BsslBox::clone");
        // SAFETY: `self.ptr` and `ptr` are non-overlapping, properly aligned
        // allocations of size `size_of::<T>()`, and `self.ptr` was initialized
        // by `try_init`.
        unsafe {
            ptr::copy_nonoverlapping(self.ptr.as_ptr(), ptr.as_ptr(), 1);
        }
        Self { ptr }
    }
}

impl<T> Drop for BsslBox<T> {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `OPENSSL_malloc(size_of::<T>())`
        // and `T` does not require `Drop::drop` (`assert_layout()`).
        unsafe {
            bssl_sys::OPENSSL_cleanse(self.ptr.as_ptr().cast(), size_of::<T>());
            bssl_sys::OPENSSL_free(self.ptr.as_ptr().cast());
        }
    }
}
