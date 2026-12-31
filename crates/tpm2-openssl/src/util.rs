//! RAII helpers for owned OpenSSL FFI handles.

use core::ptr::NonNull;

use tpm2::crypto::CryptoError;

/// An OpenSSL object type with its destructor.
pub(crate) trait Free {
    /// Frees `ptr`, which must be a live owned allocation from the matching
    /// OpenSSL constructor.
    unsafe fn free(ptr: *mut Self);
}

macro_rules! impl_free {
    ($($ty:path => $free:path;)*) => {$(
        impl Free for $ty {
            unsafe fn free(ptr: *mut Self) {
                // SAFETY: Caller guarantees `ptr` is a live owned OpenSSL
                // allocation not freed elsewhere.
                unsafe { $free(ptr) }
            }
        }
    )*};
}

impl_free! {
    openssl_sys::EVP_MD_CTX => openssl_sys::EVP_MD_CTX_free;
    openssl_sys::EVP_PKEY_CTX => openssl_sys::EVP_PKEY_CTX_free;
    openssl_sys::EVP_SIGNATURE => openssl_sys::EVP_SIGNATURE_free;
    openssl_sys::OSSL_PARAM_BLD => openssl_sys::OSSL_PARAM_BLD_free;
    openssl_sys::OSSL_PARAM => openssl_sys::OSSL_PARAM_free;
}

/// An owned OpenSSL FFI handle freed automatically on drop.
pub(crate) struct Owned<T: Free>(NonNull<T>);

impl<T: Free> Owned<T> {
    /// Wraps a non-null OpenSSL handle, mapping NULL to `CryptoError::Internal`.
    pub(crate) fn new(ptr: *mut T) -> Result<Self, CryptoError> {
        Self::new_or(ptr, CryptoError::Internal)
    }

    /// Wraps a non-null OpenSSL handle, mapping NULL to `err`.
    pub(crate) fn new_or(ptr: *mut T, err: CryptoError) -> Result<Self, CryptoError> {
        NonNull::new(ptr).map(Self).ok_or(err)
    }

    #[inline]
    pub(crate) const fn as_ptr(&self) -> *mut T {
        self.0.as_ptr()
    }
}

impl<T: Free> Drop for Owned<T> {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned by the matching OpenSSL constructor
        // and this `Drop` runs at most once.
        unsafe { T::free(self.0.as_ptr()) }
    }
}
