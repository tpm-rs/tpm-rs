//! SHA-1 and SHA-2 (`SHA-256`, `SHA-384`, `SHA-512`) hash implementations via
//! BoringSSL's `SHA*_Init`, `SHA*_Update`, and `SHA*_Final`.

use core::mem::{MaybeUninit, size_of};
use core::ptr;

use tpm2::crypto::{
    CryptoError,
    backend::{Hash, HashState},
};

use crate::BoringSsl;
use crate::bssl_sys;

#[derive(Clone)]
enum HashCtx {
    Sha1(bssl_sys::SHA_CTX),
    Sha256(bssl_sys::SHA256_CTX),
    Sha384(bssl_sys::SHA512_CTX),
    Sha512(bssl_sys::SHA512_CTX),
}

/// Streaming hash state backed by BoringSSL `SHA*` functions.
#[derive(Clone)]
pub struct BoringSslHashState<const DIGEST_SIZE: usize> {
    ctx: HashCtx,
}

impl<const DIGEST_SIZE: usize> Drop for BoringSslHashState<DIGEST_SIZE> {
    fn drop(&mut self) {
        unsafe {
            match &mut self.ctx {
                HashCtx::Sha1(ctx) => {
                    bssl_sys::OPENSSL_cleanse(
                        ptr::from_mut(ctx).cast(),
                        size_of::<bssl_sys::SHA_CTX>(),
                    );
                }
                HashCtx::Sha256(ctx) => {
                    bssl_sys::OPENSSL_cleanse(
                        ptr::from_mut(ctx).cast(),
                        size_of::<bssl_sys::SHA256_CTX>(),
                    );
                }
                HashCtx::Sha384(ctx) | HashCtx::Sha512(ctx) => {
                    bssl_sys::OPENSSL_cleanse(
                        ptr::from_mut(ctx).cast(),
                        size_of::<bssl_sys::SHA512_CTX>(),
                    );
                }
            }
        }
    }
}

macro_rules! impl_hash {
    ($size:literal, $variant:ident, $ctx:ident, $init:ident, $update:ident, $final:ident) => {
        impl HashState<$size> for BoringSslHashState<$size> {
            fn init() -> Result<Self, CryptoError> {
                let mut ctx = MaybeUninit::<bssl_sys::$ctx>::uninit();
                unsafe {
                    bssl_sys::$init(ctx.as_mut_ptr());
                    Ok(Self {
                        ctx: HashCtx::$variant(ctx.assume_init()),
                    })
                }
            }

            fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
                let HashCtx::$variant(ctx) = &mut self.ctx else {
                    return Err(CryptoError::Internal);
                };
                unsafe { bssl_sys::$update(ctx, data.as_ptr().cast(), data.len()) };
                Ok(())
            }

            fn finalize(&mut self, out: &mut [u8; $size]) -> Result<(), CryptoError> {
                let HashCtx::$variant(ctx) = &mut self.ctx else {
                    return Err(CryptoError::Internal);
                };
                unsafe {
                    bssl_sys::$final(out.as_mut_ptr(), ctx);
                }
                Ok(())
            }
        }
    };
}

impl_hash!(20, Sha1, SHA_CTX, SHA1_Init, SHA1_Update, SHA1_Final);
impl_hash!(
    32,
    Sha256,
    SHA256_CTX,
    SHA256_Init,
    SHA256_Update,
    SHA256_Final
);
impl_hash!(
    48,
    Sha384,
    SHA512_CTX,
    SHA384_Init,
    SHA384_Update,
    SHA384_Final
);
impl_hash!(
    64,
    Sha512,
    SHA512_CTX,
    SHA512_Init,
    SHA512_Update,
    SHA512_Final
);

impl Hash for BoringSsl {
    type Sha1 = BoringSslHashState<20>;
    type Sha256 = BoringSslHashState<32>;
    type Sha384 = BoringSslHashState<48>;
    type Sha512 = BoringSslHashState<64>;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::ManuallyDrop;

    #[test]
    fn boringssl_hash_state_cleanses_ctx_on_drop() {
        let mut state = ManuallyDrop::new(BoringSslHashState::<32>::init().unwrap());
        state
            .update(b"sensitive-key-material-in-hash-buffer")
            .unwrap();
        let state_ptr: *mut BoringSslHashState<32> = &raw mut *state;
        let ctx_len = size_of::<bssl_sys::SHA256_CTX>();

        // SAFETY: `state` is owned on the stack; all accesses derive from
        // `state_ptr`, which remains valid storage across `drop_in_place`.
        unsafe {
            let offset = {
                let HashCtx::Sha256(ctx) = &mut (*state_ptr).ctx else {
                    unreachable!();
                };
                ptr::from_mut(ctx)
                    .cast::<u8>()
                    .offset_from(state_ptr.cast::<u8>()) as usize
            };
            let ctx_bytes = state_ptr.cast::<u8>().add(offset);
            let mut non_zero = false;
            for i in 0..ctx_len {
                if ptr::read_volatile(ctx_bytes.add(i)) != 0 {
                    non_zero = true;
                    break;
                }
            }
            assert!(non_zero, "expected non-zero SHA256_CTX before drop");

            ptr::drop_in_place(state_ptr);

            for i in 0..ctx_len {
                assert_eq!(
                    ptr::read_volatile(ctx_bytes.add(i)),
                    0,
                    "SHA256_CTX byte {i} was not cleansed on drop"
                );
            }
        }
    }
}
