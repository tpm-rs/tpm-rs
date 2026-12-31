//! Random number generation: BoringSSL's zero-sized system RNG (`RAND_bytes`),
//! and a deterministic AES-256-CTR DRBG (`CTR_DRBG_STATE`, NIST SP 800-90A).

use core::{mem::MaybeUninit, ptr};

use tpm2::crypto::{CryptoError, Drbg, Rng, backend::Random};

use crate::bssl_sys;
use crate::{
    BoringSsl,
    util::{ErrorGuard, Owned, Secret, check},
};

const ENTROPY_LEN: usize = bssl_sys::CTR_DRBG_ENTROPY_LEN as usize;
const MAX_GENERATE_LEN: usize = bssl_sys::CTR_DRBG_MAX_GENERATE_LENGTH as usize;

/// Returns `SHA-384(input)`, a `CTR_DRBG_ENTROPY_LEN`-byte entropy input.
fn sha384(input: &[u8]) -> Secret<[u8; ENTROPY_LEN]> {
    // BoringSSL's one-shot `SHA384` is `static inline`, so it isn't exported.
    let mut out = Secret([0u8; ENTROPY_LEN]);
    let mut ctx = MaybeUninit::<bssl_sys::SHA512_CTX>::uninit();
    unsafe {
        bssl_sys::SHA384_Init(ctx.as_mut_ptr());
        bssl_sys::SHA384_Update(ctx.as_mut_ptr(), input.as_ptr().cast(), input.len());
        bssl_sys::SHA384_Final(out.0.as_mut_ptr(), ctx.as_mut_ptr());
    }
    out
}

/// BoringSSL non-deterministic system RNG (`RAND_bytes`).
///
/// Zero-sized; [`Rng::stir_bytes`] is a no-op.
#[derive(Debug, Default)]
pub struct BoringSslRng;

impl Rng for BoringSslRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        unsafe { bssl_sys::RAND_bytes(out.as_mut_ptr(), out.len()) };
        Ok(())
    }

    fn stir_bytes(&mut self, _data: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
}

/// BoringSSL deterministic SP 800-90A AES-256 `CTR_DRBG` (`CTR_DRBG_STATE`),
/// instantiated from `SHA-384(seed)` and reseeded with `SHA-384(data)` by
/// [`Rng::stir_bytes`], for primary-key generation.
pub struct BoringSslDrbg(Owned<bssl_sys::CTR_DRBG_STATE>);

impl Rng for BoringSslDrbg {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        let _err = ErrorGuard::new();
        for chunk in out.chunks_mut(MAX_GENERATE_LEN) {
            check(unsafe {
                bssl_sys::CTR_DRBG_generate(
                    self.0.as_mut_ptr(),
                    chunk.as_mut_ptr(),
                    chunk.len(),
                    ptr::null(),
                    0,
                )
            })?;
        }
        Ok(())
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let _err = ErrorGuard::new();
        let entropy = sha384(data);
        check(unsafe {
            bssl_sys::CTR_DRBG_reseed(self.0.as_mut_ptr(), entropy.0.as_ptr(), ptr::null(), 0)
        })
    }
}

impl Drbg for BoringSslDrbg {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let _err = ErrorGuard::new();
        let entropy = sha384(seed);
        let drbg = unsafe { bssl_sys::CTR_DRBG_new(entropy.0.as_ptr(), ptr::null(), 0) };
        Ok(Self(Owned::new(drbg)?))
    }
}

impl Random for BoringSsl {
    type Rng = BoringSslRng;
    type Drbg = BoringSslDrbg;
}
