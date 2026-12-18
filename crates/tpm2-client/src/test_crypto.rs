//! A deterministic cryptography backend for known-answer tests.
//!
//! [`TestCrypto`] is [`RustCrypto`], except that:
//!
//! - Its [`Rng`] ([`TestRng`]) is deterministic: the `n`th
//!   [`Rng::fill_bytes`] call on a thread (starting at 1), across all
//!   [`TestRng`] instances, fills its output with the byte `0xA0 + n`, so the
//!   first `nonceCaller` a session generates is all `0xA1`, the second all
//!   `0xA2`, and so on. As each test runs on its own thread, this is
//!   reproducible. It can also be made to fail (see [`TestCrypto::fail_rng`]).
//! - Only hashes and HMACs are implemented, as sessions use nothing else.

extern crate std;

use core::cell::Cell;
use tpm2::crypto::backend::{Cmac, Ecc, Hash, Hmac, Mldsa, Mlkem, Random, Rsa, Symmetric};
use tpm2::crypto::{Crypto, CryptoError, Rng};
use tpm2_rustcrypto::RustCrypto;

std::thread_local! {
    static RAND_CALLS: Cell<u8> = const { Cell::new(0) };
    static FAIL_RNG: Cell<bool> = const { Cell::new(false) };
}

pub(crate) struct TestCrypto;

impl TestCrypto {
    /// Makes [`TestRng::fill_bytes`] fail with [`CryptoError::Internal`] (or
    /// succeed again) on this thread.
    pub(crate) fn fail_rng(fail: bool) {
        FAIL_RNG.set(fail);
    }

    /// Returns the `n`th nonce (of `LEN` bytes) that [`TestRng::fill_bytes`]
    /// generates on a thread.
    pub(crate) const fn nonce<const LEN: usize>(n: u8) -> [u8; LEN] {
        [0xA0 + n; LEN]
    }
}

/// Decodes a hex string (e.g. a known-answer value), at compile time.
pub(crate) const fn hex<const N: usize>(s: &str) -> [u8; N] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("invalid hex digit"),
        }
    }
    let s = s.as_bytes();
    assert!(s.len() == 2 * N, "wrong hex length");
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = (nibble(s[2 * i]) << 4) | nibble(s[2 * i + 1]);
        i += 1;
    }
    out
}

/// [`TestCrypto`]'s deterministic [`Rng`]; see the [module docs](self).
///
/// Stateless: the call counter is per thread, not per instance, so the
/// sequence continues across the fresh instances that callers create via
/// [`Default`].
#[derive(Default)]
pub(crate) struct TestRng;

impl Rng for TestRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        if FAIL_RNG.get() {
            return Err(CryptoError::Internal);
        }
        let n = RAND_CALLS.get() + 1;
        RAND_CALLS.set(n);
        out.fill(0xA0 + n);
        Ok(())
    }

    fn stir_bytes(&mut self, _data: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
}

impl Random for TestCrypto {
    type Rng = TestRng;
    type Drbg = <RustCrypto as Random>::Drbg;
}

impl Hash for TestCrypto {
    type Sha1 = <RustCrypto as Hash>::Sha1;
    type Sha256 = <RustCrypto as Hash>::Sha256;
    type Sha384 = <RustCrypto as Hash>::Sha384;
    type Sha512 = <RustCrypto as Hash>::Sha512;
    type Sm3_256 = <RustCrypto as Hash>::Sm3_256;
    type Sha3_256 = <RustCrypto as Hash>::Sha3_256;
    type Sha3_384 = <RustCrypto as Hash>::Sha3_384;
    type Sha3_512 = <RustCrypto as Hash>::Sha3_512;
}

impl Hmac for TestCrypto {
    type Sha1 = <RustCrypto as Hmac>::Sha1;
    type Sha256 = <RustCrypto as Hmac>::Sha256;
    type Sha384 = <RustCrypto as Hmac>::Sha384;
    type Sha512 = <RustCrypto as Hmac>::Sha512;
    type Sm3_256 = <RustCrypto as Hmac>::Sm3_256;
    type Sha3_256 = <RustCrypto as Hmac>::Sha3_256;
    type Sha3_384 = <RustCrypto as Hmac>::Sha3_384;
    type Sha3_512 = <RustCrypto as Hmac>::Sha3_512;
}

impl Cmac for TestCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}

impl Symmetric for TestCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}

impl Rsa for TestCrypto {
    type Rsa1024 = !;
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}

impl Ecc for TestCrypto {
    type NistP192 = !;
    type NistP224 = !;
    type NistP256 = !;
    type NistP384 = !;
    type NistP521 = !;
    type BNP256 = !;
    type BNP638 = !;
    type SM2P256 = !;
    type BpP256R1 = !;
    type BpP384R1 = !;
    type BpP512R1 = !;
    type Ed25519 = !;
    type Ed448 = !;
    type X25519 = !;
    type X448 = !;
}

impl Mldsa for TestCrypto {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}

impl Mlkem for TestCrypto {
    type Mlkem512 = !;
    type Mlkem768 = !;
    type Mlkem1024 = !;
}

impl Crypto for TestCrypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        // Not constant time, which is fine for tests.
        a == b
    }
}
