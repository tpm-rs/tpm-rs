//! Cryptographic Dispatch Functions
//!
//! This module contains dispatch functions (and enums) used by TPM
//! implementations and clients to call into [`Crypto`] backends. These
//! functions select an algorithm at runtime (e.g. via
//! [`TpmiAlgHash`](crate::TpmiAlgHash)) and dispatch to the corresponding
//! algorithm's implementation.
//!
//! Users should generally use `C: Crypto` bounds for code that is generic
//! over cryptographic backends.
//!
//! ## One-shot functions
//!
//! Most use-cases can use the simple "one-shot" functions for:
//! - Hashing: [`hash`](hash::hash)
//! - HMACs: [`hmac`](hmac::hmac)
//! - KDFs: [`kdfa`], [`kdfa_xor`], [`kdfe`]
//! - Encryption and Decryption: [`SymmetricKey::crypt`]
//! - CMACs: [`SymmetricKey::cmac`]
//!
//! ## Stateful `enum`s and RNG
//!
//! When cryptographic context must persist across commands, this module also
//! provides stateful dispatch enums with methods that use/mutate the state:
//! - Hashing: [`HashContext`]
//! - HMACs: [`HmacContext`]
//! - Encryption and Decryption: [`SymmetricContext`]
//! - CMACs: [`CmacContext`]
//! - Random number generation: [`Rng`] (non-deterministic, created via
//!   [`Default::default`]) and [`Drbg`] (deterministic, created via
//!   [`Drbg::from_seed`])
//! - RSA: [`RsaPublicKey`] (`encrypt`, `verify`) and [`RsaPrivateKey`]
//!   (`decrypt`, `sign`)
//! - ECC: [`EccPublicKey`] (`verify`, `verify_message`) and [`EccPrivateKey`]
//!   (`ecdh`, `sign`, `sign_message`)
//! - ML-DSA: [`MldsaPublicKey`] (`verify`, `verify_message`) and
//!   [`MldsaPrivateKey`] (`sign_mu`, `sign_prehash`, `sign_message`)
//! - ML-KEM: [`MlkemPublicKey`] (`encapsulate`) and [`MlkemPrivateKey`]
//!   (`decapsulate`)
//!
//! For stack usage and code size guidance, see the
//! [backend optimization notes](backend#optimization-notes).

#[cfg(feature = "cmac")]
mod cmac;
mod ctr_drbg;
#[cfg(feature = "ecc")]
mod ecc;
mod hash;
mod hmac;
#[cfg(feature = "mldsa")]
mod mldsa;
#[cfg(feature = "mlkem")]
mod mlkem;
mod rng;
#[cfg(feature = "rsa")]
mod rsa;
#[cfg(feature = "rsa")]
mod rsa_encoding;
#[cfg(any(feature = "rsa", feature = "ecc", feature = "mldsa"))]
mod signing;
mod symmetric;

pub mod backend;
pub mod ecc_params;
#[cfg(feature = "cmac")]
pub use cmac::*;
#[cfg(feature = "ecc")]
pub use ecc::*;
#[cfg(feature = "mldsa")]
pub use mldsa::*;
#[cfg(feature = "mlkem")]
pub use mlkem::*;
#[cfg(feature = "rsa")]
pub use rsa::*;
#[cfg(feature = "rsa")]
pub use rsa_encoding::*;
#[cfg(any(feature = "rsa", feature = "ecc", feature = "mldsa"))]
pub use signing::*;
pub use {ctr_drbg::*, ecc_params::*, hash::*, hmac::*, rng::*, symmetric::*};

/// Common error type for all cryptographic operations.
///
/// We intentionally don't allow cryptography backends to provide rich error
/// information, as we can't do anything other than enter failure mode when we
/// receive [`CryptoError::Internal`].
///
/// `CryptoError` is not used to reject invalid caller input that a TPM should
/// report with a normal response code. Such checks return an [`Option`] or
/// [`bool`] instead (e.g. [`SymmetricKey::new`], an off-curve ECC point, invalid
/// RSA padding, or a failed signature verification).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// The requested algorithm, mode, scheme, exponent, or key size is
    /// unsupported.
    Unsupported,
    /// An internal error, which puts the TPM into failure mode.
    Internal,
}

impl CryptoError {
    /// Maps [`CryptoError::Unsupported`] to `unsupported` and
    /// [`CryptoError::Internal`] to [`TpmRc::FAILURE`](crate::errors::TpmRc::FAILURE).
    pub const fn map_unsupported(self, unsupported: crate::errors::TpmRc) -> crate::errors::TpmRc {
        match self {
            Self::Unsupported => unsupported,
            Self::Internal => crate::errors::TpmRc::FAILURE,
        }
    }
}

impl core::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unsupported => {
                write!(f, "unsupported cryptographic algorithm, mode, or key size")
            }
            Self::Internal => write!(f, "internal cryptographic error"),
        }
    }
}

impl core::error::Error for CryptoError {}

/// A complete cryptography backend.
///
/// Backends implement the [`backend`] family traits and then this trait.
/// Generic code should use a `C: Crypto` bound rather than naming the backend
/// traits directly.
pub trait Crypto:
    backend::Random
    + backend::Hash
    + backend::Hmac
    + backend::Cmac
    + backend::Symmetric
    + backend::Rsa
    + backend::Ecc
    + backend::Mldsa
    + backend::Mlkem
{
    /// Returns `a == b`, in time independent of the slice contents.
    fn ct_eq(a: &[u8], b: &[u8]) -> bool;

    /// Whether the TPM's algorithm self tests (TPM 2.0 Part 1, "Self-Test
    /// Modes") compare this backend's results with their known answers
    /// (default `true`).
    ///
    /// This is a tpm-rs extension. Only a test double whose algorithms are not
    /// the real ones (e.g. a fake hash) sets this to `false`: the self tests
    /// then still run and mark the algorithms as tested, but a result that
    /// differs from the known answer does not put the TPM into Failure mode.
    const KNOWN_ANSWER_TESTS: bool = true;
}

/// Returns whether the tagged digests `a` and `b` are equal (same hash
/// algorithm and same digest), comparing the digests in constant time with
/// [`Crypto::ct_eq`].
///
/// This is a tpm-rs extension.
pub fn digest_eq<C: Crypto>(a: crate::TpmtHa<'_>, b: crate::TpmtHa<'_>) -> bool {
    a.hash_alg() == b.hash_alg() && C::ct_eq(a.digest(), b.digest())
}

// Internal helpers

/// Left-pads a non-empty big-endian integer slice (`1 <= src.len() <= N`) with
/// `0x00` bytes into an `N`-byte array, returning `None` if `src` is empty or
/// longer than `N`.
#[cfg(feature = "ecc")]
// Unused if `ecc` is enabled without any Weierstrass curve.
#[allow(dead_code)]
pub(crate) fn left_pad_be<const N: usize>(src: &[u8]) -> Option<[u8; N]> {
    if src.is_empty() || src.len() > N {
        return None;
    }
    let mut out = [0u8; N];
    out[N - src.len()..].copy_from_slice(src);
    Some(out)
}

// Internal helper macros

/// Generates a `match` with one arm per enabled variant of an algorithm enum.
///
/// The first arm is a template: `$Alg` is replaced with each variant name. Its
/// pattern must be a path ending in `$Alg` (optionally followed by `(..)`), and
/// its body must be a `{ .. }` block. Arms after it (following a `,`) are
/// copied unchanged, e.g. for variants outside the algorithm family:
///
/// ```ignore
/// match_ecc_curve!(match self {
///     Self::$Alg(_) => { TpmEccCurve::$Alg },
///     Self::X25519(_) => TpmEccCurve::Curve25519,
/// })
/// ```
///
/// The scrutinee must be a single token tree, e.g. `self` or `(*self)`.
macro_rules! match_variants {
    (
        [$($(#[$m:meta])* $V:ident),* $(,)?]
        match $v:tt {
            $($p:ident ::)+ $d:tt $Alg:ident $(($($f:tt)*))? => $body:tt
            $(, $($extra:tt)*)?
        }
    ) => {{
        // `$d` is the caller's `$`, needed to declare the inner macro's metavariables.
        macro_rules! match_arms {
            ($d($d(#[$d m:meta])* $d $Alg:ident),*) => {
                match $v {
                    $d($d(#[$d m])* $($p ::)+ $d $Alg $(($($f)*))? => $body,)*
                    $($($extra)*)?
                }
            };
        }
        match_arms!($($(#[$m])* $V),*)
    }};
}

/// [`match_variants`] over the [`TpmiAlgHash`](crate::TpmiAlgHash) variants.
macro_rules! match_hash_alg {
    ($($t:tt)*) => {
        $crate::crypto::match_variants!([
            #[cfg(feature = "sha1")] Sha1,
            #[cfg(feature = "sha256")] Sha256,
            #[cfg(feature = "sha384")] Sha384,
            #[cfg(feature = "sha512")] Sha512,
            #[cfg(feature = "sm3_256")] Sm3_256,
            #[cfg(feature = "sha3_256")] Sha3_256,
            #[cfg(feature = "sha3_384")] Sha3_384,
            #[cfg(feature = "sha3_512")] Sha3_512,
        ] $($t)*)
    };
}

/// [`match_variants`] over the [`AlgSym`](crate::AlgSym) variants.
macro_rules! match_sym_alg {
    ($($t:tt)*) => {
        $crate::crypto::match_variants!([
            #[cfg(feature = "aes128")] Aes128,
            #[cfg(feature = "aes192")] Aes192,
            #[cfg(feature = "aes256")] Aes256,
            #[cfg(feature = "sm4_128")] Sm4_128,
            #[cfg(feature = "camellia128")] Camellia128,
            #[cfg(feature = "camellia192")] Camellia192,
            #[cfg(feature = "camellia256")] Camellia256,
        ] $($t)*)
    };
}

/// [`match_variants`] over the [`TpmiRsaKeyBits`](crate::TpmiRsaKeyBits)
/// variants.
#[cfg(feature = "rsa")]
macro_rules! match_rsa_bits {
    ($($t:tt)*) => {
        $crate::crypto::match_variants!([
            #[cfg(feature = "rsa1024")] Rsa1024,
            #[cfg(feature = "rsa2048")] Rsa2048,
            #[cfg(feature = "rsa3072")] Rsa3072,
            #[cfg(feature = "rsa4096")] Rsa4096,
        ] $($t)*)
    };
}
#[cfg(feature = "rsa")]
use match_rsa_bits;

/// [`match_variants`] over the Weierstrass [`TpmEccCurve`](crate::TpmEccCurve)
/// variants.
#[cfg(feature = "ecc")]
macro_rules! match_ecc_curve {
    ($($t:tt)*) => {
        $crate::crypto::match_variants!([
            #[cfg(feature = "nist_p192")] NistP192,
            #[cfg(feature = "nist_p224")] NistP224,
            #[cfg(feature = "nist_p256")] NistP256,
            #[cfg(feature = "nist_p384")] NistP384,
            #[cfg(feature = "nist_p521")] NistP521,
            #[cfg(feature = "bn_p256")] BNP256,
            #[cfg(feature = "bn_p638")] BNP638,
            #[cfg(feature = "sm2_p256")] SM2P256,
            #[cfg(feature = "bp_p256_r1")] BpP256R1,
            #[cfg(feature = "bp_p384_r1")] BpP384R1,
            #[cfg(feature = "bp_p512_r1")] BpP512R1,
        ] $($t)*)
    };
}
#[cfg(feature = "ecc")]
use match_ecc_curve;

/// [`match_variants`] over the [`TpmiMldsaParms`](crate::TpmiMldsaParms)
/// variants.
#[cfg(feature = "mldsa")]
macro_rules! match_mldsa_parms {
    ($($t:tt)*) => {
        $crate::crypto::match_variants!([
            #[cfg(feature = "mldsa_44")] Mldsa44,
            #[cfg(feature = "mldsa_65")] Mldsa65,
            #[cfg(feature = "mldsa_87")] Mldsa87,
        ] $($t)*)
    };
}
#[cfg(feature = "mldsa")]
use match_mldsa_parms;

/// [`match_variants`] over the [`TpmiMlkemParms`](crate::TpmiMlkemParms)
/// variants.
#[cfg(feature = "mlkem")]
macro_rules! match_mlkem_parms {
    ($($t:tt)*) => {
        $crate::crypto::match_variants!([
            #[cfg(feature = "mlkem_512")] Mlkem512,
            #[cfg(feature = "mlkem_768")] Mlkem768,
            #[cfg(feature = "mlkem_1024")] Mlkem1024,
        ] $($t)*)
    };
}
#[cfg(feature = "mlkem")]
use match_mlkem_parms;

use {match_hash_alg, match_sym_alg, match_variants};

#[cfg(test)]
mod tests;
