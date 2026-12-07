//! [`Random`].

use crate::crypto::{Drbg, Rng};

/// Random number generation family trait for a cryptography backend.
///
/// Backends bind [`Self::Rng`] to their non-deterministic [`Rng`] type and
/// [`Self::Drbg`] to their deterministic [`Drbg`] type. See the
/// [module documentation](super) for how to implement this trait.
pub trait Random {
    /// The backend's non-deterministic, entropy-seeded random number generator
    /// (the global TPM RNG).
    ///
    /// [`Default::default`] must leave the RNG in either:
    /// - a working entropy-backed state (e.g. delegating to a system RNG), or
    /// - a fail-closed state where [`Rng::fill_bytes`] and [`Rng::stir_bytes`]
    ///   return `Err(`[`CryptoError::Internal`](crate::crypto::CryptoError::Internal)`)`
    ///   until seeded via a backend-specific method (e.g. by the platform
    ///   during `TPM2_Startup`).
    type Rng: Rng + Default;

    /// The backend's deterministic random bit generator, used as a temporary
    /// for primary-key generation (`TPM2_CreatePrimary`).
    type Drbg: Drbg;
}
