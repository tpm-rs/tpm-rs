//! [`Random`].

use crate::crypto::Rng;

/// Random number generation family trait for a cryptography backend.
///
/// Backends bind [`Self::Rng`] to their [`Rng`] type. See the
/// [module documentation](super) for how to implement this trait.
pub trait Random {
    /// The backend's stateful random number generator.
    type Rng: Rng;
}
