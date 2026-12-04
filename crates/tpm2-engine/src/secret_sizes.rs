//! Sizes of TPM-generated secrets that depend on the implementation profile.
//!
//! By default they follow the TCG reference implementation's profile: 64-byte Primary Seeds and
//! hierarchy proofs (`PRIMARY_SEED_SIZE`, `PROOF_SIZE`). With the `primary-seed-size-32` feature,
//! both are 32 bytes. Since these values are drawn from the DRBG, their sizes also determine every
//! later random value.

/// Size of the Primary Seeds (EPS, SPS, PPS) and of the null hierarchy's seed
/// (`PRIMARY_SEED_SIZE`).
#[cfg(not(feature = "primary-seed-size-32"))]
pub(crate) const PRIMARY_SEED_SIZE: usize = 64;

/// Size of the Primary Seeds (EPS, SPS, PPS) and of the null hierarchy's seed
/// (`PRIMARY_SEED_SIZE`).
#[cfg(feature = "primary-seed-size-32")]
pub(crate) const PRIMARY_SEED_SIZE: usize = 32;

/// Size of the hierarchy proofs (phProof, shProof, ehProof, nullProof) (`PROOF_SIZE`).
#[cfg(not(feature = "primary-seed-size-32"))]
pub(crate) const PROOF_SIZE: usize = 64;

/// Size of the hierarchy proofs (phProof, shProof, ehProof, nullProof) (`PROOF_SIZE`).
#[cfg(feature = "primary-seed-size-32")]
pub(crate) const PROOF_SIZE: usize = 32;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_sizes_follow_feature() {
        #[cfg(feature = "primary-seed-size-32")]
        {
            assert_eq!(PRIMARY_SEED_SIZE, 32);
            assert_eq!(PROOF_SIZE, 32);
        }
        #[cfg(not(feature = "primary-seed-size-32"))]
        {
            assert_eq!(PRIMARY_SEED_SIZE, 64);
            assert_eq!(PROOF_SIZE, 64);
        }
    }
}
