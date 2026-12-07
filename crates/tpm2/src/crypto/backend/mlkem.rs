//! [`Mlkem`] and [`MlkemKey`].

use super::{PrivateKey, Random};
use crate::crypto::CryptoError;

/// Module-Lattice-Based Key-Encapsulation Mechanism (FIPS 203 ML-KEM), with one
/// associated type per parameter set.
///
/// Each associated type implements [`MlkemKey`] parameterized by its
/// encapsulation key size (`PUB_SIZE`) and ciphertext size (`CT_SIZE`) in
/// bytes.
///
/// See the [module documentation](super) for how to implement this trait.
pub trait Mlkem: Random {
    type Mlkem512: MlkemKey<800, 768, Self>;
    type Mlkem768: MlkemKey<1184, 1088, Self>;
    type Mlkem1024: MlkemKey<1568, 1568, Self>;
}

/// ML-KEM private key operations for a single FIPS 203 parameter set, with
/// encapsulation keys of `PUB_SIZE` bytes, ciphertexts of `CT_SIZE` bytes, and
/// 32-byte shared secrets, using RNG `R`.
///
/// Private key operations take `&self`, and public key operations take a
/// [`PublicKey`](PrivateKey::PublicKey).
///
/// [`PrivateKey`] encodings:
/// - Public: the `PUB_SIZE`-byte FIPS 203 encapsulation key, which must pass
///   the FIPS 203 modulus check (all coefficients `< q = 3329`).
/// - Private: the 64-byte FIPS 203 `(d || z)` seed (`TPM2B_PRIVATE_KEY_MLKEM`),
///   which must expand to `public`.
pub trait MlkemKey<const PUB_SIZE: usize, const CT_SIZE: usize, R: Random + ?Sized>:
    PrivateKey<PUB_SIZE, 64, R>
{
    /// Encapsulates a fresh 32-byte shared secret to `public` using randomness
    /// from `rng` (`TPM2_Encapsulate`), writing the ciphertext into `out_ct`
    /// and the 32-byte shared secret into `out_ss`.
    fn encapsulate(
        public: &Self::PublicKey,
        rng: &mut R::Rng,
        out_ct: &mut [u8; CT_SIZE],
        out_ss: &mut [u8; 32],
    ) -> Result<(), CryptoError>;

    /// Decapsulates `ct` using this key (`TPM2_Decapsulate`), writing the
    /// 32-byte shared secret (with FIPS 203 implicit rejection) into `out_ss`.
    fn decapsulate(&self, ct: &[u8; CT_SIZE], out_ss: &mut [u8; 32]) -> Result<(), CryptoError>;

    /// Expands the 64-byte FIPS 203 `(d || z)` seed into a key pair
    /// (`ML-KEM.KeyGen_internal(d, z)`, FIPS 203 Algorithm 16).
    ///
    /// This is a tpm-rs extension: the TPM derives the seeds of primary and
    /// derived keys itself (TPM 2.0 Part 1, "ML-KEM Key Representation and
    /// Generation"), so it needs the key of a given seed, without its public
    /// key ([`load`](PrivateKey::load)). Defaults to
    /// `Err(`[`CryptoError::Unsupported`]`)`.
    fn expand(seed: &[u8; 64]) -> Result<Self, CryptoError> {
        let _ = seed;
        Err(CryptoError::Unsupported)
    }

    /// Encapsulates a shared secret to `public` with the explicit 32-byte
    /// randomness `m` (`ML-KEM.Encaps_internal(ek, m)`, FIPS 203 Algorithm 17),
    /// writing the ciphertext into `out_ct` and the 32-byte shared secret into
    /// `out_ss`.
    ///
    /// This is a tpm-rs extension, for TPMs that draw `m` from their own DRBG
    /// (as the TCG reference implementation does) so that the results are
    /// reproducible. Defaults to `Err(`[`CryptoError::Unsupported`]`)`.
    fn encapsulate_internal(
        public: &Self::PublicKey,
        m: &[u8; 32],
        out_ct: &mut [u8; CT_SIZE],
        out_ss: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        let _ = (public, m, out_ct, out_ss);
        Err(CryptoError::Unsupported)
    }
}

impl<const PUB_SIZE: usize, const CT_SIZE: usize, R: Random + ?Sized> MlkemKey<PUB_SIZE, CT_SIZE, R> for ! {
    fn encapsulate(
        public: &Self::PublicKey,
        _: &mut R::Rng,
        _: &mut [u8; CT_SIZE],
        _: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        match *public {}
    }
    fn decapsulate(&self, _: &[u8; CT_SIZE], _: &mut [u8; 32]) -> Result<(), CryptoError> {
        match *self {}
    }
}
