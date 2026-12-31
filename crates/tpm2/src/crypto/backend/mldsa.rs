//! [`Mldsa`] and [`MldsaKey`].

use super::{PrivateKey, Random};
use crate::{TpmiAlgHash, TpmtHa, crypto::CryptoError};

/// Module-Lattice-Based Digital Signature Algorithm (FIPS 204 ML-DSA), with one
/// associated type per parameter set.
///
/// Each associated type implements [`MldsaKey`] parameterized by its encoded
/// public key size (`PUB_SIZE`) and signature size (`SIG_SIZE`) in bytes.
///
/// See the [module documentation](super) for how to implement this trait.
pub trait Mldsa: Random {
    type Mldsa44: MldsaKey<1312, 2420, Self>;
    type Mldsa65: MldsaKey<1952, 3309, Self>;
    type Mldsa87: MldsaKey<2592, 4627, Self>;
}

/// ML-DSA private key operations for a single FIPS 204 parameter set, with
/// encoded public keys of `PUB_SIZE` bytes, 32-byte private seeds `ξ`, and
/// signatures of `SIG_SIZE` bytes, using RNG `R`.
///
/// Private key operations take `&self`, and public key operations take a
/// [`PublicKey`](PrivateKey::PublicKey).
///
/// Per TPM 2.0 Part 2 (`TPMU_SIGNATURE_CTX`) and Part 3 (`TPM2_SignDigest`,
/// `TPM2_VerifyDigestSignature`, `TPM2_SignSequenceStart`,
/// `TPM2_VerifySequenceStart`), pure `ML-DSA` and `HashML-DSA` accept a context
/// string `context` of `0..=255` bytes
/// ([`TpmtSignature::MAX_CTX_BYTES`](crate::TpmtSignature::MAX_CTX_BYTES);
/// checked by the dispatch code before calling the backend), while external-`µ`
/// signing and verification ([`sign_mu`](Self::sign_mu) /
/// [`verify_mu`](Self::verify_mu)) do not take a context string.
///
/// [`PrivateKey`] encodings:
/// - Public: the `PUB_SIZE`-byte FIPS 204 encoded public key.
/// - Private: the 32-byte FIPS 204 seed `ξ` (`TPM2B_PRIVATE_KEY_MLDSA`), which
///   must expand to `public`.
pub trait MldsaKey<const PUB_SIZE: usize, const SIG_SIZE: usize, R: Random + ?Sized>:
    PrivateKey<PUB_SIZE, 32, R>
{
    /// Whether external-`µ` signing and verification
    /// ([`sign_mu`](Self::sign_mu) / [`verify_mu`](Self::verify_mu)) are
    /// supported for this parameter set.
    ///
    /// Defaults to `true`. Backends that do not implement external-`µ` should
    /// override this to `false`.
    const EXT_MU_SUPPORTED: bool = true;

    /// Whether `alg` is a supported `HashML-DSA` prehash algorithm for
    /// [`sign_prehash`](Self::sign_prehash) and
    /// [`verify_prehash`](Self::verify_prehash).
    ///
    /// Defaults to `true` for all enabled hash algorithms. Backends that
    /// restrict `HashML-DSA` to a subset (such as FIPS 204 §5.4 approved
    /// hashes) should override this accordingly.
    fn prehash_supported(alg: TpmiAlgHash) -> bool {
        let _ = alg;
        true
    }

    /// Signs the concatenation of `msg` slices using pure `ML-DSA` (FIPS 204
    /// `ML-DSA.Sign` with context string `context`, `context.len() <= 255`),
    /// writing the signature into `out_sig`.
    fn sign_message(
        &self,
        rng: &mut R::Rng,
        context: &[u8],
        msg: &[&[u8]],
        out_sig: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError>;

    /// Verifies pure `ML-DSA` signature `sig` over the concatenation of `msg`
    /// slices under `public` (FIPS 204 `ML-DSA.Verify` with context string
    /// `context`, `context.len() <= 255`).
    fn verify_message(
        public: &Self::PublicKey,
        context: &[u8],
        msg: &[&[u8]],
        sig: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError>;

    /// Signs a 64-byte external message representative `µ` (`TPM2_Sign` /
    /// `TPM2_SignDigest` with `TPM_ALG_MLDSA`) using `ML-DSA.Sign_internal`
    /// directly on `µ`, writing the signature into `out_sig`.
    fn sign_mu(
        &self,
        rng: &mut R::Rng,
        mu: &[u8; 64],
        out_sig: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError>;

    /// Verifies an `ML-DSA` signature `sig` over a 64-byte external message
    /// representative `µ` (`TPM2_VerifySignature` / `TPM2_VerifyDigestSignature`
    /// with `TPM_ALG_MLDSA`) using `ML-DSA.Verify_internal` directly on `µ`.
    fn verify_mu(
        public: &Self::PublicKey,
        mu: &[u8; 64],
        sig: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError>;

    /// Signs prehashed `digest` using `HashML-DSA` (FIPS 204 `HashML-DSA.Sign`
    /// with context string `context`, `context.len() <= 255`, and the ASN.1 OID
    /// of `digest.hash_alg()`), writing the signature into `out_sig`.
    ///
    /// Returns `Err(`[`CryptoError::Unsupported`]`)` if `digest.hash_alg()` is
    /// not a supported `HashML-DSA` prehash algorithm.
    fn sign_prehash(
        &self,
        rng: &mut R::Rng,
        context: &[u8],
        digest: TpmtHa<'_>,
        out_sig: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError>;

    /// Verifies `HashML-DSA` signature `sig` over prehashed `digest` under
    /// `public` (FIPS 204 `HashML-DSA.Verify` with context string `context`,
    /// `context.len() <= 255`, and the ASN.1 OID of `digest.hash_alg()`).
    ///
    /// Returns `Err(`[`CryptoError::Unsupported`]`)` if `digest.hash_alg()` is
    /// not a supported `HashML-DSA` prehash algorithm.
    fn verify_prehash(
        public: &Self::PublicKey,
        context: &[u8],
        digest: TpmtHa<'_>,
        sig: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError>;

    /// Expands the 32-byte FIPS 204 seed `ξ` into a key pair
    /// (`ML-DSA.KeyGen_internal(ξ)`, FIPS 204 Algorithm 6).
    ///
    /// This is a tpm-rs extension: the TPM derives the seeds of primary and
    /// derived keys itself (TPM 2.0 Part 1, "ML-DSA Key Representation and
    /// Generation"), so it needs the key of a given seed, without its public
    /// key ([`load`](PrivateKey::load)). Defaults to
    /// `Err(`[`CryptoError::Unsupported`]`)`.
    fn expand(seed: &[u8; 32]) -> Result<Self, CryptoError> {
        let _ = seed;
        Err(CryptoError::Unsupported)
    }

    /// Signs a 64-byte message representative `µ` with the explicit 32-byte
    /// signing randomness `rnd` (`ML-DSA.Sign_internal` with `M' = µ`, FIPS
    /// 204 Algorithm 7, line 6 onwards), writing the signature into `out_sig`.
    ///
    /// This is a tpm-rs extension, for TPMs that compute `µ` for pure
    /// `ML-DSA`, `HashML-DSA` and external-`µ` signatures alike and draw `rnd`
    /// from their own DRBG (as the TCG reference implementation does), so that
    /// the results are reproducible. Defaults to
    /// `Err(`[`CryptoError::Unsupported`]`)`.
    fn sign_mu_internal(
        &self,
        rnd: &[u8; 32],
        mu: &[u8; 64],
        out_sig: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        let _ = (rnd, mu, out_sig);
        Err(CryptoError::Unsupported)
    }
}

impl<const PUB_SIZE: usize, const SIG_SIZE: usize, R: Random + ?Sized>
    MldsaKey<PUB_SIZE, SIG_SIZE, R> for !
{
    fn sign_message(
        &self,
        _: &mut R::Rng,
        _: &[u8],
        _: &[&[u8]],
        _: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        match *self {}
    }
    fn verify_message(
        public: &Self::PublicKey,
        _: &[u8],
        _: &[&[u8]],
        _: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError> {
        match *public {}
    }
    fn sign_mu(
        &self,
        _: &mut R::Rng,
        _: &[u8; 64],
        _: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        match *self {}
    }
    fn verify_mu(
        public: &Self::PublicKey,
        _: &[u8; 64],
        _: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError> {
        match *public {}
    }
    fn sign_prehash(
        &self,
        _: &mut R::Rng,
        _: &[u8],
        _: TpmtHa<'_>,
        _: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        match *self {}
    }
    fn verify_prehash(
        public: &Self::PublicKey,
        _: &[u8],
        _: TpmtHa<'_>,
        _: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError> {
        match *public {}
    }
}
