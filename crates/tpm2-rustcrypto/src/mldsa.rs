//! ML-DSA (FIPS 204) keys, generic over the `ml-dsa` parameter set.

use ml_dsa::{EncodedVerifyingKey, MlDsaParams, Signature, SigningKey, VerifyingKey};
use rand_core::{TryCryptoRng, TryRng};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

use tpm2::crypto::{
    CryptoError, Rng,
    backend::{MldsaKey, PrivateKey, Random},
};
use tpm2::{Alg, TpmiAlgHash, TpmtHa};

use crate::RustCrypto;

/// `TryCryptoRng` adapter that records whether the underlying RNG returned an
/// error, allowing [`MldsaKeyPair::sign_mu_inner`] to distinguish an RNG
/// failure (`CryptoError::Internal`) from ML-DSA rejection-sampling exhaustion
/// (`CryptoError::NoResult`).
struct RecordingRng<'a, R: TryRng> {
    inner: &'a mut R,
    failed: bool,
}

impl<R: TryRng> TryRng for RecordingRng<'_, R> {
    type Error = R::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.inner.try_next_u32().inspect_err(|_| {
            self.failed = true;
        })
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.inner.try_next_u64().inspect_err(|_| {
            self.failed = true;
        })
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.inner.try_fill_bytes(dst).inspect_err(|_| {
            self.failed = true;
        })
    }
}

impl<R: TryCryptoRng> TryCryptoRng for RecordingRng<'_, R> {}

/// Returns the ASN.1 DER `OBJECT IDENTIFIER` TLV for a FIPS 204 §5.4 approved
/// `HashML-DSA` pre-hash algorithm (`SHA-256/384/512`, `SHA3-256/384/512`), or
/// `Err(CryptoError::Unsupported)` for disallowed hashes (`SHA-1`, `SM3-256`).
fn der_oid_for_hash(alg: TpmiAlgHash) -> Result<&'static [u8], CryptoError> {
    match Alg::from(alg) {
        Alg::SHA256 => Ok(&[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        ]),
        Alg::SHA384 => Ok(&[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
        ]),
        Alg::SHA512 => Ok(&[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
        ]),
        Alg::SHA3_256 => Ok(&[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08,
        ]),
        Alg::SHA3_384 => Ok(&[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09,
        ]),
        Alg::SHA3_512 => Ok(&[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0a,
        ]),
        _ => Err(CryptoError::Unsupported),
    }
}

/// Minimum FIPS 204 §5.4 pre-hash digest size (in bytes) for an ML-DSA
/// parameter set identified by its encoded public key size.
const fn min_prehash_bytes(pub_size: usize) -> usize {
    match pub_size {
        1312 => 32, // ML-DSA-44 (Category 2)
        1952 => 48, // ML-DSA-65 (Category 3)
        2592 => 64, // ML-DSA-87 (Category 5)
        _ => usize::MAX,
    }
}

fn compute_mu(
    public: &[u8],
    domain: u8,
    context: &[u8],
    parts: &[&[u8]],
) -> Result<[u8; 64], CryptoError> {
    let ctx_len = u8::try_from(context.len()).map_err(|_| CryptoError::Internal)?;
    let mut tr = [0u8; 64];
    let mut h_tr = Shake256::default();
    h_tr.update(public);
    h_tr.finalize_xof().read(&mut tr);

    let mut h_mu = Shake256::default();
    h_mu.update(&tr);
    h_mu.update(&[domain, ctx_len]);
    h_mu.update(context);
    for part in parts {
        h_mu.update(part);
    }
    let mut mu = [0u8; 64];
    h_mu.finalize_xof().read(&mut mu);
    Ok(mu)
}

/// ML-DSA private key, storing only the 32-byte seed and the encoded public
/// key. The expanded keys are recomputed (on the stack) for each operation.
pub struct MldsaKeyPair<P: MlDsaParams> {
    seed: [u8; 32],
    public: EncodedVerifyingKey<P>,
}

impl<P: MlDsaParams> MldsaKeyPair<P> {
    #[inline(never)]
    fn derive_public(seed: &[u8; 32]) -> EncodedVerifyingKey<P> {
        let sk = SigningKey::<P>::from_seed(seed.into());
        sk.expanded_key().verifying_key().encode()
    }

    #[inline(never)]
    fn sign_mu_inner(
        rng: &mut <RustCrypto as Random>::Rng,
        seed: &[u8; 32],
        mu: &[u8; 64],
        out_sig: &mut [u8],
    ) -> Result<(), CryptoError> {
        let sk = SigningKey::<P>::from_seed(seed.into());
        let mut rec = RecordingRng {
            inner: &mut rng.0,
            failed: false,
        };
        let sig = sk
            .expanded_key()
            .sign_mu_randomized(mu.into(), &mut rec)
            .map_err(|_| {
                if rec.failed {
                    CryptoError::Internal
                } else {
                    CryptoError::NoResult
                }
            })?;
        out_sig.copy_from_slice(&sig.encode());
        Ok(())
    }

    #[inline(never)]
    fn verify_mu_inner(public: &EncodedVerifyingKey<P>, mu: &[u8; 64], sig: &[u8]) -> bool {
        let Some(sig) = sig.try_into().ok().and_then(Signature::<P>::decode) else {
            return false;
        };
        VerifyingKey::<P>::decode(public).verify_mu(mu.into(), &sig)
    }
}

impl<P, const PUB_SIZE: usize> PrivateKey<PUB_SIZE, 32, RustCrypto> for MldsaKeyPair<P>
where
    P: MlDsaParams,
    P::VerifyingKeySize: ml_dsa::common::array::ArraySize<ArrayType<u8> = [u8; PUB_SIZE]>,
{
    type PublicKey = EncodedVerifyingKey<P>;

    fn generate(rng: &mut <RustCrypto as Random>::Rng, _: ()) -> Result<Self, CryptoError> {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed)?;
        let public = Self::derive_public(&seed);
        Ok(Self { seed, public })
    }

    fn generate_deterministic(
        drbg: &mut <RustCrypto as Random>::Drbg,
        _: (),
    ) -> Result<Self, CryptoError> {
        let mut seed = [0u8; 32];
        drbg.fill_bytes(&mut seed)?;
        let public = Self::derive_public(&seed);
        Ok(Self { seed, public })
    }

    fn load_public(_: (), public: &[u8; PUB_SIZE]) -> Result<Option<Self::PublicKey>, CryptoError> {
        Ok(Some((*public).into()))
    }

    fn store_public(public: &Self::PublicKey, out: &mut [u8; PUB_SIZE]) -> Result<(), CryptoError> {
        out.copy_from_slice(public);
        Ok(())
    }

    fn load(public: Self::PublicKey, seed: &[u8; 32]) -> Result<Option<Self>, CryptoError> {
        if Self::derive_public(seed) != public {
            return Ok(None);
        }
        Ok(Some(Self {
            seed: *seed,
            public,
        }))
    }

    fn store(&self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        out.copy_from_slice(&self.seed);
        Ok(())
    }

    fn as_public(&self) -> &Self::PublicKey {
        &self.public
    }
}

impl<P, const PUB_SIZE: usize, const SIG_SIZE: usize> MldsaKey<PUB_SIZE, SIG_SIZE, RustCrypto>
    for MldsaKeyPair<P>
where
    P: MlDsaParams,
    P::VerifyingKeySize: ml_dsa::common::array::ArraySize<ArrayType<u8> = [u8; PUB_SIZE]>,
    P::SignatureSize: ml_dsa::common::array::ArraySize<ArrayType<u8> = [u8; SIG_SIZE]>,
{
    fn prehash_supported(alg: TpmiAlgHash) -> bool {
        der_oid_for_hash(alg).is_ok() && alg.digest_size() >= min_prehash_bytes(PUB_SIZE)
    }

    fn sign_message(
        &self,
        rng: &mut <RustCrypto as Random>::Rng,
        context: &[u8],
        msg: &[&[u8]],
        out_sig: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        let mu = compute_mu(&self.public, 0x00, context, msg)?;
        self.sign_mu(rng, &mu, out_sig)
    }

    fn verify_message(
        public: &Self::PublicKey,
        context: &[u8],
        msg: &[&[u8]],
        sig: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError> {
        let mu = compute_mu(public, 0x00, context, msg)?;
        Self::verify_mu(public, &mu, sig)
    }

    fn sign_mu(
        &self,
        rng: &mut <RustCrypto as Random>::Rng,
        mu: &[u8; 64],
        out_sig: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        Self::sign_mu_inner(rng, &self.seed, mu, out_sig)
    }

    fn verify_mu(
        public: &Self::PublicKey,
        mu: &[u8; 64],
        sig: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError> {
        Ok(Self::verify_mu_inner(public, mu, sig))
    }

    fn sign_prehash(
        &self,
        rng: &mut <RustCrypto as Random>::Rng,
        context: &[u8],
        digest: TpmtHa<'_>,
        out_sig: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        if digest.digest().len() < min_prehash_bytes(PUB_SIZE) {
            return Err(CryptoError::Unsupported);
        }
        let der_oid = der_oid_for_hash(digest.hash_alg())?;
        let mu = compute_mu(&self.public, 0x01, context, &[der_oid, digest.digest()])?;
        self.sign_mu(rng, &mu, out_sig)
    }

    fn verify_prehash(
        public: &Self::PublicKey,
        context: &[u8],
        digest: TpmtHa<'_>,
        sig: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError> {
        if digest.digest().len() < min_prehash_bytes(PUB_SIZE) {
            return Err(CryptoError::Unsupported);
        }
        let der_oid = der_oid_for_hash(digest.hash_alg())?;
        let mu = compute_mu(public, 0x01, context, &[der_oid, digest.digest()])?;
        Self::verify_mu(public, &mu, sig)
    }
}
