//! Weierstrass curve keys (`ECDH` and `ECDSA`), generic over the curve.

use core::ops::Mul;

use ecdsa::{EcdsaCurve, Signature, hazmat};
use elliptic_curve::{
    CurveArithmetic, FieldBytes, FieldBytesSize, Generate, NonZeroScalar, PublicKey, SecretKey,
    array::{ArraySize, typenum::U2},
    group::Curve as _,
    sec1::{FromSec1Point, ModulusSize, Sec1Point, ToSec1Point},
};
use tpm2::crypto::{
    CryptoError,
    backend::{EccCurve, PrivateKey, Random},
};
use zeroize::Zeroizing;

use crate::RustCrypto;

/// Weierstrass curve private key, storing both the private scalar and the
/// public point.
pub struct EccKeyPair<C: CurveArithmetic> {
    private: SecretKey<C>,
    public: PublicKey<C>,
}

/// Selects a curve's `ECDSA` implementation: SM2 has none, and
/// `ecdsa::EcdsaCurve` (which SM2 doesn't implement) can't be used to exclude
/// it from a generic impl.
pub trait Ecdsa: CurveArithmetic {
    /// [`EcdsaSupported`] or [`EcdsaUnsupported`].
    type Impl: EcdsaImpl<Self>;
}

/// `ECDSA` signing (with the nonce `k`) and verification of a digest `z`.
pub trait EcdsaImpl<C: CurveArithmetic> {
    /// Whether `ECDSA` is supported by this implementation.
    const SUPPORTED: bool;

    /// Returns the signature `(r, s)`.
    fn sign(
        d: &NonZeroScalar<C>,
        k: &NonZeroScalar<C>,
        z: &[u8],
    ) -> Result<(FieldBytes<C>, FieldBytes<C>), CryptoError>;

    /// Returns whether `(r, s)` is a valid signature.
    fn verify(
        q: &PublicKey<C>,
        z: &[u8],
        r: FieldBytes<C>,
        s: FieldBytes<C>,
    ) -> Result<bool, CryptoError>;
}

/// `ECDSA` via `ecdsa::hazmat`.
pub struct EcdsaSupported;

impl<C: EcdsaCurve + CurveArithmetic> EcdsaImpl<C> for EcdsaSupported {
    const SUPPORTED: bool = true;

    fn sign(
        d: &NonZeroScalar<C>,
        k: &NonZeroScalar<C>,
        z: &[u8],
    ) -> Result<(FieldBytes<C>, FieldBytes<C>), CryptoError> {
        let (sig, _) = hazmat::sign_prehashed::<C>(d, k, z).map_err(|_| CryptoError::Internal)?;
        Ok(sig.split_bytes())
    }

    fn verify(
        q: &PublicKey<C>,
        z: &[u8],
        r: FieldBytes<C>,
        s: FieldBytes<C>,
    ) -> Result<bool, CryptoError> {
        Ok(Signature::<C>::from_scalars(r, s)
            .is_ok_and(|sig| hazmat::verify_prehashed(&q.to_projective(), z, &sig).is_ok()))
    }
}

/// No `ECDSA`: returns [`CryptoError::Unsupported`].
pub struct EcdsaUnsupported;

impl<C: CurveArithmetic> EcdsaImpl<C> for EcdsaUnsupported {
    const SUPPORTED: bool = false;

    fn sign(
        _: &NonZeroScalar<C>,
        _: &NonZeroScalar<C>,
        _: &[u8],
    ) -> Result<(FieldBytes<C>, FieldBytes<C>), CryptoError> {
        Err(CryptoError::Unsupported)
    }

    fn verify(
        _: &PublicKey<C>,
        _: &[u8],
        _: FieldBytes<C>,
        _: FieldBytes<C>,
    ) -> Result<bool, CryptoError> {
        Err(CryptoError::Unsupported)
    }
}

impl Ecdsa for p192::NistP192 {
    type Impl = EcdsaSupported;
}
impl Ecdsa for p224::NistP224 {
    type Impl = EcdsaSupported;
}
impl Ecdsa for p256::NistP256 {
    type Impl = EcdsaSupported;
}
impl Ecdsa for p384::NistP384 {
    type Impl = EcdsaSupported;
}
impl Ecdsa for p521::NistP521 {
    type Impl = EcdsaSupported;
}
impl Ecdsa for sm2::Sm2 {
    type Impl = EcdsaUnsupported;
}

/// Writes the affine coordinates of `point` to `out_x` and `out_y`.
fn write_point<C>(
    point: &PublicKey<C>,
    out_x: &mut [u8],
    out_y: &mut [u8],
) -> Result<(), CryptoError>
where
    C: CurveArithmetic,
    C::AffinePoint: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    let pt = Zeroizing::new(point.to_sec1_point(false));
    let (Some(x), Some(y)) = (pt.x(), pt.y()) else {
        return Err(CryptoError::Internal);
    };
    out_x.copy_from_slice(x);
    out_y.copy_from_slice(y);
    Ok(())
}

impl<C, const SIZE: usize, const POINT_SIZE: usize> PrivateKey<POINT_SIZE, SIZE, RustCrypto>
    for EccKeyPair<C>
where
    C: CurveArithmetic,
    C::AffinePoint: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize
        + ArraySize<ArrayType<u8> = [u8; SIZE]>
        + Mul<U2, Output: ArraySize<ArrayType<u8> = [u8; POINT_SIZE]>>,
{
    type PublicKey = PublicKey<C>;

    fn generate(rng: &mut <RustCrypto as Random>::Rng, _: ()) -> Result<Self, CryptoError> {
        Self::generate_from_try_rng(&mut rng.0)
    }

    fn generate_deterministic(
        drbg: &mut <RustCrypto as Random>::Drbg,
        _: (),
    ) -> Result<Self, CryptoError> {
        Self::generate_from_try_rng(&mut drbg.0)
    }

    fn load_public(
        _: (),
        public: &[u8; POINT_SIZE],
    ) -> Result<Option<Self::PublicKey>, CryptoError> {
        let (x, y) = public.split_at(SIZE);
        let (x, y) = (x.try_into(), y.try_into());
        let (Ok(x), Ok(y)) = (x, y) else {
            return Err(CryptoError::Internal);
        };
        let pt = Sec1Point::<C>::from_affine_coordinates(&x, &y, false);
        Ok(PublicKey::<C>::from_sec1_point(&pt).into_option())
    }

    fn store_public(
        public: &Self::PublicKey,
        out: &mut [u8; POINT_SIZE],
    ) -> Result<(), CryptoError> {
        let (out_x, out_y) = out.split_at_mut(SIZE);
        write_point(public, out_x, out_y)
    }

    fn load(public: Self::PublicKey, scalar: &[u8; SIZE]) -> Result<Option<Self>, CryptoError> {
        let Ok(private) = SecretKey::<C>::from_slice(scalar) else {
            return Ok(None);
        };
        // Both points are public.
        if private.public_key() != public {
            return Ok(None);
        }
        Ok(Some(EccKeyPair { private, public }))
    }

    fn store(&self, out: &mut [u8; SIZE]) -> Result<(), CryptoError> {
        let bytes = Zeroizing::new(self.private.to_bytes());
        out.copy_from_slice(bytes.as_slice());
        Ok(())
    }

    fn as_public(&self) -> &Self::PublicKey {
        &self.public
    }
}

impl<C: CurveArithmetic> EccKeyPair<C> {
    /// Generates a keypair whose private scalar is guaranteed non-zero
    /// (`1 <= d < n`, TPM 2.0 Part 1 / FIPS 186-5).
    ///
    /// `SecretKey::try_generate_from_rng` delegates to `ScalarValue` which can
    /// sample zero; drawing a [`NonZeroScalar`] directly rejects zero.
    fn generate_from_try_rng<R: rand_core::TryCryptoRng + ?Sized>(
        rng: &mut R,
    ) -> Result<Self, CryptoError> {
        let scalar = Zeroizing::new(
            NonZeroScalar::<C>::try_generate_from_rng(rng).map_err(|_| CryptoError::Internal)?,
        );
        let private = SecretKey::from(&*scalar);
        let public = private.public_key();
        Ok(EccKeyPair { private, public })
    }
}

/// Maximum nonce draws for ECDSA signing before reporting failure if `r == 0`
/// or `s == 0` repeats (FIPS 186-5 §6.4.1 / TPM 2.0 Part 1 §C.2.1).
const MAX_ECDSA_SIGN_ATTEMPTS: usize = 64;

impl<C, const SIZE: usize, const POINT_SIZE: usize> EccCurve<SIZE, POINT_SIZE, RustCrypto>
    for EccKeyPair<C>
where
    C: Ecdsa,
    C::AffinePoint: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize
        + ArraySize<ArrayType<u8> = [u8; SIZE]>
        + Mul<U2, Output: ArraySize<ArrayType<u8> = [u8; POINT_SIZE]>>,
{
    const ECDSA_SUPPORTED: bool = C::Impl::SUPPORTED;

    fn ecdh(
        &self,
        peer_public: &Self::PublicKey,
        out_x: &mut [u8; SIZE],
        out_y: &mut [u8; SIZE],
    ) -> Result<Option<()>, CryptoError> {
        let d = Zeroizing::new(self.private.to_nonzero_scalar());
        let shared = peer_public.to_projective() * **d;
        // Fails for the point at infinity.
        let Ok(shared) = PublicKey::<C>::from_affine(shared.to_affine()) else {
            return Ok(None);
        };
        write_point(&shared, out_x, out_y).map(Some)
    }

    fn sign(
        &self,
        rng: &mut <RustCrypto as Random>::Rng,
        digest: &[u8],
        out_r: &mut [u8; SIZE],
        out_s: &mut [u8; SIZE],
    ) -> Result<(), CryptoError> {
        self.sign_with_try_rng(&mut rng.0, digest, out_r, out_s)
    }

    fn verify(
        public: &Self::PublicKey,
        digest: &[u8],
        sig_r: &[u8; SIZE],
        sig_s: &[u8; SIZE],
    ) -> Result<bool, CryptoError> {
        C::Impl::verify(public, digest, (*sig_r).into(), (*sig_s).into())
    }
}

impl<C: Ecdsa> EccKeyPair<C> {
    fn sign_with_try_rng<R: rand_core::TryCryptoRng + ?Sized, const SIZE: usize>(
        &self,
        rng: &mut R,
        digest: &[u8],
        out_r: &mut [u8; SIZE],
        out_s: &mut [u8; SIZE],
    ) -> Result<(), CryptoError>
    where
        FieldBytesSize<C>: ArraySize<ArrayType<u8> = [u8; SIZE]>,
    {
        if !C::Impl::SUPPORTED {
            return Err(CryptoError::Unsupported);
        }
        let d = Zeroizing::new(self.private.to_nonzero_scalar());
        for _ in 0..MAX_ECDSA_SIGN_ATTEMPTS {
            let k = Zeroizing::new(
                NonZeroScalar::<C>::try_generate_from_rng(rng)
                    .map_err(|_| CryptoError::Internal)?,
            );
            match C::Impl::sign(&d, &k, digest) {
                Ok((r, s)) => {
                    out_r.copy_from_slice(&r);
                    out_s.copy_from_slice(&s);
                    return Ok(());
                }
                Err(CryptoError::Unsupported) => return Err(CryptoError::Unsupported),
                // `hazmat::sign_prehashed` returns `Err` when `r == 0` or `s == 0`;
                // draw a fresh nonce per FIPS 186-5 §6.4.1 / TPM 2.0 Part 1 §C.2.1.
                Err(_) => continue,
            }
        }
        Err(CryptoError::Internal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::convert::Infallible;
    use rand_core::{TryCryptoRng, TryRng};

    /// Scripted `TryCryptoRng` returning fixed chunks in sequence.
    struct ScriptedRng<'a> {
        chunks: &'a [&'a [u8]],
        idx: usize,
    }

    impl TryRng for ScriptedRng<'_> {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut b = [0u8; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut b = [0u8; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            let chunk = self.chunks[self.idx];
            self.idx += 1;
            dst.copy_from_slice(&chunk[..dst.len()]);
            Ok(())
        }
    }

    impl TryCryptoRng for ScriptedRng<'_> {}

    #[test]
    fn keygen_rejects_zero_scalar_and_accepts_next_nonzero() {
        let zero = [0u8; 32];
        let mut seven = [0u8; 32];
        seven[31] = 7;
        let mut rng = ScriptedRng {
            chunks: &[&zero, &seven],
            idx: 0,
        };
        let kp = EccKeyPair::<p256::NistP256>::generate_from_try_rng(&mut rng).unwrap();
        let mut stored = [0u8; 32];
        kp.store(&mut stored).unwrap();
        assert_eq!(stored, seven);
        assert_eq!(rng.idx, 2);
    }

    #[test]
    fn ecdsa_sign_retries_when_first_nonce_yields_zero_s() {
        use elliptic_curve::ops::Reduce;

        // Pick private key `d = 2` and first nonce `k = 1`, so `R = [1]G = G`
        // and `r = G.x mod n`. Choose `z = -(r * d) mod n` so `s = k^-1 (z + r*d) = 0`.
        let mut d_bytes = [0u8; 32];
        d_bytes[31] = 2;
        let mut k1_bytes = [0u8; 32];
        k1_bytes[31] = 1;
        let mut k2_bytes = [0u8; 32];
        k2_bytes[31] = 3;

        let d_sk = SecretKey::<p256::NistP256>::from_slice(&d_bytes).unwrap();
        let public = d_sk.public_key();
        let kp = EccKeyPair {
            private: d_sk,
            public,
        };
        let k1_sk = SecretKey::<p256::NistP256>::from_slice(&k1_bytes).unwrap();
        let mut gx = [0u8; 32];
        let mut gy = [0u8; 32];
        write_point(&k1_sk.public_key(), &mut gx, &mut gy).unwrap();

        let r_scalar = <p256::Scalar as Reduce<p256::FieldBytes>>::reduce(&gx.into());
        let d_scalar = *kp.private.to_nonzero_scalar();
        let z_scalar = -(r_scalar * d_scalar);
        assert_eq!(z_scalar + r_scalar * d_scalar, p256::Scalar::ZERO);
        let z_bytes: [u8; 32] = z_scalar.to_bytes().into();

        // Confirm `k1` alone fails inside `EcdsaSupported::sign` (s == 0).
        assert!(
            <p256::NistP256 as Ecdsa>::Impl::sign(
                &kp.private.to_nonzero_scalar(),
                &k1_sk.to_nonzero_scalar(),
                &z_bytes,
            )
            .is_err()
        );

        // `sign_with_try_rng` must reject `k1`, draw `k2`, and produce a valid signature.
        let mut rng = ScriptedRng {
            chunks: &[&k1_bytes, &k2_bytes],
            idx: 0,
        };
        let mut out_r = [0u8; 32];
        let mut out_s = [0u8; 32];
        kp.sign_with_try_rng(&mut rng, &z_bytes, &mut out_r, &mut out_s)
            .unwrap();
        assert_eq!(rng.idx, 2);
        assert!(
            <EccKeyPair<p256::NistP256> as EccCurve<32, 64, RustCrypto>>::verify(
                kp.as_public(),
                &z_bytes,
                &out_r,
                &out_s,
            )
            .unwrap()
        );
    }
}
