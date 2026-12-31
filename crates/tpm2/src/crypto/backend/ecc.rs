//! [`Ecc`], [`EccCurve`], [`EdwardsCurve`], and [`MontgomeryCurve`].

use super::{PrivateKey, Random};
use crate::crypto::CryptoError;

/// Elliptic-curve cryptography, with one associated type per curve (and key
/// kind for [`Curve25519`](crate::TpmEccCurve::Curve25519) /
/// [`Curve448`](crate::TpmEccCurve::Curve448)).
///
/// Weierstrass curves implement [`EccCurve`] parameterized by coordinate (and
/// scalar) size `ceil(key_bits / 8)` and point size `2 * COORD_SIZE` in bytes.
/// Twisted Edwards signing keys (`Ed25519`, `Ed448`) implement
/// [`EdwardsCurve`] and Montgomery Diffie-Hellman keys (`X25519`, `X448`)
/// implement [`MontgomeryCurve`].
///
/// See the [module documentation](super) for how to implement this trait.
pub trait Ecc: Random {
    type NistP192: EccCurve<24, 48, Self>;
    type NistP224: EccCurve<28, 56, Self>;
    type NistP256: EccCurve<32, 64, Self>;
    type NistP384: EccCurve<48, 96, Self>;
    type NistP521: EccCurve<66, 132, Self>;
    type BNP256: EccCurve<32, 64, Self>;
    type BNP638: EccCurve<80, 160, Self>;
    type SM2P256: EccCurve<32, 64, Self>;
    type BpP256R1: EccCurve<32, 64, Self>;
    type BpP384R1: EccCurve<48, 96, Self>;
    type BpP512R1: EccCurve<64, 128, Self>;
    type Ed25519: EdwardsCurve<32, Self>;
    type Ed448: EdwardsCurve<57, Self>;
    type X25519: MontgomeryCurve<32, Self>;
    type X448: MontgomeryCurve<56, Self>;
}

/// Elliptic-curve private key operations for a single Weierstrass curve, with
/// coordinates and scalars of `COORD_SIZE` bytes (big-endian, zero-padded on
/// the left), using RNG `R`.
///
/// Private key operations take `&self`, and public key operations take a
/// [`PublicKey`](PrivateKey::PublicKey).
///
/// [`PrivateKey`] encodings:
/// - Public: the affine point `x || y` (`POINT_SIZE = 2 * COORD_SIZE` bytes),
///   which must be on the curve and not the point at infinity.
/// - Private: the secret scalar `d` (`0 < d < n`), which must satisfy
///   `[d]G == public`.
pub trait EccCurve<const COORD_SIZE: usize, const POINT_SIZE: usize, R: Random + ?Sized>:
    PrivateKey<POINT_SIZE, COORD_SIZE, R>
{
    /// Computes the Diffie-Hellman shared point `Z = [h * d] * peer_public`
    /// (`TPM2_ECDH_ZGen` / `TPM2_ECDH_KeyGen`), where `d` is this key's secret
    /// scalar, writing big-endian `(x, y)` into `out_x` and `out_y`.
    ///
    /// Returns `Ok(None)` if the resulting point is the point at infinity
    /// (`TPM_RC_NO_RESULT`).
    fn ecdh(
        &self,
        peer_public: &Self::PublicKey,
        out_x: &mut [u8; COORD_SIZE],
        out_y: &mut [u8; COORD_SIZE],
    ) -> Result<Option<()>, CryptoError>;

    /// Signs `digest` using `ECDSA` (`TPM_ALG_ECDSA`, FIPS 186-5), writing
    /// big-endian `(r, s)` into `out_r` and `out_s`.
    ///
    /// `digest` may be from any hash algorithm. Per FIPS 186-5, only its
    /// leftmost `bitlen(n)` bits are used.
    fn sign(
        &self,
        rng: &mut R::Rng,
        digest: &[u8],
        out_r: &mut [u8; COORD_SIZE],
        out_s: &mut [u8; COORD_SIZE],
    ) -> Result<(), CryptoError>;

    /// Verifies big-endian `ECDSA` signature `(sig_r, sig_s)` over `digest`
    /// under `public`.
    ///
    /// Returns `Ok(true)` if valid, or `Ok(false)` if invalid (including `r` or
    /// `s` outside `[1, n - 1]`).
    fn verify(
        public: &Self::PublicKey,
        digest: &[u8],
        sig_r: &[u8; COORD_SIZE],
        sig_s: &[u8; COORD_SIZE],
    ) -> Result<bool, CryptoError>;

    /// Whether `ECDSA` signing and verification ([`sign`](Self::sign) /
    /// [`verify`](Self::verify)) are supported on this curve.
    ///
    /// Defaults to `true`. Backends that do not implement `ECDSA` on a curve
    /// (for example, `SM2P256` when only `SM2` is supported) should override
    /// this to `false`.
    const ECDSA_SUPPORTED: bool = true;

    /// Whether `SM2` signing and verification ([`sm2_sign`](Self::sm2_sign) /
    /// [`sm2_verify`](Self::sm2_verify)) are supported on this curve.
    ///
    /// Defaults to `false`. Backends that implement `sm2_sign` and `sm2_verify`
    /// should override this to `true` for the supported curve(s).
    const SM2_SUPPORTED: bool = false;

    /// Signs digest `e` using `SM2` (`TPM_ALG_SM2`, GB/T 32918.2), writing
    /// big-endian `(r, s)` into `out_r` and `out_s`.
    ///
    /// `e` is the `SM2` message digest `H(Z_A || M)`, computed by the caller.
    /// Per TPM 2.0 Part 1 ("SM2 Digital Signature Algorithm"), `SM2` may be
    /// used with any curve.
    ///
    /// Defaults to `Err(`[`CryptoError::Unsupported`]`)`.
    fn sm2_sign(
        &self,
        rng: &mut R::Rng,
        e: &[u8],
        out_r: &mut [u8; COORD_SIZE],
        out_s: &mut [u8; COORD_SIZE],
    ) -> Result<(), CryptoError> {
        let _ = (rng, e, out_r, out_s);
        Err(CryptoError::Unsupported)
    }

    /// Verifies big-endian `SM2` signature `(sig_r, sig_s)` over digest `e`
    /// (as in [`sm2_sign`](Self::sm2_sign)) under `public`.
    ///
    /// Returns `Ok(true)` if valid, or `Ok(false)` if invalid (including `r` or
    /// `s` outside `[1, n - 1]`). Defaults to
    /// `Err(`[`CryptoError::Unsupported`]`)`.
    fn sm2_verify(
        public: &Self::PublicKey,
        e: &[u8],
        sig_r: &[u8; COORD_SIZE],
        sig_s: &[u8; COORD_SIZE],
    ) -> Result<bool, CryptoError> {
        let _ = (public, e, sig_r, sig_s);
        Err(CryptoError::Unsupported)
    }

    /// Multiplies the curve's base point `G` by the big-endian scalar `k`,
    /// writing the affine point `[k]G` into `out_x` and `out_y`.
    ///
    /// This is a tpm-rs extension, used by the TPM for the point arithmetic of
    /// its schemes that the key operations above do not cover (e.g. `ECDAA`
    /// commitments in `TPM2_Commit`, `EC-Schnorr`, `SM2` and `ECMQV` key
    /// exchange, and public keys derived from TPM-generated scalars).
    ///
    /// Returns `Ok(None)` if `k` is not in `[1, n - 1]`. Defaults to
    /// `Err(`[`CryptoError::Unsupported`]`)`.
    fn mul_generator(
        k: &[u8; COORD_SIZE],
        out_x: &mut [u8; COORD_SIZE],
        out_y: &mut [u8; COORD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        let _ = (k, out_x, out_y);
        Err(CryptoError::Unsupported)
    }

    /// Multiplies the validated point `point` by the big-endian scalar `k`,
    /// writing the affine point `[k]point` into `out_x` and `out_y`.
    ///
    /// This is a tpm-rs extension (see [`mul_generator`](Self::mul_generator)).
    /// Unlike [`ecdh`](Self::ecdh), `k` is an arbitrary scalar rather than the
    /// secret scalar of a private key, and the cofactor is not applied.
    ///
    /// Returns `Ok(None)` if `k` is not in `[1, n - 1]` or the result is the
    /// point at infinity. Defaults to `Err(`[`CryptoError::Unsupported`]`)`.
    fn mul_point(
        point: &Self::PublicKey,
        k: &[u8; COORD_SIZE],
        out_x: &mut [u8; COORD_SIZE],
        out_y: &mut [u8; COORD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        let _ = (point, k, out_x, out_y);
        Err(CryptoError::Unsupported)
    }
}

impl<const COORD_SIZE: usize, const POINT_SIZE: usize, R: Random + ?Sized>
    EccCurve<COORD_SIZE, POINT_SIZE, R> for !
{
    fn ecdh(
        &self,
        _: &Self::PublicKey,
        _: &mut [u8; COORD_SIZE],
        _: &mut [u8; COORD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        match *self {}
    }
    fn sign(
        &self,
        _: &mut R::Rng,
        _: &[u8],
        _: &mut [u8; COORD_SIZE],
        _: &mut [u8; COORD_SIZE],
    ) -> Result<(), CryptoError> {
        match *self {}
    }
    fn verify(
        public: &Self::PublicKey,
        _: &[u8],
        _: &[u8; COORD_SIZE],
        _: &[u8; COORD_SIZE],
    ) -> Result<bool, CryptoError> {
        match *public {}
    }
}

/// Twisted Edwards curve private key operations for `EdDSA` (`TPM_ALG_EDDSA`)
/// and `HashEdDSA` (`TPM_ALG_HASH_EDDSA`, RFC 8032), with compressed points,
/// secret keys, and signature halves `(R, S)` of `KEY_SIZE` bytes (32 for
/// Ed25519, 57 for Ed448), using RNG `R` (for key generation).
///
/// Per TPM 2.0 Part 1 (EdDSA and ECC Parameter Encoding), public keys are
/// encoded in `TPMS_ECC_POINT.x` with `y` empty, and context strings are always
/// empty (`""`).
///
/// Private key operations take `&self`, and public key operations take a
/// [`PublicKey`](PrivateKey::PublicKey).
///
/// [`PrivateKey`] encodings:
/// - Public: the canonical RFC 8032 little-endian compressed point, which must
///   be on the curve.
/// - Private: the RFC 8032 secret seed, which must derive `public`.
pub trait EdwardsCurve<const KEY_SIZE: usize, R: Random + ?Sized>:
    PrivateKey<KEY_SIZE, KEY_SIZE, R>
{
    /// Signs the concatenation of `msg` slices using pure `EdDSA` (`Ed25519` or
    /// `Ed448` with an empty context string), writing the RFC 8032 signature
    /// halves `(R, S)` into `out_r` and `out_s`.
    fn sign_message(
        &self,
        msg: &[&[u8]],
        out_r: &mut [u8; KEY_SIZE],
        out_s: &mut [u8; KEY_SIZE],
    ) -> Result<(), CryptoError>;

    /// Signs a 64-byte prehash digest (`SHA-512(M)` for `Ed25519ph` or
    /// `SHAKE256(M, 512)` for `Ed448ph`, with an empty context string) using
    /// `HashEdDSA`, writing `(R, S)` into `out_r` and `out_s`.
    fn sign_prehash(
        &self,
        prehash: &[u8; 64],
        out_r: &mut [u8; KEY_SIZE],
        out_s: &mut [u8; KEY_SIZE],
    ) -> Result<(), CryptoError>;

    /// Verifies pure `EdDSA` signature `(sig_r, sig_s)` over the concatenation
    /// of `msg` slices under `public` (with an empty context string).
    fn verify_message(
        public: &Self::PublicKey,
        msg: &[&[u8]],
        sig_r: &[u8; KEY_SIZE],
        sig_s: &[u8; KEY_SIZE],
    ) -> Result<bool, CryptoError>;

    /// Verifies `HashEdDSA` (`Ed25519ph` / `Ed448ph`) signature `(sig_r, sig_s)`
    /// over the 64-byte `prehash` under `public` (with an empty context string).
    fn verify_prehash(
        public: &Self::PublicKey,
        prehash: &[u8; 64],
        sig_r: &[u8; KEY_SIZE],
        sig_s: &[u8; KEY_SIZE],
    ) -> Result<bool, CryptoError>;
}

impl<const KEY_SIZE: usize, R: Random + ?Sized> EdwardsCurve<KEY_SIZE, R> for ! {
    fn sign_message(
        &self,
        _: &[&[u8]],
        _: &mut [u8; KEY_SIZE],
        _: &mut [u8; KEY_SIZE],
    ) -> Result<(), CryptoError> {
        match *self {}
    }
    fn sign_prehash(
        &self,
        _: &[u8; 64],
        _: &mut [u8; KEY_SIZE],
        _: &mut [u8; KEY_SIZE],
    ) -> Result<(), CryptoError> {
        match *self {}
    }
    fn verify_message(
        public: &Self::PublicKey,
        _: &[&[u8]],
        _: &[u8; KEY_SIZE],
        _: &[u8; KEY_SIZE],
    ) -> Result<bool, CryptoError> {
        match *public {}
    }
    fn verify_prehash(
        public: &Self::PublicKey,
        _: &[u8; 64],
        _: &[u8; KEY_SIZE],
        _: &[u8; KEY_SIZE],
    ) -> Result<bool, CryptoError> {
        match *public {}
    }
}

/// Montgomery curve private key operations for `X25519` and `X448`
/// Diffie-Hellman (RFC 7748), with little-endian `u`-coordinates and scalars of
/// `KEY_SIZE` bytes (32 for X25519, 56 for X448), using RNG `R` (for key
/// generation).
///
/// Per TPM 2.0 Part 1 (ECC Parameter Encoding), public keys and ECDH shared
/// secrets are encoded in `TPMS_ECC_POINT.x` with `y` empty.
///
/// [`PrivateKey`] encodings:
/// - Public: the RFC 7748 little-endian `u`-coordinate.
/// - Private: the RFC 7748 scalar, which must derive `public`.
pub trait MontgomeryCurve<const KEY_SIZE: usize, R: Random + ?Sized>:
    PrivateKey<KEY_SIZE, KEY_SIZE, R>
{
    /// Computes the RFC 7748 shared secret `X25519(k, peer_public)` or
    /// `X448(k, peer_public)` (where `k` is this key's scalar) into `out_u`.
    ///
    /// Returns `Ok(None)` if the shared secret is the all-zero low-order point
    /// result (`TPM_RC_NO_RESULT`).
    fn ecdh(
        &self,
        peer_public: &Self::PublicKey,
        out_u: &mut [u8; KEY_SIZE],
    ) -> Result<Option<()>, CryptoError>;
}

impl<const KEY_SIZE: usize, R: Random + ?Sized> MontgomeryCurve<KEY_SIZE, R> for ! {
    fn ecdh(&self, _: &Self::PublicKey, _: &mut [u8; KEY_SIZE]) -> Result<Option<()>, CryptoError> {
        match *self {}
    }
}
