//! [`ReferenceCryptoProvider`]: a wrapper around [`OpensslBackend`] whose RSA
//! and ECC key generation and ECDSA signing delegate to
//! `tpm2_engine::asymmetric` so that `tpm-rs` consumes random bytes in the C
//! reference TPMs' exact order for byte-for-byte differential testing.

use tpm2::crypto::{
    Crypto, CryptoError, Rng,
    backend::{
        Cmac, Ecc, EccCurve, EdwardsCurve, Hash, Hmac, Mldsa, MldsaKey, Mlkem, MlkemKey,
        MontgomeryCurve, PrivateKey, Random, Rsa, RsaKey, Symmetric,
    },
};
use tpm2::{TpmEccCurve, TpmiAlgHash, TpmiRsaKeyBits, TpmtHa};
use tpm2_engine::asymmetric;
use tpm2_openssl::{
    OpensslBackend,
    rng::{OpensslDrbg, OpensslRng},
};

/// Crypto backend for deterministic differential testing against `tcgtpm` and
/// `ibmswtpm2`.
///
/// Delegates every operation to [`OpensslBackend`], except RSA key generation,
/// ECC key generation, and ECDSA signing, which run `tpm2_engine::asymmetric`'s
/// C-reference-compatible algorithms over [`OpensslBackend`]'s raw RSA and
/// point multiplications.
pub struct ReferenceCryptoProvider;

impl Crypto for ReferenceCryptoProvider {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        OpensslBackend::ct_eq(a, b)
    }
}

impl Random for ReferenceCryptoProvider {
    type Rng = OpensslRng;
    type Drbg = OpensslDrbg;
}

impl Hash for ReferenceCryptoProvider {
    type Sha1 = <OpensslBackend as Hash>::Sha1;
    type Sha256 = <OpensslBackend as Hash>::Sha256;
    type Sha384 = <OpensslBackend as Hash>::Sha384;
    type Sha512 = <OpensslBackend as Hash>::Sha512;
    type Sm3_256 = <OpensslBackend as Hash>::Sm3_256;
    type Sha3_256 = <OpensslBackend as Hash>::Sha3_256;
    type Sha3_384 = <OpensslBackend as Hash>::Sha3_384;
    type Sha3_512 = <OpensslBackend as Hash>::Sha3_512;
}

impl Hmac for ReferenceCryptoProvider {
    type Sha1 = <OpensslBackend as Hmac>::Sha1;
    type Sha256 = <OpensslBackend as Hmac>::Sha256;
    type Sha384 = <OpensslBackend as Hmac>::Sha384;
    type Sha512 = <OpensslBackend as Hmac>::Sha512;
    type Sm3_256 = <OpensslBackend as Hmac>::Sm3_256;
    type Sha3_256 = <OpensslBackend as Hmac>::Sha3_256;
    type Sha3_384 = <OpensslBackend as Hmac>::Sha3_384;
    type Sha3_512 = <OpensslBackend as Hmac>::Sha3_512;
}

impl Cmac for ReferenceCryptoProvider {
    type Aes128 = <OpensslBackend as Cmac>::Aes128;
    type Aes192 = <OpensslBackend as Cmac>::Aes192;
    type Aes256 = <OpensslBackend as Cmac>::Aes256;
    type Sm4_128 = <OpensslBackend as Cmac>::Sm4_128;
    type Camellia128 = <OpensslBackend as Cmac>::Camellia128;
    type Camellia192 = <OpensslBackend as Cmac>::Camellia192;
    type Camellia256 = <OpensslBackend as Cmac>::Camellia256;
}

impl Symmetric for ReferenceCryptoProvider {
    type Aes128 = <OpensslBackend as Symmetric>::Aes128;
    type Aes192 = <OpensslBackend as Symmetric>::Aes192;
    type Aes256 = <OpensslBackend as Symmetric>::Aes256;
    type Sm4_128 = <OpensslBackend as Symmetric>::Sm4_128;
    type Camellia128 = <OpensslBackend as Symmetric>::Camellia128;
    type Camellia192 = <OpensslBackend as Symmetric>::Camellia192;
    type Camellia256 = <OpensslBackend as Symmetric>::Camellia256;
}

/// Thin forwarding wrapper for [`MldsaKey`].
pub struct RefMldsaKey<K>(K);

impl<K, const PUB_SIZE: usize> PrivateKey<PUB_SIZE, 32, ReferenceCryptoProvider> for RefMldsaKey<K>
where
    K: PrivateKey<PUB_SIZE, 32, OpensslBackend>,
{
    type PublicKey = K::PublicKey;

    fn load_public(
        params: (),
        encoded: &[u8; PUB_SIZE],
    ) -> Result<Option<Self::PublicKey>, CryptoError> {
        K::load_public(params, encoded)
    }

    fn load(public: Self::PublicKey, encoded: &[u8; 32]) -> Result<Option<Self>, CryptoError> {
        Ok(K::load(public, encoded)?.map(Self))
    }

    fn generate(rng: &mut OpensslRng, params: ()) -> Result<Self, CryptoError> {
        K::generate(rng, params).map(Self)
    }

    fn generate_deterministic(drbg: &mut OpensslDrbg, params: ()) -> Result<Self, CryptoError> {
        K::generate_deterministic(drbg, params).map(Self)
    }

    fn as_public(&self) -> &Self::PublicKey {
        self.0.as_public()
    }

    fn store_public(public: &Self::PublicKey, out: &mut [u8; PUB_SIZE]) -> Result<(), CryptoError> {
        K::store_public(public, out)
    }

    fn store(&self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        self.0.store(out)
    }
}

impl<K, const PUB_SIZE: usize, const SIG_SIZE: usize>
    MldsaKey<PUB_SIZE, SIG_SIZE, ReferenceCryptoProvider> for RefMldsaKey<K>
where
    K: MldsaKey<PUB_SIZE, SIG_SIZE, OpensslBackend>,
{
    fn expand(seed: &[u8; 32]) -> Result<Self, CryptoError> {
        K::expand(seed).map(Self)
    }

    fn sign_mu(
        &self,
        rng: &mut OpensslRng,
        mu: &[u8; 64],
        out: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        self.0.sign_mu(rng, mu, out)
    }

    fn sign_mu_internal(
        &self,
        rnd: &[u8; 32],
        mu: &[u8; 64],
        out: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        self.0.sign_mu_internal(rnd, mu, out)
    }

    fn verify_mu(
        public: &Self::PublicKey,
        mu: &[u8; 64],
        sig: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError> {
        K::verify_mu(public, mu, sig)
    }

    fn sign_prehash(
        &self,
        rng: &mut OpensslRng,
        context: &[u8],
        digest: TpmtHa<'_>,
        out: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        self.0.sign_prehash(rng, context, digest, out)
    }

    fn verify_prehash(
        public: &Self::PublicKey,
        context: &[u8],
        digest: TpmtHa<'_>,
        sig: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError> {
        K::verify_prehash(public, context, digest, sig)
    }

    fn sign_message(
        &self,
        rng: &mut OpensslRng,
        context: &[u8],
        msg: &[&[u8]],
        out: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        self.0.sign_message(rng, context, msg, out)
    }

    fn verify_message(
        public: &Self::PublicKey,
        context: &[u8],
        msg: &[&[u8]],
        sig: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError> {
        K::verify_message(public, context, msg, sig)
    }
}

impl Mldsa for ReferenceCryptoProvider {
    type Mldsa44 = RefMldsaKey<<OpensslBackend as Mldsa>::Mldsa44>;
    type Mldsa65 = RefMldsaKey<<OpensslBackend as Mldsa>::Mldsa65>;
    type Mldsa87 = RefMldsaKey<<OpensslBackend as Mldsa>::Mldsa87>;
}

/// Thin forwarding wrapper for [`MlkemKey`].
pub struct RefMlkemKey<K>(K);

impl<K, const PUB_SIZE: usize> PrivateKey<PUB_SIZE, 64, ReferenceCryptoProvider> for RefMlkemKey<K>
where
    K: PrivateKey<PUB_SIZE, 64, OpensslBackend>,
{
    type PublicKey = K::PublicKey;

    fn load_public(
        params: (),
        encoded: &[u8; PUB_SIZE],
    ) -> Result<Option<Self::PublicKey>, CryptoError> {
        K::load_public(params, encoded)
    }

    fn load(public: Self::PublicKey, encoded: &[u8; 64]) -> Result<Option<Self>, CryptoError> {
        Ok(K::load(public, encoded)?.map(Self))
    }

    fn generate(rng: &mut OpensslRng, params: ()) -> Result<Self, CryptoError> {
        K::generate(rng, params).map(Self)
    }

    fn generate_deterministic(drbg: &mut OpensslDrbg, params: ()) -> Result<Self, CryptoError> {
        K::generate_deterministic(drbg, params).map(Self)
    }

    fn as_public(&self) -> &Self::PublicKey {
        self.0.as_public()
    }

    fn store_public(public: &Self::PublicKey, out: &mut [u8; PUB_SIZE]) -> Result<(), CryptoError> {
        K::store_public(public, out)
    }

    fn store(&self, out: &mut [u8; 64]) -> Result<(), CryptoError> {
        self.0.store(out)
    }
}

impl<K, const PUB_SIZE: usize, const CT_SIZE: usize>
    MlkemKey<PUB_SIZE, CT_SIZE, ReferenceCryptoProvider> for RefMlkemKey<K>
where
    K: MlkemKey<PUB_SIZE, CT_SIZE, OpensslBackend>,
{
    fn expand(seed: &[u8; 64]) -> Result<Self, CryptoError> {
        K::expand(seed).map(Self)
    }

    fn encapsulate(
        public: &Self::PublicKey,
        rng: &mut OpensslRng,
        out_ct: &mut [u8; CT_SIZE],
        out_ss: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        K::encapsulate(public, rng, out_ct, out_ss)
    }

    fn encapsulate_internal(
        public: &Self::PublicKey,
        m: &[u8; 32],
        out_ct: &mut [u8; CT_SIZE],
        out_ss: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        K::encapsulate_internal(public, m, out_ct, out_ss)
    }

    fn decapsulate(&self, ct: &[u8; CT_SIZE], out_ss: &mut [u8; 32]) -> Result<(), CryptoError> {
        self.0.decapsulate(ct, out_ss)
    }
}

impl Mlkem for ReferenceCryptoProvider {
    type Mlkem512 = RefMlkemKey<<OpensslBackend as Mlkem>::Mlkem512>;
    type Mlkem768 = RefMlkemKey<<OpensslBackend as Mlkem>::Mlkem768>;
    type Mlkem1024 = RefMlkemKey<<OpensslBackend as Mlkem>::Mlkem1024>;
}

/// RSA key wrapper that delegates [`PrivateKey::generate`] and
/// [`PrivateKey::generate_deterministic`] to [`asymmetric::rsa_generate_key`]
/// and every other operation to `K`.
pub struct RefRsaKey<K, const MOD_SIZE: usize, const PRIME_SIZE: usize>(K);

impl<K, const MOD_SIZE: usize, const PRIME_SIZE: usize> RefRsaKey<K, MOD_SIZE, PRIME_SIZE>
where
    K: RsaKey<MOD_SIZE, PRIME_SIZE, OpensslBackend>,
{
    fn generate_with(rng: &mut impl Rng, exponent: u32) -> Result<Self, CryptoError> {
        let bits = TpmiRsaKeyBits::new((MOD_SIZE * 8) as u16).ok_or(CryptoError::Unsupported)?;
        let key = asymmetric::rsa_generate_key::<OpensslBackend>(rng, bits, exponent, false)?;
        let mut n_buf = [0u8; TpmiRsaKeyBits::MAX_PUB_KEY_BYTES];
        let n = key.modulus(&mut n_buf)?;
        let mut p_buf = [0u8; TpmiRsaKeyBits::MAX_PRIV_KEY_BYTES];
        let p = key.prime_p(&mut p_buf)?;
        let n_arr: &[u8; MOD_SIZE] = n.as_slice().try_into().map_err(|_| CryptoError::Internal)?;
        let p_arr: &[u8; PRIME_SIZE] =
            p.as_slice().try_into().map_err(|_| CryptoError::Internal)?;
        let public = K::load_public(key.exponent(), n_arr)?.ok_or(CryptoError::Internal)?;
        K::load(public, p_arr)?
            .map(Self)
            .ok_or(CryptoError::Internal)
    }
}

impl<K, const MOD_SIZE: usize, const PRIME_SIZE: usize>
    PrivateKey<MOD_SIZE, PRIME_SIZE, ReferenceCryptoProvider, u32>
    for RefRsaKey<K, MOD_SIZE, PRIME_SIZE>
where
    K: RsaKey<MOD_SIZE, PRIME_SIZE, OpensslBackend>,
{
    type PublicKey = K::PublicKey;

    fn load_public(
        params: u32,
        encoded: &[u8; MOD_SIZE],
    ) -> Result<Option<Self::PublicKey>, CryptoError> {
        K::load_public(params, encoded)
    }

    fn load(
        public: Self::PublicKey,
        encoded: &[u8; PRIME_SIZE],
    ) -> Result<Option<Self>, CryptoError> {
        Ok(K::load(public, encoded)?.map(Self))
    }

    fn generate(rng: &mut OpensslRng, exponent: u32) -> Result<Self, CryptoError> {
        Self::generate_with(rng, exponent)
    }

    fn generate_deterministic(drbg: &mut OpensslDrbg, exponent: u32) -> Result<Self, CryptoError> {
        Self::generate_with(drbg, exponent)
    }

    fn as_public(&self) -> &Self::PublicKey {
        self.0.as_public()
    }

    fn store_public(public: &Self::PublicKey, out: &mut [u8; MOD_SIZE]) -> Result<(), CryptoError> {
        K::store_public(public, out)
    }

    fn store(&self, out: &mut [u8; PRIME_SIZE]) -> Result<(), CryptoError> {
        self.0.store(out)
    }
}

impl<K, const MOD_SIZE: usize, const PRIME_SIZE: usize>
    RsaKey<MOD_SIZE, PRIME_SIZE, ReferenceCryptoProvider> for RefRsaKey<K, MOD_SIZE, PRIME_SIZE>
where
    K: RsaKey<MOD_SIZE, PRIME_SIZE, OpensslBackend>,
{
    fn exponent(public: &Self::PublicKey) -> u32 {
        K::exponent(public)
    }

    fn raw_encrypt(
        public: &Self::PublicKey,
        m: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        K::raw_encrypt(public, m, out)
    }

    fn raw_decrypt(
        &self,
        rng: &mut OpensslRng,
        c: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        self.0.raw_decrypt(rng, c, out)
    }

    fn oaep_encrypt(
        public: &Self::PublicKey,
        rng: &mut OpensslRng,
        hash: TpmiAlgHash,
        label: &[u8],
        m: &[u8],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        K::oaep_encrypt(public, rng, hash, label, m, out)
    }

    fn oaep_decrypt(
        &self,
        rng: &mut OpensslRng,
        hash: TpmiAlgHash,
        label: &[u8],
        c: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<usize>, CryptoError> {
        self.0.oaep_decrypt(rng, hash, label, c, out)
    }

    fn rsaes_encrypt(
        public: &Self::PublicKey,
        rng: &mut OpensslRng,
        m: &[u8],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        K::rsaes_encrypt(public, rng, m, out)
    }

    fn rsaes_decrypt(
        &self,
        rng: &mut OpensslRng,
        c: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<usize>, CryptoError> {
        self.0.rsaes_decrypt(rng, c, out)
    }

    fn rsassa_sign(
        &self,
        rng: &mut OpensslRng,
        digest: TpmtHa<'_>,
        out: &mut [u8; MOD_SIZE],
    ) -> Result<(), CryptoError> {
        self.0.rsassa_sign(rng, digest, out)
    }

    fn rsassa_verify(
        public: &Self::PublicKey,
        digest: TpmtHa<'_>,
        sig: &[u8; MOD_SIZE],
    ) -> Result<bool, CryptoError> {
        K::rsassa_verify(public, digest, sig)
    }

    fn rsapss_sign(
        &self,
        rng: &mut OpensslRng,
        digest: TpmtHa<'_>,
        out: &mut [u8; MOD_SIZE],
    ) -> Result<(), CryptoError> {
        self.0.rsapss_sign(rng, digest, out)
    }

    fn rsapss_verify(
        public: &Self::PublicKey,
        digest: TpmtHa<'_>,
        sig: &[u8; MOD_SIZE],
    ) -> Result<bool, CryptoError> {
        K::rsapss_verify(public, digest, sig)
    }

    fn store_crt(&self, out: &mut [[u8; PRIME_SIZE]; 5]) -> Result<(), CryptoError> {
        self.0.store_crt(out)
    }
}

impl Rsa for ReferenceCryptoProvider {
    type Rsa1024 = RefRsaKey<<OpensslBackend as Rsa>::Rsa1024, 128, 64>;
    type Rsa2048 = RefRsaKey<<OpensslBackend as Rsa>::Rsa2048, 256, 128>;
    type Rsa3072 = RefRsaKey<<OpensslBackend as Rsa>::Rsa3072, 384, 192>;
    type Rsa4096 = RefRsaKey<<OpensslBackend as Rsa>::Rsa4096, 512, 256>;
}

/// ECC key wrapper that delegates [`PrivateKey::generate`] and
/// [`PrivateKey::generate_deterministic`] to [`asymmetric::ecc_generate_key`]
/// and [`EccCurve::sign`] to [`asymmetric::ecdsa_sign`], and every other
/// operation to `K`.
pub struct RefEccKey<K, const CURVE_ID: u16, const COORD_SIZE: usize, const POINT_SIZE: usize>(K);

impl<K, const CURVE_ID: u16, const COORD_SIZE: usize, const POINT_SIZE: usize>
    RefEccKey<K, CURVE_ID, COORD_SIZE, POINT_SIZE>
where
    K: EccCurve<COORD_SIZE, POINT_SIZE, OpensslBackend>,
{
    fn generate_with(rng: &mut impl Rng) -> Result<Self, CryptoError> {
        let curve = TpmEccCurve::try_from(CURVE_ID).map_err(|_| CryptoError::Unsupported)?;
        let key = asymmetric::ecc_generate_key::<OpensslBackend>(rng, curve)?;
        let mut scalar_buf = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
        let scalar = key.scalar(&mut scalar_buf)?;
        let mut d = [0u8; COORD_SIZE];
        let start = COORD_SIZE
            .checked_sub(scalar.as_slice().len())
            .ok_or(CryptoError::Internal)?;
        d[start..].copy_from_slice(scalar.as_slice());

        let (mut x_buf, mut y_buf) = (
            [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES],
            [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES],
        );
        let pt = key.point(&mut x_buf, &mut y_buf)?;
        let mut encoded = [0u8; POINT_SIZE];
        let x_start = COORD_SIZE
            .checked_sub(pt.x.as_slice().len())
            .ok_or(CryptoError::Internal)?;
        let y_start = COORD_SIZE
            .checked_sub(pt.y.as_slice().len())
            .ok_or(CryptoError::Internal)?;
        encoded[x_start..COORD_SIZE].copy_from_slice(pt.x.as_slice());
        encoded[COORD_SIZE + y_start..2 * COORD_SIZE].copy_from_slice(pt.y.as_slice());

        let public = K::load_public((), &encoded)?.ok_or(CryptoError::Internal)?;
        K::load(public, &d)?.map(Self).ok_or(CryptoError::Internal)
    }
}

impl<K, const CURVE_ID: u16, const COORD_SIZE: usize, const POINT_SIZE: usize>
    PrivateKey<POINT_SIZE, COORD_SIZE, ReferenceCryptoProvider>
    for RefEccKey<K, CURVE_ID, COORD_SIZE, POINT_SIZE>
where
    K: EccCurve<COORD_SIZE, POINT_SIZE, OpensslBackend>,
{
    type PublicKey = K::PublicKey;

    fn load_public(
        params: (),
        encoded: &[u8; POINT_SIZE],
    ) -> Result<Option<Self::PublicKey>, CryptoError> {
        K::load_public(params, encoded)
    }

    fn load(
        public: Self::PublicKey,
        encoded: &[u8; COORD_SIZE],
    ) -> Result<Option<Self>, CryptoError> {
        Ok(K::load(public, encoded)?.map(Self))
    }

    fn generate(rng: &mut OpensslRng, _: ()) -> Result<Self, CryptoError> {
        Self::generate_with(rng)
    }

    fn generate_deterministic(drbg: &mut OpensslDrbg, _: ()) -> Result<Self, CryptoError> {
        Self::generate_with(drbg)
    }

    fn as_public(&self) -> &Self::PublicKey {
        self.0.as_public()
    }

    fn store_public(
        public: &Self::PublicKey,
        out: &mut [u8; POINT_SIZE],
    ) -> Result<(), CryptoError> {
        K::store_public(public, out)
    }

    fn store(&self, out: &mut [u8; COORD_SIZE]) -> Result<(), CryptoError> {
        self.0.store(out)
    }
}

impl<K, const CURVE_ID: u16, const COORD_SIZE: usize, const POINT_SIZE: usize>
    EccCurve<COORD_SIZE, POINT_SIZE, ReferenceCryptoProvider>
    for RefEccKey<K, CURVE_ID, COORD_SIZE, POINT_SIZE>
where
    K: EccCurve<COORD_SIZE, POINT_SIZE, OpensslBackend>,
{
    fn ecdh(
        &self,
        peer_public: &Self::PublicKey,
        out_x: &mut [u8; COORD_SIZE],
        out_y: &mut [u8; COORD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        self.0.ecdh(peer_public, out_x, out_y)
    }

    fn sign(
        &self,
        rng: &mut OpensslRng,
        digest: &[u8],
        out_r: &mut [u8; COORD_SIZE],
        out_s: &mut [u8; COORD_SIZE],
    ) -> Result<(), CryptoError> {
        let curve = TpmEccCurve::try_from(CURVE_ID).map_err(|_| CryptoError::Unsupported)?;
        let mut d = [0u8; COORD_SIZE];
        self.0.store(&mut d)?;
        let mut sig = [0u8; tpm2::crypto::MAX_SIGNATURE_BYTES];
        let len = asymmetric::ecdsa_sign::<OpensslBackend>(rng, curve, &d, digest, &mut sig)?
            .ok_or(CryptoError::Internal)?;
        let half = len / 2;
        out_r.fill(0);
        out_s.fill(0);
        let r_start = COORD_SIZE.checked_sub(half).ok_or(CryptoError::Internal)?;
        out_r[r_start..].copy_from_slice(&sig[..half]);
        out_s[r_start..].copy_from_slice(&sig[half..len]);
        Ok(())
    }

    fn verify(
        public: &Self::PublicKey,
        digest: &[u8],
        sig_r: &[u8; COORD_SIZE],
        sig_s: &[u8; COORD_SIZE],
    ) -> Result<bool, CryptoError> {
        K::verify(public, digest, sig_r, sig_s)
    }

    fn sm2_sign(
        &self,
        rng: &mut OpensslRng,
        e: &[u8],
        out_r: &mut [u8; COORD_SIZE],
        out_s: &mut [u8; COORD_SIZE],
    ) -> Result<(), CryptoError> {
        self.0.sm2_sign(rng, e, out_r, out_s)
    }

    fn sm2_verify(
        public: &Self::PublicKey,
        e: &[u8],
        sig_r: &[u8; COORD_SIZE],
        sig_s: &[u8; COORD_SIZE],
    ) -> Result<bool, CryptoError> {
        K::sm2_verify(public, e, sig_r, sig_s)
    }

    fn mul_generator(
        k: &[u8; COORD_SIZE],
        out_x: &mut [u8; COORD_SIZE],
        out_y: &mut [u8; COORD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        K::mul_generator(k, out_x, out_y)
    }

    fn mul_point(
        point: &Self::PublicKey,
        k: &[u8; COORD_SIZE],
        out_x: &mut [u8; COORD_SIZE],
        out_y: &mut [u8; COORD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        K::mul_point(point, k, out_x, out_y)
    }
}

/// Thin forwarding wrapper for [`EdwardsCurve`].
pub struct RefEdwardsKey<K>(K);

impl<K, const KEY_SIZE: usize> PrivateKey<KEY_SIZE, KEY_SIZE, ReferenceCryptoProvider>
    for RefEdwardsKey<K>
where
    K: EdwardsCurve<KEY_SIZE, OpensslBackend>,
{
    type PublicKey = K::PublicKey;

    fn load_public(
        params: (),
        encoded: &[u8; KEY_SIZE],
    ) -> Result<Option<Self::PublicKey>, CryptoError> {
        K::load_public(params, encoded)
    }

    fn load(
        public: Self::PublicKey,
        encoded: &[u8; KEY_SIZE],
    ) -> Result<Option<Self>, CryptoError> {
        Ok(K::load(public, encoded)?.map(Self))
    }

    fn generate(rng: &mut OpensslRng, params: ()) -> Result<Self, CryptoError> {
        K::generate(rng, params).map(Self)
    }

    fn generate_deterministic(drbg: &mut OpensslDrbg, params: ()) -> Result<Self, CryptoError> {
        K::generate_deterministic(drbg, params).map(Self)
    }

    fn as_public(&self) -> &Self::PublicKey {
        self.0.as_public()
    }

    fn store_public(public: &Self::PublicKey, out: &mut [u8; KEY_SIZE]) -> Result<(), CryptoError> {
        K::store_public(public, out)
    }

    fn store(&self, out: &mut [u8; KEY_SIZE]) -> Result<(), CryptoError> {
        self.0.store(out)
    }
}

impl<K, const KEY_SIZE: usize> EdwardsCurve<KEY_SIZE, ReferenceCryptoProvider> for RefEdwardsKey<K>
where
    K: EdwardsCurve<KEY_SIZE, OpensslBackend>,
{
    fn sign_message(
        &self,
        msg: &[&[u8]],
        out_r: &mut [u8; KEY_SIZE],
        out_s: &mut [u8; KEY_SIZE],
    ) -> Result<(), CryptoError> {
        self.0.sign_message(msg, out_r, out_s)
    }

    fn verify_message(
        public: &Self::PublicKey,
        msg: &[&[u8]],
        sig_r: &[u8; KEY_SIZE],
        sig_s: &[u8; KEY_SIZE],
    ) -> Result<bool, CryptoError> {
        K::verify_message(public, msg, sig_r, sig_s)
    }

    fn sign_prehash(
        &self,
        digest: &[u8; 64],
        out_r: &mut [u8; KEY_SIZE],
        out_s: &mut [u8; KEY_SIZE],
    ) -> Result<(), CryptoError> {
        self.0.sign_prehash(digest, out_r, out_s)
    }

    fn verify_prehash(
        public: &Self::PublicKey,
        digest: &[u8; 64],
        sig_r: &[u8; KEY_SIZE],
        sig_s: &[u8; KEY_SIZE],
    ) -> Result<bool, CryptoError> {
        K::verify_prehash(public, digest, sig_r, sig_s)
    }
}

/// Thin forwarding wrapper for [`MontgomeryCurve`].
pub struct RefMontgomeryKey<K>(K);

impl<K, const KEY_SIZE: usize> PrivateKey<KEY_SIZE, KEY_SIZE, ReferenceCryptoProvider>
    for RefMontgomeryKey<K>
where
    K: MontgomeryCurve<KEY_SIZE, OpensslBackend>,
{
    type PublicKey = K::PublicKey;

    fn load_public(
        params: (),
        encoded: &[u8; KEY_SIZE],
    ) -> Result<Option<Self::PublicKey>, CryptoError> {
        K::load_public(params, encoded)
    }

    fn load(
        public: Self::PublicKey,
        encoded: &[u8; KEY_SIZE],
    ) -> Result<Option<Self>, CryptoError> {
        Ok(K::load(public, encoded)?.map(Self))
    }

    fn generate(rng: &mut OpensslRng, params: ()) -> Result<Self, CryptoError> {
        K::generate(rng, params).map(Self)
    }

    fn generate_deterministic(drbg: &mut OpensslDrbg, params: ()) -> Result<Self, CryptoError> {
        K::generate_deterministic(drbg, params).map(Self)
    }

    fn as_public(&self) -> &Self::PublicKey {
        self.0.as_public()
    }

    fn store_public(public: &Self::PublicKey, out: &mut [u8; KEY_SIZE]) -> Result<(), CryptoError> {
        K::store_public(public, out)
    }

    fn store(&self, out: &mut [u8; KEY_SIZE]) -> Result<(), CryptoError> {
        self.0.store(out)
    }
}

impl<K, const KEY_SIZE: usize> MontgomeryCurve<KEY_SIZE, ReferenceCryptoProvider>
    for RefMontgomeryKey<K>
where
    K: MontgomeryCurve<KEY_SIZE, OpensslBackend>,
{
    fn ecdh(
        &self,
        peer_public: &Self::PublicKey,
        out: &mut [u8; KEY_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        self.0.ecdh(peer_public, out)
    }
}

impl Ecc for ReferenceCryptoProvider {
    type NistP192 = RefEccKey<<OpensslBackend as Ecc>::NistP192, 0x0001, 24, 48>;
    type NistP224 = RefEccKey<<OpensslBackend as Ecc>::NistP224, 0x0002, 28, 56>;
    type NistP256 = RefEccKey<<OpensslBackend as Ecc>::NistP256, 0x0003, 32, 64>;
    type NistP384 = RefEccKey<<OpensslBackend as Ecc>::NistP384, 0x0004, 48, 96>;
    type NistP521 = RefEccKey<<OpensslBackend as Ecc>::NistP521, 0x0005, 66, 132>;
    type BNP256 = RefEccKey<<OpensslBackend as Ecc>::BNP256, 0x0010, 32, 64>;
    type BNP638 = RefEccKey<<OpensslBackend as Ecc>::BNP638, 0x0011, 80, 160>;
    type SM2P256 = RefEccKey<<OpensslBackend as Ecc>::SM2P256, 0x0020, 32, 64>;
    type BpP256R1 = RefEccKey<<OpensslBackend as Ecc>::BpP256R1, 0x0030, 32, 64>;
    type BpP384R1 = RefEccKey<<OpensslBackend as Ecc>::BpP384R1, 0x0031, 48, 96>;
    type BpP512R1 = RefEccKey<<OpensslBackend as Ecc>::BpP512R1, 0x0032, 64, 128>;
    type Ed25519 = RefEdwardsKey<<OpensslBackend as Ecc>::Ed25519>;
    type Ed448 = RefEdwardsKey<<OpensslBackend as Ecc>::Ed448>;
    type X25519 = RefMontgomeryKey<<OpensslBackend as Ecc>::X25519>;
    type X448 = RefMontgomeryKey<<OpensslBackend as Ecc>::X448>;
}
