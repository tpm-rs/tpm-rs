#![allow(dead_code, unused_imports)]

extern crate alloc;
extern crate std;

use alloc::vec::Vec;
use core::marker::PhantomData;
use tpm2::crypto::backend::{
    CmacState, EccCurve, HashState, HmacState, PrivateKey, Random, RsaKey, SymmetricState,
    default_crypt,
};
use tpm2::crypto::{Block, CipherInput, CryptoError, Direction, Rng};
use tpm2::platform::SecureChannel;
use tpm2::{Handle, TpmSe};
use tpm2::{Tpm2bNonce, TpmiAlgHash};
use tpm2_engine::handler::SessionState;
use tpm2_engine::storage::IndexState;
use tpm2_engine::storage::{NvStorage, StorageError};
use tpm2_engine::timer::TpmTimer;

#[cfg(not(any(feature = "dev_crypto_rustcrypto", feature = "dev_crypto_openssl")))]
compile_error!(
    "At least one dev crypto backend feature must be enabled: 'dev_crypto_rustcrypto' or 'dev_crypto_openssl'."
);

#[cfg(all(feature = "dev_crypto_rustcrypto", feature = "dev_crypto_openssl"))]
compile_error!("Features 'dev_crypto_rustcrypto' and 'dev_crypto_openssl' are mutually exclusive.");

#[cfg(feature = "dev_crypto_rustcrypto")]
pub use tpm2_rustcrypto::RustCrypto as TestCryptoProvider;

#[cfg(feature = "dev_crypto_openssl")]
pub type TestCryptoProvider = tpm2_openssl::OpensslBackend;

/// A value of the dev crypto backend [`TestCryptoProvider`] (which [`FakePlatform`] borrows).
pub const fn test_crypto() -> TestCryptoProvider {
    #[cfg(feature = "dev_crypto_openssl")]
    {
        TestCryptoProvider {}
    }
    #[cfg(not(feature = "dev_crypto_openssl"))]
    {
        TestCryptoProvider {}
    }
}

#[allow(clippy::too_many_arguments)]
pub fn make_test_session_state(
    session_handle: u32,
    session_type: TpmSe,
    auth_hash: TpmiAlgHash,
    nonce_tpm: Tpm2bNonce,
    session_key_slice: &[u8],
    symmetric: Option<tpm2::TpmtSymDef>,
) -> SessionState {
    let mut session_key = [0u8; 128];
    session_key[..session_key_slice.len()].copy_from_slice(session_key_slice);
    SessionState {
        session_handle,
        session_type,
        auth_hash,
        nonce_tpm: nonce_tpm.into(),
        session_key,
        session_key_len: session_key_slice.len(),
        symmetric,
        bound_entity: Default::default(),
        audit_digest: None,
        audit_digest_len: 0,
        policy_hash: [0u8; 64],
        policy_hash_len: 0,
        is_cp_hash_defined: false,
        is_template_hash_defined: false,
        is_parameters_hash_defined: false,
        is_pp_required: false,
        policy_digest: [0u8; 64],
        policy_digest_len: 0,
        command_code: 0,
        start_time: 0,
        timeout: 0,
        epoch: 0,
        is_auth_value_needed: false,
        is_password_needed: false,
        pcr_counter: None,
        check_nv_written: false,
        nv_written_state: false,
        command_locality: 0,
        include_auth: false,
        is_da_bound: false,
        is_lockout_bound: false,
        sec_channel: Default::default(),
    }
}

/// A deterministic RNG ([`Rng`]): fills buffers with an incrementing (wrapping) byte counter
/// that starts at 1 and continues across calls. It is the RNG of [`FakeCrypto`] (a separate
/// instance per [`Random::from_entropy`] call).
pub struct FakeRng {
    counter: u8,
}

impl Default for FakeRng {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeRng {
    pub fn new() -> Self {
        Self { counter: 1 }
    }
}

impl Rng for FakeRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CryptoError> {
        for b in dest {
            *b = self.counter;
            self.counter = self.counter.wrapping_add(1);
        }
        Ok(())
    }

    /// Ignores `data`.
    fn stir_bytes(&mut self, _data: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
}

impl tpm2::crypto::Drbg for FakeRng {
    fn from_seed(_seed: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self::default())
    }
}

/// An RNG that fills every buffer with the octet `B` (and ignores stirred data).
#[derive(Default)]
pub struct ConstRng<const B: u8>;

impl<const B: u8> Rng for ConstRng<B> {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CryptoError> {
        dest.fill(B);
        Ok(())
    }

    fn stir_bytes(&mut self, _data: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
}

impl<const B: u8> tpm2::crypto::Drbg for ConstRng<B> {
    fn from_seed(_seed: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self)
    }
}

/// The fake crypto backend of most white-box tests (see [`impl_fake_crypto!`]), with
/// [`FakeRng`] as its RNG.
pub struct FakeCrypto;

/// A fake hash: XOR-folds the data into the output.
#[derive(Default)]
pub struct FakeHashCtx(pub Vec<u8>);

impl<const N: usize> HashState<N> for FakeHashCtx {
    fn init() -> Result<Self, CryptoError> {
        Ok(Self::default())
    }

    fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        self.0.extend_from_slice(data);
        Ok(())
    }

    fn finalize(&mut self, out: &mut [u8; N]) -> Result<(), CryptoError> {
        *out = [0u8; N];
        for (i, &b) in self.0.iter().enumerate() {
            out[i % N] ^= b;
        }
        Ok(())
    }
}

/// A fake HMAC (also used as the fake CMAC): XOR-folds the key and the data into the output and
/// mixes in their total length.
pub struct FakeHmacCtx(pub Vec<u8>);

impl FakeHmacCtx {
    fn fold<const N: usize>(&self, out: &mut [u8; N]) {
        *out = [0u8; N];
        for (i, &b) in self.0.iter().enumerate() {
            out[i % N] ^= b;
        }
        out[1] ^= self.0.len() as u8;
    }
}

impl<const N: usize> HmacState<N> for FakeHmacCtx {
    fn init(key: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(key.to_vec()))
    }

    fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        self.0.extend_from_slice(data);
        Ok(())
    }

    fn finalize(&mut self, out: &mut [u8; N]) -> Result<(), CryptoError> {
        self.fold(out);
        Ok(())
    }
}

impl<const K: usize> CmacState<K> for FakeHmacCtx {
    fn init(key: &[u8; K]) -> Result<Self, CryptoError> {
        Ok(Self(key.to_vec()))
    }

    fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        self.0.extend_from_slice(data);
        Ok(())
    }

    fn finalize(&mut self, out: &mut Block) -> Result<(), CryptoError> {
        self.fold(out);
        Ok(())
    }
}

/// The fake symmetric cipher (AES), for both directions and every mode: XORs the data with the
/// repeated key and the repeated IV (all zeros for ECB, which has no IV). The IV is left
/// unchanged (also after a partial final CFB block), so the chaining value returned (`ivOut`)
/// equals the IV passed in.
pub struct FakeSym<const K: usize>([u8; K]);

impl<const K: usize> FakeSym<K> {
    fn xor(&self, iv: &Block, data: &mut [u8]) -> Result<(), CryptoError> {
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= self.0[i % K] ^ iv[i % 16];
        }
        Ok(())
    }
}

impl<const K: usize> SymmetricState<K> for FakeSym<K> {
    fn init(key: &[u8; K]) -> Result<Self, CryptoError> {
        Ok(Self(*key))
    }
    fn ctr(&self, iv: &mut Block, data: &mut [u8]) -> Result<(), CryptoError> {
        self.xor(iv, data)
    }
    fn ofb(&self, iv: &mut Block, data: &mut [u8]) -> Result<(), CryptoError> {
        self.xor(iv, data)
    }
    fn cbc(&self, _dir: Direction, iv: &mut Block, data: &mut [Block]) -> Result<(), CryptoError> {
        self.xor(iv, data.as_flattened_mut())
    }
    fn cfb(&self, _dir: Direction, iv: &mut Block, data: &mut [u8]) -> Result<(), CryptoError> {
        self.xor(iv, data)
    }
    fn ecb(&self, _dir: Direction, data: &mut [Block]) -> Result<(), CryptoError> {
        self.xor(&[0; 16], data.as_flattened_mut())
    }
    /// Like [`default_crypt`], but without zeroing the IV after a partial final CFB block.
    fn crypt(&self, dir: Direction, input: CipherInput<'_>) -> Result<(), CryptoError> {
        match input {
            CipherInput::Cfb(iv, data) => self.cfb(dir, iv, data),
            input => default_crypt(self, dir, input),
        }
    }
}

/// The fake signature of `digest` in `out`: `0x5a` octets XORed with the digest folded into
/// `out`.
fn fake_signature(digest: &[u8], out: &mut [u8]) {
    out.fill(0x5a);
    let len = out.len();
    for (i, &b) in digest.iter().enumerate() {
        out[i % len] ^= b;
    }
}

/// A fake RSA public key: the modulus and the exponent, accepted as they are.
#[derive(Clone)]
pub struct FakeRsaPublic<const M: usize> {
    pub n: [u8; M],
    pub e: u32,
}

/// A fake RSA private key: every modulus/prime pair is accepted.
///
/// * Generated keys have the modulus `0xcc..` and the prime `0xdd..`.
/// * The raw operations are the identity. The dispatch functions encode OAEP, RSAES-PKCS1-v1_5
///   and PSS themselves (`tpm2::crypto::rsa_oaep_encode` and so on, then the raw operation), so
///   the OAEP and RSAES decryptions and the RSAPSS verification decode those standard encodings
///   with the fake hash ([`fake_digest`]). The backend's own OAEP and RSAES encryptions copy the
///   message, left-aligned and zero padded to the modulus size.
/// * RSASSA signatures are [`fake_signature`]s of the modulus size; verification accepts exactly
///   those.
pub struct FakeRsaKey<const M: usize, const P: usize> {
    public: FakeRsaPublic<M>,
    pub p: [u8; P],
}

/// The fake hash ([`FakeHashCtx`]) of the concatenation of `parts` with `len` octets.
pub fn fake_digest(len: usize, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = alloc::vec![0u8; len];
    for (i, &b) in parts.iter().flat_map(|p| p.iter()).enumerate() {
        out[i % len] ^= b;
    }
    out
}

/// `MGF1(seed, len)` with the fake hash of `h_len` octets.
fn fake_mgf1(h_len: usize, seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter = 0u32;
    while out.len() < len {
        out.extend(fake_digest(h_len, &[seed, &counter.to_be_bytes()]));
        counter += 1;
    }
    out.truncate(len);
    out
}

/// EME-OAEP decoding (RFC 8017, 7.1.2 step 3) of `em` with the fake hash of `h_len` octets.
fn fake_oaep_decode(h_len: usize, label: &[u8], em: &[u8]) -> Option<Vec<u8>> {
    if em.len() < 2 * h_len + 2 {
        return None;
    }
    let (masked_seed, masked_db) = em[1..].split_at(h_len);
    let seed: Vec<u8> = masked_seed
        .iter()
        .zip(fake_mgf1(h_len, masked_db, h_len))
        .map(|(a, b)| a ^ b)
        .collect();
    let db: Vec<u8> = masked_db
        .iter()
        .zip(fake_mgf1(h_len, &seed, masked_db.len()))
        .map(|(a, b)| a ^ b)
        .collect();
    let rest = &db[h_len..];
    let one = rest.iter().position(|&b| b != 0)?;
    (em[0] == 0 && db[..h_len] == fake_digest(h_len, &[label])[..] && rest[one] == 1)
        .then(|| rest[one + 1..].to_vec())
}

/// EMSA-PSS verification (RFC 8017, 9.1.2; any salt length) of `em` for `digest` with the fake
/// hash of `h_len` octets.
fn fake_pss_verify(h_len: usize, digest: &[u8], em: &[u8]) -> bool {
    let m_len = em.len() - h_len - 1;
    let (masked_db, rest) = em.split_at(m_len);
    let (h, trailer) = rest.split_at(h_len);
    let mut db: Vec<u8> = masked_db
        .iter()
        .zip(fake_mgf1(h_len, h, m_len))
        .map(|(a, b)| a ^ b)
        .collect();
    db[0] &= 0x7f;
    let Some(one) = db.iter().position(|&b| b != 0) else {
        return false;
    };
    trailer == [0xbc]
        && db[one] == 1
        && fake_digest(h_len, &[&[0u8; 8], digest, &db[one + 1..]]) == h
}

fn fake_rsa_pad<const M: usize>(m: &[u8], out: &mut [u8; M]) -> Result<Option<()>, CryptoError> {
    if m.len() > M {
        return Ok(None);
    }
    out.fill(0);
    out[..m.len()].copy_from_slice(m);
    Ok(Some(()))
}

impl<const M: usize, const P: usize, R: tpm2::crypto::backend::Random> PrivateKey<M, P, R, u32>
    for FakeRsaKey<M, P>
{
    type PublicKey = FakeRsaPublic<M>;

    fn generate(_rng: &mut R::Rng, e: u32) -> Result<Self, CryptoError> {
        Ok(Self {
            public: FakeRsaPublic { n: [0xcc; M], e },
            p: [0xdd; P],
        })
    }
    fn generate_deterministic(_drbg: &mut R::Drbg, e: u32) -> Result<Self, CryptoError> {
        Ok(Self {
            public: FakeRsaPublic { n: [0xcc; M], e },
            p: [0xdd; P],
        })
    }
    fn load(public: FakeRsaPublic<M>, p: &[u8; P]) -> Result<Option<Self>, CryptoError> {
        Ok(Some(Self { public, p: *p }))
    }
    fn store(&self, out: &mut [u8; P]) -> Result<(), CryptoError> {
        *out = self.p;
        Ok(())
    }
    fn as_public(&self) -> &FakeRsaPublic<M> {
        &self.public
    }
    fn load_public(e: u32, n: &[u8; M]) -> Result<Option<FakeRsaPublic<M>>, CryptoError> {
        Ok(Some(FakeRsaPublic { n: *n, e }))
    }
    fn store_public(public: &FakeRsaPublic<M>, out: &mut [u8; M]) -> Result<(), CryptoError> {
        *out = public.n;
        Ok(())
    }
}

impl<const M: usize, const P: usize, R: tpm2::crypto::backend::Random> RsaKey<M, P, R>
    for FakeRsaKey<M, P>
{
    fn exponent(public: &FakeRsaPublic<M>) -> u32 {
        public.e
    }
    fn raw_encrypt(
        _public: &FakeRsaPublic<M>,
        m: &[u8; M],
        out: &mut [u8; M],
    ) -> Result<Option<()>, CryptoError> {
        *out = *m;
        Ok(Some(()))
    }
    fn raw_decrypt(
        &self,
        _rng: &mut R::Rng,
        c: &[u8; M],
        out: &mut [u8; M],
    ) -> Result<Option<()>, CryptoError> {
        *out = *c;
        Ok(Some(()))
    }
    fn oaep_encrypt(
        _public: &FakeRsaPublic<M>,
        _rng: &mut R::Rng,
        _hash: TpmiAlgHash,
        _label: &[u8],
        m: &[u8],
        out: &mut [u8; M],
    ) -> Result<Option<()>, CryptoError> {
        fake_rsa_pad(m, out)
    }
    fn oaep_decrypt(
        &self,
        _rng: &mut R::Rng,
        hash: TpmiAlgHash,
        label: &[u8],
        c: &[u8; M],
        out: &mut [u8; M],
    ) -> Result<Option<usize>, CryptoError> {
        Ok(fake_oaep_decode(hash.digest_size(), label, c).map(|m| {
            out[..m.len()].copy_from_slice(&m);
            m.len()
        }))
    }
    fn rsaes_encrypt(
        _public: &FakeRsaPublic<M>,
        _rng: &mut R::Rng,
        m: &[u8],
        out: &mut [u8; M],
    ) -> Result<Option<()>, CryptoError> {
        fake_rsa_pad(m, out)
    }
    fn rsaes_decrypt(
        &self,
        _rng: &mut R::Rng,
        c: &[u8; M],
        out: &mut [u8; M],
    ) -> Result<Option<usize>, CryptoError> {
        // `00 02 PS 00 M` with at least 8 octets of padding.
        let Some(zero) = c[2..].iter().position(|&b| b == 0).map(|i| i + 2) else {
            return Ok(None);
        };
        if c[..2] != [0, 2] || zero < 10 {
            return Ok(None);
        }
        let m = &c[zero + 1..];
        out[..m.len()].copy_from_slice(m);
        Ok(Some(m.len()))
    }
    fn rsassa_sign(
        &self,
        _rng: &mut R::Rng,
        digest: tpm2::TpmtHa<'_>,
        out: &mut [u8; M],
    ) -> Result<(), CryptoError> {
        fake_signature(digest.digest(), out);
        Ok(())
    }
    fn rsassa_verify(
        _public: &FakeRsaPublic<M>,
        digest: tpm2::TpmtHa<'_>,
        sig: &[u8; M],
    ) -> Result<bool, CryptoError> {
        let mut expected = [0u8; M];
        fake_signature(digest.digest(), &mut expected);
        Ok(*sig == expected)
    }
    fn rsapss_sign(
        &self,
        rng: &mut R::Rng,
        digest: tpm2::TpmtHa<'_>,
        out: &mut [u8; M],
    ) -> Result<(), CryptoError> {
        <Self as RsaKey<M, P, R>>::rsassa_sign(self, rng, digest, out)
    }
    fn rsapss_verify(
        _public: &FakeRsaPublic<M>,
        digest: tpm2::TpmtHa<'_>,
        sig: &[u8; M],
    ) -> Result<bool, CryptoError> {
        Ok(fake_pss_verify(digest.digest().len(), digest.digest(), sig))
    }
}

/// A fake ECC public key: the point `x || y`, accepted as it is.
#[derive(Clone)]
pub struct FakeEccPublic<const P: usize>(pub [u8; P]);

/// A fake ECC private key on a short-Weierstrass curve: every point and scalar is accepted.
///
/// * Generated keys have the point `0xcc..` and the scalar `0xdd..`.
/// * ECDH and the point multiplications report success without writing any output.
/// * ECDSA signatures are [`fake_signature`]s of `r || s`; verification accepts exactly those.
pub struct FakeEccKey<const C: usize, const P: usize> {
    public: FakeEccPublic<P>,
    pub d: [u8; C],
}

impl<const C: usize, const P: usize, R: tpm2::crypto::backend::Random> PrivateKey<P, C, R>
    for FakeEccKey<C, P>
{
    type PublicKey = FakeEccPublic<P>;

    fn generate(_rng: &mut R::Rng, _params: ()) -> Result<Self, CryptoError> {
        Ok(Self {
            public: FakeEccPublic([0xcc; P]),
            d: [0xdd; C],
        })
    }
    fn generate_deterministic(_drbg: &mut R::Drbg, _params: ()) -> Result<Self, CryptoError> {
        Ok(Self {
            public: FakeEccPublic([0xcc; P]),
            d: [0xdd; C],
        })
    }
    fn load(public: FakeEccPublic<P>, d: &[u8; C]) -> Result<Option<Self>, CryptoError> {
        Ok(Some(Self { public, d: *d }))
    }
    fn store(&self, out: &mut [u8; C]) -> Result<(), CryptoError> {
        *out = self.d;
        Ok(())
    }
    fn as_public(&self) -> &FakeEccPublic<P> {
        &self.public
    }
    fn load_public(_params: (), point: &[u8; P]) -> Result<Option<FakeEccPublic<P>>, CryptoError> {
        Ok(Some(FakeEccPublic(*point)))
    }
    fn store_public(public: &FakeEccPublic<P>, out: &mut [u8; P]) -> Result<(), CryptoError> {
        *out = public.0;
        Ok(())
    }
}

impl<const C: usize, const P: usize, R: tpm2::crypto::backend::Random> EccCurve<C, P, R>
    for FakeEccKey<C, P>
{
    fn ecdh(
        &self,
        _peer_public: &FakeEccPublic<P>,
        _out_x: &mut [u8; C],
        _out_y: &mut [u8; C],
    ) -> Result<Option<()>, CryptoError> {
        Ok(Some(()))
    }
    fn sign(
        &self,
        _rng: &mut R::Rng,
        digest: &[u8],
        out_r: &mut [u8; C],
        out_s: &mut [u8; C],
    ) -> Result<(), CryptoError> {
        let mut sig = [0u8; P];
        fake_signature(digest, &mut sig);
        out_r.copy_from_slice(&sig[..C]);
        out_s.copy_from_slice(&sig[C..]);
        Ok(())
    }
    fn verify(
        _public: &FakeEccPublic<P>,
        digest: &[u8],
        sig_r: &[u8; C],
        sig_s: &[u8; C],
    ) -> Result<bool, CryptoError> {
        let mut expected = [0u8; P];
        fake_signature(digest, &mut expected);
        Ok(expected[..C] == sig_r[..] && expected[C..] == sig_s[..])
    }
    fn mul_generator(
        _k: &[u8; C],
        _out_x: &mut [u8; C],
        _out_y: &mut [u8; C],
    ) -> Result<Option<()>, CryptoError> {
        Ok(Some(()))
    }
    fn mul_point(
        _point: &FakeEccPublic<P>,
        _k: &[u8; C],
        _out_x: &mut [u8; C],
        _out_y: &mut [u8; C],
    ) -> Result<Option<()>, CryptoError> {
        Ok(Some(()))
    }
}

/// Implements a fake crypto backend for `$t` with the RNG `$rng` (`Default + Rng`; both
/// [`Random::from_entropy`] and [`Random::from_seed`] return `<$rng>::default()`), where `$m`
/// names this module at the invocation site (`common` at a test crate root, `self` here):
/// [`Hash`] ([`FakeHashCtx`]), [`Hmac`] and [`Cmac`] ([`FakeHmacCtx`]), [`Symmetric`] (AES only,
/// [`FakeSym`]), [`Rsa`] ([`FakeRsaKey`]), [`Ecc`] (the short-Weierstrass curves,
/// [`FakeEccKey`]), no ML-DSA/ML-KEM, and [`Crypto`] (`KNOWN_ANSWER_TESTS = false`: the fake
/// algorithms fail the known-answer self tests).
#[macro_export]
macro_rules! impl_fake_crypto {
    ($m:ident, $t:ty, $rng:ty) => {
        impl tpm2::crypto::backend::Hash for $t {
            type Sha1 = $m::FakeHashCtx;
            type Sha256 = $m::FakeHashCtx;
            type Sha384 = $m::FakeHashCtx;
            type Sha512 = $m::FakeHashCtx;
            type Sm3_256 = $m::FakeHashCtx;
            type Sha3_256 = $m::FakeHashCtx;
            type Sha3_384 = $m::FakeHashCtx;
            type Sha3_512 = $m::FakeHashCtx;
        }
        impl tpm2::crypto::backend::Hmac for $t {
            type Sha1 = $m::FakeHmacCtx;
            type Sha256 = $m::FakeHmacCtx;
            type Sha384 = $m::FakeHmacCtx;
            type Sha512 = $m::FakeHmacCtx;
            type Sm3_256 = $m::FakeHmacCtx;
            type Sha3_256 = $m::FakeHmacCtx;
            type Sha3_384 = $m::FakeHmacCtx;
            type Sha3_512 = $m::FakeHmacCtx;
        }
        impl tpm2::crypto::backend::Cmac for $t {
            type Aes128 = $m::FakeHmacCtx;
            type Aes192 = $m::FakeHmacCtx;
            type Aes256 = $m::FakeHmacCtx;
            type Sm4_128 = $m::FakeHmacCtx;
            type Camellia128 = $m::FakeHmacCtx;
            type Camellia192 = $m::FakeHmacCtx;
            type Camellia256 = $m::FakeHmacCtx;
        }
        impl tpm2::crypto::backend::Symmetric for $t {
            type Aes128 = $m::FakeSym<16>;
            type Aes192 = $m::FakeSym<24>;
            type Aes256 = $m::FakeSym<32>;
            type Sm4_128 = !;
            type Camellia128 = !;
            type Camellia192 = !;
            type Camellia256 = !;
        }
        impl tpm2::crypto::backend::Rsa for $t {
            type Rsa1024 = $m::FakeRsaKey<128, 64>;
            type Rsa2048 = $m::FakeRsaKey<256, 128>;
            type Rsa3072 = $m::FakeRsaKey<384, 192>;
            type Rsa4096 = $m::FakeRsaKey<512, 256>;
        }
        impl tpm2::crypto::backend::Ecc for $t {
            type NistP192 = $m::FakeEccKey<24, 48>;
            type NistP224 = $m::FakeEccKey<28, 56>;
            type NistP256 = $m::FakeEccKey<32, 64>;
            type NistP384 = $m::FakeEccKey<48, 96>;
            type NistP521 = $m::FakeEccKey<66, 132>;
            type BNP256 = $m::FakeEccKey<32, 64>;
            type BNP638 = $m::FakeEccKey<80, 160>;
            type SM2P256 = $m::FakeEccKey<32, 64>;
            type BpP256R1 = $m::FakeEccKey<32, 64>;
            type BpP384R1 = $m::FakeEccKey<48, 96>;
            type BpP512R1 = $m::FakeEccKey<64, 128>;
            type Ed25519 = !;
            type Ed448 = !;
            type X25519 = !;
            type X448 = !;
        }
        impl tpm2::crypto::backend::Mldsa for $t {
            type Mldsa44 = !;
            type Mldsa65 = !;
            type Mldsa87 = !;
        }
        impl tpm2::crypto::backend::Mlkem for $t {
            type Mlkem512 = !;
            type Mlkem768 = !;
            type Mlkem1024 = !;
        }
        impl tpm2::crypto::backend::Random for $t {
            type Rng = $rng;
            type Drbg = $rng;
        }
        impl tpm2::crypto::Crypto for $t {
            /// Its algorithms are fakes, which fail the known-answer self tests.
            const KNOWN_ANSWER_TESTS: bool = false;

            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
            }
        }
    };
}

impl_fake_crypto!(self, FakeCrypto, FakeRng);

pub struct FakeStorage {
    data: std::vec::Vec<u8>,
    pub fail_on_write: bool,
}

impl Default for FakeStorage {
    fn default() -> Self {
        Self {
            data: std::vec![0; 65536],
            fail_on_write: false,
        }
    }
}

impl NvStorage for FakeStorage {
    fn capacity(&self) -> usize {
        self.data.len()
    }
    fn read_nv(&self, offset: usize, buffer: &mut [u8]) -> Result<usize, StorageError> {
        if offset >= self.data.len() {
            return Ok(0);
        }
        let end = std::cmp::min(offset + buffer.len(), self.data.len());
        let len = end - offset;
        buffer[..len].copy_from_slice(&self.data[offset..end]);
        Ok(len)
    }
    fn write_nv(&mut self, offset: usize, buffer: &[u8]) -> Result<usize, StorageError> {
        if self.fail_on_write {
            return Err(StorageError::HardwareError);
        }
        if offset + buffer.len() > self.data.len() {
            self.data.resize(offset + buffer.len(), 0);
        }
        self.data[offset..offset + buffer.len()].copy_from_slice(buffer);
        Ok(buffer.len())
    }
    fn flush(&mut self) -> Result<(), StorageError> {
        Ok(())
    }
}

std::thread_local! {
    static FAKE_TIMER_VAL: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[derive(Default, Clone, Copy)]
pub struct FakeTimer;

impl FakeTimer {
    pub fn new() -> Self {
        Self
    }
    pub fn set_time(&self, val: u64) {
        FAKE_TIMER_VAL.with(|c| c.set(val));
    }
    pub fn advance(&self, delta: u64) {
        FAKE_TIMER_VAL.with(|c| c.set(c.get() + delta));
    }
    pub fn get_time(&self) -> u64 {
        FAKE_TIMER_VAL.with(|c| c.get())
    }
}

impl TpmTimer for FakeTimer {
    fn timer_read(&self) -> u64 {
        FAKE_TIMER_VAL.with(|c| c.get())
    }
}

pub fn marshal_to_slice<M: tpm2::Marshal>(item: &M, buf: &mut [u8]) -> usize
where
    for<'a> &'a mut <M as tpm2::Marshal>::MaxBuffer: TryFrom<&'a mut [u8]>,
{
    let mut tmp = [0u8; 8192];
    let slice: &mut <M as tpm2::Marshal>::MaxBuffer =
        (&mut tmp[..M::MAX_SIZE]).try_into().ok().unwrap();
    let len = item.marshal(slice);
    buf[..len].copy_from_slice(&tmp[..len]);
    len
}

/// The [`FakePlatform`] backed by the real test crypto backend and the fake storage/timer.
pub type RealCryptoPlatform<'a> =
    FakePlatform<'a, TestCryptoProvider, &'a mut FakeStorage, FakeTimer>;

/// The [`tpm2_engine::State`] for [`RealCryptoPlatform`].
pub type RealCryptoState<'a> = tpm2_engine::State<RealCryptoPlatform<'a>>;

/// An [`tpm2_engine::Engine`] backed by the real test crypto backend and the
/// fake storage/timer/RNG.
pub type RealCryptoEngine<'a, 'b> = tpm2_engine::Engine<'a, RealCryptoPlatform<'b>>;

/// Builds a [`RealCryptoEngine`] from `platform` and `state` and runs
/// `TPM2_Startup(TPM_SU_CLEAR)`, so white-box tests can drive real commands
/// while still being able to inspect and modify the internal state.
pub fn setup_real_crypto_tpm<'a, 'b>(
    platform: &'a mut RealCryptoPlatform<'b>,
    state: &'a mut RealCryptoState<'b>,
) -> RealCryptoEngine<'a, 'b> {
    let mut tpm = tpm2_engine::Engine::init(platform, state);
    tpm.init_storage();
    tpm.state_mut().nv_available = true;
    tpm.state_mut().locality = 0;
    tpm.state_mut().g_nv_ok = true;

    let startup = [0x80, 0x01, 0, 0, 0, 0x0c, 0, 0, 0x01, 0x44, 0, 0];
    let mut rsp = [0u8; tpm2_engine::MAX_RESPONSE_SIZE];
    let rsp_slice = tpm.execute_command(tpm2::Locality::ZERO, &startup, &mut rsp);
    assert_eq!(&rsp_slice[6..10], &[0, 0, 0, 0], "TPM2_Startup failed");
    tpm
}

/// Marshals `auths` back to back (the authorization area, without its size).
///
/// This is a separate, non-generic function so that the generic bounds of
/// [`execute_command`] do not interfere with resolving the bounds of
/// [`marshal_to_slice`] for [`tpm2::TpmsAuthCommand`].
fn marshal_auth_area(auths: &[tpm2::TpmsAuthCommand]) -> Vec<u8> {
    let mut buf = [0u8; 8192];
    let mut area = Vec::new();
    for auth in auths {
        let len = marshal_to_slice(auth, &mut buf);
        area.extend_from_slice(&buf[..len]);
    }
    area
}

/// Marshals `cmd` (its handle area, the given authorization area, then its
/// parameters), executes it on `tpm`, and unmarshals the response (its handle
/// area, then its parameters, ignoring any response auth area).
///
/// The command carries its handles and the returned response carries its
/// response handles (e.g. `rsp.object_handle`).
///
/// Returns the raw response code on failure.
pub fn execute_command<C: tpm2::commands::Command, P: tpm2_engine::Platform>(
    tpm: &mut tpm2_engine::Engine<'_, P>,
    cmd: &C,
    auths: &[tpm2::TpmsAuthCommand],
) -> Result<C::Response<'static>, u32>
where
    for<'b> &'b mut <C as tpm2::Marshal>::MaxBuffer: TryFrom<&'b mut [u8]>,
{
    use tpm2::Unmarshal;
    use tpm2::commands::{Response, UnmarshalResponse};

    let mut req = Vec::new();
    req.extend_from_slice(
        &(if auths.is_empty() {
            0x8001u16
        } else {
            0x8002u16
        })
        .to_be_bytes(),
    );
    req.extend_from_slice(&[0u8; 4]); // commandSize, patched below
    req.extend_from_slice(&C::CMD_CODE.code().to_be_bytes());
    for handle in cmd.handles().as_ref() {
        req.extend_from_slice(&handle.handle().0.to_be_bytes());
    }
    if !auths.is_empty() {
        let area = marshal_auth_area(auths);
        req.extend_from_slice(&(area.len() as u32).to_be_bytes());
        req.extend_from_slice(&area);
    }
    let mut buf = [0u8; 8192];
    let len = marshal_to_slice(cmd, &mut buf);
    req.extend_from_slice(&buf[..len]);
    let size = req.len() as u32;
    req[2..6].copy_from_slice(&size.to_be_bytes());

    let mut rsp = [0u8; tpm2_engine::MAX_RESPONSE_SIZE];
    let rsp_slice = tpm.execute_command(tpm2::Locality::ZERO, &req, &mut rsp);
    let rc = u32::from_be_bytes(rsp_slice[6..10].try_into().unwrap());
    if rc != 0 {
        return Err(rc);
    }
    let body: &'static [u8] = Vec::leak(rsp_slice[10..].to_vec());
    let mut slice = body;
    let resp_handle =
        <<C::Response<'static> as Response>::Handle as Unmarshal>::unmarshal(&mut slice)
            .expect("response handle");
    if rsp_slice[0..2] == 0x8002u16.to_be_bytes() {
        let _param_size = u32::unmarshal(&mut slice).expect("parameterSize");
    }
    let resp =
        <C::Response<'static>>::unmarshal(resp_handle, &mut slice).expect("response parameters");
    Ok(resp)
}

/// A password authorization (`TPM_RS_PW`) carrying `auth`.
pub fn password_auth(auth: &'static [u8]) -> tpm2::TpmsAuthCommand<'static> {
    tpm2::TpmsAuthCommand {
        session_handle: Handle::RS_PW,
        nonce: Tpm2bNonce::default(),
        session_attributes: tpm2::TpmaSession(0),
        hmac: tpm2::Tpm2bAuth::from_bytes(auth).unwrap(),
    }
}

/// The context integrity hash of the engine (`CONTEXT_INTEGRITY_HASH_ALG`): the strongest
/// implemented hash (SHA-512, or SHA-384 without it), or SHA-256 with `context-hash-sha256`.
#[allow(dead_code)]
pub fn context_integrity_hash_alg() -> tpm2::TpmiAlgHash {
    if cfg!(feature = "context-hash-sha256") {
        tpm2::TpmiAlgHash::Sha256
    } else {
        tpm2::TpmiAlgHash::try_from(tpm2::Alg::SHA512).unwrap_or(tpm2::TpmiAlgHash::Sha384)
    }
}

/// A [`FakePlatform`] over the fake components whose NV data structure is an owned
/// [`FakeStorage`], for tests of a standalone [`TestState`].
#[allow(dead_code)]
pub type TestPlatform = FakePlatform<'static, FakeCrypto, FakeStorage, FakeTimer>;

/// A standalone TPM state ([`tpm2_engine::State`]) over [`TestPlatform`]; its
/// [`Default`](tpm2_engine::State::default) has a fresh [`FakeStorage`].
#[allow(dead_code)]
pub type TestState = tpm2_engine::State<TestPlatform>;

/// A test platform that borrows its components (every platform crate defines its own
/// platform type; the engine's tests use this one).
///
/// `I` is the [`tpm2_engine::Platform::IndexState`] of the TPM, held in [`tpm2_engine::State`]
/// and borrowed by [`tpm2_engine::Engine`]; typically an NV medium or a mutable reference to one.
#[allow(dead_code)]
pub struct FakePlatform<'a, C, I, T>
where
    C: tpm2::crypto::Crypto,
    I: IndexState,
    T: TpmTimer,
{
    /// Cryptography backend ([`Crypto`]). The backend's interfaces are static (its
    /// algorithms are associated types); the reference only selects and borrows it.
    pub crypto: &'a mut C,
    /// Monotonic timer.
    pub timer: &'a mut T,
    /// Whether the platform provides the reference platform's dummy firmware secrets
    /// ([`tpm2_engine::Platform::firmware_secret`], [`tpm2_engine::Platform::firmware_svn_secret`]),
    /// enabling the firmware-limited and SVN-limited hierarchies; `false` by default
    /// ([`FakePlatform::new`]).
    pub limited_hierarchies: bool,
    /// Secure channel information of the TPM's secure transport layer
    /// ([`tpm2_engine::Platform::secure_channel`]); `None` by default ([`FakePlatform::new`]).
    pub secure_channel: Option<&'a (dyn SecureChannel + Sync)>,
    /// Immutable platform information ([`tpm2_engine::Platform::info`]); [`tpm2_engine::PlatformInfo::DEFAULT`] by default
    /// ([`FakePlatform::new`]).
    pub info: tpm2_engine::PlatformInfo,
    /// The TPM's random number generator that [`tpm2_engine::Platform::crypto_rng`] returns
    /// ([`FakePlatform::with_crypto_rng`]); `None` (the
    /// default) is a new generator of the backend ([`tpm2::crypto::Random::from_entropy`]).
    pub crypto_rng: Option<<C as tpm2::crypto::backend::Random>::Rng>,
    /// The type of the TPM's NV data structure ([`tpm2_engine::Platform::IndexState`]).
    index: PhantomData<fn() -> I>,
}

#[allow(dead_code)]
impl<'a, C, I, T> FakePlatform<'a, C, I, T>
where
    C: tpm2::crypto::Crypto,
    I: IndexState,
    T: TpmTimer,
{
    /// Constructs a new `FakePlatform` from mutable references to hardware providers.
    pub fn new(crypto: &'a mut C, timer: &'a mut T) -> Self {
        Self {
            crypto,
            timer,
            limited_hierarchies: false,
            secure_channel: None,
            info: tpm2_engine::PlatformInfo::DEFAULT,
            crypto_rng: None,
            index: PhantomData,
        }
    }

    /// Gives the TPM the random number generator `rng` (see
    /// [`tpm2_engine::Platform::crypto_rng`]).
    pub fn with_crypto_rng(mut self, rng: <C as tpm2::crypto::backend::Random>::Rng) -> Self {
        self.crypto_rng = Some(rng);
        self
    }

    /// Gives the TPM the running firmware `firmware` with the reference platform's dummy
    /// firmware secrets, enabling the firmware-limited and SVN-limited hierarchies (see
    /// [`tpm2_engine::Platform::firmware_secret`]).
    pub fn with_firmware(mut self, firmware: tpm2_engine::Firmware) -> Self {
        self.set_firmware(firmware);
        self
    }

    /// Installs the running firmware `firmware` (with the reference platform's dummy firmware
    /// secrets), like [`Self::with_firmware`]; a firmware update of the platform.
    pub fn set_firmware(&mut self, firmware: tpm2_engine::Firmware) {
        self.info.firmware = firmware;
        self.limited_hierarchies = true;
    }

    /// Gives the TPM the secure transport layer `secure_channel` (see
    /// [`tpm2_engine::Platform::secure_channel`]).
    pub fn with_secure_channel(mut self, secure_channel: &'a (dyn SecureChannel + Sync)) -> Self {
        self.secure_channel = Some(secure_channel);
        self
    }

    /// Gives the TPM the platform information `info` (see [`tpm2_engine::Platform::info`]).
    pub fn with_info(mut self, info: tpm2_engine::PlatformInfo) -> Self {
        self.info = info;
        self
    }
}

impl<C, I, T> tpm2_engine::Platform for FakePlatform<'_, C, I, T>
where
    C: tpm2::crypto::Crypto,
    I: IndexState,
    T: TpmTimer,
{
    type Crypto = C;
    type Timer = T;
    type PcrState = tpm2_engine::pcr::PlatformPcrState;
    type IndexState = I;

    fn info(&self) -> &tpm2_engine::PlatformInfo {
        &self.info
    }

    fn timer(&self) -> &T {
        self.timer
    }

    fn crypto_rng(
        &mut self,
    ) -> Result<<C as tpm2::crypto::backend::Random>::Rng, tpm2::crypto::CryptoError> {
        match self.crypto_rng.take() {
            Some(rng) => Ok(rng),
            None => Ok(Default::default()),
        }
    }

    fn firmware_secret(
        &self,
        out: &mut [u8],
    ) -> Result<usize, tpm2::platform::FirmwareSecretUnavailable> {
        if !self.limited_hierarchies {
            return Err(tpm2::platform::FirmwareSecretUnavailable);
        }
        Ok(dummy_firmware_secret(self.info.firmware.hash, out))
    }

    fn firmware_svn_secret(
        &self,
        svn: u16,
        out: &mut [u8],
    ) -> Result<usize, tpm2::platform::FirmwareSecretUnavailable> {
        if !self.limited_hierarchies {
            return Err(tpm2::platform::FirmwareSecretUnavailable);
        }
        dummy_firmware_svn_secret(self.info.firmware.svn, svn, out)
    }

    fn secure_channel(&self) -> Option<&(dyn SecureChannel + Sync)> {
        self.secure_channel
    }
}

/// The *insecure* dummy Firmware Secret of the test platform (that of the TCG reference platform,
/// `_plat__GetTpmFirmwareSecret`): the firmware `hash` repeated in little-endian byte order,
/// filling `out`.
fn dummy_firmware_secret(hash: u32, out: &mut [u8]) -> usize {
    let pattern = hash.to_le_bytes();
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = pattern[i % pattern.len()];
    }
    out.len()
}

/// The *insecure* dummy Firmware SVN Secret of `svn` of the test platform (that of the TCG
/// reference platform, `_plat__GetTpmFirmwareSvnSecret`): `svn` repeated in little-endian byte
/// order, filling `out`; available only for `svn <= current_svn`.
fn dummy_firmware_svn_secret(
    current_svn: u16,
    svn: u16,
    out: &mut [u8],
) -> Result<usize, tpm2::platform::FirmwareSecretUnavailable> {
    if svn > current_svn {
        return Err(tpm2::platform::FirmwareSecretUnavailable);
    }
    let pattern = svn.to_le_bytes();
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = pattern[i % pattern.len()];
    }
    Ok(out.len())
}
