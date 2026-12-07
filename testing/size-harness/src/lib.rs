//! Shared `#![no_std]` stub cryptography backend for `tpm2-size-harness`.
//!
//! Provides a minimal inhabited [`tpm2::crypto::Crypto`] implementation using
//! [`core::hint::black_box`] so LTO preserves all enabled `tpm2::crypto`
//! dispatch variants without pulling external cryptographic crates into the
//! measured ELFs.

#![no_std]
#![deny(unsafe_code)]
#![forbid(unreachable_pub)]

use core::hint::black_box;

use tpm2::TpmiAlgHash;
use tpm2::crypto::backend::{
    Cmac, CmacState, Ecc, EccCurve, EdwardsCurve, Hash, HashState, Hmac, HmacState, Mldsa,
    MldsaKey, Mlkem, MlkemKey, MontgomeryCurve, PrivateKey, Random, Rsa, RsaKey, Symmetric,
    SymmetricState,
};
use tpm2::crypto::{Block, Crypto, CryptoError, Direction, Drbg, Rng};

pub struct StubCrypto;
pub struct StubRng(u8);
pub struct StubState(u8);
pub struct StubKey(u8);
pub struct StubPub(u8);

#[inline(never)]
fn fill_opaque(tag: u8, out: &mut [u8]) -> Result<(), CryptoError> {
    if black_box(tag) == 0xff {
        return Err(CryptoError::Unsupported);
    }
    if let Some(first) = out.first_mut() {
        *first = black_box(tag);
    }
    black_box(out);
    Ok(())
}

#[inline(never)]
fn check_opaque(tag: u8, input: &[u8]) -> Result<bool, CryptoError> {
    if black_box(tag) == 0xff {
        return Err(CryptoError::Unsupported);
    }
    Ok(black_box(input.first().copied().unwrap_or(0)) == black_box(tag))
}

impl Default for StubRng {
    fn default() -> Self {
        Self(black_box(1))
    }
}

impl Rng for StubRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        fill_opaque(self.0, out)
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let _ = check_opaque(self.0, data)?;
        Ok(())
    }
}

impl Drbg for StubRng {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(black_box(seed.first().copied().unwrap_or(2))))
    }
}

impl Random for StubCrypto {
    type Rng = StubRng;
    type Drbg = StubRng;
}

impl<const DIGEST_SIZE: usize> HashState<DIGEST_SIZE> for StubState {
    fn init() -> Result<Self, CryptoError> {
        Ok(Self(black_box(DIGEST_SIZE as u8)))
    }

    fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let _ = check_opaque(self.0, data)?;
        Ok(())
    }

    fn finalize(&mut self, out: &mut [u8; DIGEST_SIZE]) -> Result<(), CryptoError> {
        fill_opaque(self.0, out)
    }
}

impl Hash for StubCrypto {
    type Sha1 = StubState;
    type Sha256 = StubState;
    type Sha384 = StubState;
    type Sha512 = StubState;
    type Sm3_256 = StubState;
    type Sha3_256 = StubState;
    type Sha3_384 = StubState;
    type Sha3_512 = StubState;
}

impl<const DIGEST_SIZE: usize> HmacState<DIGEST_SIZE> for StubState {
    fn init(key: &[u8]) -> Result<Self, CryptoError> {
        let _ = check_opaque(DIGEST_SIZE as u8, key)?;
        Ok(Self(black_box(DIGEST_SIZE as u8)))
    }

    fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let _ = check_opaque(self.0, data)?;
        Ok(())
    }

    fn finalize(&mut self, out: &mut [u8; DIGEST_SIZE]) -> Result<(), CryptoError> {
        fill_opaque(self.0, out)
    }
}

impl Hmac for StubCrypto {
    type Sha1 = StubState;
    type Sha256 = StubState;
    type Sha384 = StubState;
    type Sha512 = StubState;
    type Sm3_256 = StubState;
    type Sha3_256 = StubState;
    type Sha3_384 = StubState;
    type Sha3_512 = StubState;
}

impl<const KEY_SIZE: usize> CmacState<KEY_SIZE> for StubState {
    fn init(key: &[u8; KEY_SIZE]) -> Result<Self, CryptoError> {
        let _ = check_opaque(KEY_SIZE as u8, key)?;
        Ok(Self(black_box(KEY_SIZE as u8)))
    }

    fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let _ = check_opaque(self.0, data)?;
        Ok(())
    }

    fn finalize(&mut self, out: &mut Block) -> Result<(), CryptoError> {
        fill_opaque(self.0, out)
    }
}

impl Cmac for StubCrypto {
    type Aes128 = StubState;
    type Aes192 = StubState;
    type Aes256 = StubState;
    type Sm4_128 = StubState;
    type Camellia128 = StubState;
    type Camellia192 = StubState;
    type Camellia256 = StubState;
}

impl<const KEY_SIZE: usize> SymmetricState<KEY_SIZE> for StubState {
    fn init(key: &[u8; KEY_SIZE]) -> Result<Self, CryptoError> {
        let _ = check_opaque(KEY_SIZE as u8, key)?;
        Ok(Self(black_box(KEY_SIZE as u8)))
    }

    fn ctr(&self, iv: &mut Block, data: &mut [u8]) -> Result<(), CryptoError> {
        fill_opaque(self.0, iv)?;
        fill_opaque(self.0, data)
    }

    fn ofb(&self, iv: &mut Block, data: &mut [u8]) -> Result<(), CryptoError> {
        fill_opaque(self.0, iv)?;
        fill_opaque(self.0, data)
    }

    fn cbc(&self, dir: Direction, iv: &mut Block, data: &mut [Block]) -> Result<(), CryptoError> {
        let _ = black_box(dir);
        if let Some(first) = data.first_mut() {
            fill_opaque(self.0, first)?;
        }
        fill_opaque(self.0, iv)
    }

    fn cfb(&self, dir: Direction, iv: &mut Block, data: &mut [u8]) -> Result<(), CryptoError> {
        let _ = black_box(dir);
        fill_opaque(self.0, iv)?;
        fill_opaque(self.0, data)
    }

    fn ecb(&self, dir: Direction, data: &mut [Block]) -> Result<(), CryptoError> {
        let _ = black_box(dir);
        if let Some(first) = data.first_mut() {
            fill_opaque(self.0, first)?;
        }
        Ok(())
    }
}

impl Symmetric for StubCrypto {
    type Aes128 = StubState;
    type Aes192 = StubState;
    type Aes256 = StubState;
    type Sm4_128 = StubState;
    type Camellia128 = StubState;
    type Camellia192 = StubState;
    type Camellia256 = StubState;
}

impl<const PUB_SIZE: usize, const PRIV_SIZE: usize, P>
    PrivateKey<PUB_SIZE, PRIV_SIZE, StubCrypto, P> for StubKey
{
    type PublicKey = StubPub;

    fn generate(rng: &mut StubRng, params: P) -> Result<Self, CryptoError> {
        let _ = black_box(&params);
        Ok(Self(black_box(rng.0 ^ (PUB_SIZE as u8))))
    }

    fn generate_deterministic(drbg: &mut StubRng, params: P) -> Result<Self, CryptoError> {
        let _ = black_box(&params);
        Ok(Self(black_box(drbg.0 ^ (PUB_SIZE as u8))))
    }

    fn load(
        public: Self::PublicKey,
        private: &[u8; PRIV_SIZE],
    ) -> Result<Option<Self>, CryptoError> {
        if check_opaque(public.0, private)? {
            Ok(Some(Self(public.0)))
        } else {
            Ok(None)
        }
    }

    fn store(&self, out: &mut [u8; PRIV_SIZE]) -> Result<(), CryptoError> {
        fill_opaque(self.0, out)
    }

    fn as_public(&self) -> &Self::PublicKey {
        const PUB_REF: StubPub = StubPub(0);
        let _ = black_box(self.0);
        &PUB_REF
    }

    fn load_public(params: P, public: &[u8; PUB_SIZE]) -> Result<Option<StubPub>, CryptoError> {
        let _ = black_box(&params);
        if check_opaque(PUB_SIZE as u8, public)? {
            Ok(Some(StubPub(PUB_SIZE as u8)))
        } else {
            Ok(None)
        }
    }

    fn store_public(public: &StubPub, out: &mut [u8; PUB_SIZE]) -> Result<(), CryptoError> {
        fill_opaque(public.0, out)
    }
}

impl<const MOD_SIZE: usize, const PRIME_SIZE: usize> RsaKey<MOD_SIZE, PRIME_SIZE, StubCrypto>
    for StubKey
{
    fn exponent(public: &StubPub) -> u32 {
        u32::from(black_box(public.0)) | 0x10001
    }

    fn raw_encrypt(
        public: &StubPub,
        m: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        let _ = check_opaque(public.0, m)?;
        fill_opaque(public.0, out).map(Some)
    }

    fn raw_decrypt(
        &self,
        rng: &mut StubRng,
        c: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        let _ = check_opaque(rng.0, c)?;
        fill_opaque(self.0, out).map(Some)
    }

    fn oaep_encrypt(
        public: &StubPub,
        rng: &mut StubRng,
        hash: TpmiAlgHash,
        label: &[u8],
        m: &[u8],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        let _ = (black_box(hash), black_box(label), check_opaque(rng.0, m)?);
        fill_opaque(public.0, out).map(Some)
    }

    fn oaep_decrypt(
        &self,
        rng: &mut StubRng,
        hash: TpmiAlgHash,
        label: &[u8],
        c: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<usize>, CryptoError> {
        let _ = (black_box(hash), black_box(label), check_opaque(rng.0, c)?);
        fill_opaque(self.0, out)?;
        Ok(Some(black_box(16)))
    }

    fn rsaes_encrypt(
        public: &StubPub,
        rng: &mut StubRng,
        m: &[u8],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        let _ = check_opaque(rng.0, m)?;
        fill_opaque(public.0, out).map(Some)
    }

    fn rsaes_decrypt(
        &self,
        rng: &mut StubRng,
        c: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<usize>, CryptoError> {
        let _ = check_opaque(rng.0, c)?;
        fill_opaque(self.0, out)?;
        Ok(Some(black_box(16)))
    }

    fn rsassa_sign(
        &self,
        rng: &mut StubRng,
        digest: tpm2::TpmtHa<'_>,
        out: &mut [u8; MOD_SIZE],
    ) -> Result<(), CryptoError> {
        let _ = (black_box(rng.0), black_box(digest));
        fill_opaque(self.0, out)
    }

    fn rsassa_verify(
        public: &StubPub,
        digest: tpm2::TpmtHa<'_>,
        sig: &[u8; MOD_SIZE],
    ) -> Result<bool, CryptoError> {
        let _ = black_box(digest);
        check_opaque(public.0, sig)
    }

    fn rsapss_sign(
        &self,
        rng: &mut StubRng,
        digest: tpm2::TpmtHa<'_>,
        out: &mut [u8; MOD_SIZE],
    ) -> Result<(), CryptoError> {
        let _ = (black_box(rng.0), black_box(digest));
        fill_opaque(self.0, out)
    }

    fn rsapss_verify(
        public: &StubPub,
        digest: tpm2::TpmtHa<'_>,
        sig: &[u8; MOD_SIZE],
    ) -> Result<bool, CryptoError> {
        let _ = black_box(digest);
        check_opaque(public.0, sig)
    }
}

impl Rsa for StubCrypto {
    type Rsa1024 = StubKey;
    type Rsa2048 = StubKey;
    type Rsa3072 = StubKey;
    type Rsa4096 = StubKey;
}

impl<const COORD_SIZE: usize, const POINT_SIZE: usize> EccCurve<COORD_SIZE, POINT_SIZE, StubCrypto>
    for StubKey
{
    fn ecdh(
        &self,
        peer_public: &StubPub,
        out_x: &mut [u8; COORD_SIZE],
        out_y: &mut [u8; COORD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        fill_opaque(self.0, out_x)?;
        fill_opaque(peer_public.0, out_y).map(Some)
    }

    fn sign(
        &self,
        rng: &mut StubRng,
        digest: &[u8],
        out_r: &mut [u8; COORD_SIZE],
        out_s: &mut [u8; COORD_SIZE],
    ) -> Result<(), CryptoError> {
        let _ = check_opaque(rng.0, digest)?;
        fill_opaque(self.0, out_r)?;
        fill_opaque(self.0, out_s)
    }

    fn verify(
        public: &StubPub,
        digest: &[u8],
        sig_r: &[u8; COORD_SIZE],
        sig_s: &[u8; COORD_SIZE],
    ) -> Result<bool, CryptoError> {
        let _ = (black_box(digest), black_box(sig_s));
        check_opaque(public.0, sig_r)
    }
}

impl<const KEY_SIZE: usize> EdwardsCurve<KEY_SIZE, StubCrypto> for StubKey {
    fn sign_message(
        &self,
        msg: &[&[u8]],
        out_r: &mut [u8; KEY_SIZE],
        out_s: &mut [u8; KEY_SIZE],
    ) -> Result<(), CryptoError> {
        let _ = black_box(msg);
        fill_opaque(self.0, out_r)?;
        fill_opaque(self.0, out_s)
    }

    fn sign_prehash(
        &self,
        prehash: &[u8; 64],
        out_r: &mut [u8; KEY_SIZE],
        out_s: &mut [u8; KEY_SIZE],
    ) -> Result<(), CryptoError> {
        let _ = check_opaque(self.0, prehash)?;
        fill_opaque(self.0, out_r)?;
        fill_opaque(self.0, out_s)
    }

    fn verify_message(
        public: &StubPub,
        msg: &[&[u8]],
        sig_r: &[u8; KEY_SIZE],
        sig_s: &[u8; KEY_SIZE],
    ) -> Result<bool, CryptoError> {
        let _ = (black_box(msg), black_box(sig_s));
        check_opaque(public.0, sig_r)
    }

    fn verify_prehash(
        public: &StubPub,
        prehash: &[u8; 64],
        sig_r: &[u8; KEY_SIZE],
        sig_s: &[u8; KEY_SIZE],
    ) -> Result<bool, CryptoError> {
        let _ = (black_box(prehash), black_box(sig_s));
        check_opaque(public.0, sig_r)
    }
}

impl<const KEY_SIZE: usize> MontgomeryCurve<KEY_SIZE, StubCrypto> for StubKey {
    fn ecdh(
        &self,
        peer_public: &StubPub,
        out_u: &mut [u8; KEY_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        fill_opaque(self.0 ^ peer_public.0, out_u).map(Some)
    }
}

impl Ecc for StubCrypto {
    type NistP192 = StubKey;
    type NistP224 = StubKey;
    type NistP256 = StubKey;
    type NistP384 = StubKey;
    type NistP521 = StubKey;
    type BNP256 = StubKey;
    type BNP638 = StubKey;
    type SM2P256 = StubKey;
    type BpP256R1 = StubKey;
    type BpP384R1 = StubKey;
    type BpP512R1 = StubKey;
    type Ed25519 = StubKey;
    type Ed448 = StubKey;
    type X25519 = StubKey;
    type X448 = StubKey;
}

impl<const PUB_SIZE: usize, const SIG_SIZE: usize> MldsaKey<PUB_SIZE, SIG_SIZE, StubCrypto>
    for StubKey
{
    fn sign_message(
        &self,
        rng: &mut StubRng,
        context: &[u8],
        msg: &[&[u8]],
        out_sig: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        let _ = (black_box(rng.0), black_box(context), black_box(msg));
        fill_opaque(self.0, out_sig)
    }

    fn verify_message(
        public: &StubPub,
        context: &[u8],
        msg: &[&[u8]],
        sig: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError> {
        let _ = (black_box(context), black_box(msg));
        check_opaque(public.0, sig)
    }

    fn sign_mu(
        &self,
        rng: &mut StubRng,
        mu: &[u8; 64],
        out_sig: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        let _ = check_opaque(rng.0, mu)?;
        fill_opaque(self.0, out_sig)
    }

    fn verify_mu(
        public: &StubPub,
        mu: &[u8; 64],
        sig: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError> {
        let _ = black_box(mu);
        check_opaque(public.0, sig)
    }

    fn sign_prehash(
        &self,
        rng: &mut StubRng,
        context: &[u8],
        digest: tpm2::TpmtHa<'_>,
        out_sig: &mut [u8; SIG_SIZE],
    ) -> Result<(), CryptoError> {
        let _ = (black_box(rng.0), black_box(context), black_box(digest));
        fill_opaque(self.0, out_sig)
    }

    fn verify_prehash(
        public: &StubPub,
        context: &[u8],
        digest: tpm2::TpmtHa<'_>,
        sig: &[u8; SIG_SIZE],
    ) -> Result<bool, CryptoError> {
        let _ = (black_box(context), black_box(digest));
        check_opaque(public.0, sig)
    }
}

impl Mldsa for StubCrypto {
    type Mldsa44 = StubKey;
    type Mldsa65 = StubKey;
    type Mldsa87 = StubKey;
}

impl<const PUB_SIZE: usize, const CT_SIZE: usize> MlkemKey<PUB_SIZE, CT_SIZE, StubCrypto>
    for StubKey
{
    fn encapsulate(
        public: &StubPub,
        rng: &mut StubRng,
        out_ct: &mut [u8; CT_SIZE],
        out_ss: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        fill_opaque(public.0, out_ct)?;
        fill_opaque(rng.0, out_ss)
    }

    fn decapsulate(&self, ct: &[u8; CT_SIZE], out_ss: &mut [u8; 32]) -> Result<(), CryptoError> {
        let _ = check_opaque(self.0, ct)?;
        fill_opaque(self.0, out_ss)
    }
}

impl Mlkem for StubCrypto {
    type Mlkem512 = StubKey;
    type Mlkem768 = StubKey;
    type Mlkem1024 = StubKey;
}

impl Crypto for StubCrypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        black_box(a) == black_box(b)
    }
}
