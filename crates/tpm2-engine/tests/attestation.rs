mod common;

use tpm2::commands::{
    ActivateCredential, Certify, CertifyCreation, GetSessionAuditDigest, MakeCredential, Quote,
    Shutdown, Startup,
};
use tpm2::crypto::{
    CryptoError, EccCoordBuffer, EccPrivateKey, EccPublicKey, MAX_ECC_COORD_BYTES, MldsaPrivateKey,
    MldsaPubKeyBuffer, MldsaPublicKey, MlkemPrivateKey, MlkemPubKeyBuffer, MlkemPublicKey, Rng,
    RsaPrivateKey, RsaPublicKey, backend::Random, hash, hmac, kdfa,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    AlgSym, Handle, Marshal, Name, NameBuf, ObjectHandle, Tpm2bData, Tpm2bDigest,
    Tpm2bEncryptedSecret, Tpm2bIdObject, TpmEccCurve, TpmGenerated, TpmSu, TpmaObject,
    TpmiAlgCipherMode, TpmiAlgHash, TpmiAlgSymMode, TpmiMldsaParms, TpmiMlkemParms, TpmiRsaKeyBits,
    TpmlPcrSelection, TpmsAttest, TpmsEccParms, TpmsMldsaParms, TpmsMlkemParms, TpmsPcrSelect,
    TpmsPcrSelection, TpmsRsaParms, TpmtEccScheme, TpmtHaBuf, TpmtKeyedHashScheme, TpmtRsaScheme,
    TpmtSigScheme, TpmtSignature, TpmtSymDefObject, TpmtTkCreation, TpmuAttest,
};
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::object::{AuthBuf, KeyedHashSecret, LoadedObject, ObjectKey, SequenceType};
use tpm2_engine::pcr::PcClientSha256Pcrs;
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{OrderlyState, PROOF_SIZE, PolicyState, Session, SessionKind, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};

/// Self-contained deterministic fake [`tpm2::crypto::Crypto`] backend for
/// `tpm2-engine` tests (not cryptographically secure).
mod mock_crypto {
    use tpm2::crypto::backend::{
        Cmac, Ecc, EccCurve, EdwardsCurve, Hash, HashState, Hmac, HmacState, Mldsa, MldsaKey,
        Mlkem, MlkemKey, PrivateKey, Random, Rsa, RsaKey, Symmetric, SymmetricState,
    };
    use tpm2::crypto::{Block, Crypto, CryptoError, Direction, Rng};
    use tpm2::{TpmiAlgHash, TpmtHa};

    use crate::common::TestRng;

    pub struct MockCrypto;

    impl Random for MockCrypto {
        type Rng = TestRng;
        type Drbg = TestRng;
    }

    /// Tiny deterministic sponge-like mixer for test digests and MACs.
    #[derive(Clone)]
    pub struct MockHash {
        state: [u64; 8],
        absorbed: u64,
    }

    impl MockHash {
        fn new(domain: u64) -> Self {
            let mut s = Self {
                state: [
                    0x243f_6a88_85a3_08d3 ^ domain,
                    0x1319_8a2e_0370_7344,
                    0xa409_3822_299f_31d0,
                    0x082e_fa98_ec4e_6c89,
                    0x4528_21e6_38d0_1377,
                    0xbe54_66cf_34e9_0c6c,
                    0xc0ac_29b7_c97c_50dd,
                    0x3f84_d5b5_b547_0917,
                ],
                absorbed: 0,
            };
            s.permute();
            s
        }

        fn permute(&mut self) {
            for r in 0u64..4 {
                for i in 0..8 {
                    let mut x = self.state[i]
                        .wrapping_add(self.state[(i + 1) % 8].rotate_left(13))
                        .wrapping_add(r.wrapping_mul(0x9e37_79b9_7f4a_7c15))
                        .wrapping_add(self.absorbed);
                    x ^= x >> 30;
                    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
                    x ^= x >> 27;
                    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
                    x ^= x >> 31;
                    self.state[i] = x;
                }
            }
        }

        fn absorb(&mut self, data: &[u8]) {
            for &b in data {
                let lane = (self.absorbed as usize) % 8;
                let shift = ((self.absorbed as usize / 8) % 8) * 8;
                self.state[lane] ^= (b as u64) << shift;
                self.absorbed = self.absorbed.wrapping_add(1);
                if self.absorbed.is_multiple_of(8) {
                    self.permute();
                }
            }
        }

        fn squeeze(&mut self, out: &mut [u8]) {
            self.state[0] ^= self.absorbed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            self.state[7] ^= out.len() as u64;
            self.permute();
            let mut pos = 0;
            while pos < out.len() {
                for lane in self.state {
                    for b in lane.to_le_bytes() {
                        if pos == out.len() {
                            return;
                        }
                        out[pos] = b;
                        pos += 1;
                    }
                }
                self.permute();
            }
        }

        fn one_shot(domain: u64, parts: &[&[u8]], out: &mut [u8]) {
            let mut h = Self::new(domain);
            for part in parts {
                h.absorb(&(part.len() as u64).to_le_bytes());
                h.absorb(part);
            }
            h.squeeze(out);
        }
    }

    impl<const DIGEST_SIZE: usize> HashState<DIGEST_SIZE> for MockHash {
        fn init() -> Result<Self, CryptoError> {
            Ok(Self::new(0x0100 | DIGEST_SIZE as u64))
        }

        fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
            self.absorb(data);
            Ok(())
        }

        fn finalize(&mut self, out: &mut [u8; DIGEST_SIZE]) -> Result<(), CryptoError> {
            self.squeeze(out);
            Ok(())
        }
    }

    impl Hash for MockCrypto {
        type Sha1 = MockHash;
        type Sha256 = MockHash;
        type Sha384 = MockHash;
        type Sha512 = MockHash;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }

    impl<const DIGEST_SIZE: usize> HmacState<DIGEST_SIZE> for MockHash {
        fn init(key: &[u8]) -> Result<Self, CryptoError> {
            let mut h = Self::new(0x0200 | DIGEST_SIZE as u64);
            h.absorb(&(key.len() as u64).to_le_bytes());
            h.absorb(key);
            h.permute();
            Ok(h)
        }

        fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
            self.absorb(data);
            Ok(())
        }

        fn finalize(&mut self, out: &mut [u8; DIGEST_SIZE]) -> Result<(), CryptoError> {
            self.squeeze(out);
            Ok(())
        }
    }

    impl Hmac for MockCrypto {
        type Sha1 = MockHash;
        type Sha256 = MockHash;
        type Sha384 = MockHash;
        type Sha512 = MockHash;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }

    impl Cmac for MockCrypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }

    pub struct MockAes<const KEY_SIZE: usize> {
        key: [u8; KEY_SIZE],
    }

    impl<const KEY_SIZE: usize> MockAes<KEY_SIZE> {
        fn encrypt_block(&self, block: &Block) -> Block {
            let mut out = [0u8; 16];
            MockHash::one_shot(0x0300 | KEY_SIZE as u64, &[&self.key, block], &mut out);
            out
        }
    }

    impl<const KEY_SIZE: usize> SymmetricState<KEY_SIZE> for MockAes<KEY_SIZE> {
        fn init(key: &[u8; KEY_SIZE]) -> Result<Self, CryptoError> {
            Ok(Self { key: *key })
        }

        fn ctr(&self, _: &mut Block, _: &mut [u8]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }

        fn ofb(&self, _: &mut Block, _: &mut [u8]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }

        fn cbc(&self, _: Direction, _: &mut Block, _: &mut [Block]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }

        fn cfb(&self, dir: Direction, iv: &mut Block, data: &mut [u8]) -> Result<(), CryptoError> {
            for chunk in data.chunks_mut(16) {
                let mask = self.encrypt_block(iv);
                match dir {
                    Direction::Encrypt => {
                        for (i, b) in chunk.iter_mut().enumerate() {
                            *b ^= mask[i];
                            iv[i] = *b;
                        }
                    }
                    Direction::Decrypt => {
                        for (i, b) in chunk.iter_mut().enumerate() {
                            let ct = *b;
                            *b = ct ^ mask[i];
                            iv[i] = ct;
                        }
                    }
                }
            }
            Ok(())
        }

        fn ecb(&self, _: Direction, _: &mut [Block]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
    }

    impl Symmetric for MockCrypto {
        type Aes128 = MockAes<16>;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }

    pub struct MockRsaPub {
        exponent: u32,
        modulus: [u8; 256],
    }

    pub struct MockRsaPriv {
        public: MockRsaPub,
        prime: [u8; 128],
    }

    fn expand_rsa_modulus(prime: &[u8; 128]) -> [u8; 256] {
        let mut modulus = [0u8; 256];
        MockHash::one_shot(0x0400, &[prime], &mut modulus);
        modulus[0] |= 0x80;
        modulus[255] |= 0x01;
        modulus
    }

    impl PrivateKey<256, 128, MockCrypto, u32> for MockRsaPriv {
        type PublicKey = MockRsaPub;

        fn generate(rng: &mut TestRng, exponent: u32) -> Result<Self, CryptoError> {
            let mut prime = [0u8; 128];
            rng.fill_bytes(&mut prime)?;
            let modulus = expand_rsa_modulus(&prime);
            Ok(Self {
                public: MockRsaPub { exponent, modulus },
                prime,
            })
        }

        fn generate_deterministic(drbg: &mut TestRng, exponent: u32) -> Result<Self, CryptoError> {
            Self::generate(drbg, exponent)
        }

        fn load(public: MockRsaPub, prime: &[u8; 128]) -> Result<Option<Self>, CryptoError> {
            if expand_rsa_modulus(prime) != public.modulus {
                return Ok(None);
            }
            Ok(Some(Self {
                public,
                prime: *prime,
            }))
        }

        fn store(&self, out: &mut [u8; 128]) -> Result<(), CryptoError> {
            *out = self.prime;
            Ok(())
        }

        fn as_public(&self) -> &MockRsaPub {
            &self.public
        }

        fn load_public(
            exponent: u32,
            public: &[u8; 256],
        ) -> Result<Option<MockRsaPub>, CryptoError> {
            if public[0] & 0x80 == 0 || public[255] & 1 == 0 {
                return Ok(None);
            }
            Ok(Some(MockRsaPub {
                exponent,
                modulus: *public,
            }))
        }

        fn store_public(public: &MockRsaPub, out: &mut [u8; 256]) -> Result<(), CryptoError> {
            *out = public.modulus;
            Ok(())
        }
    }

    impl RsaKey<256, 128, MockCrypto> for MockRsaPriv {
        fn exponent(public: &MockRsaPub) -> u32 {
            public.exponent
        }

        fn raw_encrypt(
            _: &MockRsaPub,
            _: &[u8; 256],
            _: &mut [u8; 256],
        ) -> Result<Option<()>, CryptoError> {
            Err(CryptoError::Unsupported)
        }

        fn raw_decrypt(
            &self,
            _: &mut TestRng,
            _: &[u8; 256],
            _: &mut [u8; 256],
        ) -> Result<Option<()>, CryptoError> {
            Err(CryptoError::Unsupported)
        }

        fn oaep_encrypt(
            public: &MockRsaPub,
            rng: &mut TestRng,
            hash: TpmiAlgHash,
            label: &[u8],
            m: &[u8],
            out: &mut [u8; 256],
        ) -> Result<Option<()>, CryptoError> {
            let hlen = hash.digest_size();
            if m.len() + 2 * hlen + 2 > 256 {
                return Ok(None);
            }
            // Format: [0x00, len, tag(32), mask(m), padding...] so ciphertext < modulus (MSB = 0).
            let mut nonce = [0u8; 16];
            rng.fill_bytes(&mut nonce)?;
            let mut keystream = [0u8; 256];
            let hash_id = (hash as u16).to_be_bytes();
            MockHash::one_shot(
                0x0401,
                &[&public.modulus, &hash_id, label, &nonce],
                &mut keystream,
            );
            let mut tag = [0u8; 32];
            MockHash::one_shot(
                0x0402,
                &[&public.modulus, &hash_id, label, &nonce, m],
                &mut tag,
            );
            out.fill(0);
            out[0] = 0x00;
            out[1] = m.len() as u8;
            out[2..18].copy_from_slice(&nonce);
            out[18..50].copy_from_slice(&tag);
            for (i, &b) in m.iter().enumerate() {
                out[50 + i] = b ^ keystream[i];
            }
            Ok(Some(()))
        }

        fn oaep_decrypt(
            &self,
            _: &mut TestRng,
            hash: TpmiAlgHash,
            label: &[u8],
            c: &[u8; 256],
            out: &mut [u8; 256],
        ) -> Result<Option<usize>, CryptoError> {
            if *c >= self.public.modulus || c[0] != 0x00 {
                return Ok(None);
            }
            let len = c[1] as usize;
            if 50 + len > 256 {
                return Ok(None);
            }
            let nonce = &c[2..18];
            let tag = &c[18..50];
            let hash_id = (hash as u16).to_be_bytes();
            let mut keystream = [0u8; 256];
            MockHash::one_shot(
                0x0401,
                &[&self.public.modulus, &hash_id, label, nonce],
                &mut keystream,
            );
            for i in 0..len {
                out[i] = c[50 + i] ^ keystream[i];
            }
            let mut expected_tag = [0u8; 32];
            MockHash::one_shot(
                0x0402,
                &[&self.public.modulus, &hash_id, label, nonce, &out[..len]],
                &mut expected_tag,
            );
            if tag != expected_tag {
                return Ok(None);
            }
            Ok(Some(len))
        }

        fn rsaes_encrypt(
            _: &MockRsaPub,
            _: &mut TestRng,
            _: &[u8],
            _: &mut [u8; 256],
        ) -> Result<Option<()>, CryptoError> {
            Err(CryptoError::Unsupported)
        }

        fn rsaes_decrypt(
            &self,
            _: &mut TestRng,
            _: &[u8; 256],
            _: &mut [u8; 256],
        ) -> Result<Option<usize>, CryptoError> {
            Err(CryptoError::Unsupported)
        }

        fn rsassa_sign(
            &self,
            _: &mut TestRng,
            digest: TpmtHa<'_>,
            out: &mut [u8; 256],
        ) -> Result<(), CryptoError> {
            let alg = (digest.hash_alg() as u16).to_be_bytes();
            MockHash::one_shot(0x0403, &[&self.public.modulus, &alg, digest.digest()], out);
            out[0] &= 0x7F;
            Ok(())
        }

        fn rsassa_verify(
            public: &MockRsaPub,
            digest: TpmtHa<'_>,
            sig: &[u8; 256],
        ) -> Result<bool, CryptoError> {
            let mut expected = [0u8; 256];
            let alg = (digest.hash_alg() as u16).to_be_bytes();
            MockHash::one_shot(
                0x0403,
                &[&public.modulus, &alg, digest.digest()],
                &mut expected,
            );
            expected[0] &= 0x7F;
            Ok(sig == &expected)
        }

        fn rsapss_sign(
            &self,
            _: &mut TestRng,
            digest: TpmtHa<'_>,
            out: &mut [u8; 256],
        ) -> Result<(), CryptoError> {
            let alg = (digest.hash_alg() as u16).to_be_bytes();
            MockHash::one_shot(0x0404, &[&self.public.modulus, &alg, digest.digest()], out);
            out[0] &= 0x7F;
            Ok(())
        }

        fn rsapss_verify(
            public: &MockRsaPub,
            digest: TpmtHa<'_>,
            sig: &[u8; 256],
        ) -> Result<bool, CryptoError> {
            let mut expected = [0u8; 256];
            let alg = (digest.hash_alg() as u16).to_be_bytes();
            MockHash::one_shot(
                0x0404,
                &[&public.modulus, &alg, digest.digest()],
                &mut expected,
            );
            expected[0] &= 0x7F;
            Ok(sig == &expected)
        }
    }

    impl Rsa for MockCrypto {
        type Rsa1024 = !;
        type Rsa2048 = MockRsaPriv;
        type Rsa3072 = !;
        type Rsa4096 = !;
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct MockP256Pub([u8; 64]);

    pub struct MockP256Priv {
        public: MockP256Pub,
        scalar: [u8; 32],
    }

    fn p256_point_from_scalar(scalar: &[u8; 32]) -> [u8; 64] {
        let mut pt = [0u8; 64];
        pt[..32].copy_from_slice(scalar);
        for i in 0..32 {
            pt[32 + i] = scalar[i] ^ 0xA5;
        }
        pt
    }

    impl PrivateKey<64, 32, MockCrypto> for MockP256Priv {
        type PublicKey = MockP256Pub;

        fn generate(rng: &mut TestRng, _: ()) -> Result<Self, CryptoError> {
            let mut scalar = [0u8; 32];
            rng.fill_bytes(&mut scalar)?;
            scalar[0] |= 1;
            let public = MockP256Pub(p256_point_from_scalar(&scalar));
            Ok(Self { public, scalar })
        }

        fn generate_deterministic(drbg: &mut TestRng, _: ()) -> Result<Self, CryptoError> {
            Self::generate(drbg, ())
        }

        fn load(public: MockP256Pub, private: &[u8; 32]) -> Result<Option<Self>, CryptoError> {
            if p256_point_from_scalar(private) != public.0 {
                return Ok(None);
            }
            Ok(Some(Self {
                public,
                scalar: *private,
            }))
        }

        fn store(&self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
            *out = self.scalar;
            Ok(())
        }

        fn as_public(&self) -> &MockP256Pub {
            &self.public
        }

        fn load_public(_: (), public: &[u8; 64]) -> Result<Option<MockP256Pub>, CryptoError> {
            let scalar: &[u8; 32] = public[..32].try_into().unwrap();
            if p256_point_from_scalar(scalar) != *public {
                return Ok(None);
            }
            Ok(Some(MockP256Pub(*public)))
        }

        fn store_public(public: &MockP256Pub, out: &mut [u8; 64]) -> Result<(), CryptoError> {
            *out = public.0;
            Ok(())
        }
    }

    impl EccCurve<32, 64, MockCrypto> for MockP256Priv {
        fn ecdh(
            &self,
            peer_public: &MockP256Pub,
            out_x: &mut [u8; 32],
            out_y: &mut [u8; 32],
        ) -> Result<Option<()>, CryptoError> {
            // Commutative combination so eph_priv.ecdh(parent_pub) == parent_priv.ecdh(eph_pub).
            for i in 0..32 {
                out_x[i] = self.scalar[i].wrapping_add(peer_public.0[i]);
                out_y[i] = out_x[i] ^ 0x5A;
            }
            Ok(Some(()))
        }

        fn sign(
            &self,
            _: &mut TestRng,
            digest: &[u8],
            out_r: &mut [u8; 32],
            out_s: &mut [u8; 32],
        ) -> Result<(), CryptoError> {
            MockHash::one_shot(0x0501, &[&self.public.0, digest], out_r);
            MockHash::one_shot(0x0502, &[&self.public.0, digest], out_s);
            Ok(())
        }

        fn verify(
            public: &MockP256Pub,
            digest: &[u8],
            sig_r: &[u8; 32],
            sig_s: &[u8; 32],
        ) -> Result<bool, CryptoError> {
            let mut r = [0u8; 32];
            let mut s = [0u8; 32];
            MockHash::one_shot(0x0501, &[&public.0, digest], &mut r);
            MockHash::one_shot(0x0502, &[&public.0, digest], &mut s);
            Ok(sig_r == &r && sig_s == &s)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct MockEd25519Pub([u8; 32]);

    pub struct MockEd25519Priv {
        public: MockEd25519Pub,
        seed: [u8; 32],
    }

    fn ed25519_pub_from_seed(seed: &[u8; 32]) -> [u8; 32] {
        let mut pub_bytes = [0u8; 32];
        MockHash::one_shot(0x0510, &[seed], &mut pub_bytes);
        pub_bytes
    }

    impl PrivateKey<32, 32, MockCrypto> for MockEd25519Priv {
        type PublicKey = MockEd25519Pub;

        fn generate(rng: &mut TestRng, _: ()) -> Result<Self, CryptoError> {
            let mut seed = [0u8; 32];
            rng.fill_bytes(&mut seed)?;
            let public = MockEd25519Pub(ed25519_pub_from_seed(&seed));
            Ok(Self { public, seed })
        }

        fn generate_deterministic(drbg: &mut TestRng, _: ()) -> Result<Self, CryptoError> {
            Self::generate(drbg, ())
        }

        fn load(public: MockEd25519Pub, seed: &[u8; 32]) -> Result<Option<Self>, CryptoError> {
            if ed25519_pub_from_seed(seed) != public.0 {
                return Ok(None);
            }
            Ok(Some(Self {
                public,
                seed: *seed,
            }))
        }

        fn store(&self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
            *out = self.seed;
            Ok(())
        }

        fn as_public(&self) -> &MockEd25519Pub {
            &self.public
        }

        fn load_public(_: (), public: &[u8; 32]) -> Result<Option<MockEd25519Pub>, CryptoError> {
            Ok(Some(MockEd25519Pub(*public)))
        }

        fn store_public(public: &MockEd25519Pub, out: &mut [u8; 32]) -> Result<(), CryptoError> {
            *out = public.0;
            Ok(())
        }
    }

    impl EdwardsCurve<32, MockCrypto> for MockEd25519Priv {
        fn sign_message(
            &self,
            msg: &[&[u8]],
            out_r: &mut [u8; 32],
            out_s: &mut [u8; 32],
        ) -> Result<(), CryptoError> {
            let mut h1 = MockHash::new(0x0511);
            h1.absorb(&self.public.0);
            for p in msg {
                h1.absorb(p);
            }
            h1.squeeze(out_r);
            let mut h2 = MockHash::new(0x0512);
            h2.absorb(&self.public.0);
            for p in msg {
                h2.absorb(p);
            }
            h2.squeeze(out_s);
            Ok(())
        }

        fn sign_prehash(
            &self,
            prehash: &[u8; 64],
            out_r: &mut [u8; 32],
            out_s: &mut [u8; 32],
        ) -> Result<(), CryptoError> {
            MockHash::one_shot(0x0513, &[&self.public.0, prehash], out_r);
            MockHash::one_shot(0x0514, &[&self.public.0, prehash], out_s);
            Ok(())
        }

        fn verify_message(
            public: &MockEd25519Pub,
            msg: &[&[u8]],
            sig_r: &[u8; 32],
            sig_s: &[u8; 32],
        ) -> Result<bool, CryptoError> {
            let mut r = [0u8; 32];
            let mut s = [0u8; 32];
            let mut h1 = MockHash::new(0x0511);
            h1.absorb(&public.0);
            for p in msg {
                h1.absorb(p);
            }
            h1.squeeze(&mut r);
            let mut h2 = MockHash::new(0x0512);
            h2.absorb(&public.0);
            for p in msg {
                h2.absorb(p);
            }
            h2.squeeze(&mut s);
            Ok(sig_r == &r && sig_s == &s)
        }

        fn verify_prehash(
            public: &MockEd25519Pub,
            prehash: &[u8; 64],
            sig_r: &[u8; 32],
            sig_s: &[u8; 32],
        ) -> Result<bool, CryptoError> {
            let mut r = [0u8; 32];
            let mut s = [0u8; 32];
            MockHash::one_shot(0x0513, &[&public.0, prehash], &mut r);
            MockHash::one_shot(0x0514, &[&public.0, prehash], &mut s);
            Ok(sig_r == &r && sig_s == &s)
        }
    }

    impl Ecc for MockCrypto {
        type NistP192 = !;
        type NistP224 = !;
        type NistP256 = MockP256Priv;
        type NistP384 = !;
        type NistP521 = !;
        type BNP256 = !;
        type BNP638 = !;
        type SM2P256 = !;
        type BpP256R1 = !;
        type BpP384R1 = !;
        type BpP512R1 = !;
        type Ed25519 = MockEd25519Priv;
        type Ed448 = !;
        type X25519 = !;
        type X448 = !;
    }

    pub struct MockMldsa44Pub([u8; 1312]);

    pub struct MockMldsa44Priv {
        public: MockMldsa44Pub,
        seed: [u8; 32],
    }

    fn mldsa44_pub_from_seed(seed: &[u8; 32]) -> [u8; 1312] {
        let mut pk = [0u8; 1312];
        MockHash::one_shot(0x0600, &[seed], &mut pk);
        pk
    }

    impl PrivateKey<1312, 32, MockCrypto> for MockMldsa44Priv {
        type PublicKey = MockMldsa44Pub;

        fn generate(rng: &mut TestRng, _: ()) -> Result<Self, CryptoError> {
            let mut seed = [0u8; 32];
            rng.fill_bytes(&mut seed)?;
            let public = MockMldsa44Pub(mldsa44_pub_from_seed(&seed));
            Ok(Self { public, seed })
        }

        fn generate_deterministic(drbg: &mut TestRng, _: ()) -> Result<Self, CryptoError> {
            Self::generate(drbg, ())
        }

        fn load(public: MockMldsa44Pub, seed: &[u8; 32]) -> Result<Option<Self>, CryptoError> {
            if mldsa44_pub_from_seed(seed) != public.0 {
                return Ok(None);
            }
            Ok(Some(Self {
                public,
                seed: *seed,
            }))
        }

        fn store(&self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
            *out = self.seed;
            Ok(())
        }

        fn as_public(&self) -> &MockMldsa44Pub {
            &self.public
        }

        fn load_public(_: (), public: &[u8; 1312]) -> Result<Option<MockMldsa44Pub>, CryptoError> {
            Ok(Some(MockMldsa44Pub(*public)))
        }

        fn store_public(public: &MockMldsa44Pub, out: &mut [u8; 1312]) -> Result<(), CryptoError> {
            *out = public.0;
            Ok(())
        }
    }

    impl MldsaKey<1312, 2420, MockCrypto> for MockMldsa44Priv {
        fn sign_message(
            &self,
            _: &mut TestRng,
            context: &[u8],
            msg: &[&[u8]],
            out_sig: &mut [u8; 2420],
        ) -> Result<(), CryptoError> {
            let mut h = MockHash::new(0x0601);
            h.absorb(&self.public.0);
            h.absorb(&(context.len() as u64).to_le_bytes());
            h.absorb(context);
            for p in msg {
                h.absorb(p);
            }
            h.squeeze(out_sig);
            Ok(())
        }

        fn verify_message(
            public: &MockMldsa44Pub,
            context: &[u8],
            msg: &[&[u8]],
            sig: &[u8; 2420],
        ) -> Result<bool, CryptoError> {
            let mut expected = [0u8; 2420];
            let mut h = MockHash::new(0x0601);
            h.absorb(&public.0);
            h.absorb(&(context.len() as u64).to_le_bytes());
            h.absorb(context);
            for p in msg {
                h.absorb(p);
            }
            h.squeeze(&mut expected);
            Ok(sig == &expected)
        }

        fn sign_mu(
            &self,
            _: &mut TestRng,
            mu: &[u8; 64],
            out_sig: &mut [u8; 2420],
        ) -> Result<(), CryptoError> {
            MockHash::one_shot(0x0602, &[&self.public.0, mu], out_sig);
            Ok(())
        }

        fn verify_mu(
            public: &MockMldsa44Pub,
            mu: &[u8; 64],
            sig: &[u8; 2420],
        ) -> Result<bool, CryptoError> {
            let mut expected = [0u8; 2420];
            MockHash::one_shot(0x0602, &[&public.0, mu], &mut expected);
            Ok(sig == &expected)
        }

        fn sign_prehash(
            &self,
            _: &mut TestRng,
            context: &[u8],
            digest: TpmtHa<'_>,
            out_sig: &mut [u8; 2420],
        ) -> Result<(), CryptoError> {
            let alg = (digest.hash_alg() as u16).to_be_bytes();
            MockHash::one_shot(
                0x0603,
                &[&self.public.0, context, &alg, digest.digest()],
                out_sig,
            );
            Ok(())
        }

        fn verify_prehash(
            public: &MockMldsa44Pub,
            context: &[u8],
            digest: TpmtHa<'_>,
            sig: &[u8; 2420],
        ) -> Result<bool, CryptoError> {
            let mut expected = [0u8; 2420];
            let alg = (digest.hash_alg() as u16).to_be_bytes();
            MockHash::one_shot(
                0x0603,
                &[&public.0, context, &alg, digest.digest()],
                &mut expected,
            );
            Ok(sig == &expected)
        }
    }

    impl Mldsa for MockCrypto {
        type Mldsa44 = MockMldsa44Priv;
        type Mldsa65 = !;
        type Mldsa87 = !;
    }

    pub struct MockMlkem512Pub([u8; 800]);

    pub struct MockMlkem512Priv {
        public: MockMlkem512Pub,
        seed: [u8; 64],
    }

    fn mlkem512_pub_from_seed(seed: &[u8; 64]) -> [u8; 800] {
        let mut pk = [0u8; 800];
        MockHash::one_shot(0x0700, &[seed], &mut pk);
        pk
    }

    impl PrivateKey<800, 64, MockCrypto> for MockMlkem512Priv {
        type PublicKey = MockMlkem512Pub;

        fn generate(rng: &mut TestRng, _: ()) -> Result<Self, CryptoError> {
            let mut seed = [0u8; 64];
            rng.fill_bytes(&mut seed)?;
            let public = MockMlkem512Pub(mlkem512_pub_from_seed(&seed));
            Ok(Self { public, seed })
        }

        fn generate_deterministic(drbg: &mut TestRng, _: ()) -> Result<Self, CryptoError> {
            Self::generate(drbg, ())
        }

        fn load(public: MockMlkem512Pub, seed: &[u8; 64]) -> Result<Option<Self>, CryptoError> {
            if mlkem512_pub_from_seed(seed) != public.0 {
                return Ok(None);
            }
            Ok(Some(Self {
                public,
                seed: *seed,
            }))
        }

        fn store(&self, out: &mut [u8; 64]) -> Result<(), CryptoError> {
            *out = self.seed;
            Ok(())
        }

        fn as_public(&self) -> &MockMlkem512Pub {
            &self.public
        }

        fn load_public(_: (), public: &[u8; 800]) -> Result<Option<MockMlkem512Pub>, CryptoError> {
            Ok(Some(MockMlkem512Pub(*public)))
        }

        fn store_public(public: &MockMlkem512Pub, out: &mut [u8; 800]) -> Result<(), CryptoError> {
            *out = public.0;
            Ok(())
        }
    }

    impl MlkemKey<800, 768, MockCrypto> for MockMlkem512Priv {
        fn encapsulate(
            public: &MockMlkem512Pub,
            rng: &mut TestRng,
            out_ct: &mut [u8; 768],
            out_ss: &mut [u8; 32],
        ) -> Result<(), CryptoError> {
            rng.fill_bytes(out_ct)?;
            MockHash::one_shot(0x0701, &[&public.0, out_ct], out_ss);
            Ok(())
        }

        fn decapsulate(&self, ct: &[u8; 768], out_ss: &mut [u8; 32]) -> Result<(), CryptoError> {
            MockHash::one_shot(0x0701, &[&self.public.0, ct], out_ss);
            Ok(())
        }
    }

    impl Mlkem for MockCrypto {
        type Mlkem512 = MockMlkem512Priv;
        type Mlkem768 = !;
        type Mlkem1024 = !;
    }

    impl Crypto for MockCrypto {
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            a == b
        }
    }
}

use mock_crypto::MockCrypto;

type DummyIndexData = tpm2_engine::nv::ram_storage_mock::RamStorageMock<
    { tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE as usize },
>;

struct CryptoPlatform {
    firmware_version: u64,
    reseed_calls: usize,
    stir_on_reseed: bool,
}

impl Default for CryptoPlatform {
    fn default() -> Self {
        Self {
            firmware_version: 0x0001_0002_0003_0004,
            reseed_calls: 0,
            stir_on_reseed: false,
        }
    }
}

impl Platform for CryptoPlatform {
    type Crypto = MockCrypto;
    type IndexData = DummyIndexData;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 6>;
    type SessionSlots = FixedSlots<Session, 4>;
    type PcrState = PcClientSha256Pcrs;
    const CONTEXT_INTEGRITY_HASH_ALG: TpmiAlgHash = TpmiAlgHash::Sha256;

    fn reseed(&mut self, rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
        self.reseed_calls += 1;
        if self.stir_on_reseed {
            rng.stir_bytes(&[self.reseed_calls as u8])?;
        }
        Ok(())
    }

    fn time_ms(&self) -> u64 {
        0
    }

    fn firmware_version(&self) -> u64 {
        self.firmware_version
    }

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
    }
}

fn start_engine<'a>(
    platform: &'a mut CryptoPlatform,
    state: &'a mut State<CryptoPlatform>,
) -> Engine<'a, CryptoPlatform> {
    let mut engine = Engine::init(platform, state);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(
        &Startup {
            startup_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    engine
}

fn sha256_name(tag: &[u8]) -> NameBuf {
    let mut digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let ha = hash::<MockCrypto>(TpmiAlgHash::Sha256, &[tag], &mut digest).unwrap();
    Name::Digest(ha).to_buf()
}

fn make_obj_handle(handle: Handle) -> ObjectHandle<'static> {
    ObjectHandle {
        handle,
        digest: None,
    }
}

fn pw() -> PasswordSession<'static> {
    PasswordSession::default()
}

fn pw2() -> (PasswordSession<'static>, PasswordSession<'static>) {
    (PasswordSession::default(), PasswordSession::default())
}

fn make_hmac_signer(
    handle: Handle,
    hierarchy: Handle,
    secret_bytes: &[u8],
) -> LoadedObject<MockCrypto> {
    LoadedObject {
        handle,
        hierarchy,
        object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        name_alg: TpmiAlgHash::Sha256,
        name: sha256_name(b"hmac-signer-name"),
        qualified_name: sha256_name(b"hmac-signer-qname"),
        auth_value: Default::default(),
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key: ObjectKey::KeyedHash {
            scheme: Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
            unique: Default::default(),
            secret: Some(KeyedHashSecret::new(secret_bytes).unwrap()),
        },
    }
}

fn make_ecc_signer(
    handle: Handle,
    hierarchy: Handle,
) -> (LoadedObject<MockCrypto>, EccPublicKey<MockCrypto>) {
    let mut rng = <MockCrypto as Random>::Rng::default();
    let scheme = Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256));
    let priv_key =
        EccPrivateKey::<MockCrypto>::generate(&mut rng, TpmEccCurve::NistP256, scheme).unwrap();
    let mut x_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let mut y_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let point = priv_key.point(&mut x_buf, &mut y_buf).unwrap();

    let pub_key = EccPublicKey::<MockCrypto>::load(TpmEccCurve::NistP256, scheme, point)
        .unwrap()
        .unwrap();
    let verify_key = EccPublicKey::<MockCrypto>::load(TpmEccCurve::NistP256, scheme, point)
        .unwrap()
        .unwrap();

    let obj = LoadedObject {
        handle,
        hierarchy,
        object_attributes: TpmaObject::SIGN_ENCRYPT
            | TpmaObject::RESTRICTED
            | TpmaObject::USER_WITH_AUTH,
        name_alg: TpmiAlgHash::Sha256,
        name: sha256_name(b"ecc-signer-name"),
        qualified_name: sha256_name(b"ecc-signer-qname"),
        auth_value: Default::default(),
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key: ObjectKey::Ecc {
            parms: TpmsEccParms {
                symmetric: None,
                scheme,
                curve_id: TpmEccCurve::NistP256,
                kdf: None,
            },
            public: pub_key,
            private: Some(priv_key),
        },
    };
    (obj, verify_key)
}

fn make_mldsa_signer(
    handle: Handle,
    hierarchy: Handle,
) -> (LoadedObject<MockCrypto>, MldsaPublicKey<MockCrypto>) {
    let mut rng = <MockCrypto as Random>::Rng::default();
    let priv_key =
        MldsaPrivateKey::<MockCrypto>::generate(&mut rng, TpmiMldsaParms::Mldsa44).unwrap();
    let mut pk_buf: MldsaPubKeyBuffer = [0u8; TpmiMldsaParms::MAX_PUB_KEY_BYTES];
    let pk = priv_key.public(&mut pk_buf).unwrap();

    let pub_key = MldsaPublicKey::<MockCrypto>::load(TpmiMldsaParms::Mldsa44, pk)
        .unwrap()
        .unwrap();
    let verify_key = MldsaPublicKey::<MockCrypto>::load(TpmiMldsaParms::Mldsa44, pk)
        .unwrap()
        .unwrap();

    let obj = LoadedObject {
        handle,
        hierarchy,
        object_attributes: TpmaObject::SIGN_ENCRYPT
            | TpmaObject::RESTRICTED
            | TpmaObject::USER_WITH_AUTH,
        name_alg: TpmiAlgHash::Sha256,
        name: sha256_name(b"mldsa-signer-name"),
        qualified_name: sha256_name(b"mldsa-signer-qname"),
        auth_value: Default::default(),
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key: ObjectKey::Mldsa {
            parms: TpmsMldsaParms {
                parameter_set: TpmiMldsaParms::Mldsa44,
                allow_external_mu: false,
            },
            public: pub_key,
            private: Some(priv_key),
        },
    };
    (obj, verify_key)
}

fn make_rsa_protector(handle: Handle) -> LoadedObject<MockCrypto> {
    let mut rng = <MockCrypto as Random>::Rng::default();
    let priv_key =
        RsaPrivateKey::<MockCrypto>::generate(&mut rng, TpmiRsaKeyBits::Rsa2048, 0).unwrap();
    let mut mod_buf = [0u8; TpmiRsaKeyBits::MAX_PUB_KEY_BYTES];
    let modulus = priv_key.modulus(&mut mod_buf).unwrap();
    let pub_key = RsaPublicKey::<MockCrypto>::load(TpmiRsaKeyBits::Rsa2048, 0, modulus)
        .unwrap()
        .unwrap();

    LoadedObject {
        handle,
        hierarchy: Handle::RH_ENDORSEMENT,
        object_attributes: TpmaObject::DECRYPT
            | TpmaObject::RESTRICTED
            | TpmaObject::USER_WITH_AUTH,
        name_alg: TpmiAlgHash::Sha256,
        name: sha256_name(b"rsa-ek-name"),
        qualified_name: sha256_name(b"rsa-ek-qname"),
        auth_value: Default::default(),
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key: ObjectKey::Rsa {
            parms: TpmsRsaParms {
                symmetric: Some(TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                }),
                scheme: None,
                key_bits: TpmiRsaKeyBits::Rsa2048,
                exponent: 0,
            },
            public: pub_key,
            private: Some(priv_key),
        },
    }
}

fn make_mlkem_protector(handle: Handle) -> LoadedObject<MockCrypto> {
    let mut rng = <MockCrypto as Random>::Rng::default();
    let priv_key =
        MlkemPrivateKey::<MockCrypto>::generate(&mut rng, TpmiMlkemParms::Mlkem512).unwrap();
    let mut pk_buf: MlkemPubKeyBuffer = [0u8; TpmiMlkemParms::MAX_PUB_KEY_BYTES];
    let pk = priv_key.public(&mut pk_buf).unwrap();
    let pub_key = MlkemPublicKey::<MockCrypto>::load(TpmiMlkemParms::Mlkem512, pk)
        .unwrap()
        .unwrap();

    LoadedObject {
        handle,
        hierarchy: Handle::RH_ENDORSEMENT,
        object_attributes: TpmaObject::DECRYPT
            | TpmaObject::RESTRICTED
            | TpmaObject::USER_WITH_AUTH,
        name_alg: TpmiAlgHash::Sha256,
        name: sha256_name(b"mlkem-ek-name"),
        qualified_name: sha256_name(b"mlkem-ek-qname"),
        auth_value: Default::default(),
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key: ObjectKey::Mlkem {
            parms: TpmsMlkemParms {
                symmetric: Some(TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                }),
                parameter_set: TpmiMlkemParms::Mlkem512,
            },
            public: pub_key,
            private: Some(priv_key),
        },
    }
}

fn make_ecc_protector(handle: Handle) -> LoadedObject<MockCrypto> {
    let mut rng = <MockCrypto as Random>::Rng::default();
    let priv_key =
        EccPrivateKey::<MockCrypto>::generate(&mut rng, TpmEccCurve::NistP256, None).unwrap();
    let mut x_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let mut y_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let point = priv_key.point(&mut x_buf, &mut y_buf).unwrap();
    let pub_key = EccPublicKey::<MockCrypto>::load(TpmEccCurve::NistP256, None, point)
        .unwrap()
        .unwrap();

    LoadedObject {
        handle,
        hierarchy: Handle::RH_ENDORSEMENT,
        object_attributes: TpmaObject::DECRYPT
            | TpmaObject::RESTRICTED
            | TpmaObject::USER_WITH_AUTH,
        name_alg: TpmiAlgHash::Sha256,
        name: sha256_name(b"ecc-ek-name"),
        qualified_name: sha256_name(b"ecc-ek-qname"),
        auth_value: Default::default(),
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key: ObjectKey::Ecc {
            parms: TpmsEccParms {
                symmetric: Some(TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                }),
                scheme: None,
                curve_id: TpmEccCurve::NistP256,
                kdf: None,
            },
            public: pub_key,
            private: Some(priv_key),
        },
    }
}

#[test]
fn make_and_activate_credential_rsa_mlkem_and_ecc() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);

    let mlkem_ek = Handle(0x8000_0001);
    let ecc_ek = Handle(0x8000_0002);
    let rsa_ek = Handle(0x8000_0003);
    let target = Handle(0x8000_0004);
    let other_target = Handle(0x8000_0005);
    let seq_obj = Handle(0x8000_0006);

    let target_name = sha256_name(b"target-ak");
    let other_name = sha256_name(b"other-ak");

    engine
        .state_mut()
        .objects
        .insert(make_mlkem_protector(mlkem_ek))
        .unwrap();
    engine
        .state_mut()
        .objects
        .insert(make_ecc_protector(ecc_ek))
        .unwrap();
    engine
        .state_mut()
        .objects
        .insert(make_rsa_protector(rsa_ek))
        .unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: target,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT,
            name_alg: TpmiAlgHash::Sha256,
            name: target_name.clone(),
            qualified_name: sha256_name(b"target-ak-qname"),
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        })
        .unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: other_target,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT,
            name_alg: TpmiAlgHash::Sha256,
            name: other_name,
            qualified_name: sha256_name(b"other-ak-qname"),
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        })
        .unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: seq_obj,
            hierarchy: Handle::RH_NULL,
            object_attributes: TpmaObject::empty(),
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::Empty,
            qualified_name: NameBuf::Empty,
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: Some(SequenceType::Hash),
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        })
        .unwrap();

    // Table is now full (6/6); inserting a 7th distinct handle returns OBJECT_MEMORY.
    assert_eq!(
        engine.state_mut().objects.insert(LoadedObject {
            handle: Handle(0x8000_0007),
            hierarchy: Handle::RH_NULL,
            object_attributes: TpmaObject::empty(),
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::Empty,
            qualified_name: NameBuf::Empty,
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: Some(SequenceType::Event),
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        }),
        Err(TpmRc::OBJECT_MEMORY)
    );

    let secret_cred = b"secret-credential-value";

    // Test ML-KEM-512, ECC NIST P-256, and RSA-2048 OAEP protectors end-to-end.
    for ek_handle in [mlkem_ek, ecc_ek, rsa_ek] {
        let mut make_rsp_buf = [0u8; MAX_RESPONSE_SIZE];
        let make_rsp = run_command(
            &MakeCredential {
                handle: make_obj_handle(ek_handle),
                credential: Tpm2bDigest::new(secret_cred).unwrap(),
                object_name: target_name.as_name(),
            },
            &mut engine,
            &mut make_rsp_buf,
        )
        .unwrap();

        let blob_bytes = make_rsp.credential_blob.as_slice().to_vec();
        let secret_bytes = make_rsp.secret.as_slice().to_vec();

        // Successful activation recovers exact credential.
        let mut act_rsp_buf = [0u8; MAX_RESPONSE_SIZE];
        let act_rsp = run_command_with_sessions(
            &ActivateCredential {
                activate_handle: make_obj_handle(target),
                key_handle: make_obj_handle(ek_handle),
                credential_blob: Tpm2bIdObject::new(&blob_bytes).unwrap(),
                secret: Tpm2bEncryptedSecret::new(&secret_bytes).unwrap(),
            },
            pw2(),
            &mut engine,
            &mut act_rsp_buf,
        )
        .unwrap();
        assert_eq!(act_rsp.cert_info.as_slice(), secret_cred);

        // Wrong activate_handle fails with INTEGRITY on parameter 1.
        let mut err_buf = [0u8; MAX_RESPONSE_SIZE];
        let err = run_command_with_sessions(
            &ActivateCredential {
                activate_handle: make_obj_handle(other_target),
                key_handle: make_obj_handle(ek_handle),
                credential_blob: Tpm2bIdObject::new(&blob_bytes).unwrap(),
                secret: Tpm2bEncryptedSecret::new(&secret_bytes).unwrap(),
            },
            pw2(),
            &mut engine,
            &mut err_buf,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::INTEGRITY.with(Position::parameter(1)))
        );

        // Tampered credential_blob fails with INTEGRITY on parameter 1.
        let mut tampered_blob = blob_bytes.clone();
        let last = tampered_blob.len() - 1;
        tampered_blob[last] ^= 0x01;
        let err = run_command_with_sessions(
            &ActivateCredential {
                activate_handle: make_obj_handle(target),
                key_handle: make_obj_handle(ek_handle),
                credential_blob: Tpm2bIdObject::new(&tampered_blob).unwrap(),
                secret: Tpm2bEncryptedSecret::new(&secret_bytes).unwrap(),
            },
            pw2(),
            &mut engine,
            &mut err_buf,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::INTEGRITY.with(Position::parameter(1)))
        );
    }

    // Sequence object rejected as activateHandle with TYPE + handle 1.
    let mut err_buf = [0u8; MAX_RESPONSE_SIZE];
    let err = run_command_with_sessions(
        &ActivateCredential {
            activate_handle: make_obj_handle(seq_obj),
            key_handle: make_obj_handle(rsa_ek),
            credential_blob: Tpm2bIdObject::new(&[0u8; 4]).unwrap(),
            secret: Tpm2bEncryptedSecret::new(&[0u8; 4]).unwrap(),
        },
        pw2(),
        &mut engine,
        &mut err_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::TYPE.with(Position::handle(1))));

    // Wrong RSA secret length fails with SIZE + parameter 2.
    let err = run_command_with_sessions(
        &ActivateCredential {
            activate_handle: make_obj_handle(target),
            key_handle: make_obj_handle(rsa_ek),
            credential_blob: Tpm2bIdObject::new(&[0u8; 4]).unwrap(),
            secret: Tpm2bEncryptedSecret::new(&[0u8; 16]).unwrap(),
        },
        pw2(),
        &mut engine,
        &mut err_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(2)))
    );

    // Oversized credential (> SHA-256 digest size) rejected with SIZE + param 1.
    let oversized = [0x42u8; 33];
    let err = run_command(
        &MakeCredential {
            handle: make_obj_handle(mlkem_ek),
            credential: Tpm2bDigest::new(&oversized).unwrap(),
            object_name: target_name.as_name(),
        },
        &mut engine,
        &mut err_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(1)))
    );

    // Non-restricted/non-decrypt key rejected with TYPE + handle 1 (MakeCredential).
    let err = run_command(
        &MakeCredential {
            handle: make_obj_handle(target),
            credential: Tpm2bDigest::new(secret_cred).unwrap(),
            object_name: target_name.as_name(),
        },
        &mut engine,
        &mut err_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::TYPE.with(Position::handle(1))));
}

#[test]
fn certify_signatures_obfuscation_and_orderly_clear() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    state.nv.persistent.orderly_state = Some(OrderlyState::Clear);
    state.nv.persistent.sh_proof = [0xAB; PROOF_SIZE];
    state.nv.orderly.clock = 123_456;
    let mut engine = start_engine(&mut platform, &mut state);
    engine.state_mut().nv.orderly.clock_safe = true;

    let hmac_handle = Handle(0x8000_0001);
    let ecc_handle = Handle(0x8000_0002);
    let mldsa_handle = Handle(0x8000_0003);
    let cert_obj_handle = Handle(0x8000_0004);

    let hmac_secret = b"attestation-hmac-key";
    let (ecc_obj, ecc_pub) = make_ecc_signer(ecc_handle, Handle::RH_ENDORSEMENT);
    let (mldsa_obj, mldsa_pub) = make_mldsa_signer(mldsa_handle, Handle::RH_PLATFORM);
    let cert_name = sha256_name(b"certified-obj-name");
    let cert_qname = sha256_name(b"certified-obj-qname");

    engine
        .state_mut()
        .objects
        .insert(make_hmac_signer(hmac_handle, Handle::RH_OWNER, hmac_secret))
        .unwrap();
    engine.state_mut().objects.insert(ecc_obj).unwrap();
    engine.state_mut().objects.insert(mldsa_obj).unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: cert_obj_handle,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: cert_name.clone(),
            qualified_name: cert_qname.clone(),
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        })
        .unwrap();

    // 1. Certify with ECDSA P-256 (Endorsement hierarchy -> no obfuscation).
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    run_command(
        &Shutdown {
            shutdown_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(
        engine.state().nv.persistent.orderly_state,
        Some(OrderlyState::Clear)
    );

    let qual = b"nonce-1234";
    let rsp = run_command_with_sessions(
        &Certify {
            object_handle: make_obj_handle(cert_obj_handle),
            sign_handle: Some(make_obj_handle(ecc_handle)),
            qualifying_data: Tpm2bData::new(qual).unwrap(),
            in_scheme: None,
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    // Signed attestation clears orderly_state.
    assert_eq!(engine.state().nv.persistent.orderly_state, None);

    let attest = rsp.certify_info.0;
    assert_eq!(attest.magic, TpmGenerated);
    assert_eq!(attest.extra_data.as_slice(), qual);
    assert_eq!(attest.firmware_version, engine.platform().firmware_version);
    assert_eq!(attest.clock_info.clock, 123_456);
    assert_eq!(attest.clock_info.reset_count, 1);
    assert!(attest.clock_info.safe);
    match attest.attested {
        TpmuAttest::Certify(info) => {
            assert_eq!(info.name, cert_name.as_name());
            assert_eq!(info.qualified_name, cert_qname.as_name());
        }
        other => panic!("unexpected attested variant: {other:?}"),
    }

    // Verify ECDSA signature over marshaled TpmsAttest.
    let mut attest_wire = [0u8; TpmsAttest::MAX_SIZE];
    let attest_len = attest.marshal(&mut attest_wire);
    let mut digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let ha = hash::<MockCrypto>(
        TpmiAlgHash::Sha256,
        &[&attest_wire[..attest_len]],
        &mut digest,
    )
    .unwrap();
    assert!(ecc_pub.verify(ha.digest(), rsp.signature.unwrap()).unwrap());

    // 2. Certify with ML-DSA-44 (Platform hierarchy -> no obfuscation).
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp = run_command_with_sessions(
        &Certify {
            object_handle: make_obj_handle(cert_obj_handle),
            sign_handle: Some(make_obj_handle(mldsa_handle)),
            qualifying_data: Tpm2bData::new(qual).unwrap(),
            in_scheme: Some(TpmtSigScheme::Mldsa),
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let attest = rsp.certify_info.0;
    let attest_len = attest.marshal(&mut attest_wire);
    assert!(
        mldsa_pub
            .verify_message(&[], &[&attest_wire[..attest_len]], rsp.signature.unwrap())
            .unwrap()
    );

    // 3. Certify with HMAC signer in Owner hierarchy -> firmware_version/counts obfuscated.
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp = run_command_with_sessions(
        &Certify {
            object_handle: make_obj_handle(cert_obj_handle),
            sign_handle: Some(make_obj_handle(hmac_handle)),
            qualifying_data: Tpm2bData::new(qual).unwrap(),
            in_scheme: None,
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let attest = rsp.certify_info.0;
    let mut signer_name_buf = [0u8; Name::MAX_BYTES];
    let signer_name = attest.qualified_signer.to_bytes(&mut signer_name_buf);
    let mut obf = [0u8; 16];
    kdfa::<MockCrypto>(
        TpmiAlgHash::Sha256,
        &[0xAB; PROOF_SIZE],
        c"OBFUSCATE",
        (signer_name, &[]),
        &mut obf,
    )
    .unwrap();
    let obf0 = u64::from_le_bytes(obf[..8].try_into().unwrap());
    let obf1 = u64::from_le_bytes(obf[8..].try_into().unwrap());
    assert_eq!(
        attest.firmware_version,
        engine.platform().firmware_version.wrapping_add(obf0)
    );
    assert_eq!(
        attest.clock_info.reset_count,
        1u32.wrapping_add((obf1 >> 32) as u32)
    );
    // Verify HMAC signature.
    let attest_len = attest.marshal(&mut attest_wire);
    let ha = hash::<MockCrypto>(
        TpmiAlgHash::Sha256,
        &[&attest_wire[..attest_len]],
        &mut digest,
    )
    .unwrap();
    let mut mac_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let expected_mac = hmac::<MockCrypto>(
        TpmiAlgHash::Sha256,
        hmac_secret,
        &[ha.digest()],
        &mut mac_buf,
    )
    .unwrap();
    assert_eq!(rsp.signature, Some(TpmtSignature::Hmac(expected_mac)));

    // 4. Certify with TPM_RH_NULL (unsigned) also clears orderly_state because
    //    it exposes clockInfo (Part 1 §9.2.4, §33.3.3).
    run_command(
        &Shutdown {
            shutdown_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let rsp = run_command_with_sessions(
        &Certify {
            object_handle: make_obj_handle(cert_obj_handle),
            sign_handle: None,
            qualifying_data: Tpm2bData::new(qual).unwrap(),
            in_scheme: None,
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert!(rsp.signature.is_none());
    assert_eq!(
        rsp.certify_info.0.qualified_signer,
        Name::Handle(Handle::RH_NULL)
    );
    assert_eq!(engine.state().nv.persistent.orderly_state, None);

    // 5. Non-signing key rejected with KEY + handle 2; conflicting scheme rejected with SCHEME + param 2.
    let err = run_command_with_sessions(
        &Certify {
            object_handle: make_obj_handle(cert_obj_handle),
            sign_handle: Some(make_obj_handle(cert_obj_handle)),
            qualifying_data: Tpm2bData::new(qual).unwrap(),
            in_scheme: None,
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::KEY.with(Position::handle(2))));

    let err = run_command_with_sessions(
        &Certify {
            object_handle: make_obj_handle(cert_obj_handle),
            sign_handle: Some(make_obj_handle(ecc_handle)),
            qualifying_data: Tpm2bData::new(qual).unwrap(),
            in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha384)),
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::SCHEME.with(Position::parameter(2)))
    );
}

#[test]
fn certify_creation_valid_and_invalid_tickets() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    state.nv.persistent.eh_proof = [0x33; PROOF_SIZE];
    let mut engine = start_engine(&mut platform, &mut state);

    let signer_handle = Handle(0x8000_0001);
    let obj_handle = Handle(0x8000_0002);
    let (ecc_obj, ecc_pub) = make_ecc_signer(signer_handle, Handle::RH_ENDORSEMENT);
    let obj_name = sha256_name(b"created-obj");

    engine.state_mut().objects.insert(ecc_obj).unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: obj_handle,
            hierarchy: Handle::RH_ENDORSEMENT,
            object_attributes: TpmaObject::DECRYPT,
            name_alg: TpmiAlgHash::Sha256,
            name: obj_name.clone(),
            qualified_name: sha256_name(b"created-obj-qname"),
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        })
        .unwrap();

    let creation_hash = [0x77u8; 32];
    let mut obj_name_buf = [0u8; Name::MAX_BYTES];
    let obj_name_bytes = obj_name.as_name().to_bytes(&mut obj_name_buf);
    let mut ticket_mac = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let mac = hmac::<MockCrypto>(
        TpmiAlgHash::Sha256,
        &[0x33; PROOF_SIZE],
        &[&0x8021u16.to_be_bytes(), obj_name_bytes, &creation_hash],
        &mut ticket_mac,
    )
    .unwrap();
    let ticket = TpmtTkCreation::Creation(
        Handle::RH_ENDORSEMENT,
        Tpm2bDigest::new(mac.digest()).unwrap(),
    );

    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp = run_command_with_sessions(
        &CertifyCreation {
            sign_handle: Some(make_obj_handle(signer_handle)),
            object_handle: make_obj_handle(obj_handle),
            qualifying_data: Tpm2bData::new(b"qual").unwrap(),
            creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
            in_scheme: None,
            creation_ticket: ticket,
        },
        pw(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    let attest = rsp.certify_info.0;
    match attest.attested {
        TpmuAttest::Creation(info) => {
            assert_eq!(info.object_name, obj_name.as_name());
            assert_eq!(info.creation_hash.as_slice(), &creation_hash);
        }
        other => panic!("unexpected attested variant: {other:?}"),
    }
    let mut attest_wire = [0u8; TpmsAttest::MAX_SIZE];
    let attest_len = attest.marshal(&mut attest_wire);
    let mut digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let ha = hash::<MockCrypto>(
        TpmiAlgHash::Sha256,
        &[&attest_wire[..attest_len]],
        &mut digest,
    )
    .unwrap();
    assert!(ecc_pub.verify(ha.digest(), rsp.signature.unwrap()).unwrap());

    // Tampered ticket digest fails with TICKET + parameter 4.
    let mut bad_digest = mac.digest().to_vec();
    bad_digest[0] ^= 0xFF;
    let bad_ticket = TpmtTkCreation::Creation(
        Handle::RH_ENDORSEMENT,
        Tpm2bDigest::new(&bad_digest).unwrap(),
    );
    let err = run_command_with_sessions(
        &CertifyCreation {
            sign_handle: Some(make_obj_handle(signer_handle)),
            object_handle: make_obj_handle(obj_handle),
            qualifying_data: Tpm2bData::new(b"qual").unwrap(),
            creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
            in_scheme: None,
            creation_ticket: bad_ticket,
        },
        pw(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(4)))
    );

    // `Startup(Clear)` populates a non-zero `null_proof`: a forged all-zero-proof
    // `TPM_RH_NULL` creation ticket must be rejected without manual `null_proof` setup.
    let startup_null_proof = engine.state().nv.reset.null_proof;
    assert_ne!(startup_null_proof, [0u8; PROOF_SIZE]);
    let forged_zero_mac = hmac::<MockCrypto>(
        TpmiAlgHash::Sha256,
        &[0u8; PROOF_SIZE],
        &[&0x8021u16.to_be_bytes(), obj_name_bytes, &creation_hash],
        &mut ticket_mac,
    )
    .unwrap();
    let forged_zero_ticket = TpmtTkCreation::Creation(
        Handle::RH_NULL,
        Tpm2bDigest::new(forged_zero_mac.digest()).unwrap(),
    );
    let err = run_command_with_sessions(
        &CertifyCreation {
            sign_handle: Some(make_obj_handle(signer_handle)),
            object_handle: make_obj_handle(obj_handle),
            qualifying_data: Tpm2bData::new(b"qual").unwrap(),
            creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
            in_scheme: None,
            creation_ticket: forged_zero_ticket,
        },
        pw(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(4)))
    );

    // Null hierarchy creation ticket computed with the startup-generated `null_proof` succeeds.
    let mac_null = hmac::<MockCrypto>(
        TpmiAlgHash::Sha256,
        &startup_null_proof,
        &[&0x8021u16.to_be_bytes(), obj_name_bytes, &creation_hash],
        &mut ticket_mac,
    )
    .unwrap();
    let null_ticket = TpmtTkCreation::Creation(
        Handle::RH_NULL,
        Tpm2bDigest::new(mac_null.digest()).unwrap(),
    );
    run_command_with_sessions(
        &CertifyCreation {
            sign_handle: None,
            object_handle: make_obj_handle(obj_handle),
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
            in_scheme: None,
            creation_ticket: null_ticket,
        },
        pw(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
}

#[test]
fn certify_creation_null_ticket_invalidated_by_tpm_reset() {
    let mut platform = CryptoPlatform {
        stir_on_reseed: true,
        ..Default::default()
    };
    let mut state = State::default();
    let obj_handle = Handle(0x8000_0002);
    let obj_name = sha256_name(b"created-null-obj");
    let creation_hash = [0x5Au8; 32];
    let mut obj_name_buf = [0u8; Name::MAX_BYTES];
    let obj_name_bytes = obj_name.as_name().to_bytes(&mut obj_name_buf);

    let load_obj = |engine: &mut Engine<'_, CryptoPlatform>| {
        engine
            .state_mut()
            .objects
            .insert(LoadedObject {
                handle: obj_handle,
                hierarchy: Handle::RH_NULL,
                object_attributes: TpmaObject::DECRYPT,
                name_alg: TpmiAlgHash::Sha256,
                name: obj_name.clone(),
                qualified_name: sha256_name(b"created-null-obj-qname"),
                auth_value: Default::default(),
                auth_policy: Default::default(),
                seed_value: Default::default(),
                st_clear: false,
                is_external: false,
                is_evict_copy: false,
                sequence: None,
                key: ObjectKey::Sym {
                    parms: tpm2::TpmtSymDefObject {
                        alg: tpm2::AlgSym::Aes128,
                        mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                    },
                    unique: Default::default(),
                    key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
                },
            })
            .unwrap();
    };

    // Boot 1: obtain a valid `RH_NULL` creation ticket from the startup-generated `null_proof`.
    let mut boot1_mac_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let boot1_mac_len = {
        let mut engine = start_engine(&mut platform, &mut state);
        load_obj(&mut engine);
        let proof1 = engine.state().nv.reset.null_proof;
        assert_ne!(proof1, [0u8; PROOF_SIZE]);
        let mac = hmac::<MockCrypto>(
            TpmiAlgHash::Sha256,
            &proof1,
            &[&0x8021u16.to_be_bytes(), obj_name_bytes, &creation_hash],
            &mut boot1_mac_buf,
        )
        .unwrap();
        let len = mac.digest().len();
        let ticket = TpmtTkCreation::Creation(
            Handle::RH_NULL,
            Tpm2bDigest::new(&boot1_mac_buf[..len]).unwrap(),
        );
        let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
        run_command_with_sessions(
            &CertifyCreation {
                sign_handle: None,
                object_handle: make_obj_handle(obj_handle),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
                in_scheme: None,
                creation_ticket: ticket,
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        run_command(
            &Shutdown {
                shutdown_type: TpmSu::State,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        len
    };

    // Boot 2 (Restart): `null_proof` is preserved, so Boot 1's ticket remains valid.
    {
        let mut engine = start_engine(&mut platform, &mut state);
        load_obj(&mut engine);
        let ticket = TpmtTkCreation::Creation(
            Handle::RH_NULL,
            Tpm2bDigest::new(&boot1_mac_buf[..boot1_mac_len]).unwrap(),
        );
        let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
        run_command_with_sessions(
            &CertifyCreation {
                sign_handle: None,
                object_handle: make_obj_handle(obj_handle),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
                in_scheme: None,
                creation_ticket: ticket,
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        run_command(
            &Shutdown {
                shutdown_type: TpmSu::Clear,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
    }

    // Boot 3 (Reset): `null_proof` is regenerated, invalidating Boot 1's ticket.
    {
        let mut engine = start_engine(&mut platform, &mut state);
        load_obj(&mut engine);
        let stale_ticket = TpmtTkCreation::Creation(
            Handle::RH_NULL,
            Tpm2bDigest::new(&boot1_mac_buf[..boot1_mac_len]).unwrap(),
        );
        let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
        let err = run_command_with_sessions(
            &CertifyCreation {
                sign_handle: None,
                object_handle: make_obj_handle(obj_handle),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
                in_scheme: None,
                creation_ticket: stale_ticket,
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(4)))
        );
    }
}

#[test]
fn get_session_audit_digest_exclusive_non_exclusive_and_errors() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);

    let signer_handle = Handle(0x8000_0001);
    let non_signer_handle = Handle(0x8000_0002);
    let audit_sess = Handle(0x0200_0001);
    let audit_sess_2 = Handle(0x0200_0003);
    let non_audit_sess = Handle(0x0200_0002);
    let policy_sess = Handle(0x0300_0004);

    let (ecc_obj, ecc_pub) = make_ecc_signer(signer_handle, Handle::RH_ENDORSEMENT);
    engine.state_mut().objects.insert(ecc_obj).unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: non_signer_handle,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: sha256_name(b"non-signer"),
            qualified_name: sha256_name(b"non-signer-q"),
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        })
        .unwrap();

    let audit_digest = TpmtHaBuf::new(TpmiAlgHash::Sha256, &[0x5Au8; 32]).unwrap();
    engine
        .state_mut()
        .sessions
        .insert(Session::new(
            audit_sess,
            SessionKind::Audit {
                digest: audit_digest.clone(),
                exclusive: true,
            },
        ))
        .unwrap();
    engine
        .state_mut()
        .sessions
        .insert(Session::new(
            non_audit_sess,
            SessionKind::Hmac {
                auth_hash: TpmiAlgHash::Sha256,
            },
        ))
        .unwrap();
    engine
        .state_mut()
        .sessions
        .insert(Session::new(
            policy_sess,
            SessionKind::Policy(PolicyState::new(TpmiAlgHash::Sha256, 0, 0)),
        ))
        .unwrap();
    engine
        .state_mut()
        .sessions
        .insert(Session::new(
            audit_sess_2,
            SessionKind::Audit {
                digest: TpmtHaBuf::zeroed(TpmiAlgHash::Sha384),
                exclusive: false,
            },
        ))
        .unwrap();

    // Session store is full (4/4); inserting a 5th fails with SESSION_MEMORY.
    assert_eq!(
        engine.state_mut().sessions.insert(Session::new(
            Handle(0x0300_0005),
            SessionKind::Trial(PolicyState::new(TpmiAlgHash::Sha256, 0, 0)),
        )),
        Err(TpmRc::SESSION_MEMORY)
    );

    // 1. Exclusive audit session.
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp = run_command_with_sessions(
        &GetSessionAuditDigest {
            privacy_admin_handle: Handle::RH_ENDORSEMENT,
            sign_handle: Some(make_obj_handle(signer_handle)),
            session_handle: audit_sess,
            qualifying_data: Tpm2bData::new(b"audit-q").unwrap(),
            in_scheme: None,
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let attest = rsp.audit_info.0;
    match attest.attested {
        TpmuAttest::SessionAudit(info) => {
            assert!(info.exclusive_session);
            assert_eq!(info.session_digest.as_slice(), &[0x5Au8; 32]);
        }
        other => panic!("unexpected attested variant: {other:?}"),
    }
    let mut attest_wire = [0u8; TpmsAttest::MAX_SIZE];
    let attest_len = attest.marshal(&mut attest_wire);
    let mut digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let ha = hash::<MockCrypto>(
        TpmiAlgHash::Sha256,
        &[&attest_wire[..attest_len]],
        &mut digest,
    )
    .unwrap();
    assert!(ecc_pub.verify(ha.digest(), rsp.signature.unwrap()).unwrap());

    // Switching exclusivity transfers exclusive flag to `audit_sess_2` and clears `audit_sess`.
    engine
        .state_mut()
        .sessions
        .set_exclusive_audit(audit_sess_2)
        .unwrap();
    assert!(
        !engine
            .state()
            .sessions
            .get(audit_sess)
            .unwrap()
            .is_exclusive_audit()
    );
    assert!(
        engine
            .state()
            .sessions
            .get(audit_sess_2)
            .unwrap()
            .is_exclusive_audit()
    );
    assert_eq!(
        engine
            .state_mut()
            .sessions
            .set_exclusive_audit(non_audit_sess),
        Err(TpmRc::TYPE.to_rc())
    );

    // 2. Non-exclusive audit session.
    engine.state_mut().sessions.clear_exclusive_audit();
    let rsp = run_command_with_sessions(
        &GetSessionAuditDigest {
            privacy_admin_handle: Handle::RH_ENDORSEMENT,
            sign_handle: None,
            session_handle: audit_sess,
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    match rsp.audit_info.0.attested {
        TpmuAttest::SessionAudit(info) => assert!(!info.exclusive_session),
        other => panic!("unexpected attested variant: {other:?}"),
    }

    // 3. Wrong privacy_admin_handle -> VALUE + handle 1.
    let err = run_command_with_sessions(
        &GetSessionAuditDigest {
            privacy_admin_handle: Handle::RH_OWNER,
            sign_handle: None,
            session_handle: audit_sess,
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1)))
    );

    // 4. Non-HMAC session handle -> VALUE + handle 3; HMAC handle colliding on
    //    24-bit index with a loaded policy session -> HANDLE + handle 3.
    let err = run_command_with_sessions(
        &GetSessionAuditDigest {
            privacy_admin_handle: Handle::RH_ENDORSEMENT,
            sign_handle: None,
            session_handle: policy_sess,
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::VALUE.with(Position::handle(3)))
    );
    let err = run_command_with_sessions(
        &GetSessionAuditDigest {
            privacy_admin_handle: Handle::RH_ENDORSEMENT,
            sign_handle: None,
            session_handle: Handle(0x0200_0004),
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(3)))
    );

    // 5. Non-audit HMAC session -> TYPE + handle 3.
    let err = run_command_with_sessions(
        &GetSessionAuditDigest {
            privacy_admin_handle: Handle::RH_ENDORSEMENT,
            sign_handle: None,
            session_handle: non_audit_sess,
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::TYPE.with(Position::handle(3))));

    // 6. Signer check runs before non-audit session check -> KEY + handle 2.
    let err = run_command_with_sessions(
        &GetSessionAuditDigest {
            privacy_admin_handle: Handle::RH_ENDORSEMENT,
            sign_handle: Some(make_obj_handle(non_signer_handle)),
            session_handle: non_audit_sess,
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::KEY.with(Position::handle(2))));
}

#[test]
fn quote_pcr_filtering_digest_and_pqc_signing() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);

    // Verify PC Client default PCR initialization (0-16, 23 = 0x00; 17-22 = 0xFF).
    let default_pcrs = PcClientSha256Pcrs::default();
    for (i, digest) in default_pcrs.banks.digests.iter().enumerate() {
        let expected_byte = if (17..=22).contains(&i) { 0xFF } else { 0x00 };
        assert_eq!(*digest, [expected_byte; 32]);
    }

    let ecc_handle = Handle(0x8000_0001);
    let mldsa_handle = Handle(0x8000_0002);
    let (ecc_obj, ecc_pub) = make_ecc_signer(ecc_handle, Handle::RH_ENDORSEMENT);
    let (mldsa_obj, mldsa_pub) = make_mldsa_signer(mldsa_handle, Handle::RH_ENDORSEMENT);
    engine.state_mut().objects.insert(ecc_obj).unwrap();
    engine.state_mut().objects.insert(mldsa_obj).unwrap();

    // Populate SHA-256 PCRs 0 and 7.
    engine.state_mut().pcrs.banks.digests[0] = [0x11; 32];
    engine.state_mut().pcrs.banks.digests[7] = [0x22; 32];

    // Request SHA-1 (unallocated -> filtered to 0) + SHA-256 PCRs 0 and 7.
    let pcr_select = TpmlPcrSelection::new(&[
        TpmsPcrSelection {
            hash: TpmiAlgHash::Sha1,
            selection: TpmsPcrSelect::new(&[0x03, 0x00, 0x00]).unwrap(),
        },
        TpmsPcrSelection {
            hash: TpmiAlgHash::Sha256,
            selection: TpmsPcrSelect::new(&[0x81, 0x00, 0x00]).unwrap(),
        },
    ])
    .unwrap();

    let mut expected_pcr_digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let expected_ha = hash::<MockCrypto>(
        TpmiAlgHash::Sha256,
        &[&[0x11; 32], &[0x22; 32]],
        &mut expected_pcr_digest,
    )
    .unwrap();

    // 1. Quote with ECDSA P-256.
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp = run_command_with_sessions(
        &Quote {
            sign_handle: Some(make_obj_handle(ecc_handle)),
            qualifying_data: Tpm2bData::new(b"quote-nonce").unwrap(),
            in_scheme: None,
            pcr_select,
        },
        pw(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let attest = rsp.quoted.0;
    match attest.attested {
        TpmuAttest::Quote(info) => {
            assert_eq!(info.pcr_select.as_slice().len(), 2);
            // Unallocated SHA-1 bank was filtered to all zeros.
            assert_eq!(info.pcr_select.as_slice()[0].selection.pcrs(), &[0, 0, 0]);
            // Allocated SHA-256 bank kept PCRs 0 and 7 (bit 0 and bit 7 = 0x81).
            assert_eq!(
                info.pcr_select.as_slice()[1].selection.pcrs(),
                &[0x81, 0, 0]
            );
            assert_eq!(info.pcr_digest.as_slice(), expected_ha.digest());
        }
        other => panic!("unexpected attested variant: {other:?}"),
    }
    let mut attest_wire = [0u8; TpmsAttest::MAX_SIZE];
    let attest_len = attest.marshal(&mut attest_wire);
    let mut digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let ha = hash::<MockCrypto>(
        TpmiAlgHash::Sha256,
        &[&attest_wire[..attest_len]],
        &mut digest,
    )
    .unwrap();
    assert!(ecc_pub.verify(ha.digest(), rsp.signature.unwrap()).unwrap());

    // 2. Quote with pure ML-DSA-44 (uses signer's nameAlg = SHA-256 for PCR digest).
    let rsp = run_command_with_sessions(
        &Quote {
            sign_handle: Some(make_obj_handle(mldsa_handle)),
            qualifying_data: Tpm2bData::new(b"pqc-quote").unwrap(),
            in_scheme: None,
            pcr_select,
        },
        pw(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let attest = rsp.quoted.0;
    match attest.attested {
        TpmuAttest::Quote(info) => {
            assert_eq!(info.pcr_digest.as_slice(), expected_ha.digest());
        }
        other => panic!("unexpected attested variant: {other:?}"),
    }
    let attest_len = attest.marshal(&mut attest_wire);
    assert!(
        mldsa_pub
            .verify_message(&[], &[&attest_wire[..attest_len]], rsp.signature.unwrap())
            .unwrap()
    );

    // 3. Quote with TPM_RH_NULL and a hashed inScheme succeeds with NULL signature
    //    (Part 3 §18.4 v185).
    let rsp = run_command_with_sessions(
        &Quote {
            sign_handle: None,
            qualifying_data: Tpm2bData::new(b"unsigned-quote").unwrap(),
            in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256)),
            pcr_select,
        },
        pw(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert!(rsp.signature.is_none());
    assert_eq!(rsp.quoted.0.qualified_signer, Name::Handle(Handle::RH_NULL));
    match rsp.quoted.0.attested {
        TpmuAttest::Quote(info) => {
            assert_eq!(info.pcr_digest.as_slice(), expected_ha.digest());
        }
        other => panic!("unexpected attested variant: {other:?}"),
    }

    // 4. Quote with TPM_RH_NULL and no hash in inScheme -> SCHEME + parameter 2.
    for scheme in [None, Some(TpmtSigScheme::Eddsa)] {
        let err = run_command_with_sessions(
            &Quote {
                sign_handle: None,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: scheme,
                pcr_select,
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::SCHEME.with(Position::parameter(2)))
        );
    }
}

#[test]
fn certify_hash_eddsa_and_unsupported_scheme_does_not_enter_failure_mode() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);

    let eddsa_handle = Handle(0x8000_0001);
    let sm2_handle = Handle(0x8000_0002);
    let target_handle = Handle(0x8000_0003);

    // 1. Ed25519ph (HashEddsa) signer.
    let mut rng = <MockCrypto as Random>::Rng::default();
    let scheme = Some(TpmtEccScheme::HashEddsa);
    let priv_key =
        EccPrivateKey::<MockCrypto>::generate(&mut rng, TpmEccCurve::Curve25519, scheme).unwrap();
    let mut x_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let mut y_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let point = priv_key.point(&mut x_buf, &mut y_buf).unwrap();
    let pub_key = EccPublicKey::<MockCrypto>::load(TpmEccCurve::Curve25519, scheme, point)
        .unwrap()
        .unwrap();
    let verify_key = EccPublicKey::<MockCrypto>::load(TpmEccCurve::Curve25519, scheme, point)
        .unwrap()
        .unwrap();

    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: eddsa_handle,
            hierarchy: Handle::RH_ENDORSEMENT,
            object_attributes: TpmaObject::SIGN_ENCRYPT
                | TpmaObject::RESTRICTED
                | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: sha256_name(b"ed25519ph-signer"),
            qualified_name: sha256_name(b"ed25519ph-signer-q"),
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Ecc {
                parms: TpmsEccParms {
                    symmetric: None,
                    scheme,
                    curve_id: TpmEccCurve::Curve25519,
                    kdf: None,
                },
                public: pub_key,
                private: Some(priv_key),
            },
        })
        .unwrap();

    // 2. ECC P-256 key configured with SM2 scheme (unsupported by MockCrypto).
    let sm2_scheme = Some(TpmtEccScheme::Sm2(TpmiAlgHash::Sha256));
    let sm2_priv =
        EccPrivateKey::<MockCrypto>::generate(&mut rng, TpmEccCurve::NistP256, sm2_scheme).unwrap();
    let sm2_point = sm2_priv.point(&mut x_buf, &mut y_buf).unwrap();
    let sm2_pub = EccPublicKey::<MockCrypto>::load(TpmEccCurve::NistP256, sm2_scheme, sm2_point)
        .unwrap()
        .unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: sm2_handle,
            hierarchy: Handle::RH_ENDORSEMENT,
            object_attributes: TpmaObject::SIGN_ENCRYPT
                | TpmaObject::RESTRICTED
                | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: sha256_name(b"sm2-signer"),
            qualified_name: sha256_name(b"sm2-signer-q"),
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Ecc {
                parms: TpmsEccParms {
                    symmetric: None,
                    scheme: sm2_scheme,
                    curve_id: TpmEccCurve::NistP256,
                    kdf: None,
                },
                public: sm2_pub,
                private: Some(sm2_priv),
            },
        })
        .unwrap();

    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: target_handle,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT,
            name_alg: TpmiAlgHash::Sha256,
            name: sha256_name(b"target"),
            qualified_name: sha256_name(b"target-q"),
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        })
        .unwrap();

    // Certify with HashEddsa succeeds and verifies with SHA-512 prehash.
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp = run_command_with_sessions(
        &Certify {
            object_handle: make_obj_handle(target_handle),
            sign_handle: Some(make_obj_handle(eddsa_handle)),
            qualifying_data: Tpm2bData::new(b"eddsa-nonce").unwrap(),
            in_scheme: Some(TpmtSigScheme::HashEddsa),
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let mut attest_wire = [0u8; TpmsAttest::MAX_SIZE];
    let attest_len = rsp.certify_info.0.marshal(&mut attest_wire);
    let mut digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let ha = hash::<MockCrypto>(
        TpmiAlgHash::Sha512,
        &[&attest_wire[..attest_len]],
        &mut digest,
    )
    .unwrap();
    assert!(
        verify_key
            .verify(ha.digest(), rsp.signature.unwrap())
            .unwrap()
    );

    // Unsupported SM2 signing returns non-fatal TPM_RC_SCHEME and does NOT enter failure mode.
    let err = run_command_with_sessions(
        &Certify {
            object_handle: make_obj_handle(target_handle),
            sign_handle: Some(make_obj_handle(sm2_handle)),
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::SCHEME.with(Position::parameter(2)))
    );
    assert!(engine.state().failure.is_none());
}

#[test]
fn attest_and_quote_reject_unsupported_hashes_with_position() {
    let mut platform = common::TestPlatform::default();
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    run_command(
        &Startup {
            startup_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    // Load a dummy target object so Certify reaches scheme validation.
    let target_handle = Handle(0x8000_0001);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: target_handle,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT,
            name_alg: TpmiAlgHash::Sha256,
            name: sha256_name(b"target"),
            qualified_name: sha256_name(b"target-q"),
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        })
        .unwrap();

    // Unsupported scheme in `in_scheme` (P2) is rejected with SCHEME + P2 even
    // when `sign_handle` is `TPM_RH_NULL` (`TestPlatform` has no ECDSA support).
    let err = run_command_with_sessions(
        &Certify {
            object_handle: make_obj_handle(target_handle),
            sign_handle: None,
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256)),
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::SCHEME.with(Position::parameter(2)))
    );

    // Unsupported hash in `Quote::pcr_select` (P3) is rejected with HASH + P3.
    let pcr_select = TpmlPcrSelection::new(&[TpmsPcrSelection {
        hash: TpmiAlgHash::Sha256,
        selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
    }])
    .unwrap();
    let err = run_command_with_sessions(
        &Quote {
            sign_handle: None,
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
            pcr_select,
        },
        pw(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HASH.with(Position::parameter(3)))
    );
}

#[test]
fn unloaded_handles_return_reference_h_or_handle_in_wire_order() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    let loaded_obj = Handle(0x8000_0001);
    let loaded_non_signer_non_protector = Handle(0x8000_0002);
    let loaded_audit_sess = Handle(0x0200_0001);

    let unloaded_transient_1 = Handle(0x8000_0091);
    let unloaded_transient_2 = Handle(0x8000_0092);
    let unloaded_persistent_1 = Handle(0x8100_0091);
    let unloaded_persistent_2 = Handle(0x8100_0092);
    let unloaded_hmac_sess = Handle(0x0200_0039);

    engine
        .state_mut()
        .objects
        .insert(make_hmac_signer(loaded_obj, Handle::RH_OWNER, b"signer"))
        .unwrap();
    // Sym object: neither a valid signing key (`KEY + Hn`) nor an asymmetric
    // restricted decryption key (`TYPE + Hn`).
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: loaded_non_signer_non_protector,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT,
            name_alg: TpmiAlgHash::Sha256,
            name: sha256_name(b"sym-obj"),
            qualified_name: sha256_name(b"sym-obj-q"),
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        })
        .unwrap();
    engine
        .state_mut()
        .sessions
        .insert(Session::new(
            loaded_audit_sess,
            SessionKind::Audit {
                digest: TpmtHaBuf::new(TpmiAlgHash::Sha256, &[0xAA; 32]).unwrap(),
                exclusive: true,
            },
        ))
        .unwrap();

    let empty_data = Tpm2bData::new(b"").unwrap();
    let empty_digest = Tpm2bDigest::new(b"").unwrap();
    let empty_id_obj = Tpm2bIdObject::new(b"").unwrap();
    let empty_secret = Tpm2bEncryptedSecret::new(b"").unwrap();
    let dummy_ticket = TpmtTkCreation::Creation(Handle::RH_OWNER, empty_digest);

    // 1. ActivateCredential: H1 = activateHandle, H2 = keyHandle.
    assert_eq!(
        run_command_with_sessions(
            &ActivateCredential {
                activate_handle: make_obj_handle(unloaded_transient_1),
                key_handle: make_obj_handle(loaded_obj),
                credential_blob: empty_id_obj,
                secret: empty_secret,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H0)
    );
    assert_eq!(
        run_command_with_sessions(
            &ActivateCredential {
                activate_handle: make_obj_handle(unloaded_persistent_1),
                key_handle: make_obj_handle(loaded_obj),
                credential_blob: empty_id_obj,
                secret: empty_secret,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1)))
    );
    assert_eq!(
        run_command_with_sessions(
            &ActivateCredential {
                activate_handle: make_obj_handle(loaded_obj),
                key_handle: make_obj_handle(unloaded_transient_2),
                credential_blob: empty_id_obj,
                secret: empty_secret,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H1)
    );
    assert_eq!(
        run_command_with_sessions(
            &ActivateCredential {
                activate_handle: make_obj_handle(loaded_obj),
                key_handle: make_obj_handle(unloaded_persistent_2),
                credential_blob: empty_id_obj,
                secret: empty_secret,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(2)))
    );
    // Wire order: H1 load check precedes H2 load check and H2 command-body `TYPE + H2`.
    assert_eq!(
        run_command_with_sessions(
            &ActivateCredential {
                activate_handle: make_obj_handle(unloaded_transient_1),
                key_handle: make_obj_handle(unloaded_persistent_2),
                credential_blob: empty_id_obj,
                secret: empty_secret,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H0)
    );
    assert_eq!(
        run_command_with_sessions(
            &ActivateCredential {
                activate_handle: make_obj_handle(unloaded_transient_1),
                key_handle: make_obj_handle(loaded_non_signer_non_protector),
                credential_blob: empty_id_obj,
                secret: empty_secret,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H0)
    );

    // 2. Certify: H1 = objectHandle, H2 = signHandle.
    assert_eq!(
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(unloaded_transient_1),
                sign_handle: None,
                qualifying_data: empty_data,
                in_scheme: None,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H0)
    );
    assert_eq!(
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(unloaded_persistent_1),
                sign_handle: None,
                qualifying_data: empty_data,
                in_scheme: None,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1)))
    );
    assert_eq!(
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(loaded_obj),
                sign_handle: Some(make_obj_handle(unloaded_transient_2)),
                qualifying_data: empty_data,
                in_scheme: None,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H1)
    );
    assert_eq!(
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(loaded_obj),
                sign_handle: Some(make_obj_handle(unloaded_persistent_2)),
                qualifying_data: empty_data,
                in_scheme: None,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(2)))
    );
    // Wire order: H1 load check precedes H2 load check, `KEY + H2`, and `SCHEME + P2`.
    assert_eq!(
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(unloaded_transient_1),
                sign_handle: Some(make_obj_handle(unloaded_persistent_2)),
                qualifying_data: empty_data,
                in_scheme: None,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H0)
    );
    assert_eq!(
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(unloaded_transient_1),
                sign_handle: Some(make_obj_handle(loaded_non_signer_non_protector)),
                qualifying_data: empty_data,
                in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256)),
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H0)
    );

    // 3. CertifyCreation: H1 = signHandle, H2 = objectHandle.
    assert_eq!(
        run_command_with_sessions(
            &CertifyCreation {
                sign_handle: Some(make_obj_handle(unloaded_transient_1)),
                object_handle: make_obj_handle(loaded_obj),
                qualifying_data: empty_data,
                creation_hash: empty_digest,
                in_scheme: None,
                creation_ticket: dummy_ticket,
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H0)
    );
    assert_eq!(
        run_command_with_sessions(
            &CertifyCreation {
                sign_handle: Some(make_obj_handle(unloaded_persistent_1)),
                object_handle: make_obj_handle(loaded_obj),
                qualifying_data: empty_data,
                creation_hash: empty_digest,
                in_scheme: None,
                creation_ticket: dummy_ticket,
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1)))
    );
    assert_eq!(
        run_command_with_sessions(
            &CertifyCreation {
                sign_handle: None,
                object_handle: make_obj_handle(unloaded_transient_2),
                qualifying_data: empty_data,
                creation_hash: empty_digest,
                in_scheme: None,
                creation_ticket: dummy_ticket,
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H1)
    );
    assert_eq!(
        run_command_with_sessions(
            &CertifyCreation {
                sign_handle: None,
                object_handle: make_obj_handle(unloaded_persistent_2),
                qualifying_data: empty_data,
                creation_hash: empty_digest,
                in_scheme: None,
                creation_ticket: dummy_ticket,
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(2)))
    );
    assert_eq!(
        run_command_with_sessions(
            &CertifyCreation {
                sign_handle: Some(make_obj_handle(unloaded_transient_1)),
                object_handle: make_obj_handle(unloaded_persistent_2),
                qualifying_data: empty_data,
                creation_hash: empty_digest,
                in_scheme: None,
                creation_ticket: dummy_ticket,
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H0)
    );

    // 4. GetSessionAuditDigest: H1 = privacyAdminHandle, H2 = signHandle, H3 = sessionHandle.
    assert_eq!(
        run_command_with_sessions(
            &GetSessionAuditDigest {
                privacy_admin_handle: Handle::RH_ENDORSEMENT,
                sign_handle: Some(make_obj_handle(unloaded_transient_1)),
                session_handle: loaded_audit_sess,
                qualifying_data: empty_data,
                in_scheme: None,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H1)
    );
    assert_eq!(
        run_command_with_sessions(
            &GetSessionAuditDigest {
                privacy_admin_handle: Handle::RH_ENDORSEMENT,
                sign_handle: Some(make_obj_handle(unloaded_persistent_1)),
                session_handle: loaded_audit_sess,
                qualifying_data: empty_data,
                in_scheme: None,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(2)))
    );
    assert_eq!(
        run_command_with_sessions(
            &GetSessionAuditDigest {
                privacy_admin_handle: Handle::RH_ENDORSEMENT,
                sign_handle: None,
                session_handle: unloaded_hmac_sess,
                qualifying_data: empty_data,
                in_scheme: None,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H2)
    );
    // Wire order: unloaded H2 wins over unloaded H3; unloaded H3 wins over H2 `KEY + H2`.
    assert_eq!(
        run_command_with_sessions(
            &GetSessionAuditDigest {
                privacy_admin_handle: Handle::RH_ENDORSEMENT,
                sign_handle: Some(make_obj_handle(unloaded_transient_1)),
                session_handle: unloaded_hmac_sess,
                qualifying_data: empty_data,
                in_scheme: None,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H1)
    );
    assert_eq!(
        run_command_with_sessions(
            &GetSessionAuditDigest {
                privacy_admin_handle: Handle::RH_ENDORSEMENT,
                sign_handle: Some(make_obj_handle(loaded_non_signer_non_protector)),
                session_handle: unloaded_hmac_sess,
                qualifying_data: empty_data,
                in_scheme: None,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H2)
    );

    // 5. Quote: H1 = signHandle.
    assert_eq!(
        run_command_with_sessions(
            &Quote {
                sign_handle: Some(make_obj_handle(unloaded_transient_1)),
                qualifying_data: empty_data,
                in_scheme: None,
                pcr_select: TpmlPcrSelection::default(),
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H0)
    );
    assert_eq!(
        run_command_with_sessions(
            &Quote {
                sign_handle: Some(make_obj_handle(unloaded_persistent_1)),
                qualifying_data: empty_data,
                in_scheme: None,
                pcr_select: TpmlPcrSelection::default(),
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1)))
    );

    // 6. MakeCredential: H1 = handle.
    assert_eq!(
        run_command(
            &MakeCredential {
                handle: make_obj_handle(unloaded_transient_1),
                credential: empty_digest,
                object_name: Name::Empty,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H0)
    );
    assert_eq!(
        run_command(
            &MakeCredential {
                handle: make_obj_handle(unloaded_persistent_1),
                credential: empty_digest,
                object_name: Name::Empty,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1)))
    );
}

#[test]
fn handle_load_status_precedes_parameter_unmarshaling() {
    use tpm2::{CommandHeader, Locality, TpmCc};

    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);

    let loaded_obj = Handle(0x8000_0001);
    engine
        .state_mut()
        .objects
        .insert(make_hmac_signer(loaded_obj, Handle::RH_OWNER, b"signer"))
        .unwrap();

    let unloaded_transient = Handle(0x8000_0099);
    let unloaded_persistent = Handle(0x8100_0099);
    let unloaded_hmac_sess = Handle(0x0200_0039);

    let exec_raw = |engine: &mut Engine<'_, CryptoPlatform>,
                    code: TpmCc,
                    handles: &[Handle],
                    param_bytes: &[u8]|
     -> TpmRc {
        let mut body = Vec::with_capacity(handles.len() * 4 + param_bytes.len());
        for h in handles {
            body.extend_from_slice(&h.0.to_be_bytes());
        }
        body.extend_from_slice(param_bytes);
        let cmd = common::raw_cmd(
            common::NO_SESSIONS,
            (CommandHeader::MAX_SIZE + body.len()) as u32,
            code,
            &body,
        );
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        common::parse_error_response(engine.execute_command(Locality::ZERO, &cmd, &mut rsp))
    };

    // Malformed / truncated / invalid-selector parameter bytes that would fail
    // `unmarshal_command` with INSUFFICIENT, SELECTOR, or SIZE if parameter
    // unmarshaling ran before handle load-status checks.
    let bad_params_cases: &[&[u8]] = &[
        &[],                             // truncated -> INSUFFICIENT + P1
        &[0x00, 0x00, 0xFF, 0xFF],       // invalid scheme/union selector -> SELECTOR + P2
        &[0xFF, 0xFF, 0xDE, 0xAD, 0xBE], // oversized Tpm2b -> SIZE + P1
    ];

    for &bad_params in bad_params_cases {
        // ActivateCredential: H1 unloaded transient, H2 unloaded persistent.
        assert_eq!(
            exec_raw(
                &mut engine,
                TpmCc::ActivateCredential,
                &[unloaded_transient, loaded_obj],
                bad_params,
            ),
            TpmRc::REFERENCE_H0
        );
        assert_eq!(
            exec_raw(
                &mut engine,
                TpmCc::ActivateCredential,
                &[loaded_obj, unloaded_persistent],
                bad_params,
            ),
            TpmRc::HANDLE.with(Position::handle(2))
        );

        // Certify: H1 unloaded transient, H2 unloaded transient.
        assert_eq!(
            exec_raw(
                &mut engine,
                TpmCc::Certify,
                &[unloaded_transient, Handle::RH_NULL],
                bad_params,
            ),
            TpmRc::REFERENCE_H0
        );
        assert_eq!(
            exec_raw(
                &mut engine,
                TpmCc::Certify,
                &[loaded_obj, unloaded_transient],
                bad_params,
            ),
            TpmRc::REFERENCE_H1
        );

        // CertifyCreation: H1 unloaded transient, H2 unloaded transient.
        assert_eq!(
            exec_raw(
                &mut engine,
                TpmCc::CertifyCreation,
                &[unloaded_transient, loaded_obj],
                bad_params,
            ),
            TpmRc::REFERENCE_H0
        );
        assert_eq!(
            exec_raw(
                &mut engine,
                TpmCc::CertifyCreation,
                &[Handle::RH_NULL, unloaded_transient],
                bad_params,
            ),
            TpmRc::REFERENCE_H1
        );

        // GetSessionAuditDigest: H2 unloaded transient, H3 unloaded audit session.
        assert_eq!(
            exec_raw(
                &mut engine,
                TpmCc::GetSessionAuditDigest,
                &[
                    Handle::RH_ENDORSEMENT,
                    unloaded_transient,
                    unloaded_hmac_sess
                ],
                bad_params,
            ),
            TpmRc::REFERENCE_H1
        );
        assert_eq!(
            exec_raw(
                &mut engine,
                TpmCc::GetSessionAuditDigest,
                &[Handle::RH_ENDORSEMENT, Handle::RH_NULL, unloaded_hmac_sess],
                bad_params,
            ),
            TpmRc::REFERENCE_H2
        );

        // Quote: H1 unloaded transient & unloaded persistent.
        assert_eq!(
            exec_raw(&mut engine, TpmCc::Quote, &[unloaded_transient], bad_params),
            TpmRc::REFERENCE_H0
        );
        assert_eq!(
            exec_raw(
                &mut engine,
                TpmCc::Quote,
                &[unloaded_persistent],
                bad_params,
            ),
            TpmRc::HANDLE.with(Position::handle(1))
        );

        // MakeCredential: H1 unloaded transient & unloaded persistent.
        assert_eq!(
            exec_raw(
                &mut engine,
                TpmCc::MakeCredential,
                &[unloaded_transient],
                bad_params,
            ),
            TpmRc::REFERENCE_H0
        );
        assert_eq!(
            exec_raw(
                &mut engine,
                TpmCc::MakeCredential,
                &[unloaded_persistent],
                bad_params,
            ),
            TpmRc::HANDLE.with(Position::handle(1))
        );
    }

    // Pass 1 (`unmarshal_handles`) still runs across ALL handles before Pass 2
    // load-status checks (`ParseHandleBuffer` before `EntityGetLoadStatus`):
    // unloaded transient H1 + invalid handle type H2 -> `VALUE + H2`, not `REFERENCE_H0`.
    assert_eq!(
        exec_raw(
            &mut engine,
            TpmCc::Certify,
            &[unloaded_transient, Handle::RH_OWNER],
            &[],
        ),
        TpmRc::VALUE.with(Position::handle(2))
    );
    assert_eq!(
        exec_raw(
            &mut engine,
            TpmCc::GetSessionAuditDigest,
            &[
                Handle::RH_ENDORSEMENT,
                unloaded_transient,
                Handle(0x0300_0001)
            ],
            &[],
        ),
        TpmRc::VALUE.with(Position::handle(3))
    );
}

#[test]
fn certify_creation_rejects_fw_and_svn_limited_hierarchies() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);

    let sh_proof = [0x11; PROOF_SIZE];
    let eh_proof = [0x22; PROOF_SIZE];
    let ph_proof = [0x33; PROOF_SIZE];
    let null_proof = [0x44; PROOF_SIZE];
    engine.state_mut().nv.persistent.sh_proof = sh_proof;
    engine.state_mut().nv.persistent.eh_proof = eh_proof;
    engine.state_mut().nv.persistent.ph_proof = ph_proof;
    engine.state_mut().nv.reset.null_proof = null_proof;

    let obj_handle = Handle(0x8000_0001);
    let obj_name = sha256_name(b"limited-hierarchy-created-obj");
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: obj_handle,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT,
            name_alg: TpmiAlgHash::Sha256,
            name: obj_name.clone(),
            qualified_name: sha256_name(b"limited-hierarchy-created-obj-qname"),
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        })
        .unwrap();

    let creation_hash = [0x55u8; 32];
    let mut obj_name_buf = [0u8; Name::MAX_BYTES];
    let obj_name_bytes = obj_name.as_name().to_bytes(&mut obj_name_buf);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    let cases = [
        (
            Handle::RH_OWNER,
            sh_proof,
            Handle::RH_FW_OWNER,
            Handle::RH_SVN_OWNER_BASE,
        ),
        (
            Handle::RH_ENDORSEMENT,
            eh_proof,
            Handle::RH_FW_ENDORSEMENT,
            Handle::RH_SVN_ENDORSEMENT_BASE,
        ),
        (
            Handle::RH_PLATFORM,
            ph_proof,
            Handle::RH_FW_PLATFORM,
            Handle::RH_SVN_PLATFORM_BASE,
        ),
        (
            Handle::RH_NULL,
            null_proof,
            Handle::RH_FW_NULL,
            Handle::RH_SVN_NULL_BASE,
        ),
    ];

    for (base, proof, fw_handle, svn_base) in cases {
        let mut ticket_mac = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let mac = hmac::<MockCrypto>(
            TpmiAlgHash::Sha256,
            &proof,
            &[&0x8021u16.to_be_bytes(), obj_name_bytes, &creation_hash],
            &mut ticket_mac,
        )
        .unwrap();
        let valid_digest = Tpm2bDigest::new(mac.digest()).unwrap();

        // Baseline: the base-hierarchy creation ticket succeeds.
        run_command_with_sessions(
            &CertifyCreation {
                sign_handle: None,
                object_handle: make_obj_handle(obj_handle),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
                in_scheme: None,
                creation_ticket: TpmtTkCreation::Creation(base, valid_digest),
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        // Mutating the ticket hierarchy to the corresponding FW-limited handle
        // must fail with unpositioned `TPM_RC_FW_LIMITED`.
        let err = run_command_with_sessions(
            &CertifyCreation {
                sign_handle: None,
                object_handle: make_obj_handle(obj_handle),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
                in_scheme: None,
                creation_ticket: TpmtTkCreation::Creation(fw_handle, valid_digest),
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::FW_LIMITED.to_rc()));

        // Mutating the ticket hierarchy to any SVN-limited handle in the base
        // range (min, +1, max) must fail with unpositioned `TPM_RC_SVN_LIMITED`.
        for svn in [0u32, 1, Handle::SVN_MAX] {
            let svn_handle = Handle(svn_base.0 + svn);
            let err = run_command_with_sessions(
                &CertifyCreation {
                    sign_handle: None,
                    object_handle: make_obj_handle(obj_handle),
                    qualifying_data: Tpm2bData::new(b"").unwrap(),
                    creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
                    in_scheme: None,
                    creation_ticket: TpmtTkCreation::Creation(svn_handle, valid_digest),
                },
                pw(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err();
            assert_eq!(err, ClientError::Tpm(TpmRc::SVN_LIMITED.to_rc()));
        }
    }

    // Proof resolution runs before digest comparison, so even a wrong digest
    // on a limited hierarchy reports `FW_LIMITED` / `SVN_LIMITED` rather than
    // `TICKET + P4`.
    let wrong_digest = Tpm2bDigest::new(&[0xAA; 32]).unwrap();
    for (handle, expected) in [
        (Handle::RH_FW_OWNER, TpmRc::FW_LIMITED.to_rc()),
        (
            Handle(Handle::RH_SVN_OWNER_BASE.0 + 1),
            TpmRc::SVN_LIMITED.to_rc(),
        ),
    ] {
        let err = run_command_with_sessions(
            &CertifyCreation {
                sign_handle: None,
                object_handle: make_obj_handle(obj_handle),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
                in_scheme: None,
                creation_ticket: TpmtTkCreation::Creation(handle, wrong_digest),
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(expected));
    }
}

#[test]
fn public_only_keys_return_auth_unavailable_without_latching_failure() {
    fn strip_private(obj: &mut LoadedObject<MockCrypto>) {
        match &mut obj.key {
            ObjectKey::Rsa { private, .. } => *private = None,
            ObjectKey::Ecc { private, .. } => *private = None,
            ObjectKey::Mldsa { private, .. } => *private = None,
            ObjectKey::HashMldsa { private, .. } => *private = None,
            ObjectKey::Mlkem { private, .. } => *private = None,
            ObjectKey::KeyedHash { secret, .. } => *secret = None,
            ObjectKey::Sym { key, .. } => *key = None,
        }
        assert!(!obj.key.has_private());
    }

    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);

    let priv_obj_handle = Handle(0x8000_0007);
    let priv_obj_name = sha256_name(b"private-object");
    let priv_obj = LoadedObject {
        handle: priv_obj_handle,
        hierarchy: Handle::RH_OWNER,
        object_attributes: TpmaObject::DECRYPT,
        name_alg: TpmiAlgHash::Sha256,
        name: priv_obj_name.clone(),
        qualified_name: sha256_name(b"private-object-qname"),
        auth_value: Default::default(),
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key: ObjectKey::Sym {
            parms: tpm2::TpmtSymDefObject {
                alg: tpm2::AlgSym::Aes128,
                mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
            },
            unique: Default::default(),
            key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
        },
    };
    assert!(priv_obj.key.has_private());
    engine.state_mut().objects.insert(priv_obj).unwrap();

    let audit_session_handle = Handle(0x0200_0001);
    engine
        .state_mut()
        .sessions
        .insert(Session::new(
            audit_session_handle,
            SessionKind::Audit {
                digest: TpmtHaBuf::zeroed(TpmiAlgHash::Sha256),
                exclusive: true,
            },
        ))
        .unwrap();

    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    // 1. `TPM2_MakeCredential` succeeds on public-only RSA/ECC/ML-KEM EKs, while
    //    `TPM2_ActivateCredential` with those public-only `keyHandle`s returns
    //    `TPM_RC_AUTH_UNAVAILABLE` and does not latch sticky `TPM_RC_FAILURE`.
    let pub_ek_handle = Handle(0x8000_0001);
    for mut pub_ek in [
        make_rsa_protector(pub_ek_handle),
        make_ecc_protector(pub_ek_handle),
        make_mlkem_protector(pub_ek_handle),
    ] {
        strip_private(&mut pub_ek);
        engine.state_mut().objects.insert(pub_ek).unwrap();

        let mut mk_rsp = [0u8; MAX_RESPONSE_SIZE];
        let mk = run_command(
            &MakeCredential {
                handle: make_obj_handle(pub_ek_handle),
                credential: Tpm2bDigest::new(b"secret-cred").unwrap(),
                object_name: priv_obj_name.as_name(),
            },
            &mut engine,
            &mut mk_rsp,
        )
        .unwrap();

        let err = run_command_with_sessions(
            &ActivateCredential {
                activate_handle: make_obj_handle(priv_obj_handle),
                key_handle: make_obj_handle(pub_ek_handle),
                credential_blob: mk.credential_blob,
                secret: mk.secret,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE));
        assert!(engine.state().failure.is_none());
    }

    // 2. Public-only `activateHandle` with a full `keyHandle` returns
    //    `TPM_RC_AUTH_UNAVAILABLE` and does not latch failure mode.
    let priv_ek = make_ecc_protector(Handle(0x8000_0004));
    assert!(priv_ek.key.has_private());
    engine.state_mut().objects.insert(priv_ek).unwrap();

    let (mut pub_ecc_signer, _) = make_ecc_signer(Handle(0x8000_0005), Handle::RH_OWNER);
    strip_private(&mut pub_ecc_signer);
    engine.state_mut().objects.insert(pub_ecc_signer).unwrap();

    let err = run_command_with_sessions(
        &ActivateCredential {
            activate_handle: make_obj_handle(Handle(0x8000_0005)),
            key_handle: make_obj_handle(Handle(0x8000_0004)),
            credential_blob: Tpm2bIdObject::new(&[0u8; 4]).unwrap(),
            secret: Tpm2bEncryptedSecret::new(&[0u8; 4]).unwrap(),
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE));
    assert!(engine.state().failure.is_none());

    // 3. `TPM2_Certify` rejects public-only `objectHandle` even when `signHandle` is `RH_NULL`.
    let err = run_command_with_sessions(
        &Certify {
            object_handle: make_obj_handle(Handle(0x8000_0005)),
            sign_handle: None,
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE));

    // 4. Attestation commands reject public-only `signHandle` (ECC and ML-DSA)
    //    with `TPM_RC_AUTH_UNAVAILABLE`.
    let (mut pub_mldsa_signer, _) = make_mldsa_signer(Handle(0x8000_0006), Handle::RH_OWNER);
    strip_private(&mut pub_mldsa_signer);
    engine.state_mut().objects.insert(pub_mldsa_signer).unwrap();

    for pub_signer in [Handle(0x8000_0005), Handle(0x8000_0006)] {
        let err = run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(priv_obj_handle),
                sign_handle: Some(make_obj_handle(pub_signer)),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE));

        let err = run_command_with_sessions(
            &CertifyCreation {
                sign_handle: Some(make_obj_handle(pub_signer)),
                object_handle: make_obj_handle(priv_obj_handle),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&[0u8; 32]).unwrap(),
                in_scheme: None,
                creation_ticket: TpmtTkCreation::Creation(
                    Handle::RH_OWNER,
                    Tpm2bDigest::new(&[0u8; 32]).unwrap(),
                ),
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE));

        let err = run_command_with_sessions(
            &Quote {
                sign_handle: Some(make_obj_handle(pub_signer)),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
                pcr_select: TpmlPcrSelection::default(),
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE));

        let err = run_command_with_sessions(
            &GetSessionAuditDigest {
                privacy_admin_handle: Handle::RH_ENDORSEMENT,
                sign_handle: Some(make_obj_handle(pub_signer)),
                session_handle: audit_session_handle,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE));
    }

    // 5. Engine remains healthy (not in sticky failure mode): a valid command succeeds.
    assert!(engine.state().failure.is_none());
    run_command_with_sessions(
        &Certify {
            object_handle: make_obj_handle(priv_obj_handle),
            sign_handle: None,
            qualifying_data: Tpm2bData::new(b"still-alive").unwrap(),
            in_scheme: None,
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
}

#[test]
fn quote_curve25519_eddsa_and_hasheddsa() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);
    let mut rng = <MockCrypto as Random>::Rng::default();
    let mut x_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let mut y_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];

    let mut insert_ed25519 = |handle: Handle, scheme: TpmtEccScheme| {
        let priv_key =
            EccPrivateKey::<MockCrypto>::generate(&mut rng, TpmEccCurve::Curve25519, Some(scheme))
                .unwrap();
        let point = priv_key.point(&mut x_buf, &mut y_buf).unwrap();
        let pub_key =
            EccPublicKey::<MockCrypto>::load(TpmEccCurve::Curve25519, Some(scheme), point)
                .unwrap()
                .unwrap();
        let verify_key =
            EccPublicKey::<MockCrypto>::load(TpmEccCurve::Curve25519, Some(scheme), point)
                .unwrap()
                .unwrap();
        engine
            .state_mut()
            .objects
            .insert(LoadedObject {
                handle,
                hierarchy: Handle::RH_ENDORSEMENT,
                object_attributes: TpmaObject::SIGN_ENCRYPT
                    | TpmaObject::RESTRICTED
                    | TpmaObject::USER_WITH_AUTH,
                name_alg: TpmiAlgHash::Sha256,
                name: sha256_name(b"ed25519-quote-signer"),
                qualified_name: sha256_name(b"ed25519-quote-signer-q"),
                auth_value: Default::default(),
                auth_policy: Default::default(),
                seed_value: Default::default(),
                st_clear: false,
                is_external: false,
                is_evict_copy: false,
                sequence: None,
                key: ObjectKey::Ecc {
                    parms: TpmsEccParms {
                        symmetric: None,
                        scheme: Some(scheme),
                        curve_id: TpmEccCurve::Curve25519,
                        kdf: None,
                    },
                    public: pub_key,
                    private: Some(priv_key),
                },
            })
            .unwrap();
        verify_key
    };

    let eddsa_handle = Handle(0x8000_0001);
    let hasheddsa_handle = Handle(0x8000_0002);
    let eddsa_verify = insert_ed25519(eddsa_handle, TpmtEccScheme::Eddsa);
    let hasheddsa_verify = insert_ed25519(hasheddsa_handle, TpmtEccScheme::HashEddsa);

    engine.state_mut().pcrs.banks.digests[0] = [0x11; 32];
    let pcr_select = TpmlPcrSelection::new(&[TpmsPcrSelection {
        hash: TpmiAlgHash::Sha256,
        selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
    }])
    .unwrap();

    let mut sha256_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let expected_sha256 =
        hash::<MockCrypto>(TpmiAlgHash::Sha256, &[&[0x11; 32]], &mut sha256_buf).unwrap();
    let mut sha512_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let expected_sha512 =
        hash::<MockCrypto>(TpmiAlgHash::Sha512, &[&[0x11; 32]], &mut sha512_buf).unwrap();

    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let mut attest_wire = [0u8; TpmsAttest::MAX_SIZE];

    // 1. Pure EdDSA uses signer's nameAlg (SHA-256) for pcr_digest.
    let rsp = run_command_with_sessions(
        &Quote {
            sign_handle: Some(make_obj_handle(eddsa_handle)),
            qualifying_data: Tpm2bData::new(b"quote-eddsa").unwrap(),
            in_scheme: None,
            pcr_select,
        },
        pw(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let attest = rsp.quoted.0;
    match attest.attested {
        TpmuAttest::Quote(info) => assert_eq!(info.pcr_digest.as_slice(), expected_sha256.digest()),
        other => panic!("unexpected attested variant: {other:?}"),
    }
    let attest_len = attest.marshal(&mut attest_wire);
    assert!(
        eddsa_verify
            .verify_message(&[&attest_wire[..attest_len]], rsp.signature.unwrap())
            .unwrap()
    );

    // 2. Curve25519 HashEddsa uses implicit SHA-512 for pcr_digest (even when in_scheme is None).
    for in_scheme in [None, Some(TpmtSigScheme::HashEddsa)] {
        let rsp = run_command_with_sessions(
            &Quote {
                sign_handle: Some(make_obj_handle(hasheddsa_handle)),
                qualifying_data: Tpm2bData::new(b"quote-hasheddsa").unwrap(),
                in_scheme,
                pcr_select,
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        let attest = rsp.quoted.0;
        match attest.attested {
            TpmuAttest::Quote(info) => {
                assert_eq!(info.pcr_digest.as_slice(), expected_sha512.digest());
            }
            other => panic!("unexpected attested variant: {other:?}"),
        }
        let attest_len = attest.marshal(&mut attest_wire);
        let mut prehash_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let prehash = hash::<MockCrypto>(
            TpmiAlgHash::Sha512,
            &[&attest_wire[..attest_len]],
            &mut prehash_buf,
        )
        .unwrap();
        assert!(
            hasheddsa_verify
                .verify(prehash.digest(), rsp.signature.unwrap())
                .unwrap()
        );
    }
}

#[test]
fn review_fixes_audit_hierarchy_obfuscation_and_validation_order() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    state.nv.persistent.sh_proof = [0xAB; PROOF_SIZE];
    state.nv.orderly.clock = 55;
    let mut engine = start_engine(&mut platform, &mut state);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    // 1. SessionStore::insert enforces handle type matches SessionKind.
    assert_eq!(
        engine.state_mut().sessions.insert(Session::new(
            Handle(0x0200_0001),
            SessionKind::Policy(PolicyState::new(TpmiAlgHash::Sha256, 0, 0)),
        )),
        Err(TpmRc::HANDLE.to_rc())
    );

    // 2. Intervening unaudited command clears exclusive audit; failed command does not.
    let audit_sess = Handle(0x0200_0001);
    engine
        .state_mut()
        .sessions
        .insert(Session::new(
            audit_sess,
            SessionKind::Audit {
                digest: TpmtHaBuf::zeroed(TpmiAlgHash::Sha256),
                exclusive: true,
            },
        ))
        .unwrap();
    // Failing command leaves exclusivity intact.
    let _ = run_command_with_sessions(
        &GetSessionAuditDigest {
            privacy_admin_handle: Handle::RH_OWNER,
            sign_handle: None,
            session_handle: audit_sess,
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert!(
        engine
            .state()
            .sessions
            .get(audit_sess)
            .unwrap()
            .is_exclusive_audit()
    );
    // Successful unaudited command (GetRandom) clears exclusivity.
    run_command(
        &tpm2::commands::GetRandom { bytes_requested: 4 },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert!(
        !engine
            .state()
            .sessions
            .get(audit_sess)
            .unwrap()
            .is_exclusive_audit()
    );
    // 24-bit session index collision: MSO mismatch rejected and insert replaces in-slot.
    assert_eq!(
        engine
            .state_mut()
            .sessions
            .set_exclusive_audit(Handle(0x0300_0001)),
        Err(TpmRc::HANDLE.to_rc())
    );
    engine
        .state_mut()
        .sessions
        .insert(Session::new(
            Handle(0x0300_0001),
            SessionKind::Policy(PolicyState::new(TpmiAlgHash::Sha256, 0, 0)),
        ))
        .unwrap();
    assert_eq!(
        engine.state().sessions.get(audit_sess).unwrap().handle,
        Handle(0x0300_0001)
    );

    // 3. Disabled ehEnable returns HIERARCHY + H1 in GetSessionAuditDigest and
    //    REFERENCE_H* for transient objects in resolve_object.
    let (mut ecc_sha384_signer, _) = make_ecc_signer(Handle(0x8000_0001), Handle::RH_OWNER);
    ecc_sha384_signer.name_alg = TpmiAlgHash::Sha384;
    let eh_obj = LoadedObject {
        handle: Handle(0x8000_0002),
        hierarchy: Handle::RH_ENDORSEMENT,
        object_attributes: TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH,
        name_alg: TpmiAlgHash::Sha256,
        name: sha256_name(b"eh-obj"),
        qualified_name: sha256_name(b"eh-obj-q"),
        auth_value: Default::default(),
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key: ObjectKey::Sym {
            parms: tpm2::TpmtSymDefObject {
                alg: tpm2::AlgSym::Aes128,
                mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
            },
            unique: Default::default(),
            key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
        },
    };
    engine
        .state_mut()
        .objects
        .insert(ecc_sha384_signer)
        .unwrap();
    engine.state_mut().objects.insert(eh_obj).unwrap();

    engine.state_mut().nv.clear.eh_enable = false;
    assert_eq!(
        run_command_with_sessions(
            &GetSessionAuditDigest {
                privacy_admin_handle: Handle::RH_ENDORSEMENT,
                sign_handle: None,
                session_handle: audit_sess,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HIERARCHY.with(Position::handle(1)))
    );
    assert_eq!(
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(Handle(0x8000_0002)),
                sign_handle: None,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H0)
    );
    engine.state_mut().nv.clear.eh_enable = true;

    // 4. fill_in_attest_info obfuscates with signer.name_alg (Sha384) rather
    //    than CONTEXT_INTEGRITY_HASH_ALG (Sha256).
    let rsp = run_command_with_sessions(
        &Certify {
            object_handle: make_obj_handle(Handle(0x8000_0002)),
            sign_handle: Some(make_obj_handle(Handle(0x8000_0001))),
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        pw2(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let mut qn_buf = [0u8; Name::MAX_BYTES];
    let qn_bytes = rsp.certify_info.0.qualified_signer.to_bytes(&mut qn_buf);
    let mut obf384 = [0u8; 16];
    kdfa::<MockCrypto>(
        TpmiAlgHash::Sha384,
        &[0xAB; PROOF_SIZE],
        c"OBFUSCATE",
        (qn_bytes, &[]),
        &mut obf384,
    )
    .unwrap();
    assert_eq!(
        rsp.certify_info.0.firmware_version,
        engine
            .platform()
            .firmware_version
            .wrapping_add(u64::from_le_bytes(obf384[..8].try_into().unwrap()))
    );

    // 5. SequenceType::Verify in Certify returns TYPE + H1 (not AUTH_UNAVAILABLE),
    //    while public-only Sym and KeyedHash return AUTH_UNAVAILABLE.
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: Handle(0x8000_0003),
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::empty(),
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::Empty,
            qualified_name: NameBuf::Empty,
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: Some(SequenceType::Verify),
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: None,
            },
        })
        .unwrap();
    assert_eq!(
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(Handle(0x8000_0003)),
                sign_handle: None,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::TYPE.with(Position::handle(1)))
    );

    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: Handle(0x8000_0004),
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: sha256_name(b"pub-hmac"),
            qualified_name: sha256_name(b"pub-hmac-q"),
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::KeyedHash {
                scheme: Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
                unique: Default::default(),
                secret: None,
            },
        })
        .unwrap();
    assert_eq!(
        run_command_with_sessions(
            &Quote {
                sign_handle: Some(make_obj_handle(Handle(0x8000_0004))),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
                pcr_select: TpmlPcrSelection::default(),
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE)
    );

    // 6. CertifyCreation stage ordering: public-only signer -> AUTH_UNAVAILABLE
    //    before sequence check; unsupported inScheme hash -> HASH + P3 before sequence check.
    assert_eq!(
        run_command_with_sessions(
            &CertifyCreation {
                sign_handle: Some(make_obj_handle(Handle(0x8000_0004))),
                object_handle: make_obj_handle(Handle(0x8000_0003)),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&[0u8; 32]).unwrap(),
                in_scheme: None,
                creation_ticket: TpmtTkCreation::Creation(
                    Handle::RH_OWNER,
                    Tpm2bDigest::new(&[0u8; 32]).unwrap(),
                ),
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE)
    );
    assert_eq!(
        run_command_with_sessions(
            &CertifyCreation {
                sign_handle: Some(make_obj_handle(Handle(0x8000_0001))),
                object_handle: make_obj_handle(Handle(0x8000_0003)),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&[0u8; 32]).unwrap(),
                in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sm3_256)),
                creation_ticket: TpmtTkCreation::Creation(
                    Handle::RH_OWNER,
                    Tpm2bDigest::new(&[0u8; 32]).unwrap(),
                ),
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HASH.with(Position::parameter(3)))
    );

    // 7. Quote stage ordering: unsupported PCRselect hash -> HASH + P3 before
    //    signHandle KEY + H1 check.
    assert_eq!(
        run_command_with_sessions(
            &Quote {
                sign_handle: Some(make_obj_handle(Handle(0x8000_0002))),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
                pcr_select: TpmlPcrSelection::new(&[TpmsPcrSelection {
                    hash: TpmiAlgHash::Sm3_256,
                    selection: TpmsPcrSelect::default(),
                }])
                .unwrap(),
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HASH.with(Position::parameter(3)))
    );

    // 8. RSA `secret >= modulus` returns VALUE + P2 (not SIZE + P2), and
    //    disallowed RSA protector scheme returns VALUE + handle.
    let rsa_handle = Handle(0x8000_0005);
    engine
        .state_mut()
        .objects
        .insert(make_rsa_protector(rsa_handle))
        .unwrap();
    let max_secret = [0xFFu8; 256];
    assert_eq!(
        run_command_with_sessions(
            &ActivateCredential {
                activate_handle: make_obj_handle(Handle(0x8000_0002)),
                key_handle: make_obj_handle(rsa_handle),
                credential_blob: Tpm2bIdObject::new(&[0u8; 4]).unwrap(),
                secret: Tpm2bEncryptedSecret::new(&max_secret).unwrap(),
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(2)))
    );

    let mut bad_rsa = make_rsa_protector(Handle(0x8000_0006));
    if let ObjectKey::Rsa { parms, .. } = &mut bad_rsa.key {
        parms.scheme = Some(TpmtRsaScheme::Rsassa(TpmiAlgHash::Sha256));
    }
    engine.state_mut().objects.insert(bad_rsa).unwrap();
    assert_eq!(
        run_command(
            &MakeCredential {
                handle: make_obj_handle(Handle(0x8000_0006)),
                credential: Tpm2bDigest::new(b"cred").unwrap(),
                object_name: sha256_name(b"eh-obj").as_name(),
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1)))
    );

    // 9. #364 rejections: dual-use, X509_SIGN, and wildcard asymmetric scheme.
    let (mut dual_use, _) = make_ecc_signer(Handle(0x8000_0006), Handle::RH_OWNER);
    dual_use.object_attributes |= TpmaObject::DECRYPT;
    engine.state_mut().objects.insert(dual_use).unwrap();
    assert_eq!(
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(Handle(0x8000_0002)),
                sign_handle: Some(make_obj_handle(Handle(0x8000_0006))),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::handle(2)))
    );

    let (mut wildcard_ecc, _) = make_ecc_signer(Handle(0x8000_0006), Handle::RH_OWNER);
    if let ObjectKey::Ecc { parms, .. } = &mut wildcard_ecc.key {
        parms.scheme = None;
    }
    engine.state_mut().objects.insert(wildcard_ecc).unwrap();
    assert_eq!(
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(Handle(0x8000_0002)),
                sign_handle: Some(make_obj_handle(Handle(0x8000_0006))),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256)),
            },
            pw2(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::SCHEME.with(Position::parameter(2)))
    );
}

#[test]
fn resolve_object_rejects_owner_objects_when_sh_enable_clear() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);

    let transient_owner = Handle(0x8000_0050);
    let persistent_owner = Handle(0x8100_0050);
    let transient_platform = Handle(0x8000_0051);
    for (handle, hierarchy) in [
        (transient_owner, Handle::RH_OWNER),
        (persistent_owner, Handle::RH_OWNER),
        (transient_platform, Handle::RH_PLATFORM),
    ] {
        engine
            .state_mut()
            .objects
            .insert(LoadedObject {
                handle,
                hierarchy,
                object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
                name_alg: TpmiAlgHash::Sha256,
                name: sha256_name(b"obj"),
                qualified_name: sha256_name(b"qobj"),
                auth_value: Default::default(),
                auth_policy: Default::default(),
                seed_value: Default::default(),
                st_clear: false,
                is_external: false,
                is_evict_copy: false,
                sequence: None,
                key: ObjectKey::Sym {
                    parms: tpm2::TpmtSymDefObject {
                        alg: tpm2::AlgSym::Aes128,
                        mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                    },
                    unique: Default::default(),
                    key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
                },
            })
            .unwrap();
    }

    engine.state_mut().nv.clear.sh_enable = false;

    let certify_null = |engine: &mut Engine<'_, CryptoPlatform>, obj_handle| {
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(obj_handle),
                sign_handle: None,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            pw2(),
            engine,
            &mut rsp,
        )
        .map(|_| ())
    };

    assert_eq!(
        certify_null(&mut engine, transient_owner).unwrap_err(),
        ClientError::Tpm(TpmRc::REFERENCE_H0)
    );
    assert_eq!(
        certify_null(&mut engine, persistent_owner).unwrap_err(),
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1)))
    );
    certify_null(&mut engine, transient_platform).unwrap();
}

#[test]
fn certify_creation_rejects_disabled_hierarchy_tickets() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);

    let sh_proof = [0x11; PROOF_SIZE];
    let eh_proof = [0x22; PROOF_SIZE];
    let ph_proof = [0x33; PROOF_SIZE];
    let null_proof = [0x44; PROOF_SIZE];
    engine.state_mut().nv.persistent.sh_proof = sh_proof;
    engine.state_mut().nv.persistent.eh_proof = eh_proof;
    engine.state_mut().nv.persistent.ph_proof = ph_proof;
    engine.state_mut().nv.reset.null_proof = null_proof;

    // Load the certified object in `TPM_RH_NULL` so object handle resolution
    // stays enabled while each named hierarchy is individually disabled.
    let obj_handle = Handle(0x8000_0060);
    let obj_name = sha256_name(b"disabled-hierarchy-ticket-obj");
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: obj_handle,
            hierarchy: Handle::RH_NULL,
            object_attributes: TpmaObject::DECRYPT,
            name_alg: TpmiAlgHash::Sha256,
            name: obj_name.clone(),
            qualified_name: sha256_name(b"disabled-hierarchy-ticket-qname"),
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        })
        .unwrap();

    let creation_hash = [0x66u8; 32];
    let mut obj_name_buf = [0u8; Name::MAX_BYTES];
    let obj_name_bytes = obj_name.as_name().to_bytes(&mut obj_name_buf);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    let make_ticket = |hierarchy: Handle, proof: &[u8; PROOF_SIZE]| {
        let mut mac_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let mac = hmac::<MockCrypto>(
            TpmiAlgHash::Sha256,
            proof,
            &[&0x8021u16.to_be_bytes(), obj_name_bytes, &creation_hash],
            &mut mac_buf,
        )
        .unwrap();
        let mut out = [0u8; 32];
        out.copy_from_slice(mac.digest());
        (hierarchy, out)
    };

    let cases = [
        (
            make_ticket(Handle::RH_OWNER, &sh_proof),
            Handle::RH_FW_OWNER,
            Handle::RH_SVN_OWNER_BASE,
        ),
        (
            make_ticket(Handle::RH_ENDORSEMENT, &eh_proof),
            Handle::RH_FW_ENDORSEMENT,
            Handle::RH_SVN_ENDORSEMENT_BASE,
        ),
        (
            make_ticket(Handle::RH_PLATFORM, &ph_proof),
            Handle::RH_FW_PLATFORM,
            Handle::RH_SVN_PLATFORM_BASE,
        ),
    ];

    for ((hierarchy, digest_bytes), fw_handle, svn_handle) in cases {
        let digest = Tpm2bDigest::new(&digest_bytes).unwrap();

        // Baseline: valid ticket succeeds while its hierarchy is enabled.
        run_command_with_sessions(
            &CertifyCreation {
                sign_handle: None,
                object_handle: make_obj_handle(obj_handle),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
                in_scheme: None,
                creation_ticket: TpmtTkCreation::Creation(hierarchy, digest),
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        // Disable the hierarchy and verify Part 1 §11.5 rejection (`TICKET + P4`).
        match hierarchy {
            Handle::RH_OWNER => engine.state_mut().nv.clear.sh_enable = false,
            Handle::RH_ENDORSEMENT => engine.state_mut().nv.clear.eh_enable = false,
            Handle::RH_PLATFORM => engine.state_mut().ph_enable = false,
            _ => unreachable!(),
        }

        let err = run_command_with_sessions(
            &CertifyCreation {
                sign_handle: None,
                object_handle: make_obj_handle(obj_handle),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
                in_scheme: None,
                creation_ticket: TpmtTkCreation::Creation(hierarchy, digest),
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(4)))
        );

        // Unsupported FW/SVN-limited hierarchies must still report `FW_LIMITED` /
        // `SVN_LIMITED` even when the base hierarchy is disabled.
        let fw_err = run_command_with_sessions(
            &CertifyCreation {
                sign_handle: None,
                object_handle: make_obj_handle(obj_handle),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
                in_scheme: None,
                creation_ticket: TpmtTkCreation::Creation(fw_handle, digest),
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(fw_err, ClientError::Tpm(TpmRc::FW_LIMITED.to_rc()));

        let svn_err = run_command_with_sessions(
            &CertifyCreation {
                sign_handle: None,
                object_handle: make_obj_handle(obj_handle),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
                in_scheme: None,
                creation_ticket: TpmtTkCreation::Creation(svn_handle, digest),
            },
            pw(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(svn_err, ClientError::Tpm(TpmRc::SVN_LIMITED.to_rc()));

        // Re-enable the hierarchy before the next iteration.
        match hierarchy {
            Handle::RH_OWNER => engine.state_mut().nv.clear.sh_enable = true,
            Handle::RH_ENDORSEMENT => engine.state_mut().nv.clear.eh_enable = true,
            Handle::RH_PLATFORM => engine.state_mut().ph_enable = true,
            _ => unreachable!(),
        }
    }

    // `TPM_RH_NULL` tickets remain valid even when all three named hierarchies
    // are disabled.
    engine.state_mut().nv.clear.sh_enable = false;
    engine.state_mut().nv.clear.eh_enable = false;
    engine.state_mut().ph_enable = false;
    let (null_h, null_bytes) = make_ticket(Handle::RH_NULL, &null_proof);
    run_command_with_sessions(
        &CertifyCreation {
            sign_handle: None,
            object_handle: make_obj_handle(obj_handle),
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
            in_scheme: None,
            creation_ticket: TpmtTkCreation::Creation(
                null_h,
                Tpm2bDigest::new(&null_bytes).unwrap(),
            ),
        },
        pw(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
}

/// Regression test for TPM 2.0 Part 3 §5.5 & §5.6:
/// verifies that `TPM2_ActivateCredential`, `TPM2_Certify`,
/// `TPM2_CertifyCreation`, `TPM2_Quote`, and `TPM2_GetSessionAuditDigest`
/// reject `TPM_ST_NO_SESSIONS` with `TPM_RC_AUTH_MISSING`, enforce session
/// counts, verify passwords with positioned `AUTH_FAIL`/`BAD_AUTH`, and
/// enforce `ADMIN` (`adminWithPolicy`) vs `USER` (`userWithAuth`) roles,
/// while `TPM2_MakeCredential` permits `TPM_ST_SESSIONS` via `parse_sessions`.
#[test]
fn five_authenticated_commands_enforce_sessions_and_roles() {
    use tpm2::{CommandHeader, Locality, TpmCc};

    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    state.nv.persistent.sh_proof = [0x44; PROOF_SIZE];
    assert!(
        state
            .nv
            .persistent
            .set_endorsement_auth(b"eh-pass")
            .is_some()
    );
    let mut engine = start_engine(&mut platform, &mut state);

    let ek_handle = Handle(0x8000_0001);
    let signer_handle = Handle(0x8000_0002);
    let noda_signer_handle = Handle(0x8000_0003);
    let obj_handle = Handle(0x8000_0004);
    let admin_policy_obj = Handle(0x8000_0005);
    let no_user_auth_signer = Handle(0x8000_0006);

    let mut ek = make_ecc_protector(ek_handle);
    ek.auth_value = AuthBuf::from_slice(b"ek-pw").unwrap();
    engine.state_mut().objects.insert(ek).unwrap();

    let (mut signer, _) = make_ecc_signer(signer_handle, Handle::RH_OWNER);
    signer.auth_value = AuthBuf::from_slice(b"sign-pw").unwrap();
    engine.state_mut().objects.insert(signer).unwrap();

    let (mut noda_signer, _) = make_ecc_signer(noda_signer_handle, Handle::RH_OWNER);
    noda_signer.object_attributes |= TpmaObject::NO_DA;
    noda_signer.auth_value = AuthBuf::from_slice(b"noda-pw").unwrap();
    engine.state_mut().objects.insert(noda_signer).unwrap();

    // Note: `USER_WITH_AUTH` is intentionally CLEAR on `obj_handle` to verify
    // ADMIN-role authorization succeeds with password whenever `ADMIN_WITH_POLICY`
    // is clear (Part 3 §5.6 item 5.1).
    let obj_name = sha256_name(b"auth-checked-obj");
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: obj_handle,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT,
            name_alg: TpmiAlgHash::Sha256,
            name: obj_name.clone(),
            qualified_name: sha256_name(b"auth-checked-obj-q"),
            auth_value: AuthBuf::from_slice(b"obj-pw").unwrap(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        })
        .unwrap();

    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: admin_policy_obj,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT
                | TpmaObject::USER_WITH_AUTH
                | TpmaObject::ADMIN_WITH_POLICY,
            name_alg: TpmiAlgHash::Sha256,
            name: sha256_name(b"admin-policy-obj"),
            qualified_name: sha256_name(b"admin-policy-obj-q"),
            auth_value: AuthBuf::from_slice(b"obj-pw").unwrap(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x22; 16]).unwrap()),
            },
        })
        .unwrap();

    let (mut no_ua_signer, _) = make_ecc_signer(no_user_auth_signer, Handle::RH_OWNER);
    no_ua_signer
        .object_attributes
        .remove(TpmaObject::USER_WITH_AUTH);
    no_ua_signer.auth_value = AuthBuf::from_slice(b"sign-pw").unwrap();
    engine.state_mut().objects.insert(no_ua_signer).unwrap();

    let audit_sess = Handle(0x0200_0001);
    engine
        .state_mut()
        .sessions
        .insert(Session::new(
            audit_sess,
            SessionKind::Audit {
                digest: TpmtHaBuf::zeroed(TpmiAlgHash::Sha256),
                exclusive: true,
            },
        ))
        .unwrap();

    // Build a genuine credential blob and creation ticket.
    let mut mk_rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let mk_rsp = run_command(
        &MakeCredential {
            handle: make_obj_handle(ek_handle),
            credential: Tpm2bDigest::new(b"top-secret-cred").unwrap(),
            object_name: obj_name.as_name(),
        },
        &mut engine,
        &mut mk_rsp_buf,
    )
    .unwrap();
    let cred_blob = mk_rsp.credential_blob.as_slice().to_vec();
    let cred_secret = mk_rsp.secret.as_slice().to_vec();

    let creation_hash = [0x66u8; 32];
    let mut obj_name_buf = [0u8; Name::MAX_BYTES];
    let obj_name_bytes = obj_name.as_name().to_bytes(&mut obj_name_buf);
    let mut ticket_mac = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let mac = hmac::<MockCrypto>(
        TpmiAlgHash::Sha256,
        &[0x44; PROOF_SIZE],
        &[&0x8021u16.to_be_bytes(), obj_name_bytes, &creation_hash],
        &mut ticket_mac,
    )
    .unwrap();
    let creation_ticket =
        TpmtTkCreation::Creation(Handle::RH_OWNER, Tpm2bDigest::new(mac.digest()).unwrap());

    let pcr_select = TpmlPcrSelection::new(&[TpmsPcrSelection {
        hash: TpmiAlgHash::Sha256,
        selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
    }])
    .unwrap();

    let obj_pw = PasswordSession::new(b"obj-pw").unwrap();
    let ek_pw = PasswordSession::new(b"ek-pw").unwrap();
    let sign_pw = PasswordSession::new(b"sign-pw").unwrap();
    let noda_pw = PasswordSession::new(b"noda-pw").unwrap();
    let eh_pw = PasswordSession::new(b"eh-pass").unwrap();
    let wrong_pw = PasswordSession::new(b"wrong").unwrap();

    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    // 1. All 5 authenticated commands reject `TPM_ST_NO_SESSIONS` with `AUTH_MISSING`.
    assert_eq!(
        run_command(
            &ActivateCredential {
                activate_handle: make_obj_handle(obj_handle),
                key_handle: make_obj_handle(ek_handle),
                credential_blob: Tpm2bIdObject::new(&cred_blob).unwrap(),
                secret: Tpm2bEncryptedSecret::new(&cred_secret).unwrap(),
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_MISSING)
    );
    assert_eq!(
        run_command(
            &Certify {
                object_handle: make_obj_handle(obj_handle),
                sign_handle: Some(make_obj_handle(signer_handle)),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_MISSING)
    );
    assert_eq!(
        run_command(
            &CertifyCreation {
                sign_handle: Some(make_obj_handle(signer_handle)),
                object_handle: make_obj_handle(obj_handle),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
                in_scheme: None,
                creation_ticket,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_MISSING)
    );
    assert_eq!(
        run_command(
            &Quote {
                sign_handle: Some(make_obj_handle(signer_handle)),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
                pcr_select,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_MISSING)
    );
    assert_eq!(
        run_command(
            &GetSessionAuditDigest {
                privacy_admin_handle: Handle::RH_ENDORSEMENT,
                sign_handle: Some(make_obj_handle(signer_handle)),
                session_handle: audit_sess,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_MISSING)
    );

    // 2. Two-auth commands reject a single session with `AUTH_MISSING`.
    assert_eq!(
        run_command_with_sessions(
            &ActivateCredential {
                activate_handle: make_obj_handle(obj_handle),
                key_handle: make_obj_handle(ek_handle),
                credential_blob: Tpm2bIdObject::new(&cred_blob).unwrap(),
                secret: Tpm2bEncryptedSecret::new(&cred_secret).unwrap(),
            },
            obj_pw,
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_MISSING)
    );
    assert_eq!(
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(obj_handle),
                sign_handle: None,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            obj_pw,
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_MISSING)
    );
    assert_eq!(
        run_command_with_sessions(
            &GetSessionAuditDigest {
                privacy_admin_handle: Handle::RH_ENDORSEMENT,
                sign_handle: None,
                session_handle: audit_sess,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            eh_pw,
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_MISSING)
    );

    // 3. Password checks and role checks across all 5 commands.
    // ActivateCredential: wrong S1 -> AUTH_FAIL + S1, wrong S2 -> AUTH_FAIL + S2,
    // adminWithPolicy -> AUTH_TYPE, valid -> recovers credential.
    assert_eq!(
        run_command_with_sessions(
            &ActivateCredential {
                activate_handle: make_obj_handle(obj_handle),
                key_handle: make_obj_handle(ek_handle),
                credential_blob: Tpm2bIdObject::new(&cred_blob).unwrap(),
                secret: Tpm2bEncryptedSecret::new(&cred_secret).unwrap(),
            },
            (wrong_pw, ek_pw),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_FAIL.with(Position::session(1)))
    );
    assert_eq!(
        run_command_with_sessions(
            &ActivateCredential {
                activate_handle: make_obj_handle(obj_handle),
                key_handle: make_obj_handle(ek_handle),
                credential_blob: Tpm2bIdObject::new(&cred_blob).unwrap(),
                secret: Tpm2bEncryptedSecret::new(&cred_secret).unwrap(),
            },
            (obj_pw, wrong_pw),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_FAIL.with(Position::session(2)))
    );
    assert_eq!(
        run_command_with_sessions(
            &ActivateCredential {
                activate_handle: make_obj_handle(admin_policy_obj),
                key_handle: make_obj_handle(ek_handle),
                credential_blob: Tpm2bIdObject::new(&cred_blob).unwrap(),
                secret: Tpm2bEncryptedSecret::new(&cred_secret).unwrap(),
            },
            (obj_pw, ek_pw),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_TYPE)
    );
    let act = run_command_with_sessions(
        &ActivateCredential {
            activate_handle: make_obj_handle(obj_handle),
            key_handle: make_obj_handle(ek_handle),
            credential_blob: Tpm2bIdObject::new(&cred_blob).unwrap(),
            secret: Tpm2bEncryptedSecret::new(&cred_secret).unwrap(),
        },
        (obj_pw, ek_pw),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(act.cert_info.as_slice(), b"top-secret-cred");

    // Certify: wrong S1 -> AUTH_FAIL + S1, wrong S2 -> AUTH_FAIL + S2,
    // non-empty pw on RH_NULL -> BAD_AUTH + S2, adminWithPolicy -> AUTH_TYPE,
    // userWithAuth clear on signer -> POLICY_FAIL + S2, valid -> Ok.
    assert_eq!(
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(obj_handle),
                sign_handle: Some(make_obj_handle(signer_handle)),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            (wrong_pw, sign_pw),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_FAIL.with(Position::session(1)))
    );
    assert_eq!(
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(obj_handle),
                sign_handle: Some(make_obj_handle(signer_handle)),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            (obj_pw, wrong_pw),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_FAIL.with(Position::session(2)))
    );
    assert_eq!(
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(obj_handle),
                sign_handle: None,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            (obj_pw, wrong_pw),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(2)))
    );
    assert_eq!(
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(admin_policy_obj),
                sign_handle: None,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            (obj_pw, pw()),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_TYPE)
    );
    assert_eq!(
        run_command_with_sessions(
            &Certify {
                object_handle: make_obj_handle(obj_handle),
                sign_handle: Some(make_obj_handle(no_user_auth_signer)),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            (obj_pw, sign_pw),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::POLICY_FAIL.with(Position::session(2)))
    );
    run_command_with_sessions(
        &Certify {
            object_handle: make_obj_handle(obj_handle),
            sign_handle: Some(make_obj_handle(signer_handle)),
            qualifying_data: Tpm2bData::new(b"ok").unwrap(),
            in_scheme: None,
        },
        (obj_pw, sign_pw),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    // CertifyCreation: wrong S1 -> AUTH_FAIL + S1, non-empty pw on RH_NULL -> BAD_AUTH + S1,
    // userWithAuth clear -> POLICY_FAIL + S1, valid -> Ok.
    assert_eq!(
        run_command_with_sessions(
            &CertifyCreation {
                sign_handle: Some(make_obj_handle(signer_handle)),
                object_handle: make_obj_handle(obj_handle),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
                in_scheme: None,
                creation_ticket,
            },
            wrong_pw,
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_FAIL.with(Position::session(1)))
    );
    assert_eq!(
        run_command_with_sessions(
            &CertifyCreation {
                sign_handle: None,
                object_handle: make_obj_handle(obj_handle),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
                in_scheme: None,
                creation_ticket,
            },
            wrong_pw,
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1)))
    );
    assert_eq!(
        run_command_with_sessions(
            &CertifyCreation {
                sign_handle: Some(make_obj_handle(no_user_auth_signer)),
                object_handle: make_obj_handle(obj_handle),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
                in_scheme: None,
                creation_ticket,
            },
            sign_pw,
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::POLICY_FAIL.with(Position::session(1)))
    );
    run_command_with_sessions(
        &CertifyCreation {
            sign_handle: Some(make_obj_handle(signer_handle)),
            object_handle: make_obj_handle(obj_handle),
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
            in_scheme: None,
            creation_ticket,
        },
        sign_pw,
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    // Quote: DA-protected signer -> AUTH_FAIL + S1, NO_DA signer -> BAD_AUTH + S1,
    // userWithAuth clear -> POLICY_FAIL + S1, valid -> Ok.
    assert_eq!(
        run_command_with_sessions(
            &Quote {
                sign_handle: Some(make_obj_handle(signer_handle)),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
                pcr_select,
            },
            wrong_pw,
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_FAIL.with(Position::session(1)))
    );
    assert_eq!(
        run_command_with_sessions(
            &Quote {
                sign_handle: Some(make_obj_handle(noda_signer_handle)),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
                pcr_select,
            },
            wrong_pw,
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1)))
    );
    assert_eq!(
        run_command_with_sessions(
            &Quote {
                sign_handle: Some(make_obj_handle(no_user_auth_signer)),
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
                pcr_select,
            },
            sign_pw,
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::POLICY_FAIL.with(Position::session(1)))
    );
    run_command_with_sessions(
        &Quote {
            sign_handle: Some(make_obj_handle(noda_signer_handle)),
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
            pcr_select,
        },
        noda_pw,
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    // GetSessionAuditDigest: wrong endorsementAuth -> BAD_AUTH + S1,
    // wrong signer pw -> AUTH_FAIL + S2, valid -> Ok.
    assert_eq!(
        run_command_with_sessions(
            &GetSessionAuditDigest {
                privacy_admin_handle: Handle::RH_ENDORSEMENT,
                sign_handle: Some(make_obj_handle(signer_handle)),
                session_handle: audit_sess,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            (wrong_pw, sign_pw),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1)))
    );
    assert_eq!(
        run_command_with_sessions(
            &GetSessionAuditDigest {
                privacy_admin_handle: Handle::RH_ENDORSEMENT,
                sign_handle: Some(make_obj_handle(signer_handle)),
                session_handle: audit_sess,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
            },
            (eh_pw, wrong_pw),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::AUTH_FAIL.with(Position::session(2)))
    );
    run_command_with_sessions(
        &GetSessionAuditDigest {
            privacy_admin_handle: Handle::RH_ENDORSEMENT,
            sign_handle: Some(make_obj_handle(signer_handle)),
            session_handle: audit_sess,
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        (eh_pw, sign_pw),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    // 4. MakeCredential (0-auth) reaches `parse_sessions(..., 0)` instead of
    //    `TPM_RC_AUTH_CONTEXT`: password session -> ATTRIBUTES + S1, unloaded
    //    HMAC session -> REFERENCE_S0.
    let mut mk_pw_body = Vec::new();
    mk_pw_body.extend_from_slice(&ek_handle.0.to_be_bytes());
    mk_pw_body.extend_from_slice(&9u32.to_be_bytes());
    mk_pw_body.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
    mk_pw_body.extend_from_slice(&[0, 0, 0, 0, 0]);
    let mk_pw_cmd = common::raw_cmd(
        common::SESSIONS,
        (CommandHeader::MAX_SIZE + mk_pw_body.len()) as u32,
        TpmCc::MakeCredential,
        &mk_pw_body,
    );
    assert_eq!(
        common::parse_error_response(engine.execute_command(
            Locality::ZERO,
            &mk_pw_cmd,
            &mut rsp_buf,
        )),
        TpmRc::ATTRIBUTES.with(Position::session(1))
    );

    let mut mk_hmac_body = Vec::new();
    mk_hmac_body.extend_from_slice(&ek_handle.0.to_be_bytes());
    mk_hmac_body.extend_from_slice(&9u32.to_be_bytes());
    mk_hmac_body.extend_from_slice(&0x0200_0002u32.to_be_bytes());
    mk_hmac_body.extend_from_slice(&[0, 0, 0, 0, 0]);
    let mk_hmac_cmd = common::raw_cmd(
        common::SESSIONS,
        (CommandHeader::MAX_SIZE + mk_hmac_body.len()) as u32,
        TpmCc::MakeCredential,
        &mk_hmac_body,
    );
    assert_eq!(
        common::parse_error_response(engine.execute_command(
            Locality::ZERO,
            &mk_hmac_cmd,
            &mut rsp_buf,
        )),
        TpmRc::REFERENCE_S0
    );
}
