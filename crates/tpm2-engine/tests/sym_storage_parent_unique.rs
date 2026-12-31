//! Regression tests verifying that symmetric storage parents
//! (`TPMA_OBJECT::RESTRICTED | DECRYPT`) compute `unique` using
//! `HMAC_nameAlg(seedValue, symKey)` while non-storage symmetric objects
//! compute `unique` using `H_nameAlg(seedValue || symKey)`.

mod common;

use common::TestRng;
use tpm2::commands::{CreatePrimary, Import, Startup};
use tpm2::crypto::backend::{
    Cmac, Ecc, Hash, HashState, Hmac, HmacState, Mldsa, Mlkem, Random, Rsa, Symmetric,
    SymmetricState,
};
use tpm2::crypto::{Block, Crypto, CryptoError, Direction};
use tpm2::errors::TpmRc;
use tpm2::{
    AlgSym, Handle, Marshal, ObjectHandle, PublicParmsAndId, Tpm2bAuth, Tpm2bData, Tpm2bDigest,
    Tpm2bEncryptedSecret, Tpm2bPrivate, Tpm2bSensitiveData, Tpm2bSymKey, TpmSu, TpmaObject,
    TpmiAlgCipherMode, TpmiAlgHash, TpmiAlgSymMode, TpmlPcrSelection, TpmsSensitiveCreate,
    TpmtPublic, TpmtSensitive, TpmtSymDefObject, TpmuSensitiveComposite,
};
use tpm2_client::protocol::unmarshal_response;
use tpm2_client::sessions::{PasswordSession, Session as ClientSession};
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::{LoadedObject, ObjectKey};
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{Session, State};
use tpm2_engine::{Engine, MAX_COMMAND_SIZE, MAX_RESPONSE_SIZE};

fn run_large_pw<'a, C: tpm2::Command<MaxBuffer = [u8; N]>, T: tpm2::Connection, const N: usize>(
    cmd: &C,
    auth: &[u8],
    tpm: &mut T,
    resp_buffer: &'a mut [u8],
) -> Result<C::Response<'a>, ClientError<T::Error>> {
    let mut cmd_buffer = [0u8; MAX_COMMAND_SIZE];
    let mut remaining: &mut [u8] = &mut cmd_buffer;
    let (header_buf, rest) = remaining
        .split_first_chunk_mut::<{ tpm2::CommandHeader::MAX_SIZE }>()
        .unwrap();
    remaining = rest;
    let mut bytes_written = tpm2::CommandHeader::MAX_SIZE;
    for handle in cmd.handles().as_ref() {
        let (h_buf, rest) = remaining
            .split_first_chunk_mut::<{ Handle::MAX_SIZE }>()
            .unwrap();
        bytes_written += handle.handle().marshal(h_buf);
        remaining = rest;
    }
    let pw = PasswordSession::new(auth).unwrap();
    let mut auth_buf = [0u8; tpm2::TpmsAuthCommand::MAX_SIZE];
    let auth_len = pw.auth_command().marshal(&mut auth_buf);
    let (size_buf, rest) = remaining.split_first_chunk_mut::<4>().unwrap();
    size_buf.copy_from_slice(&(auth_len as u32).to_be_bytes());
    bytes_written += 4;
    rest[..auth_len].copy_from_slice(&auth_buf[..auth_len]);
    bytes_written += auth_len;
    remaining = &mut rest[auth_len..];

    let param_buf: &mut [u8; N] = remaining.first_chunk_mut().unwrap();
    bytes_written += cmd.marshal(param_buf);
    tpm2::CommandHeader {
        tag: tpm2::TpmiStCommandTag::Sessions,
        size: bytes_written as u32,
        code: C::CMD_CODE,
    }
    .marshal(header_buf);
    let resp = tpm
        .transact(
            tpm2::Locality::ZERO,
            &cmd_buffer[..bytes_written],
            resp_buffer,
        )
        .map_err(ClientError::Connection)?;
    unmarshal_response(&pw, resp)
}

/// Pure-Rust FIPS 180-4 SHA-256 for backend-agnostic tests.
#[derive(Clone)]
struct PureSha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl PureSha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (&k_i, &w_i) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k_i)
                .wrapping_add(w_i);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        let delta = [a, b, c, d, e, f, g, h];
        for (dst, add) in state.iter_mut().zip(delta) {
            *dst = dst.wrapping_add(add);
        }
    }

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }
}

impl HashState<32> for PureSha256 {
    fn init() -> Result<Self, CryptoError> {
        Ok(Self::new())
    }

    fn update(&mut self, mut data: &[u8]) -> Result<(), CryptoError> {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: [u8; 64] = data[..64].try_into().unwrap();
            Self::compress(&mut self.state, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
        Ok(())
    }

    fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        let bit_len = self.total_len * 8;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..].fill(0);
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        Ok(())
    }
}

struct PureHmacSha256 {
    inner: PureSha256,
    outer_key: [u8; 64],
}

impl HmacState<32> for PureHmacSha256 {
    fn init(key: &[u8]) -> Result<Self, CryptoError> {
        let mut k0 = [0u8; 64];
        if key.len() > 64 {
            let mut h = PureSha256::init()?;
            h.update(key)?;
            let mut d = [0u8; 32];
            h.finalize(&mut d)?;
            k0[..32].copy_from_slice(&d);
        } else {
            k0[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0u8; 64];
        let mut opad = [0u8; 64];
        for i in 0..64 {
            ipad[i] = k0[i] ^ 0x36;
            opad[i] = k0[i] ^ 0x5c;
        }
        let mut inner = PureSha256::init()?;
        inner.update(&ipad)?;
        Ok(Self {
            inner,
            outer_key: opad,
        })
    }

    fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        self.inner.update(data)
    }

    fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        let mut inner_digest = [0u8; 32];
        self.inner.finalize(&mut inner_digest)?;
        let mut outer = PureSha256::init()?;
        outer.update(&self.outer_key)?;
        outer.update(&inner_digest)?;
        outer.finalize(out)
    }
}

struct MockAes128 {
    key: [u8; 16],
}

impl MockAes128 {
    fn encrypt_block(&self, input: &Block) -> Block {
        let mut h = PureSha256::new();
        h.update(&self.key).unwrap();
        h.update(input).unwrap();
        let mut digest = [0u8; 32];
        h.finalize(&mut digest).unwrap();
        digest[..16].try_into().unwrap()
    }
}

impl SymmetricState<16> for MockAes128 {
    fn init(key: &[u8; 16]) -> Result<Self, CryptoError> {
        Ok(Self { key: *key })
    }

    fn ctr(&self, _iv: &mut Block, _data: &mut [u8]) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }

    fn ofb(&self, _iv: &mut Block, _data: &mut [u8]) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }

    fn cbc(
        &self,
        _dir: Direction,
        _iv: &mut Block,
        _data: &mut [Block],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }

    fn cfb(
        &self,
        direction: Direction,
        iv: &mut Block,
        data: &mut [u8],
    ) -> Result<(), CryptoError> {
        for chunk in data.chunks_mut(16) {
            let ks = self.encrypt_block(iv);
            let mut next_iv = [0u8; 16];
            for (i, b) in chunk.iter_mut().enumerate() {
                match direction {
                    Direction::Encrypt => {
                        *b ^= ks[i];
                        next_iv[i] = *b;
                    }
                    Direction::Decrypt => {
                        let ct = *b;
                        next_iv[i] = ct;
                        *b = ct ^ ks[i];
                    }
                }
            }
            *iv = next_iv;
        }
        Ok(())
    }

    fn ecb(&self, _dir: Direction, _data: &mut [Block]) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
}

struct SymUniqueCrypto;

impl Random for SymUniqueCrypto {
    type Rng = TestRng;
    type Drbg = TestRng;
}
impl Hash for SymUniqueCrypto {
    type Sha1 = !;
    type Sha256 = PureSha256;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Hmac for SymUniqueCrypto {
    type Sha1 = !;
    type Sha256 = PureHmacSha256;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Cmac for SymUniqueCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Symmetric for SymUniqueCrypto {
    type Aes128 = MockAes128;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Rsa for SymUniqueCrypto {
    type Rsa1024 = !;
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}
impl Ecc for SymUniqueCrypto {
    type NistP192 = !;
    type NistP224 = !;
    type NistP256 = !;
    type NistP384 = !;
    type NistP521 = !;
    type BNP256 = !;
    type BNP638 = !;
    type SM2P256 = !;
    type BpP256R1 = !;
    type BpP384R1 = !;
    type BpP512R1 = !;
    type Ed25519 = !;
    type Ed448 = !;
    type X25519 = !;
    type X448 = !;
}
impl Mldsa for SymUniqueCrypto {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}
impl Mlkem for SymUniqueCrypto {
    type Mlkem512 = !;
    type Mlkem768 = !;
    type Mlkem1024 = !;
}
impl Crypto for SymUniqueCrypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a == b
    }
}

#[derive(Default)]
struct SymUniquePlatform;

impl Platform for SymUniquePlatform {
    type Crypto = SymUniqueCrypto;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 8>;
    type SessionSlots = FixedSlots<Session, 8>;
    type PcrState = ();

    fn reseed(&mut self, _rng: &mut TestRng) -> Result<(), CryptoError> {
        Ok(())
    }

    fn time_ms(&self) -> u64 {
        0
    }

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
    }
}

fn sha256_concat(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = PureSha256::new();
    h.update(a).unwrap();
    h.update(b).unwrap();
    let mut out = [0u8; 32];
    h.finalize(&mut out).unwrap();
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut h = PureHmacSha256::init(key).unwrap();
    h.update(data).unwrap();
    let mut out = [0u8; 32];
    h.finalize(&mut out).unwrap();
    out
}

fn sym_aes128_cfb() -> TpmtSymDefObject {
    TpmtSymDefObject {
        alg: AlgSym::Aes128,
        mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
    }
}

#[test]
fn symmetric_storage_parent_uses_hmac_unique_while_unrestricted_uses_hash() {
    let mut platform = SymUniquePlatform;
    let mut state = State::<SymUniquePlatform>::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    run_command(
        &Startup {
            startup_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    // 1. Create a symmetric storage parent (`RESTRICTED | DECRYPT`).
    let storage_template = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::RESTRICTED
            | TpmaObject::DECRYPT,
        auth_policy: Tpm2bDigest::new(&[]).unwrap(),
        parms_and_id: PublicParmsAndId::Sym(sym_aes128_cfb(), Tpm2bDigest::new(&[]).unwrap()),
    };
    let in_sensitive = tpm2::Tpm2b(TpmsSensitiveCreate {
        user_auth: Tpm2bAuth::new(&[]).unwrap(),
        data: Tpm2bSensitiveData::new(&[]).unwrap(),
    });
    let pw = PasswordSession::new(&[]).unwrap();
    let storage_rsp = run_command_with_sessions(
        &CreatePrimary {
            primary_handle: Handle::RH_OWNER,
            in_sensitive,
            in_public: tpm2::Tpm2b(storage_template),
            outside_info: Tpm2bData::new(&[]).unwrap(),
            creation_pcr: TpmlPcrSelection::default(),
        },
        pw,
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let parent_handle = storage_rsp.object_handle;
    let PublicParmsAndId::Sym(_, storage_unique) = storage_rsp.out_public.0.parms_and_id else {
        panic!("expected SYMCIPHER public");
    };
    let storage_unique_bytes: [u8; 32] = storage_unique.as_slice().try_into().unwrap();

    let parent_obj = engine.state().objects.get(parent_handle).unwrap();
    let parent_name = parent_obj.name.clone();
    let ObjectKey::Sym {
        key: Some(parent_key),
        ..
    } = &parent_obj.key
    else {
        panic!("expected loaded SYMCIPHER key");
    };
    let expected_hmac = hmac_sha256(parent_obj.seed_value.as_slice(), parent_key.as_slice());
    let plain_hash = sha256_concat(parent_obj.seed_value.as_slice(), parent_key.as_slice());
    assert_eq!(storage_unique_bytes, expected_hmac);
    assert_ne!(storage_unique_bytes, plain_hash);

    // 2. Create an unrestricted symmetric object (`DECRYPT` without `RESTRICTED`).
    let unrestr_template = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::DECRYPT,
        auth_policy: Tpm2bDigest::new(&[]).unwrap(),
        parms_and_id: PublicParmsAndId::Sym(sym_aes128_cfb(), Tpm2bDigest::new(&[]).unwrap()),
    };
    let pw = PasswordSession::new(&[]).unwrap();
    let unrestr_rsp = run_command_with_sessions(
        &CreatePrimary {
            primary_handle: Handle::RH_OWNER,
            in_sensitive,
            in_public: tpm2::Tpm2b(unrestr_template),
            outside_info: Tpm2bData::new(&[]).unwrap(),
            creation_pcr: TpmlPcrSelection::default(),
        },
        pw,
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let unrestr_handle = unrestr_rsp.object_handle;
    let PublicParmsAndId::Sym(_, unrestr_unique) = unrestr_rsp.out_public.0.parms_and_id else {
        panic!("expected SYMCIPHER public");
    };
    let unrestr_unique_bytes: [u8; 32] = unrestr_unique.as_slice().try_into().unwrap();

    let unrestr_obj = engine.state().objects.get(unrestr_handle).unwrap();
    let ObjectKey::Sym {
        key: Some(unrestr_key),
        ..
    } = &unrestr_obj.key
    else {
        panic!("expected loaded SYMCIPHER key");
    };
    let expected_hash = sha256_concat(unrestr_obj.seed_value.as_slice(), unrestr_key.as_slice());
    let wrong_hmac = hmac_sha256(unrestr_obj.seed_value.as_slice(), unrestr_key.as_slice());
    assert_eq!(unrestr_unique_bytes, expected_hash);
    assert_ne!(unrestr_unique_bytes, wrong_hmac);

    // 3. `TPM2_Import` of a symmetric storage parent under the `fixedTPM` parent
    //    must accept `HMAC(seedValue, symKey)` and reject `H(seedValue || symKey)`
    //    with `TPM_RC_BINDING + P2`.
    let child_seed = [0x42u8; 32];
    let child_key = [0x17u8; 16];
    let child_sens = TpmtSensitive {
        auth_value: Tpm2bAuth::new(&[]).unwrap(),
        seed_value: Tpm2bDigest::new(&child_seed).unwrap(),
        sensitive: TpmuSensitiveComposite::Sym(Tpm2bSymKey::new(&child_key).unwrap()),
    };
    let mut dup_buf = [0u8; tpm2::Tpm2b::<TpmtSensitive<'_>>::MAX_SIZE];
    let dup_len = tpm2::Tpm2b(child_sens).marshal(&mut dup_buf);
    let duplicate = Tpm2bPrivate::new(&dup_buf[..dup_len]).unwrap();

    let child_hmac_unique = hmac_sha256(&child_seed, &child_key);
    let child_hash_unique = sha256_concat(&child_seed, &child_key);

    let child_attrs = TpmaObject::USER_WITH_AUTH | TpmaObject::RESTRICTED | TpmaObject::DECRYPT;
    let bad_child_pub = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: child_attrs,
        auth_policy: Tpm2bDigest::new(&[]).unwrap(),
        parms_and_id: PublicParmsAndId::Sym(
            sym_aes128_cfb(),
            Tpm2bDigest::new(&child_hash_unique).unwrap(),
        ),
    };
    let err = run_large_pw(
        &Import {
            parent_handle: ObjectHandle::from_name(parent_handle, parent_name.as_name()).unwrap(),
            encryption_key: Tpm2bData::new(&[]).unwrap(),
            object_public: tpm2::Tpm2b(bad_child_pub),
            duplicate,
            in_sym_seed: Tpm2bEncryptedSecret::new(&[]).unwrap(),
            symmetric_alg: None,
        },
        &[],
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::BINDING.to_rc()));

    let good_child_pub = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: child_attrs,
        auth_policy: Tpm2bDigest::new(&[]).unwrap(),
        parms_and_id: PublicParmsAndId::Sym(
            sym_aes128_cfb(),
            Tpm2bDigest::new(&child_hmac_unique).unwrap(),
        ),
    };
    run_large_pw(
        &Import {
            parent_handle: ObjectHandle::from_name(parent_handle, parent_name.as_name()).unwrap(),
            encryption_key: Tpm2bData::new(&[]).unwrap(),
            object_public: tpm2::Tpm2b(good_child_pub),
            duplicate,
            in_sym_seed: Tpm2bEncryptedSecret::new(&[]).unwrap(),
            symmetric_alg: None,
        },
        &[],
        &mut engine,
        &mut rsp,
    )
    .unwrap();
}
