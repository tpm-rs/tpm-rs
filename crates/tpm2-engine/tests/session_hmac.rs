//! Backend-agnostic integration tests for loaded HMAC, bound, multi-session,
//! and parameter-encryption/decryption sessions (TPM 2.0 Part 1 §16, §19.6;
//! Part 3 §5.5–§5.9).

use tpm2::commands::{GetRandom, NVDefineSpace, StartAuthSession, Startup};
use tpm2::crypto::backend::{
    Cmac, Ecc, Hash, HashState, Hmac, HmacState, Mldsa, Mlkem, Random, Rsa, Symmetric,
    SymmetricState,
};
use tpm2::crypto::{Block, CipherInput, Crypto, CryptoError, Direction, Drbg, Rng, kdfa, kdfa_xor};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    AlgSym, CommandHeader, Handle, Locality, Marshal, ResponseHeader, Tpm2b, Tpm2bAuth,
    Tpm2bDigest, Tpm2bEncryptedSecret, Tpm2bNonce, TpmCc, TpmSe, TpmSt, TpmSu, TpmaNv, TpmaSession,
    TpmiAlgCipherMode, TpmiAlgHash, TpmiAlgSymMode, TpmiStCommandTag, TpmsAuthCommand,
    TpmsAuthResponse, TpmsNvPublic, TpmtSymDef, TpmtSymDefObject, Unmarshal,
};
use tpm2_client::run_command;
use tpm2_engine::nv::NvStorage;
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::LoadedObject;
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{Session, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};

// ---------------------------------------------------------------------------
// Minimal pure-Rust FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, FIPS 197 AES-128
// (test-only, zero external dependencies).
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct PureSha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl PureSha256 {
    const IV: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    fn new() -> Self {
        Self {
            h: Self::IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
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

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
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

        for (slot, delta) in self.h.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(delta);
        }
    }

    fn update_bytes(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: [u8; 64] = data[..64].try_into().unwrap();
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finish(mut self) -> [u8; 32] {
        let total_bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

impl HashState<32> for PureSha256 {
    fn init() -> Result<Self, CryptoError> {
        Ok(Self::new())
    }

    fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        self.update_bytes(data);
        Ok(())
    }

    fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        *out = self.clone().finish();
        Ok(())
    }
}

#[derive(Clone)]
struct PureHmacSha256 {
    inner: PureSha256,
    outer_key: [u8; 64],
}

impl HmacState<32> for PureHmacSha256 {
    fn init(key: &[u8]) -> Result<Self, CryptoError> {
        let mut block_key = [0u8; 64];
        if key.len() > 64 {
            let mut h = PureSha256::new();
            h.update_bytes(key);
            block_key[..32].copy_from_slice(&h.finish());
        } else {
            block_key[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5Cu8; 64];
        for i in 0..64 {
            ipad[i] ^= block_key[i];
            opad[i] ^= block_key[i];
        }
        let mut inner = PureSha256::new();
        inner.update_bytes(&ipad);
        Ok(Self {
            inner,
            outer_key: opad,
        })
    }

    fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        self.inner.update_bytes(data);
        Ok(())
    }

    fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        let inner_digest = self.inner.clone().finish();
        let mut outer = PureSha256::new();
        outer.update_bytes(&self.outer_key);
        outer.update_bytes(&inner_digest);
        *out = outer.finish();
        Ok(())
    }
}

struct PureAes128 {
    round_keys: [[u8; 16]; 11],
}

impl PureAes128 {
    #[rustfmt::skip]
    const SBOX: [u8; 256] = [
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
    ];

    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

    fn xtime(x: u8) -> u8 {
        (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 }
    }

    fn expand_key(key: &[u8; 16]) -> Self {
        let mut rk = [[0u8; 16]; 11];
        rk[0] = *key;
        for r in 0..10 {
            let prev = rk[r];
            let mut next = [0u8; 16];
            next[0] = prev[0] ^ Self::SBOX[usize::from(prev[13])] ^ Self::RCON[r];
            next[1] = prev[1] ^ Self::SBOX[usize::from(prev[14])];
            next[2] = prev[2] ^ Self::SBOX[usize::from(prev[15])];
            next[3] = prev[3] ^ Self::SBOX[usize::from(prev[12])];
            for i in 4..16 {
                next[i] = prev[i] ^ next[i - 4];
            }
            rk[r + 1] = next;
        }
        Self { round_keys: rk }
    }

    fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut s = *input;
        for i in 0..16 {
            s[i] ^= self.round_keys[0][i];
        }
        for (round_idx, rk) in self.round_keys[1..=10].iter().enumerate() {
            for b in &mut s {
                *b = Self::SBOX[usize::from(*b)];
            }
            // ShiftRows
            let t = s;
            s[1] = t[5];
            s[5] = t[9];
            s[9] = t[13];
            s[13] = t[1];
            s[2] = t[10];
            s[6] = t[14];
            s[10] = t[2];
            s[14] = t[6];
            s[3] = t[15];
            s[7] = t[3];
            s[11] = t[7];
            s[15] = t[11];

            if round_idx < 9 {
                // MixColumns
                for c in 0..4 {
                    let i = 4 * c;
                    let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                    let x = a0 ^ a1 ^ a2 ^ a3;
                    s[i] = a0 ^ x ^ Self::xtime(a0 ^ a1);
                    s[i + 1] = a1 ^ x ^ Self::xtime(a1 ^ a2);
                    s[i + 2] = a2 ^ x ^ Self::xtime(a2 ^ a3);
                    s[i + 3] = a3 ^ x ^ Self::xtime(a3 ^ a0);
                }
            }

            for (byte, &rk_byte) in s.iter_mut().zip(rk.iter()) {
                *byte ^= rk_byte;
            }
        }
        s
    }
}

impl SymmetricState<16> for PureAes128 {
    fn init(key: &[u8; 16]) -> Result<Self, CryptoError> {
        Ok(Self::expand_key(key))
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

    fn cfb(&self, dir: Direction, iv: &mut Block, data: &mut [u8]) -> Result<(), CryptoError> {
        for chunk in data.chunks_mut(16) {
            let ks = self.encrypt_block(iv);
            let mut next_iv = [0u8; 16];
            for (i, byte) in chunk.iter_mut().enumerate() {
                let in_byte = *byte;
                let out_byte = in_byte ^ ks[i];
                *byte = out_byte;
                next_iv[i] = match dir {
                    Direction::Encrypt => out_byte,
                    Direction::Decrypt => in_byte,
                };
            }
            *iv = next_iv;
        }
        Ok(())
    }

    fn ecb(&self, _dir: Direction, _data: &mut [Block]) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
}

#[derive(Default)]
struct DetRng {
    state: u8,
}

impl Rng for DetRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        for b in out {
            self.state = self.state.wrapping_add(1);
            *b = self.state;
        }
        Ok(())
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        for &b in data {
            self.state = self.state.wrapping_add(b ^ 0x5A);
        }
        Ok(())
    }
}

impl Drbg for DetRng {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let state = seed.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        Ok(Self { state })
    }
}

struct PureCrypto;

impl Random for PureCrypto {
    type Rng = DetRng;
    type Drbg = DetRng;
}

impl Hash for PureCrypto {
    type Sha1 = !;
    type Sha256 = PureSha256;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}

impl Hmac for PureCrypto {
    type Sha1 = !;
    type Sha256 = PureHmacSha256;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}

impl Cmac for PureCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}

impl Symmetric for PureCrypto {
    type Aes128 = PureAes128;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}

impl Rsa for PureCrypto {
    type Rsa1024 = !;
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}

impl Ecc for PureCrypto {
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

impl Mldsa for PureCrypto {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}

impl Mlkem for PureCrypto {
    type Mlkem512 = !;
    type Mlkem768 = !;
    type Mlkem1024 = !;
}

impl Crypto for PureCrypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a == b
    }
}

#[derive(Default)]
struct PureIndexData {
    storage: RamStorageMock<{ NV_MEMORY_SIZE as usize }>,
}

impl NvStorage for PureIndexData {
    fn capacity(&self) -> usize {
        self.storage.capacity()
    }

    fn read_nv(
        &self,
        offset: usize,
        buffer: &mut [u8],
    ) -> Result<usize, tpm2_engine::nv::StorageError> {
        self.storage.read_nv(offset, buffer)
    }

    fn write_nv(
        &mut self,
        offset: usize,
        buffer: &[u8],
    ) -> Result<usize, tpm2_engine::nv::StorageError> {
        self.storage.write_nv(offset, buffer)
    }

    fn flush(&mut self) -> Result<(), tpm2_engine::nv::StorageError> {
        self.storage.flush()
    }
}

#[derive(Default)]
struct PurePlatform;

impl Platform for PurePlatform {
    type Crypto = PureCrypto;
    type IndexData = PureIndexData;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
    type SessionSlots = FixedSlots<Session, 4>;
    type PcrState = ();

    fn reseed(&mut self, _rng: &mut DetRng) -> Result<(), CryptoError> {
        Ok(())
    }

    fn time_ms(&self) -> u64 {
        0
    }

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Test wire-building and client-side crypto helpers
// ---------------------------------------------------------------------------

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    PureSha256::hash(parts, &mut out).unwrap();
    out
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    PureHmacSha256::hmac(key, parts, &mut out).unwrap();
    out
}

fn aes128_cfb_sym() -> TpmtSymDef {
    TpmtSymDef::Obj(TpmtSymDefObject {
        alg: AlgSym::Aes128,
        mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
    })
}

fn xor_sha256_sym() -> TpmtSymDef {
    TpmtSymDef::Xor(TpmiAlgHash::Sha256)
}

fn build_session_cmd(
    cc: TpmCc,
    handles: &[Handle],
    auths: &[TpmsAuthCommand<'_>],
    params: &[u8],
) -> Vec<u8> {
    let mut auth_bytes = Vec::new();
    for auth in auths {
        let mut buf = [0u8; TpmsAuthCommand::MAX_SIZE];
        let len = auth.marshal(&mut buf);
        auth_bytes.extend_from_slice(&buf[..len]);
    }
    let total_size =
        CommandHeader::MAX_SIZE + handles.len() * 4 + 4 + auth_bytes.len() + params.len();
    let mut cmd = Vec::with_capacity(total_size);
    cmd.extend_from_slice(&TpmSt::SESSIONS.id().to_be_bytes());
    cmd.extend_from_slice(&(total_size as u32).to_be_bytes());
    cmd.extend_from_slice(&cc.code().to_be_bytes());
    for h in handles {
        cmd.extend_from_slice(&h.0.to_be_bytes());
    }
    cmd.extend_from_slice(&(auth_bytes.len() as u32).to_be_bytes());
    cmd.extend_from_slice(&auth_bytes);
    cmd.extend_from_slice(params);
    cmd
}

struct ParsedRsp {
    handle: Option<Handle>,
    params: Vec<u8>,
    auths: Vec<(Vec<u8>, TpmaSession, Vec<u8>)>,
}

fn exec_session_cmd(
    engine: &mut Engine<'_, PurePlatform>,
    cmd: &[u8],
    has_rsp_handle: bool,
) -> Result<ParsedRsp, TpmRc> {
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let raw = engine.execute_command(Locality::ZERO, cmd, &mut rsp_buf);
    let mut cur = &raw[..];
    let hdr = ResponseHeader::unmarshal(&mut cur).unwrap();
    assert_eq!(hdr.size as usize, raw.len());
    hdr.rc?;
    assert_eq!(hdr.tag, TpmiStCommandTag::Sessions);
    let handle = if has_rsp_handle {
        Some(Handle::unmarshal(&mut cur).unwrap())
    } else {
        None
    };
    let param_size = u32::unmarshal(&mut cur).unwrap() as usize;
    let (param_bytes, mut auth_cur) = cur.split_at(param_size);
    let mut auths = Vec::new();
    while !auth_cur.is_empty() {
        let a = TpmsAuthResponse::unmarshal(&mut auth_cur).unwrap();
        auths.push((
            a.nonce.as_slice().to_vec(),
            a.session_attributes,
            a.hmac.as_slice().to_vec(),
        ));
    }
    Ok(ParsedRsp {
        handle,
        params: param_bytes.to_vec(),
        auths,
    })
}

fn start_session(
    engine: &mut Engine<'_, PurePlatform>,
    bind: Handle,
    nonce_caller: &[u8],
    session_type: TpmSe,
    symmetric: Option<TpmtSymDef>,
) -> (Handle, Vec<u8>) {
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let bind_entity = match bind {
        Handle::RH_NULL => tpm2::EntityHandle::Handle(Handle::RH_NULL),
        h => tpm2::EntityHandle::Handle(h),
    };
    let cmd = StartAuthSession {
        tpm_key: None,
        bind: bind_entity,
        nonce_caller: Tpm2bNonce::new(nonce_caller).unwrap(),
        encrypted_salt: Tpm2bEncryptedSecret::default(),
        session_type,
        symmetric,
        auth_hash: TpmiAlgHash::Sha256,
    };
    let rsp = run_command(&cmd, engine, &mut rsp_buf).unwrap();
    (rsp.session_handle, rsp.nonce_tpm.as_slice().to_vec())
}

fn init_engine<'a>(
    platform: &'a mut PurePlatform,
    state: &'a mut State<PurePlatform>,
) -> Engine<'a, PurePlatform> {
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

fn cp_hash_sha256(cc: TpmCc, handle_names: &[&[u8]], wire_params: &[u8]) -> [u8; 32] {
    let cc_bytes = cc.code().to_be_bytes();
    let mut parts: Vec<&[u8]> = Vec::with_capacity(handle_names.len() + 2);
    parts.push(&cc_bytes);
    parts.extend_from_slice(handle_names);
    parts.push(wire_params);
    sha256(&parts)
}

fn rp_hash_sha256(cc: TpmCc, wire_params: &[u8]) -> [u8; 32] {
    let rc_bytes = 0u32.to_be_bytes();
    let cc_bytes = cc.code().to_be_bytes();
    sha256(&[&rc_bytes, &cc_bytes, wire_params])
}

fn make_2b(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + data.len());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn crypt_2b_cfb(
    dir: Direction,
    key: &[u8],
    nonce_newer: &[u8],
    nonce_older: &[u8],
    data: &mut [u8],
) {
    let mut kdf = [0u8; 32];
    kdfa::<PureCrypto>(
        TpmiAlgHash::Sha256,
        key,
        c"CFB",
        (nonce_newer, nonce_older),
        &mut kdf,
    )
    .unwrap();
    let aes = PureAes128::init(kdf[..16].try_into().unwrap()).unwrap();
    let mut iv: Block = kdf[16..32].try_into().unwrap();
    aes.crypt(dir, CipherInput::Cfb(&mut iv, data)).unwrap();
}

fn crypt_2b_xor(key: &[u8], nonce_newer: &[u8], nonce_older: &[u8], data: &mut [u8]) {
    kdfa_xor::<PureCrypto>(
        TpmiAlgHash::Sha256,
        key,
        c"XOR",
        (nonce_newer, nonce_older),
        data,
    )
    .unwrap();
}

// ---------------------------------------------------------------------------
// Self-check known-answer vectors for the pure-Rust test crypto backend
// ---------------------------------------------------------------------------

#[test]
fn pure_test_crypto_known_answer_vectors() {
    // FIPS 180-4 SHA-256("abc")
    assert_eq!(
        sha256(&[b"abc"]),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]
    );

    // RFC 4231 Test Case 2: HMAC-SHA256("Jefe", "what do ya want for nothing?")
    assert_eq!(
        hmac_sha256(b"Jefe", &[b"what do ya want for nothing?"]),
        [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ]
    );

    // FIPS 197 Appendix B AES-128 block vector
    let aes = PureAes128::init(&[
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f,
        0x3c,
    ])
    .unwrap();
    assert_eq!(
        aes.encrypt_block(&[
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ]),
        [
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a,
            0x0b, 0x32,
        ]
    );
}

// ---------------------------------------------------------------------------
// 1. Unbound HMAC auth session + wrong HMAC (BAD_AUTH / AUTH_FAIL) + rotation
// ---------------------------------------------------------------------------

#[test]
fn unbound_hmac_auth_success_errors_and_nonce_rotation() {
    let mut platform = PurePlatform;
    let mut state = State::default();
    let mut engine = init_engine(&mut platform, &mut state);

    engine
        .state_mut()
        .nv
        .persistent
        .set_owner_auth(b"owner-pw")
        .unwrap();
    engine
        .state_mut()
        .nv
        .persistent
        .set_lockout_auth(b"lock-pw")
        .unwrap();

    let (sh, nonce_tpm_0) =
        start_session(&mut engine, Handle::RH_NULL, &[0x11; 16], TpmSe::HMAC, None);

    // Wrong HMAC on DA-exempt RH_OWNER -> BAD_AUTH + S1, nonceTPM MUST NOT rotate.
    let nonce_c1 = [0x22u8; 16];
    let attrs = TpmaSession::CONTINUE_SESSION;
    let params = make_2b(b"new-owner");
    let bad_cmd = build_session_cmd(
        TpmCc::HierarchyChangeAuth,
        &[Handle::RH_OWNER],
        &[TpmsAuthCommand {
            session_handle: sh,
            nonce: Tpm2bNonce::new(&nonce_c1).unwrap(),
            session_attributes: attrs,
            hmac: Tpm2bAuth::new(&[0xFF; 32]).unwrap(),
        }],
        &params,
    );
    assert_eq!(
        exec_session_cmd(&mut engine, &bad_cmd, false).err(),
        Some(TpmRc::BAD_AUTH.with(Position::session(1)))
    );
    assert_eq!(
        engine
            .state()
            .sessions
            .get(sh)
            .unwrap()
            .nonce_tpm
            .as_slice(),
        nonce_tpm_0.as_slice()
    );

    // Wrong HMAC on DA-protected RH_LOCKOUT -> AUTH_FAIL + S1, nonceTPM MUST NOT rotate.
    let bad_lockout = build_session_cmd(
        TpmCc::HierarchyChangeAuth,
        &[Handle::RH_LOCKOUT],
        &[TpmsAuthCommand {
            session_handle: sh,
            nonce: Tpm2bNonce::new(&nonce_c1).unwrap(),
            session_attributes: attrs,
            hmac: Tpm2bAuth::new(&[0xEE; 32]).unwrap(),
        }],
        &params,
    );
    assert_eq!(
        exec_session_cmd(&mut engine, &bad_lockout, false).err(),
        Some(TpmRc::AUTH_FAIL.with(Position::session(1)))
    );
    assert_eq!(
        engine
            .state()
            .sessions
            .get(sh)
            .unwrap()
            .nonce_tpm
            .as_slice(),
        nonce_tpm_0.as_slice()
    );

    // Valid unbound HMAC on RH_OWNER changing ownerAuth to b"new-owner":
    // command HMAC uses OLD authValue (b"owner-pw"), response HMAC uses NEW authValue (b"new-owner")!
    let cp_hash = cp_hash_sha256(
        TpmCc::HierarchyChangeAuth,
        &[&Handle::RH_OWNER.0.to_be_bytes()],
        &params,
    );
    let cmd_hmac = hmac_sha256(
        b"owner-pw",
        &[&cp_hash, &nonce_c1, &nonce_tpm_0, &[attrs.bits()]],
    );
    let ok_cmd = build_session_cmd(
        TpmCc::HierarchyChangeAuth,
        &[Handle::RH_OWNER],
        &[TpmsAuthCommand {
            session_handle: sh,
            nonce: Tpm2bNonce::new(&nonce_c1).unwrap(),
            session_attributes: attrs,
            hmac: Tpm2bAuth::new(&cmd_hmac).unwrap(),
        }],
        &params,
    );
    let rsp = exec_session_cmd(&mut engine, &ok_cmd, false).unwrap();
    assert_eq!(rsp.auths.len(), 1);
    let (nonce_tpm_1, rsp_attrs, rsp_hmac) = &rsp.auths[0];
    assert_ne!(nonce_tpm_1.as_slice(), nonce_tpm_0.as_slice());
    assert_eq!(
        engine
            .state()
            .sessions
            .get(sh)
            .unwrap()
            .nonce_tpm
            .as_slice(),
        nonce_tpm_1.as_slice()
    );
    assert_eq!(*rsp_attrs, TpmaSession::CONTINUE_SESSION);
    let rp_hash = rp_hash_sha256(TpmCc::HierarchyChangeAuth, &rsp.params);
    let expected_rsp_hmac = hmac_sha256(
        b"new-owner",
        &[&rp_hash, nonce_tpm_1, &nonce_c1, &[rsp_attrs.bits()]],
    );
    assert_eq!(rsp_hmac.as_slice(), expected_rsp_hmac.as_slice());
    assert_eq!(engine.state().nv.persistent.owner_auth(), b"new-owner");
}

// ---------------------------------------------------------------------------
// 2. Bound HMAC session (authValue omitted from HMAC key; DA-bound check)
// ---------------------------------------------------------------------------

#[test]
fn bound_hmac_session_omits_auth_value_and_respects_other_entities() {
    let mut platform = PurePlatform;
    let mut state = State::default();
    let mut engine = init_engine(&mut platform, &mut state);

    engine
        .state_mut()
        .nv
        .persistent
        .set_owner_auth(b"bound-owner-secret")
        .unwrap();
    engine
        .state_mut()
        .nv
        .clear
        .set_platform_auth(b"plat-secret")
        .unwrap();

    let init_nonce_caller = [0x33u8; 16];
    let (sh, nonce_tpm_0) = start_session(
        &mut engine,
        Handle::RH_OWNER,
        &init_nonce_caller,
        TpmSe::HMAC,
        None,
    );

    // Derive sessionKey = KDFa(SHA256, ownerAuth, "ATH", nonceTPM, nonceCaller)
    let mut session_key = [0u8; 32];
    kdfa::<PureCrypto>(
        TpmiAlgHash::Sha256,
        b"bound-owner-secret",
        c"ATH",
        (&nonce_tpm_0, &init_nonce_caller),
        &mut session_key,
    )
    .unwrap();

    // Authorize bound entity RH_OWNER: HMAC key MUST be sessionKey ONLY (authValue omitted).
    let nonce_c1 = [0x44u8; 16];
    let attrs = TpmaSession::CONTINUE_SESSION;
    // SetPrimaryPolicy(RH_OWNER, empty policy, TPM_ALG_NULL)
    let mut params = make_2b(&[]);
    params.extend_from_slice(&0x0010u16.to_be_bytes()); // TPM_ALG_NULL
    let cp_hash = cp_hash_sha256(
        TpmCc::SetPrimaryPolicy,
        &[&Handle::RH_OWNER.0.to_be_bytes()],
        &params,
    );
    let cmd_hmac = hmac_sha256(
        &session_key,
        &[&cp_hash, &nonce_c1, &nonce_tpm_0, &[attrs.bits()]],
    );
    let cmd = build_session_cmd(
        TpmCc::SetPrimaryPolicy,
        &[Handle::RH_OWNER],
        &[TpmsAuthCommand {
            session_handle: sh,
            nonce: Tpm2bNonce::new(&nonce_c1).unwrap(),
            session_attributes: attrs,
            hmac: Tpm2bAuth::new(&cmd_hmac).unwrap(),
        }],
        &params,
    );
    let rsp = exec_session_cmd(&mut engine, &cmd, false).unwrap();
    let (nonce_tpm_1, rsp_attrs, rsp_hmac) = &rsp.auths[0];
    let rp_hash = rp_hash_sha256(TpmCc::SetPrimaryPolicy, &rsp.params);
    assert_eq!(
        rsp_hmac.as_slice(),
        hmac_sha256(
            &session_key,
            &[&rp_hash, nonce_tpm_1, &nonce_c1, &[rsp_attrs.bits()]],
        )
        .as_slice()
    );

    // Using the SAME session on a DIFFERENT entity (RH_PLATFORM) is NOT bound ->
    // HMAC key MUST be sessionKey || platformAuth.
    let nonce_c2 = [0x55u8; 16];
    let cp_hash_2 = cp_hash_sha256(
        TpmCc::SetPrimaryPolicy,
        &[&Handle::RH_PLATFORM.0.to_be_bytes()],
        &params,
    );
    let mut combined_key = Vec::new();
    combined_key.extend_from_slice(&session_key);
    combined_key.extend_from_slice(b"plat-secret");
    let cmd_hmac_2 = hmac_sha256(
        &combined_key,
        &[&cp_hash_2, &nonce_c2, nonce_tpm_1, &[attrs.bits()]],
    );
    let cmd_2 = build_session_cmd(
        TpmCc::SetPrimaryPolicy,
        &[Handle::RH_PLATFORM],
        &[TpmsAuthCommand {
            session_handle: sh,
            nonce: Tpm2bNonce::new(&nonce_c2).unwrap(),
            session_attributes: attrs,
            hmac: Tpm2bAuth::new(&cmd_hmac_2).unwrap(),
        }],
        &params,
    );
    let rsp_2 = exec_session_cmd(&mut engine, &cmd_2, false).unwrap();
    let (nonce_tpm_2, rsp_attrs_2, rsp_hmac_2) = &rsp_2.auths[0];
    let rp_hash_2 = rp_hash_sha256(TpmCc::SetPrimaryPolicy, &rsp_2.params);
    assert_eq!(
        rsp_hmac_2.as_slice(),
        hmac_sha256(
            &combined_key,
            &[&rp_hash_2, nonce_tpm_2, &nonce_c2, &[rsp_attrs_2.bits()]],
        )
        .as_slice()
    );

    // Session bound to RH_LOCKOUT (is_da_bound = true): wrong HMAC on DA-exempt RH_OWNER -> AUTH_FAIL + S1.
    let (lock_sh, _) = start_session(
        &mut engine,
        Handle::RH_LOCKOUT,
        &[0x66; 16],
        TpmSe::HMAC,
        None,
    );
    let bad_da = build_session_cmd(
        TpmCc::SetPrimaryPolicy,
        &[Handle::RH_OWNER],
        &[TpmsAuthCommand {
            session_handle: lock_sh,
            nonce: Tpm2bNonce::new(&[0x77; 16]).unwrap(),
            session_attributes: attrs,
            hmac: Tpm2bAuth::new(&[0xAA; 32]).unwrap(),
        }],
        &params,
    );
    assert_eq!(
        exec_session_cmd(&mut engine, &bad_da, false).err(),
        Some(TpmRc::AUTH_FAIL.with(Position::session(1)))
    );
}

// ---------------------------------------------------------------------------
// 3. Multi-session command: extra nonceTPM_decrypt and nonceTPM_encrypt in S0
// ---------------------------------------------------------------------------

#[test]
fn multi_session_extra_nonces_in_session0_hmac_decrypt_and_encrypt() {
    let mut platform = PurePlatform;
    let mut state = State::default();
    let mut engine = init_engine(&mut platform, &mut state);

    engine
        .state_mut()
        .nv
        .persistent
        .set_owner_auth(b"multi-owner")
        .unwrap();

    // Start 3 sessions + 1 trial policy session target for PolicySecret:
    // S0 = auth HMAC session on RH_OWNER
    // S1 = separate DECRYPT session (AES-128-CFB)
    // S2 = separate ENCRYPT session (XOR)
    let (s_auth, n_tpm_0) =
        start_session(&mut engine, Handle::RH_NULL, &[0x10; 16], TpmSe::HMAC, None);
    let (s_dec, n_tpm_1) = start_session(
        &mut engine,
        Handle::RH_OWNER,
        &[0x20; 16],
        TpmSe::HMAC,
        Some(aes128_cfb_sym()),
    );
    let (s_enc, n_tpm_2) = start_session(
        &mut engine,
        Handle::RH_OWNER,
        &[0x30; 16],
        TpmSe::HMAC,
        Some(xor_sha256_sym()),
    );
    let (policy_sh, _) = start_session(
        &mut engine,
        Handle::RH_NULL,
        &[0x40; 16],
        TpmSe::Trial,
        None,
    );

    let mut sk_dec = [0u8; 32];
    kdfa::<PureCrypto>(
        TpmiAlgHash::Sha256,
        b"multi-owner",
        c"ATH",
        (&n_tpm_1, &[0x20; 16]),
        &mut sk_dec,
    )
    .unwrap();
    let mut sk_enc = [0u8; 32];
    kdfa::<PureCrypto>(
        TpmiAlgHash::Sha256,
        b"multi-owner",
        c"ATH",
        (&n_tpm_2, &[0x30; 16]),
        &mut sk_enc,
    )
    .unwrap();

    // Build PolicySecret(authHandle=RH_OWNER, policySession=policy_sh) params:
    // P1: nonceTPM (2B, encrypted by S1!)
    // P2: cpHashA (empty 2B)
    // P3: policyRef (empty 2B)
    // P4: expiration (i32 = 0)
    let nc0 = [0xA0; 16];
    let nc1 = [0xA1; 16];
    let nc2 = [0xA2; 16];
    let mut encrypted_p1_payload = b"nonce-secret-123".to_vec();
    crypt_2b_cfb(
        Direction::Encrypt,
        &sk_dec,
        &nc1,
        &n_tpm_1,
        &mut encrypted_p1_payload,
    );
    let mut wire_params = make_2b(&encrypted_p1_payload);
    wire_params.extend_from_slice(&make_2b(&[])); // cpHashA
    wire_params.extend_from_slice(&make_2b(&[])); // policyRef
    wire_params.extend_from_slice(&0i32.to_be_bytes()); // expiration

    let attrs0 = TpmaSession::CONTINUE_SESSION;
    let attrs1 = TpmaSession::CONTINUE_SESSION | TpmaSession::DECRYPT;
    let attrs2 = TpmaSession::CONTINUE_SESSION | TpmaSession::ENCRYPT;

    let cp_hash = cp_hash_sha256(
        TpmCc::PolicySecret,
        &[
            &Handle::RH_OWNER.0.to_be_bytes(),
            &policy_sh.0.to_be_bytes(),
        ],
        &wire_params,
    );

    // S1 (decrypt-only) and S2 (encrypt-only) HMACs: no extra nonces, key = sessionKey only.
    let h1 = hmac_sha256(&sk_dec, &[&cp_hash, &nc1, &n_tpm_1, &[attrs1.bits()]]);
    let h2 = hmac_sha256(&sk_enc, &[&cp_hash, &nc2, &n_tpm_2, &[attrs2.bits()]]);

    // First verify that omitting n_tpm_1 / n_tpm_2 from S0's HMAC is REJECTED with BAD_AUTH + S1!
    let h0_missing_extra = hmac_sha256(
        b"multi-owner",
        &[&cp_hash, &nc0, &n_tpm_0, &[attrs0.bits()]],
    );
    let bad_cmd = build_session_cmd(
        TpmCc::PolicySecret,
        &[Handle::RH_OWNER, policy_sh],
        &[
            TpmsAuthCommand {
                session_handle: s_auth,
                nonce: Tpm2bNonce::new(&nc0).unwrap(),
                session_attributes: attrs0,
                hmac: Tpm2bAuth::new(&h0_missing_extra).unwrap(),
            },
            TpmsAuthCommand {
                session_handle: s_dec,
                nonce: Tpm2bNonce::new(&nc1).unwrap(),
                session_attributes: attrs1,
                hmac: Tpm2bAuth::new(&h1).unwrap(),
            },
            TpmsAuthCommand {
                session_handle: s_enc,
                nonce: Tpm2bNonce::new(&nc2).unwrap(),
                session_attributes: attrs2,
                hmac: Tpm2bAuth::new(&h2).unwrap(),
            },
        ],
        &wire_params,
    );
    assert_eq!(
        exec_session_cmd(&mut engine, &bad_cmd, false).err(),
        Some(TpmRc::BAD_AUTH.with(Position::session(1)))
    );

    // Now compute S0's HMAC WITH n_tpm_1 (decrypt) AND n_tpm_2 (encrypt) -> SUCCEEDS!
    let h0 = hmac_sha256(
        b"multi-owner",
        &[
            &cp_hash,
            &nc0,
            &n_tpm_0,
            &n_tpm_1,
            &n_tpm_2,
            &[attrs0.bits()],
        ],
    );
    let ok_cmd = build_session_cmd(
        TpmCc::PolicySecret,
        &[Handle::RH_OWNER, policy_sh],
        &[
            TpmsAuthCommand {
                session_handle: s_auth,
                nonce: Tpm2bNonce::new(&nc0).unwrap(),
                session_attributes: attrs0,
                hmac: Tpm2bAuth::new(&h0).unwrap(),
            },
            TpmsAuthCommand {
                session_handle: s_dec,
                nonce: Tpm2bNonce::new(&nc1).unwrap(),
                session_attributes: attrs1,
                hmac: Tpm2bAuth::new(&h1).unwrap(),
            },
            TpmsAuthCommand {
                session_handle: s_enc,
                nonce: Tpm2bNonce::new(&nc2).unwrap(),
                session_attributes: attrs2,
                hmac: Tpm2bAuth::new(&h2).unwrap(),
            },
        ],
        &wire_params,
    );
    let rsp = exec_session_cmd(&mut engine, &ok_cmd, false).unwrap();
    assert_eq!(rsp.auths.len(), 3);

    // Verify all 3 response HMACs against the encrypted wire response parameters.
    let rp_hash = rp_hash_sha256(TpmCc::PolicySecret, &rsp.params);
    assert_eq!(
        rsp.auths[0].2.as_slice(),
        hmac_sha256(
            b"multi-owner",
            &[&rp_hash, &rsp.auths[0].0, &nc0, &[rsp.auths[0].1.bits()]],
        )
        .as_slice()
    );
    assert_eq!(
        rsp.auths[1].2.as_slice(),
        hmac_sha256(
            &sk_dec,
            &[&rp_hash, &rsp.auths[1].0, &nc1, &[rsp.auths[1].1.bits()]],
        )
        .as_slice()
    );
    assert_eq!(
        rsp.auths[2].2.as_slice(),
        hmac_sha256(
            &sk_enc,
            &[&rp_hash, &rsp.auths[2].0, &nc2, &[rsp.auths[2].1.bits()]],
        )
        .as_slice()
    );

    // Decrypt the first 2B response param (`timeout`, empty on trial session -> size 0) cleanly.
    let timeout_len = u16::from_be_bytes([rsp.params[0], rsp.params[1]]) as usize;
    assert_eq!(timeout_len, 0);
}

// ---------------------------------------------------------------------------
// 4 & 5. Command parameter decryption & response encryption (AES-128-CFB + XOR)
// ---------------------------------------------------------------------------

#[test]
fn param_decryption_and_encryption_cfb_and_xor() {
    // 4a. StirRandom with non-auth DECRYPT (AES-128-CFB and XOR) matches plaintext StirRandom.
    for (use_xor, sym) in [(false, aes128_cfb_sym()), (true, xor_sha256_sym())] {
        let (mut p_plain, mut s_plain) = (PurePlatform, State::default());
        let mut plain_eng = init_engine(&mut p_plain, &mut s_plain);
        let (mut p_enc, mut s_enc) = (PurePlatform, State::default());
        let mut enc_eng = init_engine(&mut p_enc, &mut s_enc);

        let (sh, n_tpm) = start_session(
            &mut enc_eng,
            Handle::RH_NULL,
            &[0x12; 16],
            TpmSe::HMAC,
            Some(sym),
        );
        // Advance plain_eng's RNG by the same 16 bytes `StartAuthSession` consumed.
        let _ = start_session(
            &mut plain_eng,
            Handle::RH_NULL,
            &[0x12; 16],
            TpmSe::HMAC,
            Some(sym),
        );

        let stir_plain = b"entropy-payload-0123456789";
        let mut enc_payload = stir_plain.to_vec();
        let nc = [0x34u8; 16];
        if use_xor {
            crypt_2b_xor(&[], &nc, &n_tpm, &mut enc_payload);
        } else {
            crypt_2b_cfb(Direction::Encrypt, &[], &nc, &n_tpm, &mut enc_payload);
        }
        assert_ne!(enc_payload.as_slice(), stir_plain);

        let wire_params = make_2b(&enc_payload);
        let attrs = TpmaSession::CONTINUE_SESSION | TpmaSession::DECRYPT;
        let cp_hash = cp_hash_sha256(TpmCc::StirRandom, &[], &wire_params);
        let cmd_hmac = hmac_sha256(&[], &[&cp_hash, &nc, &n_tpm, &[attrs.bits()]]);
        let cmd = build_session_cmd(
            TpmCc::StirRandom,
            &[],
            &[TpmsAuthCommand {
                session_handle: sh,
                nonce: Tpm2bNonce::new(&nc).unwrap(),
                session_attributes: attrs,
                hmac: Tpm2bAuth::new(&cmd_hmac).unwrap(),
            }],
            &wire_params,
        );
        let rsp = exec_session_cmd(&mut enc_eng, &cmd, false).unwrap();
        let n_tpm_after_stir = rsp.auths[0].0.clone();

        // Execute plaintext StirRandom on plain_eng, then advance plain_eng's RNG by 16 bytes
        // to match the nonceTPM rotation performed on enc_eng.
        let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
        run_command(
            &tpm2::commands::StirRandom {
                in_data: tpm2::Tpm2bSensitiveData::new(stir_plain).unwrap(),
            },
            &mut plain_eng,
            &mut rsp_buf,
        )
        .unwrap();
        run_command(
            &GetRandom {
                bytes_requested: 16,
            },
            &mut plain_eng,
            &mut rsp_buf,
        )
        .unwrap();
        let expected_rand = run_command(
            &GetRandom {
                bytes_requested: 20,
            },
            &mut plain_eng,
            &mut rsp_buf,
        )
        .unwrap()
        .random_bytes
        .as_slice()
        .to_vec();

        // 5a. Now call GetRandom(20) on enc_eng with ENCRYPT session (AES-128-CFB or XOR)!
        let nc2 = [0x56u8; 16];
        let enc_attrs = TpmaSession::CONTINUE_SESSION | TpmaSession::ENCRYPT;
        let gr_params = 20u16.to_be_bytes();
        let gr_cp = cp_hash_sha256(TpmCc::GetRandom, &[], &gr_params);
        let gr_hmac = hmac_sha256(&[], &[&gr_cp, &nc2, &n_tpm_after_stir, &[enc_attrs.bits()]]);
        let gr_cmd = build_session_cmd(
            TpmCc::GetRandom,
            &[],
            &[TpmsAuthCommand {
                session_handle: sh,
                nonce: Tpm2bNonce::new(&nc2).unwrap(),
                session_attributes: enc_attrs,
                hmac: Tpm2bAuth::new(&gr_hmac).unwrap(),
            }],
            &gr_params,
        );
        let gr_rsp = exec_session_cmd(&mut enc_eng, &gr_cmd, false).unwrap();
        let (n_tpm_gr, rsp_attrs, rsp_hmac) = &gr_rsp.auths[0];
        // Response HMAC must verify over the ENCRYPTED wire parameters.
        let rp_hash = rp_hash_sha256(TpmCc::GetRandom, &gr_rsp.params);
        assert_eq!(
            rsp_hmac.as_slice(),
            hmac_sha256(&[], &[&rp_hash, n_tpm_gr, &nc2, &[rsp_attrs.bits()]]).as_slice()
        );
        assert_eq!(u16::from_be_bytes([gr_rsp.params[0], gr_rsp.params[1]]), 20);
        let mut decrypted = gr_rsp.params[2..22].to_vec();
        assert_ne!(decrypted.as_slice(), expected_rand.as_slice());
        if use_xor {
            crypt_2b_xor(&[], n_tpm_gr, &nc2, &mut decrypted);
        } else {
            crypt_2b_cfb(Direction::Decrypt, &[], n_tpm_gr, &nc2, &mut decrypted);
        }
        assert_eq!(decrypted.as_slice(), expected_rand.as_slice());
    }

    // 4b & 5b. NV_Write (DECRYPT) + NV_Read (ENCRYPT) with bound auth session!
    // Per SessionProcess.c:1751 & 2223, when an auth session is ALSO bound,
    // HMAC omits entity_auth, while DECRYPT/ENCRYPT STILL concatenates sessionKey || entity_auth!
    let mut platform = PurePlatform;
    let mut state = State::default();
    let mut engine = init_engine(&mut platform, &mut state);
    let owner_pw = b"nv-owner-pw";
    engine
        .state_mut()
        .nv
        .persistent
        .set_owner_auth(owner_pw)
        .unwrap();

    // Define an NV index with OWNERWRITE | OWNERREAD.
    let nv_idx = Handle(0x0150_0010);
    let nv_public = TpmsNvPublic {
        nv_index: nv_idx,
        name_alg: TpmiAlgHash::Sha256,
        attributes: TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        auth_policy: Tpm2bDigest::default(),
        data_size: 24,
    };
    let mut nv_pub_bytes = [0u8; TpmsNvPublic::MAX_SIZE];
    let nv_pub_len = nv_public.marshal(&mut nv_pub_bytes);
    let nv_name_digest = sha256(&[&nv_pub_bytes[..nv_pub_len]]);
    let mut nv_name = Vec::with_capacity(34);
    nv_name.extend_from_slice(&0x000Bu16.to_be_bytes()); // SHA-256 alg ID
    nv_name.extend_from_slice(&nv_name_digest);

    // Define via password session.
    {
        let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
        let def_cmd = NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::default(),
            public_info: Tpm2b(nv_public),
        };
        let pw = tpm2_client::sessions::PasswordSession::new(owner_pw).unwrap();
        tpm2_client::run_command_with_sessions(&def_cmd, pw, &mut engine, &mut rsp_buf).unwrap();
    }

    // Start HMAC session BOUND to RH_OWNER with AES-128-CFB.
    let init_nc = [0x81; 16];
    let (sh, n_tpm_0) = start_session(
        &mut engine,
        Handle::RH_OWNER,
        &init_nc,
        TpmSe::HMAC,
        Some(aes128_cfb_sym()),
    );
    let mut sk = [0u8; 32];
    kdfa::<PureCrypto>(
        TpmiAlgHash::Sha256,
        owner_pw,
        c"ATH",
        (&n_tpm_0, &init_nc),
        &mut sk,
    )
    .unwrap();
    let mut crypt_key = Vec::new();
    crypt_key.extend_from_slice(&sk);
    crypt_key.extend_from_slice(owner_pw);

    // NV_Write encrypted 24 bytes using bound auth + DECRYPT session.
    let secret_nv_data = b"0123456789abcdefSECRET!!";
    let nc_w = [0x82; 16];
    let mut enc_data = secret_nv_data.to_vec();
    crypt_2b_cfb(
        Direction::Encrypt,
        &crypt_key,
        &nc_w,
        &n_tpm_0,
        &mut enc_data,
    );
    let mut write_params = make_2b(&enc_data);
    write_params.extend_from_slice(&0u16.to_be_bytes()); // offset = 0
    let w_attrs = TpmaSession::CONTINUE_SESSION | TpmaSession::DECRYPT;
    let w_cp = cp_hash_sha256(
        TpmCc::NVWrite,
        &[&Handle::RH_OWNER.0.to_be_bytes(), &nv_name],
        &write_params,
    );
    // Bound -> HMAC uses `sk` ONLY!
    let w_hmac = hmac_sha256(&sk, &[&w_cp, &nc_w, &n_tpm_0, &[w_attrs.bits()]]);
    let w_cmd = build_session_cmd(
        TpmCc::NVWrite,
        &[Handle::RH_OWNER, nv_idx],
        &[TpmsAuthCommand {
            session_handle: sh,
            nonce: Tpm2bNonce::new(&nc_w).unwrap(),
            session_attributes: w_attrs,
            hmac: Tpm2bAuth::new(&w_hmac).unwrap(),
        }],
        &write_params,
    );
    let w_rsp = exec_session_cmd(&mut engine, &w_cmd, false).unwrap();
    let n_tpm_1 = &w_rsp.auths[0].0;

    // NV_Read 24 bytes using the SAME bound auth + ENCRYPT session!
    // Note: after NV_Write, TPMA_NV_WRITTEN is now set, changing nv_name!
    let nv_public_written = TpmsNvPublic {
        nv_index: nv_idx,
        name_alg: TpmiAlgHash::Sha256,
        attributes: TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::WRITTEN,
        auth_policy: Tpm2bDigest::default(),
        data_size: 24,
    };
    let nv_pub_w_len = nv_public_written.marshal(&mut nv_pub_bytes);
    let mut nv_name_written = Vec::with_capacity(34);
    nv_name_written.extend_from_slice(&0x000Bu16.to_be_bytes());
    nv_name_written.extend_from_slice(&sha256(&[&nv_pub_bytes[..nv_pub_w_len]]));

    let nc_r = [0x83; 16];
    let mut read_params = Vec::new();
    read_params.extend_from_slice(&24u16.to_be_bytes()); // size = 24
    read_params.extend_from_slice(&0u16.to_be_bytes()); // offset = 0
    let r_attrs = TpmaSession::CONTINUE_SESSION | TpmaSession::ENCRYPT;
    let r_cp = cp_hash_sha256(
        TpmCc::NVRead,
        &[&Handle::RH_OWNER.0.to_be_bytes(), &nv_name_written],
        &read_params,
    );
    let r_hmac = hmac_sha256(&sk, &[&r_cp, &nc_r, n_tpm_1, &[r_attrs.bits()]]);
    let r_cmd = build_session_cmd(
        TpmCc::NVRead,
        &[Handle::RH_OWNER, nv_idx],
        &[TpmsAuthCommand {
            session_handle: sh,
            nonce: Tpm2bNonce::new(&nc_r).unwrap(),
            session_attributes: r_attrs,
            hmac: Tpm2bAuth::new(&r_hmac).unwrap(),
        }],
        &read_params,
    );
    let r_rsp = exec_session_cmd(&mut engine, &r_cmd, false).unwrap();
    let (n_tpm_2, r_rsp_attrs, r_rsp_hmac) = &r_rsp.auths[0];
    let r_rp = rp_hash_sha256(TpmCc::NVRead, &r_rsp.params);
    assert_eq!(
        r_rsp_hmac.as_slice(),
        hmac_sha256(&sk, &[&r_rp, n_tpm_2, &nc_r, &[r_rsp_attrs.bits()]]).as_slice()
    );
    assert_eq!(u16::from_be_bytes([r_rsp.params[0], r_rsp.params[1]]), 24);
    let mut plain_read = r_rsp.params[2..26].to_vec();
    assert_ne!(plain_read.as_slice(), secret_nv_data);
    crypt_2b_cfb(
        Direction::Decrypt,
        &crypt_key,
        n_tpm_2,
        &nc_r,
        &mut plain_read,
    );
    assert_eq!(plain_read.as_slice(), secret_nv_data);
}

// ---------------------------------------------------------------------------
// 6. HierarchyChangeAuth (empty -> non-empty) and Clear (non-empty -> empty)
//    response HMACs use the POST-command authValue!
// ---------------------------------------------------------------------------

#[test]
fn hierarchy_change_auth_and_clear_response_hmac_uses_new_auth_value() {
    let mut platform = PurePlatform;
    let mut state = State::default();
    let mut engine = init_engine(&mut platform, &mut state);

    let (sh, n_tpm_0) = start_session(&mut engine, Handle::RH_NULL, &[0x91; 16], TpmSe::HMAC, None);

    // 6a. HierarchyChangeAuth on RH_LOCKOUT from empty auth (empty cmd HMAC) -> b"lock-secret":
    // Response HMAC MUST be computed with key = b"lock-secret" (non-empty)!
    let nc1 = [0x92; 16];
    let attrs = TpmaSession::CONTINUE_SESSION;
    let params = make_2b(b"lock-secret");
    let cmd1 = build_session_cmd(
        TpmCc::HierarchyChangeAuth,
        &[Handle::RH_LOCKOUT],
        &[TpmsAuthCommand {
            session_handle: sh,
            nonce: Tpm2bNonce::new(&nc1).unwrap(),
            session_attributes: attrs,
            hmac: Tpm2bAuth::default(), // empty key + empty HMAC accepted!
        }],
        &params,
    );
    let rsp1 = exec_session_cmd(&mut engine, &cmd1, false).unwrap();
    let (n_tpm_1, rsp_attrs_1, rsp_hmac_1) = &rsp1.auths[0];
    let rp1 = rp_hash_sha256(TpmCc::HierarchyChangeAuth, &rsp1.params);
    assert_eq!(
        rsp_hmac_1.as_slice(),
        hmac_sha256(
            b"lock-secret",
            &[&rp1, n_tpm_1, &nc1, &[rsp_attrs_1.bits()]],
        )
        .as_slice()
    );
    assert_ne!(n_tpm_1.as_slice(), n_tpm_0.as_slice());

    // 6b. TPM2_Clear(RH_LOCKOUT): command HMAC uses b"lock-secret"; Clear resets
    // lockoutAuth to empty; response HMAC MUST use empty key &[] (still computed
    // because input command HMAC was non-empty, per SessionProcess.c:2081)!
    let nc2 = [0x93; 16];
    let cp2 = cp_hash_sha256(TpmCc::Clear, &[&Handle::RH_LOCKOUT.0.to_be_bytes()], &[]);
    let cmd_hmac_2 = hmac_sha256(b"lock-secret", &[&cp2, &nc2, n_tpm_1, &[attrs.bits()]]);
    let cmd2 = build_session_cmd(
        TpmCc::Clear,
        &[Handle::RH_LOCKOUT],
        &[TpmsAuthCommand {
            session_handle: sh,
            nonce: Tpm2bNonce::new(&nc2).unwrap(),
            session_attributes: attrs,
            hmac: Tpm2bAuth::new(&cmd_hmac_2).unwrap(),
        }],
        &[],
    );
    let rsp2 = exec_session_cmd(&mut engine, &cmd2, false).unwrap();
    let (n_tpm_2, rsp_attrs_2, rsp_hmac_2) = &rsp2.auths[0];
    assert_eq!(engine.state().nv.persistent.lockout_auth(), &[]);
    let rp2 = rp_hash_sha256(TpmCc::Clear, &rsp2.params);
    assert_eq!(
        rsp_hmac_2.as_slice(),
        hmac_sha256(&[], &[&rp2, n_tpm_2, &nc2, &[rsp_attrs_2.bits()]]).as_slice()
    );
}

// ---------------------------------------------------------------------------
// 7. continueSession == 0 flushes on success and does NOT flush on error
// ---------------------------------------------------------------------------

#[test]
fn continue_session_zero_flushes_only_on_success() {
    let mut platform = PurePlatform;
    let mut state = State::default();
    let mut engine = init_engine(&mut platform, &mut state);

    let (sh, n_tpm_0) = start_session(&mut engine, Handle::RH_NULL, &[0xB1; 16], TpmSe::HMAC, None);

    // Command fails AFTER session verification (`Clear` when `disable_clear == true` -> DISABLED)
    // with continueSession == 0: session MUST NOT be flushed and nonceTPM MUST NOT rotate.
    engine.state_mut().nv.persistent.disable_clear = true;
    let fail_cmd = build_session_cmd(
        TpmCc::Clear,
        &[Handle::RH_LOCKOUT],
        &[TpmsAuthCommand {
            session_handle: sh,
            nonce: Tpm2bNonce::new(&[0xB2; 16]).unwrap(),
            session_attributes: TpmaSession(0), // continueSession = 0
            hmac: Tpm2bAuth::default(),
        }],
        &[],
    );
    assert_eq!(
        exec_session_cmd(&mut engine, &fail_cmd, false).err(),
        Some(TpmRc::DISABLED)
    );
    assert_eq!(
        engine
            .state()
            .sessions
            .get(sh)
            .unwrap()
            .nonce_tpm
            .as_slice(),
        n_tpm_0.as_slice()
    );

    // Now re-enable Clear and run with continueSession == 0 -> succeeds and FLUSHES session!
    engine.state_mut().nv.persistent.disable_clear = false;
    let ok_cmd = build_session_cmd(
        TpmCc::Clear,
        &[Handle::RH_LOCKOUT],
        &[TpmsAuthCommand {
            session_handle: sh,
            nonce: Tpm2bNonce::new(&[0xB3; 16]).unwrap(),
            session_attributes: TpmaSession(0), // continueSession = 0
            hmac: Tpm2bAuth::default(),
        }],
        &[],
    );
    let rsp = exec_session_cmd(&mut engine, &ok_cmd, false).unwrap();
    assert_eq!(rsp.auths[0].1, TpmaSession(0));
    assert!(engine.state().sessions.get(sh).is_none());

    // Reusing the flushed handle must now return REFERENCE_S0.
    assert_eq!(
        exec_session_cmd(&mut engine, &ok_cmd, false).err(),
        Some(TpmRc::REFERENCE_S0)
    );
}

// ---------------------------------------------------------------------------
// 8. Duplicate handle, Trial, Policy, Audit, Decrypt/Encrypt validation checks
// ---------------------------------------------------------------------------

#[test]
fn session_area_validation_errors() {
    let mut platform = PurePlatform;
    let mut state = State::default();
    let mut engine = init_engine(&mut platform, &mut state);

    let (hmac_no_sym, _) =
        start_session(&mut engine, Handle::RH_NULL, &[0xC1; 16], TpmSe::HMAC, None);
    let (hmac_sym, _) = start_session(
        &mut engine,
        Handle::RH_NULL,
        &[0xC2; 16],
        TpmSe::HMAC,
        Some(aes128_cfb_sym()),
    );
    let (policy_sh, _) = start_session(
        &mut engine,
        Handle::RH_NULL,
        &[0xC3; 16],
        TpmSe::Policy,
        None,
    );
    let (trial_sh, _) = start_session(
        &mut engine,
        Handle::RH_NULL,
        &[0xC4; 16],
        TpmSe::Trial,
        None,
    );

    // Duplicate session handle in same command -> HANDLE + S2.
    let dup_cmd = build_session_cmd(
        TpmCc::HierarchyChangeAuth,
        &[Handle::RH_OWNER],
        &[
            TpmsAuthCommand {
                session_handle: hmac_sym,
                nonce: Tpm2bNonce::new(&[0xD1; 16]).unwrap(),
                session_attributes: TpmaSession::CONTINUE_SESSION,
                hmac: Tpm2bAuth::default(),
            },
            TpmsAuthCommand {
                session_handle: hmac_sym,
                nonce: Tpm2bNonce::new(&[0xD2; 16]).unwrap(),
                session_attributes: TpmaSession::CONTINUE_SESSION | TpmaSession::DECRYPT,
                hmac: Tpm2bAuth::default(),
            },
        ],
        &make_2b(b"x"),
    );
    assert_eq!(
        exec_session_cmd(&mut engine, &dup_cmd, false).err(),
        Some(TpmRc::HANDLE.with(Position::session(2)))
    );

    // Trial session in session area -> ATTRIBUTES + S1.
    let trial_cmd = build_session_cmd(
        TpmCc::HierarchyChangeAuth,
        &[Handle::RH_OWNER],
        &[TpmsAuthCommand {
            session_handle: trial_sh,
            nonce: Tpm2bNonce::new(&[0xD3; 16]).unwrap(),
            session_attributes: TpmaSession::CONTINUE_SESSION,
            hmac: Tpm2bAuth::default(),
        }],
        &make_2b(b"x"),
    );
    assert_eq!(
        exec_session_cmd(&mut engine, &trial_cmd, false).err(),
        Some(TpmRc::ATTRIBUTES.with(Position::session(1)))
    );

    // Policy session in session area -> AUTH_TYPE (NOT REFERENCE_S0!).
    let policy_cmd = build_session_cmd(
        TpmCc::HierarchyChangeAuth,
        &[Handle::RH_OWNER],
        &[TpmsAuthCommand {
            session_handle: policy_sh,
            nonce: Tpm2bNonce::new(&[0xD4; 16]).unwrap(),
            session_attributes: TpmaSession::CONTINUE_SESSION,
            hmac: Tpm2bAuth::default(),
        }],
        &make_2b(b"x"),
    );
    assert_eq!(
        exec_session_cmd(&mut engine, &policy_cmd, false).err(),
        Some(TpmRc::AUTH_TYPE)
    );

    // Non-auth session without DECRYPT | ENCRYPT | AUDIT -> ATTRIBUTES + S1.
    let idle_non_auth = build_session_cmd(
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: hmac_sym,
            nonce: Tpm2bNonce::new(&[0xD5; 16]).unwrap(),
            session_attributes: TpmaSession::CONTINUE_SESSION,
            hmac: Tpm2bAuth::default(),
        }],
        &4u16.to_be_bytes(),
    );
    assert_eq!(
        exec_session_cmd(&mut engine, &idle_non_auth, false).err(),
        Some(TpmRc::ATTRIBUTES.with(Position::session(1)))
    );

    // DECRYPT on command that does not support decrypt (GetRandom) -> ATTRIBUTES + S1.
    let dec_unsupported = build_session_cmd(
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: hmac_sym,
            nonce: Tpm2bNonce::new(&[0xD6; 16]).unwrap(),
            session_attributes: TpmaSession::CONTINUE_SESSION | TpmaSession::DECRYPT,
            hmac: Tpm2bAuth::default(),
        }],
        &4u16.to_be_bytes(),
    );
    assert_eq!(
        exec_session_cmd(&mut engine, &dec_unsupported, false).err(),
        Some(TpmRc::ATTRIBUTES.with(Position::session(1)))
    );

    // ENCRYPT on command that does not support encrypt (StirRandom) -> ATTRIBUTES + S1.
    let enc_unsupported = build_session_cmd(
        TpmCc::StirRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: hmac_sym,
            nonce: Tpm2bNonce::new(&[0xD7; 16]).unwrap(),
            session_attributes: TpmaSession::CONTINUE_SESSION | TpmaSession::ENCRYPT,
            hmac: Tpm2bAuth::default(),
        }],
        &make_2b(b"hi"),
    );
    assert_eq!(
        exec_session_cmd(&mut engine, &enc_unsupported, false).err(),
        Some(TpmRc::ATTRIBUTES.with(Position::session(1)))
    );

    // ENCRYPT on session with symmetric == None -> SYMMETRIC + S1.
    let enc_no_sym = build_session_cmd(
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: hmac_no_sym,
            nonce: Tpm2bNonce::new(&[0xD8; 16]).unwrap(),
            session_attributes: TpmaSession::CONTINUE_SESSION | TpmaSession::ENCRYPT,
            hmac: Tpm2bAuth::default(),
        }],
        &4u16.to_be_bytes(),
    );
    assert_eq!(
        exec_session_cmd(&mut engine, &enc_no_sym, false).err(),
        Some(TpmRc::SYMMETRIC.with(Position::session(1)))
    );

    // AUDIT_EXCLUSIVE / AUDIT_RESET without AUDIT -> ATTRIBUTES + S1.
    for attr in [TpmaSession::AUDIT_EXCLUSIVE, TpmaSession::AUDIT_RESET] {
        let bad_audit = build_session_cmd(
            TpmCc::GetRandom,
            &[],
            &[TpmsAuthCommand {
                session_handle: hmac_sym,
                nonce: Tpm2bNonce::new(&[0xD9; 16]).unwrap(),
                session_attributes: TpmaSession::CONTINUE_SESSION | attr,
                hmac: Tpm2bAuth::default(),
            }],
            &4u16.to_be_bytes(),
        );
        assert_eq!(
            exec_session_cmd(&mut engine, &bad_audit, false).err(),
            Some(TpmRc::ATTRIBUTES.with(Position::session(1)))
        );
    }

    // AUDIT session execution promotes `hmac_sym` to an exclusive audit session.
    let audit_cmd = build_session_cmd(
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: hmac_sym,
            nonce: Tpm2bNonce::new(&[0xDA; 16]).unwrap(),
            session_attributes: TpmaSession::CONTINUE_SESSION | TpmaSession::AUDIT,
            hmac: Tpm2bAuth::default(),
        }],
        &4u16.to_be_bytes(),
    );
    let audit_rsp = exec_session_cmd(&mut engine, &audit_cmd, false).unwrap();
    assert_eq!(
        audit_rsp.auths[0].1,
        TpmaSession::CONTINUE_SESSION | TpmaSession::AUDIT | TpmaSession::AUDIT_EXCLUSIVE
    );

    // Truncated parameter under DECRYPT -> INSUFFICIENT + S1; oversized cipher_size -> SIZE + S1.
    let dec_short = build_session_cmd(
        TpmCc::StirRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: hmac_sym,
            nonce: Tpm2bNonce::new(&[0xDB; 16]).unwrap(),
            session_attributes: TpmaSession::CONTINUE_SESSION | TpmaSession::DECRYPT,
            hmac: Tpm2bAuth::default(),
        }],
        &[0x00],
    );
    assert_eq!(
        exec_session_cmd(&mut engine, &dec_short, false).err(),
        Some(TpmRc::INSUFFICIENT.with(Position::session(1)))
    );

    let dec_oversized = build_session_cmd(
        TpmCc::StirRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: hmac_sym,
            nonce: Tpm2bNonce::new(&[0xDC; 16]).unwrap(),
            session_attributes: TpmaSession::CONTINUE_SESSION | TpmaSession::DECRYPT,
            hmac: Tpm2bAuth::default(),
        }],
        &[0x00, 0x10, 0xAA, 0xBB], // claims 16 bytes, only 2 follow
    );
    assert_eq!(
        exec_session_cmd(&mut engine, &dec_oversized, false).err(),
        Some(TpmRc::SIZE.with(Position::session(1)))
    );
}

#[test]
fn start_auth_session_with_combined_decrypt_and_encrypt_session() {
    let mut platform = PurePlatform;
    let mut state = State::default();
    let mut engine = init_engine(&mut platform, &mut state);

    // Outer session carrying BOTH DECRYPT and ENCRYPT (AES-128-CFB).
    let (outer_sh, outer_n_tpm_0) = start_session(
        &mut engine,
        Handle::RH_NULL,
        &[0xE1; 16],
        TpmSe::HMAC,
        Some(aes128_cfb_sym()),
    );

    // Start an inner HMAC session while protecting StartAuthSession's
    // `nonceCaller` (DECRYPT) and `nonceTPM` (ENCRYPT) using `outer_sh`.
    let nc_outer = [0xE2; 16];
    let inner_nonce_caller = [0xF0u8; 16];
    let mut enc_inner_nonce = inner_nonce_caller.to_vec();
    crypt_2b_cfb(
        Direction::Encrypt,
        &[],
        &nc_outer,
        &outer_n_tpm_0,
        &mut enc_inner_nonce,
    );

    // Wire params for StartAuthSession:
    // P1: nonceCaller (2B, encrypted)
    // P2: encryptedSalt (empty 2B)
    // P3: sessionType (u8 = TPM_SE_HMAC = 0x00)
    // P4: symmetric (u16 = TPM_ALG_NULL = 0x0010)
    // P5: authHash (u16 = TPM_ALG_SHA256 = 0x000B)
    let mut params = make_2b(&enc_inner_nonce);
    params.extend_from_slice(&make_2b(&[]));
    params.push(0x00); // TPM_SE_HMAC
    params.extend_from_slice(&0x0010u16.to_be_bytes()); // TPM_ALG_NULL
    params.extend_from_slice(&0x000Bu16.to_be_bytes()); // TPM_ALG_SHA256

    let attrs = TpmaSession::CONTINUE_SESSION | TpmaSession::DECRYPT | TpmaSession::ENCRYPT;
    let cp_hash = cp_hash_sha256(
        TpmCc::StartAuthSession,
        &[
            &Handle::RH_NULL.0.to_be_bytes(),
            &Handle::RH_NULL.0.to_be_bytes(),
        ],
        &params,
    );
    let cmd_hmac = hmac_sha256(&[], &[&cp_hash, &nc_outer, &outer_n_tpm_0, &[attrs.bits()]]);
    let cmd = build_session_cmd(
        TpmCc::StartAuthSession,
        &[Handle::RH_NULL, Handle::RH_NULL],
        &[TpmsAuthCommand {
            session_handle: outer_sh,
            nonce: Tpm2bNonce::new(&nc_outer).unwrap(),
            session_attributes: attrs,
            hmac: Tpm2bAuth::new(&cmd_hmac).unwrap(),
        }],
        &params,
    );

    let rsp = exec_session_cmd(&mut engine, &cmd, true).unwrap();
    let inner_sh = rsp.handle.expect("StartAuthSession returns session handle");
    assert_ne!(inner_sh, outer_sh);

    let (outer_n_tpm_1, rsp_attrs, rsp_hmac) = &rsp.auths[0];
    let rp_hash = rp_hash_sha256(TpmCc::StartAuthSession, &rsp.params);
    assert_eq!(
        rsp_hmac.as_slice(),
        hmac_sha256(
            &[],
            &[&rp_hash, outer_n_tpm_1, &nc_outer, &[rsp_attrs.bits()]]
        )
        .as_slice()
    );

    // Decrypt returned inner `nonceTPM` and verify it matches the stored inner session!
    assert_eq!(u16::from_be_bytes([rsp.params[0], rsp.params[1]]), 16);
    let mut inner_nonce_tpm = rsp.params[2..18].to_vec();
    crypt_2b_cfb(
        Direction::Decrypt,
        &[],
        outer_n_tpm_1,
        &nc_outer,
        &mut inner_nonce_tpm,
    );
    assert_eq!(
        engine
            .state()
            .sessions
            .get(inner_sh)
            .unwrap()
            .nonce_tpm
            .as_slice(),
        inner_nonce_tpm.as_slice()
    );
}

#[test]
fn non_auth_policy_session_supports_encrypt_and_resets_policy_on_continue() {
    let mut platform = PurePlatform;
    let mut state = State::default();
    let mut engine = init_engine(&mut platform, &mut state);

    let (pol_sh, pol_n_tpm_0) = start_session(
        &mut engine,
        Handle::RH_NULL,
        &[0xD1; 16],
        TpmSe::Policy,
        Some(aes128_cfb_sym()),
    );

    // 1. Non-auth Policy session without DECRYPT|ENCRYPT|AUDIT -> ATTRIBUTES + S1 (not AUTH_TYPE).
    let no_attr_cmd = build_session_cmd(
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: pol_sh,
            nonce: Tpm2bNonce::new(&[0xD2; 16]).unwrap(),
            session_attributes: TpmaSession::CONTINUE_SESSION,
            hmac: Tpm2bAuth::default(),
        }],
        &8u16.to_be_bytes(),
    );
    assert_eq!(
        exec_session_cmd(&mut engine, &no_attr_cmd, false).err(),
        Some(TpmRc::ATTRIBUTES.with(Position::session(1)))
    );

    // Seed a non-zero policy digest so we can verify continueSession resets it (`SessionProcess.c:2117-2124`).
    {
        let sess = engine.state_mut().sessions.get_mut(pol_sh).unwrap();
        if let tpm2_engine::state::SessionKind::Policy(ref mut pol) = sess.kind {
            pol.digest.digest_mut().fill(0xAA);
        }
    }

    // 2. Non-auth Policy session with ENCRYPT | CONTINUE_SESSION encrypts GetRandom response and resets policy state.
    let nc = [0xD3; 16];
    let attrs = TpmaSession::CONTINUE_SESSION | TpmaSession::ENCRYPT;
    let params = 12u16.to_be_bytes();
    let cp_hash = cp_hash_sha256(TpmCc::GetRandom, &[], &params);
    let cmd_hmac = hmac_sha256(&[], &[&cp_hash, &nc, &pol_n_tpm_0, &[attrs.bits()]]);
    let cmd = build_session_cmd(
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: pol_sh,
            nonce: Tpm2bNonce::new(&nc).unwrap(),
            session_attributes: attrs,
            hmac: Tpm2bAuth::new(&cmd_hmac).unwrap(),
        }],
        &params,
    );
    let rsp = exec_session_cmd(&mut engine, &cmd, false).unwrap();
    let (pol_n_tpm_1, rsp_attrs, rsp_hmac) = &rsp.auths[0];
    assert_ne!(pol_n_tpm_1.as_slice(), pol_n_tpm_0.as_slice());
    let rp_hash = rp_hash_sha256(TpmCc::GetRandom, &rsp.params);
    assert_eq!(
        rsp_hmac.as_slice(),
        hmac_sha256(&[], &[&rp_hash, pol_n_tpm_1, &nc, &[rsp_attrs.bits()]]).as_slice()
    );
    assert_eq!(u16::from_be_bytes([rsp.params[0], rsp.params[1]]), 12);

    // Policy digest must have been zeroized/reset because nonceTPM rolled with CONTINUE_SESSION.
    let sess = engine.state().sessions.get(pol_sh).unwrap();
    let tpm2_engine::state::SessionKind::Policy(ref pol) = sess.kind else {
        panic!("expected Policy session");
    };
    assert!(pol.digest.digest().iter().all(|&b| b == 0));
}
