//! Backend-agnostic integration tests for TPM 2.0 audit session execution
//! (Part 1 §17.2, Part 2 §8.4, Part 3 §5.5 / §18.5, `SessionProcess.c:1324-1345,
//! 1852-2008, 2249-2295`).

mod common;

use common::TestRng;
use tpm2::commands::{
    ContextLoad, ContextSave, FlushContext, GetSessionAuditDigest, HierarchyChangeAuth, ReadClock,
    StartAuthSession, Startup,
};
use tpm2::crypto::backend::{
    Cmac, Ecc, Hash, HashState, Hmac, HmacState, Mldsa, Mlkem, Random, Rsa, Symmetric,
    SymmetricState,
};
use tpm2::crypto::{Block, Crypto, CryptoError, Direction, kdfa};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    AlgSym, Command, CommandHeader, Connection, EntityHandle, Handle, Locality, Marshal,
    ResponseHeader, Tpm2bAuth, Tpm2bEncryptedSecret, Tpm2bNonce, TpmCc, TpmSe, TpmSu, TpmaSession,
    TpmiAlgCipherMode, TpmiAlgHash, TpmiAlgSymMode, TpmiStCommandTag, TpmsAuthCommand,
    TpmsAuthResponse, TpmtSymDef, TpmtSymDefObject, TpmuAttest, Unmarshal,
};
use tpm2_client::protocol::unmarshal_response;
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::LoadedObject;
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{Session, State};
use tpm2_engine::{Engine, MAX_COMMAND_SIZE, MAX_RESPONSE_SIZE};

/// Compact pure-Rust FIPS 180-4 SHA-256.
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

struct MockCfb128 {
    key: [u8; 16],
}

impl MockCfb128 {
    fn encrypt_block(&self, input: &Block) -> Block {
        let mut h = PureSha256::new();
        h.update(&self.key).unwrap();
        h.update(input).unwrap();
        let mut digest = [0u8; 32];
        h.finalize(&mut digest).unwrap();
        digest[..16].try_into().unwrap()
    }
}

impl SymmetricState<16> for MockCfb128 {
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
    fn cfb(&self, dir: Direction, iv: &mut Block, data: &mut [u8]) -> Result<(), CryptoError> {
        for chunk in data.chunks_mut(16) {
            let ks = self.encrypt_block(iv);
            let mut next_iv = [0u8; 16];
            for (i, byte) in chunk.iter_mut().enumerate() {
                match dir {
                    Direction::Encrypt => {
                        *byte ^= ks[i];
                        next_iv[i] = *byte;
                    }
                    Direction::Decrypt => {
                        let ct = *byte;
                        next_iv[i] = ct;
                        *byte = ct ^ ks[i];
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

struct AuditCrypto;

impl Random for AuditCrypto {
    type Rng = TestRng;
    type Drbg = TestRng;
}
impl Hash for AuditCrypto {
    type Sha1 = !;
    type Sha256 = PureSha256;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Hmac for AuditCrypto {
    type Sha1 = !;
    type Sha256 = PureHmacSha256;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Cmac for AuditCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Symmetric for AuditCrypto {
    type Aes128 = MockCfb128;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Rsa for AuditCrypto {
    type Rsa1024 = !;
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}
impl Ecc for AuditCrypto {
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
impl Mldsa for AuditCrypto {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}
impl Mlkem for AuditCrypto {
    type Mlkem512 = !;
    type Mlkem768 = !;
    type Mlkem1024 = !;
}
impl Crypto for AuditCrypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a == b
    }
}

#[derive(Default)]
struct AuditPlatform;

impl Platform for AuditPlatform {
    type Crypto = AuditCrypto;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
    type SessionSlots = FixedSlots<Session, 4>;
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

fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = PureSha256::new();
    for p in parts {
        h.update(p).unwrap();
    }
    let mut out = [0u8; 32];
    h.finalize(&mut out).unwrap();
    out
}

fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = PureHmacSha256::init(key).unwrap();
    for p in parts {
        h.update(p).unwrap();
    }
    let mut out = [0u8; 32];
    h.finalize(&mut out).unwrap();
    out
}

fn extend_audit(old: &[u8; 32], cp_hash: &[u8; 32], rp_hash: &[u8; 32]) -> [u8; 32] {
    sha256_parts(&[old, cp_hash, rp_hash])
}

fn cp_hash_sha256(cc: TpmCc, handle_names: &[&[u8]], wire_params: &[u8]) -> [u8; 32] {
    let cc_bytes = cc.code().to_be_bytes();
    let mut h = PureSha256::new();
    h.update(&cc_bytes).unwrap();
    for name in handle_names {
        h.update(name).unwrap();
    }
    h.update(wire_params).unwrap();
    let mut out = [0u8; 32];
    h.finalize(&mut out).unwrap();
    out
}

fn rp_hash_sha256(cc: TpmCc, wire_params: &[u8]) -> [u8; 32] {
    sha256_parts(&[&0u32.to_be_bytes(), &cc.code().to_be_bytes(), wire_params])
}

/// Executes a raw TPM command with `TPM_ST_SESSIONS` and returns
type AuthRspTuple = (Vec<u8>, TpmaSession, Vec<u8>);
type SessionExecOut = (Option<Handle>, Vec<u8>, Vec<AuthRspTuple>);

/// `(response_handles, wire_response_params, auth_responses)`.
fn exec_sessions(
    engine: &mut Engine<'_, AuditPlatform>,
    cc: TpmCc,
    handles: &[Handle],
    auths: &[TpmsAuthCommand<'_>],
    wire_params: &[u8],
    has_rsp_handle: bool,
) -> Result<SessionExecOut, TpmRc> {
    let mut cmd = Vec::new();
    cmd.extend_from_slice(&[0u8; CommandHeader::MAX_SIZE]);
    for h in handles {
        cmd.extend_from_slice(&h.0.to_be_bytes());
    }
    let mut auth_area = Vec::new();
    for auth in auths {
        let mut buf = [0u8; TpmsAuthCommand::MAX_SIZE];
        let n = auth.marshal(&mut buf);
        auth_area.extend_from_slice(&buf[..n]);
    }
    cmd.extend_from_slice(&(auth_area.len() as u32).to_be_bytes());
    cmd.extend_from_slice(&auth_area);
    cmd.extend_from_slice(wire_params);

    let total = cmd.len() as u32;
    let mut hdr = [0u8; CommandHeader::MAX_SIZE];
    CommandHeader {
        tag: TpmiStCommandTag::Sessions,
        size: total,
        code: cc,
    }
    .marshal(&mut hdr);
    cmd[..CommandHeader::MAX_SIZE].copy_from_slice(&hdr);

    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp = engine.execute_command(Locality::ZERO, &cmd, &mut rsp_buf);
    let mut cursor = &rsp[..];
    let rhdr = ResponseHeader::unmarshal(&mut cursor).unwrap();
    rhdr.rc?;
    assert_eq!(rhdr.tag, TpmiStCommandTag::Sessions);

    let rsp_handle = if has_rsp_handle {
        Some(Handle::unmarshal(&mut cursor).unwrap())
    } else {
        None
    };
    let param_size = u32::unmarshal(&mut cursor).unwrap() as usize;
    let (wire_rsp_params, mut sess_cursor) = cursor.split_at(param_size);
    let mut rsp_auths = Vec::new();
    while !sess_cursor.is_empty() {
        let a = TpmsAuthResponse::unmarshal(&mut sess_cursor).unwrap();
        rsp_auths.push((
            a.nonce.as_slice().to_vec(),
            a.session_attributes,
            a.hmac.as_slice().to_vec(),
        ));
    }
    Ok((rsp_handle, wire_rsp_params.to_vec(), rsp_auths))
}

fn run_large<'a, C: Command<MaxBuffer = [u8; N]>, T: Connection, const N: usize>(
    cmd: &C,
    tpm: &mut T,
    resp_buffer: &'a mut [u8],
) -> Result<C::Response<'a>, ClientError<T::Error>> {
    let mut cmd_buffer = [0u8; MAX_COMMAND_SIZE];
    let mut remaining: &mut [u8] = &mut cmd_buffer;
    let (header_buf, rest) = remaining
        .split_first_chunk_mut::<{ CommandHeader::MAX_SIZE }>()
        .unwrap();
    remaining = rest;
    let mut bytes_written = CommandHeader::MAX_SIZE;
    for handle in cmd.handles().as_ref() {
        let (h_buf, rest) = remaining
            .split_first_chunk_mut::<{ Handle::MAX_SIZE }>()
            .unwrap();
        bytes_written += handle.handle().marshal(h_buf);
        remaining = rest;
    }
    let param_buf: &mut [u8; N] = remaining.first_chunk_mut().unwrap();
    bytes_written += cmd.marshal(param_buf);
    CommandHeader {
        tag: TpmiStCommandTag::NoSessions,
        size: bytes_written as u32,
        code: C::CMD_CODE,
    }
    .marshal(header_buf);
    let resp = tpm
        .transact(Locality::ZERO, &cmd_buffer[..bytes_written], resp_buffer)
        .map_err(ClientError::Connection)?;
    unmarshal_response(&(), resp)
}

fn start_session(
    engine: &mut Engine<'_, AuditPlatform>,
    bind: Handle,
    session_type: TpmSe,
    symmetric: Option<TpmtSymDef>,
    nonce_caller: &[u8],
) -> (Handle, Vec<u8>) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_command(
        &StartAuthSession {
            tpm_key: None,
            bind: EntityHandle::Handle(bind),
            nonce_caller: Tpm2bNonce::new(nonce_caller).unwrap(),
            encrypted_salt: Tpm2bEncryptedSecret::new(&[]).unwrap(),
            session_type,
            symmetric,
            auth_hash: TpmiAlgHash::Sha256,
        },
        engine,
        &mut rsp,
    )
    .unwrap();
    (out.session_handle, out.nonce_tpm.as_slice().to_vec())
}

fn get_audit_info(
    engine: &mut Engine<'_, AuditPlatform>,
    session_handle: Handle,
) -> (bool, [u8; 32]) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_command(
        &GetSessionAuditDigest {
            privacy_admin_handle: Handle::RH_ENDORSEMENT,
            sign_handle: None,
            session_handle,
            qualifying_data: tpm2::Tpm2bData::new(&[]).unwrap(),
            in_scheme: None,
        },
        engine,
        &mut rsp,
    )
    .unwrap();
    let TpmuAttest::SessionAudit(info) = out.audit_info.0.attested else {
        panic!("expected SessionAudit attestation");
    };
    (
        info.exclusive_session,
        info.session_digest.as_slice().try_into().unwrap(),
    )
}

#[test]
fn audit_promotion_digest_chaining_exclusivity_and_reset() {
    let mut platform = AuditPlatform;
    let mut state = State::<AuditPlatform>::default();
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

    // Start an unsalted, unbound HMAC session (`sessionKey == ""`) plus a
    // second session `s_tmp` created beforehand so we can test `FlushContext`
    // of an unrelated session without running an unaudited `StartAuthSession`.
    let (s1, _nonce1) = start_session(&mut engine, Handle::RH_NULL, TpmSe::HMAC, None, &[0x11; 16]);
    let (s_tmp, _) = start_session(&mut engine, Handle::RH_NULL, TpmSe::HMAC, None, &[0x12; 16]);

    // 1. First audit use (`GetRandom(8)`): promotes Hmac -> Audit, becomes exclusive.
    let p1 = 8u16.to_be_bytes();
    let (_, rsp1, auths1) = exec_sessions(
        &mut engine,
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: s1,
            nonce: Tpm2bNonce::new(&[0x21; 16]).unwrap(),
            session_attributes: TpmaSession::AUDIT | TpmaSession::CONTINUE_SESSION,
            hmac: Tpm2bAuth::default(),
        }],
        &p1,
        false,
    )
    .unwrap();
    assert_eq!(auths1.len(), 1);
    assert_eq!(
        auths1[0].1,
        TpmaSession::AUDIT | TpmaSession::AUDIT_EXCLUSIVE | TpmaSession::CONTINUE_SESSION
    );
    assert_eq!(engine.state().sessions.exclusive_audit(), Some(s1));

    let cp1 = cp_hash_sha256(TpmCc::GetRandom, &[], &p1);
    let rp1 = rp_hash_sha256(TpmCc::GetRandom, &rsp1);
    let expected_d1 = extend_audit(&[0u8; 32], &cp1, &rp1);

    // 2. FlushContext of an unrelated session and ContextSave -> ContextLoad
    //    of s1 must preserve s1's exclusivity.
    run_command(
        &FlushContext {
            flush_handle: s_tmp,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(engine.state().sessions.exclusive_audit(), Some(s1));

    let mut save_rsp = [0u8; MAX_RESPONSE_SIZE];
    let saved = run_command(&ContextSave { save_handle: s1 }, &mut engine, &mut save_rsp).unwrap();
    assert_eq!(engine.state().sessions.exclusive_audit(), Some(s1));
    let mut load_rsp = [0u8; MAX_RESPONSE_SIZE];
    let loaded = run_large(
        &ContextLoad {
            context: saved.context,
        },
        &mut engine,
        &mut load_rsp,
    )
    .unwrap();
    assert_eq!(loaded.loaded_handle, s1);
    assert_eq!(engine.state().sessions.exclusive_audit(), Some(s1));

    // 3. A failing command must NOT clear exclusivity or alter audit digest.
    let bad_err = exec_sessions(
        &mut engine,
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: s1,
            nonce: Tpm2bNonce::new(&[0x22; 16]).unwrap(),
            session_attributes: TpmaSession::AUDIT
                | TpmaSession::AUDIT_EXCLUSIVE
                | TpmaSession::CONTINUE_SESSION,
            hmac: Tpm2bAuth::default(),
        }],
        &[0x00], // truncated parameter -> INSUFFICIENT
        false,
    )
    .unwrap_err();
    assert_eq!(bad_err, TpmRc::INSUFFICIENT);
    assert_eq!(engine.state().sessions.exclusive_audit(), Some(s1));

    // 4. Second audited command (`ReadClock` with `AUDIT | AUDIT_EXCLUSIVE`):
    //    succeeds, chains digest, keeps exclusivity.
    let (_, rsp2, auths2) = exec_sessions(
        &mut engine,
        TpmCc::ReadClock,
        &[],
        &[TpmsAuthCommand {
            session_handle: s1,
            nonce: Tpm2bNonce::new(&[0x23; 16]).unwrap(),
            session_attributes: TpmaSession::AUDIT
                | TpmaSession::AUDIT_EXCLUSIVE
                | TpmaSession::CONTINUE_SESSION,
            hmac: Tpm2bAuth::default(),
        }],
        &[],
        false,
    )
    .unwrap();
    assert_eq!(
        auths2[0].1,
        TpmaSession::AUDIT | TpmaSession::AUDIT_EXCLUSIVE | TpmaSession::CONTINUE_SESSION
    );
    let cp2 = cp_hash_sha256(TpmCc::ReadClock, &[], &[]);
    let rp2 = rp_hash_sha256(TpmCc::ReadClock, &rsp2);
    let expected_d2 = extend_audit(&expected_d1, &cp2, &rp2);

    // 5. `GetSessionAuditDigest` reports `exclusive_session == true` and
    //    exact chained digest `expected_d2`, and because it ran unaudited it
    //    clears `exclusive_audit` afterward.
    let (was_excl, digest) = get_audit_info(&mut engine, s1);
    assert!(was_excl);
    assert_eq!(digest, expected_d2);
    assert_eq!(engine.state().sessions.exclusive_audit(), None);

    // 6. Now s1 is NOT exclusive: calling with `AUDIT | AUDIT_EXCLUSIVE`
    //    (without `AUDIT_RESET`) must fail with `TPM_RC_EXCLUSIVE`.
    let excl_err = exec_sessions(
        &mut engine,
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: s1,
            nonce: Tpm2bNonce::new(&[0x24; 16]).unwrap(),
            session_attributes: TpmaSession::AUDIT
                | TpmaSession::AUDIT_EXCLUSIVE
                | TpmaSession::CONTINUE_SESSION,
            hmac: Tpm2bAuth::default(),
        }],
        &p1,
        false,
    )
    .unwrap_err();
    assert_eq!(excl_err, TpmRc::EXCLUSIVE);

    // 7. Non-exclusive audit call (`AUDIT` without `AUDIT_EXCLUSIVE` or
    //    `AUDIT_RESET`) succeeds, clears `AUDIT_EXCLUSIVE` in response, and
    //    extends the digest.
    let (_, rsp3, auths3) = exec_sessions(
        &mut engine,
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: s1,
            nonce: Tpm2bNonce::new(&[0x25; 16]).unwrap(),
            session_attributes: TpmaSession::AUDIT | TpmaSession::CONTINUE_SESSION,
            hmac: Tpm2bAuth::default(),
        }],
        &p1,
        false,
    )
    .unwrap();
    assert_eq!(
        auths3[0].1,
        TpmaSession::AUDIT | TpmaSession::CONTINUE_SESSION
    );
    let cp3 = cp_hash_sha256(TpmCc::GetRandom, &[], &p1);
    let rp3 = rp_hash_sha256(TpmCc::GetRandom, &rsp3);
    let expected_d3 = extend_audit(&expected_d2, &cp3, &rp3);
    let (was_excl3, digest3) = get_audit_info(&mut engine, s1);
    assert!(!was_excl3);
    assert_eq!(digest3, expected_d3);

    // 8. `AUDIT | AUDIT_RESET | AUDIT_EXCLUSIVE` resets digest to zero before
    //    extending, re-establishes exclusivity, and clears `AUDIT_RESET` in
    //    the response attributes (Part 2 §8.4).
    let (_, rsp4, auths4) = exec_sessions(
        &mut engine,
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: s1,
            nonce: Tpm2bNonce::new(&[0x26; 16]).unwrap(),
            session_attributes: TpmaSession::AUDIT
                | TpmaSession::AUDIT_EXCLUSIVE
                | TpmaSession::AUDIT_RESET
                | TpmaSession::CONTINUE_SESSION,
            hmac: Tpm2bAuth::default(),
        }],
        &p1,
        false,
    )
    .unwrap();
    assert_eq!(
        auths4[0].1,
        TpmaSession::AUDIT | TpmaSession::AUDIT_EXCLUSIVE | TpmaSession::CONTINUE_SESSION
    );
    assert!(!auths4[0].1.contains(TpmaSession::AUDIT_RESET));
    let cp4 = cp_hash_sha256(TpmCc::GetRandom, &[], &p1);
    let rp4 = rp_hash_sha256(TpmCc::GetRandom, &rsp4);
    let expected_d4 = extend_audit(&[0u8; 32], &cp4, &rp4);

    // Unaudited `ReadClock` clears exclusivity (Spec Bug 8).
    run_command(&ReadClock, &mut engine, &mut rsp).unwrap();
    assert_eq!(engine.state().sessions.exclusive_audit(), None);
    let (was_excl4, digest4) = get_audit_info(&mut engine, s1);
    assert!(!was_excl4);
    assert_eq!(digest4, expected_d4);

    // 9. `continueSession == 0` on an audit session flushes it and clears
    //    `exclusive_audit` after setting `AUDIT_EXCLUSIVE` in the response.
    let (_, _, auths5) = exec_sessions(
        &mut engine,
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: s1,
            nonce: Tpm2bNonce::new(&[0x27; 16]).unwrap(),
            session_attributes: TpmaSession::AUDIT | TpmaSession::AUDIT_RESET,
            hmac: Tpm2bAuth::default(),
        }],
        &p1,
        false,
    )
    .unwrap();
    assert_eq!(
        auths5[0].1,
        TpmaSession::AUDIT | TpmaSession::AUDIT_EXCLUSIVE
    );
    assert!(engine.state().sessions.get(s1).is_none());
    assert_eq!(engine.state().sessions.exclusive_audit(), None);
}

#[test]
fn bound_session_promoted_to_audit_clears_bound_entity_and_verifies_response_hmac() {
    let mut platform = AuditPlatform;
    let mut state = State::<AuditPlatform>::default();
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

    // Set owner auth to "owner-pw1" so a session bound to `RH_OWNER` derives a
    // non-empty `sessionKey`.
    let pw1 = b"owner-pw1";
    let pw = PasswordSession::new(&[]).unwrap();
    run_command_with_sessions(
        &HierarchyChangeAuth {
            auth_handle: Handle::RH_OWNER,
            new_auth: Tpm2bAuth::new(pw1).unwrap(),
        },
        pw,
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    let nonce_init = [0x31u8; 16];
    let (sh, mut nonce_tpm) = start_session(
        &mut engine,
        Handle::RH_OWNER,
        TpmSe::HMAC,
        Some(TpmtSymDef::Obj(TpmtSymDefObject {
            alg: AlgSym::Aes128,
            mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
        })),
        &nonce_init,
    );
    let mut session_key = [0u8; 32];
    kdfa::<AuditCrypto>(
        TpmiAlgHash::Sha256,
        pw1,
        c"ATH",
        (&nonce_tpm, &nonce_init),
        &mut session_key,
    )
    .unwrap();

    // Command 1: Use bound session for `HierarchyChangeAuth(RH_OWNER -> "owner-pw2")`
    // with `AUDIT | AUDIT_RESET | CONTINUE_SESSION`.
    // Because the session is STILL bound on entry, `include_auth == false` for
    // both command HMAC and response HMAC (`SessionProcess.c:2062`), while
    // `InitAuditSession` clears `bound_entity = None` for future commands.
    let pw2 = b"owner-pw2";
    let mut param1 = Vec::new();
    let mut auth_buf = [0u8; Tpm2bAuth::MAX_SIZE];
    let n = Tpm2bAuth::new(pw2).unwrap().marshal(&mut auth_buf);
    param1.extend_from_slice(&auth_buf[..n]);

    let nc1 = [0x41u8; 16];
    let attrs1 = TpmaSession::AUDIT | TpmaSession::AUDIT_RESET | TpmaSession::CONTINUE_SESSION;
    let cp1 = cp_hash_sha256(
        TpmCc::HierarchyChangeAuth,
        &[&Handle::RH_OWNER.0.to_be_bytes()],
        &param1,
    );
    let mac1 = hmac_sha256_parts(&session_key, &[&cp1, &nc1, &nonce_tpm, &[attrs1.0]]);

    let (_, rsp1, auths1) = exec_sessions(
        &mut engine,
        TpmCc::HierarchyChangeAuth,
        &[Handle::RH_OWNER],
        &[TpmsAuthCommand {
            session_handle: sh,
            nonce: Tpm2bNonce::new(&nc1).unwrap(),
            session_attributes: attrs1,
            hmac: Tpm2bAuth::new(&mac1).unwrap(),
        }],
        &param1,
        false,
    )
    .unwrap();

    // Response attributes must have `AUDIT_EXCLUSIVE` set and `AUDIT_RESET` clear,
    // and the response HMAC must verify against those exact response attributes.
    let expected_rsp_attrs1 =
        TpmaSession::AUDIT | TpmaSession::AUDIT_EXCLUSIVE | TpmaSession::CONTINUE_SESSION;
    assert_eq!(auths1[0].1, expected_rsp_attrs1);
    nonce_tpm = auths1[0].0.clone();
    let rp1 = rp_hash_sha256(TpmCc::HierarchyChangeAuth, &rsp1);
    let expected_rmac1 = hmac_sha256_parts(
        &session_key,
        &[&rp1, &nonce_tpm, &nc1, &[expected_rsp_attrs1.0]],
    );
    assert_eq!(auths1[0].2, expected_rmac1);
    assert!(
        engine
            .state()
            .sessions
            .get(sh)
            .unwrap()
            .bound_entity
            .is_none()
    );

    // Command 2: Same session is now UNBOUND, so authorizing `RH_OWNER` MUST
    // include `pw2` (`sessionKey || pw2`). Omitting `pw2` must fail `BAD_AUTH + S1`.
    let nc2 = [0x42u8; 16];
    let attrs2 = TpmaSession::AUDIT | TpmaSession::AUDIT_EXCLUSIVE | TpmaSession::CONTINUE_SESSION;
    let bad_mac2 = hmac_sha256_parts(&session_key, &[&cp1, &nc2, &nonce_tpm, &[attrs2.0]]);
    let err = exec_sessions(
        &mut engine,
        TpmCc::HierarchyChangeAuth,
        &[Handle::RH_OWNER],
        &[TpmsAuthCommand {
            session_handle: sh,
            nonce: Tpm2bNonce::new(&nc2).unwrap(),
            session_attributes: attrs2,
            hmac: Tpm2bAuth::new(&bad_mac2).unwrap(),
        }],
        &param1,
        false,
    )
    .unwrap_err();
    assert_eq!(err, TpmRc::BAD_AUTH.with(Position::session(1)));

    // Including `pw2` succeeds and verifies response HMAC with `sessionKey || pw2`.
    let mut full_key = Vec::new();
    full_key.extend_from_slice(&session_key);
    full_key.extend_from_slice(pw2);
    let good_mac2 = hmac_sha256_parts(&full_key, &[&cp1, &nc2, &nonce_tpm, &[attrs2.0]]);
    let (_, rsp2, auths2) = exec_sessions(
        &mut engine,
        TpmCc::HierarchyChangeAuth,
        &[Handle::RH_OWNER],
        &[TpmsAuthCommand {
            session_handle: sh,
            nonce: Tpm2bNonce::new(&nc2).unwrap(),
            session_attributes: attrs2,
            hmac: Tpm2bAuth::new(&good_mac2).unwrap(),
        }],
        &param1,
        false,
    )
    .unwrap();
    nonce_tpm = auths2[0].0.clone();
    let rp2 = rp_hash_sha256(TpmCc::HierarchyChangeAuth, &rsp2);
    let expected_rmac2 = hmac_sha256_parts(&full_key, &[&rp2, &nonce_tpm, &nc2, &[attrs2.0]]);
    assert_eq!(auths2[0].2, expected_rmac2);

    // Command 3: Combined `AUDIT | ENCRYPT` on `GetRandom(8)` must hash the
    // ENCRYPTED wire response parameters into `audit_digest` (`SessionProcess.c:2215-2252`).
    let nc3 = [0x43u8; 16];
    let p3 = 8u16.to_be_bytes();
    let attrs3 = TpmaSession::AUDIT
        | TpmaSession::AUDIT_EXCLUSIVE
        | TpmaSession::ENCRYPT
        | TpmaSession::CONTINUE_SESSION;
    let cp3 = cp_hash_sha256(TpmCc::GetRandom, &[], &p3);
    let mac3 = hmac_sha256_parts(&session_key, &[&cp3, &nc3, &nonce_tpm, &[attrs3.0]]);
    let (_, wire_encrypted_rsp3, auths3) = exec_sessions(
        &mut engine,
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: sh,
            nonce: Tpm2bNonce::new(&nc3).unwrap(),
            session_attributes: attrs3,
            hmac: Tpm2bAuth::new(&mac3).unwrap(),
        }],
        &p3,
        false,
    )
    .unwrap();
    let rp3_encrypted = rp_hash_sha256(TpmCc::GetRandom, &wire_encrypted_rsp3);
    let d1 = extend_audit(&[0u8; 32], &cp1, &rp1);
    let d2 = extend_audit(&d1, &cp1, &rp2);
    let d3 = extend_audit(&d2, &cp3, &rp3_encrypted);

    // Verify response HMAC matches encrypted `rpHash` too.
    let expected_rmac3 = hmac_sha256_parts(
        &session_key,
        &[&rp3_encrypted, &auths3[0].0, &nc3, &[attrs3.0]],
    );
    assert_eq!(auths3[0].2, expected_rmac3);

    let (was_excl, digest) = get_audit_info(&mut engine, sh);
    assert!(was_excl);
    assert_eq!(digest, d3);
}

#[test]
fn competing_audit_sessions_and_invalid_audit_attributes() {
    let mut platform = AuditPlatform;
    let mut state = State::<AuditPlatform>::default();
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

    let (s1, _) = start_session(&mut engine, Handle::RH_NULL, TpmSe::HMAC, None, &[0x51; 16]);
    let (s2, _) = start_session(&mut engine, Handle::RH_NULL, TpmSe::HMAC, None, &[0x52; 16]);
    let (pol, _) = start_session(
        &mut engine,
        Handle::RH_NULL,
        TpmSe::Policy,
        None,
        &[0x53; 16],
    );
    let p = 4u16.to_be_bytes();

    // Policy session cannot be used for audit -> `ATTRIBUTES + S1`.
    let err = exec_sessions(
        &mut engine,
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: pol,
            nonce: Tpm2bNonce::new(&[0x61; 16]).unwrap(),
            session_attributes: TpmaSession::AUDIT | TpmaSession::CONTINUE_SESSION,
            hmac: Tpm2bAuth::default(),
        }],
        &p,
        false,
    )
    .unwrap_err();
    assert_eq!(err, TpmRc::ATTRIBUTES.with(Position::session(1)));

    // Two audit sessions in one command -> `ATTRIBUTES + S2`.
    let err = exec_sessions(
        &mut engine,
        TpmCc::GetRandom,
        &[],
        &[
            TpmsAuthCommand {
                session_handle: s1,
                nonce: Tpm2bNonce::new(&[0x62; 16]).unwrap(),
                session_attributes: TpmaSession::AUDIT | TpmaSession::CONTINUE_SESSION,
                hmac: Tpm2bAuth::default(),
            },
            TpmsAuthCommand {
                session_handle: s2,
                nonce: Tpm2bNonce::new(&[0x63; 16]).unwrap(),
                session_attributes: TpmaSession::AUDIT | TpmaSession::CONTINUE_SESSION,
                hmac: Tpm2bAuth::default(),
            },
        ],
        &p,
        false,
    )
    .unwrap_err();
    assert_eq!(err, TpmRc::ATTRIBUTES.with(Position::session(2)));

    // Promote s2 first, then promote s1 (s1 becomes exclusive, replacing s2).
    exec_sessions(
        &mut engine,
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: s2,
            nonce: Tpm2bNonce::new(&[0x64; 16]).unwrap(),
            session_attributes: TpmaSession::AUDIT | TpmaSession::CONTINUE_SESSION,
            hmac: Tpm2bAuth::default(),
        }],
        &p,
        false,
    )
    .unwrap();
    assert_eq!(engine.state().sessions.exclusive_audit(), Some(s2));

    exec_sessions(
        &mut engine,
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: s1,
            nonce: Tpm2bNonce::new(&[0x65; 16]).unwrap(),
            session_attributes: TpmaSession::AUDIT | TpmaSession::CONTINUE_SESSION,
            hmac: Tpm2bAuth::default(),
        }],
        &p,
        false,
    )
    .unwrap();
    assert_eq!(engine.state().sessions.exclusive_audit(), Some(s1));

    // Running already-promoted s2 (without `AUDIT_RESET`) clears s1's exclusivity
    // and reports `AUDIT_EXCLUSIVE == 0` in s2's response (`SessionProcess.c:1984-1995`).
    let (_, _, auths) = exec_sessions(
        &mut engine,
        TpmCc::GetRandom,
        &[],
        &[TpmsAuthCommand {
            session_handle: s2,
            nonce: Tpm2bNonce::new(&[0x66; 16]).unwrap(),
            session_attributes: TpmaSession::AUDIT | TpmaSession::CONTINUE_SESSION,
            hmac: Tpm2bAuth::default(),
        }],
        &p,
        false,
    )
    .unwrap();
    assert_eq!(
        auths[0].1,
        TpmaSession::AUDIT | TpmaSession::CONTINUE_SESSION
    );
    assert_eq!(engine.state().sessions.exclusive_audit(), None);
}
