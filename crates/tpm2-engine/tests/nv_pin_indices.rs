//! Backend-agnostic integration tests for `TPM_NT_PIN_FAIL` and `TPM_NT_PIN_PASS`
//! NV index validation, authorization checks, and counter state machine.

mod common;

use core::cell::Cell;

use common::TestRng;
use tpm2::commands::{
    NVDefineSpace, NVRead, NVReadLock, NVReadPublic, NVWrite, NVWriteLock, PolicyGetDigest,
    PolicyNV, PolicySecret, Shutdown, StartAuthSession, Startup,
};
use tpm2::crypto::backend::{
    Cmac, Ecc, Hash, HashState, Hmac, HmacState, Mldsa, Mlkem, Random, Rsa, Symmetric,
};
use tpm2::crypto::{Crypto, CryptoError};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    EntityHandle, Handle, NvHandle, Ticket, Tpm2b, Tpm2bAuth, Tpm2bDigest, Tpm2bEncryptedSecret,
    Tpm2bMaxNvBuffer, Tpm2bNonce, Tpm2bOperand, TpmEo, TpmNt, TpmSe, TpmSu, TpmaNv, TpmiAlgHash,
    TpmsNvPublic, TpmtHa,
};
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::nv::{IndexState, StorageError};
use tpm2_engine::object::LoadedObject;
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{PersistentData, Session, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};

/// Minimal pure-Rust SHA-256 implementation (FIPS 180-4) for backend-agnostic tests.
struct PureSha256 {
    state: [u32; 8],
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

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (word, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*chunk);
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

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
}

impl HashState<32> for PureSha256 {
    fn init() -> Result<Self, CryptoError> {
        Ok(Self {
            state: Self::IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        })
    }

    fn update(&mut self, mut data: &[u8]) -> Result<(), CryptoError> {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                Self::compress(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            Self::compress(&mut self.state, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
        Ok(())
    }

    fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            Self::compress(&mut self.state, &self.buf);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&self.total_bits.to_be_bytes());
        Self::compress(&mut self.state, &self.buf);
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        Ok(())
    }
}

/// Minimal pure-Rust HMAC-SHA-256 implementation (RFC 2104) over [`PureSha256`].
struct PureHmacSha256 {
    inner: PureSha256,
    opad: [u8; 64],
}

impl HmacState<32> for PureHmacSha256 {
    fn init(key: &[u8]) -> Result<Self, CryptoError> {
        let mut key_block = [0u8; 64];
        if key.len() > 64 {
            let mut h = PureSha256::init()?;
            h.update(key)?;
            let mut digest = [0u8; 32];
            h.finalize(&mut digest)?;
            key_block[..32].copy_from_slice(&digest);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0u8; 64];
        let mut opad = [0u8; 64];
        for i in 0..64 {
            ipad[i] = key_block[i] ^ 0x36;
            opad[i] = key_block[i] ^ 0x5c;
        }
        let mut inner = PureSha256::init()?;
        inner.update(&ipad)?;
        Ok(Self { inner, opad })
    }

    fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        self.inner.update(data)
    }

    fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        let mut inner_digest = [0u8; 32];
        self.inner.finalize(&mut inner_digest)?;
        let mut outer = PureSha256::init()?;
        outer.update(&self.opad)?;
        outer.update(&inner_digest)?;
        outer.finalize(out)
    }
}

struct PureSha256Crypto;

impl Random for PureSha256Crypto {
    type Rng = TestRng;
    type Drbg = TestRng;
}

impl Hash for PureSha256Crypto {
    type Sha1 = !;
    type Sha256 = PureSha256;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}

impl Hmac for PureSha256Crypto {
    type Sha1 = !;
    type Sha256 = PureHmacSha256;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}

impl Cmac for PureSha256Crypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}

impl Symmetric for PureSha256Crypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}

impl Rsa for PureSha256Crypto {
    type Rsa1024 = !;
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}

impl Ecc for PureSha256Crypto {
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

impl Mldsa for PureSha256Crypto {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}

impl Mlkem for PureSha256Crypto {
    type Mlkem512 = !;
    type Mlkem768 = !;
    type Mlkem1024 = !;
}

impl Crypto for PureSha256Crypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a == b
    }
}

#[derive(Default)]
struct FaultableIndexData {
    inner: RamStorageMock<{ NV_MEMORY_SIZE as usize }>,
    read_err: Option<StorageError>,
    write_err: Option<StorageError>,
}

impl IndexState for FaultableIndexData {
    fn nv_capacity(&self) -> usize {
        self.inner.nv_capacity()
    }
    fn read_reserved(&self, offset: usize, buf: &mut [u8]) -> Result<(), StorageError> {
        self.inner.read_reserved(offset, buf)
    }
    fn write_reserved(&mut self, offset: usize, data: &[u8]) -> Result<(), StorageError> {
        self.inner.write_reserved(offset, data)
    }
    fn items(
        &self,
    ) -> Result<
        [tpm2_engine::nv::types::ItemMetadata; tpm2_engine::nv::manager::MAX_ITEMS],
        StorageError,
    > {
        self.inner.items()
    }
    fn define_space(
        &mut self,
        handle: tpm2_engine::nv::types::Handle,
        size: u16,
        attributes: u32,
    ) -> Result<(), StorageError> {
        self.inner.define_space(handle, size, attributes)
    }
    fn undefine_space(
        &mut self,
        handle: tpm2_engine::nv::types::Handle,
    ) -> Result<(), StorageError> {
        self.inner.undefine_space(handle)
    }
    fn resize_item(
        &mut self,
        handle: tpm2_engine::nv::types::Handle,
        new_size: u16,
    ) -> Result<(), StorageError> {
        self.inner.resize_item(handle, new_size)
    }
    fn write_item(
        &mut self,
        handle: tpm2_engine::nv::types::Handle,
        offset: u16,
        data: &[u8],
    ) -> Result<(), StorageError> {
        if offset > 0
            && let Some(err) = self.write_err
        {
            return Err(err);
        }
        self.inner.write_item(handle, offset, data)
    }
    fn read_item(
        &self,
        handle: tpm2_engine::nv::types::Handle,
        offset: u16,
        buf: &mut [u8],
    ) -> Result<(), StorageError> {
        if offset > 0
            && let Some(err) = self.read_err
        {
            return Err(err);
        }
        self.inner.read_item(handle, offset, buf)
    }
    fn get_metadata(
        &self,
        handle: tpm2_engine::nv::types::Handle,
    ) -> Result<tpm2_engine::nv::types::ItemMetadata, StorageError> {
        self.inner.get_metadata(handle)
    }
}

#[derive(Default)]
struct PinTestPlatform {
    store_nv_calls: Cell<usize>,
}

impl Platform for PinTestPlatform {
    type Crypto = PureSha256Crypto;
    type IndexData = FaultableIndexData;
    type PcrState = ();
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 2>;
    type SessionSlots = FixedSlots<Session, 4>;

    fn reseed(&mut self, _rng: &mut TestRng) -> Result<(), CryptoError> {
        Ok(())
    }

    fn time_ms(&self) -> u64 {
        1_000
    }

    fn store_nv(&mut self, _nv: &tpm2_engine::state::Nv<Self>) -> Result<(), StorageError> {
        self.store_nv_calls.set(self.store_nv_calls.get() + 1);
        Ok(())
    }

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
    }
}

fn new_started_state() -> State<PinTestPlatform> {
    let mut state = State::<PinTestPlatform>::default();
    let mut rng = TestRng::default();
    state.nv.persistent = PersistentData::provision(&mut rng).unwrap();
    state
}

fn startup(engine: &mut Engine<'_, PinTestPlatform>, su: TpmSu) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Startup { startup_type: su }, engine, &mut rsp).unwrap();
}

fn nv_handle(handle: Handle) -> NvHandle<'static> {
    static ZERO: [u8; 32] = [0u8; 32];
    NvHandle {
        handle,
        digest: TpmtHa::Sha256(&ZERO),
    }
}

fn encode_pin_params(pin_count: u32, pin_limit: u32) -> [u8; 8] {
    ((u64::from(pin_count) << 32) | u64::from(pin_limit)).to_be_bytes()
}

fn decode_pin_params(bytes: &[u8]) -> (u32, u32) {
    let raw = u64::from_be_bytes(bytes.try_into().unwrap());
    ((raw >> 32) as u32, raw as u32)
}

fn define_pin_index(
    engine: &mut Engine<'_, PinTestPlatform>,
    idx: Handle,
    nt: TpmNt,
    attrs: TpmaNv,
    auth: &[u8],
    data_size: u16,
) -> Result<(), ClientError<tpm2_engine::ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let mut full_attrs = attrs;
    full_attrs.set_type(nt);
    run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::new(auth).unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: idx,
                name_alg: TpmiAlgHash::Sha256,
                attributes: full_attrs,
                auth_policy: Tpm2bDigest::default(),
                data_size,
            }),
        },
        PasswordSession::default(),
        engine,
        &mut rsp,
    )
}

fn write_pin_as_owner(
    engine: &mut Engine<'_, PinTestPlatform>,
    idx: Handle,
    pin_count: u32,
    pin_limit: u32,
) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let data = encode_pin_params(pin_count, pin_limit);
    run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            data: Tpm2bMaxNvBuffer::new(&data).unwrap(),
            offset: 0,
        },
        PasswordSession::default(),
        engine,
        &mut rsp,
    )
    .unwrap();
}

fn read_pin_as_owner(engine: &mut Engine<'_, PinTestPlatform>, idx: Handle) -> (u32, u32) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_command_with_sessions(
        &NVRead {
            auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            size: 8,
            offset: 0,
        },
        PasswordSession::default(),
        engine,
        &mut rsp,
    )
    .unwrap();
    decode_pin_params(out.data.as_slice())
}

fn start_policy_session(engine: &mut Engine<'_, PinTestPlatform>) -> Handle {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_command(
        &StartAuthSession {
            tpm_key: None,
            bind: EntityHandle::Handle(Handle::RH_NULL),
            nonce_caller: Tpm2bNonce::new(&[0x42u8; 16]).unwrap(),
            encrypted_salt: Tpm2bEncryptedSecret::default(),
            session_type: TpmSe::Policy,
            symmetric: None,
            auth_hash: TpmiAlgHash::Sha256,
        },
        engine,
        &mut rsp,
    )
    .unwrap();
    out.session_handle
}

fn run_policy_secret(
    engine: &mut Engine<'_, PinTestPlatform>,
    auth_handle: Handle,
    policy_session: Handle,
    password: &[u8],
    expiration: i32,
) -> Result<(Vec<u8>, Handle, Vec<u8>), ClientError<tpm2_engine::ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_command_with_sessions(
        &PolicySecret {
            auth_handle: EntityHandle::Handle(auth_handle),
            policy_session,
            nonce_tpm: Tpm2bNonce::default(),
            cp_hash_a: Tpm2bDigest::default(),
            policy_ref: Tpm2bNonce::default(),
            expiration,
        },
        PasswordSession::new(password).unwrap(),
        engine,
        &mut rsp,
    )?;
    Ok((
        out.timeout.as_slice().to_vec(),
        out.policy_ticket.hierarchy(),
        out.policy_ticket.digest().as_slice().to_vec(),
    ))
}

#[test]
fn nv_define_space_pin_validation_rules() {
    let mut platform = PinTestPlatform::default();
    let mut state = new_started_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    // Valid PinFail (requires NO_DA, size == 8, CLEAR_STCLEAR allowed).
    define_pin_index(
        &mut engine,
        Handle(0x0100_0001),
        TpmNt::PinFail,
        TpmaNv::NO_DA | TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::CLEAR_STCLEAR,
        b"pin-fail",
        8,
    )
    .unwrap();

    // Valid PinPass (NO_DA optional, size == 8, CLEAR_STCLEAR allowed).
    define_pin_index(
        &mut engine,
        Handle(0x0100_0002),
        TpmNt::PinPass,
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::CLEAR_STCLEAR,
        b"pin-pass",
        8,
    )
    .unwrap();
    define_pin_index(
        &mut engine,
        Handle(0x0100_0003),
        TpmNt::PinPass,
        TpmaNv::NO_DA | TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        b"pin-pass-noda",
        8,
    )
    .unwrap();

    // Wrong data_size (!= 8) -> SIZE + P2.
    for (nt, base_attrs, bad_size, idx) in [
        (
            TpmNt::PinFail,
            TpmaNv::NO_DA | TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
            0,
            Handle(0x0100_0010),
        ),
        (
            TpmNt::PinFail,
            TpmaNv::NO_DA | TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
            4,
            Handle(0x0100_0011),
        ),
        (
            TpmNt::PinPass,
            TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
            16,
            Handle(0x0100_0012),
        ),
    ] {
        assert_eq!(
            define_pin_index(&mut engine, idx, nt, base_attrs, b"pw", bad_size),
            Err(ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(2)))),
            "expected SIZE + P2 for {nt:?} size={bad_size}"
        );
    }

    // PinFail without NO_DA -> ATTRIBUTES + P2.
    assert_eq!(
        define_pin_index(
            &mut engine,
            Handle(0x0100_0020),
            TpmNt::PinFail,
            TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
            b"pw",
            8,
        ),
        Err(ClientError::Tpm(
            TpmRc::ATTRIBUTES.with(Position::parameter(2))
        ))
    );

    // AUTHWRITE, GLOBALLOCK, and WRITEDEFINE are forbidden on both PinFail and PinPass.
    for (nt, base) in [
        (
            TpmNt::PinFail,
            TpmaNv::NO_DA | TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        ),
        (TpmNt::PinPass, TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD),
    ] {
        for forbidden in [TpmaNv::AUTHWRITE, TpmaNv::GLOBALLOCK, TpmaNv::WRITEDEFINE] {
            assert_eq!(
                define_pin_index(
                    &mut engine,
                    Handle(0x0100_0021),
                    nt,
                    base | forbidden,
                    b"pw",
                    8,
                ),
                Err(ClientError::Tpm(
                    TpmRc::ATTRIBUTES.with(Position::parameter(2))
                )),
                "expected ATTRIBUTES + P2 for {nt:?} with {forbidden:?}"
            );
        }
    }
}

#[test]
fn unwritten_pin_index_returns_auth_unavailable() {
    let mut platform = PinTestPlatform::default();
    let mut state = new_started_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    let policy_session = start_policy_session(&mut engine);

    for (idx, nt, attrs) in [
        (
            Handle(0x0100_0030),
            TpmNt::PinFail,
            TpmaNv::NO_DA | TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::AUTHREAD,
        ),
        (
            Handle(0x0100_0031),
            TpmNt::PinPass,
            TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::AUTHREAD,
        ),
    ] {
        define_pin_index(&mut engine, idx, nt, attrs, b"secret", 8).unwrap();

        for pw in [b"secret".as_slice(), b"wrong".as_slice()] {
            assert_eq!(
                run_policy_secret(&mut engine, idx, policy_session, pw, 0),
                Err(ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE))
            );
            assert_eq!(
                run_command_with_sessions(
                    &NVRead {
                        auth_handle: EntityHandle::Handle(idx),
                        nv_index: nv_handle(idx),
                        size: 8,
                        offset: 0,
                    },
                    PasswordSession::new(pw).unwrap(),
                    &mut engine,
                    &mut rsp,
                ),
                Err(ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE))
            );
            assert_eq!(
                run_command_with_sessions(
                    &PolicyNV {
                        auth_handle: EntityHandle::Handle(idx),
                        nv_index: nv_handle(idx),
                        policy_session,
                        operand_b: Tpm2bOperand::new(&[0u8; 8]).unwrap(),
                        offset: 0,
                        operation: TpmEo::Eq,
                    },
                    PasswordSession::new(pw).unwrap(),
                    &mut engine,
                    &mut rsp,
                ),
                Err(ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE))
            );
        }
    }
}

#[test]
fn pin_fail_counter_state_machine_and_owner_reset() {
    let mut platform = PinTestPlatform::default();
    let mut state = new_started_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    let idx = Handle(0x0100_0040);
    // Note: AUTHREAD is intentionally NOT set; PIN authValue must still be available.
    define_pin_index(
        &mut engine,
        idx,
        TpmNt::PinFail,
        TpmaNv::NO_DA | TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::WRITE_STCLEAR,
        b"good-pin",
        8,
    )
    .unwrap();
    write_pin_as_owner(&mut engine, idx, 0, 2);
    assert_eq!(read_pin_as_owner(&mut engine, idx), (0, 2));

    let policy_session = start_policy_session(&mut engine);

    // Self-authorized NV_Write is always AUTH_UNAVAILABLE on PIN indices.
    assert_eq!(
        run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::Handle(idx),
                nv_index: nv_handle(idx),
                data: Tpm2bMaxNvBuffer::new(&encode_pin_params(0, 99)).unwrap(),
                offset: 0,
            },
            PasswordSession::new(b"good-pin").unwrap(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE))
    );
    assert_eq!(read_pin_as_owner(&mut engine, idx), (0, 2));

    // 1. Wrong password -> BAD_AUTH + S1, pinCount increments to 1 and is persisted via store_nv.
    let stores_before = engine.platform().store_nv_calls.get();
    assert_eq!(
        run_policy_secret(&mut engine, idx, policy_session, b"bad-pin", 0),
        Err(ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1))))
    );
    assert!(engine.platform().store_nv_calls.get() > stores_before);
    assert_eq!(read_pin_as_owner(&mut engine, idx), (1, 2));

    // 2. Right password -> PolicySecret succeeds, resets pinCount back to 0, and issues a ticket
    //    when expiration < 0.
    let (timeout, tk_hierarchy, tk_digest) =
        run_policy_secret(&mut engine, idx, policy_session, b"good-pin", -10).unwrap();
    assert_eq!(timeout.len(), 8);
    assert_eq!(tk_hierarchy, Handle::RH_OWNER);
    assert_eq!(tk_digest.len(), 32);
    assert_eq!(read_pin_as_owner(&mut engine, idx), (0, 2));

    // Verify policy digest was actually extended.
    let digest_rsp =
        run_command(&PolicyGetDigest { policy_session }, &mut engine, &mut rsp).unwrap();
    assert_ne!(digest_rsp.policy_digest.as_slice(), &[0u8; 32]);

    // 3. Two consecutive wrong passwords bring pinCount to 2 == pinLimit.
    assert_eq!(
        run_policy_secret(&mut engine, idx, policy_session, b"wrong1", 0),
        Err(ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1))))
    );
    assert_eq!(read_pin_as_owner(&mut engine, idx), (1, 2));

    assert_eq!(
        run_policy_secret(&mut engine, idx, policy_session, b"wrong2", 0),
        Err(ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1))))
    );
    assert_eq!(read_pin_as_owner(&mut engine, idx), (2, 2));

    // 4. Third attempt (even with the RIGHT password!) returns AUTH_UNAVAILABLE.
    assert_eq!(
        run_policy_secret(&mut engine, idx, policy_session, b"good-pin", 0),
        Err(ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE))
    );
    assert_eq!(
        run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::Handle(idx),
                nv_index: nv_handle(idx),
                size: 8,
                offset: 0,
            },
            PasswordSession::new(b"good-pin").unwrap(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE))
    );
    assert_eq!(read_pin_as_owner(&mut engine, idx), (2, 2));

    // 5. Owner NV_Write resets (0, 2) and re-enables auth (both PolicySecret and self NV_Read).
    write_pin_as_owner(&mut engine, idx, 0, 2);
    assert_eq!(read_pin_as_owner(&mut engine, idx), (0, 2));
    run_policy_secret(&mut engine, idx, policy_session, b"good-pin", 0).unwrap();

    // Wrong self-authorized NV_Read increments pinCount to 1; right self-authorized NV_Read
    // resets pinCount back to 0 before returning the NV data.
    assert_eq!(
        run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::Handle(idx),
                nv_index: nv_handle(idx),
                size: 8,
                offset: 0,
            },
            PasswordSession::new(b"wrong3").unwrap(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1))))
    );
    assert_eq!(read_pin_as_owner(&mut engine, idx), (1, 2));

    let read_out = run_command_with_sessions(
        &NVRead {
            auth_handle: EntityHandle::Handle(idx),
            nv_index: nv_handle(idx),
            size: 8,
            offset: 0,
        },
        PasswordSession::new(b"good-pin").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(decode_pin_params(read_out.data.as_slice()), (0, 2));

    // NV_WriteLock with WRITE_STCLEAR works for owner and blocks further owner writes.
    run_command_with_sessions(
        &NVWriteLock {
            auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(
        run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_handle(idx),
                data: Tpm2bMaxNvBuffer::new(&encode_pin_params(0, 5)).unwrap(),
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::NV_LOCKED))
    );
}

#[test]
fn pin_pass_counter_state_machine_and_da_error_codes() {
    let mut platform = PinTestPlatform::default();
    let mut state = new_started_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    let idx_da = Handle(0x0100_0050);
    let idx_noda = Handle(0x0100_0051);
    define_pin_index(
        &mut engine,
        idx_da,
        TpmNt::PinPass,
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::READ_STCLEAR,
        b"pass-da",
        8,
    )
    .unwrap();
    define_pin_index(
        &mut engine,
        idx_noda,
        TpmNt::PinPass,
        TpmaNv::NO_DA | TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        b"pass-noda",
        8,
    )
    .unwrap();

    write_pin_as_owner(&mut engine, idx_da, 0, 2);
    write_pin_as_owner(&mut engine, idx_noda, 0, 2);

    let policy_session = start_policy_session(&mut engine);

    // Wrong password leaves pinCount == 0: AUTH_FAIL + S1 when NO_DA clear, BAD_AUTH + S1 when NO_DA set.
    assert_eq!(
        run_policy_secret(&mut engine, idx_da, policy_session, b"wrong", 0),
        Err(ClientError::Tpm(
            TpmRc::AUTH_FAIL.with(Position::session(1))
        ))
    );
    assert_eq!(read_pin_as_owner(&mut engine, idx_da), (0, 2));

    assert_eq!(
        run_policy_secret(&mut engine, idx_noda, policy_session, b"wrong", 0),
        Err(ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1))))
    );
    assert_eq!(read_pin_as_owner(&mut engine, idx_noda), (0, 2));

    // Two valid PolicySecret calls increment pinCount to 1 then 2; PinPass suppresses tickets.
    let (timeout, tk_hierarchy, tk_digest) =
        run_policy_secret(&mut engine, idx_da, policy_session, b"pass-da", -10).unwrap();
    assert!(timeout.is_empty());
    assert_eq!(tk_hierarchy, Handle::RH_NULL);
    assert!(tk_digest.is_empty());
    assert_eq!(read_pin_as_owner(&mut engine, idx_da), (1, 2));

    // Read-locking the PIN index still permits PolicySecret (which does not check READLOCKED).
    run_command_with_sessions(
        &NVReadLock {
            auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx_da),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    run_policy_secret(&mut engine, idx_da, policy_session, b"pass-da", 0).unwrap();

    // Third valid PolicySecret call hits pinCount == pinLimit -> AUTH_UNAVAILABLE.
    assert_eq!(
        run_policy_secret(&mut engine, idx_da, policy_session, b"pass-da", 0),
        Err(ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE))
    );

    // Self-authorized NV_Read on PinPass increments pinCount before reading data.
    let read_out = run_command_with_sessions(
        &NVRead {
            auth_handle: EntityHandle::Handle(idx_noda),
            nv_index: nv_handle(idx_noda),
            size: 8,
            offset: 0,
        },
        PasswordSession::new(b"pass-noda").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(decode_pin_params(read_out.data.as_slice()), (1, 2));
}

#[test]
fn start_auth_session_rejects_binding_to_pin_indices() {
    let mut platform = PinTestPlatform::default();
    let mut state = new_started_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    let pin_fail = Handle(0x0100_0060);
    let pin_pass = Handle(0x0100_0061);
    define_pin_index(
        &mut engine,
        pin_fail,
        TpmNt::PinFail,
        TpmaNv::NO_DA | TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        b"pf",
        8,
    )
    .unwrap();
    define_pin_index(
        &mut engine,
        pin_pass,
        TpmNt::PinPass,
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        b"pp",
        8,
    )
    .unwrap();

    // Rejected both before and after writing the PIN indices.
    for round in 0..2 {
        if round == 1 {
            write_pin_as_owner(&mut engine, pin_fail, 0, 3);
            write_pin_as_owner(&mut engine, pin_pass, 0, 3);
        }
        for handle in [pin_fail, pin_pass] {
            let err = run_command(
                &StartAuthSession {
                    tpm_key: None,
                    bind: EntityHandle::Handle(handle),
                    nonce_caller: Tpm2bNonce::new(&[0x11u8; 16]).unwrap(),
                    encrypted_salt: Tpm2bEncryptedSecret::default(),
                    session_type: TpmSe::HMAC,
                    symmetric: None,
                    auth_hash: TpmiAlgHash::Sha256,
                },
                &mut engine,
                &mut rsp,
            )
            .unwrap_err();
            assert_eq!(
                err,
                ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(2)))
            );
        }
    }
}

#[test]
fn pin_index_clear_stclear_and_storage_error_mapping() {
    let mut platform = PinTestPlatform::default();
    let mut state = new_started_state();
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    let idx = Handle(0x0100_0070);
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);
        define_pin_index(
            &mut engine,
            idx,
            TpmNt::PinFail,
            TpmaNv::NO_DA | TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::CLEAR_STCLEAR,
            b"pin",
            8,
        )
        .unwrap();
        write_pin_as_owner(&mut engine, idx, 0, 2);

        let policy_session = start_policy_session(&mut engine);

        // StorageError::Unavailable and RateLimited during PIN read map to NV_UNAVAILABLE / NV_RATE
        // without latching Failure Mode.
        engine.state_mut().nv.index.read_err = Some(StorageError::Unavailable);
        assert_eq!(
            run_policy_secret(&mut engine, idx, policy_session, b"pin", 0),
            Err(ClientError::Tpm(TpmRc::NV_UNAVAILABLE))
        );
        assert!(engine.state().failure.is_none());

        engine.state_mut().nv.index.read_err = Some(StorageError::RateLimited);
        assert_eq!(
            run_policy_secret(&mut engine, idx, policy_session, b"pin", 0),
            Err(ClientError::Tpm(TpmRc::NV_RATE))
        );
        assert!(engine.state().failure.is_none());
        engine.state_mut().nv.index.read_err = None;

        run_policy_secret(&mut engine, idx, policy_session, b"pin", 0).unwrap();
        run_command(
            &Shutdown {
                shutdown_type: TpmSu::Clear,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
    }

    // After TPM Reset, CLEAR_STCLEAR clears WRITTEN so PIN auth becomes AUTH_UNAVAILABLE again.
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);
    let pub_rsp = run_command(
        &NVReadPublic {
            nv_index: nv_handle(idx),
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert!(!pub_rsp.nv_public.0.attributes.contains(TpmaNv::WRITTEN));
    let policy_session = start_policy_session(&mut engine);
    assert_eq!(
        run_policy_secret(&mut engine, idx, policy_session, b"pin", 0),
        Err(ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE))
    );
}

#[test]
fn pin_fail_zero_count_rejects_uniformly_when_nv_writes_unavailable() {
    let mut platform = PinTestPlatform::default();
    let mut state = new_started_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    let idx = Handle(0x0100_00F9);
    define_pin_index(
        &mut engine,
        idx,
        TpmNt::PinFail,
        TpmaNv::NO_DA | TpmaNv::OWNERWRITE | TpmaNv::AUTHREAD,
        b"secret-pin",
        8,
    )
    .unwrap();
    write_pin_as_owner(&mut engine, idx, 0, 3);

    // When NV writes fail with Unavailable while reads still work, BOTH wrong and
    // right PIN guesses at `pinCount == 0` must fail uniformly with NV_UNAVAILABLE
    // so an attacker cannot brute-force the PIN without advancing `pinCount`.
    engine.state_mut().nv.index.write_err = Some(StorageError::Unavailable);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    for guess in [b"wrong-pin".as_slice(), b"secret-pin".as_slice()] {
        let err = run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::Handle(idx),
                nv_index: nv_handle(idx),
                size: 8,
                offset: 0,
            },
            PasswordSession::new(guess).unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::NV_UNAVAILABLE));
        assert!(engine.state().failure.is_none());
    }
    engine.state_mut().nv.index.write_err = None;
}
