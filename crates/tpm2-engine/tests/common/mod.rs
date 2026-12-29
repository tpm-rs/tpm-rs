//! Shared test fixtures and helpers for `tpm2-engine` integration tests.
#![allow(dead_code)]

use tpm2::commands::{
    Clear, GetRandom, HierarchyChangeAuth, ReadClock, SetPrimaryPolicy, Shutdown, Startup,
    StirRandom,
};
use tpm2::crypto::{
    Crypto, CryptoError, Drbg, Rng,
    backend::{Cmac, Ecc, Hash, Hmac, Mldsa, Mlkem, Random, Rsa, Symmetric},
};
use tpm2::errors::TpmRc;
use tpm2::{
    CommandHeader, Handle, Locality, Marshal, ResponseHeader, Tpm2bAuth, Tpm2bDigest,
    Tpm2bSensitiveData, TpmCc, TpmSt, TpmSu, TpmiAlgHash, TpmiStCommandTag, TpmsTimeInfo,
    Unmarshal,
};
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::object::LoadedObject;
use tpm2_engine::platform::{EvictData, FixedSlots, Platform};
use tpm2_engine::state::{OrderlyState, Session, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, ResponseBufferTooSmall};

pub const NO_SESSIONS: u16 = TpmSt::NO_SESSIONS.id();
pub const SESSIONS: u16 = TpmSt::SESSIONS.id();

/// Deterministic fake RNG with runtime fault-injection flags for testing.
#[derive(Default)]
pub struct TestRng {
    state: u8,
    fail_fill: bool,
    fail_fill_after: usize,
    fail_stir: bool,
}

impl Rng for TestRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        if self.fail_fill {
            if self.fail_fill_after == 0 {
                return Err(CryptoError::Internal);
            }
            self.fail_fill_after -= 1;
        }
        for byte in out {
            self.state = self.state.wrapping_add(1);
            *byte = self.state;
        }
        Ok(())
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        if self.fail_stir {
            return Err(CryptoError::Internal);
        }
        for &byte in data {
            self.state = self.state.wrapping_add(byte ^ 0x5A);
        }
        Ok(())
    }
}

impl Drbg for TestRng {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let state = seed.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        Ok(Self {
            state,
            fail_fill: false,
            fail_fill_after: 0,
            fail_stir: false,
        })
    }
}

/// Minimal fake [`Crypto`] backend with all algorithm families bound to `!`.
pub struct TestCrypto;

impl Random for TestCrypto {
    type Rng = TestRng;
    type Drbg = TestRng;
}

impl Hash for TestCrypto {
    type Sha1 = !;
    type Sha256 = !;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}

impl Hmac for TestCrypto {
    type Sha1 = !;
    type Sha256 = !;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}

impl Cmac for TestCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}

impl Symmetric for TestCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}

impl Rsa for TestCrypto {
    type Rsa1024 = !;
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}

impl Ecc for TestCrypto {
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

impl Mldsa for TestCrypto {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}

impl Mlkem for TestCrypto {
    type Mlkem512 = !;
    type Mlkem768 = !;
    type Mlkem1024 = !;
}

impl Crypto for TestCrypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a == b
    }
}

#[derive(Default)]
pub struct TestIndexData {
    pub marker: u32,
    storage: tpm2_engine::nv::ram_storage_mock::RamStorageMock<
        { tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE as usize },
    >,
}

impl tpm2_engine::nv::NvStorage for TestIndexData {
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
pub struct TestEvictData;

impl EvictData for TestEvictData {}

/// Fake [`Platform`] with runtime fault-injection flags copied into [`TestRng`]
/// on [`Platform::reseed`] and a controllable virtual millisecond clock.
#[derive(Default)]
pub struct TestPlatform {
    pub reseed_calls: usize,
    pub fail_reseed: bool,
    pub fail_fill: bool,
    pub fail_fill_after: usize,
    pub fail_stir: bool,
    pub stir_on_reseed: bool,
    pub now_ms: u64,
}

impl Platform for TestPlatform {
    type Crypto = TestCrypto;
    type IndexData = TestIndexData;
    type EvictData = TestEvictData;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
    type SessionSlots = FixedSlots<Session, 4>;
    type PcrState = ();

    fn reseed(&mut self, rng: &mut TestRng) -> Result<(), CryptoError> {
        self.reseed_calls += 1;
        rng.fail_fill = self.fail_fill;
        rng.fail_fill_after = self.fail_fill_after;
        rng.fail_stir = self.fail_stir;
        if self.fail_reseed {
            return Err(CryptoError::Internal);
        }
        if self.stir_on_reseed {
            rng.stir_bytes(&[self.reseed_calls as u8])?;
        }
        Ok(())
    }

    fn time_ms(&self) -> u64 {
        self.now_ms
    }

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
    }
}

pub fn parse_error_response(rsp: &[u8]) -> TpmRc {
    assert_eq!(rsp.len(), ResponseHeader::MAX_SIZE);
    let mut cursor = rsp;
    let hdr = ResponseHeader::unmarshal(&mut cursor).unwrap();
    assert!(cursor.is_empty());
    assert_eq!(hdr.tag, TpmiStCommandTag::NoSessions);
    assert_eq!(hdr.size, ResponseHeader::MAX_SIZE as u32);
    hdr.rc.unwrap_err()
}

pub fn exec_rc(engine: &mut Engine<'_, TestPlatform>, cmd: &[u8]) -> TpmRc {
    exec_rc_at(engine, Locality::ZERO, cmd)
}

pub fn exec_rc_at(engine: &mut Engine<'_, TestPlatform>, locality: Locality, cmd: &[u8]) -> TpmRc {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    parse_error_response(engine.execute_command(locality, cmd, &mut rsp))
}

pub fn exec_status_at(
    engine: &mut Engine<'_, TestPlatform>,
    locality: Locality,
    code: TpmCc,
    params: &[u8],
) -> Result<(), TpmRc> {
    let cmd = raw_cmd(
        NO_SESSIONS,
        (CommandHeader::MAX_SIZE + params.len()) as u32,
        code,
        params,
    );
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = engine.execute_command(locality, &cmd, &mut rsp);
    assert_eq!(out.len(), ResponseHeader::MAX_SIZE);
    let mut cursor: &[u8] = out;
    let hdr = ResponseHeader::unmarshal(&mut cursor).unwrap();
    assert!(cursor.is_empty());
    assert_eq!(hdr.tag, TpmiStCommandTag::NoSessions);
    assert_eq!(hdr.size, ResponseHeader::MAX_SIZE as u32);
    hdr.rc
}

pub fn startup_at(
    engine: &mut Engine<'_, TestPlatform>,
    locality: Locality,
    startup_type: TpmSu,
) -> Result<(), TpmRc> {
    let mut params = [0u8; TpmSu::MAX_SIZE];
    let len = startup_type.marshal(&mut params);
    exec_status_at(engine, locality, TpmCc::Startup, &params[..len])
}

pub fn shutdown_at(
    engine: &mut Engine<'_, TestPlatform>,
    locality: Locality,
    shutdown_type: TpmSu,
) -> Result<(), TpmRc> {
    let mut params = [0u8; TpmSu::MAX_SIZE];
    let len = shutdown_type.marshal(&mut params);
    exec_status_at(engine, locality, TpmCc::Shutdown, &params[..len])
}

pub fn raw_cmd(tag: u16, size: u32, code: TpmCc, params: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(CommandHeader::MAX_SIZE + params.len());
    buf.extend_from_slice(&tag.to_be_bytes());
    buf.extend_from_slice(&size.to_be_bytes());
    buf.extend_from_slice(&code.code().to_be_bytes());
    buf.extend_from_slice(params);
    buf
}

pub fn startup<P: Platform>(
    engine: &mut Engine<'_, P>,
    startup_type: TpmSu,
) -> Result<(), ClientError<ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Startup { startup_type }, engine, &mut rsp)?;
    Ok(())
}

pub fn shutdown<P: Platform>(
    engine: &mut Engine<'_, P>,
    shutdown_type: TpmSu,
) -> Result<(), ClientError<ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Shutdown { shutdown_type }, engine, &mut rsp)?;
    Ok(())
}

pub fn get_random<P: Platform>(
    engine: &mut Engine<'_, P>,
    bytes_requested: u16,
) -> Result<Vec<u8>, ClientError<ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_command(&GetRandom { bytes_requested }, engine, &mut rsp)?;
    Ok(out.random_bytes.as_slice().to_vec())
}

pub fn stir_random<P: Platform>(
    engine: &mut Engine<'_, P>,
    data: &[u8],
) -> Result<(), ClientError<ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let in_data = Tpm2bSensitiveData::new(data).unwrap();
    run_command(&StirRandom { in_data }, engine, &mut rsp)?;
    Ok(())
}

pub fn read_clock<P: Platform>(
    engine: &mut Engine<'_, P>,
) -> Result<TpmsTimeInfo, ClientError<ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_command(&ReadClock, engine, &mut rsp)?;
    Ok(out.current_time)
}

pub fn hierarchy_change_auth<P: Platform>(
    engine: &mut Engine<'_, P>,
    auth_handle: Handle,
    current_pw: &[u8],
    new_auth: &[u8],
) -> Result<(), ClientError<ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let cmd = HierarchyChangeAuth {
        auth_handle,
        new_auth: Tpm2bAuth::new(new_auth).unwrap(),
    };
    let session = PasswordSession::new(current_pw).unwrap();
    run_command_with_sessions(&cmd, session, engine, &mut rsp)?;
    Ok(())
}

pub fn set_primary_policy<P: Platform>(
    engine: &mut Engine<'_, P>,
    auth_handle: Handle,
    current_pw: &[u8],
    hash_alg: Option<TpmiAlgHash>,
    auth_policy: &[u8],
) -> Result<(), ClientError<ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let cmd = SetPrimaryPolicy {
        auth_handle,
        auth_policy: Tpm2bDigest::new(auth_policy).unwrap(),
        hash_alg,
    };
    let session = PasswordSession::new(current_pw).unwrap();
    run_command_with_sessions(&cmd, session, engine, &mut rsp)?;
    Ok(())
}

pub fn clear<P: Platform>(
    engine: &mut Engine<'_, P>,
    auth_handle: Handle,
    current_pw: &[u8],
) -> Result<(), ClientError<ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let cmd = Clear { auth_handle };
    let session = PasswordSession::new(current_pw).unwrap();
    run_command_with_sessions(&cmd, session, engine, &mut rsp)?;
    Ok(())
}

pub fn counters(state: &State<TestPlatform>) -> (u32, u64, u32, u32, Option<OrderlyState>) {
    (
        state.nv.persistent.reset_count,
        state.nv.persistent.total_reset_count,
        state.nv.reset.restart_count,
        state.nv.reset.clear_count,
        state.nv.persistent.orderly_state,
    )
}
