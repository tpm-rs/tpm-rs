//! Regression tests verifying that `nv_write_index_attributes` invalidates a
//! pending `Shutdown(STATE)` on `CLEAR_STCLEAR` `WRITTEN` transitions and on
//! unwritten `WRITEDEFINE` `WRITELOCKED` transitions.

mod common;

use common::TestRng;
use tpm2::commands::{NVDefineSpace, NVWrite, NVWriteLock, Shutdown, Startup};
use tpm2::crypto::backend::{
    Cmac, Ecc, Hash, HashState, Hmac, Mldsa, Mlkem, Random, Rsa, Symmetric,
};
use tpm2::crypto::{Crypto, CryptoError};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    EntityHandle, Handle, Name, NvHandle, Tpm2b, Tpm2bAuth, Tpm2bDigest, Tpm2bMaxNvBuffer, TpmNt,
    TpmSu, TpmaNv, TpmiAlgHash, TpmsNvPublic, TpmtHa,
};
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::LoadedObject;
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{OrderlyState, Session, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};

struct StubSha256;

impl HashState<32> for StubSha256 {
    fn init() -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn update(&mut self, _data: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        out.fill(0x11);
        Ok(())
    }
}

struct HashOnlyCrypto;

impl Random for HashOnlyCrypto {
    type Rng = TestRng;
    type Drbg = TestRng;
}
impl Hash for HashOnlyCrypto {
    type Sha1 = !;
    type Sha256 = StubSha256;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Hmac for HashOnlyCrypto {
    type Sha1 = !;
    type Sha256 = !;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Cmac for HashOnlyCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Symmetric for HashOnlyCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Rsa for HashOnlyCrypto {
    type Rsa1024 = !;
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}
impl Ecc for HashOnlyCrypto {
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
impl Mldsa for HashOnlyCrypto {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}
impl Mlkem for HashOnlyCrypto {
    type Mlkem512 = !;
    type Mlkem768 = !;
    type Mlkem1024 = !;
}
impl Crypto for HashOnlyCrypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a == b
    }
}

#[derive(Default)]
struct NvPlatform;

impl Platform for NvPlatform {
    type Crypto = HashOnlyCrypto;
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

fn nv_handle(handle: Handle) -> NvHandle<'static> {
    static ZERO: [u8; 32] = [0u8; 32];
    NvHandle {
        handle,
        digest: TpmtHa::Sha256(&ZERO),
    }
}

fn owner_entity() -> EntityHandle<'static> {
    EntityHandle::from_name(Handle::RH_OWNER, Name::Handle(Handle::RH_OWNER)).unwrap()
}

fn define(engine: &mut Engine<'_, NvPlatform>, handle: Handle, attributes: TpmaNv) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::default(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: handle,
                name_alg: TpmiAlgHash::Sha256,
                attributes,
                auth_policy: Tpm2bDigest::default(),
                data_size: 8,
            }),
        },
        PasswordSession::new(&[]).unwrap(),
        engine,
        &mut rsp,
    )
    .unwrap();
}

#[test]
fn clear_stclear_written_and_unwritten_writedefine_lock_clear_shutdown_state() {
    let mut platform = NvPlatform;
    let mut state = State::<NvPlatform>::default();
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    let h_clear = Handle(0x0100_0030);
    let h_wd_unwritten = Handle(0x0100_0031);
    let h_wd_written = Handle(0x0100_0032);

    let mut engine = Engine::init(&mut platform, &mut state);
    run_command(
        &Startup {
            startup_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    define(
        &mut engine,
        h_clear,
        TpmaNv::from(TpmNt::Ordinary)
            | TpmaNv::OWNERWRITE
            | TpmaNv::OWNERREAD
            | TpmaNv::CLEAR_STCLEAR,
    );
    define(
        &mut engine,
        h_wd_unwritten,
        TpmaNv::from(TpmNt::Ordinary)
            | TpmaNv::OWNERWRITE
            | TpmaNv::OWNERREAD
            | TpmaNv::WRITEDEFINE,
    );
    define(
        &mut engine,
        h_wd_written,
        TpmaNv::from(TpmNt::Ordinary)
            | TpmaNv::OWNERWRITE
            | TpmaNv::OWNERREAD
            | TpmaNv::WRITEDEFINE,
    );
    // Pre-write `h_wd_written` so its subsequent `NV_WriteLock` is permanent.
    run_command_with_sessions(
        &NVWrite {
            auth_handle: owner_entity(),
            nv_index: nv_handle(h_wd_written),
            data: Tpm2bMaxNvBuffer::new(&[0xAA; 8]).unwrap(),
            offset: 0,
        },
        PasswordSession::new(&[]).unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    // 1. Writing a non-orderly `CLEAR_STCLEAR` index (setting `WRITTEN`) after
    //    `Shutdown(STATE)` MUST clear `orderly_state`.
    run_command(
        &Shutdown {
            shutdown_type: TpmSu::State,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert!(matches!(
        engine.state().nv.persistent.orderly_state,
        Some(OrderlyState::State { .. })
    ));
    run_command_with_sessions(
        &NVWrite {
            auth_handle: owner_entity(),
            nv_index: nv_handle(h_clear),
            data: Tpm2bMaxNvBuffer::new(&[0xBB; 8]).unwrap(),
            offset: 0,
        },
        PasswordSession::new(&[]).unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(engine.state().nv.persistent.orderly_state, None);

    // 2. Write-locking an UNWRITTEN non-orderly `WRITEDEFINE` index after
    //    `Shutdown(STATE)` MUST clear `orderly_state`.
    run_command(
        &Shutdown {
            shutdown_type: TpmSu::State,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    run_command_with_sessions(
        &NVWriteLock {
            auth_handle: owner_entity(),
            nv_index: nv_handle(h_wd_unwritten),
        },
        PasswordSession::new(&[]).unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(engine.state().nv.persistent.orderly_state, None);

    // Attempting `Startup(STATE)` after reboot must fail with `VALUE + P1`.
    let mut engine = Engine::init(&mut platform, &mut state);
    let err = run_command(
        &Startup {
            startup_type: TpmSu::State,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1)))
    );

    // 3. Control: write-locking an ALREADY-WRITTEN `WRITEDEFINE` index is
    //    permanent across Restart and does NOT need to clear `Shutdown(STATE)`.
    run_command(
        &Startup {
            startup_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    run_command(
        &Shutdown {
            shutdown_type: TpmSu::State,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    run_command_with_sessions(
        &NVWriteLock {
            auth_handle: owner_entity(),
            nv_index: nv_handle(h_wd_written),
        },
        PasswordSession::new(&[]).unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert!(matches!(
        engine.state().nv.persistent.orderly_state,
        Some(OrderlyState::State { .. })
    ));
}

#[test]
fn nv_write_lock_on_written_clear_stclear_writedefine_invalidates_orderly_state() {
    let mut platform = NvPlatform;
    let mut state = State::default();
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

    let idx = Handle(0x0100_0055);
    run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::new(&[]).unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: idx,
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::OWNERWRITE
                    | TpmaNv::OWNERREAD
                    | TpmaNv::CLEAR_STCLEAR
                    | TpmaNv::WRITEDEFINE,
                auth_policy: Tpm2bDigest::default(),
                data_size: 4,
            }),
        },
        PasswordSession::new(&[]).unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    // Write first so WRITTEN is set, then enter Shutdown(STATE).
    run_command_with_sessions(
        &NVWrite {
            auth_handle: owner_entity(),
            nv_index: nv_handle(idx),
            data: Tpm2bMaxNvBuffer::new(&[1, 2, 3, 4]).unwrap(),
            offset: 0,
        },
        PasswordSession::new(&[]).unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    run_command(
        &Shutdown {
            shutdown_type: TpmSu::State,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert!(matches!(
        engine.state().nv.persistent.orderly_state,
        Some(OrderlyState::State { .. })
    ));

    // Write-locking a written `CLEAR_STCLEAR | WRITEDEFINE` index MUST invalidate
    // `Shutdown(STATE)` because TPM Restart clears WRITTEN and then WRITELOCKED,
    // while TPM Resume preserves WRITELOCKED.
    run_command_with_sessions(
        &NVWriteLock {
            auth_handle: owner_entity(),
            nv_index: nv_handle(idx),
        },
        PasswordSession::new(&[]).unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(engine.state().nv.persistent.orderly_state, None);
}
