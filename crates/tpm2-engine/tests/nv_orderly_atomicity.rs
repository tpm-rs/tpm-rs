//! Regression tests for orderly NV TOC vs. `ORDERLY_RAM_HANDLE` crash recovery
//! and monotonic `max_counter` persistence ordering on `NV_UndefineSpace`.

mod common;

use common::TestRng;
use tpm2::commands::{NVDefineSpace, NVIncrement, NVRead, NVUndefineSpace, Startup};
use tpm2::crypto::backend::{
    Cmac, Ecc, Hash, HashState, Hmac, Mldsa, Mlkem, Random, Rsa, Symmetric,
};
use tpm2::crypto::{Crypto, CryptoError};
use tpm2::errors::TpmRc;
use tpm2::{
    EntityHandle, Handle, Name, NvHandle, Tpm2b, Tpm2bAuth, Tpm2bDigest, TpmNt, TpmSu, TpmaNv,
    TpmiAlgHash, TpmsNvPublic, TpmtHa,
};
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::nv::{IndexState, NvStorage, StorageError, orderly_ram};
use tpm2_engine::object::LoadedObject;
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{Nv, Session, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};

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

struct StubSha256;

impl HashState<32> for StubSha256 {
    fn init() -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn update(&mut self, _data: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        out.fill(0x42);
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

/// Fault-injecting `NvStorage` wrapper that can fail the N-th `flush()` call
/// to simulate power loss or transient flash write failure between two steps.
#[derive(Default)]
struct FaultyNvStorage {
    inner: RamStorageMock<{ NV_MEMORY_SIZE as usize }>,
    fail_on_flush: Option<usize>,
    flush_count: usize,
}

impl NvStorage for FaultyNvStorage {
    fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    fn read_nv(&self, offset: usize, buffer: &mut [u8]) -> Result<usize, StorageError> {
        self.inner.read_nv(offset, buffer)
    }

    fn write_nv(&mut self, offset: usize, buffer: &[u8]) -> Result<usize, StorageError> {
        self.inner.write_nv(offset, buffer)
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        self.flush_count += 1;
        if self.fail_on_flush == Some(self.flush_count) {
            return Err(StorageError::HardwareError);
        }
        self.inner.flush()
    }
}

#[derive(Default)]
struct AtomicityPlatform {
    persisted_max_counter: u64,
    store_nv_calls: usize,
}

impl Platform for AtomicityPlatform {
    type Crypto = HashOnlyCrypto;
    type IndexData = FaultyNvStorage;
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

    fn load_nv(&mut self, nv: &mut Nv<Self>) -> Result<(), StorageError> {
        nv.persistent.max_counter = self.persisted_max_counter;
        Ok(())
    }

    fn store_nv(&mut self, nv: &Nv<Self>) -> Result<(), StorageError> {
        self.store_nv_calls += 1;
        self.persisted_max_counter = nv.persistent.max_counter;
        Ok(())
    }
}

fn define_orderly_counter(
    engine: &mut Engine<'_, AtomicityPlatform>,
    handle: Handle,
) -> Result<(), ClientError<tpm2_engine::ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let cmd = NVDefineSpace {
        auth_handle: Handle::RH_OWNER,
        auth: Tpm2bAuth::default(),
        public_info: Tpm2b(TpmsNvPublic {
            nv_index: handle,
            name_alg: TpmiAlgHash::Sha256,
            attributes: TpmaNv::from(TpmNt::Counter)
                | TpmaNv::OWNERWRITE
                | TpmaNv::OWNERREAD
                | TpmaNv::ORDERLY,
            auth_policy: Tpm2bDigest::default(),
            data_size: 8,
        }),
    };
    run_command_with_sessions(&cmd, PasswordSession::new(&[]).unwrap(), engine, &mut rsp)?;
    Ok(())
}

fn increment_counter(
    engine: &mut Engine<'_, AtomicityPlatform>,
    handle: Handle,
) -> Result<(), ClientError<tpm2_engine::ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let cmd = NVIncrement {
        auth_handle: owner_entity(),
        nv_index: nv_handle(handle),
    };
    run_command_with_sessions(&cmd, PasswordSession::new(&[]).unwrap(), engine, &mut rsp)?;
    Ok(())
}

fn read_u64_index(engine: &mut Engine<'_, AtomicityPlatform>, handle: Handle) -> u64 {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let cmd = NVRead {
        auth_handle: owner_entity(),
        nv_index: nv_handle(handle),
        size: 8,
        offset: 0,
    };
    let out = run_command_with_sessions(&cmd, PasswordSession::new(&[]).unwrap(), engine, &mut rsp)
        .unwrap();
    u64::from_be_bytes(out.data.as_slice().try_into().unwrap())
}

#[test]
fn undefine_persists_max_counter_before_removing_index_and_startup_recovers_stale_snapshot() {
    let mut platform = AtomicityPlatform::default();
    let mut state = State::<AtomicityPlatform>::default();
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

    let h1 = Handle(0x0100_0010);
    define_orderly_counter(&mut engine, h1).unwrap();
    for _ in 0..5 {
        increment_counter(&mut engine, h1).unwrap();
    }
    assert_eq!(read_u64_index(&mut engine, h1), 5);

    // Inject a flash failure right after `undefine_space` succeeds so that
    // `orderly_ram::save` fails (leaving a stale entry in ORDERLY_RAM_HANDLE).
    engine.state_mut().nv.index.flush_count = 0;
    engine.state_mut().nv.index.fail_on_flush = Some(2);

    let undef_cmd = NVUndefineSpace {
        auth_handle: Handle::RH_OWNER,
        nv_index: nv_handle(h1),
    };
    let err = run_command_with_sessions(
        &undef_cmd,
        PasswordSession::new(&[]).unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::FAILURE));
    assert!(engine.state().failure.is_some());

    // `max_counter` must already have been persisted via `Platform::store_nv`
    // BEFORE `undefine_space` removed the counter from NV storage.
    assert_eq!(engine.platform().persisted_max_counter, 5);

    // Clear the injected flash fault and simulate power-cycle reboot (`_TPM_Init` + `Startup(CLEAR)`).
    // Previously, the stale entry in `ORDERLY_RAM_HANDLE` bricked every future `TPM2_Startup`.
    state.nv.index.fail_on_flush = None;
    let mut engine = Engine::init(&mut platform, &mut state);
    run_command(
        &Startup {
            startup_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert!(engine.state().failure.is_none());

    // Defining and incrementing a brand-new counter must strictly exceed the
    // deleted counter's value (no monotonic counter rollback).
    let h2 = Handle(0x0100_0011);
    define_orderly_counter(&mut engine, h2).unwrap();
    increment_counter(&mut engine, h2).unwrap();
    assert_eq!(read_u64_index(&mut engine, h2), 6);
}

#[test]
fn startup_recovers_crash_interrupted_orderly_define_but_rejects_missing_written_snapshot() {
    let mut platform = AtomicityPlatform::default();
    let mut state = State::<AtomicityPlatform>::default();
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

    // Define an orderly index normally, then simulate a crash between a second
    // `NV_DefineSpace`'s header write and `orderly_ram::save` by saving the
    // snapshot before defining the second unwritten index directly.
    let h1 = Handle(0x0100_0020);
    let h2 = Handle(0x0100_0021);
    define_orderly_counter(&mut engine, h1).unwrap();
    let saved_before_h2 = orderly_ram::saved_image(&engine.state().nv.index)
        .unwrap()
        .unwrap();
    define_orderly_counter(&mut engine, h2).unwrap();
    // Roll back ORDERLY_RAM_HANDLE to pre-h2 while leaving unwritten h2 in TOC.
    orderly_ram::write_saved_image(&mut engine.state_mut().nv.index, &saved_before_h2).unwrap();

    // Reboot: Startup(CLEAR) must reconcile unwritten h2 instead of bricking.
    let mut engine = Engine::init(&mut platform, &mut state);
    run_command(
        &Startup {
            startup_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert!(engine.state().failure.is_none());
    let reconciled = orderly_ram::saved_image(&engine.state().nv.index)
        .unwrap()
        .unwrap();
    assert_eq!(orderly_ram::entries(&reconciled).count(), 2);

    // Now corrupt ORDERLY_RAM_HANDLE by dropping an already-WRITTEN orderly index:
    // Startup(CLEAR) must reject genuine corruption with TPM_RC_FAILURE.
    increment_counter(&mut engine, h2).unwrap();
    orderly_ram::write_saved_image(&mut engine.state_mut().nv.index, &saved_before_h2).unwrap();
    let mut engine = Engine::init(&mut platform, &mut state);
    let err = run_command(
        &Startup {
            startup_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::FAILURE));
    assert!(engine.state().failure.is_some());
    assert!(engine.state().nv.index.get_metadata(h2.0).is_ok());
}
