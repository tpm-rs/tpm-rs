mod common;

use core::cell::Cell;

use common::TestRng;
use tpm2::commands::{
    Clear, NVCertify, NVDefineSpace, NVExtend, NVIncrement, NVRead, NVReadLock, NVReadPublic,
    NVSetBits, NVUndefineSpace, NVWrite, NVWriteLock, PolicyGetDigest, PolicyNV, Shutdown,
    StartAuthSession, Startup,
};
use tpm2::crypto::backend::{
    Cmac, Ecc, Hash, HashState, Hmac, HmacState, Mldsa, Mlkem, Random, Rsa, Symmetric,
};
use tpm2::crypto::{Crypto, CryptoError};
use tpm2::errors::TpmRc;
use tpm2::{
    EntityHandle, Handle, Locality, NvHandle, Tpm2b, Tpm2bAuth, Tpm2bData, Tpm2bDigest,
    Tpm2bEncryptedSecret, Tpm2bMaxNvBuffer, Tpm2bNonce, Tpm2bOperand, TpmEo, TpmNt, TpmSe, TpmSu,
    TpmaNv, TpmiAlgHash, TpmsNvPublic, TpmtHa, TpmtSigScheme, TpmuAttest,
};
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::manager::{RESERVED_SIZE, TOC_SIZE};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::nv::{IndexState, NvStorage, StorageError};
use tpm2_engine::object::LoadedObject;
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{OrderlyState, Session, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, ResponseBufferTooSmall};

const DATA_START: usize = RESERVED_SIZE + TOC_SIZE;

/// Minimal deterministic SHA-256 hash stub for backend-agnostic NV tests.
#[derive(Default)]
struct MockSha256 {
    state: [u8; 32],
    pos: usize,
}

impl HashState<32> for MockSha256 {
    fn init() -> Result<Self, CryptoError> {
        Ok(Self::default())
    }

    fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        for &b in data {
            let i = self.pos % 32;
            self.state[i] = self.state[i].wrapping_add(b ^ (self.pos as u8));
            self.pos = self.pos.wrapping_add(1);
        }
        Ok(())
    }

    fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        *out = self.state;
        Ok(())
    }
}

/// Minimal deterministic HMAC-SHA256 stub for backend-agnostic `NV_Certify` /
/// session tests.
#[derive(Default)]
struct MockHmacSha256 {
    inner: MockSha256,
}

impl HmacState<32> for MockHmacSha256 {
    fn init(key: &[u8]) -> Result<Self, CryptoError> {
        let mut inner = MockSha256::init()?;
        inner.update(key)?;
        Ok(Self { inner })
    }

    fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        self.inner.update(data)
    }

    fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        self.inner.finalize(out)
    }
}

struct MockSha256Crypto;

impl Random for MockSha256Crypto {
    type Rng = TestRng;
    type Drbg = TestRng;
}

impl Hash for MockSha256Crypto {
    type Sha1 = !;
    type Sha256 = MockSha256;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}

impl Hmac for MockSha256Crypto {
    type Sha1 = !;
    type Sha256 = MockHmacSha256;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}

impl Cmac for MockSha256Crypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}

impl Symmetric for MockSha256Crypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}

impl Rsa for MockSha256Crypto {
    type Rsa1024 = !;
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}

impl Ecc for MockSha256Crypto {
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

impl Mldsa for MockSha256Crypto {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}

impl Mlkem for MockSha256Crypto {
    type Mlkem512 = !;
    type Mlkem768 = !;
    type Mlkem1024 = !;
}

impl Crypto for MockSha256Crypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a == b
    }
}

#[derive(Clone, Copy)]
struct FaultSpec {
    skip: usize,
    remaining: usize,
    err: StorageError,
}

/// Transactional fault-injecting [`NvStorage`] wrapper around [`RamStorageMock`].
///
/// Writes are staged in `staged` and only committed into `committed` on a
/// successful [`NvStorage::flush`]; any failing write or flush discards staged
/// bytes, honoring the transactional contract documented on [`NvStorage`].
#[derive(Default)]
struct FaultyNvStorage {
    committed: RamStorageMock<{ NV_MEMORY_SIZE as usize }>,
    staged: RamStorageMock<{ NV_MEMORY_SIZE as usize }>,
    fail_toc_read: Cell<Option<FaultSpec>>,
    fail_payload_read: Cell<Option<FaultSpec>>,
    fail_flush: Option<FaultSpec>,
}

impl FaultyNvStorage {
    fn clear_faults(&mut self) {
        self.fail_toc_read.set(None);
        self.fail_payload_read.set(None);
        self.fail_flush = None;
    }

    fn inject_payload_read(&self, skip: usize, err: StorageError) {
        self.fail_payload_read.set(Some(FaultSpec {
            skip,
            remaining: 1,
            err,
        }));
    }

    fn inject_flush(&mut self, skip: usize, count: usize, err: StorageError) {
        self.fail_flush = Some(FaultSpec {
            skip,
            remaining: count,
            err,
        });
    }

    fn check_cell_fault(slot: &Cell<Option<FaultSpec>>) -> Result<(), StorageError> {
        let Some(mut spec) = slot.get() else {
            return Ok(());
        };
        if spec.skip > 0 {
            spec.skip -= 1;
            slot.set(Some(spec));
            return Ok(());
        }
        let err = spec.err;
        spec.remaining -= 1;
        slot.set((spec.remaining > 0).then_some(spec));
        Err(err)
    }

    fn rollback_staged(&mut self) {
        self.staged
            .as_mut_slice()
            .copy_from_slice(self.committed.as_slice());
    }
}

impl NvStorage for FaultyNvStorage {
    fn capacity(&self) -> usize {
        self.committed.capacity()
    }

    fn read_nv(&self, offset: usize, buffer: &mut [u8]) -> Result<usize, StorageError> {
        if offset < DATA_START {
            Self::check_cell_fault(&self.fail_toc_read)?;
        } else {
            Self::check_cell_fault(&self.fail_payload_read)?;
        }
        self.staged.read_nv(offset, buffer)
    }

    fn write_nv(&mut self, offset: usize, buffer: &[u8]) -> Result<usize, StorageError> {
        match self.staged.write_nv(offset, buffer) {
            Ok(n) => Ok(n),
            Err(err) => {
                self.rollback_staged();
                Err(err)
            }
        }
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        if let Some(mut spec) = self.fail_flush {
            if spec.skip > 0 {
                spec.skip -= 1;
                self.fail_flush = Some(spec);
            } else {
                spec.remaining -= 1;
                self.fail_flush = (spec.remaining > 0).then_some(spec);
                self.rollback_staged();
                return Err(spec.err);
            }
        }
        self.committed
            .as_mut_slice()
            .copy_from_slice(self.staged.as_slice());
        self.committed.flush()
    }
}

#[derive(Default)]
struct FaultyPlatform;

impl Platform for FaultyPlatform {
    type Crypto = MockSha256Crypto;
    type IndexData = FaultyNvStorage;
    type PcrState = ();
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
    type SessionSlots = FixedSlots<Session, 4>;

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

const RECOVERABLE_CASES: [(StorageError, TpmRc); 2] = [
    (StorageError::Unavailable, TpmRc::NV_UNAVAILABLE),
    (StorageError::RateLimited, TpmRc::NV_RATE),
];

fn start_engine<'a>(
    platform: &'a mut FaultyPlatform,
    state: &'a mut State<FaultyPlatform>,
) -> Engine<'a, FaultyPlatform> {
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

fn nv_handle(handle: Handle) -> NvHandle<'static> {
    static ZERO: [u8; 32] = [0u8; 32];
    NvHandle {
        handle,
        digest: TpmtHa::Sha256(&ZERO),
    }
}

fn define_index(
    engine: &mut Engine<'_, FaultyPlatform>,
    auth_handle: Handle,
    nv_index: Handle,
    nt: TpmNt,
    extra_attrs: TpmaNv,
    data_size: u16,
) -> Result<(), ClientError<ResponseBufferTooSmall>> {
    let mut attrs = TpmaNv::from(nt) | extra_attrs;
    if auth_handle == Handle::RH_PLATFORM {
        attrs |= TpmaNv::PLATFORMCREATE;
    }
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command_with_sessions(
        &NVDefineSpace {
            auth_handle,
            auth: Tpm2bAuth::new(b"").unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index,
                name_alg: TpmiAlgHash::Sha256,
                attributes: attrs,
                auth_policy: Tpm2bDigest::new(b"").unwrap(),
                data_size,
            }),
        },
        PasswordSession::default(),
        engine,
        &mut rsp,
    )
}

fn nv_write(
    engine: &mut Engine<'_, FaultyPlatform>,
    nv_index: Handle,
    offset: u16,
    data: &[u8],
) -> Result<(), ClientError<ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
            nv_index: nv_handle(nv_index),
            data: Tpm2bMaxNvBuffer::new(data).unwrap(),
            offset,
        },
        PasswordSession::default(),
        engine,
        &mut rsp,
    )
}

fn nv_read(
    engine: &mut Engine<'_, FaultyPlatform>,
    nv_index: Handle,
    size: u16,
    offset: u16,
) -> Result<Vec<u8>, ClientError<ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_command_with_sessions(
        &NVRead {
            auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
            nv_index: nv_handle(nv_index),
            size,
            offset,
        },
        PasswordSession::default(),
        engine,
        &mut rsp,
    )?;
    Ok(out.data.as_slice().to_vec())
}

fn nv_read_public_attrs(
    engine: &mut Engine<'_, FaultyPlatform>,
    nv_index: Handle,
) -> Result<TpmaNv, ClientError<ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_command(
        &NVReadPublic {
            nv_index: nv_handle(nv_index),
        },
        engine,
        &mut rsp,
    )?;
    Ok(out.nv_public.0.attributes)
}

fn nv_write_lock(
    engine: &mut Engine<'_, FaultyPlatform>,
    nv_index: Handle,
) -> Result<(), ClientError<ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command_with_sessions(
        &NVWriteLock {
            auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
            nv_index: nv_handle(nv_index),
        },
        PasswordSession::default(),
        engine,
        &mut rsp,
    )
}

fn nv_read_lock(
    engine: &mut Engine<'_, FaultyPlatform>,
    nv_index: Handle,
) -> Result<(), ClientError<ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command_with_sessions(
        &NVReadLock {
            auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
            nv_index: nv_handle(nv_index),
        },
        PasswordSession::default(),
        engine,
        &mut rsp,
    )
}

fn nv_undefine(
    engine: &mut Engine<'_, FaultyPlatform>,
    nv_index: Handle,
) -> Result<(), ClientError<ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command_with_sessions(
        &NVUndefineSpace {
            auth_handle: Handle::RH_OWNER,
            nv_index: nv_handle(nv_index),
        },
        PasswordSession::default(),
        engine,
        &mut rsp,
    )
}

fn shutdown(
    engine: &mut Engine<'_, FaultyPlatform>,
    shutdown_type: TpmSu,
) -> Result<(), ClientError<ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Shutdown { shutdown_type }, engine, &mut rsp)?;
    Ok(())
}

#[test]
fn nv_define_space_recoverable_errors_and_rollback_atomicity() {
    for (storage_err, expected_rc) in RECOVERABLE_CASES {
        let mut platform = FaultyPlatform;
        let mut state = State::default();
        let mut engine = start_engine(&mut platform, &mut state);

        let existing = Handle(0x0100_0001);
        let target = Handle(0x0100_0002);
        let attrs = TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD;
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            existing,
            TpmNt::Ordinary,
            attrs,
            8,
        )
        .unwrap();
        shutdown(&mut engine, TpmSu::State).unwrap();
        let saved_orderly = engine.state().nv.persistent.orderly_state;
        assert!(saved_orderly.is_some());

        // 1. `nv_capacity::scan` reading existing index header fails.
        engine.state().nv.index.inject_payload_read(0, storage_err);
        assert_eq!(
            define_index(
                &mut engine,
                Handle::RH_OWNER,
                target,
                TpmNt::Ordinary,
                attrs,
                16
            ),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.persistent.orderly_state, saved_orderly);
        assert_eq!(
            engine.state().nv.index.get_metadata(target.0),
            Err(StorageError::AccessDenied)
        );

        // 2. `define_space` flush fails (flush #0).
        engine.state_mut().nv.index.inject_flush(0, 1, storage_err);
        assert_eq!(
            define_index(
                &mut engine,
                Handle::RH_OWNER,
                target,
                TpmNt::Ordinary,
                attrs,
                16
            ),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.persistent.orderly_state, saved_orderly);
        assert_eq!(
            engine.state().nv.index.get_metadata(target.0),
            Err(StorageError::AccessDenied)
        );

        // 3. Header `write_item` fails (flush #1), rollback `undefine_space` (flush #2) succeeds.
        engine.state_mut().nv.index.inject_flush(1, 1, storage_err);
        assert_eq!(
            define_index(
                &mut engine,
                Handle::RH_OWNER,
                target,
                TpmNt::Ordinary,
                attrs,
                16
            ),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.persistent.orderly_state, saved_orderly);
        assert_eq!(
            engine.state().nv.index.get_metadata(target.0),
            Err(StorageError::AccessDenied)
        );

        // 4. Initial 0xFF payload `write_item` fails (flush #2), rollback `undefine_space` succeeds.
        engine.state_mut().nv.index.inject_flush(2, 1, storage_err);
        assert_eq!(
            define_index(
                &mut engine,
                Handle::RH_OWNER,
                target,
                TpmNt::Ordinary,
                attrs,
                16
            ),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.persistent.orderly_state, saved_orderly);
        assert_eq!(
            engine.state().nv.index.get_metadata(target.0),
            Err(StorageError::AccessDenied)
        );

        // 5. Once NV recovers, defining `target` succeeds cleanly.
        engine.state_mut().nv.index.clear_faults();
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            target,
            TpmNt::Ordinary,
            attrs,
            16,
        )
        .unwrap();
        assert!(engine.state().nv.index.get_metadata(target.0).is_ok());

        // 6. If header `write_item` AND rollback `undefine_space` both fail, latch Failure Mode.
        let broken = Handle(0x0100_0003);
        engine.state_mut().nv.index.inject_flush(1, 2, storage_err);
        assert_eq!(
            define_index(
                &mut engine,
                Handle::RH_OWNER,
                broken,
                TpmNt::Ordinary,
                attrs,
                16
            ),
            Err(ClientError::Tpm(TpmRc::FAILURE))
        );
        assert!(engine.state().failure.is_some());
    }
}

#[test]
fn nv_read_public_and_nv_read_preserve_recoverable_errors() {
    for (storage_err, expected_rc) in RECOVERABLE_CASES {
        let mut platform = FaultyPlatform;
        let mut state = State::default();
        let mut engine = start_engine(&mut platform, &mut state);

        let idx = Handle(0x0100_0010);
        let attrs = TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD;
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            idx,
            TpmNt::Ordinary,
            attrs,
            8,
        )
        .unwrap();
        nv_write(&mut engine, idx, 0, b"12345678").unwrap();
        shutdown(&mut engine, TpmSu::State).unwrap();
        let saved_orderly = engine.state().nv.persistent.orderly_state;

        // `NV_ReadPublic`: header `read_item` fails (payload read #0).
        engine.state().nv.index.inject_payload_read(0, storage_err);
        assert_eq!(
            nv_read_public_attrs(&mut engine, idx),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.persistent.orderly_state, saved_orderly);

        // `NV_Read`: header `read_item` fails (payload read #0).
        engine.state().nv.index.inject_payload_read(0, storage_err);
        assert_eq!(
            nv_read(&mut engine, idx, 8, 0),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());

        // `NV_Read`: data `read_item` fails (payload read #1).
        engine.state().nv.index.inject_payload_read(1, storage_err);
        assert_eq!(
            nv_read(&mut engine, idx, 8, 0),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.persistent.orderly_state, saved_orderly);

        // Recovery succeeds.
        assert!(
            nv_read_public_attrs(&mut engine, idx)
                .unwrap()
                .contains(TpmaNv::WRITTEN)
        );
        assert_eq!(nv_read(&mut engine, idx, 8, 0).unwrap(), b"12345678");
    }
}

#[test]
fn nv_write_conditional_read_and_write_errors_preserve_orderly_state() {
    for (storage_err, expected_rc) in RECOVERABLE_CASES {
        let mut platform = FaultyPlatform;
        let mut state = State::default();
        let mut engine = start_engine(&mut platform, &mut state);

        let non_orderly = Handle(0x0100_0020);
        let orderly = Handle(0x0100_0021);
        let fresh_orderly = Handle(0x0100_0022);
        let base = TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD;
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            non_orderly,
            TpmNt::Ordinary,
            base,
            8,
        )
        .unwrap();
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            orderly,
            TpmNt::Ordinary,
            base | TpmaNv::ORDERLY,
            8,
        )
        .unwrap();
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            fresh_orderly,
            TpmNt::Ordinary,
            base | TpmaNv::ORDERLY,
            8,
        )
        .unwrap();
        nv_write(&mut engine, non_orderly, 0, b"aaaaaaaa").unwrap();
        nv_write(&mut engine, orderly, 0, b"bbbbbbbb").unwrap();

        shutdown(&mut engine, TpmSu::State).unwrap();
        let saved_orderly = engine.state().nv.persistent.orderly_state;
        assert!(matches!(saved_orderly, Some(OrderlyState::State { .. })));

        // 1. `NvConditionallyWrite` `read_item` fails (payload read #1) — must propagate error
        //    rather than swallowing it and attempting to write.
        engine.state().nv.index.inject_payload_read(1, storage_err);
        assert_eq!(
            nv_write(&mut engine, non_orderly, 0, b"aaaaaaaa"),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.persistent.orderly_state, saved_orderly);

        // 2. Non-orderly `!first_write` `write_item` fails (flush #0).
        engine.state_mut().nv.index.inject_flush(0, 1, storage_err);
        assert_eq!(
            nv_write(&mut engine, non_orderly, 0, b"cccccccc"),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(
            nv_read(&mut engine, non_orderly, 8, 0).unwrap(),
            b"aaaaaaaa"
        );

        // 3. Orderly `!first_write` `write_item` fails (flush #0) — must NOT clear `orderly_state`.
        engine.state_mut().nv.index.inject_flush(0, 1, storage_err);
        assert_eq!(
            nv_write(&mut engine, orderly, 0, b"dddddddd"),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.persistent.orderly_state, saved_orderly);
        assert_eq!(nv_read(&mut engine, orderly, 8, 0).unwrap(), b"bbbbbbbb");

        // 4. Orderly `first_write` fails on very first write (flush #0) — must NOT clear `orderly_state`.
        engine.state_mut().nv.index.inject_flush(0, 1, storage_err);
        assert_eq!(
            nv_write(&mut engine, fresh_orderly, 0, b"eeeeeeee"),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.persistent.orderly_state, saved_orderly);
        assert!(
            !nv_read_public_attrs(&mut engine, fresh_orderly)
                .unwrap()
                .contains(TpmaNv::WRITTEN)
        );

        // 5. Retrying writes once NV is available succeeds and clears `orderly_state` for orderly writes.
        nv_write(&mut engine, non_orderly, 0, b"cccccccc").unwrap();
        assert_eq!(engine.state().nv.persistent.orderly_state, saved_orderly);
        nv_write(&mut engine, orderly, 0, b"dddddddd").unwrap();
        assert_eq!(engine.state().nv.persistent.orderly_state, None);
        assert_eq!(
            nv_read(&mut engine, non_orderly, 8, 0).unwrap(),
            b"cccccccc"
        );
        assert_eq!(nv_read(&mut engine, orderly, 8, 0).unwrap(), b"dddddddd");

        // 6. Post-mutation failure on `first_write` (data write flush #0 succeeds, header
        //    `WRITTEN` update flush #1 fails) MUST latch Failure Mode to protect atomicity.
        engine.state_mut().nv.index.inject_flush(1, 1, storage_err);
        assert_eq!(
            nv_write(&mut engine, fresh_orderly, 0, b"ffffffff"),
            Err(ClientError::Tpm(TpmRc::FAILURE))
        );
        assert!(engine.state().failure.is_some());
    }
}

#[test]
fn nv_write_lock_and_read_lock_defer_orderly_state_invalidation() {
    for (storage_err, expected_rc) in RECOVERABLE_CASES {
        let mut platform = FaultyPlatform;
        let mut state = State::default();
        let mut engine = start_engine(&mut platform, &mut state);

        let stclear_idx = Handle(0x0100_0030);
        let orderly_idx = Handle(0x0100_0031);
        let stclear_attrs =
            TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::WRITE_STCLEAR | TpmaNv::READ_STCLEAR;
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            stclear_idx,
            TpmNt::Ordinary,
            stclear_attrs,
            4,
        )
        .unwrap();
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            orderly_idx,
            TpmNt::Ordinary,
            stclear_attrs | TpmaNv::ORDERLY,
            4,
        )
        .unwrap();
        nv_write(&mut engine, stclear_idx, 0, b"test").unwrap();
        nv_write(&mut engine, orderly_idx, 0, b"test").unwrap();

        shutdown(&mut engine, TpmSu::State).unwrap();
        let saved_orderly = engine.state().nv.persistent.orderly_state;
        assert!(matches!(saved_orderly, Some(OrderlyState::State { .. })));

        // `NV_WriteLock` failing on both STCLEAR and ORDERLY indices preserves `orderly_state`.
        for idx in [stclear_idx, orderly_idx] {
            engine.state_mut().nv.index.inject_flush(0, 1, storage_err);
            assert_eq!(
                nv_write_lock(&mut engine, idx),
                Err(ClientError::Tpm(expected_rc))
            );
            assert!(engine.state().failure.is_none());
            assert_eq!(engine.state().nv.persistent.orderly_state, saved_orderly);
            assert!(
                !nv_read_public_attrs(&mut engine, idx)
                    .unwrap()
                    .contains(TpmaNv::WRITELOCKED)
            );
        }

        // `NV_ReadLock` failing on both STCLEAR and ORDERLY indices preserves `orderly_state`.
        for idx in [stclear_idx, orderly_idx] {
            engine.state_mut().nv.index.inject_flush(0, 1, storage_err);
            assert_eq!(
                nv_read_lock(&mut engine, idx),
                Err(ClientError::Tpm(expected_rc))
            );
            assert!(engine.state().failure.is_none());
            assert_eq!(engine.state().nv.persistent.orderly_state, saved_orderly);
            assert!(
                !nv_read_public_attrs(&mut engine, idx)
                    .unwrap()
                    .contains(TpmaNv::READLOCKED)
            );
        }

        // Once NV recovers, locking succeeds and clears `orderly_state`.
        nv_write_lock(&mut engine, stclear_idx).unwrap();
        assert_eq!(engine.state().nv.persistent.orderly_state, None);
        assert!(
            nv_read_public_attrs(&mut engine, stclear_idx)
                .unwrap()
                .contains(TpmaNv::WRITELOCKED)
        );

        shutdown(&mut engine, TpmSu::State).unwrap();
        assert!(engine.state().nv.persistent.orderly_state.is_some());
        nv_read_lock(&mut engine, orderly_idx).unwrap();
        assert_eq!(engine.state().nv.persistent.orderly_state, None);
        assert!(
            nv_read_public_attrs(&mut engine, orderly_idx)
                .unwrap()
                .contains(TpmaNv::READLOCKED)
        );
    }
}

#[test]
fn nv_extend_increment_set_bits_certify_and_policy_nv_preserve_recoverable_errors() {
    for (storage_err, expected_rc) in RECOVERABLE_CASES {
        let mut platform = FaultyPlatform;
        let mut state = State::default();
        let mut engine = start_engine(&mut platform, &mut state);

        let base = TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD;
        let ext_idx = Handle(0x0100_0040);
        let cnt_idx = Handle(0x0100_0041);
        let bits_idx = Handle(0x0100_0042);
        let data_idx = Handle(0x0100_0043);
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            ext_idx,
            TpmNt::Extend,
            base,
            32,
        )
        .unwrap();
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            cnt_idx,
            TpmNt::Counter,
            base,
            8,
        )
        .unwrap();
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            bits_idx,
            TpmNt::Bits,
            base,
            8,
        )
        .unwrap();
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            data_idx,
            TpmNt::Ordinary,
            base,
            8,
        )
        .unwrap();

        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        // Initialize all four indices so subsequent commands hit the `WRITTEN` `read_item` paths.
        run_command_with_sessions(
            &NVExtend {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_handle(ext_idx),
                data: Tpm2bMaxNvBuffer::new(b"seed").unwrap(),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        run_command_with_sessions(
            &NVIncrement {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_handle(cnt_idx),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        run_command_with_sessions(
            &NVSetBits {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_handle(bits_idx),
                bits: 0x01,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        nv_write(&mut engine, data_idx, 0, b"12345678").unwrap();

        // `NV_Extend` data `read_item` failure (payload read #1) + recovery.
        engine.state().nv.index.inject_payload_read(1, storage_err);
        assert_eq!(
            run_command_with_sessions(
                &NVExtend {
                    auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                    nv_index: nv_handle(ext_idx),
                    data: Tpm2bMaxNvBuffer::new(b"more").unwrap(),
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp,
            ),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        run_command_with_sessions(
            &NVExtend {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_handle(ext_idx),
                data: Tpm2bMaxNvBuffer::new(b"more").unwrap(),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        // `NV_Increment` `nv_read_u64_data` failure (payload read #1) + recovery.
        engine.state().nv.index.inject_payload_read(1, storage_err);
        assert_eq!(
            run_command_with_sessions(
                &NVIncrement {
                    auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                    nv_index: nv_handle(cnt_idx),
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp,
            ),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        run_command_with_sessions(
            &NVIncrement {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_handle(cnt_idx),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert_eq!(
            nv_read(&mut engine, cnt_idx, 8, 0).unwrap(),
            2u64.to_be_bytes()
        );

        // `NV_SetBits` `nv_read_u64_data` failure (payload read #1) + recovery.
        engine.state().nv.index.inject_payload_read(1, storage_err);
        assert_eq!(
            run_command_with_sessions(
                &NVSetBits {
                    auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                    nv_index: nv_handle(bits_idx),
                    bits: 0x02,
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp,
            ),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        run_command_with_sessions(
            &NVSetBits {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_handle(bits_idx),
                bits: 0x02,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert_eq!(
            nv_read(&mut engine, bits_idx, 8, 0).unwrap(),
            3u64.to_be_bytes()
        );

        // `NV_Certify` content path (`size != 0`) `read_item` failure (payload read #1) + recovery.
        engine.state().nv.index.inject_payload_read(1, storage_err);
        assert_eq!(
            run_command_with_sessions(
                &NVCertify {
                    sign_handle: None,
                    auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                    nv_index: nv_handle(data_idx),
                    qualifying_data: Tpm2bData::default(),
                    in_scheme: None,
                    size: 8,
                    offset: 0,
                },
                (PasswordSession::default(), PasswordSession::default()),
                &mut engine,
                &mut rsp,
            ),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        let cert_rsp = run_command_with_sessions(
            &NVCertify {
                sign_handle: None,
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_handle(data_idx),
                qualifying_data: Tpm2bData::default(),
                in_scheme: None,
                size: 8,
                offset: 0,
            },
            (PasswordSession::default(), PasswordSession::default()),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert!(matches!(
            cert_rsp.certify_info.0.attested,
            TpmuAttest::Nv(_)
        ));

        // `NV_Certify` digest path (`size == 0, offset == 0`) `read_item` failure + recovery.
        engine.state().nv.index.inject_payload_read(1, storage_err);
        assert_eq!(
            run_command_with_sessions(
                &NVCertify {
                    sign_handle: None,
                    auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                    nv_index: nv_handle(data_idx),
                    qualifying_data: Tpm2bData::default(),
                    in_scheme: Some(TpmtSigScheme::Hmac(TpmiAlgHash::Sha256)),
                    size: 0,
                    offset: 0,
                },
                (PasswordSession::default(), PasswordSession::default()),
                &mut engine,
                &mut rsp,
            ),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        let digest_cert = run_command_with_sessions(
            &NVCertify {
                sign_handle: None,
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_handle(data_idx),
                qualifying_data: Tpm2bData::default(),
                in_scheme: Some(TpmtSigScheme::Hmac(TpmiAlgHash::Sha256)),
                size: 0,
                offset: 0,
            },
            (PasswordSession::default(), PasswordSession::default()),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert!(matches!(
            digest_cert.certify_info.0.attested,
            TpmuAttest::NvDigest(_)
        ));

        // `PolicyNV` `read_item` failure (payload read #1) leaves policy digest untouched + recovery.
        let sess_handle = run_command(
            &StartAuthSession {
                tpm_key: None,
                bind: EntityHandle::Handle(Handle::RH_NULL),
                nonce_caller: Tpm2bNonce::new(&[0x11; 16]).unwrap(),
                encrypted_salt: Tpm2bEncryptedSecret::default(),
                session_type: TpmSe::Policy,
                symmetric: None,
                auth_hash: TpmiAlgHash::Sha256,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap()
        .session_handle;
        let initial_digest = run_command(
            &PolicyGetDigest {
                policy_session: sess_handle,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap()
        .policy_digest
        .as_slice()
        .to_vec();

        engine.state().nv.index.inject_payload_read(1, storage_err);
        assert_eq!(
            run_command_with_sessions(
                &PolicyNV {
                    auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                    nv_index: nv_handle(data_idx),
                    policy_session: sess_handle,
                    operand_b: Tpm2bOperand::new(b"12345678").unwrap(),
                    offset: 0,
                    operation: TpmEo::Eq,
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp,
            ),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        let unchanged_digest = run_command(
            &PolicyGetDigest {
                policy_session: sess_handle,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap()
        .policy_digest
        .as_slice()
        .to_vec();
        assert_eq!(unchanged_digest, initial_digest);

        run_command_with_sessions(
            &PolicyNV {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_handle(data_idx),
                policy_session: sess_handle,
                operand_b: Tpm2bOperand::new(b"12345678").unwrap(),
                offset: 0,
                operation: TpmEo::Eq,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
    }
}

#[test]
fn nv_undefine_space_pre_mutation_recoverable_and_post_mutation_failure() {
    for (storage_err, expected_rc) in RECOVERABLE_CASES {
        let mut platform = FaultyPlatform;
        let mut state = State::default();
        let mut engine = start_engine(&mut platform, &mut state);

        let base = TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD;
        let regular = Handle(0x0100_0050);
        let orderly = Handle(0x0100_0051);
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            regular,
            TpmNt::Ordinary,
            base,
            8,
        )
        .unwrap();
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            orderly,
            TpmNt::Ordinary,
            base | TpmaNv::ORDERLY,
            8,
        )
        .unwrap();
        shutdown(&mut engine, TpmSu::State).unwrap();
        let saved_orderly = engine.state().nv.persistent.orderly_state;

        // Pre-mutation `undefine_space` failure (flush #0) returns recoverable error and keeps index.
        engine.state_mut().nv.index.inject_flush(0, 1, storage_err);
        assert_eq!(
            nv_undefine(&mut engine, regular),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.persistent.orderly_state, saved_orderly);
        assert!(engine.state().nv.index.get_metadata(regular.0).is_ok());

        // Recovery succeeds.
        nv_undefine(&mut engine, regular).unwrap();
        assert_eq!(
            engine.state().nv.index.get_metadata(regular.0),
            Err(StorageError::AccessDenied)
        );

        // Post-mutation `orderly_ram::save` failure (flush #1 after `undefine_space` flush #0
        // succeeded) MUST latch Failure Mode.
        engine.state_mut().nv.index.inject_flush(1, 1, storage_err);
        assert_eq!(
            nv_undefine(&mut engine, orderly),
            Err(ClientError::Tpm(TpmRc::FAILURE))
        );
        assert!(engine.state().failure.is_some());
    }
}

#[test]
fn clear_precheck_header_read_item_and_shutdown_preserve_recoverable_errors() {
    for (storage_err, expected_rc) in RECOVERABLE_CASES {
        let mut platform = FaultyPlatform;
        let mut state = State::default();
        let mut engine = start_engine(&mut platform, &mut state);

        let owner_idx = Handle(0x0100_0060);
        let plat_idx = Handle(0x0100_0061);
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            owner_idx,
            TpmNt::Ordinary,
            TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::ORDERLY,
            8,
        )
        .unwrap();
        define_index(
            &mut engine,
            Handle::RH_PLATFORM,
            plat_idx,
            TpmNt::Ordinary,
            TpmaNv::PPWRITE | TpmaNv::PPREAD,
            8,
        )
        .unwrap();
        nv_write(&mut engine, owner_idx, 0, b"orderly!").unwrap();

        // 1. `TPM2_Shutdown`: `orderly_ram::save` failing on `read_item` (payload read #0)
        //    and on `write_item(ORDERLY_RAM_HANDLE)` (flush #0) returns recoverable error
        //    without mutating `orderly_state` or latching Failure Mode.
        engine.state().nv.index.inject_payload_read(0, storage_err);
        assert_eq!(
            shutdown(&mut engine, TpmSu::State),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.persistent.orderly_state, None);

        engine.state_mut().nv.index.inject_flush(0, 1, storage_err);
        assert_eq!(
            shutdown(&mut engine, TpmSu::State),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.persistent.orderly_state, None);

        // Retry `TPM2_Shutdown(State)` succeeds once NV is available.
        shutdown(&mut engine, TpmSu::State).unwrap();
        assert_eq!(
            engine.state().nv.persistent.orderly_state,
            Some(OrderlyState::State {
                startup_locality: Locality::ZERO,
            })
        );

        // 2. `TPM2_Clear` precheck: `nv_read_index_header`'s `read_item` failing (payload read #0)
        //    leaves owner index, secrets, and `orderly_state` intact without Failure Mode.
        engine
            .state_mut()
            .nv
            .persistent
            .set_owner_auth(b"keep")
            .unwrap();
        let orig_seed = [0x5Au8; tpm2_engine::state::PRIMARY_SEED_SIZE];
        engine.state_mut().nv.persistent.sp_seed = orig_seed;

        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        engine.state().nv.index.inject_payload_read(0, storage_err);
        assert_eq!(
            run_command_with_sessions(
                &Clear {
                    auth_handle: Handle::RH_LOCKOUT,
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp,
            ),
            Err(ClientError::Tpm(expected_rc))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.persistent.owner_auth(), b"keep");
        assert_eq!(engine.state().nv.persistent.sp_seed, orig_seed);
        assert_eq!(
            engine.state().nv.persistent.orderly_state,
            Some(OrderlyState::State {
                startup_locality: Locality::ZERO,
            })
        );
        assert!(engine.state().nv.index.get_metadata(owner_idx.0).is_ok());

        // Retry `TPM2_Clear` succeeds once NV is available, deleting owner index and keeping platform index.
        run_command_with_sessions(
            &Clear {
                auth_handle: Handle::RH_LOCKOUT,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert_eq!(
            engine.state().nv.index.get_metadata(owner_idx.0),
            Err(StorageError::AccessDenied)
        );
        assert!(engine.state().nv.index.get_metadata(plat_idx.0).is_ok());
        assert_eq!(engine.state().nv.persistent.orderly_state, None);
    }
}

#[test]
fn orderly_counter_rollover_save_failure_latches_failure_mode() {
    let mut platform = FaultyPlatform;
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);

    let cnt = Handle(0x0100_0070);
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        cnt,
        TpmNt::Counter,
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::ORDERLY,
        8,
    )
    .unwrap();

    // Advance counter to 255 (one step before `MAX_ORDERLY_COUNT + 1 == 256` rollover).
    engine.state_mut().nv.persistent.max_counter = 254;
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command_with_sessions(
        &NVIncrement {
            auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
            nv_index: nv_handle(cnt),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(
        nv_read(&mut engine, cnt, 8, 0).unwrap(),
        255u64.to_be_bytes()
    );

    // On rollover to 256: flush #0 writes the incremented counter value, flush #1 is
    // `orderly_ram::save`. Failing flush #1 is post-mutation and MUST latch Failure Mode.
    engine
        .state_mut()
        .nv
        .index
        .inject_flush(1, 1, StorageError::Unavailable);
    assert_eq!(
        run_command_with_sessions(
            &NVIncrement {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_handle(cnt),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::FAILURE))
    );
    assert!(engine.state().failure.is_some());
}

#[test]
fn nv_undefine_counter_recoverable_error_rolls_back_max_counter() {
    let mut platform = FaultyPlatform;
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);

    let cnt = Handle(0x0100_0099);
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        cnt,
        TpmNt::Counter,
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        8,
    )
    .unwrap();

    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    for _ in 0..3 {
        run_command_with_sessions(
            &NVIncrement {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_handle(cnt),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
    }
    assert_eq!(engine.state().nv.persistent.max_counter, 0);

    // Inject a recoverable Unavailable error on `undefine_space`'s flash flush.
    engine
        .state_mut()
        .nv
        .index
        .inject_flush(0, 1, StorageError::Unavailable);
    assert_eq!(
        run_command_with_sessions(
            &NVUndefineSpace {
                auth_handle: Handle::RH_OWNER,
                nv_index: nv_handle(cnt),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::NV_UNAVAILABLE))
    );
    assert!(engine.state().failure.is_none());
    // Counter is still defined AND `max_counter` must be rolled back to 0.
    assert_eq!(engine.state().nv.persistent.max_counter, 0);
    assert_eq!(nv_read(&mut engine, cnt, 8, 0).unwrap(), 3u64.to_be_bytes());
}
