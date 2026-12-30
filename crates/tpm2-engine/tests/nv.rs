mod common;

use common::{SESSIONS, parse_error_response, raw_cmd};
use tpm2::commands::{
    NVDefineSpace, NVExtend, NVIncrement, NVRead, NVReadLock, NVReadPublic, NVSetBits,
    NVUndefineSpace, NVWrite, NVWriteLock, Shutdown, Startup,
};
use tpm2::crypto::{CryptoError, backend::Random, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    CommandHeader, EntityHandle, Handle, Locality, Marshal, Name, NvHandle, Tpm2b, Tpm2bAuth,
    Tpm2bDigest, Tpm2bMaxNvBuffer, TpmCc, TpmNt, TpmSu, TpmaNv, TpmiAlgHash, TpmsNvPublic, TpmtHa,
};
use tpm2_boringssl::BoringSsl as CryptoBackend;
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::manager::{RESERVED_SIZE, TOC_SIZE};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::nv::record::ORDERLY_RAM_HANDLE;
use tpm2_engine::nv::types::ItemMetadata;
use tpm2_engine::nv::{IndexState, StorageError};
use tpm2_engine::object::LoadedObject;
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{Nv, Session, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};

#[derive(Default)]
struct CryptoPlatform {
    load_calls: usize,
    store_calls: usize,
}

impl Platform for CryptoPlatform {
    type Crypto = CryptoBackend;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type PcrState = ();
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
    type SessionSlots = FixedSlots<Session, 4>;

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
        Ok(())
    }

    fn time_ms(&self) -> u64 {
        0
    }

    fn load_nv(&mut self, _nv: &mut Nv<Self>) -> Result<(), StorageError> {
        self.load_calls += 1;
        Ok(())
    }

    fn store_nv(&mut self, _nv: &Nv<Self>) -> Result<(), StorageError> {
        self.store_calls += 1;
        Ok(())
    }

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
    }
}

fn start_engine<'a>(
    platform: &'a mut CryptoPlatform,
    state: &'a mut State<CryptoPlatform>,
    startup_type: TpmSu,
) -> Engine<'a, CryptoPlatform> {
    let mut engine = Engine::init(platform, state);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Startup { startup_type }, &mut engine, &mut rsp).unwrap();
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
    engine: &mut Engine<'_, CryptoPlatform>,
    auth_handle: Handle,
    nv_index: Handle,
    nt: TpmNt,
    extra_attrs: TpmaNv,
    data_size: u16,
) -> Result<(), ClientError<tpm2_engine::ResponseBufferTooSmall>> {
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

#[test]
fn nv_define_read_public_write_read_and_undefine() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
    assert_eq!(engine.platform().load_calls, 1);
    assert!(engine.platform().store_calls >= 1);

    let idx = Handle(0x0100_0001);
    let attrs = TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD;
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        idx,
        TpmNt::Ordinary,
        attrs,
        16,
    )
    .unwrap();

    // Redefining the same handle fails with NV_DEFINED.
    let err = define_index(
        &mut engine,
        Handle::RH_OWNER,
        idx,
        TpmNt::Ordinary,
        attrs,
        16,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::NV_DEFINED));

    // NV_ReadPublic returns matching public area and SHA-256 Name.
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let pub_rsp = run_command(
        &NVReadPublic {
            nv_index: nv_handle(idx),
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(pub_rsp.nv_public.0.nv_index, idx);
    assert_eq!(pub_rsp.nv_public.0.data_size, 16);
    assert!(!pub_rsp.nv_public.0.attributes.contains(TpmaNv::WRITTEN));
    let mut pub_wire = [0u8; TpmsNvPublic::MAX_SIZE];
    let pub_len = pub_rsp.nv_public.0.marshal(&mut pub_wire);
    let mut expected_name = [0u8; 32];
    let ha = hash::<CryptoBackend>(
        TpmiAlgHash::Sha256,
        &[&pub_wire[..pub_len]],
        &mut expected_name,
    )
    .unwrap();
    assert_eq!(pub_rsp.nv_name, Name::Digest(ha));

    // Reading before first write returns NV_UNINITIALIZED.
    let err = run_command_with_sessions(
        &NVRead {
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx),
            size: 4,
            offset: 0,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::NV_UNINITIALIZED));

    // Partial first write at offset 4 leaves unwritten bytes at 0xFF (non-orderly erase value).
    run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx),
            data: Tpm2bMaxNvBuffer::new(b"ABCD").unwrap(),
            offset: 4,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    let read_rsp = run_command_with_sessions(
        &NVRead {
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx),
            size: 16,
            offset: 0,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let mut expected = [0xFFu8; 16];
    expected[4..8].copy_from_slice(b"ABCD");
    assert_eq!(read_rsp.data.as_slice(), &expected);

    // Out-of-range write returns NV_RANGE; offset > data_size returns VALUE + P2.
    let err = run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx),
            data: Tpm2bMaxNvBuffer::new(b"12345").unwrap(),
            offset: 12,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::NV_RANGE));

    let err = run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx),
            data: Tpm2bMaxNvBuffer::new(b"").unwrap(),
            offset: 17,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(2)))
    );

    // Platform-created index cannot be undefined by owner.
    let plat_idx = Handle(0x0100_0002);
    define_index(
        &mut engine,
        Handle::RH_PLATFORM,
        plat_idx,
        TpmNt::Ordinary,
        TpmaNv::PPWRITE | TpmaNv::PPREAD | TpmaNv::WRITEALL,
        8,
    )
    .unwrap();
    // WRITEALL rejects partial write.
    let err = run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::PLATFORM,
            nv_index: nv_handle(plat_idx),
            data: Tpm2bMaxNvBuffer::new(b"1234").unwrap(),
            offset: 0,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::NV_RANGE));

    let err = run_command_with_sessions(
        &NVUndefineSpace {
            auth_handle: Handle::RH_OWNER,
            nv_index: nv_handle(plat_idx),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::NV_AUTHORIZATION));

    // Undefining both indices succeeds and makes them inaccessible.
    run_command_with_sessions(
        &NVUndefineSpace {
            auth_handle: Handle::RH_OWNER,
            nv_index: nv_handle(idx),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    run_command_with_sessions(
        &NVUndefineSpace {
            auth_handle: Handle::RH_PLATFORM,
            nv_index: nv_handle(plat_idx),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let err = run_command(
        &NVReadPublic {
            nv_index: nv_handle(idx),
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1)))
    );
}

#[test]
fn nv_counter_bits_extend_and_orderly_counter_recovery() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    let ctr_idx = Handle(0x0100_0010);
    let bits_idx = Handle(0x0100_0011);
    let ext_idx = Handle(0x0100_0012);
    let ord_ctr_idx = Handle(0x0100_0013);
    let rw = TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD;

    {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);

        // 1. Counter: starts at 1, increments to 2, undefining preserves max_counter.
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            ctr_idx,
            TpmNt::Counter,
            rw,
            8,
        )
        .unwrap();
        for _ in 0..2 {
            run_command_with_sessions(
                &NVIncrement {
                    auth_handle: EntityHandle::OWNER,
                    nv_index: nv_handle(ctr_idx),
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap();
        }
        let r = run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(ctr_idx),
                size: 8,
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        assert_eq!(u64::from_be_bytes(r.data.as_slice().try_into().unwrap()), 2);
        run_command_with_sessions(
            &NVUndefineSpace {
                auth_handle: Handle::RH_OWNER,
                nv_index: nv_handle(ctr_idx),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        // New counter starts from max_counter + 1 = 3.
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            ctr_idx,
            TpmNt::Counter,
            rw,
            8,
        )
        .unwrap();
        run_command_with_sessions(
            &NVIncrement {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(ctr_idx),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        let r = run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(ctr_idx),
                size: 8,
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        assert_eq!(u64::from_be_bytes(r.data.as_slice().try_into().unwrap()), 3);

        // 2. Bits: bitwise OR from 0.
        define_index(&mut engine, Handle::RH_OWNER, bits_idx, TpmNt::Bits, rw, 8).unwrap();
        run_command_with_sessions(
            &NVSetBits {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(bits_idx),
                bits: 0x0000_0000_0000_00A5,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        run_command_with_sessions(
            &NVSetBits {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(bits_idx),
                bits: 0x1000_0000_0000_0050,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        let r = run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(bits_idx),
                size: 8,
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        assert_eq!(
            u64::from_be_bytes(r.data.as_slice().try_into().unwrap()),
            0x1000_0000_0000_00F5
        );

        // 3. Extend: SHA256(0^32 || "ev1").
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            ext_idx,
            TpmNt::Extend,
            rw,
            32,
        )
        .unwrap();
        run_command_with_sessions(
            &NVExtend {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(ext_idx),
                data: Tpm2bMaxNvBuffer::new(b"ev1").unwrap(),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        let mut expected_ext = [0u8; 32];
        hash::<CryptoBackend>(
            TpmiAlgHash::Sha256,
            &[&[0u8; 32], b"ev1"],
            &mut expected_ext,
        )
        .unwrap();
        let r = run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(ext_idx),
                size: 32,
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        assert_eq!(r.data.as_slice(), &expected_ext);

        // 4. Orderly counter: first write saves to orderly RAM (value = 3),
        //    next increment (value = 4) is RAM-only; unorderly reboot recovers
        //    to `3 | 0xFF = 0xFF` (Spec Bug 7 / Part 1 §34.2.6.3).
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            ord_ctr_idx,
            TpmNt::Counter,
            rw | TpmaNv::ORDERLY,
            8,
        )
        .unwrap();
        run_command_with_sessions(
            &NVIncrement {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(ord_ctr_idx),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        run_command_with_sessions(
            &NVIncrement {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(ord_ctr_idx),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
    }

    // Unorderly reboot (no Shutdown): orderly counter recovers to `3 | 0xFF = 255`.
    {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        let r = run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(ord_ctr_idx),
                size: 8,
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        assert_eq!(
            u64::from_be_bytes(r.data.as_slice().try_into().unwrap()),
            0xFF
        );
    }
}

#[test]
fn nv_write_lock_read_lock_and_startup_lifecycle() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    let stclear_idx = Handle(0x0100_0020);
    let perm_idx = Handle(0x0100_0021);
    let rw = TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD;

    {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            stclear_idx,
            TpmNt::Ordinary,
            rw | TpmaNv::WRITE_STCLEAR | TpmaNv::READ_STCLEAR,
            8,
        )
        .unwrap();
        define_index(
            &mut engine,
            Handle::RH_OWNER,
            perm_idx,
            TpmNt::Ordinary,
            rw | TpmaNv::WRITEDEFINE,
            8,
        )
        .unwrap();

        // ReadLock is allowed even on an unwritten index and is idempotent.
        run_command_with_sessions(
            &NVReadLock {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(stclear_idx),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        run_command_with_sessions(
            &NVReadLock {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(stclear_idx),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        // Write both indices, then WriteLock both (and verify idempotency).
        for idx in [stclear_idx, perm_idx] {
            run_command_with_sessions(
                &NVWrite {
                    auth_handle: EntityHandle::OWNER,
                    nv_index: nv_handle(idx),
                    data: Tpm2bMaxNvBuffer::new(b"12345678").unwrap(),
                    offset: 0,
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap();
            run_command_with_sessions(
                &NVWriteLock {
                    auth_handle: EntityHandle::OWNER,
                    nv_index: nv_handle(idx),
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap();
            run_command_with_sessions(
                &NVWriteLock {
                    auth_handle: EntityHandle::OWNER,
                    nv_index: nv_handle(idx),
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap();
        }

        // Subsequent write and read fail with NV_LOCKED.
        let err = run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(stclear_idx),
                data: Tpm2bMaxNvBuffer::new(b"xxxxxxxx").unwrap(),
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::NV_LOCKED));

        let err = run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(stclear_idx),
                size: 8,
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::NV_LOCKED));

        run_command(
            &Shutdown {
                shutdown_type: TpmSu::State,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
    }

    // TPM Resume preserves both READLOCKED and WRITE_STCLEAR locks.
    {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::State);
        let err = run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(stclear_idx),
                size: 8,
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::NV_LOCKED));
        run_command(
            &Shutdown {
                shutdown_type: TpmSu::Clear,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
    }

    // TPM Reset clears READLOCKED and WRITE_STCLEAR, but keeps WRITEDEFINE locked.
    {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        let r = run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(stclear_idx),
                size: 8,
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        assert_eq!(r.data.as_slice(), b"12345678");

        run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(stclear_idx),
                data: Tpm2bMaxNvBuffer::new(b"updated!").unwrap(),
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        let err = run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(perm_idx),
                data: Tpm2bMaxNvBuffer::new(b"blocked!").unwrap(),
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::NV_LOCKED));
    }
}

#[test]
fn nv_define_space_rejects_unsupported_hash() {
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

    let err = run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::new(b"").unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: Handle(0x0100_0050),
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
                auth_policy: Tpm2bDigest::new(b"").unwrap(),
                data_size: 8,
            }),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HASH.with(Position::parameter(2)))
    );
}

#[test]
fn nv_session_authorization() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    let idx = Handle(0x0100_0040);

    // 1. Missing session on an authorized NV command returns AUTH_MISSING.
    let err = run_command(
        &NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::new(b"secret").unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: idx,
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::AUTHWRITE | TpmaNv::AUTHREAD,
                auth_policy: Tpm2bDigest::new(b"").unwrap(),
                data_size: 8,
            }),
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_MISSING));

    // 2. Wrong owner password returns BAD_AUTH + S1 (TPM_RH_OWNER is DA-exempt).
    let err = run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::new(b"secret").unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: idx,
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::AUTHWRITE | TpmaNv::AUTHREAD,
                auth_policy: Tpm2bDigest::new(b"").unwrap(),
                data_size: 8,
            }),
        },
        PasswordSession::new(b"wrong-owner").unwrap(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1)))
    );

    // 3. Define index with custom authValue (with trailing zeros stripped per spec).
    run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::new(b"secret\0\0").unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: idx,
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::AUTHWRITE | TpmaNv::AUTHREAD,
                auth_policy: Tpm2bDigest::new(b"").unwrap(),
                data_size: 8,
            }),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    // 4. Self-authorization with wrong index password fails with AUTH_FAIL + S1.
    let err = run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::Handle(idx),
            nv_index: nv_handle(idx),
            data: Tpm2bMaxNvBuffer::new(b"12345678").unwrap(),
            offset: 0,
        },
        PasswordSession::new(b"bad").unwrap(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::AUTH_FAIL.with(Position::session(1)))
    );

    // 5. Self-authorization with matching password (trailing zeros stripped) succeeds.
    run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::Handle(idx),
            nv_index: nv_handle(idx),
            data: Tpm2bMaxNvBuffer::new(b"12345678").unwrap(),
            offset: 0,
        },
        PasswordSession::new(b"secret").unwrap(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    let read_rsp = run_command_with_sessions(
        &NVRead {
            auth_handle: EntityHandle::Handle(idx),
            nv_index: nv_handle(idx),
            size: 8,
            offset: 0,
        },
        PasswordSession::new(b"secret\0").unwrap(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(read_rsp.data.as_slice(), b"12345678");

    // 7. Self-authorization without AUTHWRITE/AUTHREAD returns AUTH_UNAVAILABLE.
    let owner_only = Handle(0x0100_0041);
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        owner_only,
        TpmNt::Ordinary,
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        8,
    )
    .unwrap();
    let err = run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::Handle(owner_only),
            nv_index: nv_handle(owner_only),
            data: Tpm2bMaxNvBuffer::new(b"12345678").unwrap(),
            offset: 0,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE));
}

#[test]
fn nv_protocol_edge_cases_sessions_da_hierarchy_and_mismatched_auth() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    state.nv.persistent.set_owner_auth(b"owner").unwrap();
    state.nv.clear.set_platform_auth(b"plat").unwrap();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    let idx_a = Handle(0x0100_0050);
    let idx_b = Handle(0x0100_0051);
    let idx_noda = Handle(0x0100_0052);
    let missing_idx = Handle(0x0100_005F);

    // Define idx_a (DA-protected, AUTHWRITE|AUTHREAD|WRITEDEFINE|READ_STCLEAR),
    // idx_b (OWNERWRITE|OWNERREAD|WRITEDEFINE|READ_STCLEAR),
    // idx_noda (NO_DA|AUTHWRITE|AUTHREAD).
    for (idx, attrs, auth) in [
        (
            idx_a,
            TpmaNv::AUTHWRITE | TpmaNv::AUTHREAD | TpmaNv::WRITEDEFINE | TpmaNv::READ_STCLEAR,
            b"passA".as_slice(),
        ),
        (
            idx_b,
            TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::WRITEDEFINE | TpmaNv::READ_STCLEAR,
            b"".as_slice(),
        ),
        (
            idx_noda,
            TpmaNv::NO_DA | TpmaNv::AUTHWRITE | TpmaNv::AUTHREAD,
            b"passN".as_slice(),
        ),
    ] {
        run_command_with_sessions(
            &NVDefineSpace {
                auth_handle: Handle::RH_OWNER,
                auth: Tpm2bAuth::new(auth).unwrap(),
                public_info: Tpm2b(TpmsNvPublic {
                    nv_index: idx,
                    name_alg: TpmiAlgHash::Sha256,
                    attributes: attrs,
                    auth_policy: Tpm2bDigest::new(b"").unwrap(),
                    data_size: 8,
                }),
            },
            PasswordSession::new(b"owner").unwrap(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
    }

    // 1. DA-exempt handles (RH_PLATFORM, NO_DA index) return BAD_AUTH,
    //    whereas DA-enabled index returns AUTH_FAIL.
    let err = run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_PLATFORM,
            auth: Tpm2bAuth::new(b"").unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: Handle(0x0180_0001),
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::PLATFORMCREATE | TpmaNv::PPWRITE | TpmaNv::PPREAD,
                auth_policy: Tpm2bDigest::new(b"").unwrap(),
                data_size: 8,
            }),
        },
        PasswordSession::new(b"wrong").unwrap(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1)))
    );

    let err = run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::Handle(idx_noda),
            nv_index: nv_handle(idx_noda),
            data: Tpm2bMaxNvBuffer::new(b"12345678").unwrap(),
            offset: 0,
        },
        PasswordSession::new(b"wrong").unwrap(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1)))
    );

    // 2. Extraneous TPM_RS_PW sessions return TPM_RC_ATTRIBUTES + Sx across 0- and 1-auth commands.
    let err = run_command_with_sessions(
        &NVReadPublic {
            nv_index: nv_handle(idx_a),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::session(1)))
    );

    let err = run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::Handle(idx_a),
            nv_index: nv_handle(idx_a),
            data: Tpm2bMaxNvBuffer::new(b"12345678").unwrap(),
            offset: 0,
        },
        (
            PasswordSession::new(b"passA").unwrap(),
            PasswordSession::default(),
        ),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::session(2)))
    );

    // 3. Mismatched NV authHandle checks existence, password, and authorization even on locked indices.
    run_command_with_sessions(
        &NVWriteLock {
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx_b),
        },
        PasswordSession::new(b"owner").unwrap(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    run_command_with_sessions(
        &NVReadLock {
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx_b),
        },
        PasswordSession::new(b"owner").unwrap(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    for lock_write in [true, false] {
        // Non-existent mismatched authHandle -> HANDLE + H1.
        let err = if lock_write {
            run_command_with_sessions(
                &NVWriteLock {
                    auth_handle: EntityHandle::Handle(missing_idx),
                    nv_index: nv_handle(idx_b),
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err()
        } else {
            run_command_with_sessions(
                &NVReadLock {
                    auth_handle: EntityHandle::Handle(missing_idx),
                    nv_index: nv_handle(idx_b),
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err()
        };
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1)))
        );

        // Wrong password for accessible mismatched authHandle -> AUTH_FAIL + S1.
        let err = if lock_write {
            run_command_with_sessions(
                &NVWriteLock {
                    auth_handle: EntityHandle::Handle(idx_a),
                    nv_index: nv_handle(idx_b),
                },
                PasswordSession::new(b"wrong").unwrap(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err()
        } else {
            run_command_with_sessions(
                &NVReadLock {
                    auth_handle: EntityHandle::Handle(idx_a),
                    nv_index: nv_handle(idx_b),
                },
                PasswordSession::new(b"wrong").unwrap(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err()
        };
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::AUTH_FAIL.with(Position::session(1)))
        );

        // Correct password for mismatched authHandle on already-locked idx_b -> NV_AUTHORIZATION.
        let err = if lock_write {
            run_command_with_sessions(
                &NVWriteLock {
                    auth_handle: EntityHandle::Handle(idx_a),
                    nv_index: nv_handle(idx_b),
                },
                PasswordSession::new(b"passA").unwrap(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err()
        } else {
            run_command_with_sessions(
                &NVReadLock {
                    auth_handle: EntityHandle::Handle(idx_a),
                    nv_index: nv_handle(idx_b),
                },
                PasswordSession::new(b"passA").unwrap(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err()
        };
        assert_eq!(err, ClientError::Tpm(TpmRc::NV_AUTHORIZATION));
    }

    // 4. sh_enable == false rejects RH_OWNER with HIERARCHY + Hx before session auth.
    engine.state_mut().nv.clear.sh_enable = false;
    let err = run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::new(b"").unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: Handle(0x0100_0060),
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
                auth_policy: Tpm2bDigest::new(b"").unwrap(),
                data_size: 8,
            }),
        },
        PasswordSession::new(b"wrong").unwrap(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HIERARCHY.with(Position::handle(1)))
    );

    let err = run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx_b),
            data: Tpm2bMaxNvBuffer::new(b"12345678").unwrap(),
            offset: 0,
        },
        PasswordSession::new(b"wrong").unwrap(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HIERARCHY.with(Position::handle(1)))
    );
}

#[test]
fn external_nv_auth_handle_rejected_without_failure_mode() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    let idx = Handle(0x0100_0070);
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        idx,
        TpmNt::Ordinary,
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::WRITEDEFINE | TpmaNv::READ_STCLEAR,
        8,
    )
    .unwrap();

    let external_nv = EntityHandle::Handle(Handle(0x1100_0000));

    let results = [
        (
            "NVWrite",
            run_command_with_sessions(
                &NVWrite {
                    auth_handle: external_nv,
                    nv_index: nv_handle(idx),
                    data: Tpm2bMaxNvBuffer::new(b"12345678").unwrap(),
                    offset: 0,
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err(),
            Position::handle(1),
        ),
        (
            "NVIncrement",
            run_command_with_sessions(
                &NVIncrement {
                    auth_handle: external_nv,
                    nv_index: nv_handle(idx),
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err(),
            Position::handle(1),
        ),
        (
            "NVExtend",
            run_command_with_sessions(
                &NVExtend {
                    auth_handle: external_nv,
                    nv_index: nv_handle(idx),
                    data: Tpm2bMaxNvBuffer::new(b"abcd").unwrap(),
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err(),
            Position::handle(1),
        ),
        (
            "NVSetBits",
            run_command_with_sessions(
                &NVSetBits {
                    auth_handle: external_nv,
                    nv_index: nv_handle(idx),
                    bits: 1,
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err(),
            Position::handle(1),
        ),
        (
            "NVWriteLock",
            run_command_with_sessions(
                &NVWriteLock {
                    auth_handle: external_nv,
                    nv_index: nv_handle(idx),
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err(),
            Position::handle(1),
        ),
        (
            "NVRead",
            run_command_with_sessions(
                &NVRead {
                    auth_handle: external_nv,
                    nv_index: nv_handle(idx),
                    size: 4,
                    offset: 0,
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err(),
            Position::handle(1),
        ),
        (
            "NVReadLock",
            run_command_with_sessions(
                &NVReadLock {
                    auth_handle: external_nv,
                    nv_index: nv_handle(idx),
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err(),
            Position::handle(1),
        ),
    ];

    for (name, err, pos) in results {
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::VALUE.with(pos)),
            "{name} should reject ExternalNV with VALUE"
        );
        assert!(
            engine.state().failure.is_none(),
            "{name} must not latch sticky failure mode"
        );
    }

    // Confirm the engine continues executing normal commands afterwards.
    let pub_rsp = run_command(
        &NVReadPublic {
            nv_index: nv_handle(idx),
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(pub_rsp.nv_public.0.nv_index, idx);
}

fn seed_raw_nv_index(
    storage: &mut impl IndexState,
    nv_index: Handle,
    attributes: TpmaNv,
    auth: &[u8],
    data: &[u8],
) {
    let auth_2b = Tpm2bAuth::new(auth).unwrap();
    let pub_info = Tpm2b(TpmsNvPublic {
        nv_index,
        name_alg: TpmiAlgHash::Sha256,
        attributes,
        auth_policy: Tpm2bDigest::new(b"").unwrap(),
        data_size: data.len() as u16,
    });
    let mut auth_buf = [0u8; Tpm2bAuth::MAX_SIZE];
    let auth_len = auth_2b.marshal(&mut auth_buf);
    let mut pub_buf = [0u8; tpm2::Tpm2bNvPublic::MAX_SIZE];
    let pub_len = pub_info.marshal(&mut pub_buf);
    let total = auth_len + pub_len + data.len();

    storage
        .define_space(nv_index.0, total as u16, attributes.bits())
        .unwrap();
    storage
        .write_item(nv_index.0, 0, &auth_buf[..auth_len])
        .unwrap();
    storage
        .write_item(nv_index.0, auth_len as u16, &pub_buf[..pub_len])
        .unwrap();
    storage
        .write_item(nv_index.0, (auth_len + pub_len) as u16, data)
        .unwrap();
}

#[test]
fn nv_define_space_validates_pin_indices_and_blocks_unavailable_pin_self_auth() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    // 1. Valid PinFail (with NO_DA, 8B) and PinPass (8B) definitions succeed;
    //    wrong sizes return SIZE + P2 and forbidden attributes return ATTRIBUTES + P2.
    for (nt, extra, idx) in [
        (
            TpmNt::PinFail,
            TpmaNv::NO_DA | TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::READ_STCLEAR,
            Handle(0x0100_0080),
        ),
        (
            TpmNt::PinPass,
            TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::READ_STCLEAR,
            Handle(0x0100_0081),
        ),
    ] {
        define_index(&mut engine, Handle::RH_OWNER, idx, nt, extra, 8).unwrap();
    }

    for (nt, extra, data_size, expected_rc, idx) in [
        (
            TpmNt::PinFail,
            TpmaNv::NO_DA | TpmaNv::OWNERWRITE | TpmaNv::AUTHREAD,
            4,
            TpmRc::SIZE.with(Position::parameter(2)),
            Handle(0x0100_0082),
        ),
        (
            TpmNt::PinPass,
            TpmaNv::OWNERWRITE | TpmaNv::AUTHREAD,
            4,
            TpmRc::SIZE.with(Position::parameter(2)),
            Handle(0x0100_0083),
        ),
        (
            TpmNt::PinFail,
            TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
            8,
            TpmRc::ATTRIBUTES.with(Position::parameter(2)),
            Handle(0x0100_0088),
        ),
        (
            TpmNt::PinPass,
            TpmaNv::AUTHWRITE | TpmaNv::OWNERREAD,
            8,
            TpmRc::ATTRIBUTES.with(Position::parameter(2)),
            Handle(0x0100_0089),
        ),
    ] {
        let err =
            define_index(&mut engine, Handle::RH_OWNER, idx, nt, extra, data_size).unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(expected_rc),
            "unexpected error for {nt:?} (data_size={data_size})"
        );
    }

    // 2. Unwritten or exhausted (`pinCount >= pinLimit`) PinFail and PinPass
    //    indices fail closed with AUTH_UNAVAILABLE before password comparison
    //    or lock persistence.
    let cases = [
        (
            Handle(0x0100_0084),
            TpmaNv::from(TpmNt::PinFail)
                | TpmaNv::NO_DA
                | TpmaNv::OWNERWRITE
                | TpmaNv::READ_STCLEAR,
        ),
        (
            Handle(0x0100_0085),
            TpmaNv::from(TpmNt::PinFail)
                | TpmaNv::NO_DA
                | TpmaNv::OWNERWRITE
                | TpmaNv::AUTHREAD
                | TpmaNv::WRITTEN
                | TpmaNv::READ_STCLEAR,
        ),
        (
            Handle(0x0100_0086),
            TpmaNv::from(TpmNt::PinPass) | TpmaNv::OWNERWRITE | TpmaNv::READ_STCLEAR,
        ),
        (
            Handle(0x0100_0087),
            TpmaNv::from(TpmNt::PinPass)
                | TpmaNv::OWNERWRITE
                | TpmaNv::AUTHREAD
                | TpmaNv::WRITTEN
                | TpmaNv::READ_STCLEAR,
        ),
    ];

    for (idx, attrs) in cases {
        // Exhausted pinCount == pinLimit == 0 (`[0u8; 8]`).
        seed_raw_nv_index(
            &mut engine.state_mut().nv.index,
            idx,
            attrs,
            b"pin-secret",
            &[0u8; 8],
        );

        for pw in [b"pin-secret".as_slice(), b"wrong".as_slice()] {
            let err = run_command_with_sessions(
                &NVRead {
                    auth_handle: EntityHandle::Handle(idx),
                    nv_index: nv_handle(idx),
                    size: 8,
                    offset: 0,
                },
                PasswordSession::new(pw).unwrap(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err();
            assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE));

            let err = run_command_with_sessions(
                &NVReadLock {
                    auth_handle: EntityHandle::Handle(idx),
                    nv_index: nv_handle(idx),
                },
                PasswordSession::new(pw).unwrap(),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err();
            assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE));
        }

        // Verify NV_ReadLock did not persist READLOCKED.
        let pub_rsp = run_command(
            &NVReadPublic {
                nv_index: nv_handle(idx),
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        assert!(!pub_rsp.nv_public.0.attributes.contains(TpmaNv::READLOCKED));
    }
}

#[test]
fn nv_define_space_supports_max_nv_index_size_on_empty_tpm() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    let idx = Handle(0x0100_0090);
    let attrs = TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD;

    // 2049 bytes exceeds MAX_NV_INDEX_SIZE (2048) -> SIZE + P2.
    let err = define_index(
        &mut engine,
        Handle::RH_OWNER,
        idx,
        TpmNt::Ordinary,
        attrs,
        2049,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(2)))
    );

    // Full 2048-byte Ordinary index must fit on an empty TPM.
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        idx,
        TpmNt::Ordinary,
        attrs,
        2048,
    )
    .unwrap();

    let first_half = [0xA5u8; 1024];
    let second_half = [0x5Au8; 1024];
    run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx),
            data: Tpm2bMaxNvBuffer::new(&first_half).unwrap(),
            offset: 0,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx),
            data: Tpm2bMaxNvBuffer::new(&second_half).unwrap(),
            offset: 1024,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    let r0 = run_command_with_sessions(
        &NVRead {
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx),
            size: 1024,
            offset: 0,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(r0.data.as_slice(), &first_half);

    let r1 = run_command_with_sessions(
        &NVRead {
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx),
            size: 1024,
            offset: 1024,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(r1.data.as_slice(), &second_half);
}

#[derive(Default)]
struct FaultingOrderlyRamStorage<const OUT_OF_BOUNDS: bool> {
    inner: RamStorageMock<{ NV_MEMORY_SIZE as usize }>,
}

impl<const OUT_OF_BOUNDS: bool> IndexState for FaultingOrderlyRamStorage<OUT_OF_BOUNDS> {
    fn nv_capacity(&self) -> usize {
        self.inner.nv_capacity()
    }

    fn read_reserved(&self, offset: usize, buf: &mut [u8]) -> Result<(), StorageError> {
        self.inner.read_reserved(offset, buf)
    }

    fn write_reserved(&mut self, offset: usize, data: &[u8]) -> Result<(), StorageError> {
        self.inner.write_reserved(offset, data)
    }

    fn items(&self) -> Result<[ItemMetadata; tpm2_engine::nv::manager::MAX_ITEMS], StorageError> {
        self.inner.items()
    }

    fn define_space(
        &mut self,
        handle: u32,
        size: u16,
        attributes: u32,
    ) -> Result<(), StorageError> {
        if handle == ORDERLY_RAM_HANDLE {
            return Err(if OUT_OF_BOUNDS {
                StorageError::OutOfBounds
            } else {
                StorageError::HardwareError
            });
        }
        self.inner.define_space(handle, size, attributes)
    }

    fn undefine_space(&mut self, handle: u32) -> Result<(), StorageError> {
        self.inner.undefine_space(handle)
    }

    fn resize_item(&mut self, handle: u32, new_size: u16) -> Result<(), StorageError> {
        self.inner.resize_item(handle, new_size)
    }

    fn write_item(&mut self, handle: u32, offset: u16, data: &[u8]) -> Result<(), StorageError> {
        self.inner.write_item(handle, offset, data)
    }

    fn read_item(&self, handle: u32, offset: u16, buf: &mut [u8]) -> Result<(), StorageError> {
        self.inner.read_item(handle, offset, buf)
    }

    fn get_metadata(&self, handle: u32) -> Result<ItemMetadata, StorageError> {
        self.inner.get_metadata(handle)
    }
}

#[derive(Default)]
struct SmallStoragePlatform;

impl Platform for SmallStoragePlatform {
    type Crypto = CryptoBackend;
    // Passes `nv_capacity::scan` (>= NV_MEMORY_SIZE) but fails `ORDERLY_RAM_HANDLE`
    // allocation with `StorageError::OutOfBounds` inside `orderly_ram::save`.
    type IndexData = FaultingOrderlyRamStorage<true>;
    type PcrState = ();
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
    type SessionSlots = FixedSlots<Session, 0>;

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
        Ok(())
    }

    fn time_ms(&self) -> u64 {
        0
    }

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
    }
}

#[derive(Default)]
struct FaultingOrderlyPlatform;

impl Platform for FaultingOrderlyPlatform {
    type Crypto = CryptoBackend;
    type IndexData = FaultingOrderlyRamStorage<false>;
    type PcrState = ();
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
    type SessionSlots = FixedSlots<Session, 0>;

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
        Ok(())
    }

    fn time_ms(&self) -> u64 {
        0
    }

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
    }
}

#[test]
fn nv_define_space_orderly_save_failure_rolls_back_and_maps_out_of_bounds() {
    // 1. StorageError::OutOfBounds in orderly_ram::save rolls back the new index
    //    and returns NV_SPACE without latching sticky failure mode.
    let mut platform = SmallStoragePlatform;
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

    let orderly_idx = Handle(0x0100_0091);
    let err = run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::new(b"").unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: orderly_idx,
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::ORDERLY,
                auth_policy: Tpm2bDigest::new(b"").unwrap(),
                data_size: 16,
            }),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::NV_SPACE));
    assert!(engine.state().failure.is_none());
    assert_eq!(
        engine.state().nv.index.get_metadata(orderly_idx.0),
        Err(StorageError::AccessDenied)
    );

    // Non-orderly index and Shutdown(Clear) continue working cleanly on the
    // constrained backing store.
    let plain_idx = Handle(0x0100_0092);
    run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::new(b"").unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: plain_idx,
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
                auth_policy: Tpm2bDigest::new(b"").unwrap(),
                data_size: 16,
            }),
        },
        PasswordSession::default(),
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

    // 2. StorageError::HardwareError in orderly_ram::save still rolls back the
    //    newly defined index while returning FAILURE and latching failure mode.
    let mut fault_platform = FaultingOrderlyPlatform;
    let mut fault_state = State::default();
    let mut fault_engine = Engine::init(&mut fault_platform, &mut fault_state);
    run_command(
        &Startup {
            startup_type: TpmSu::Clear,
        },
        &mut fault_engine,
        &mut rsp_buf,
    )
    .unwrap();

    let err = run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::new(b"").unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: orderly_idx,
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::ORDERLY,
                auth_policy: Tpm2bDigest::new(b"").unwrap(),
                data_size: 16,
            }),
        },
        PasswordSession::default(),
        &mut fault_engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::FAILURE));
    assert!(fault_engine.state().failure.is_some());
    assert_eq!(
        fault_engine.state().nv.index.get_metadata(orderly_idx.0),
        Err(StorageError::AccessDenied)
    );
}

#[test]
fn nv_session_area_validation_rcs() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);

    let nv_idx = Handle(0x0100_0070);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::new(b"").unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: nv_idx,
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::WRITEDEFINE,
                auth_policy: Tpm2bDigest::new(b"").unwrap(),
                data_size: 8,
            }),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    let exec_nv_write_lock_raw = |engine: &mut Engine<'_, CryptoPlatform>, session_tail: &[u8]| {
        let mut body = Vec::with_capacity(8 + session_tail.len());
        body.extend_from_slice(&Handle::RH_OWNER.0.to_be_bytes());
        body.extend_from_slice(&nv_idx.0.to_be_bytes());
        body.extend_from_slice(session_tail);
        let cmd = raw_cmd(
            SESSIONS,
            (CommandHeader::MAX_SIZE + body.len()) as u32,
            TpmCc::NVWriteLock,
            &body,
        );
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        parse_error_response(engine.execute_command(Locality::ZERO, &cmd, &mut rsp))
    };

    // 1. Truncated authorizationSize -> bare INSUFFICIENT.
    assert_eq!(
        exec_nv_write_lock_raw(&mut engine, &[0x00, 0x00]),
        TpmRc::INSUFFICIENT.to_rc()
    );

    // 2. authorizationSize < 9 (0, 4, 8) or exceeding remaining bytes -> AUTHSIZE.
    for bad_size in [0u32, 4, 8] {
        let mut tail = bad_size.to_be_bytes().to_vec();
        tail.resize(4 + bad_size as usize, 0);
        assert_eq!(exec_nv_write_lock_raw(&mut engine, &tail), TpmRc::AUTHSIZE);
    }
    assert_eq!(
        exec_nv_write_lock_raw(&mut engine, &9u32.to_be_bytes()),
        TpmRc::AUTHSIZE
    );

    // 3. Invalid session handle type -> VALUE + S1.
    let mut bad_handle = Vec::new();
    bad_handle.extend_from_slice(&9u32.to_be_bytes());
    bad_handle.extend_from_slice(&0x8000_0000u32.to_be_bytes());
    bad_handle.extend_from_slice(&[0, 0, 0, 0, 0]);
    assert_eq!(
        exec_nv_write_lock_raw(&mut engine, &bad_handle),
        TpmRc::VALUE.with(Position::session(1))
    );

    // 4. Unloaded HMAC / policy session handles -> REFERENCE_S0 (S1) / REFERENCE_S1 (S2).
    for handle in [0x0200_0000u32, 0x0300_0000u32] {
        let mut unloaded_s1 = Vec::new();
        unloaded_s1.extend_from_slice(&9u32.to_be_bytes());
        unloaded_s1.extend_from_slice(&handle.to_be_bytes());
        unloaded_s1.extend_from_slice(&[0, 0, 0, 0, 0]);
        assert_eq!(
            exec_nv_write_lock_raw(&mut engine, &unloaded_s1),
            TpmRc::REFERENCE_S0
        );

        let mut unloaded_s2 = Vec::new();
        unloaded_s2.extend_from_slice(&18u32.to_be_bytes());
        unloaded_s2.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
        unloaded_s2.extend_from_slice(&[0, 0, 0, 0, 0]);
        unloaded_s2.extend_from_slice(&handle.to_be_bytes());
        unloaded_s2.extend_from_slice(&[0, 0, 0, 0, 0]);
        assert_eq!(
            exec_nv_write_lock_raw(&mut engine, &unloaded_s2),
            TpmRc::REFERENCE_S1
        );
    }

    // 5. Reserved TPMA_SESSION bits 3-4 -> RESERVED_BITS + S1.
    for reserved in [0x08u8, 0x10u8] {
        let mut tail = Vec::new();
        tail.extend_from_slice(&9u32.to_be_bytes());
        tail.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
        tail.extend_from_slice(&[0, 0, reserved, 0, 0]);
        assert_eq!(
            exec_nv_write_lock_raw(&mut engine, &tail),
            TpmRc::RESERVED_BITS.with(Position::session(1))
        );
    }

    // 6. Non-empty TPM_RS_PW nonce -> NONCE + S1.
    let mut bad_nonce = Vec::new();
    bad_nonce.extend_from_slice(&10u32.to_be_bytes());
    bad_nonce.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
    bad_nonce.extend_from_slice(&[0, 1, 0xFF, 0, 0, 0]);
    assert_eq!(
        exec_nv_write_lock_raw(&mut engine, &bad_nonce),
        TpmRc::NONCE.with(Position::session(1))
    );

    // 7. Invalid TPM_RS_PW attribute bits -> ATTRIBUTES + S1.
    let mut bad_attrs = Vec::new();
    bad_attrs.extend_from_slice(&9u32.to_be_bytes());
    bad_attrs.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
    bad_attrs.extend_from_slice(&[0, 0, 0x20, 0, 0]);
    assert_eq!(
        exec_nv_write_lock_raw(&mut engine, &bad_attrs),
        TpmRc::ATTRIBUTES.with(Position::session(1))
    );

    // 8. More than 3 sessions -> AUTHSIZE.
    let mut four_pw = Vec::new();
    four_pw.extend_from_slice(&36u32.to_be_bytes());
    for _ in 0..4 {
        four_pw.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
        four_pw.extend_from_slice(&[0, 0, 0, 0, 0]);
    }
    assert_eq!(
        exec_nv_write_lock_raw(&mut engine, &four_pw),
        TpmRc::AUTHSIZE
    );
}

#[test]
fn nv_undefine_zeroes_secrets_and_orderly_define_initializes_to_zero() {
    use tpm2_engine::nv::NvStorage;

    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    let owner_idx = Handle(0x0100_0090);
    let plat_idx = Handle(0x0140_0091);
    let secret_auth = b"super-secret-plat-auth";
    let secret_payload = b"top-secret-platform-payload-0123";

    // Define an Owner index followed by a Platform index with secret auth + data.
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        owner_idx,
        TpmNt::Ordinary,
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        16,
    )
    .unwrap();

    run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_PLATFORM,
            auth: Tpm2bAuth::new(secret_auth).unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: plat_idx,
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::PLATFORMCREATE
                    | TpmaNv::PPWRITE
                    | TpmaNv::PPREAD
                    | TpmaNv::AUTHWRITE
                    | TpmaNv::AUTHREAD,
                auth_policy: Tpm2bDigest::new(b"").unwrap(),
                data_size: secret_payload.len() as u16,
            }),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::PLATFORM,
            nv_index: nv_handle(plat_idx),
            data: Tpm2bMaxNvBuffer::new(secret_payload).unwrap(),
            offset: 0,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    // Undefine the preceding Owner index (shifting the live Platform index down).
    run_command_with_sessions(
        &NVUndefineSpace {
            auth_handle: Handle::RH_OWNER,
            nv_index: nv_handle(owner_idx),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    // Reclaimed tail after the shifted live Platform index must be all zero.
    let items = engine.state().nv.index.items().unwrap();
    let used: usize = RESERVED_SIZE
        + TOC_SIZE
        + items
            .iter()
            .take_while(|it| it.in_use != 0)
            .map(|it| usize::from(it.data_size))
            .sum::<usize>();
    let mut tail = vec![0xAAu8; 256];
    engine.state().nv.index.read_nv(used, &mut tail).unwrap();
    assert!(
        tail.iter().all(|&b| b == 0),
        "reclaimed NV tail after shifting live Platform index must be zeroed"
    );

    // Undefine the Platform index itself: neither auth nor payload may remain anywhere in NV.
    run_command_with_sessions(
        &NVUndefineSpace {
            auth_handle: Handle::RH_PLATFORM,
            nv_index: nv_handle(plat_idx),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    let mut raw_data = vec![0xAAu8; 512];
    engine
        .state()
        .nv
        .index
        .read_nv(RESERVED_SIZE + TOC_SIZE, &mut raw_data)
        .unwrap();
    assert!(
        raw_data.iter().all(|&b| b == 0),
        "NV data area must be zeroed after undefining Platform index"
    );

    // Define an ORDERLY index after pre-dirtying unallocated NV bytes:
    // its data and ORDERLY_RAM_HANDLE snapshot must contain 0x00, never stale bytes.
    engine
        .state_mut()
        .nv
        .index
        .write_nv(RESERVED_SIZE + TOC_SIZE, &[0xDE; 256])
        .unwrap();

    let orderly_idx = Handle(0x0100_0092);
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        orderly_idx,
        TpmNt::Ordinary,
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::ORDERLY,
        16,
    )
    .unwrap();

    let meta = engine.state().nv.index.get_metadata(orderly_idx.0).unwrap();
    let mut item_bytes = vec![0xAAu8; usize::from(meta.data_size)];
    engine
        .state()
        .nv
        .index
        .read_item(orderly_idx.0, 0, &mut item_bytes)
        .unwrap();
    assert_eq!(
        &item_bytes[item_bytes.len() - 16..],
        &[0u8; 16],
        "ORDERLY index data must initialize to 0x00"
    );

    let ram_meta = engine
        .state()
        .nv
        .index
        .get_metadata(ORDERLY_RAM_HANDLE)
        .unwrap();
    let mut ram_bytes = vec![0xAAu8; usize::from(ram_meta.data_size)];
    engine
        .state()
        .nv
        .index
        .read_item(ORDERLY_RAM_HANDLE, 0, &mut ram_bytes)
        .unwrap();
    assert!(
        !ram_bytes.windows(4).any(|w| w == [0xDE; 4]),
        "ORDERLY_RAM_HANDLE must not capture stale uninitialized NV bytes"
    );
}

#[test]
fn nv_v185_validation_order_and_attribute_checks() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    // 1. POLICY_DELETE is rejected unconditionally while NV_UndefineSpaceSpecial is unimplemented.
    let err = run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_PLATFORM,
            auth: Tpm2bAuth::new(b"").unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: Handle(0x0180_0055),
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::PLATFORMCREATE
                    | TpmaNv::PPWRITE
                    | TpmaNv::PPREAD
                    | TpmaNv::POLICY_DELETE,
                auth_policy: Tpm2bDigest::new(b"").unwrap(),
                data_size: 8,
            }),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::parameter(2)))
    );

    // 2. Define an owner-created index (PPREAD|PPWRITE) and a platform-created index,
    //    then disable `phEnableNV` (with `shEnable` still true).
    let owner_idx = Handle(0x0100_0056);
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        owner_idx,
        TpmNt::Ordinary,
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::PPWRITE | TpmaNv::PPREAD,
        4,
    )
    .unwrap();
    let plat_idx = Handle(0x0180_0057);
    define_index(
        &mut engine,
        Handle::RH_PLATFORM,
        plat_idx,
        TpmNt::Ordinary,
        TpmaNv::PLATFORMCREATE | TpmaNv::PPWRITE | TpmaNv::PPREAD,
        4,
    )
    .unwrap();

    engine.state_mut().nv.clear.ph_enable_nv = false;

    // Platform cannot define a new index -> HIERARCHY + H1.
    let err = define_index(
        &mut engine,
        Handle::RH_PLATFORM,
        Handle(0x0180_0058),
        TpmNt::Ordinary,
        TpmaNv::PLATFORMCREATE | TpmaNv::PPWRITE | TpmaNv::PPREAD,
        4,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HIERARCHY.with(Position::handle(1)))
    );

    // Platform cannot undefine/read a platform-created index -> HANDLE + H2.
    let err = run_command_with_sessions(
        &NVUndefineSpace {
            auth_handle: Handle::RH_PLATFORM,
            nv_index: nv_handle(plat_idx),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(2)))
    );

    // Platform CAN still access an owner-created index with PPWRITE/PPREAD when phEnableNV=false.
    run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::PLATFORM,
            nv_index: nv_handle(owner_idx),
            data: Tpm2bMaxNvBuffer::new(b"abcd").unwrap(),
            offset: 0,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let read_rsp = run_command_with_sessions(
        &NVRead {
            auth_handle: EntityHandle::PLATFORM,
            nv_index: nv_handle(owner_idx),
            size: 4,
            offset: 0,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(read_rsp.data.as_slice(), b"abcd");

    engine.state_mut().nv.clear.ph_enable_nv = true;

    // 3. NO_SESSIONS with truncated/malformed params on an accessible 1-auth NV command
    //    returns AUTH_MISSING (before parameter unmarshaling).
    let mut no_sess_body = Vec::new();
    no_sess_body.extend_from_slice(&Handle::RH_OWNER.0.to_be_bytes());
    no_sess_body.extend_from_slice(&owner_idx.0.to_be_bytes());
    let no_sess_cmd = raw_cmd(
        common::NO_SESSIONS,
        (CommandHeader::MAX_SIZE + no_sess_body.len()) as u32,
        TpmCc::NVWrite,
        &no_sess_body,
    );
    assert_eq!(
        parse_error_response(engine.execute_command(Locality::ZERO, &no_sess_cmd, &mut rsp_buf)),
        TpmRc::AUTH_MISSING
    );

    // 4. Bad password with truncated params fails authorization (BAD_AUTH + S1) before params.
    let mut bad_auth_body = Vec::new();
    bad_auth_body.extend_from_slice(&Handle::RH_OWNER.0.to_be_bytes());
    bad_auth_body.extend_from_slice(&owner_idx.0.to_be_bytes());
    bad_auth_body.extend_from_slice(&14u32.to_be_bytes()); // authorizationSize = 14
    bad_auth_body.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
    bad_auth_body.extend_from_slice(&0u16.to_be_bytes()); // nonce
    bad_auth_body.push(0x01); // continueSession
    bad_auth_body.extend_from_slice(&5u16.to_be_bytes()); // hmac len
    bad_auth_body.extend_from_slice(b"wrong");
    let bad_auth_cmd = raw_cmd(
        SESSIONS,
        (CommandHeader::MAX_SIZE + bad_auth_body.len()) as u32,
        TpmCc::NVWrite,
        &bad_auth_body,
    );
    assert_eq!(
        parse_error_response(engine.execute_command(Locality::ZERO, &bad_auth_cmd, &mut rsp_buf)),
        TpmRc::BAD_AUTH.with(Position::session(1))
    );
}

#[test]
fn nv_define_space_validates_nv_index_before_name_alg() {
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

    // `TestCrypto` does not support SHA-256, and `RH_OWNER` is not `TPM_HT_NV_INDEX`.
    // Wire-order validation checks `nvIndex` (`TPMI_RH_NV_LEGACY_INDEX` -> VALUE + P2) first.
    let err = run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::new(b"").unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: Handle::RH_OWNER,
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
                auth_policy: Tpm2bDigest::new(b"").unwrap(),
                data_size: 8,
            }),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(2)))
    );
}

#[test]
fn nv_read_unwritten_precedes_index_auth_and_clear_stclear_with_writedefine() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    let idx = Handle(0x0100_0059);
    {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);

        // Define an index combining CLEAR_STCLEAR | WRITEDEFINE (allowed per v185).
        run_command_with_sessions(
            &NVDefineSpace {
                auth_handle: Handle::RH_OWNER,
                auth: Tpm2bAuth::new(b"secret").unwrap(),
                public_info: Tpm2b(TpmsNvPublic {
                    nv_index: idx,
                    name_alg: TpmiAlgHash::Sha256,
                    attributes: TpmaNv::OWNERWRITE
                        | TpmaNv::OWNERREAD
                        | TpmaNv::AUTHREAD
                        | TpmaNv::CLEAR_STCLEAR
                        | TpmaNv::WRITEDEFINE,
                    auth_policy: Tpm2bDigest::new(b"").unwrap(),
                    data_size: 4,
                }),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        // Self-authorized NV_Read on an unwritten index with wrong password returns
        // NV_UNINITIALIZED before checking the NV Index authValue (Part 3 §31.1).
        let err = run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::Handle(idx),
                nv_index: nv_handle(idx),
                size: 4,
                offset: 0,
            },
            PasswordSession::new(b"wrong").unwrap(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::NV_UNINITIALIZED));

        // Owner-authorized NV_Read with wrong owner password fails authorization first.
        let err = run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(idx),
                size: 4,
                offset: 0,
            },
            PasswordSession::new(b"wrong").unwrap(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1)))
        );

        // Write and permanently lock writes with WRITEDEFINE.
        run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(idx),
                data: Tpm2bMaxNvBuffer::new(b"v185").unwrap(),
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        run_command_with_sessions(
            &NVWriteLock {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(idx),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        // WriteLock is active before reset.
        let err = run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(idx),
                data: Tpm2bMaxNvBuffer::new(b"lock").unwrap(),
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::NV_LOCKED));
    }

    // TPM Reset clears WRITTEN (CLEAR_STCLEAR) and clears WRITELOCKED when WRITTEN
    // is clear even with WRITEDEFINE set (Part 3 `TPM2_Startup`).
    {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        let err = run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::Handle(idx),
                nv_index: nv_handle(idx),
                size: 4,
                offset: 0,
            },
            PasswordSession::new(b"wrong").unwrap(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::NV_UNINITIALIZED));

        run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(idx),
                data: Tpm2bMaxNvBuffer::new(b"next").unwrap(),
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
    }
}

#[test]
fn nv_review_spec_order_fixes() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);

    // Self-authorized command on an undefined index blames H1 (Part 3 §5.4).
    let missing = Handle(0x0100_00F1);
    let err = run_command_with_sessions(
        &NVRead {
            auth_handle: EntityHandle::Handle(missing),
            nv_index: nv_handle(missing),
            size: 4,
            offset: 0,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1)))
    );

    // DefineSpace checks session auth BEFORE phEnableNV (Part 3 §5.4-§5.6).
    engine.state_mut().nv.clear.ph_enable_nv = false;
    let err = run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_PLATFORM,
            auth: Tpm2bAuth::default(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: Handle(0x0180_00F2),
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::PLATFORMCREATE | TpmaNv::PPWRITE | TpmaNv::PPREAD,
                auth_policy: Tpm2bDigest::default(),
                data_size: 4,
            }),
        },
        PasswordSession::new(b"wrong").unwrap(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1)))
    );
    // When authorized with valid platformAuth and phEnableNV == false,
    // auth length (SIZE + P1) still precedes phEnableNV (HIERARCHY + H1),
    // while phEnableNV precedes attribute checks (NvDefineSpace).
    let err = run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_PLATFORM,
            auth: Tpm2bAuth::new(&[0xAAu8; 33]).unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: Handle(0x0180_00F2),
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::PLATFORMCREATE | TpmaNv::PPWRITE | TpmaNv::PPREAD,
                auth_policy: Tpm2bDigest::default(),
                data_size: 4,
            }),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(1)))
    );
    let err = run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_PLATFORM,
            auth: Tpm2bAuth::default(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: Handle(0x0180_00F2),
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
                auth_policy: Tpm2bDigest::default(),
                data_size: 4,
            }),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HIERARCHY.with(Position::handle(1)))
    );
    engine.state_mut().nv.clear.ph_enable_nv = true;

    // `publicInfo.nvIndex` (`TPMI_RH_NV_LEGACY_INDEX`) is checked before `nameAlg`
    // and reserved `attributes` bits (Part 2 §9.27 / §13.6).
    let mut bad_define_body = Vec::new();
    bad_define_body.extend_from_slice(&Handle::RH_OWNER.0.to_be_bytes());
    let mut sess_buf = [0u8; 9];
    sess_buf[..4].copy_from_slice(&Handle::RS_PW.0.to_be_bytes());
    bad_define_body.extend_from_slice(&(sess_buf.len() as u32).to_be_bytes());
    bad_define_body.extend_from_slice(&sess_buf);
    // auth: empty TPM2B_AUTH
    bad_define_body.extend_from_slice(&0u16.to_be_bytes());
    // publicInfo: TPM2B_NV_PUBLIC wrapping invalid nvIndex + invalid nameAlg (0xFFFF) + reserved attrs
    let mut pub_payload = Vec::new();
    pub_payload.extend_from_slice(&Handle(0x8000_0001).0.to_be_bytes());
    pub_payload.extend_from_slice(&0xFFFFu16.to_be_bytes());
    pub_payload.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
    pub_payload.extend_from_slice(&0u16.to_be_bytes());
    pub_payload.extend_from_slice(&4u16.to_be_bytes());
    bad_define_body.extend_from_slice(&(pub_payload.len() as u16).to_be_bytes());
    bad_define_body.extend_from_slice(&pub_payload);
    let bad_define = raw_cmd(
        SESSIONS,
        (CommandHeader::MAX_SIZE + bad_define_body.len()) as u32,
        TpmCc::NVDefineSpace,
        &bad_define_body,
    );
    assert_eq!(
        parse_error_response(engine.execute_command(Locality::ZERO, &bad_define, &mut rsp_buf)),
        TpmRc::VALUE.with(Position::parameter(2))
    );
}

#[test]
fn ph_enable_false_rejects_platform_auth_on_all_nine_nv_commands() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    // Define platform-created NV indices while `phEnable == true`.
    let idx_ord = Handle(0x0180_0101);
    let idx_ctr = Handle(0x0180_0102);
    let idx_ext = Handle(0x0180_0103);
    let idx_bits = Handle(0x0180_0104);

    define_index(
        &mut engine,
        Handle::RH_PLATFORM,
        idx_ord,
        TpmNt::Ordinary,
        TpmaNv::PPWRITE
            | TpmaNv::PPREAD
            | TpmaNv::OWNERREAD
            | TpmaNv::WRITEDEFINE
            | TpmaNv::READ_STCLEAR,
        8,
    )
    .unwrap();
    define_index(
        &mut engine,
        Handle::RH_PLATFORM,
        idx_ctr,
        TpmNt::Counter,
        TpmaNv::PPWRITE | TpmaNv::PPREAD,
        8,
    )
    .unwrap();
    define_index(
        &mut engine,
        Handle::RH_PLATFORM,
        idx_ext,
        TpmNt::Extend,
        TpmaNv::PPWRITE | TpmaNv::PPREAD,
        32,
    )
    .unwrap();
    define_index(
        &mut engine,
        Handle::RH_PLATFORM,
        idx_bits,
        TpmNt::Bits,
        TpmaNv::PPWRITE | TpmaNv::PPREAD,
        8,
    )
    .unwrap();

    // Seed `idx_ord` so `NVRead`, `NVWriteLock`, and `NVReadLock` would succeed
    // if `phEnable` were not checked.
    run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::PLATFORM,
            nv_index: nv_handle(idx_ord),
            data: Tpm2bMaxNvBuffer::new(b"12345678").unwrap(),
            offset: 0,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    // Simulate firmware disabling `phEnable` before OS handoff while keeping
    // `phEnableNV == true` so platform indices remain readable via OWNERREAD.
    engine.state_mut().ph_enable = false;
    assert!(engine.state().nv.clear.ph_enable_nv);

    let expected = ClientError::Tpm(TpmRc::HIERARCHY.with(Position::handle(1)));

    // All nine authorized NV commands must reject `TPM_RH_PLATFORM` with
    // `TPM_RC_HIERARCHY + H1` (Part 1 §10.2, Part 3 §5.4 item 2.5).
    assert_eq!(
        define_index(
            &mut engine,
            Handle::RH_PLATFORM,
            Handle(0x0180_0105),
            TpmNt::Ordinary,
            TpmaNv::PPWRITE | TpmaNv::PPREAD,
            8,
        )
        .unwrap_err(),
        expected
    );
    assert_eq!(
        run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::PLATFORM,
                nv_index: nv_handle(idx_ord),
                data: Tpm2bMaxNvBuffer::new(b"ABCDEFGH").unwrap(),
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        expected
    );
    assert_eq!(
        run_command_with_sessions(
            &NVIncrement {
                auth_handle: EntityHandle::PLATFORM,
                nv_index: nv_handle(idx_ctr),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        expected
    );
    assert_eq!(
        run_command_with_sessions(
            &NVExtend {
                auth_handle: EntityHandle::PLATFORM,
                nv_index: nv_handle(idx_ext),
                data: Tpm2bMaxNvBuffer::new(b"extend-data").unwrap(),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        expected
    );
    assert_eq!(
        run_command_with_sessions(
            &NVSetBits {
                auth_handle: EntityHandle::PLATFORM,
                nv_index: nv_handle(idx_bits),
                bits: 0x01,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        expected
    );
    assert_eq!(
        run_command_with_sessions(
            &NVWriteLock {
                auth_handle: EntityHandle::PLATFORM,
                nv_index: nv_handle(idx_ord),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        expected
    );
    assert_eq!(
        run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::PLATFORM,
                nv_index: nv_handle(idx_ord),
                size: 8,
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        expected
    );
    assert_eq!(
        run_command_with_sessions(
            &NVReadLock {
                auth_handle: EntityHandle::PLATFORM,
                nv_index: nv_handle(idx_ord),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        expected
    );
    assert_eq!(
        run_command_with_sessions(
            &NVUndefineSpace {
                auth_handle: Handle::RH_PLATFORM,
                nv_index: nv_handle(idx_ord),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        expected
    );

    // `phEnableNV` remains independent: Owner-authorized reads and `NVReadPublic`
    // continue to work while `phEnable == false` and `phEnableNV == true`.
    let read_rsp = run_command_with_sessions(
        &NVRead {
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx_ord),
            size: 8,
            offset: 0,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(read_rsp.data.as_slice(), b"12345678");
}
