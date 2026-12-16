mod common;

use tpm2::commands::{
    NVCertify, NVDefineSpace, NVExtend, NVIncrement, NVRead, NVReadLock, NVReadPublic, NVSetBits,
    NVUndefineSpace, NVWrite, NVWriteLock, PCRExtend, PCRRead, Shutdown, Startup,
};
use tpm2::crypto::{CryptoError, backend::Random, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    EntityHandle, Handle, Marshal, Name, NvHandle, Tpm2b, Tpm2bAuth, Tpm2bData, Tpm2bDigest,
    Tpm2bMaxNvBuffer, TpmNt, TpmSu, TpmaNv, TpmiAlgHash, TpmlDigestValues, TpmlPcrSelection,
    TpmsNvPublic, TpmtHa, TpmtSigScheme, TpmuAttest,
};
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::LoadedObject;
use tpm2_engine::platform::{EvictData, FixedSlots, Platform};
use tpm2_engine::state::{Nv, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};
use tpm2_rustcrypto::RustCrypto;

#[derive(Default)]
struct DummyEvictData;
impl EvictData for DummyEvictData {}

#[derive(Default)]
struct CryptoPlatform {
    load_calls: usize,
    store_calls: usize,
}

impl Platform for CryptoPlatform {
    type Crypto = RustCrypto;
    type IndexData = RamStorageMock<16384>;
    type EvictData = DummyEvictData;
    type PcrState = ();
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
        Ok(())
    }

    fn load_nv(&mut self, _nv: &mut Nv<Self>) {
        self.load_calls += 1;
    }

    fn store_nv(&mut self, _nv: &Nv<Self>) {
        self.store_calls += 1;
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
    let ha = hash::<RustCrypto>(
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
        hash::<RustCrypto>(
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
fn nv_certify_unsigned() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    let idx = Handle(0x0100_0030);
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        idx,
        TpmNt::Ordinary,
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        16,
    )
    .unwrap();
    let payload = b"0123456789ABCDEF";
    run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx),
            data: Tpm2bMaxNvBuffer::new(payload).unwrap(),
            offset: 0,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    let two_pw = (PasswordSession::default(), PasswordSession::default());
    let mut expected_nv_digest = [0u8; 32];
    hash::<RustCrypto>(TpmiAlgHash::Sha256, &[payload], &mut expected_nv_digest).unwrap();

    // 1. Unsigned NV_Certify digest (sign_handle=None, hashed inScheme) succeeds with NULL sig.
    let rsp = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256)),
            size: 0,
            offset: 0,
        },
        two_pw,
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert!(rsp.signature.is_none());
    match rsp.certify_info.0.attested {
        TpmuAttest::NvDigest(info) => {
            assert_eq!(info.nv_digest.as_slice(), &expected_nv_digest);
        }
        other => panic!("unexpected attested variant: {other:?}"),
    }

    // 2. Unsigned NV_Certify digest with NULL inScheme returns SCHEME + P2.
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
            size: 0,
            offset: 0,
        },
        two_pw,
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

    // 6. NV_Certify enforces session 2 for authHandle.
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: EntityHandle::Handle(idx),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256)),
            size: 8,
            offset: 0,
        },
        (
            PasswordSession::default(),
            PasswordSession::new(b"wrong").unwrap(),
        ),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::AUTH_FAIL.with(Position::session(2)))
    );

    run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: EntityHandle::Handle(idx),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256)),
            size: 8,
            offset: 0,
        },
        (
            PasswordSession::default(),
            PasswordSession::new(b"secret").unwrap(),
        ),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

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
    state.nv.persistent.owner_auth[..5].copy_from_slice(b"owner");
    state.nv.persistent.owner_auth_len = 5;
    state.nv.clear.platform_auth[..4].copy_from_slice(b"plat");
    state.nv.clear.platform_auth_len = 4;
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

    // 1. DA-exempt handles (RH_PLATFORM, NO_DA index, NVCertify RH_NULL signer) return BAD_AUTH,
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

    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx_b),
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256)),
            size: 4,
            offset: 0,
        },
        (
            PasswordSession::new(b"nonempty").unwrap(),
            PasswordSession::new(b"owner").unwrap(),
        ),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1)))
    );

    // 2. Extraneous TPM_RS_PW sessions return TPM_RC_ATTRIBUTES + Sx across 0-, 1-, and 2-auth commands.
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

    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx_b),
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256)),
            size: 4,
            offset: 0,
        },
        (
            PasswordSession::default(),
            PasswordSession::new(b"owner").unwrap(),
            PasswordSession::default(),
        ),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::session(3)))
    );

    // Non-NV commands reject TPM_ST_SESSIONS with TPM_RC_AUTH_CONTEXT (not parameter garbage).
    let err = run_command_with_sessions(
        &PCRRead {
            pcr_selection_in: TpmlPcrSelection::default(),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_CONTEXT));

    let err = run_command_with_sessions(
        &PCRExtend {
            pcr_handle: Handle::RH_NULL,
            digests: TpmlDigestValues::default(),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_CONTEXT));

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

    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: EntityHandle::OWNER,
            nv_index: nv_handle(idx_b),
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256)),
            size: 4,
            offset: 0,
        },
        (
            PasswordSession::default(),
            PasswordSession::new(b"wrong").unwrap(),
        ),
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HIERARCHY.with(Position::handle(2)))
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
        (
            "NVCertify",
            run_command_with_sessions(
                &NVCertify {
                    sign_handle: None,
                    auth_handle: external_nv,
                    nv_index: nv_handle(idx),
                    qualifying_data: Tpm2bData::new(b"").unwrap(),
                    in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256)),
                    size: 4,
                    offset: 0,
                },
                (PasswordSession::default(), PasswordSession::default()),
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err(),
            Position::handle(2),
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
