mod common;

use tpm2::commands::{PCREvent, PCRExtend, PCRRead, Shutdown, Startup};
use tpm2::crypto::{CryptoError, backend::Random, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Command, Connection, Handle, Locality, Tpm2bEvent, TpmSu, TpmaLocality, TpmiAlgHash,
    TpmlDigestValues, TpmlPcrSelection, TpmsPcrSelect, TpmsPcrSelection, TpmtHa,
};
use tpm2_boringssl::BoringSsl as CryptoBackend;
use tpm2_client::protocol::{CMD_BUFFER_SIZE, marshal_command, unmarshal_response};
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::object::LoadedObject;
use tpm2_engine::pcr::{
    PC_CLIENT_PCR_ATTRIBUTES, PcClientPcrs, PcClientSha256Pcrs, PcrAttributes, PcrState, Sha1Bank,
    Sha3_256Bank, Sha3_384Bank, Sha3_512Bank, Sha256Bank, Sha384Bank, Sha512Bank, Sm3_256Bank,
};
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{Nv, OrderlyState, Session, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, ResponseBufferTooSmall};

type DummyIndexData = tpm2_engine::nv::ram_storage_mock::RamStorageMock<
    { tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE as usize },
>;

/// PC Client platform with `RustCrypto` and only a SHA-256 PCR bank (even though
/// `RustCrypto` also supports SHA-1, SHA-384, and SHA-512).
#[derive(Default)]
struct CryptoPlatform;

impl Platform for CryptoPlatform {
    type Crypto = CryptoBackend;
    type IndexData = DummyIndexData;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 0>;
    type SessionSlots = FixedSlots<Session, 0>;
    type PcrState = PcClientSha256Pcrs;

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

/// Multi-bank PC Client platform with SHA-1 and SHA-256 enabled.
#[derive(Default)]
struct DualBankPlatform;

impl Platform for DualBankPlatform {
    type Crypto = CryptoBackend;
    type IndexData = DummyIndexData;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 0>;
    type SessionSlots = FixedSlots<Session, 0>;
    type PcrState = PcClientPcrs<(Sha1Bank, Sha256Bank)>;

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

/// Four-bank PC Client platform covering SHA-1, SHA-256, SHA-384, and SHA-512.
#[derive(Default)]
struct QuadBankPlatform;

impl Platform for QuadBankPlatform {
    type Crypto = CryptoBackend;
    type IndexData = DummyIndexData;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 0>;
    type SessionSlots = FixedSlots<Session, 0>;
    type PcrState = PcClientPcrs<(Sha1Bank, Sha256Bank, Sha384Bank, Sha512Bank)>;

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

/// Platform whose crypto backend implements no hashes (`TestCrypto`), but which
/// still has a SHA-256 PCR bank configured.
#[derive(Default)]
struct NoHashPlatform;

impl Platform for NoHashPlatform {
    type Crypto = common::TestCrypto;
    type IndexData = DummyIndexData;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 0>;
    type SessionSlots = FixedSlots<Session, 0>;
    type PcrState = PcClientSha256Pcrs;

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

fn run_command_at<'a, C: Command<MaxBuffer = [u8; N]>, P: Platform, const N: usize>(
    cmd: &C,
    engine: &mut Engine<'_, P>,
    locality: Locality,
    rsp_buf: &'a mut [u8],
) -> Result<C::Response<'a>, ClientError<ResponseBufferTooSmall>> {
    let mut cmd_buf = [0u8; CMD_BUFFER_SIZE];
    let written = marshal_command(cmd, &(), &mut cmd_buf);
    let rsp = engine
        .transact(locality, &cmd_buf[..written], rsp_buf)
        .map_err(ClientError::Connection)?;
    unmarshal_response(&(), rsp)
}

fn run_with_pw<'a, C: Command<MaxBuffer = [u8; N]>, P: Platform, const N: usize>(
    cmd: &C,
    password: &[u8],
    engine: &mut Engine<'_, P>,
    rsp_buf: &'a mut [u8],
) -> Result<C::Response<'a>, ClientError<ResponseBufferTooSmall>> {
    run_command_with_sessions(
        cmd,
        PasswordSession::new(password).unwrap(),
        engine,
        rsp_buf,
    )
}

fn run_with_pw_at<'a, C: Command<MaxBuffer = [u8; N]>, P: Platform, const N: usize>(
    cmd: &C,
    password: &[u8],
    engine: &mut Engine<'_, P>,
    locality: Locality,
    rsp_buf: &'a mut [u8],
) -> Result<C::Response<'a>, ClientError<ResponseBufferTooSmall>> {
    let session = PasswordSession::new(password).unwrap();
    let mut cmd_buf = [0u8; CMD_BUFFER_SIZE];
    let written = marshal_command(cmd, &session, &mut cmd_buf);
    let rsp = engine
        .transact(locality, &cmd_buf[..written], rsp_buf)
        .map_err(ClientError::Connection)?;
    unmarshal_response(&session, rsp)
}

fn start_engine<'a, P: Platform>(
    platform: &'a mut P,
    state: &'a mut State<P>,
    startup_type: TpmSu,
) -> Engine<'a, P> {
    let mut engine = Engine::init(platform, state);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Startup { startup_type }, &mut engine, &mut rsp).unwrap();
    engine
}

fn read_pcr<P: Platform, const N: usize>(
    engine: &mut Engine<'_, P>,
    alg: TpmiAlgHash,
    pcr: usize,
) -> (u32, [u8; N]) {
    let mut bits = [0u8; 3];
    bits[pcr / 8] = 1u8 << (pcr % 8);
    let sel = TpmlPcrSelection::new(&[TpmsPcrSelection {
        hash: alg,
        selection: TpmsPcrSelect::new(&bits).unwrap(),
    }])
    .unwrap();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp = run_command(
        &PCRRead {
            pcr_selection_in: sel,
        },
        engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(rsp.pcr_values.as_slice().len(), 1);
    let val: [u8; N] = rsp.pcr_values.as_slice()[0].as_slice().try_into().unwrap();
    (rsp.pcr_update_counter, val)
}

fn read_pcr_sha256<P: Platform>(engine: &mut Engine<'_, P>, pcr: usize) -> (u32, [u8; 32]) {
    read_pcr(engine, TpmiAlgHash::Sha256, pcr)
}

#[test]
fn pcr_read_initial_values_filtering_and_pagination() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);

    // After TPM Reset: 20 incrementing PCRs changed (0..=15, 17..=20).
    let (counter, pcr0) = read_pcr_sha256(&mut engine, 0);
    assert_eq!(counter, 20);
    assert_eq!(pcr0, [0x00; 32]);

    // DRTM PCRs 17–22 initialize to all 0xFF; PCR 16 and 23 initialize to 0x00.
    assert_eq!(read_pcr_sha256(&mut engine, 16).1, [0x00; 32]);
    assert_eq!(read_pcr_sha256(&mut engine, 17).1, [0xFF; 32]);
    assert_eq!(read_pcr_sha256(&mut engine, 22).1, [0xFF; 32]);
    assert_eq!(read_pcr_sha256(&mut engine, 23).1, [0x00; 32]);

    // Unsupported hash algorithm (`SM3_256` on BoringSSL) is rejected with `HASH + P1`
    // per `TPMI_ALG_HASH` unmarshaling rules (`tcgtpm` `TPMS_PCR_SELECTION_Unmarshal`).
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let unsupported_sel = TpmlPcrSelection::new(&[TpmsPcrSelection {
        hash: TpmiAlgHash::Sm3_256,
        selection: TpmsPcrSelect::new(&[0xFF, 0xFF, 0xFF]).unwrap(),
    }])
    .unwrap();
    assert_eq!(
        run_command(
            &PCRRead {
                pcr_selection_in: unsupported_sel,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HASH.with(Position::parameter(1)))
    );

    // Request unallocated-but-supported SHA-1 and SHA-384 banks plus all 24 SHA-256
    // PCRs:
    // - Both unallocated banks stay in `pcr_selection_out` with all bits cleared
    //   (no error and no failure mode).
    // - SHA-256 bank is capped at 8 digests (PCRs 0..=7).
    let sel = TpmlPcrSelection::new(&[
        TpmsPcrSelection {
            hash: TpmiAlgHash::Sha1,
            selection: TpmsPcrSelect::new(&[0xFF, 0xFF, 0xFF]).unwrap(),
        },
        TpmsPcrSelection {
            hash: TpmiAlgHash::Sha384,
            selection: TpmsPcrSelect::new(&[0xFF, 0xFF, 0xFF]).unwrap(),
        },
        TpmsPcrSelection {
            hash: TpmiAlgHash::Sha256,
            selection: TpmsPcrSelect::new(&[0xFF, 0xFF, 0xFF]).unwrap(),
        },
    ])
    .unwrap();
    let rsp = run_command(
        &PCRRead {
            pcr_selection_in: sel,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    assert_eq!(rsp.pcr_update_counter, 20);
    assert_eq!(rsp.pcr_values.as_slice().len(), 8);
    assert_eq!(rsp.pcr_selection_out.as_slice().len(), 3);
    assert_eq!(
        rsp.pcr_selection_out.as_slice()[0].selection.pcrs(),
        &[0x00, 0x00, 0x00]
    );
    assert_eq!(
        rsp.pcr_selection_out.as_slice()[1].selection.pcrs(),
        &[0x00, 0x00, 0x00]
    );
    assert_eq!(
        rsp.pcr_selection_out.as_slice()[2].selection.pcrs(),
        &[0xFF, 0x00, 0x00]
    );
}

#[test]
fn pcr_extend_hashing_null_handle_and_orderly_clear() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);

    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    run_command(
        &Shutdown {
            shutdown_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(
        engine.state().nv.persistent.orderly_state,
        Some(OrderlyState::Clear)
    );

    // Extending TPM_RH_NULL is a no-op and preserves orderly_state and counter.
    let d1 = [0xAAu8; 32];
    let digests = TpmlDigestValues::new(&[TpmtHa::Sha256(&d1)]).unwrap();
    run_with_pw(
        &PCRExtend {
            pcr_handle: Handle::RH_NULL,
            digests,
        },
        &[],
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(
        engine.state().nv.persistent.orderly_state,
        Some(OrderlyState::Clear)
    );
    assert_eq!(read_pcr_sha256(&mut engine, 0).0, 20);

    // Extending PCR 0 computes SHA256(0^32 || d1), increments counter, and clears orderly_state.
    run_with_pw(
        &PCRExtend {
            pcr_handle: Handle(0),
            digests,
        },
        &[],
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(engine.state().nv.persistent.orderly_state, None);

    let mut expected1 = [0u8; 32];
    hash::<CryptoBackend>(TpmiAlgHash::Sha256, &[&[0u8; 32], &d1], &mut expected1).unwrap();
    let (counter, val1) = read_pcr_sha256(&mut engine, 0);
    assert_eq!(counter, 21);
    assert_eq!(val1, expected1);

    // Extending an unallocated bank (SHA-1) is silently skipped (counter unchanged).
    let sha1_d = [0x11u8; 20];
    run_with_pw(
        &PCRExtend {
            pcr_handle: Handle(0),
            digests: TpmlDigestValues::new(&[TpmtHa::Sha1(&sha1_d)]).unwrap(),
        },
        &[],
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(read_pcr_sha256(&mut engine, 0), (21, expected1));

    // Invalid PCR handles rejected with VALUE + handle 1.
    for bad in [Handle(24), Handle::RH_OWNER] {
        let err = run_with_pw(
            &PCRExtend {
                pcr_handle: bad,
                digests,
            },
            &[],
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1)))
        );
    }
}

#[test]
fn pcr_event_single_and_multi_bank_empty_data_and_null_handle() {
    let event = b"firmware-measurement";
    let mut exp_sha1 = [0u8; 20];
    let mut exp_sha256 = [0u8; 32];
    hash::<CryptoBackend>(TpmiAlgHash::Sha1, &[event], &mut exp_sha1).unwrap();
    hash::<CryptoBackend>(TpmiAlgHash::Sha256, &[event], &mut exp_sha256).unwrap();

    // Single-bank platform (SHA-256 only): PCR_Event returns only SHA-256 even
    // though RustCrypto also supports SHA-1/384/512.
    {
        let mut platform = CryptoPlatform;
        let mut state = State::default();
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
        let rsp = run_with_pw(
            &PCREvent {
                pcr_handle: Handle::RH_NULL,
                event_data: Tpm2bEvent::new(event).unwrap(),
            },
            &[],
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        assert_eq!(rsp.digests.as_slice().len(), 1);
        assert_eq!(rsp.digests.as_slice()[0].hash_alg(), TpmiAlgHash::Sha256);
        assert_eq!(rsp.digests.as_slice()[0].digest(), &exp_sha256);
    }

    // Dual-bank platform (SHA-1 + SHA-256):
    let mut platform = DualBankPlatform;
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);

    // 1. PCR_Event with TPM_RH_NULL returns digests for both enabled banks
    //    without extending any PCR.
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp = run_with_pw(
        &PCREvent {
            pcr_handle: Handle::RH_NULL,
            event_data: Tpm2bEvent::new(event).unwrap(),
        },
        &[],
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(rsp.digests.as_slice().len(), 2);
    assert_eq!(rsp.digests.as_slice()[0].hash_alg(), TpmiAlgHash::Sha1);
    assert_eq!(rsp.digests.as_slice()[0].digest(), &exp_sha1);
    assert_eq!(rsp.digests.as_slice()[1].hash_alg(), TpmiAlgHash::Sha256);
    assert_eq!(rsp.digests.as_slice()[1].digest(), &exp_sha256);
    assert_eq!(read_pcr_sha256(&mut engine, 4), (20, [0u8; 32]));

    // 2. PCR_Event on PCR 4 returns both digests and extends both banks (+2 to counter).
    let rsp = run_with_pw(
        &PCREvent {
            pcr_handle: Handle(4),
            event_data: Tpm2bEvent::new(event).unwrap(),
        },
        &[],
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(rsp.digests.as_slice().len(), 2);

    let mut exp_pcr4_sha256 = [0u8; 32];
    hash::<CryptoBackend>(
        TpmiAlgHash::Sha256,
        &[&[0u8; 32], &exp_sha256],
        &mut exp_pcr4_sha256,
    )
    .unwrap();
    assert_eq!(read_pcr_sha256(&mut engine, 4), (22, exp_pcr4_sha256));

    let mut exp_pcr4_sha1 = [0u8; 20];
    hash::<CryptoBackend>(
        TpmiAlgHash::Sha1,
        &[&[0u8; 20], &exp_sha1],
        &mut exp_pcr4_sha1,
    )
    .unwrap();
    assert_eq!(engine.state().pcrs.banks.0.digests[4], exp_pcr4_sha1);

    // 3. Empty event data (size 0) still hashes and extends.
    let rsp = run_with_pw(
        &PCREvent {
            pcr_handle: Handle(5),
            event_data: Tpm2bEvent::new(&[]).unwrap(),
        },
        &[],
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let mut empty_sha256 = [0u8; 32];
    hash::<CryptoBackend>(TpmiAlgHash::Sha256, &[&[]], &mut empty_sha256).unwrap();
    assert_eq!(rsp.digests.as_slice()[1].digest(), &empty_sha256);
    assert_eq!(read_pcr_sha256(&mut engine, 5).0, 24);
}

#[test]
fn pcr_locality_and_tcb_group_rules() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);

    let d = [0x55u8; 32];
    let digests = TpmlDigestValues::new(&[TpmtHa::Sha256(&d)]).unwrap();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    // PCR 17 requires locality 2–4; locality 0, 1, and extended localities fail with LOCALITY.
    for loc in [
        Locality::ZERO,
        Locality::ONE,
        Locality::from_id(32).unwrap(),
    ] {
        let err = run_with_pw_at(
            &PCRExtend {
                pcr_handle: Handle(17),
                digests,
            },
            &[],
            &mut engine,
            loc,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::LOCALITY));
    }

    // PCR 17 at locality 2 succeeds and increments counter.
    run_with_pw_at(
        &PCRExtend {
            pcr_handle: Handle(17),
            digests,
        },
        &[],
        &mut engine,
        Locality::TWO,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(read_pcr_sha256(&mut engine, 17).0, 21);

    // PCR 20 requires locality 1–3, increments `pcrUpdateCounter` (saved by
    // `TPM2_Shutdown(STATE)` per Part 3 §9.3), and therefore clears `orderly_state`.
    run_command(
        &Shutdown {
            shutdown_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let err = run_with_pw_at(
        &PCRExtend {
            pcr_handle: Handle(20),
            digests,
        },
        &[],
        &mut engine,
        Locality::ZERO,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::LOCALITY));

    run_with_pw_at(
        &PCRExtend {
            pcr_handle: Handle(20),
            digests,
        },
        &[],
        &mut engine,
        Locality::ONE,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(read_pcr_sha256(&mut engine, 20).0, 22);
    assert_eq!(engine.state().nv.persistent.orderly_state, None);

    // Re-enter orderly shutdown so the `no_increment` PCRs below verify they do NOT clear it.
    run_command(
        &Shutdown {
            shutdown_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    // PCRs 16, 21, 22, and 23 have `no_increment` set and are not state-saved.
    // PCR 21–22 only allow extend from locality 2.
    let err = run_with_pw_at(
        &PCRExtend {
            pcr_handle: Handle(21),
            digests,
        },
        &[],
        &mut engine,
        Locality::ONE,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::LOCALITY));

    for (pcr, loc) in [
        (16, Locality::ZERO),
        (21, Locality::TWO),
        (22, Locality::TWO),
        (23, Locality::ZERO),
    ] {
        run_with_pw_at(
            &PCRExtend {
                pcr_handle: Handle(pcr),
                digests,
            },
            &[],
            &mut engine,
            loc,
            &mut rsp_buf,
        )
        .unwrap();
        assert_eq!(read_pcr_sha256(&mut engine, pcr as usize).0, 22);
    }
    assert_eq!(
        engine.state().nv.persistent.orderly_state,
        Some(OrderlyState::Clear)
    );
}

#[test]
fn pcr_startup_resume_restart_and_reset_lifecycle() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    let d = [0x99u8; 32];
    let digests = TpmlDigestValues::new(&[TpmtHa::Sha256(&d)]).unwrap();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    // Boot 1 (Reset): extend state-saved PCR 2 (+1) and volatile, no-increment
    // PCR 16 (+0), then Shutdown(State).
    let expected_pcr2 = {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        run_with_pw(
            &PCRExtend {
                pcr_handle: Handle(2),
                digests,
            },
            &[],
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        run_with_pw(
            &PCRExtend {
                pcr_handle: Handle(16),
                digests,
            },
            &[],
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        let (counter, val2) = read_pcr_sha256(&mut engine, 2);
        assert_eq!(counter, 21);
        run_command(
            &Shutdown {
                shutdown_type: TpmSu::State,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        val2
    };

    // Boot 2 (Resume): PCR 2 preserved, PCR 16 reset to 0, counter += 4 (PCRs 17..=20).
    {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::State);
        assert_eq!(read_pcr_sha256(&mut engine, 2), (25, expected_pcr2));
        assert_eq!(read_pcr_sha256(&mut engine, 16).1, [0x00; 32]);
        run_command(
            &Shutdown {
                shutdown_type: TpmSu::State,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
    }

    // Boot 3 (Restart): PCR 2 cleared, counter preserved + 20 (25 + 20 = 45).
    {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        assert_eq!(read_pcr_sha256(&mut engine, 2), (45, [0x00; 32]));
    }

    // Boot 4 (Reset, unorderly): counter resets to 20.
    {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        assert_eq!(read_pcr_sha256(&mut engine, 2), (20, [0x00; 32]));
    }
}

#[test]
fn pcr_unsupported_hash_counter_overflow_and_startup_locality() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        run_command_at(
            &Startup {
                startup_type: TpmSu::Clear,
            },
            &mut engine,
            Locality::THREE,
            &mut rsp_buf,
        )
        .unwrap();

        // Non-Resume startup at locality 3 initializes PCR 0's last byte to 3.
        let mut expected_pcr0 = [0u8; 32];
        expected_pcr0[31] = 3;
        assert_eq!(read_pcr_sha256(&mut engine, 0).1, expected_pcr0);
    }

    // Platform with no crypto hash support (`TestCrypto`) but a SHA-256 PCR bank:
    // - PCR_Read rejects unsupported hashes with HASH + P1 (`TPMI_ALG_HASH`).
    // - PCR_Extend rejects unsupported hashes with HASH + P1 (including TPM_RH_NULL).
    // - PCR_Event enters FAILURE without clearing orderly_state.
    {
        let mut no_hash_platform = NoHashPlatform;
        let mut no_hash_state = State::default();
        let mut no_hash_engine =
            start_engine(&mut no_hash_platform, &mut no_hash_state, TpmSu::Clear);

        let sha256_sel = TpmlPcrSelection::new(&[TpmsPcrSelection {
            hash: TpmiAlgHash::Sha256,
            selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
        }])
        .unwrap();
        assert_eq!(
            run_command(
                &PCRRead {
                    pcr_selection_in: sha256_sel,
                },
                &mut no_hash_engine,
                &mut rsp_buf,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::HASH.with(Position::parameter(1)))
        );

        let d = [0x22u8; 32];
        let sha256_digests = TpmlDigestValues::new(&[TpmtHa::Sha256(&d)]).unwrap();
        for handle in [Handle::RH_NULL, Handle(0)] {
            let err = run_with_pw(
                &PCRExtend {
                    pcr_handle: handle,
                    digests: sha256_digests,
                },
                &[],
                &mut no_hash_engine,
                &mut rsp_buf,
            )
            .unwrap_err();
            assert_eq!(
                err,
                ClientError::Tpm(TpmRc::HASH.with(Position::parameter(1)))
            );
        }

        run_command(
            &Shutdown {
                shutdown_type: TpmSu::Clear,
            },
            &mut no_hash_engine,
            &mut rsp_buf,
        )
        .unwrap();
        let err = run_with_pw(
            &PCREvent {
                pcr_handle: Handle(0),
                event_data: Tpm2bEvent::new(b"test").unwrap(),
            },
            &[],
            &mut no_hash_engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::FAILURE));
        assert_eq!(
            no_hash_engine.state().nv.persistent.orderly_state,
            Some(OrderlyState::Clear)
        );
    }

    // pcrUpdateCounter overflow enters sticky failure mode.
    // Resume increments pcr_update_counter by 4 (PCRs 17..=20), reaching u32::MAX.
    state.nv.persistent.orderly_state = Some(OrderlyState::State {
        startup_locality: Locality::ZERO,
    });
    state.nv.reset.pcr_update_counter = u32::MAX - 4;
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::State);
    assert_eq!(engine.state().nv.reset.pcr_update_counter, u32::MAX);
    let d = [0x11u8; 32];
    let err = run_with_pw(
        &PCRExtend {
            pcr_handle: Handle(0),
            digests: TpmlDigestValues::new(&[TpmtHa::Sha256(&d)]).unwrap(),
        },
        &[],
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::FAILURE));
    assert!(engine.state().failure.is_some());
}

#[test]
fn custom_platform_pcr_count_and_attributes() {
    // Asymmetric 2-PCR layout: SHA-256 allocates PCRs 0 and 1; SHA-384 allocates only PCR 1.
    struct CustomPcrs {
        sha256: [[u8; 32]; 2],
        sha384_pcr1: [u8; 48],
    }

    const CUSTOM_ATTRS: [PcrAttributes; 2] = [
        PcrAttributes {
            extend_locality: TpmaLocality::THREE,
            reset_locality: TpmaLocality(0),
            save_state: true,
            no_increment: false,
            drtm_reset: false,
        },
        PcrAttributes {
            extend_locality: TpmaLocality::ZERO,
            reset_locality: TpmaLocality(0),
            save_state: false,
            no_increment: true,
            drtm_reset: false,
        },
    ];

    impl PcrState for CustomPcrs {
        type Saved = [[u8; 32]; 1];
        const ZEROED: Self = Self {
            sha256: [[0; 32]; 2],
            sha384_pcr1: [0; 48],
        };
        const ZEROED_SAVED: Self::Saved = [[0; 32]; 1];

        fn attributes(&self, pcr: usize) -> Option<PcrAttributes> {
            CUSTOM_ATTRS.get(pcr).copied()
        }

        fn reset(&mut self, _locality: Locality) {
            self.sha256[0].fill(0xFF);
            self.sha256[1].fill(0x00);
            self.sha384_pcr1.fill(0x00);
        }

        fn save(&self, saved: &mut Self::Saved) {
            saved[0] = self.sha256[0];
        }

        fn restore(&mut self, saved: &Self::Saved) {
            self.sha256[0] = saved[0];
        }

        fn read(&self, alg: TpmiAlgHash, pcr: usize) -> Option<TpmtHa<'_>> {
            match (alg, pcr) {
                (TpmiAlgHash::Sha256, _) => self.sha256.get(pcr).map(TpmtHa::Sha256),
                (TpmiAlgHash::Sha384, 1) => Some(TpmtHa::Sha384(&self.sha384_pcr1)),
                _ => None,
            }
        }

        fn write(&mut self, pcr: usize, value: TpmtHa<'_>) -> bool {
            match (value, pcr) {
                (TpmtHa::Sha256(src), _) => {
                    let Some(dst) = self.sha256.get_mut(pcr) else {
                        return false;
                    };
                    *dst = *src;
                    true
                }
                (TpmtHa::Sha384(src), 1) => {
                    self.sha384_pcr1 = *src;
                    true
                }
                _ => false,
            }
        }
    }

    #[derive(Default)]
    struct CustomPlatform;
    impl Platform for CustomPlatform {
        type Crypto = CryptoBackend;
        type IndexData = DummyIndexData;
        type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 0>;
        type SessionSlots = FixedSlots<Session, 0>;
        type PcrState = CustomPcrs;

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

    let mut platform = CustomPlatform;
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    // Only PCR 0 increments counter (PCR 1 has no_increment = true); PCR 0 initializes to 0xFF.
    assert_eq!(read_pcr_sha256(&mut engine, 0), (1, [0xFF; 32]));
    assert_eq!(read_pcr_sha256(&mut engine, 1), (1, [0x00; 32]));

    // PCR 2 is out of range for this 2-PCR platform.
    let d256 = [0x42u8; 32];
    let d384 = [0x44u8; 48];
    let digests = TpmlDigestValues::new(&[TpmtHa::Sha256(&d256), TpmtHa::Sha384(&d384)]).unwrap();
    assert_eq!(
        run_with_pw(
            &PCRExtend {
                pcr_handle: Handle(2),
                digests,
            },
            &[],
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1)))
    );

    // PCR 0 only allows locality 3.
    assert_eq!(
        run_with_pw_at(
            &PCRExtend {
                pcr_handle: Handle(0),
                digests,
            },
            &[],
            &mut engine,
            Locality::ZERO,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::LOCALITY)
    );
    // PCR 0 is only allocated in SHA-256, so SHA-384 is skipped (+1 counter, not +2).
    run_with_pw_at(
        &PCRExtend {
            pcr_handle: Handle(0),
            digests,
        },
        &[],
        &mut engine,
        Locality::THREE,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(read_pcr_sha256(&mut engine, 0).0, 2);

    // PCR 1 allows locality 0, extends both banks, and does not increment counter.
    run_with_pw_at(
        &PCRExtend {
            pcr_handle: Handle(1),
            digests,
        },
        &[],
        &mut engine,
        Locality::ZERO,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(read_pcr_sha256(&mut engine, 1).0, 2);

    // Reading SHA-384 PCRs 0 and 1 returns only the allocated PCR 1.
    let sel = TpmlPcrSelection::new(&[TpmsPcrSelection {
        hash: TpmiAlgHash::Sha384,
        selection: TpmsPcrSelect::new(&[0x03, 0x00, 0x00]).unwrap(),
    }])
    .unwrap();
    let rsp = run_command(
        &PCRRead {
            pcr_selection_in: sel,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(
        rsp.pcr_selection_out.as_slice()[0].selection.pcrs(),
        &[0x02, 0x00, 0x00]
    );
    assert_eq!(rsp.pcr_values.as_slice().len(), 1);
    assert_ne!(rsp.pcr_values.as_slice()[0].as_slice(), &[0u8; 48]);

    // PCR_Event on TPM_RH_NULL returns both banks; on PCR 0 it returns only SHA-256 (+1 counter).
    let event_data = Tpm2bEvent::new(b"ev").unwrap();
    let rsp = run_with_pw(
        &PCREvent {
            pcr_handle: Handle::RH_NULL,
            event_data,
        },
        &[],
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(rsp.digests.as_slice().len(), 2);
    assert_eq!(rsp.digests.as_slice()[0].hash_alg(), TpmiAlgHash::Sha256);
    assert_eq!(rsp.digests.as_slice()[1].hash_alg(), TpmiAlgHash::Sha384);

    let rsp = run_with_pw_at(
        &PCREvent {
            pcr_handle: Handle(0),
            event_data,
        },
        &[],
        &mut engine,
        Locality::THREE,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(rsp.digests.as_slice().len(), 1);
    assert_eq!(rsp.digests.as_slice()[0].hash_alg(), TpmiAlgHash::Sha256);
    assert_eq!(read_pcr_sha256(&mut engine, 0).0, 3);
}

#[test]
fn quad_bank_event_order_and_resume() {
    let mut platform = QuadBankPlatform;
    let mut state = State::default();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let event = b"quad-bank-measurement";

    let (pcr1_sha1, pcr1_sha256, pcr1_sha384, pcr1_sha512) = {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);

        let rsp = run_with_pw(
            &PCREvent {
                pcr_handle: Handle(1),
                event_data: Tpm2bEvent::new(event).unwrap(),
            },
            &[],
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        assert_eq!(rsp.digests.as_slice().len(), 4);
        assert_eq!(rsp.digests.as_slice()[0].hash_alg(), TpmiAlgHash::Sha1);
        assert_eq!(rsp.digests.as_slice()[1].hash_alg(), TpmiAlgHash::Sha256);
        assert_eq!(rsp.digests.as_slice()[2].hash_alg(), TpmiAlgHash::Sha384);
        assert_eq!(rsp.digests.as_slice()[3].hash_alg(), TpmiAlgHash::Sha512);

        let (_, v1) = read_pcr::<_, 20>(&mut engine, TpmiAlgHash::Sha1, 1);
        let (_, v256) = read_pcr::<_, 32>(&mut engine, TpmiAlgHash::Sha256, 1);
        let (_, v384) = read_pcr::<_, 48>(&mut engine, TpmiAlgHash::Sha384, 1);
        let (counter, v512) = read_pcr::<_, 64>(&mut engine, TpmiAlgHash::Sha512, 1);
        assert_eq!(counter, 24);

        run_command(
            &Shutdown {
                shutdown_type: TpmSu::State,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        (v1, v256, v384, v512)
    };

    let mut engine = start_engine(&mut platform, &mut state, TpmSu::State);
    assert_eq!(
        read_pcr::<_, 20>(&mut engine, TpmiAlgHash::Sha1, 1).1,
        pcr1_sha1
    );
    assert_eq!(
        read_pcr::<_, 32>(&mut engine, TpmiAlgHash::Sha256, 1).1,
        pcr1_sha256
    );
    assert_eq!(
        read_pcr::<_, 48>(&mut engine, TpmiAlgHash::Sha384, 1).1,
        pcr1_sha384
    );
    assert_eq!(
        read_pcr::<_, 64>(&mut engine, TpmiAlgHash::Sha512, 1).1,
        pcr1_sha512
    );
}

#[test]
fn remaining_bank_aliases_tri_tuple_state_new_and_misbehaving_pcr_state() {
    // State::new resets PCRs in place to Locality::ZERO (DRTM PCRs = 0xFF).
    let state = State::<CryptoPlatform>::new(Nv::default());
    assert_eq!(
        state.pcrs.read(TpmiAlgHash::Sha256, 0).unwrap().digest(),
        &[0x00; 32]
    );
    assert_eq!(
        state.pcrs.read(TpmiAlgHash::Sha256, 17).unwrap().digest(),
        &[0xFF; 32]
    );

    // 3-bank tuple exercises reset, write, read, save, and restore.
    let mut tri = PcClientPcrs::<(Sha1Bank, Sha256Bank, Sha384Bank)>::default();
    let mut tri_saved =
        <PcClientPcrs<(Sha1Bank, Sha256Bank, Sha384Bank)> as PcrState>::ZEROED_SAVED;
    assert!(tri.write(3, TpmtHa::Sha384(&[0xAB; 48])));
    tri.save(&mut tri_saved);
    tri.reset(Locality::ZERO);
    assert_eq!(
        tri.read(TpmiAlgHash::Sha384, 3).unwrap().digest(),
        &[0x00; 48]
    );
    tri.restore(&tri_saved);
    assert_eq!(
        tri.read(TpmiAlgHash::Sha384, 3).unwrap().digest(),
        &[0xAB; 48]
    );

    // Remaining 4 hash bank aliases (SM3-256, SHA3-256, SHA3-384, SHA3-512).
    type OtherBanks = PcClientPcrs<(Sm3_256Bank, Sha3_256Bank, Sha3_384Bank, Sha3_512Bank)>;
    let mut other = OtherBanks::ZEROED;
    other.reset(Locality::THREE);
    assert_eq!(other.read(TpmiAlgHash::Sm3_256, 0).unwrap().digest()[31], 3);
    assert_eq!(
        other.read(TpmiAlgHash::Sha3_256, 0).unwrap().digest()[31],
        3
    );
    assert_eq!(
        other.read(TpmiAlgHash::Sha3_384, 0).unwrap().digest()[47],
        3
    );
    assert_eq!(
        other.read(TpmiAlgHash::Sha3_512, 0).unwrap().digest()[63],
        3
    );
    assert!(other.write(1, TpmtHa::Sm3_256(&[0x11; 32])));
    assert!(other.write(1, TpmtHa::Sha3_256(&[0x22; 32])));
    assert!(other.write(1, TpmtHa::Sha3_384(&[0x33; 48])));
    assert!(other.write(1, TpmtHa::Sha3_512(&[0x44; 64])));
    let mut other_saved = OtherBanks::ZEROED_SAVED;
    other.save(&mut other_saved);
    other.reset(Locality::ZERO);
    other.restore(&other_saved);
    assert_eq!(
        other.read(TpmiAlgHash::Sm3_256, 1).unwrap().digest(),
        &[0x11; 32]
    );
    assert_eq!(
        other.read(TpmiAlgHash::Sha3_256, 1).unwrap().digest(),
        &[0x22; 32]
    );
    assert_eq!(
        other.read(TpmiAlgHash::Sha3_384, 1).unwrap().digest(),
        &[0x33; 48]
    );
    assert_eq!(
        other.read(TpmiAlgHash::Sha3_512, 1).unwrap().digest(),
        &[0x44; 64]
    );

    // Defensive engine checks when a PcrState returns a mismatched algorithm or fails write.
    struct BadReadPcrs {
        sha1: [u8; 20],
        sha256: [u8; 32],
    }
    impl PcrState for BadReadPcrs {
        type Saved = ();
        const ZEROED: Self = Self {
            sha1: [0; 20],
            sha256: [0; 32],
        };
        const ZEROED_SAVED: Self::Saved = ();
        fn attributes(&self, pcr: usize) -> Option<PcrAttributes> {
            (pcr < 2).then_some(PC_CLIENT_PCR_ATTRIBUTES[pcr])
        }
        fn reset(&mut self, _locality: Locality) {}
        fn save(&self, _saved: &mut ()) {}
        fn restore(&mut self, _saved: &()) {}
        fn read(&self, alg: TpmiAlgHash, pcr: usize) -> Option<TpmtHa<'_>> {
            match (alg, pcr) {
                // PCR 0 violates the contract by returning Sha1 when Sha256 was requested.
                (TpmiAlgHash::Sha256, 0) => Some(TpmtHa::Sha1(&self.sha1)),
                // PCR 1 returns a valid Sha256 read, but write() below returns false.
                (TpmiAlgHash::Sha256, 1) => Some(TpmtHa::Sha256(&self.sha256)),
                _ => None,
            }
        }
        fn write(&mut self, _pcr: usize, _value: TpmtHa<'_>) -> bool {
            false
        }
    }

    struct BadPlatform;
    impl Platform for BadPlatform {
        type Crypto = CryptoBackend;
        type IndexData = DummyIndexData;
        type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 0>;
        type SessionSlots = FixedSlots<Session, 0>;
        type PcrState = BadReadPcrs;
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

    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let d = [0xAAu8; 32];
    let digests = TpmlDigestValues::new(&[TpmtHa::Sha256(&d)]).unwrap();

    // Mismatched read alg in PCR_Read enters failure mode.
    {
        let mut platform = BadPlatform;
        let mut state = State::default();
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        let sel = TpmlPcrSelection::new(&[TpmsPcrSelection {
            hash: TpmiAlgHash::Sha256,
            selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
        }])
        .unwrap();
        let err = run_command(
            &PCRRead {
                pcr_selection_in: sel,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::FAILURE));
        assert!(engine.state().failure.is_some());
    }

    // Mismatched read alg in PCR_Extend enters failure mode.
    {
        let mut platform = BadPlatform;
        let mut state = State::default();
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        let err = run_with_pw(
            &PCRExtend {
                pcr_handle: Handle(0),
                digests,
            },
            &[],
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::FAILURE));
        assert!(engine.state().failure.is_some());
    }

    // Failing write() in PCR_Extend enters failure mode.
    {
        let mut platform = BadPlatform;
        let mut state = State::default();
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        let err = run_with_pw(
            &PCRExtend {
                pcr_handle: Handle(1),
                digests,
            },
            &[],
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::FAILURE));
        assert!(engine.state().failure.is_some());
    }
}

#[test]
fn pcr_session_authorization() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    let d = [0x33u8; 32];
    let digests = TpmlDigestValues::new(&[TpmtHa::Sha256(&d)]).unwrap();
    let event_data = Tpm2bEvent::new(b"auth-test").unwrap();

    // Missing session on PCR_Extend and PCR_Event -> AUTH_MISSING.
    for handle in [Handle(0), Handle::RH_NULL] {
        assert_eq!(
            run_command(
                &PCRExtend {
                    pcr_handle: handle,
                    digests,
                },
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::AUTH_MISSING)
        );
        assert_eq!(
            run_command(
                &PCREvent {
                    pcr_handle: handle,
                    event_data,
                },
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::AUTH_MISSING)
        );
    }

    // Wrong password on PCR handle or TPM_RH_NULL -> BAD_AUTH + S1 (DA-exempt).
    for handle in [Handle(0), Handle::RH_NULL] {
        assert_eq!(
            run_with_pw(
                &PCRExtend {
                    pcr_handle: handle,
                    digests,
                },
                b"wrong",
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1)))
        );
        assert_eq!(
            run_with_pw(
                &PCREvent {
                    pcr_handle: handle,
                    event_data,
                },
                b"wrong",
                &mut engine,
                &mut rsp_buf,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1)))
        );
    }

    // Trailing-zero password matches empty PCR authValue.
    run_with_pw(
        &PCRExtend {
            pcr_handle: Handle(0),
            digests,
        },
        &[0, 0, 0],
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    run_with_pw(
        &PCREvent {
            pcr_handle: Handle(0),
            event_data,
        },
        &[0, 0],
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    // 0-auth PCR_Read rejects a password session with ATTRIBUTES + S1.
    let sel = TpmlPcrSelection::new(&[TpmsPcrSelection {
        hash: TpmiAlgHash::Sha256,
        selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
    }])
    .unwrap();
    assert_eq!(
        run_with_pw(
            &PCRRead {
                pcr_selection_in: sel,
            },
            &[],
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::session(1)))
    );
}
