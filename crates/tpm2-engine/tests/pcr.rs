mod common;

use tpm2::commands::{PCREvent, PCRExtend, PCRRead, Shutdown, Startup};
use tpm2::crypto::{CryptoError, backend::Random, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Command, Connection, Handle, Locality, Tpm2bEvent, TpmSu, TpmaLocality, TpmiAlgHash,
    TpmlDigestValues, TpmlPcrSelection, TpmsPcrSelect, TpmsPcrSelection, TpmtHa,
};
use tpm2_client::protocol::{CMD_BUFFER_SIZE, marshal_command, unmarshal_response};
use tpm2_client::{ClientError, run_command};
use tpm2_engine::pcr::{
    PC_CLIENT_PCR_ATTRIBUTES, PcClientPcrs, PcClientSha256Pcrs, PcrAttributes, PcrState, Sha1Bank,
    Sha3_256Bank, Sha3_384Bank, Sha3_512Bank, Sha256Bank, Sha384Bank, Sha512Bank, Sm3_256Bank,
};
use tpm2_engine::platform::{EvictData, IndexData, Platform};
use tpm2_engine::state::{Nv, OrderlyState, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, ResponseBufferTooSmall};
use tpm2_rustcrypto::RustCrypto;

#[derive(Default)]
struct DummyIndexData;
impl IndexData for DummyIndexData {}

#[derive(Default)]
struct DummyEvictData;
impl EvictData for DummyEvictData {}

/// PC Client platform with `RustCrypto` and only a SHA-256 PCR bank (even though
/// `RustCrypto` also supports SHA-1, SHA-384, and SHA-512).
#[derive(Default)]
struct CryptoPlatform;

impl Platform for CryptoPlatform {
    type Crypto = RustCrypto;
    type IndexData = DummyIndexData;
    type EvictData = DummyEvictData;
    type PcrState = PcClientSha256Pcrs;

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
        Ok(())
    }
}

/// Multi-bank PC Client platform with SHA-1 and SHA-256 enabled.
#[derive(Default)]
struct DualBankPlatform;

impl Platform for DualBankPlatform {
    type Crypto = RustCrypto;
    type IndexData = DummyIndexData;
    type EvictData = DummyEvictData;
    type PcrState = PcClientPcrs<(Sha1Bank, Sha256Bank)>;

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
        Ok(())
    }
}

/// Asymmetric PC Client platform: 24 SHA-256 PCRs (16 saved) plus 8 SHA-384 PCRs (8 saved).
#[derive(Default)]
struct AsymmetricPlatform;

impl Platform for AsymmetricPlatform {
    type Crypto = RustCrypto;
    type IndexData = DummyIndexData;
    type EvictData = DummyEvictData;
    type PcrState = PcClientPcrs<(Sha256Bank, Sha384Bank<8, 8>)>;

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
        Ok(())
    }
}

/// Four-bank PC Client platform covering SHA-1, SHA-256, SHA-384, and SHA-512.
#[derive(Default)]
struct QuadBankPlatform;

impl Platform for QuadBankPlatform {
    type Crypto = RustCrypto;
    type IndexData = DummyIndexData;
    type EvictData = DummyEvictData;
    type PcrState = PcClientPcrs<(Sha1Bank, Sha256Bank, Sha384Bank, Sha512Bank)>;

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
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
    type EvictData = DummyEvictData;
    type PcrState = PcClientSha256Pcrs;

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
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

    // Request unallocated SHA-1 and SM3 banks (SHA-1 is supported by RustCrypto
    // without a PCR bank; SM3 is unsupported by RustCrypto) plus all 24 SHA-256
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
            hash: TpmiAlgHash::Sm3_256,
            selection: TpmsPcrSelect::new(&[0xFF, 0xFF, 0xFF]).unwrap(),
        },
        TpmsPcrSelection {
            hash: TpmiAlgHash::Sha256,
            selection: TpmsPcrSelect::new(&[0xFF, 0xFF, 0xFF]).unwrap(),
        },
    ])
    .unwrap();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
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
    run_command(
        &PCRExtend {
            pcr_handle: Handle::RH_NULL,
            digests,
        },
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
    run_command(
        &PCRExtend {
            pcr_handle: Handle(0),
            digests,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(engine.state().nv.persistent.orderly_state, None);

    let mut expected1 = [0u8; 32];
    hash::<RustCrypto>(TpmiAlgHash::Sha256, &[&[0u8; 32], &d1], &mut expected1).unwrap();
    let (counter, val1) = read_pcr_sha256(&mut engine, 0);
    assert_eq!(counter, 21);
    assert_eq!(val1, expected1);

    // Extending an unallocated bank (SHA-1) is silently skipped (counter unchanged).
    let sha1_d = [0x11u8; 20];
    run_command(
        &PCRExtend {
            pcr_handle: Handle(0),
            digests: TpmlDigestValues::new(&[TpmtHa::Sha1(&sha1_d)]).unwrap(),
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(read_pcr_sha256(&mut engine, 0), (21, expected1));

    // Invalid PCR handles rejected with VALUE + handle 1.
    for bad in [Handle(24), Handle::RH_OWNER] {
        let err = run_command(
            &PCRExtend {
                pcr_handle: bad,
                digests,
            },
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
    hash::<RustCrypto>(TpmiAlgHash::Sha1, &[event], &mut exp_sha1).unwrap();
    hash::<RustCrypto>(TpmiAlgHash::Sha256, &[event], &mut exp_sha256).unwrap();

    // Single-bank platform (SHA-256 only): PCR_Event returns only SHA-256 even
    // though RustCrypto also supports SHA-1/384/512.
    {
        let mut platform = CryptoPlatform;
        let mut state = State::default();
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
        let rsp = run_command(
            &PCREvent {
                pcr_handle: Handle::RH_NULL,
                event_data: Tpm2bEvent::new(event).unwrap(),
            },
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
    let rsp = run_command(
        &PCREvent {
            pcr_handle: Handle::RH_NULL,
            event_data: Tpm2bEvent::new(event).unwrap(),
        },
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
    let rsp = run_command(
        &PCREvent {
            pcr_handle: Handle(4),
            event_data: Tpm2bEvent::new(event).unwrap(),
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(rsp.digests.as_slice().len(), 2);

    let mut exp_pcr4_sha256 = [0u8; 32];
    hash::<RustCrypto>(
        TpmiAlgHash::Sha256,
        &[&[0u8; 32], &exp_sha256],
        &mut exp_pcr4_sha256,
    )
    .unwrap();
    assert_eq!(read_pcr_sha256(&mut engine, 4), (22, exp_pcr4_sha256));

    let mut exp_pcr4_sha1 = [0u8; 20];
    hash::<RustCrypto>(
        TpmiAlgHash::Sha1,
        &[&[0u8; 20], &exp_sha1],
        &mut exp_pcr4_sha1,
    )
    .unwrap();
    assert_eq!(engine.state().pcrs.banks.0.digests[4], exp_pcr4_sha1);

    // 3. Empty event data (size 0) still hashes and extends.
    let rsp = run_command(
        &PCREvent {
            pcr_handle: Handle(5),
            event_data: Tpm2bEvent::new(&[]).unwrap(),
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let mut empty_sha256 = [0u8; 32];
    hash::<RustCrypto>(TpmiAlgHash::Sha256, &[&[]], &mut empty_sha256).unwrap();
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
        let err = run_command_at(
            &PCRExtend {
                pcr_handle: Handle(17),
                digests,
            },
            &mut engine,
            loc,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::LOCALITY));
    }

    // PCR 17 at locality 2 succeeds and increments counter.
    run_command_at(
        &PCRExtend {
            pcr_handle: Handle(17),
            digests,
        },
        &mut engine,
        Locality::TWO,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(read_pcr_sha256(&mut engine, 17).0, 21);

    // PCR 20 requires locality 1–3, increments the counter, and does NOT clear orderly_state.
    run_command(
        &Shutdown {
            shutdown_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let err = run_command_at(
        &PCRExtend {
            pcr_handle: Handle(20),
            digests,
        },
        &mut engine,
        Locality::ZERO,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::LOCALITY));

    run_command_at(
        &PCRExtend {
            pcr_handle: Handle(20),
            digests,
        },
        &mut engine,
        Locality::ONE,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(read_pcr_sha256(&mut engine, 20).0, 22);
    assert_eq!(
        engine.state().nv.persistent.orderly_state,
        Some(OrderlyState::Clear)
    );

    // PCRs 16, 21, 22, and 23 have `no_increment` set and are not state-saved.
    // PCR 21–22 only allow extend from locality 2.
    let err = run_command_at(
        &PCRExtend {
            pcr_handle: Handle(21),
            digests,
        },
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
        run_command_at(
            &PCRExtend {
                pcr_handle: Handle(pcr),
                digests,
            },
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
        run_command(
            &PCRExtend {
                pcr_handle: Handle(2),
                digests,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        run_command(
            &PCRExtend {
                pcr_handle: Handle(16),
                digests,
            },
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
    // - PCR_Read reads directly from the bank without checking crypto support.
    // - PCR_Extend rejects unsupported hashes with HASH + P1 (including TPM_RH_NULL).
    // - PCR_Event enters FAILURE without clearing orderly_state.
    {
        let mut no_hash_platform = NoHashPlatform;
        let mut no_hash_state = State::default();
        let mut no_hash_engine =
            start_engine(&mut no_hash_platform, &mut no_hash_state, TpmSu::Clear);

        assert_eq!(read_pcr_sha256(&mut no_hash_engine, 0), (20, [0x00; 32]));

        let d = [0x22u8; 32];
        let sha256_digests = TpmlDigestValues::new(&[TpmtHa::Sha256(&d)]).unwrap();
        for handle in [Handle::RH_NULL, Handle(0)] {
            let err = run_command(
                &PCRExtend {
                    pcr_handle: handle,
                    digests: sha256_digests,
                },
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
        let err = run_command(
            &PCREvent {
                pcr_handle: Handle(0),
                event_data: Tpm2bEvent::new(b"test").unwrap(),
            },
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
    let err = run_command(
        &PCRExtend {
            pcr_handle: Handle(0),
            digests: TpmlDigestValues::new(&[TpmtHa::Sha256(&d)]).unwrap(),
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::FAILURE));
    assert!(engine.state().failure.is_some());
}

#[test]
fn custom_platform_pcr_count_and_attributes() {
    struct CustomPcrs {
        sha256: [[u8; 32]; 2],
    }

    const CUSTOM_ATTRS: [PcrAttributes; 2] = [
        PcrAttributes {
            extend_locality: TpmaLocality::THREE,
            reset_locality: TpmaLocality(0),
            save_state: true,
            no_increment: false,
        },
        PcrAttributes {
            extend_locality: TpmaLocality::ZERO,
            reset_locality: TpmaLocality(0),
            save_state: false,
            no_increment: true,
        },
    ];

    impl PcrState for CustomPcrs {
        type Saved = [[u8; 32]; 1];
        const ZEROED: Self = Self {
            sha256: [[0; 32]; 2],
        };
        const ZEROED_SAVED: Self::Saved = [[0; 32]; 1];

        fn attributes(&self, pcr: usize) -> Option<PcrAttributes> {
            CUSTOM_ATTRS.get(pcr).copied()
        }

        fn reset(&mut self, _locality: Locality) {
            self.sha256[0].fill(0xFF);
            self.sha256[1].fill(0x00);
        }

        fn save(&self, saved: &mut Self::Saved) {
            saved[0] = self.sha256[0];
        }

        fn restore(&mut self, saved: &Self::Saved) {
            self.sha256[0] = saved[0];
        }

        fn read(&self, alg: TpmiAlgHash, pcr: usize) -> Option<TpmtHa<'_>> {
            match alg {
                TpmiAlgHash::Sha256 => self.sha256.get(pcr).map(TpmtHa::Sha256),
                _ => None,
            }
        }

        fn write(&mut self, pcr: usize, value: TpmtHa<'_>) -> bool {
            let TpmtHa::Sha256(src) = value else {
                return false;
            };
            let Some(dst) = self.sha256.get_mut(pcr) else {
                return false;
            };
            *dst = *src;
            true
        }
    }

    #[derive(Default)]
    struct CustomPlatform;
    impl Platform for CustomPlatform {
        type Crypto = RustCrypto;
        type IndexData = DummyIndexData;
        type EvictData = DummyEvictData;
        type PcrState = CustomPcrs;

        fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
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
    let d = [0x42u8; 32];
    let digests = TpmlDigestValues::new(&[TpmtHa::Sha256(&d)]).unwrap();
    assert_eq!(
        run_command(
            &PCRExtend {
                pcr_handle: Handle(2),
                digests,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1)))
    );

    // PCR 0 only allows locality 3.
    assert_eq!(
        run_command_at(
            &PCRExtend {
                pcr_handle: Handle(0),
                digests,
            },
            &mut engine,
            Locality::ZERO,
            &mut rsp_buf,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::LOCALITY)
    );
    run_command_at(
        &PCRExtend {
            pcr_handle: Handle(0),
            digests,
        },
        &mut engine,
        Locality::THREE,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(read_pcr_sha256(&mut engine, 0).0, 2);

    // PCR 1 allows locality 0 and does not increment counter.
    run_command_at(
        &PCRExtend {
            pcr_handle: Handle(1),
            digests,
        },
        &mut engine,
        Locality::ZERO,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(read_pcr_sha256(&mut engine, 1).0, 2);
}

#[test]
fn asymmetric_sha256_and_sha384_extend_event_and_resume() {
    let mut platform = AsymmetricPlatform;
    let mut state = State::default();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    let mut exp_pcr0_sha256 = [0u8; 32];
    exp_pcr0_sha256[31] = 3;
    let mut exp_pcr0_sha384 = [0u8; 48];
    exp_pcr0_sha384[47] = 3;

    let d256 = [0x33u8; 32];
    let d384 = [0x44u8; 48];
    let event = b"asymmetric-event";
    let mut ev_sha256 = [0u8; 32];
    let mut ev_sha384 = [0u8; 48];
    hash::<RustCrypto>(TpmiAlgHash::Sha256, &[event], &mut ev_sha256).unwrap();
    hash::<RustCrypto>(TpmiAlgHash::Sha384, &[event], &mut ev_sha384).unwrap();

    let (expected_pcr4_sha256, expected_pcr4_sha384) = {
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

        // Startup at locality 3 sets PCR 0's last byte to 3 in both banks.
        assert_eq!(read_pcr_sha256(&mut engine, 0), (20, exp_pcr0_sha256));
        assert_eq!(
            read_pcr::<_, 48>(&mut engine, TpmiAlgHash::Sha384, 0),
            (20, exp_pcr0_sha384)
        );

        // Requesting PCRs 8..23 in SHA-384 returns no digests with all bits cleared.
        let sel = TpmlPcrSelection::new(&[TpmsPcrSelection {
            hash: TpmiAlgHash::Sha384,
            selection: TpmsPcrSelect::new(&[0x00, 0xFF, 0xFF]).unwrap(),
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
        assert!(rsp.pcr_values.as_slice().is_empty());
        assert_eq!(
            rsp.pcr_selection_out.as_slice()[0].selection.pcrs(),
            &[0x00, 0x00, 0x00]
        );

        // Extend PCR 4 in both SHA-256 and SHA-384 (+2 counter).
        let both_digests =
            TpmlDigestValues::new(&[TpmtHa::Sha256(&d256), TpmtHa::Sha384(&d384)]).unwrap();
        run_command(
            &PCRExtend {
                pcr_handle: Handle(4),
                digests: both_digests,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        assert_eq!(read_pcr_sha256(&mut engine, 4).0, 22);

        // Extend PCR 8 with both SHA-256 and SHA-384: only SHA-256 is allocated (+1 counter).
        run_command(
            &PCRExtend {
                pcr_handle: Handle(8),
                digests: both_digests,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        assert_eq!(read_pcr_sha256(&mut engine, 8).0, 23);

        // Extend PCR 16 with both SHA-256 and SHA-384: only SHA-256 is allocated,
        // and PCR 16 has `no_increment` set (+0 counter).
        run_command(
            &PCRExtend {
                pcr_handle: Handle(16),
                digests: both_digests,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        let (counter, pcr16) = read_pcr_sha256(&mut engine, 16);
        assert_eq!(counter, 23);
        assert_ne!(pcr16, [0u8; 32]);

        // PCR_Event with TPM_RH_NULL returns both SHA-256 and SHA-384 (ascending alg-ID order).
        let rsp = run_command(
            &PCREvent {
                pcr_handle: Handle::RH_NULL,
                event_data: Tpm2bEvent::new(event).unwrap(),
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        assert_eq!(rsp.digests.as_slice().len(), 2);
        assert_eq!(rsp.digests.as_slice()[0].hash_alg(), TpmiAlgHash::Sha256);
        assert_eq!(rsp.digests.as_slice()[0].digest(), &ev_sha256);
        assert_eq!(rsp.digests.as_slice()[1].hash_alg(), TpmiAlgHash::Sha384);
        assert_eq!(rsp.digests.as_slice()[1].digest(), &ev_sha384);

        // PCR_Event on PCR 4 returns and extends both banks (+2 counter -> 25).
        let rsp = run_command(
            &PCREvent {
                pcr_handle: Handle(4),
                event_data: Tpm2bEvent::new(event).unwrap(),
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        assert_eq!(rsp.digests.as_slice().len(), 2);

        // PCR_Event on PCR 16 returns and extends only SHA-256 (+0 counter -> 25, no_increment).
        let rsp = run_command(
            &PCREvent {
                pcr_handle: Handle(16),
                event_data: Tpm2bEvent::new(event).unwrap(),
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        assert_eq!(rsp.digests.as_slice().len(), 1);
        assert_eq!(rsp.digests.as_slice()[0].hash_alg(), TpmiAlgHash::Sha256);
        assert_eq!(rsp.digests.as_slice()[0].digest(), &ev_sha256);

        let (counter, pcr4_256) = read_pcr_sha256(&mut engine, 4);
        let (_, pcr4_384) = read_pcr::<_, 48>(&mut engine, TpmiAlgHash::Sha384, 4);
        assert_eq!(counter, 25);

        let mut step1_256 = [0u8; 32];
        let mut expected_256 = [0u8; 32];
        hash::<RustCrypto>(TpmiAlgHash::Sha256, &[&[0u8; 32], &d256], &mut step1_256).unwrap();
        hash::<RustCrypto>(
            TpmiAlgHash::Sha256,
            &[&step1_256, &ev_sha256],
            &mut expected_256,
        )
        .unwrap();
        assert_eq!(pcr4_256, expected_256);

        let mut step1_384 = [0u8; 48];
        let mut expected_384 = [0u8; 48];
        hash::<RustCrypto>(TpmiAlgHash::Sha384, &[&[0u8; 48], &d384], &mut step1_384).unwrap();
        hash::<RustCrypto>(
            TpmiAlgHash::Sha384,
            &[&step1_384, &ev_sha384],
            &mut expected_384,
        )
        .unwrap();
        assert_eq!(pcr4_384, expected_384);

        run_command(
            &Shutdown {
                shutdown_type: TpmSu::State,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        (pcr4_256, pcr4_384)
    };

    // Resume at locality 3: state-saved PCRs 0 and 4 restored in both banks;
    // volatile PCR 16 reset to zero in SHA-256.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        run_command_at(
            &Startup {
                startup_type: TpmSu::State,
            },
            &mut engine,
            Locality::THREE,
            &mut rsp_buf,
        )
        .unwrap();

        assert_eq!(read_pcr_sha256(&mut engine, 0), (29, exp_pcr0_sha256));
        assert_eq!(
            read_pcr::<_, 48>(&mut engine, TpmiAlgHash::Sha384, 0),
            (29, exp_pcr0_sha384)
        );
        assert_eq!(read_pcr_sha256(&mut engine, 4).1, expected_pcr4_sha256);
        assert_eq!(
            read_pcr::<_, 48>(&mut engine, TpmiAlgHash::Sha384, 4).1,
            expected_pcr4_sha384
        );
        assert_eq!(read_pcr_sha256(&mut engine, 16).1, [0u8; 32]);
    }
}

#[test]
fn quad_bank_event_order_and_resume() {
    let mut platform = QuadBankPlatform;
    let mut state = State::default();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let event = b"quad-bank-measurement";

    let (pcr1_sha1, pcr1_sha256, pcr1_sha384, pcr1_sha512) = {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);

        let rsp = run_command(
            &PCREvent {
                pcr_handle: Handle(1),
                event_data: Tpm2bEvent::new(event).unwrap(),
            },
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
        type Crypto = RustCrypto;
        type IndexData = DummyIndexData;
        type EvictData = DummyEvictData;
        type PcrState = BadReadPcrs;
        fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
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
        let err = run_command(
            &PCRExtend {
                pcr_handle: Handle(0),
                digests,
            },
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
        let err = run_command(
            &PCRExtend {
                pcr_handle: Handle(1),
                digests,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::FAILURE));
        assert!(engine.state().failure.is_some());
    }
}
