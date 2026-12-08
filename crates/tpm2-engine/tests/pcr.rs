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
    PC_CLIENT_PCR_ATTRIBUTES, PcClientSha256Pcrs, PcrAttributes, PcrBanks, PcrInitValue,
};
use tpm2_engine::platform::{EvictData, IndexData, Platform};
use tpm2_engine::state::{OrderlyState, State};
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
    type PcrBanks = PcClientSha256Pcrs;

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
        Ok(())
    }
}

/// Multi-bank PC Client PCR storage with SHA-1 and SHA-256 enabled.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Sha1AndSha256Pcrs {
    sha1: [[u8; 20]; 24],
    sha256: [[u8; 32]; 24],
}

#[derive(Default)]
struct Sha1AndSha256Saved {
    sha1: [[u8; 20]; 16],
    sha256: [[u8; 32]; 16],
}

impl PcrBanks for Sha1AndSha256Pcrs {
    type Saved = Sha1AndSha256Saved;
    const ATTRIBUTES: &'static [PcrAttributes] = &PC_CLIENT_PCR_ATTRIBUTES;
    const BANKS: &'static [TpmiAlgHash] = &[TpmiAlgHash::Sha1, TpmiAlgHash::Sha256];

    fn value(&self, bank: TpmiAlgHash, pcr: usize) -> Option<&[u8]> {
        match bank {
            TpmiAlgHash::Sha1 => self.sha1.get(pcr).map(|d| d.as_slice()),
            TpmiAlgHash::Sha256 => self.sha256.get(pcr).map(|d| d.as_slice()),
            _ => None,
        }
    }

    fn value_mut(&mut self, bank: TpmiAlgHash, pcr: usize) -> Option<&mut [u8]> {
        match bank {
            TpmiAlgHash::Sha1 => self.sha1.get_mut(pcr).map(|d| d.as_mut_slice()),
            TpmiAlgHash::Sha256 => self.sha256.get_mut(pcr).map(|d| d.as_mut_slice()),
            _ => None,
        }
    }

    fn save_state(&self, saved: &mut Self::Saved) {
        saved.sha1.copy_from_slice(&self.sha1[..16]);
        saved.sha256.copy_from_slice(&self.sha256[..16]);
    }

    fn restore_state(&mut self, saved: &Self::Saved) {
        self.sha1[..16].copy_from_slice(&saved.sha1);
        self.sha256[..16].copy_from_slice(&saved.sha256);
    }
}

#[derive(Default)]
struct DualBankPlatform;

impl Platform for DualBankPlatform {
    type Crypto = RustCrypto;
    type IndexData = DummyIndexData;
    type EvictData = DummyEvictData;
    type PcrBanks = Sha1AndSha256Pcrs;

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
    type PcrBanks = PcClientSha256Pcrs;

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

fn read_pcr_sha256<P: Platform>(engine: &mut Engine<'_, P>, pcr: usize) -> (u32, [u8; 32]) {
    let mut bits = [0u8; 3];
    bits[pcr / 8] = 1u8 << (pcr % 8);
    let sel = TpmlPcrSelection::new(&[TpmsPcrSelection {
        hash: TpmiAlgHash::Sha256,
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
    let val: [u8; 32] = rsp.pcr_values.as_slice()[0].as_slice().try_into().unwrap();
    (rsp.pcr_update_counter, val)
}

#[test]
fn pcr_read_initial_values_filtering_and_pagination() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);

    // After TPM Reset: 21 non-TCB PCRs changed (0..=19, 23).
    let (counter, pcr0) = read_pcr_sha256(&mut engine, 0);
    assert_eq!(counter, 21);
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

    assert_eq!(rsp.pcr_update_counter, 21);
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
    assert_eq!(read_pcr_sha256(&mut engine, 0).0, 21);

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
    assert_eq!(counter, 22);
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
    assert_eq!(read_pcr_sha256(&mut engine, 0), (22, expected1));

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
    assert_eq!(read_pcr_sha256(&mut engine, 4), (21, [0u8; 32]));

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
    assert_eq!(read_pcr_sha256(&mut engine, 4), (23, exp_pcr4_sha256));

    let mut exp_pcr4_sha1 = [0u8; 20];
    hash::<RustCrypto>(
        TpmiAlgHash::Sha1,
        &[&[0u8; 20], &exp_sha1],
        &mut exp_pcr4_sha1,
    )
    .unwrap();
    assert_eq!(engine.state().pcrs.sha1[4], exp_pcr4_sha1);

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
    assert_eq!(read_pcr_sha256(&mut engine, 5).0, 25);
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
    assert_eq!(read_pcr_sha256(&mut engine, 17).0, 22);

    // PCR 20 (TCB group) requires locality 1–3; does NOT increment counter or clear orderly_state.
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
}

#[test]
fn pcr_startup_resume_restart_and_reset_lifecycle() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    let d = [0x99u8; 32];
    let digests = TpmlDigestValues::new(&[TpmtHa::Sha256(&d)]).unwrap();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    // Boot 1 (Reset): extend state-saved PCR 2 and volatile PCR 16, then Shutdown(State).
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
        assert_eq!(counter, 23);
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

    // Boot 2 (Resume): PCR 2 preserved, PCR 16 reset to 0, counter += 5 (PCRs 16..=19, 23).
    {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::State);
        assert_eq!(read_pcr_sha256(&mut engine, 2), (28, expected_pcr2));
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

    // Boot 3 (Restart): PCR 2 cleared, counter preserved + 21 (28 + 21 = 49).
    {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        assert_eq!(read_pcr_sha256(&mut engine, 2), (49, [0x00; 32]));
    }

    // Boot 4 (Reset, unorderly): counter resets to 21.
    {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        assert_eq!(read_pcr_sha256(&mut engine, 2), (21, [0x00; 32]));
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

        assert_eq!(read_pcr_sha256(&mut no_hash_engine, 0), (21, [0x00; 32]));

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
    // Resume increments pcr_update_counter by 5 (PCRs 16..=19, 23), reaching u32::MAX.
    state.nv.persistent.orderly_state = Some(OrderlyState::State {
        startup_locality: Locality::ZERO,
    });
    state.nv.reset.pcr_update_counter = u32::MAX - 5;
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
    #[derive(Default)]
    struct CustomPcrs {
        sha256: [[u8; 32]; 2],
    }

    const CUSTOM_ATTRS: [PcrAttributes; 2] = [
        PcrAttributes {
            extend_locality: TpmaLocality::THREE,
            reset_locality: TpmaLocality(0),
            init_value: PcrInitValue::Ones,
            save_state: true,
            no_increment: false,
        },
        PcrAttributes {
            extend_locality: TpmaLocality::ZERO,
            reset_locality: TpmaLocality(0),
            init_value: PcrInitValue::Zero,
            save_state: false,
            no_increment: true,
        },
    ];

    impl PcrBanks for CustomPcrs {
        type Saved = [[u8; 32]; 1];
        const ATTRIBUTES: &'static [PcrAttributes] = &CUSTOM_ATTRS;
        const BANKS: &'static [TpmiAlgHash] = &[TpmiAlgHash::Sha256];

        fn value(&self, bank: TpmiAlgHash, pcr: usize) -> Option<&[u8]> {
            match bank {
                TpmiAlgHash::Sha256 => self.sha256.get(pcr).map(|d| d.as_slice()),
                _ => None,
            }
        }

        fn value_mut(&mut self, bank: TpmiAlgHash, pcr: usize) -> Option<&mut [u8]> {
            match bank {
                TpmiAlgHash::Sha256 => self.sha256.get_mut(pcr).map(|d| d.as_mut_slice()),
                _ => None,
            }
        }

        fn save_state(&self, saved: &mut Self::Saved) {
            saved[0] = self.sha256[0];
        }

        fn restore_state(&mut self, saved: &Self::Saved) {
            self.sha256[0] = saved[0];
        }
    }

    #[derive(Default)]
    struct CustomPlatform;
    impl Platform for CustomPlatform {
        type Crypto = RustCrypto;
        type IndexData = DummyIndexData;
        type EvictData = DummyEvictData;
        type PcrBanks = CustomPcrs;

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
