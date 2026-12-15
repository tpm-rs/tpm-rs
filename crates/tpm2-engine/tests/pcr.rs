mod common;

use common::{FakeRng, FakeStorage, FakeTimer};
use tpm2::commands::{PCREvent, PCRExtend, PCRRead, Shutdown, Startup};
use tpm2::crypto::hash;
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Command, Connection, Handle, Locality, Tpm2bEvent, TpmSu, TpmaLocality, TpmiAlgHash,
    TpmlDigestValues, TpmlPcrSelection, TpmsPcrSelection, TpmtHa,
};
use tpm2_client::protocol::{CMD_BUFFER_SIZE, marshal_command, unmarshal_response};
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command};
#[cfg(feature = "sha512")]
use tpm2_engine::pcr::Sha512Bank;
use tpm2_engine::pcr::{
    PC_CLIENT_PCR_ATTRIBUTES, PcClientPcrs, PcClientSha256Pcrs, PcrAttributes, PcrState, Sha1Bank,
    Sha256Bank, Sha384Bank,
};
use tpm2_engine::platform::{Platform, PlatformInfo};
use tpm2_engine::state::State;
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, ResponseBufferTooSmall};
use tpm2_rustcrypto::RustCrypto;

const SU_CLEAR: u16 = 0x0000;

/// PC Client platform with `RustCrypto` and only a SHA-256 PCR bank (even though
/// `RustCrypto` also supports SHA-1, SHA-384, and SHA-512).
#[derive(Default)]
struct CryptoPlatform {
    info: PlatformInfo,
    timer: FakeTimer,
}

impl Platform for CryptoPlatform {
    type Crypto = RustCrypto;
    type Timer = FakeTimer;
    type PcrState = PcClientSha256Pcrs;
    type IndexState = FakeStorage;

    fn info(&self) -> &PlatformInfo {
        &self.info
    }

    fn timer(&self) -> &FakeTimer {
        &self.timer
    }
}

/// Multi-bank PC Client platform with SHA-1 and SHA-256 enabled.
#[derive(Default)]
struct DualBankPlatform {
    info: PlatformInfo,
    timer: FakeTimer,
}

impl Platform for DualBankPlatform {
    type Crypto = RustCrypto;
    type Timer = FakeTimer;
    type PcrState = PcClientPcrs<(Sha1Bank, Sha256Bank)>;
    type IndexState = FakeStorage;

    fn info(&self) -> &PlatformInfo {
        &self.info
    }

    fn timer(&self) -> &FakeTimer {
        &self.timer
    }
}

/// Four-bank PC Client platform covering SHA-1, SHA-256, SHA-384, and SHA-512.
#[cfg(feature = "sha512")]
#[derive(Default)]
struct QuadBankPlatform {
    info: PlatformInfo,
    timer: FakeTimer,
}

#[cfg(feature = "sha512")]
impl Platform for QuadBankPlatform {
    type Crypto = RustCrypto;
    type Timer = FakeTimer;
    type PcrState = PcClientPcrs<(Sha1Bank, Sha256Bank, Sha384Bank, Sha512Bank)>;
    type IndexState = FakeStorage;

    fn info(&self) -> &PlatformInfo {
        &self.info
    }

    fn timer(&self) -> &FakeTimer {
        &self.timer
    }
}

/// Crypto backend implementing no hash algorithms (all hash types are `!`).
struct NoHashCrypto;
impl tpm2::crypto::backend::Hash for NoHashCrypto {
    type Sha1 = !;
    type Sha256 = !;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl tpm2::crypto::backend::Hmac for NoHashCrypto {
    type Sha1 = !;
    type Sha256 = !;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl tpm2::crypto::backend::Cmac for NoHashCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl tpm2::crypto::backend::Symmetric for NoHashCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl tpm2::crypto::backend::Rsa for NoHashCrypto {
    type Rsa1024 = !;
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}
impl tpm2::crypto::backend::Ecc for NoHashCrypto {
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
impl tpm2::crypto::backend::Mldsa for NoHashCrypto {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}
impl tpm2::crypto::backend::Mlkem for NoHashCrypto {
    type Mlkem512 = !;
    type Mlkem768 = !;
    type Mlkem1024 = !;
}
impl tpm2::crypto::backend::Random for NoHashCrypto {
    type Rng = FakeRng;
    type Drbg = FakeRng;
}
impl tpm2::crypto::Crypto for NoHashCrypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a == b
    }
}

/// Platform whose crypto backend implements no hashes (`NoHashCrypto`), but which
/// still has a SHA-256 PCR bank configured.
#[derive(Default)]
struct NoHashPlatform {
    info: PlatformInfo,
    timer: FakeTimer,
}

impl Platform for NoHashPlatform {
    type Crypto = NoHashCrypto;
    type Timer = FakeTimer;
    type PcrState = PcClientSha256Pcrs;
    type IndexState = FakeStorage;

    fn info(&self) -> &PlatformInfo {
        &self.info
    }

    fn timer(&self) -> &FakeTimer {
        &self.timer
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

fn run_auth_command_at<'a, C: Command<MaxBuffer = [u8; N]>, P: Platform, const N: usize>(
    cmd: &C,
    engine: &mut Engine<'_, P>,
    locality: Locality,
    rsp_buf: &'a mut [u8],
) -> Result<C::Response<'a>, ClientError<ResponseBufferTooSmall>> {
    let mut cmd_buf = [0u8; CMD_BUFFER_SIZE];
    let pw = PasswordSession::new(&[]).unwrap();
    let written = marshal_command(cmd, &pw, &mut cmd_buf);
    let rsp = engine
        .transact(locality, &cmd_buf[..written], rsp_buf)
        .map_err(ClientError::Connection)?;
    unmarshal_response(&pw, rsp)
}

fn run_auth_command<'a, C: Command<MaxBuffer = [u8; N]>, P: Platform, const N: usize>(
    cmd: &C,
    engine: &mut Engine<'_, P>,
    rsp_buf: &'a mut [u8],
) -> Result<C::Response<'a>, ClientError<ResponseBufferTooSmall>> {
    run_auth_command_at(cmd, engine, Locality::ZERO, rsp_buf)
}

fn start_engine<'a, P: Platform>(
    platform: &'a mut P,
    state: &'a mut State<P>,
    startup_type: TpmSu,
) -> Engine<'a, P> {
    let mut engine = Engine::init(platform, state);
    if engine.state().nv.persistent.reset_count == 0
        && engine.state().nv.persistent.total_reset_count == 0
    {
        engine.init_storage();
    }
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
    let sel = TpmlPcrSelection::from_slice(&[TpmsPcrSelection::new(alg, &bits).unwrap()]).unwrap();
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
    let mut platform = CryptoPlatform::default();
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

    // Request unallocated SHA-1 and SHA-384 banks (both supported by RustCrypto
    // without PCR banks on CryptoPlatform) plus all 24 SHA-256 PCRs:
    // - Both unallocated banks stay in `pcr_selection_out` with all bits cleared.
    // - SHA-256 bank is capped at 8 digests (PCRs 0..=7).
    let sel = TpmlPcrSelection::from_slice(&[
        TpmsPcrSelection::new(TpmiAlgHash::Sha1, &[0xFF, 0xFF, 0xFF]).unwrap(),
        TpmsPcrSelection::new(TpmiAlgHash::Sha384, &[0xFF, 0xFF, 0xFF]).unwrap(),
        TpmsPcrSelection::new(TpmiAlgHash::Sha256, &[0xFF, 0xFF, 0xFF]).unwrap(),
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
        rsp.pcr_selection_out.as_slice()[0].pcr_select(),
        &[0x00, 0x00, 0x00]
    );
    assert_eq!(
        rsp.pcr_selection_out.as_slice()[1].pcr_select(),
        &[0x00, 0x00, 0x00]
    );
    assert_eq!(
        rsp.pcr_selection_out.as_slice()[2].pcr_select(),
        &[0xFF, 0x00, 0x00]
    );
}

#[test]
fn pcr_extend_hashing_null_handle_and_orderly_clear() {
    let mut platform = CryptoPlatform::default();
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
    assert_eq!(engine.state().nv.persistent.orderly_state, SU_CLEAR);

    // Extending TPM_RH_NULL is a no-op and preserves orderly_state and counter.
    let d1 = [0xAAu8; 32];
    let digests = TpmlDigestValues::new(&[TpmtHa::Sha256(&d1)]).unwrap();
    run_auth_command(
        &PCRExtend {
            pcr_handle: Handle::RH_NULL,
            digests,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(engine.state().nv.persistent.orderly_state, SU_CLEAR);
    assert_eq!(read_pcr_sha256(&mut engine, 0).0, 20);

    // Extending PCR 0 computes SHA256(0^32 || d1), increments counter, and clears orderly_state.
    run_auth_command(
        &PCRExtend {
            pcr_handle: Handle(0),
            digests,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_ne!(engine.state().nv.persistent.orderly_state, SU_CLEAR);

    let mut expected1 = [0u8; 32];
    hash::<RustCrypto>(TpmiAlgHash::Sha256, &[&[0u8; 32], &d1], &mut expected1).unwrap();
    let (counter, val1) = read_pcr_sha256(&mut engine, 0);
    assert_eq!(counter, 21);
    assert_eq!(val1, expected1);

    // Extending an unallocated bank (SHA-1) is silently skipped (counter unchanged).
    let sha1_d = [0x11u8; 20];
    run_auth_command(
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
        let err = run_auth_command(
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
        let mut platform = CryptoPlatform::default();
        let mut state = State::default();
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
        let rsp = run_auth_command(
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
    let mut platform = DualBankPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);

    // 1. PCR_Event with TPM_RH_NULL returns digests for both enabled banks
    //    without extending any PCR.
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp = run_auth_command(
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
    let rsp = run_auth_command(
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
    let rsp = run_auth_command(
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
    let mut platform = CryptoPlatform::default();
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
        let err = run_auth_command_at(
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
    run_auth_command_at(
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
    let err = run_auth_command_at(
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

    run_auth_command_at(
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
    assert_eq!(engine.state().nv.persistent.orderly_state, SU_CLEAR);

    // PCRs 16, 21, 22, and 23 have `no_increment` set and are not state-saved.
    // PCR 21–22 only allow extend from locality 2.
    let err = run_auth_command_at(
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
        run_auth_command_at(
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
    assert_eq!(engine.state().nv.persistent.orderly_state, SU_CLEAR);
}

#[test]
fn pcr_startup_resume_restart_and_reset_lifecycle() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let d = [0x99u8; 32];
    let digests = TpmlDigestValues::new(&[TpmtHa::Sha256(&d)]).unwrap();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    // Boot 1 (Reset): extend state-saved PCR 2 (+1) and volatile, no-increment
    // PCR 16 (+0), then Shutdown(State).
    let expected_pcr2 = {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        run_auth_command(
            &PCRExtend {
                pcr_handle: Handle(2),
                digests,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        run_auth_command(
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
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        engine.init_storage();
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

    // Platform with no crypto hash support (`NoHashCrypto`) but a SHA-256 PCR bank:
    // - PCR_Read reads directly from the bank without checking crypto support.
    // - PCR_Extend rejects unsupported hashes with HASH + P1 (including TPM_RH_NULL).
    // - PCR_Event returns FAILURE without clearing orderly_state.
    {
        let mut no_hash_platform = NoHashPlatform::default();
        let mut no_hash_state = State::default();
        let mut no_hash_engine =
            start_engine(&mut no_hash_platform, &mut no_hash_state, TpmSu::Clear);

        assert_eq!(read_pcr_sha256(&mut no_hash_engine, 0), (20, [0x00; 32]));

        let d = [0x22u8; 32];
        let sha256_digests = TpmlDigestValues::new(&[TpmtHa::Sha256(&d)]).unwrap();
        for handle in [Handle::RH_NULL, Handle(0)] {
            let err = run_auth_command(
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
        let err = run_auth_command(
            &PCREvent {
                pcr_handle: Handle(0),
                event_data: Tpm2bEvent::new(b"test").unwrap(),
            },
            &mut no_hash_engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::FAILURE));
        assert_eq!(no_hash_engine.state().nv.persistent.orderly_state, SU_CLEAR);
    }

    // pcrUpdateCounter overflow returns TPM_RC_FAILURE.
    // Resume increments pcr_update_counter by 4 (PCRs 17..=20), reaching u32::MAX.
    {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        engine.state_mut().nv.reset.pcr_update_counter = u32::MAX - 4;
        run_command(
            &Shutdown {
                shutdown_type: TpmSu::State,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
    }
    let mut engine = start_engine(&mut platform, &mut state, TpmSu::State);
    assert_eq!(engine.state().nv.reset.pcr_update_counter, u32::MAX);
    let d = [0x11u8; 32];
    let err = run_auth_command(
        &PCRExtend {
            pcr_handle: Handle(0),
            digests: TpmlDigestValues::new(&[TpmtHa::Sha256(&d)]).unwrap(),
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::FAILURE));
}

#[test]
fn custom_platform_pcr_count_and_attributes() {
    struct CustomPcrs {
        sha256: [[u8; 32]; 2],
        sha384_pcr1: [u8; 48],
    }

    const CUSTOM_ATTRS: [PcrAttributes; 2] = [
        PcrAttributes {
            extend_locality: TpmaLocality::THREE,
            reset_locality: TpmaLocality::NONE,
            save_state: true,
            no_increment: false,
        },
        PcrAttributes {
            extend_locality: TpmaLocality::ZERO,
            reset_locality: TpmaLocality::NONE,
            save_state: false,
            no_increment: true,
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
    struct CustomPlatform {
        info: PlatformInfo,
        timer: FakeTimer,
    }
    impl Platform for CustomPlatform {
        type Crypto = RustCrypto;
        type Timer = FakeTimer;
        type PcrState = CustomPcrs;
        type IndexState = FakeStorage;

        fn info(&self) -> &PlatformInfo {
            &self.info
        }

        fn timer(&self) -> &FakeTimer {
            &self.timer
        }
    }

    let mut platform = CustomPlatform::default();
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
        run_auth_command(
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
        run_auth_command_at(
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
    // PCR 0 is only allocated in SHA-256, so SHA-384 is skipped (+1 counter, not +2).
    run_auth_command_at(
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

    // PCR 1 allows locality 0, extends both banks, and does not increment counter.
    run_auth_command_at(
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

    // Reading SHA-384 PCRs 0 and 1 returns only the allocated PCR 1.
    let sel = TpmlPcrSelection::from_slice(&[TpmsPcrSelection::new(
        TpmiAlgHash::Sha384,
        &[0x03, 0x00, 0x00],
    )
    .unwrap()])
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
        rsp.pcr_selection_out.as_slice()[0].pcr_select(),
        &[0x02, 0x00, 0x00]
    );
    assert_eq!(rsp.pcr_values.as_slice().len(), 1);
    assert_ne!(rsp.pcr_values.as_slice()[0].as_slice(), &[0u8; 48]);

    // PCR_Event on TPM_RH_NULL returns both banks; on PCR 0 it returns only SHA-256 (+1 counter).
    let event_data = Tpm2bEvent::new(b"ev").unwrap();
    let rsp = run_auth_command(
        &PCREvent {
            pcr_handle: Handle::RH_NULL,
            event_data,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(rsp.digests.as_slice().len(), 2);
    assert_eq!(rsp.digests.as_slice()[0].hash_alg(), TpmiAlgHash::Sha256);
    assert_eq!(rsp.digests.as_slice()[1].hash_alg(), TpmiAlgHash::Sha384);

    let rsp = run_auth_command_at(
        &PCREvent {
            pcr_handle: Handle(0),
            event_data,
        },
        &mut engine,
        Locality::THREE,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(rsp.digests.as_slice().len(), 1);
    assert_eq!(rsp.digests.as_slice()[0].hash_alg(), TpmiAlgHash::Sha256);
    assert_eq!(read_pcr_sha256(&mut engine, 0).0, 3);
}

#[cfg(feature = "sha512")]
#[test]
fn quad_bank_event_order_and_resume() {
    let mut platform = QuadBankPlatform::default();
    let mut state = State::default();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let event = b"quad-bank-measurement";

    let (pcr1_sha1, pcr1_sha256, pcr1_sha384, pcr1_sha512) = {
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);

        let rsp = run_auth_command(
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
fn tri_tuple_state_new_and_misbehaving_pcr_state() {
    // State::new resets PCRs in place to Locality::ZERO (DRTM PCRs = 0xFF).
    let state = State::<CryptoPlatform>::new(FakeStorage::default());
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

    #[derive(Default)]
    struct BadPlatform {
        info: PlatformInfo,
        timer: FakeTimer,
    }
    impl Platform for BadPlatform {
        type Crypto = RustCrypto;
        type Timer = FakeTimer;
        type PcrState = BadReadPcrs;
        type IndexState = FakeStorage;

        fn info(&self) -> &PlatformInfo {
            &self.info
        }

        fn timer(&self) -> &FakeTimer {
            &self.timer
        }
    }

    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let d = [0xAAu8; 32];
    let digests = TpmlDigestValues::new(&[TpmtHa::Sha256(&d)]).unwrap();

    // Mismatched read alg in PCR_Read fails with TPM_RC_FAILURE.
    {
        let mut platform = BadPlatform::default();
        let mut state = State::default();
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        let sel = TpmlPcrSelection::from_slice(&[TpmsPcrSelection::new(
            TpmiAlgHash::Sha256,
            &[0x01, 0x00, 0x00],
        )
        .unwrap()])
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
    }

    // Mismatched read alg in PCR_Extend fails with TPM_RC_FAILURE.
    {
        let mut platform = BadPlatform::default();
        let mut state = State::default();
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        let err = run_auth_command(
            &PCRExtend {
                pcr_handle: Handle(0),
                digests,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::FAILURE));
    }

    // Failing write() in PCR_Extend fails with TPM_RC_FAILURE.
    {
        let mut platform = BadPlatform::default();
        let mut state = State::default();
        let mut engine = start_engine(&mut platform, &mut state, TpmSu::Clear);
        let err = run_auth_command(
            &PCRExtend {
                pcr_handle: Handle(1),
                digests,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::FAILURE));
    }
}
