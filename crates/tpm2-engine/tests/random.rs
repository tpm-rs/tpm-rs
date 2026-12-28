mod common;

use common::{TestPlatform, get_random, shutdown, startup, stir_random};
use tpm2::errors::TpmRc;
use tpm2::{Connection, Locality, Tpm2bDigest, Tpm2bSensitiveData, TpmSu};
use tpm2_client::ClientError;
use tpm2_engine::state::{PRIMARY_SEED_SIZE, PROOF_SIZE, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};

#[test]
fn get_random_wire_format_and_bounds() {
    let mut platform = TestPlatform::default();
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear).unwrap();

    // Zero-length request produces an empty TPM2B_DIGEST without advancing RNG.
    assert_eq!(get_random(&mut engine, 0).unwrap(), &[]);

    // Exact wire-format check for 12 bytes (10-byte header + 2-byte size + 12 bytes = 0x18).
    // `Startup(Clear)` draws `PROOF_SIZE` bytes for `null_proof` and
    // `PRIMARY_SEED_SIZE` bytes for `null_seed`.
    let start = ((PROOF_SIZE + PRIMARY_SEED_SIZE) as u8).wrapping_add(1);
    let req = b"\x80\x01\x00\x00\x00\x0c\x00\x00\x01\x7b\x00\x0c";
    let mut expected = [0u8; 24];
    expected[..12].copy_from_slice(b"\x80\x01\x00\x00\x00\x18\x00\x00\x00\x00\x00\x0c");
    for (i, byte) in expected[12..].iter_mut().enumerate() {
        *byte = start.wrapping_add(i as u8);
    }
    let mut rsp = [0xFFu8; MAX_RESPONSE_SIZE];
    assert_eq!(
        engine.transact(Locality::ZERO, req, &mut rsp).unwrap(),
        &expected
    );

    // Requests above Tpm2bDigest::CAP clamp to CAP and advance monotonically.
    let mut expected_next = start.wrapping_add(12);
    for req_len in [Tpm2bDigest::CAP as u16, u16::MAX] {
        let bytes = get_random(&mut engine, req_len).unwrap();
        assert_eq!(bytes.len(), Tpm2bDigest::CAP);
        for b in bytes {
            assert_eq!(b, expected_next);
            expected_next = expected_next.wrapping_add(1);
        }
    }
}

#[test]
fn stir_random_updates_rng_state() {
    let (mut p_unstirred, mut s_unstirred) = (TestPlatform::default(), State::default());
    let mut unstirred = Engine::init(&mut p_unstirred, &mut s_unstirred);
    startup(&mut unstirred, TpmSu::Clear).unwrap();

    let (mut p_stirred, mut s_stirred) = (TestPlatform::default(), State::default());
    let mut stirred = Engine::init(&mut p_stirred, &mut s_stirred);
    startup(&mut stirred, TpmSu::Clear).unwrap();

    // Empty stir is accepted; non-empty stir diverges from the unstirred stream.
    stir_random(&mut stirred, &[]).unwrap();
    assert_eq!(
        get_random(&mut stirred, 2).unwrap(),
        get_random(&mut unstirred, 2).unwrap()
    );

    stir_random(&mut stirred, &[0x00]).unwrap();
    assert_ne!(
        get_random(&mut stirred, 2).unwrap(),
        get_random(&mut unstirred, 2).unwrap()
    );

    // Maximum-size stir (Tpm2bSensitiveData::CAP) succeeds.
    stir_random(&mut stirred, &[0x5Au8; Tpm2bSensitiveData::CAP]).unwrap();
}

#[test]
fn random_failure_modes_and_recovery() {
    // Failing `fill_bytes` after startup's `null_proof` and `null_seed` draws
    // enters sticky failure mode even on `GetRandom(0)`.
    let mut platform = TestPlatform {
        fail_fill: true,
        fail_fill_after: 2,
        ..Default::default()
    };
    let mut state = State::default();
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        assert_eq!(
            get_random(&mut engine, 0),
            Err(ClientError::Tpm(TpmRc::FAILURE))
        );
        assert!(engine.state().failure.is_some());
        assert_eq!(
            shutdown(&mut engine, TpmSu::Clear),
            Err(ClientError::Tpm(TpmRc::FAILURE))
        );
    }

    // `_TPM_Init` recovers while preserving NV; non-zero `GetRandom` fails identically.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.persistent.reset_count, 1);
        startup(&mut engine, TpmSu::Clear).unwrap();
        assert_eq!(engine.state().nv.persistent.reset_count, 2);
        assert_eq!(
            get_random(&mut engine, 4),
            Err(ClientError::Tpm(TpmRc::FAILURE))
        );
        assert!(engine.state().failure.is_some());
    }

    // Failing `stir_bytes` enters sticky failure mode.
    let mut platform = TestPlatform {
        fail_stir: true,
        ..Default::default()
    };
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear).unwrap();
    assert_eq!(
        stir_random(&mut engine, b"seed"),
        Err(ClientError::Tpm(TpmRc::FAILURE))
    );
    assert!(engine.state().failure.is_some());
    assert_eq!(
        get_random(&mut engine, 4),
        Err(ClientError::Tpm(TpmRc::FAILURE))
    );
}
