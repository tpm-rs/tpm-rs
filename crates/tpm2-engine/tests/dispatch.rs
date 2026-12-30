mod common;

use common::{NO_SESSIONS, SESSIONS, TestPlatform, exec_rc, raw_cmd, startup};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    CommandHeader, Connection, Handle, Locality, Marshal, ResponseHeader, Tpm2bSensitiveData,
    TpmCc, TpmSt, TpmSu,
};
use tpm2_engine::state::{PROOF_SIZE, State};
use tpm2_engine::{Engine, MAX_COMMAND_SIZE, MAX_RESPONSE_SIZE, ResponseBufferTooSmall};

#[test]
fn header_validation_and_precedence() {
    let mut platform = TestPlatform::default();
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);

    let oversized_params = vec![0xAA; MAX_COMMAND_SIZE - CommandHeader::MAX_SIZE + 1];
    let oversized = raw_cmd(
        NO_SESSIONS,
        (MAX_COMMAND_SIZE + 1) as u32,
        TpmCc::StirRandom,
        &oversized_params,
    );

    let pre_startup: &[(&[u8], TpmRc)] = &[
        // Truncated tag (0–1 B) or size (2–5 B).
        (b"", TpmRc::INSUFFICIENT.to_rc()),
        (b"\x80", TpmRc::INSUFFICIENT.to_rc()),
        (b"\x80\x01", TpmRc::INSUFFICIENT.to_rc()),
        (b"\x80\x01\x00\x00\x00", TpmRc::INSUFFICIENT.to_rc()),
        // Invalid tags (< 0x8000 and >= 0x8000), including on truncated headers.
        (b"\x80\x03", TpmRc::BAD_TAG),
        (&raw_cmd(0x0000, 10, TpmCc::Startup, &[]), TpmRc::BAD_TAG),
        (&raw_cmd(0x1234, 10, TpmCc::Startup, &[]), TpmRc::BAD_TAG),
        (
            &raw_cmd(TpmSt::NULL.id(), 10, TpmCc::Startup, &[]),
            TpmRc::BAD_TAG,
        ),
        (&raw_cmd(0x8003, 10, TpmCc::Startup, &[]), TpmRc::BAD_TAG),
        (&raw_cmd(u16::MAX, 10, TpmCc::Startup, &[]), TpmRc::BAD_TAG),
        // Truncated 6–9 B header whose `commandSize` matches buffer length fails
        // with INSUFFICIENT when unmarshaling `commandCode`; mismatched
        // `commandSize` fails with COMMAND_SIZE before unmarshaling `commandCode`
        // (Part 3 §5.3, `ExecCommand.c:121-146`).
        (b"\x80\x01\x00\x00\x00\x06", TpmRc::INSUFFICIENT.to_rc()),
        (b"\x80\x01\x00\x00\x00\x07\x00", TpmRc::INSUFFICIENT.to_rc()),
        (b"\x80\x01\x00\x00\x00\x0a\x00\x00\x01", TpmRc::COMMAND_SIZE),
        (b"\x80\x01\x00\x00\x00\x63", TpmRc::COMMAND_SIZE),
        // Size mismatch and MAX_COMMAND_SIZE win over command code.
        (
            &raw_cmd(NO_SESSIONS, 99, TpmCc::FieldUpgradeStart, &[]),
            TpmRc::COMMAND_SIZE,
        ),
        (
            &raw_cmd(NO_SESSIONS, 10, TpmCc::Startup, &[0, 0]),
            TpmRc::COMMAND_SIZE,
        ),
        (&oversized, TpmRc::COMMAND_SIZE),
        // Unimplemented commands fail with COMMAND_CODE before INITIALIZE or AUTH_CONTEXT.
        (
            &raw_cmd(NO_SESSIONS, 10, TpmCc::FieldUpgradeStart, &[]),
            TpmRc::COMMAND_CODE,
        ),
        (
            &raw_cmd(SESSIONS, 10, TpmCc::FieldUpgradeStart, &[]),
            TpmRc::COMMAND_CODE,
        ),
        (
            &raw_cmd(NO_SESSIONS, 10, TpmCc::new(0xFFFF_FFFF), &[]),
            TpmRc::COMMAND_CODE,
        ),
        // Startup rejects sessions; other implemented commands hit INITIALIZE first.
        (
            &raw_cmd(SESSIONS, 12, TpmCc::Startup, &[0, 0]),
            TpmRc::AUTH_CONTEXT,
        ),
        (
            &raw_cmd(SESSIONS, 12, TpmCc::GetRandom, &[0, 4]),
            TpmRc::INITIALIZE,
        ),
        (
            &raw_cmd(SESSIONS, 10, TpmCc::ReadClock, &[]),
            TpmRc::INITIALIZE,
        ),
    ];
    for &(cmd, expected) in pre_startup {
        assert_eq!(exec_rc(&mut engine, cmd), expected);
    }

    startup(&mut engine, TpmSu::Clear).unwrap();

    let post_startup: &[(&[u8], TpmRc)] = &[
        (
            &raw_cmd(NO_SESSIONS, 10, TpmCc::FieldUpgradeStart, &[]),
            TpmRc::COMMAND_CODE,
        ),
        (
            &raw_cmd(SESSIONS, 10, TpmCc::FieldUpgradeStart, &[]),
            TpmRc::COMMAND_CODE,
        ),
        (
            &raw_cmd(SESSIONS, 12, TpmCc::Startup, &[0, 0]),
            TpmRc::INITIALIZE,
        ),
        (
            &raw_cmd(SESSIONS, 12, TpmCc::Shutdown, &[0, 0]),
            TpmRc::INSUFFICIENT.to_rc(),
        ),
        (
            &raw_cmd(SESSIONS, 12, TpmCc::GetRandom, &[0, 0]),
            TpmRc::INSUFFICIENT.to_rc(),
        ),
        (
            &raw_cmd(SESSIONS, 12, TpmCc::StirRandom, &[0, 0]),
            TpmRc::INSUFFICIENT.to_rc(),
        ),
        (
            &raw_cmd(SESSIONS, 10, TpmCc::ReadClock, &[]),
            TpmRc::INSUFFICIENT.to_rc(),
        ),
        (
            &raw_cmd(SESSIONS, 10, TpmCc::PCRRead, &[]),
            TpmRc::INSUFFICIENT.to_rc(),
        ),
    ];
    for &(cmd, expected) in post_startup {
        assert_eq!(exec_rc(&mut engine, cmd), expected);
    }

    // 0-auth commands reject a password session (lacks decrypt/encrypt/audit)
    // with ATTRIBUTES + S1 and an unloaded HMAC session with REFERENCE_S0 via
    // each handler's `parse_sessions(..., 0)`.
    let mut pw_sess = Vec::new();
    pw_sess.extend_from_slice(&9u32.to_be_bytes());
    pw_sess.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
    pw_sess.extend_from_slice(&[0, 0, 0, 0, 0]);
    let mut hmac_sess = Vec::new();
    hmac_sess.extend_from_slice(&9u32.to_be_bytes());
    hmac_sess.extend_from_slice(&0x0200_0000u32.to_be_bytes());
    hmac_sess.extend_from_slice(&[0, 0, 0, 0, 0]);
    for code in [
        TpmCc::Shutdown,
        TpmCc::GetRandom,
        TpmCc::StirRandom,
        TpmCc::PCRRead,
        TpmCc::ReadClock,
    ] {
        assert_eq!(
            exec_rc(
                &mut engine,
                &raw_cmd(SESSIONS, (10 + pw_sess.len()) as u32, code, &pw_sess),
            ),
            TpmRc::ATTRIBUTES.with(Position::session(1)),
            "{code:?}"
        );
        assert_eq!(
            exec_rc(
                &mut engine,
                &raw_cmd(SESSIONS, (10 + hmac_sess.len()) as u32, code, &hmac_sess),
            ),
            TpmRc::REFERENCE_S0,
            "{code:?}"
        );
    }
}

#[test]
fn parameter_validation_errors() {
    let mut platform = TestPlatform::default();
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    let check = |engine: &mut Engine<'_, TestPlatform>, cases: &[(TpmCc, &[u8], TpmRc)]| {
        for &(code, params, expected) in cases {
            let size = (CommandHeader::MAX_SIZE + params.len()) as u32;
            assert_eq!(
                exec_rc(engine, &raw_cmd(NO_SESSIONS, size, code, params)),
                expected,
                "{code:?} params={params:?}"
            );
        }
    };

    check(
        &mut engine,
        &[
            (
                TpmCc::Startup,
                &[0],
                TpmRc::INSUFFICIENT.with(Position::parameter(1)),
            ),
            (
                TpmCc::Startup,
                &[0, 2],
                TpmRc::VALUE.with(Position::parameter(1)),
            ),
            (TpmCc::Startup, &[0, 0, 0xFF], TpmRc::SIZE.to_rc()),
        ],
    );

    startup(&mut engine, TpmSu::Clear).unwrap();

    let too_big = ((Tpm2bSensitiveData::CAP + 1) as u16).to_be_bytes();
    check(
        &mut engine,
        &[
            (TpmCc::GetRandom, &[0, 4, 0], TpmRc::SIZE.to_rc()),
            (
                TpmCc::StirRandom,
                &too_big,
                TpmRc::SIZE.with(Position::parameter(1)),
            ),
            (
                TpmCc::StirRandom,
                &[0, 4, 1, 2],
                TpmRc::INSUFFICIENT.with(Position::parameter(1)),
            ),
        ],
    );
}

#[test]
fn transact_rejects_too_small_response_buffers() {
    let mut platform = TestPlatform::default();
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear).unwrap();

    let req = raw_cmd(NO_SESSIONS, 12, TpmCc::GetRandom, &4u16.to_be_bytes());
    assert_eq!(
        engine.transact(Locality::ZERO, &req, &mut []),
        Err(ResponseBufferTooSmall)
    );
    assert_eq!(
        engine.transact(Locality::ZERO, &req, &mut [0u8; MAX_RESPONSE_SIZE - 1]),
        Err(ResponseBufferTooSmall)
    );

    // Rejected calls must not advance RNG state beyond `Startup(Clear)`'s
    // `null_proof` and `null_seed` draws.
    let next = ((PROOF_SIZE + tpm2_engine::state::PRIMARY_SEED_SIZE) as u8).wrapping_add(1);
    let mut full = [0u8; MAX_RESPONSE_SIZE];
    let out = engine.transact(Locality::ZERO, &req, &mut full).unwrap();
    assert_eq!(
        &out[ResponseHeader::MAX_SIZE..],
        &[
            0x00,
            0x04,
            next,
            next.wrapping_add(1),
            next.wrapping_add(2),
            next.wrapping_add(3),
        ]
    );
}
