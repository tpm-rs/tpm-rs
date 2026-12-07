mod common;

use common::{
    NO_SESSIONS, TestPlatform, counters, exec_rc, get_random, raw_cmd, shutdown, startup,
    stir_random,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{Locality, TpmCc, TpmSu};
use tpm2_client::ClientError;
use tpm2_engine::state::State;
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};

#[test]
fn commands_before_startup_are_rejected() {
    let mut platform = TestPlatform::default();
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);

    assert_eq!(
        get_random(&mut engine, 8),
        Err(ClientError::Tpm(TpmRc::INITIALIZE))
    );
    assert_eq!(
        stir_random(&mut engine, b"abc"),
        Err(ClientError::Tpm(TpmRc::INITIALIZE))
    );
    assert_eq!(
        shutdown(&mut engine, TpmSu::Clear),
        Err(ClientError::Tpm(TpmRc::INITIALIZE))
    );
}

#[test]
fn startup_reset_restart_and_resume_lifecycle() {
    let mut platform = TestPlatform::default();
    let mut state = State::<TestPlatform>::default();
    state.nv.index.marker = 7;

    // Boot 1 (cold boot): Startup(State) rejected without reseeding; Startup(Clear) resets.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        assert_eq!(
            startup(&mut engine, TpmSu::State),
            Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.platform().reseed_calls, 0);

        let wire = raw_cmd(NO_SESSIONS, 12, TpmCc::Startup, &[0, 0]);
        let mut rsp = [0xFFu8; MAX_RESPONSE_SIZE];
        assert_eq!(
            engine.execute_command(Locality::ZERO, &wire, &mut rsp),
            b"\x80\x01\x00\x00\x00\x0a\x00\x00\x00\x00"
        );
        assert_eq!(engine.platform().reseed_calls, 1);
        assert_eq!(counters(engine.state()), (1, 1, 0, 0, None));

        // Second Startup fails; Shutdown(State) keeps TPM started and preserves orderly_state.
        assert_eq!(
            startup(&mut engine, TpmSu::Clear),
            Err(ClientError::Tpm(TpmRc::INITIALIZE))
        );
        shutdown(&mut engine, TpmSu::State).unwrap();
        assert_eq!(counters(engine.state()), (1, 1, 0, 0, Some(TpmSu::State)));
        assert_eq!(
            startup(&mut engine, TpmSu::State),
            Err(ClientError::Tpm(TpmRc::INITIALIZE))
        );
        assert_eq!(get_random(&mut engine, 4).unwrap(), &[1, 2, 3, 4]);
    }

    // Boot 2 (Resume): Shutdown(State) -> _TPM_Init -> Startup(State).
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        assert_eq!(engine.state().nv.index.marker, 7);
        startup(&mut engine, TpmSu::State).unwrap();
        assert_eq!(engine.platform().reseed_calls, 2);
        assert_eq!(counters(engine.state()), (1, 1, 1, 0, None));
        // RNG was reset by `_TPM_Init`.
        assert_eq!(get_random(&mut engine, 2).unwrap(), &[1, 2]);
        shutdown(&mut engine, TpmSu::State).unwrap();
    }

    // Boot 3 (Restart): Shutdown(State) -> _TPM_Init -> Startup(Clear).
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        assert_eq!(engine.platform().reseed_calls, 3);
        assert_eq!(counters(engine.state()), (1, 1, 2, 1, None));

        shutdown(&mut engine, TpmSu::State).unwrap();
        shutdown(&mut engine, TpmSu::Clear).unwrap();
        assert_eq!(counters(engine.state()), (1, 1, 2, 1, Some(TpmSu::Clear)));
    }

    // Boot 4 (Reset after Shutdown(Clear)): Startup(State) fails and preserves orderly_state.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        assert_eq!(
            startup(&mut engine, TpmSu::State),
            Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
        );
        assert_eq!(counters(engine.state()), (1, 1, 2, 1, Some(TpmSu::Clear)));

        startup(&mut engine, TpmSu::Clear).unwrap();
        assert_eq!(counters(engine.state()), (2, 2, 0, 0, None));
    }

    // Boot 5 (unorderly Reset): no prior Shutdown.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        assert_eq!(counters(engine.state()), (3, 3, 0, 0, None));
        assert_eq!(engine.state().nv.index.marker, 7);
    }
}

#[test]
fn startup_failure_modes_and_recovery() {
    // Reseed failure across Reset, Restart, and Resume latches FAILURE with no NV mutation.
    let mut platform = TestPlatform {
        fail_reseed: true,
        ..Default::default()
    };
    for (prev_orderly, startup_type) in [
        (Some(TpmSu::Clear), TpmSu::Clear),
        (Some(TpmSu::State), TpmSu::Clear),
        (Some(TpmSu::State), TpmSu::State),
    ] {
        let mut state = State::default();
        state.nv.persistent.orderly_state = prev_orderly;
        state.nv.persistent.reset_count = 3;
        state.nv.persistent.total_reset_count = 5;
        state.nv.reset.restart_count = 2;
        state.nv.reset.clear_count = 1;

        let mut engine = Engine::init(&mut platform, &mut state);
        assert_eq!(
            startup(&mut engine, startup_type),
            Err(ClientError::Tpm(TpmRc::FAILURE))
        );
        assert!(engine.state().failure.is_some());
        assert_eq!(counters(engine.state()), (3, 5, 2, 1, prev_orderly));

        // Failure mode is sticky across all commands.
        assert_eq!(exec_rc(&mut engine, &[]), TpmRc::FAILURE);
        assert_eq!(
            startup(&mut engine, startup_type),
            Err(ClientError::Tpm(TpmRc::FAILURE))
        );
    }

    // `total_reset_count` overflow enters failure mode before reseed without wrapping.
    let mut platform = TestPlatform::default();
    let mut state = State::default();
    state.nv.persistent.total_reset_count = u64::MAX;
    state.nv.persistent.reset_count = 10;

    let mut engine = Engine::init(&mut platform, &mut state);
    assert_eq!(
        startup(&mut engine, TpmSu::Clear),
        Err(ClientError::Tpm(TpmRc::FAILURE))
    );
    assert!(engine.state().failure.is_some());
    assert_eq!(engine.platform().reseed_calls, 0);
    assert_eq!(counters(engine.state()), (10, u64::MAX, 0, 0, None));

    // `_TPM_Init` clears failure mode while preserving NV.
    let engine = Engine::init(&mut platform, &mut state);
    assert!(engine.state().failure.is_none());
    assert_eq!(counters(engine.state()), (10, u64::MAX, 0, 0, None));
}
