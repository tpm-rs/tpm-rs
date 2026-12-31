mod common;

use common::{
    NO_SESSIONS, TestCrypto, TestPlatform, counters, exec_rc, exec_rc_at, get_random, raw_cmd,
    shutdown, shutdown_at, startup, startup_at, stir_random,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{Locality, NameBuf, TpmCc, TpmSu, TpmaObject, TpmiAlgHash};
use tpm2_client::ClientError;
use tpm2_engine::object::{LoadedObject, ObjectKey};
use tpm2_engine::state::{
    OrderlyState, PRIMARY_SEED_SIZE, PROOF_SIZE, PersistentData, Session, SessionKind, State,
};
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
        assert_eq!(
            counters(engine.state()),
            (
                1,
                1,
                0,
                0,
                Some(OrderlyState::State {
                    startup_locality: Locality::ZERO,
                }),
            )
        );
        assert_eq!(
            startup(&mut engine, TpmSu::State),
            Err(ClientError::Tpm(TpmRc::INITIALIZE))
        );
        // `Startup(Clear)` (Reset) drew `PROOF_SIZE` bytes for `null_proof` and
        // `PRIMARY_SEED_SIZE` bytes for `null_seed`.
        let next = ((PROOF_SIZE + PRIMARY_SEED_SIZE) as u8).wrapping_add(1);
        assert_eq!(
            get_random(&mut engine, 4).unwrap(),
            &[
                next,
                next.wrapping_add(1),
                next.wrapping_add(2),
                next.wrapping_add(3),
            ]
        );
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

        engine.state_mut().nv.orderly.clock_safe = true;
        shutdown(&mut engine, TpmSu::State).unwrap();
        shutdown(&mut engine, TpmSu::Clear).unwrap();
        assert_eq!(
            counters(engine.state()),
            (1, 1, 2, 1, Some(OrderlyState::Clear))
        );
    }

    // Boot 4 (Reset after Shutdown(Clear)): Startup(State) fails and preserves orderly_state;
    // orderly Reset preserves `clock_safe`.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        assert_eq!(
            startup(&mut engine, TpmSu::State),
            Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
        );
        assert_eq!(
            counters(engine.state()),
            (1, 1, 2, 1, Some(OrderlyState::Clear))
        );

        startup(&mut engine, TpmSu::Clear).unwrap();
        assert_eq!(counters(engine.state()), (2, 2, 0, 0, None));
        assert!(engine.state().nv.orderly.clock_safe);
    }

    // Boot 5 (unorderly Reset): no prior Shutdown clears `clock_safe`.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        assert_eq!(counters(engine.state()), (3, 3, 0, 0, None));
        assert_eq!(engine.state().nv.index.marker, 7);
        assert!(!engine.state().nv.orderly.clock_safe);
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
        (Some(OrderlyState::Clear), TpmSu::Clear),
        (
            Some(OrderlyState::State {
                startup_locality: Locality::ZERO,
            }),
            TpmSu::Clear,
        ),
        (
            Some(OrderlyState::State {
                startup_locality: Locality::ZERO,
            }),
            TpmSu::State,
        ),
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

    // RNG `fill_bytes` failure on TPM Reset (either the `null_proof` draw or the
    // `null_seed` draw) latches FAILURE without mutating NV, while Restart and
    // Resume do not draw a new `null_proof` / `null_seed` and succeed.
    let sentinel_proof = [0xA5u8; PROOF_SIZE];
    let sentinel_seed = [0x5Au8; tpm2_engine::state::PRIMARY_SEED_SIZE];
    for fail_fill_after in [0, 1] {
        let mut platform = TestPlatform {
            fail_fill: true,
            fail_fill_after,
            ..Default::default()
        };
        for prev_orderly in [None, Some(OrderlyState::Clear)] {
            let mut state = State::default();
            state.nv.persistent.orderly_state = prev_orderly;
            state.nv.persistent.reset_count = 3;
            state.nv.persistent.total_reset_count = 5;
            state.nv.reset.restart_count = 2;
            state.nv.reset.clear_count = 1;
            state.nv.reset.null_proof = sentinel_proof;
            state.nv.reset.null_seed = sentinel_seed;
            state.nv.orderly.clock = 1_000;
            state.nv.orderly.clock_safe = true;

            let mut engine = Engine::init(&mut platform, &mut state);
            assert_eq!(
                startup(&mut engine, TpmSu::Clear),
                Err(ClientError::Tpm(TpmRc::FAILURE))
            );
            assert!(engine.state().failure.is_some());
            assert_eq!(counters(engine.state()), (3, 5, 2, 1, prev_orderly));
            assert_eq!(engine.state().nv.reset.null_proof, sentinel_proof);
            assert_eq!(engine.state().nv.reset.null_seed, sentinel_seed);
            assert_eq!(engine.state().nv.orderly.clock, 1_000);
            assert!(engine.state().nv.orderly.clock_safe);
        }
    }
    let mut platform = TestPlatform {
        fail_fill: true,
        ..Default::default()
    };
    for (startup_type, expected_clear) in [(TpmSu::Clear, 2), (TpmSu::State, 1)] {
        let mut state = State::default();
        state.nv.persistent.orderly_state = Some(OrderlyState::State {
            startup_locality: Locality::ZERO,
        });
        state.nv.persistent.reset_count = 3;
        state.nv.persistent.total_reset_count = 5;
        state.nv.reset.restart_count = 2;
        state.nv.reset.clear_count = 1;
        state.nv.reset.null_proof = sentinel_proof;
        state.nv.reset.null_seed = sentinel_seed;

        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, startup_type).unwrap();
        assert!(engine.state().failure.is_none());
        assert_eq!(counters(engine.state()), (3, 5, 3, expected_clear, None));
        assert_eq!(engine.state().nv.reset.null_proof, sentinel_proof);
        assert_eq!(engine.state().nv.reset.null_seed, sentinel_seed);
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

#[test]
fn startup_regenerates_null_proof_on_reset_only() {
    let mut platform = TestPlatform {
        stir_on_reseed: true,
        ..Default::default()
    };
    let mut state = State::<TestPlatform>::default();

    // Boot 1 (cold Reset): generates a fresh non-zero `null_proof`.
    let proof_boot_1 = {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        let proof = engine.state().nv.reset.null_proof;
        assert_ne!(proof, [0u8; PROOF_SIZE]);
        shutdown(&mut engine, TpmSu::State).unwrap();
        proof
    };

    // Boot 2 (Resume): preserves `null_proof`.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::State).unwrap();
        assert_eq!(engine.state().nv.reset.null_proof, proof_boot_1);
        shutdown(&mut engine, TpmSu::State).unwrap();
    }

    // Boot 3 (Restart): preserves `null_proof`.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        assert_eq!(engine.state().nv.reset.null_proof, proof_boot_1);
        shutdown(&mut engine, TpmSu::Clear).unwrap();
    }

    // Boot 4 (Reset after Shutdown(Clear)): regenerates a distinct non-zero `null_proof`.
    let proof_boot_4 = {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        let proof = engine.state().nv.reset.null_proof;
        assert_ne!(proof, [0u8; PROOF_SIZE]);
        assert_ne!(proof, proof_boot_1);
        proof
    };

    // Boot 5 (unorderly Reset): regenerates another distinct non-zero `null_proof`.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        let proof = engine.state().nv.reset.null_proof;
        assert_ne!(proof, [0u8; PROOF_SIZE]);
        assert_ne!(proof, proof_boot_1);
        assert_ne!(proof, proof_boot_4);
    }
}

#[test]
fn startup_locality_validation_and_resume_matching() {
    let mut platform = TestPlatform::default();
    let mut state = State::default();

    // Boot 1: disallowed localities are rejected without side effects; locality 3 starts up.
    {
        let mut engine = Engine::init(&mut platform, &mut state);

        // Parameter unmarshaling still precedes the handler's locality check.
        assert_eq!(
            exec_rc_at(
                &mut engine,
                Locality::ONE,
                &raw_cmd(NO_SESSIONS, 12, TpmCc::Startup, &[0, 2]),
            ),
            TpmRc::VALUE.with(Position::parameter(1))
        );

        let disallowed = [
            Locality::ONE,
            Locality::TWO,
            Locality::FOUR,
            Locality::from_id(32).unwrap(),
            Locality::from_id(33).unwrap(),
            Locality::from_id(255).unwrap(),
        ];
        for loc in disallowed {
            assert_eq!(
                startup_at(&mut engine, loc, TpmSu::Clear),
                Err(TpmRc::LOCALITY)
            );
            assert_eq!(
                startup_at(&mut engine, loc, TpmSu::State),
                Err(TpmRc::LOCALITY)
            );
        }
        assert_eq!(engine.platform().reseed_calls, 0);
        assert_eq!(counters(engine.state()), (0, 0, 0, 0, None));

        // Startup(Clear) at locality 3 succeeds.
        startup_at(&mut engine, Locality::THREE, TpmSu::Clear).unwrap();
        assert_eq!(engine.platform().reseed_calls, 1);
        assert_eq!(counters(engine.state()), (1, 1, 0, 0, None));

        // Second Startup at a disallowed locality still hits INITIALIZE first.
        assert_eq!(
            startup_at(&mut engine, Locality::TWO, TpmSu::Clear),
            Err(TpmRc::INITIALIZE)
        );

        // Shutdown(State) from another locality still records startup locality 3.
        shutdown_at(&mut engine, Locality::TWO, TpmSu::State).unwrap();
        assert_eq!(
            counters(engine.state()),
            (
                1,
                1,
                0,
                0,
                Some(OrderlyState::State {
                    startup_locality: Locality::THREE,
                }),
            )
        );
    }

    // Boot 2: Resume at locality 0 fails with LOCALITY and preserves orderly_state;
    // retrying Resume at locality 3 succeeds.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        assert_eq!(
            startup_at(&mut engine, Locality::ZERO, TpmSu::State),
            Err(TpmRc::LOCALITY)
        );
        assert_eq!(engine.platform().reseed_calls, 1);
        assert_eq!(
            counters(engine.state()),
            (
                1,
                1,
                0,
                0,
                Some(OrderlyState::State {
                    startup_locality: Locality::THREE,
                }),
            )
        );

        startup_at(&mut engine, Locality::THREE, TpmSu::State).unwrap();
        assert_eq!(engine.platform().reseed_calls, 2);
        assert_eq!(counters(engine.state()), (1, 1, 1, 0, None));

        // Subsequent Shutdown(State) still remembers locality 3 across back-to-back Resumes.
        shutdown_at(&mut engine, Locality::ZERO, TpmSu::State).unwrap();
    }

    // Boot 3: Second Resume at locality 3 succeeds; Restart at locality 0 changes
    // startup locality back to 0.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup_at(&mut engine, Locality::THREE, TpmSu::State).unwrap();
        assert_eq!(counters(engine.state()), (1, 1, 2, 0, None));
        shutdown_at(&mut engine, Locality::THREE, TpmSu::State).unwrap();
    }
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup_at(&mut engine, Locality::ZERO, TpmSu::Clear).unwrap();
        assert_eq!(counters(engine.state()), (1, 1, 3, 1, None));
        shutdown_at(&mut engine, Locality::ZERO, TpmSu::State).unwrap();
    }

    // Boot 4: Resume at locality 3 now fails (startup locality is 0); Resume at 0 succeeds.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        assert_eq!(
            startup_at(&mut engine, Locality::THREE, TpmSu::State),
            Err(TpmRc::LOCALITY)
        );
        startup_at(&mut engine, Locality::ZERO, TpmSu::State).unwrap();
        assert_eq!(counters(engine.state()), (1, 1, 4, 1, None));

        // Shutdown(Clear) clears saved locality 0 state.
        shutdown_at(&mut engine, Locality::ZERO, TpmSu::Clear).unwrap();
        assert_eq!(
            counters(engine.state()),
            (1, 1, 4, 1, Some(OrderlyState::Clear))
        );
    }
}

#[test]
fn startup_clears_clock_safe_on_disorderly_reset_and_flushes_volatile_stores() {
    let mut platform = TestPlatform::default();
    let mut state = State::<TestPlatform>::default();
    state.nv.persistent = PersistentData::provision(&mut common::TestRng::default()).unwrap();
    assert_ne!(state.nv.persistent.sp_seed, [0u8; PRIMARY_SEED_SIZE]);
    assert_ne!(state.nv.persistent.ep_seed, [0u8; PRIMARY_SEED_SIZE]);
    assert_ne!(state.nv.persistent.pp_seed, [0u8; PRIMARY_SEED_SIZE]);
    assert_ne!(state.nv.persistent.sh_proof, [0u8; PROOF_SIZE]);
    assert_ne!(state.nv.persistent.eh_proof, [0u8; PROOF_SIZE]);
    assert_ne!(state.nv.persistent.ph_proof, [0u8; PROOF_SIZE]);
    // `TestRng` produces a byte stream with period 256 (4 × 64-byte draws),
    // so the 3 primary seeds and 3 proofs are each pairwise distinct.
    assert_ne!(state.nv.persistent.sp_seed, state.nv.persistent.ep_seed);
    assert_ne!(state.nv.persistent.sp_seed, state.nv.persistent.pp_seed);
    assert_ne!(state.nv.persistent.ep_seed, state.nv.persistent.pp_seed);
    assert_ne!(state.nv.persistent.sh_proof, state.nv.persistent.eh_proof);
    assert_ne!(state.nv.persistent.sh_proof, state.nv.persistent.ph_proof);
    assert_ne!(state.nv.persistent.eh_proof, state.nv.persistent.ph_proof);

    // Orderly Shutdown(Clear) preserves `clock_safe = true`.
    state.nv.orderly.clock_safe = true;
    state.nv.persistent.orderly_state = Some(OrderlyState::Clear);
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        assert!(engine.state().nv.orderly.clock_safe);
        assert!(engine.state().ph_enable);
        assert!(engine.state().nv.clear.sh_enable);
        assert!(engine.state().nv.clear.eh_enable);
    }

    // Non-orderly shutdown (`orderly_state == None`) clears `clock_safe` and
    // flushes pre-populated transient objects/sessions on Startup.
    state.nv.orderly.clock_safe = true;
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        let obj_handle = tpm2::Handle(0x8000_0001);
        let sess_handle = tpm2::Handle(0x0200_0001);
        engine
            .state_mut()
            .objects
            .insert(LoadedObject {
                handle: obj_handle,
                hierarchy: tpm2::Handle::RH_OWNER,
                object_attributes: TpmaObject::DECRYPT,
                name_alg: TpmiAlgHash::Sha256,
                name: NameBuf::Empty,
                qualified_name: NameBuf::Empty,
                auth_value: Default::default(),
                auth_policy: Default::default(),
                seed_value: Default::default(),
                st_clear: false,
                is_external: false,
                is_evict_copy: false,
                sequence: None,
                key: ObjectKey::<TestCrypto>::Sym {
                    parms: tpm2::TpmtSymDefObject {
                        alg: tpm2::AlgSym::Aes128,
                        mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                    },
                    unique: Default::default(),
                    key: None,
                },
            })
            .unwrap();
        engine
            .state_mut()
            .sessions
            .insert(Session::new(
                sess_handle,
                SessionKind::Hmac {
                    auth_hash: TpmiAlgHash::Sha256,
                },
            ))
            .unwrap();

        startup(&mut engine, TpmSu::Clear).unwrap();
        assert!(!engine.state().nv.orderly.clock_safe);
        assert!(engine.state().objects.get(obj_handle).is_none());
        assert!(engine.state().sessions.get(sess_handle).is_none());
    }
}

#[test]
fn persistent_data_is_provisioned_guard() {
    let default_data = PersistentData::default();
    assert!(!default_data.is_provisioned());

    let mut rng = common::TestRng::default();
    let provisioned = PersistentData::provision(&mut rng).unwrap();
    assert!(provisioned.is_provisioned());

    let mut partial = provisioned.clone();
    partial.sp_seed = [0u8; PRIMARY_SEED_SIZE];
    assert!(!partial.is_provisioned());

    let mut partial_proof = provisioned;
    partial_proof.ph_proof = [0u8; PROOF_SIZE];
    assert!(!partial_proof.is_provisioned());
}
