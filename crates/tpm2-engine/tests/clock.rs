mod common;

use core::cell::Cell;

use common::{NO_SESSIONS, TestPlatform, exec_rc, raw_cmd, read_clock, shutdown, startup};
use tpm2::commands::{ReadClock, Shutdown, Startup};
use tpm2::crypto::CryptoError;
use tpm2::errors::TpmRc;
use tpm2::{Connection, Locality, TpmCc, TpmSu, TpmsClockInfo, TpmsTimeInfo};
use tpm2_client::{ClientError, run_command};
use tpm2_engine::platform::Platform;
use tpm2_engine::state::{NV_CLOCK_UPDATE_INTERVAL, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};

#[test]
fn read_clock_wire_format_and_pre_startup_checks() {
    let mut platform = TestPlatform {
        now_ms: 1_000,
        ..Default::default()
    };
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);

    // Rejected before Startup.
    assert_eq!(
        read_clock(&mut engine),
        Err(ClientError::Tpm(TpmRc::INITIALIZE))
    );

    startup(&mut engine, TpmSu::Clear).unwrap();

    // Trailing parameter bytes are rejected with TPM_RC_SIZE.
    assert_eq!(
        exec_rc(
            &mut engine,
            &raw_cmd(NO_SESSIONS, 11, TpmCc::ReadClock, &[0])
        ),
        TpmRc::SIZE.to_rc()
    );

    // Exact wire format check: 10-byte header + 25-byte TPMS_TIME_INFO = 35 (0x23) bytes.
    // time = 0, clock = 0, reset_count = 1, restart_count = 0, safe = false.
    let req = b"\x80\x01\x00\x00\x00\x0a\x00\x00\x01\x81";
    let expected = b"\
        \x80\x01\
        \x00\x00\x00\x23\
        \x00\x00\x00\x00\
        \x00\x00\x00\x00\x00\x00\x00\x00\
        \x00\x00\x00\x00\x00\x00\x00\x00\
        \x00\x00\x00\x01\
        \x00\x00\x00\x00\
        \x00";
    let mut rsp = [0xFFu8; MAX_RESPONSE_SIZE];
    assert_eq!(
        engine.transact(Locality::ZERO, req, &mut rsp).unwrap(),
        expected
    );

    // Failure mode rejects ReadClock with TPM_RC_FAILURE.
    let mut failing_platform = TestPlatform {
        fail_reseed: true,
        ..Default::default()
    };
    let mut engine = Engine::init(&mut failing_platform, &mut state);
    assert_eq!(
        startup(&mut engine, TpmSu::Clear),
        Err(ClientError::Tpm(TpmRc::FAILURE))
    );
    assert_eq!(
        read_clock(&mut engine),
        Err(ClientError::Tpm(TpmRc::FAILURE))
    );
}

#[test]
fn clock_safe_preserved_across_orderly_shutdown_when_false() {
    let mut state = State::default();
    let mut platform = TestPlatform::default();

    // Boot 1 (cold / disorderly): safe starts false; Shutdown(Clear) keeps safe false.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        let t0 = read_clock(&mut engine).unwrap();
        assert_eq!(
            t0,
            TpmsTimeInfo {
                time: 0,
                clock_info: TpmsClockInfo {
                    clock: 0,
                    reset_count: 1,
                    restart_count: 0,
                    safe: false,
                },
            }
        );
        shutdown(&mut engine, TpmSu::Clear).unwrap();
        assert!(!engine.state().nv.orderly.clock_safe);
    }

    // Boot 2 (orderly after Shutdown(Clear)): safe stays false until crossing an NV boundary.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        assert!(!read_clock(&mut engine).unwrap().clock_info.safe);
    }
}

/// Platform backed by a `Cell<u64>` so tests can advance virtual time while
/// `Engine` holds `&mut P`.
struct DynamicClockPlatform {
    now_ms: Cell<u64>,
    fail_fill: Cell<bool>,
}

impl DynamicClockPlatform {
    fn new(start_ms: u64) -> Self {
        Self {
            now_ms: Cell::new(start_ms),
            fail_fill: Cell::new(false),
        }
    }

    fn advance(&self, delta_ms: u64) {
        self.now_ms.set(self.now_ms.get().saturating_add(delta_ms));
    }

    fn set(&self, ms: u64) {
        self.now_ms.set(ms);
    }
}

impl Platform for &DynamicClockPlatform {
    type Crypto = common::TestCrypto;
    type IndexData = common::TestIndexData;
    type EvictData = common::TestEvictData;
    type ObjectSlots =
        tpm2_engine::platform::FixedSlots<tpm2_engine::object::LoadedObject<Self::Crypto>, 0>;
    type SessionSlots = tpm2_engine::platform::FixedSlots<tpm2_engine::state::Session, 0>;
    type PcrState = ();

    fn reseed(&mut self, rng: &mut common::TestRng) -> Result<(), CryptoError> {
        let mut inner = TestPlatform {
            fail_fill: self.fail_fill.get(),
            ..Default::default()
        };
        inner.reseed(rng)
    }

    fn time_ms(&self) -> u64 {
        self.now_ms.get()
    }

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
    }
}

#[test]
fn dynamic_clock_lifecycle_nv_update_safe_and_reboots() {
    let start_ms = 10_000;
    let clock = DynamicClockPlatform::new(start_ms);
    let mut plat_ref = &clock;
    let mut state = State::<&DynamicClockPlatform>::default();

    let run_startup = |engine: &mut Engine<'_, &DynamicClockPlatform>, su: TpmSu| {
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        run_command(&Startup { startup_type: su }, engine, &mut rsp).unwrap();
    };
    let run_shutdown = |engine: &mut Engine<'_, &DynamicClockPlatform>, su: TpmSu| {
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        run_command(&Shutdown { shutdown_type: su }, engine, &mut rsp).unwrap();
    };
    let run_read_clock = |engine: &mut Engine<'_, &DynamicClockPlatform>| -> TpmsTimeInfo {
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        run_command(&ReadClock, engine, &mut rsp)
            .unwrap()
            .current_time
    };

    // Boot 1 (cold boot): Time = 0, Clock = 0, safe = false.
    {
        let mut engine = Engine::init(&mut plat_ref, &mut state);
        run_startup(&mut engine, TpmSu::Clear);

        let info = run_read_clock(&mut engine);
        assert_eq!(info.time, 0);
        assert_eq!(info.clock_info.clock, 0);
        assert_eq!(info.clock_info.reset_count, 1);
        assert_eq!(info.clock_info.restart_count, 0);
        assert!(!info.clock_info.safe);

        // Advance just below NV_CLOCK_UPDATE_INTERVAL: clock advances, safe stays false,
        // NV clock not yet updated.
        clock.advance(NV_CLOCK_UPDATE_INTERVAL - 1);
        let info = run_read_clock(&mut engine);
        assert_eq!(info.time, NV_CLOCK_UPDATE_INTERVAL - 1);
        assert_eq!(info.clock_info.clock, NV_CLOCK_UPDATE_INTERVAL - 1);
        assert!(!info.clock_info.safe);
        assert_eq!(engine.state().nv.orderly.clock, 0);

        // Backward timer jump is clamped to 0 elapsed ms without lowering high-water mark.
        clock.set(1_000);
        let info = run_read_clock(&mut engine);
        assert_eq!(info.time, NV_CLOCK_UPDATE_INTERVAL - 1);
        assert_eq!(info.clock_info.clock, NV_CLOCK_UPDATE_INTERVAL - 1);
        assert!(!info.clock_info.safe);

        // Returning to start_ms + NV_CLOCK_UPDATE_INTERVAL advances by exactly 1 ms and
        // crosses the NV update boundary -> persists to NV and sets safe = true.
        clock.set(start_ms + NV_CLOCK_UPDATE_INTERVAL);
        let info = run_read_clock(&mut engine);
        assert_eq!(info.time, NV_CLOCK_UPDATE_INTERVAL);
        assert_eq!(info.clock_info.clock, NV_CLOCK_UPDATE_INTERVAL);
        assert!(info.clock_info.safe);
        assert_eq!(engine.state().nv.orderly.clock, NV_CLOCK_UPDATE_INTERVAL);

        // Advance 500 ms and do an orderly Shutdown(State) -> persists exact Clock.
        clock.advance(500);
        run_shutdown(&mut engine, TpmSu::State);
        assert_eq!(
            engine.state().nv.orderly.clock,
            NV_CLOCK_UPDATE_INTERVAL + 500
        );
        assert!(engine.state().nv.orderly.clock_safe);
    }

    // Boot 2 (TPM Resume after orderly Shutdown(State)):
    // Time restarts at 0, Clock resumes at NV_CLOCK_UPDATE_INTERVAL + 500, safe remains true.
    {
        clock.advance(9_999); // Time while powered off does not advance TPM Clock.
        let mut engine = Engine::init(&mut plat_ref, &mut state);
        clock.advance(25);
        run_startup(&mut engine, TpmSu::State);

        let info = run_read_clock(&mut engine);
        assert_eq!(info.time, 25);
        assert_eq!(info.clock_info.clock, NV_CLOCK_UPDATE_INTERVAL + 525);
        assert_eq!(info.clock_info.reset_count, 1);
        assert_eq!(info.clock_info.restart_count, 1);
        assert!(info.clock_info.safe);

        // Advance 200 ms without Shutdown, then suffer a disorderly reset.
        clock.advance(200);
        let info = run_read_clock(&mut engine);
        assert_eq!(info.clock_info.clock, NV_CLOCK_UPDATE_INTERVAL + 725);
    }

    // Boot 3 (disorderly power loss): Clock rolls back to last NV value (interval + 500),
    // safe becomes false, reset_count increments to 2, restart_count resets to 0.
    {
        let mut engine = Engine::init(&mut plat_ref, &mut state);
        run_startup(&mut engine, TpmSu::Clear);

        let info = run_read_clock(&mut engine);
        assert_eq!(info.time, 0);
        assert_eq!(info.clock_info.clock, NV_CLOCK_UPDATE_INTERVAL + 500);
        assert_eq!(info.clock_info.reset_count, 2);
        assert_eq!(info.clock_info.restart_count, 0);
        assert!(!info.clock_info.safe);

        // Orderly Shutdown(Clear) while safe == false does not overwrite NV Clock
        // and does not turn safe back on (Part 1 §33.3.3).
        clock.advance(100);
        run_shutdown(&mut engine, TpmSu::Clear);
        assert_eq!(
            engine.state().nv.orderly.clock,
            NV_CLOCK_UPDATE_INTERVAL + 500
        );
        assert!(!engine.state().nv.orderly.clock_safe);
    }

    // Boot 4 (orderly reset after Shutdown(Clear)): safe stays false until next NV boundary.
    {
        let mut engine = Engine::init(&mut plat_ref, &mut state);
        run_startup(&mut engine, TpmSu::Clear);

        let info = run_read_clock(&mut engine);
        assert_eq!(info.clock_info.clock, NV_CLOCK_UPDATE_INTERVAL + 500);
        assert_eq!(info.clock_info.reset_count, 3);
        assert!(!info.clock_info.safe);

        // Crossing 2 * NV_CLOCK_UPDATE_INTERVAL flips safe back to true.
        clock.advance(NV_CLOCK_UPDATE_INTERVAL - 500);
        let info = run_read_clock(&mut engine);
        assert_eq!(info.clock_info.clock, 2 * NV_CLOCK_UPDATE_INTERVAL);
        assert!(info.clock_info.safe);
    }
}

#[test]
fn read_clock_after_shutdown_clears_orderly_state() {
    let clock = DynamicClockPlatform::new(0);
    let mut plat_ref = &clock;
    let mut state = State::<&DynamicClockPlatform>::default();

    // Boot 1: cross an NV boundary so safe == true, Shutdown(Clear), advance
    // less than one interval, and call ReadClock.
    {
        let mut engine = Engine::init(&mut plat_ref, &mut state);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        run_command(
            &Startup {
                startup_type: TpmSu::Clear,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        clock.advance(NV_CLOCK_UPDATE_INTERVAL + 1_000);
        let info = run_command(&ReadClock {}, &mut engine, &mut rsp)
            .unwrap()
            .current_time;
        assert_eq!(info.clock_info.clock, NV_CLOCK_UPDATE_INTERVAL + 1_000);
        assert!(info.clock_info.safe);

        run_command(
            &Shutdown {
                shutdown_type: TpmSu::Clear,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert!(engine.state().nv.persistent.orderly_state.is_some());

        clock.advance(5_000);
        let info = run_command(&ReadClock {}, &mut engine, &mut rsp)
            .unwrap()
            .current_time;
        assert_eq!(info.clock_info.clock, NV_CLOCK_UPDATE_INTERVAL + 6_000);
        assert!(info.clock_info.safe);
        assert!(engine.state().nv.persistent.orderly_state.is_none());
    }

    // Boot 2 (power loss without a second Shutdown): Clock reloads at +1_000
    // with safe == false (never reporting a rolled-back Clock with safe == true).
    {
        let mut engine = Engine::init(&mut plat_ref, &mut state);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        run_command(
            &Startup {
                startup_type: TpmSu::Clear,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        let info = run_command(&ReadClock {}, &mut engine, &mut rsp)
            .unwrap()
            .current_time;
        assert_eq!(info.clock_info.clock, NV_CLOCK_UPDATE_INTERVAL + 1_000);
        assert!(!info.clock_info.safe);
    }
}

#[test]
fn startup_rng_failure_leaves_nv_clock_and_safe_untouched() {
    for initial_safe in [false, true] {
        let clock = DynamicClockPlatform::new(10_000);
        clock.fail_fill.set(true);
        let mut plat_ref = &clock;
        let mut state = State::<&DynamicClockPlatform>::default();
        state.nv.orderly.clock = 1_000;
        state.nv.orderly.clock_safe = initial_safe;

        {
            let mut engine = Engine::init(&mut plat_ref, &mut state);
            // Cross an NV_CLOCK_UPDATE_INTERVAL boundary between _TPM_Init and
            // TPM2_Startup(CLEAR): RNG failure must leave nv.orderly intact.
            clock.advance(NV_CLOCK_UPDATE_INTERVAL);
            let mut rsp = [0u8; MAX_RESPONSE_SIZE];
            assert_eq!(
                run_command(
                    &Startup {
                        startup_type: TpmSu::Clear,
                    },
                    &mut engine,
                    &mut rsp,
                ),
                Err(ClientError::Tpm(TpmRc::FAILURE))
            );
            assert!(engine.state().failure.is_some());
            assert_eq!(engine.state().nv.orderly.clock, 1_000);
            assert_eq!(engine.state().nv.orderly.clock_safe, initial_safe);
        }

        // Across a subsequent _TPM_Init (with no-op load_nv), nv.orderly is still untouched.
        let engine = Engine::init(&mut plat_ref, &mut state);
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.orderly.clock, 1_000);
        assert_eq!(engine.state().nv.orderly.clock_safe, initial_safe);
    }
}
