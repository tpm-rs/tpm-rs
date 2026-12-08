//! White-box clock tests that inspect `State` and NV storage directly.
//!
//! The black-box clock tests were moved to `testing/src/impl_clock_tests.rs`.

mod common;

use common::{FakeCrypto, FakeStorage, FakeTimer};
use hex_literal::hex;

use common::FakePlatform;
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, State};

#[test]
fn test_time_epoch_monotonic_persistence_and_resume_preservation() {
    use tpm2_engine::storage::NvStorage;

    let mut crypto = FakeCrypto;
    let mut storage = FakeStorage::default();
    let mut timer = FakeTimer::new();
    let mut platform = FakePlatform::new(&mut crypto, &mut timer);
    let mut state = State::new(&mut storage);

    let mut tpm = Engine::init(&mut platform, &mut state);
    tpm.init_storage();
    tpm.state_mut().nv_available = true;
    tpm.state_mut().g_nv_ok = true;

    assert_eq!(tpm.state().nv.persistent.time_epoch, 0);

    // 1. Cold boot (power on) TPM Reset -> Startup(CLEAR) increments time_epoch to 1 and persists to NV
    let startup_clear = hex!("8001 0000000c 00000144 0000");
    let mut resp = [0u8; MAX_RESPONSE_SIZE];
    tpm.execute_command(tpm2::Locality::ZERO, &startup_clear[..], &mut resp);
    assert_eq!(&resp[6..10], &[0, 0, 0, 0]);
    assert_eq!(tpm.state().nv.persistent.time_epoch, 1);

    let mut nv_epoch_bytes = [0u8; 8];
    tpm.state()
        .nv
        .index
        .read_nv(24, &mut nv_epoch_bytes)
        .unwrap();
    assert_eq!(u64::from_be_bytes(nv_epoch_bytes), 1);

    // 2. Orderly Shutdown(STATE) -> Startup(STATE) (TPM Resume) preserves time_epoch == 1
    let shutdown_state = hex!("8001 0000000c 00000145 0001");
    tpm.execute_command(tpm2::Locality::ZERO, &shutdown_state[..], &mut resp);
    assert_eq!(&resp[6..10], &[0, 0, 0, 0]);

    tpm.state_mut().initialized = false;
    let startup_state = hex!("8001 0000000c 00000144 0001");
    tpm.execute_command(tpm2::Locality::ZERO, &startup_state[..], &mut resp);
    assert_eq!(&resp[6..10], &[0, 0, 0, 0]);
    assert_eq!(tpm.state().nv.persistent.time_epoch, 1);

    // 3. A TPM Reset without a power loss keeps time_epoch (Time keeps running).
    tpm.state_mut().initialized = false;
    tpm.execute_command(tpm2::Locality::ZERO, &startup_clear[..], &mut resp);
    assert_eq!(&resp[6..10], &[0, 0, 0, 0]);
    assert_eq!(tpm.state().nv.persistent.time_epoch, 1);

    // 4. Unorderly power cycle (the platform timer is reset) -> Startup(CLEAR) increments
    // time_epoch to 2 and persists it
    tpm.platform_timer_reset();
    tpm.state_mut().initialized = false;
    tpm.execute_command(tpm2::Locality::ZERO, &startup_clear[..], &mut resp);
    assert_eq!(&resp[6..10], &[0, 0, 0, 0]);
    assert_eq!(tpm.state().nv.persistent.time_epoch, 2);

    tpm.state()
        .nv
        .index
        .read_nv(24, &mut nv_epoch_bytes)
        .unwrap();
    assert_eq!(u64::from_be_bytes(nv_epoch_bytes), 2);
}
