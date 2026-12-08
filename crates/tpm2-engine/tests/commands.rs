mod common;

use common::FakePlatform;
use common::{FakeCrypto, FakeStorage, FakeTimer};
use hex_literal::hex;
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, State};

#[test]
fn test_clear_overflow() {
    let mut crypto = FakeCrypto;
    let mut storage = FakeStorage::default();
    let mut timer = FakeTimer;
    let mut platform = FakePlatform::new(&mut crypto, &mut timer);
    let mut state = State::new(&mut storage);

    let mut tpm = Engine::init(&mut platform, &mut state);
    tpm.init_storage();

    // Startup
    let startup_request = hex!(
        "8001" // tag
        "0000000c" // size
        "00000144" // command code
        "0000" // TPM_SU_CLEAR
    );
    let mut startup_response = [0u8; MAX_RESPONSE_SIZE];
    tpm.execute_command(
        tpm2::Locality::ZERO,
        &startup_request[..],
        &mut startup_response,
    );

    // Set clear_count to MAX
    tpm.state_mut().nv.reset.clear_count = u32::MAX;

    // Clear command: authHandle=0x4000000A (TPM_RH_LOCKOUT), authorized with an empty password
    // session (C `CheckAuthNoSession()` returns TPM_RC_AUTH_MISSING without one).
    let clear_request = hex!(
        "8002" // tag: TPM_ST_SESSIONS
        "0000001b" // size
        "00000126" // TPM_CC_Clear
        "4000000a" // TPM_RH_LOCKOUT
        "00000009" // authorizationSize
        "40000009" // TPM_RS_PW
        "0000" // nonce
        "01" // continueSession
        "0000" // empty password
    );
    let mut clear_response = [0u8; MAX_RESPONSE_SIZE];
    tpm.execute_command(
        tpm2::Locality::ZERO,
        &clear_request[..],
        &mut clear_response,
    );

    // Should not panic, should return Success
    assert_eq!(&clear_response[6..10], &[0, 0, 0, 0]);
}
