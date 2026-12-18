//! Signed attestation commands (GetTime, Quote) clear the orderly state and therefore need NV after
//! an orderly shutdown.

use crate::_common::{
    RC_NV_UNAVAILABLE, create_primary_full, create_primary_in,
    execute_with_password_sessions_status, get_time, hmac_sign_template, quote, rsa_sign_template,
};
use testing::tpm::{SimulatorPlatformSignal, Tpm};
use tpm2::commands::Shutdown;
use tpm2::{Handle, TpmSu, TpmiAlgHash, TpmtRsaScheme};

/// A Quote signed by an HMAC key also clears the orderly state (NV_UNAVAILABLE after orderly shutdown).
///
/// Quote by an HMAC key also clears the orderly state (NV unavailable after orderly shutdown).
#[test]
fn hmac_quote_clears_orderly() {
    let mut sim = Tpm::new();
    let (_, key) = create_primary_full(
        &mut sim,
        Handle::RH_OWNER,
        hmac_sign_template(),
        b"orderly-hmac-key",
    );
    execute_with_password_sessions_status(
        &mut sim,
        &Shutdown {
            shutdown_type: TpmSu::State,
        },
        0,
        &[],
    )
    .expect("Shutdown failed");
    sim.signal_platform(SimulatorPlatformSignal::NvOff).unwrap();
    assert_eq!(quote(&mut sim, key, None).err(), Some(RC_NV_UNAVAILABLE));
}

/// Both signed and unsigned GetTime clear orderly state after Shutdown(STATE) (`NvClearOrderly`),
/// failing with TPM_RC_NV_UNAVAILABLE when NV is disabled (Part 1, Section 33.3.3).
#[test]
fn signed_and_unsigned_get_time_clear_orderly() {
    let mut sim = Tpm::new();
    let key = create_primary_in(
        &mut sim,
        Handle::RH_ENDORSEMENT,
        rsa_sign_template(Some(TpmtRsaScheme::Rsassa(TpmiAlgHash::Sha256))),
    );
    execute_with_password_sessions_status(
        &mut sim,
        &Shutdown {
            shutdown_type: TpmSu::State,
        },
        0,
        &[],
    )
    .expect("Shutdown failed");
    sim.signal_platform(SimulatorPlatformSignal::NvOff).unwrap();

    assert_eq!(
        get_time(&mut sim, Handle::RH_ENDORSEMENT, Handle::RH_NULL, None, 2).err(),
        Some(RC_NV_UNAVAILABLE),
        "unsigned GetTime clears orderly state"
    );
    assert_eq!(
        get_time(&mut sim, Handle::RH_ENDORSEMENT, key, None, 2).err(),
        Some(RC_NV_UNAVAILABLE)
    );
}

/// `TPM2_ReadClock` clears orderly state after `Shutdown(STATE)` (`NvClearOrderly`), failing with
/// `TPM_RC_NV_UNAVAILABLE` when NV is disabled (Part 1, Section 33.3.3).
#[test]
fn read_clock_clears_orderly() {
    let mut sim = Tpm::new();
    execute_with_password_sessions_status(
        &mut sim,
        &Shutdown {
            shutdown_type: TpmSu::State,
        },
        0,
        &[],
    )
    .expect("Shutdown failed");
    sim.signal_platform(SimulatorPlatformSignal::NvOff).unwrap();

    let rc = crate::_common::rc_of(&crate::_common::transact(
        &mut sim,
        &crate::_common::hex_checked("80010000000a00000181"),
    ));
    assert_eq!(rc, RC_NV_UNAVAILABLE);
}
