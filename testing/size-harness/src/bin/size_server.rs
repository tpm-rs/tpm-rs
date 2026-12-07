//! Freestanding binary-size harness for the `tpm2-engine` server crate.
//!
//! Instantiates [`Engine`] over a minimal `#![no_std]` [`Platform`] stub
//! backed by [`StubCrypto`] and executes command dispatch via both
//! [`Engine::execute_command`] and [`Connection::transact`] so every handler
//! wired into `Engine` is automatically measured in CI.

#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![forbid(unreachable_pub)]

use core::hint::black_box;
use core::panic::PanicInfo;

use tpm2::crypto::CryptoError;
use tpm2::{Connection, Locality};
use tpm2_engine::object::LoadedObject;
use tpm2_engine::platform::{EvictData, FixedSlots, IndexData, Platform};
use tpm2_engine::state::{Session, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};
use tpm2_size_harness::{StubCrypto, StubRng};

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[derive(Default)]
struct StubIndexData;
impl IndexData for StubIndexData {}

#[derive(Default)]
struct StubEvictData;
impl EvictData for StubEvictData {}

struct StubPlatform;
impl Platform for StubPlatform {
    type Crypto = StubCrypto;
    type IndexData = StubIndexData;
    type EvictData = StubEvictData;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
    type SessionSlots = FixedSlots<Session, 4>;
    type PcrState = ();

    fn reseed(&mut self, rng: &mut StubRng) -> Result<(), CryptoError> {
        let _ = black_box(rng);
        if black_box(false) {
            return Err(CryptoError::Internal);
        }
        Ok(())
    }
}

#[expect(unsafe_code, reason = "freestanding ELF entry point symbol")]
#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    let _ = black_box(measure_server());
    loop {
        core::hint::spin_loop();
    }
}

#[inline(never)]
fn measure_server() -> usize {
    let mut platform = StubPlatform;
    let mut state = State::<StubPlatform>::default();
    let mut engine = Engine::init(&mut platform, &mut state);

    let locality = black_box(Locality::ZERO);
    let req_buf = black_box([0u8; 64]);
    let req = black_box(&req_buf[..]);
    let mut resp = [0u8; MAX_RESPONSE_SIZE];
    let n1 = engine.execute_command(locality, req, &mut resp).len();
    let _ = black_box(&resp[..n1]);

    let n2 = match engine.transact(locality, req, black_box(&mut resp[..])) {
        Ok(out) => black_box(out).len(),
        Err(_) => 0,
    };
    n1.wrapping_add(n2)
}
