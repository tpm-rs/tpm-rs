//! Regression tests ensuring `TPM2_PCR_Extend` and `TPM2_PCR_Event` on PCRs
//! that increment `pcrUpdateCounter` without `save_state` (PCR 17-20) clear
//! `orderly_state`.

mod common;

use common::TestRng;
use tpm2::commands::{PCREvent, PCRExtend, Shutdown, Startup};
use tpm2::crypto::backend::{
    Cmac, Ecc, Hash, HashState, Hmac, Mldsa, Mlkem, Random, Rsa, Symmetric,
};
use tpm2::crypto::{Crypto, CryptoError};
use tpm2::{Handle, Locality, Tpm2bEvent, TpmSu, TpmiAlgHash, TpmlDigestValues, TpmtHa};
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{run_command, run_command_with_sessions};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::LoadedObject;
use tpm2_engine::pcr::{PcClientPcrs, Sha256Bank};
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{OrderlyState, Session, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};

struct XorSha256([u8; 32]);

impl HashState<32> for XorSha256 {
    fn init() -> Result<Self, CryptoError> {
        Ok(Self([0xA5; 32]))
    }
    fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        for (i, &b) in data.iter().enumerate() {
            self.0[i % 32] = self.0[i % 32].wrapping_add(b ^ (i as u8));
        }
        Ok(())
    }
    fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        *out = self.0;
        Ok(())
    }
}

struct PcrHashCrypto;

impl Random for PcrHashCrypto {
    type Rng = TestRng;
    type Drbg = TestRng;
}
impl Hash for PcrHashCrypto {
    type Sha1 = !;
    type Sha256 = XorSha256;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Hmac for PcrHashCrypto {
    type Sha1 = !;
    type Sha256 = !;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Cmac for PcrHashCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Symmetric for PcrHashCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Rsa for PcrHashCrypto {
    type Rsa1024 = !;
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}
impl Ecc for PcrHashCrypto {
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
impl Mldsa for PcrHashCrypto {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}
impl Mlkem for PcrHashCrypto {
    type Mlkem512 = !;
    type Mlkem768 = !;
    type Mlkem1024 = !;
}
impl Crypto for PcrHashCrypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a == b
    }
}

#[derive(Default)]
struct PcrPlatform;

impl Platform for PcrPlatform {
    type Crypto = PcrHashCrypto;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
    type SessionSlots = FixedSlots<Session, 4>;
    type PcrState = PcClientPcrs<Sha256Bank>;

    fn reseed(&mut self, _rng: &mut TestRng) -> Result<(), CryptoError> {
        Ok(())
    }

    fn time_ms(&self) -> u64 {
        0
    }

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
    }
}

struct LocalityConn<'a, 'b, P: Platform> {
    engine: &'a mut Engine<'b, P>,
    locality: Locality,
}

impl<P: Platform> tpm2::Connection for LocalityConn<'_, '_, P> {
    type Error = tpm2_engine::ResponseBufferTooSmall;

    fn transact<'r>(
        &mut self,
        _locality: Locality,
        cmd: &[u8],
        rsp: &'r mut [u8],
    ) -> Result<&'r mut [u8], Self::Error> {
        self.engine.transact(self.locality, cmd, rsp)
    }
}

#[test]
fn pcr_extend_on_pcr17_clears_shutdown_state_and_pcr16_preserves_it() {
    let mut platform = PcrPlatform;
    let mut state = State::<PcrPlatform>::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    run_command(
        &Startup {
            startup_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    run_command(
        &Shutdown {
            shutdown_type: TpmSu::State,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert!(matches!(
        engine.state().nv.persistent.orderly_state,
        Some(OrderlyState::State { .. })
    ));

    // PCR 16 has `save_state: false, no_increment: true` (Debug PCR):
    // extending it does NOT mutate `pcr_update_counter`, so `orderly_state` stays set.
    let counter_before = engine.state().nv.reset.pcr_update_counter;
    let digest = [0x11u8; 32];
    let digests = TpmlDigestValues::new(&[TpmtHa::Sha256(&digest)]).unwrap();
    run_command_with_sessions(
        &PCRExtend {
            pcr_handle: Handle(16),
            digests,
        },
        PasswordSession::new(&[]).unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(engine.state().nv.reset.pcr_update_counter, counter_before);
    assert!(matches!(
        engine.state().nv.persistent.orderly_state,
        Some(OrderlyState::State { .. })
    ));

    // PCR 17 has `save_state: false, no_increment: false` (DRTM PCR, extend at locality 4):
    // extending it increments `pcr_update_counter` and MUST clear `orderly_state`.
    let mut conn = LocalityConn {
        engine: &mut engine,
        locality: Locality::FOUR,
    };
    run_command_with_sessions(
        &PCRExtend {
            pcr_handle: Handle(17),
            digests,
        },
        PasswordSession::new(&[]).unwrap(),
        &mut conn,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(
        engine.state().nv.reset.pcr_update_counter,
        counter_before + 1
    );
    assert_eq!(engine.state().nv.persistent.orderly_state, None);
}

#[test]
fn pcr_event_on_pcr18_clears_shutdown_state() {
    let mut platform = PcrPlatform;
    let mut state = State::<PcrPlatform>::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    run_command(
        &Startup {
            startup_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    run_command(
        &Shutdown {
            shutdown_type: TpmSu::State,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert!(matches!(
        engine.state().nv.persistent.orderly_state,
        Some(OrderlyState::State { .. })
    ));

    let counter_before = engine.state().nv.reset.pcr_update_counter;
    let mut conn = LocalityConn {
        engine: &mut engine,
        locality: Locality::FOUR,
    };
    run_command_with_sessions(
        &PCREvent {
            pcr_handle: Handle(18),
            event_data: Tpm2bEvent::new(b"drtm-event").unwrap(),
        },
        PasswordSession::new(&[]).unwrap(),
        &mut conn,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(
        engine.state().nv.reset.pcr_update_counter,
        counter_before + 1
    );
    assert_eq!(engine.state().nv.persistent.orderly_state, None);
    let _ = TpmiAlgHash::Sha256;
}
