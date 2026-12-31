//! Regression tests ensuring `TPM2_PCR_Read` validates requested bank hash
//! algorithms against `P::Crypto` and rejects unsupported hashes with
//! `TPM_RC_HASH + P1`.

mod common;

use common::TestRng;
use tpm2::commands::{PCRRead, Startup};
use tpm2::crypto::backend::{
    Cmac, Ecc, Hash, HashState, Hmac, Mldsa, Mlkem, Random, Rsa, Symmetric,
};
use tpm2::crypto::{Crypto, CryptoError};
use tpm2::errors::{Position, TpmRc};
use tpm2::{TpmSu, TpmiAlgHash, TpmlPcrSelection, TpmsPcrSelect, TpmsPcrSelection};
use tpm2_client::{ClientError, run_command};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::LoadedObject;
use tpm2_engine::pcr::{PcClientPcrs, Sha256Bank};
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{Session, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};

struct StubSha256;

impl HashState<32> for StubSha256 {
    fn init() -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn update(&mut self, _data: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        out.fill(0);
        Ok(())
    }
}

struct StubSha384;

impl HashState<48> for StubSha384 {
    fn init() -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn update(&mut self, _data: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn finalize(&mut self, out: &mut [u8; 48]) -> Result<(), CryptoError> {
        out.fill(0);
        Ok(())
    }
}

/// Supports SHA-256 and SHA-384, but NOT SHA-1 or SHA-512.
struct Sha256And384Crypto;

impl Random for Sha256And384Crypto {
    type Rng = TestRng;
    type Drbg = TestRng;
}
impl Hash for Sha256And384Crypto {
    type Sha1 = !;
    type Sha256 = StubSha256;
    type Sha384 = StubSha384;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Hmac for Sha256And384Crypto {
    type Sha1 = !;
    type Sha256 = !;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Cmac for Sha256And384Crypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Symmetric for Sha256And384Crypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Rsa for Sha256And384Crypto {
    type Rsa1024 = !;
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}
impl Ecc for Sha256And384Crypto {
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
impl Mldsa for Sha256And384Crypto {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}
impl Mlkem for Sha256And384Crypto {
    type Mlkem512 = !;
    type Mlkem768 = !;
    type Mlkem1024 = !;
}
impl Crypto for Sha256And384Crypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a == b
    }
}

#[derive(Default)]
struct PcrReadPlatform;

impl Platform for PcrReadPlatform {
    type Crypto = Sha256And384Crypto;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
    type SessionSlots = FixedSlots<Session, 4>;
    // Only SHA-256 bank is allocated; SHA-384 is supported by crypto but unallocated.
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

#[test]
fn pcr_read_rejects_unsupported_hash_and_accepts_supported_unallocated_bank() {
    let mut platform = PcrReadPlatform;
    let mut state = State::<PcrReadPlatform>::default();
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

    // Unsupported hash (`Sha1`, `Sha512`) must fail with `TPM_RC_HASH + P1`,
    // even when the selection bitmask is empty or follows a valid SHA-256 entry.
    for bad_hash in [TpmiAlgHash::Sha1, TpmiAlgHash::Sha512] {
        let sel = TpmlPcrSelection::new(&[TpmsPcrSelection {
            hash: bad_hash,
            selection: TpmsPcrSelect::new(&[0x00, 0x00, 0x00]).unwrap(),
        }])
        .unwrap();
        let err = run_command(
            &PCRRead {
                pcr_selection_in: sel,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::HASH.with(Position::parameter(1)))
        );

        let mixed = TpmlPcrSelection::new(&[
            TpmsPcrSelection {
                hash: TpmiAlgHash::Sha256,
                selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
            },
            TpmsPcrSelection {
                hash: bad_hash,
                selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
            },
        ])
        .unwrap();
        let err = run_command(
            &PCRRead {
                pcr_selection_in: mixed,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::HASH.with(Position::parameter(1)))
        );
    }

    // Supported but unallocated bank (`Sha384`) succeeds with cleared output bits.
    let sel_384 = TpmlPcrSelection::new(&[TpmsPcrSelection {
        hash: TpmiAlgHash::Sha384,
        selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
    }])
    .unwrap();
    let out = run_command(
        &PCRRead {
            pcr_selection_in: sel_384,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(out.pcr_values.as_slice().len(), 0);
    assert_eq!(
        out.pcr_selection_out.as_slice()[0].selection.pcrs(),
        &[0, 0, 0]
    );
}
