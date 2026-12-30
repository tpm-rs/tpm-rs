//! Regression tests verifying format-1 error positions on `TPM2_Encapsulate`
//! and `TPM2_Decapsulate` parameter errors:
//! - wrong ciphertext length on `TPM2_Decapsulate` -> `TPM_RC_PARMS + P1`;
//! - `CryptoError::Unsupported` from the key handle -> `TPM_RC_PARMS + H1`.

mod common;

use common::TestRng;
use tpm2::commands::{Decapsulate, Encapsulate, Startup};
use tpm2::crypto::backend::{
    Cmac, Ecc, Hash, Hmac, Mldsa, Mlkem, MlkemKey, PrivateKey, Random, Rsa, Symmetric,
};
use tpm2::crypto::{Crypto, CryptoError, MlkemPrivateKey, MlkemPublicKey};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, NameBuf, ObjectHandle, Tpm2bKemCiphertext, TpmSu, TpmaObject, TpmiAlgHash,
    TpmiMlkemParms, TpmsMlkemParms,
};
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::{AuthBuf, DigestBuf, LoadedObject, ObjectKey, SeedBuf};
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{Session, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};

/// Working mock ML-KEM-768 key that succeeds on valid 1088-byte ciphertexts.
struct MockMlkem768;
struct MockMlkem768Pub;

impl PrivateKey<1184, 64, MockMlkemCrypto> for MockMlkem768 {
    type PublicKey = MockMlkem768Pub;

    fn generate(_rng: &mut TestRng, _params: ()) -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn generate_deterministic(_drbg: &mut TestRng, _params: ()) -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn load(_public: Self::PublicKey, _private: &[u8; 64]) -> Result<Option<Self>, CryptoError> {
        Ok(Some(Self))
    }
    fn store(&self, out: &mut [u8; 64]) -> Result<(), CryptoError> {
        out.fill(0x11);
        Ok(())
    }
    fn as_public(&self) -> &Self::PublicKey {
        &MockMlkem768Pub
    }
    fn load_public(
        _params: (),
        _public: &[u8; 1184],
    ) -> Result<Option<Self::PublicKey>, CryptoError> {
        Ok(Some(MockMlkem768Pub))
    }
    fn store_public(_public: &Self::PublicKey, out: &mut [u8; 1184]) -> Result<(), CryptoError> {
        out.fill(0x22);
        Ok(())
    }
}

impl MlkemKey<1184, 1088, MockMlkemCrypto> for MockMlkem768 {
    fn encapsulate(
        _public: &Self::PublicKey,
        _rng: &mut TestRng,
        out_ct: &mut [u8; 1088],
        out_ss: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        out_ct.fill(0xAA);
        out_ss.fill(0xBB);
        Ok(())
    }

    fn decapsulate(&self, _ct: &[u8; 1088], out_ss: &mut [u8; 32]) -> Result<(), CryptoError> {
        out_ss.fill(0xBB);
        Ok(())
    }
}

/// Mock ML-KEM-512 key whose `encapsulate` and `decapsulate` return
/// `CryptoError::Unsupported` to exercise the `TPM_RC_PARMS + H1` mapping.
struct UnsupportedMlkem512;
struct UnsupportedMlkem512Pub;

impl PrivateKey<800, 64, MockMlkemCrypto> for UnsupportedMlkem512 {
    type PublicKey = UnsupportedMlkem512Pub;

    fn generate(_rng: &mut TestRng, _params: ()) -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn generate_deterministic(_drbg: &mut TestRng, _params: ()) -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn load(_public: Self::PublicKey, _private: &[u8; 64]) -> Result<Option<Self>, CryptoError> {
        Ok(Some(Self))
    }
    fn store(&self, out: &mut [u8; 64]) -> Result<(), CryptoError> {
        out.fill(0x33);
        Ok(())
    }
    fn as_public(&self) -> &Self::PublicKey {
        &UnsupportedMlkem512Pub
    }
    fn load_public(
        _params: (),
        _public: &[u8; 800],
    ) -> Result<Option<Self::PublicKey>, CryptoError> {
        Ok(Some(UnsupportedMlkem512Pub))
    }
    fn store_public(_public: &Self::PublicKey, out: &mut [u8; 800]) -> Result<(), CryptoError> {
        out.fill(0x44);
        Ok(())
    }
}

impl MlkemKey<800, 768, MockMlkemCrypto> for UnsupportedMlkem512 {
    fn encapsulate(
        _public: &Self::PublicKey,
        _rng: &mut TestRng,
        _out_ct: &mut [u8; 768],
        _out_ss: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }

    fn decapsulate(&self, _ct: &[u8; 768], _out_ss: &mut [u8; 32]) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
}

struct MockMlkemCrypto;

impl Random for MockMlkemCrypto {
    type Rng = TestRng;
    type Drbg = TestRng;
}
impl Hash for MockMlkemCrypto {
    type Sha1 = !;
    type Sha256 = !;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Hmac for MockMlkemCrypto {
    type Sha1 = !;
    type Sha256 = !;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Cmac for MockMlkemCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Symmetric for MockMlkemCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Rsa for MockMlkemCrypto {
    type Rsa1024 = !;
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}
impl Ecc for MockMlkemCrypto {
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
impl Mldsa for MockMlkemCrypto {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}
impl Mlkem for MockMlkemCrypto {
    type Mlkem512 = UnsupportedMlkem512;
    type Mlkem768 = MockMlkem768;
    type Mlkem1024 = !;
}
impl Crypto for MockMlkemCrypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a == b
    }
}

#[derive(Default)]
struct MockMlkemPlatform;

impl Platform for MockMlkemPlatform {
    type Crypto = MockMlkemCrypto;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 8>;
    type SessionSlots = FixedSlots<Session, 8>;
    type PcrState = ();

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

fn insert_mlkem(
    engine: &mut Engine<'_, MockMlkemPlatform>,
    handle: Handle,
    parameter_set: TpmiMlkemParms,
    public: MlkemPublicKey<MockMlkemCrypto>,
    private: MlkemPrivateKey<MockMlkemCrypto>,
) {
    let obj = LoadedObject {
        handle,
        hierarchy: Handle::RH_OWNER,
        object_attributes: TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH | TpmaObject::NO_DA,
        name_alg: TpmiAlgHash::Sha256,
        name: NameBuf::Handle(handle),
        qualified_name: NameBuf::Handle(handle),
        auth_value: AuthBuf::from_slice(b"pw").unwrap(),
        auth_policy: DigestBuf::default(),
        seed_value: SeedBuf::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key: ObjectKey::Mlkem {
            parms: TpmsMlkemParms {
                symmetric: None,
                parameter_set,
            },
            public,
            private: Some(private),
        },
    };
    engine.state_mut().objects.insert(obj).unwrap();
}

#[test]
fn mlkem_parms_errors_carry_format1_positions() {
    let mut platform = MockMlkemPlatform;
    let mut state = State::<MockMlkemPlatform>::default();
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

    let h_768 = Handle(0x8000_0000);
    let pub_768 = MlkemPublicKey::load(
        TpmiMlkemParms::Mlkem768,
        tpm2::Tpm2bPublicKeyMlkem::new(&[0x22u8; 1184]).unwrap(),
    )
    .unwrap()
    .unwrap();
    let pub_768_priv = MlkemPublicKey::load(
        TpmiMlkemParms::Mlkem768,
        tpm2::Tpm2bPublicKeyMlkem::new(&[0x22u8; 1184]).unwrap(),
    )
    .unwrap()
    .unwrap();
    let priv_768 = MlkemPrivateKey::load(pub_768_priv, tpm2::Tpm2b(&[0x11u8; 64]))
        .unwrap()
        .unwrap();
    insert_mlkem(
        &mut engine,
        h_768,
        TpmiMlkemParms::Mlkem768,
        pub_768,
        priv_768,
    );

    let h_512 = Handle(0x8000_0001);
    let pub_512 = MlkemPublicKey::load(
        TpmiMlkemParms::Mlkem512,
        tpm2::Tpm2bPublicKeyMlkem::new(&[0x44u8; 800]).unwrap(),
    )
    .unwrap()
    .unwrap();
    let pub_512_priv = MlkemPublicKey::load(
        TpmiMlkemParms::Mlkem512,
        tpm2::Tpm2bPublicKeyMlkem::new(&[0x44u8; 800]).unwrap(),
    )
    .unwrap()
    .unwrap();
    let priv_512 = MlkemPrivateKey::load(pub_512_priv, tpm2::Tpm2b(&[0x33u8; 64]))
        .unwrap()
        .unwrap();
    insert_mlkem(
        &mut engine,
        h_512,
        TpmiMlkemParms::Mlkem512,
        pub_512,
        priv_512,
    );

    // 1. Valid Encapsulate + Decapsulate on ML-KEM-768 succeeds.
    let enc = run_command(
        &Encapsulate {
            key_handle: ObjectHandle {
                handle: h_768,
                digest: None,
            },
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(enc.ciphertext.as_slice().len(), 1088);
    let ct_ok = enc.ciphertext.as_slice().to_vec();

    let pw = PasswordSession::new(b"pw").unwrap();
    let dec = run_command_with_sessions(
        &Decapsulate {
            key_handle: ObjectHandle {
                handle: h_768,
                digest: None,
            },
            ciphertext: Tpm2bKemCiphertext::new(&ct_ok).unwrap(),
        },
        pw,
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(dec.shared_secret.as_slice(), &[0xBB; 32]);

    // 2. Wrong ciphertext lengths for ML-KEM-768 -> `TPM_RC_PARMS + P1`.
    for bad_len in [0usize, 1, 768, 1087, 1089, 1568] {
        let bad_ct = vec![0x5Au8; bad_len];
        let pw = PasswordSession::new(b"pw").unwrap();
        let err = run_command_with_sessions(
            &Decapsulate {
                key_handle: ObjectHandle {
                    handle: h_768,
                    digest: None,
                },
                ciphertext: Tpm2bKemCiphertext::new(&bad_ct).unwrap(),
            },
            pw,
            &mut engine,
            &mut rsp,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::PARMS.with(Position::parameter(1))),
            "ciphertext length {bad_len}"
        );
    }

    // 3. `CryptoError::Unsupported` on `TPM2_Encapsulate` -> `TPM_RC_PARMS + H1`.
    let err = run_command(
        &Encapsulate {
            key_handle: ObjectHandle {
                handle: h_512,
                digest: None,
            },
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::PARMS.with(Position::handle(1)))
    );

    // 4. `CryptoError::Unsupported` on `TPM2_Decapsulate` -> `TPM_RC_PARMS + H1`.
    let ct_512 = [0x99u8; 768];
    let pw = PasswordSession::new(b"pw").unwrap();
    let err = run_command_with_sessions(
        &Decapsulate {
            key_handle: ObjectHandle {
                handle: h_512,
                digest: None,
            },
            ciphertext: Tpm2bKemCiphertext::new(&ct_512).unwrap(),
        },
        pw,
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::PARMS.with(Position::handle(1)))
    );
}
