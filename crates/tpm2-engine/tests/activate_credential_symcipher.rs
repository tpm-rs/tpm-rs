//! Regression test verifying that `TPM2_ActivateCredential` accepts an
//! unrestricted dual-use (`SIGN_ENCRYPT | DECRYPT`) `TPM_ALG_SYMCIPHER` object
//! as `activateHandle` (consistent with `validate_scheme_checks` and #364),
//! while still rejecting dual-use non-`SYMCIPHER` objects and restricted
//! dual-use `SYMCIPHER` objects.

mod common;

use common::TestRng;
use tpm2::commands::{ActivateCredential, Startup};
use tpm2::crypto::backend::{
    Cmac, Ecc, Hash, Hmac, Mldsa, Mlkem, MlkemKey, PrivateKey, Random, Rsa, Symmetric,
    SymmetricState,
};
use tpm2::crypto::{Block, Crypto, CryptoError, Direction, MlkemPrivateKey, MlkemPublicKey};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    AlgSym, Handle, Name, NameBuf, ObjectHandle, Tpm2bEncryptedSecret, Tpm2bIdObject,
    Tpm2bPublicKeyMlkem, TpmSu, TpmaObject, TpmiAlgCipherMode, TpmiAlgHash, TpmiAlgSymMode,
    TpmiMlkemParms, TpmtSymDefObject,
};
use tpm2_client::{ClientError, run_command};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::{
    AuthBuf, DigestBuf, KeyedHashSecret, LoadedObject, ObjectKey, SeedBuf, SymKeySecret,
};
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{Session, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};

/// Minimal mock ML-KEM-768 key so `ActivateCredential` passes `activateHandle`
/// attribute validation and reaches `crypt_secret_decrypt` (which fails with
/// `TPM_RC_VALUE + P2` on our wrong-length secret) rather than failing early
/// with `TPM_RC_ATTRIBUTES + H1`.
struct MockMlkemKey;
struct MockMlkemPub;

impl PrivateKey<1184, 64, ActivateTestCrypto> for MockMlkemKey {
    type PublicKey = MockMlkemPub;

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
        out.fill(0);
        Ok(())
    }

    fn as_public(&self) -> &Self::PublicKey {
        &MockMlkemPub
    }

    fn load_public(
        _params: (),
        _public: &[u8; 1184],
    ) -> Result<Option<Self::PublicKey>, CryptoError> {
        Ok(Some(MockMlkemPub))
    }

    fn store_public(_public: &Self::PublicKey, out: &mut [u8; 1184]) -> Result<(), CryptoError> {
        out.fill(0);
        Ok(())
    }
}

impl MlkemKey<1184, 1088, ActivateTestCrypto> for MockMlkemKey {
    fn encapsulate(
        _pk: &Self::PublicKey,
        _rng: &mut TestRng,
        ct: &mut [u8; 1088],
        ss: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        ct.fill(0);
        ss.fill(0);
        Ok(())
    }

    fn decapsulate(&self, _ct: &[u8; 1088], ss: &mut [u8; 32]) -> Result<(), CryptoError> {
        ss.fill(0);
        Ok(())
    }
}

struct StubAes128;

impl SymmetricState<16> for StubAes128 {
    fn init(_key: &[u8; 16]) -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn ctr(&self, _iv: &mut Block, _data: &mut [u8]) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn ofb(&self, _iv: &mut Block, _data: &mut [u8]) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn cbc(
        &self,
        _dir: Direction,
        _iv: &mut Block,
        _data: &mut [Block],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn cfb(&self, _dir: Direction, _iv: &mut Block, _data: &mut [u8]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn ecb(&self, _dir: Direction, _data: &mut [Block]) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
}

struct ActivateTestCrypto;

impl Random for ActivateTestCrypto {
    type Rng = TestRng;
    type Drbg = TestRng;
}
impl Hash for ActivateTestCrypto {
    type Sha1 = !;
    type Sha256 = !;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Hmac for ActivateTestCrypto {
    type Sha1 = !;
    type Sha256 = !;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Cmac for ActivateTestCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Symmetric for ActivateTestCrypto {
    type Aes128 = StubAes128;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Rsa for ActivateTestCrypto {
    type Rsa1024 = !;
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}
impl Ecc for ActivateTestCrypto {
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
impl Mldsa for ActivateTestCrypto {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}
impl Mlkem for ActivateTestCrypto {
    type Mlkem512 = !;
    type Mlkem768 = MockMlkemKey;
    type Mlkem1024 = !;
}
impl Crypto for ActivateTestCrypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a == b
    }
}

#[derive(Default)]
struct ActivatePlatform;

impl Platform for ActivatePlatform {
    type Crypto = ActivateTestCrypto;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
    type SessionSlots = FixedSlots<Session, 4>;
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

fn obj_handle(handle: Handle) -> ObjectHandle<'static> {
    ObjectHandle::from_name(handle, Name::Empty).unwrap()
}

#[test]
fn activate_credential_allows_unrestricted_dual_use_symcipher_and_rejects_disallowed_dual_use() {
    let mut platform = ActivatePlatform;
    let mut state = State::<ActivatePlatform>::default();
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

    // Restricted asymmetric decryption protector key (ML-KEM-768 + AES-128-CFB).
    let h_protector = Handle(0x8000_0000);
    let pk = MlkemPublicKey::<ActivateTestCrypto>::load(
        TpmiMlkemParms::Mlkem768,
        Tpm2bPublicKeyMlkem::new(&[0u8; 1184]).unwrap(),
    )
    .unwrap()
    .unwrap();
    let sk = MlkemPrivateKey::<ActivateTestCrypto>::generate(
        &mut TestRng::default(),
        TpmiMlkemParms::Mlkem768,
    )
    .unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_protector,
            hierarchy: Handle::RH_OWNER,
            name_alg: TpmiAlgHash::Sha256,
            object_attributes: TpmaObject::RESTRICTED
                | TpmaObject::DECRYPT
                | TpmaObject::USER_WITH_AUTH,
            auth_policy: DigestBuf::default(),
            auth_value: AuthBuf::default(),
            seed_value: SeedBuf::default(),
            name: NameBuf::Handle(h_protector),
            qualified_name: NameBuf::Handle(h_protector),
            is_external: false,
            st_clear: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Mlkem {
                parms: tpm2::TpmsMlkemParms {
                    symmetric: Some(TpmtSymDefObject {
                        alg: AlgSym::Aes128,
                        mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                    }),
                    parameter_set: TpmiMlkemParms::Mlkem768,
                },
                public: pk,
                private: Some(sk),
            },
        })
        .unwrap();

    // 1. Unrestricted dual-use (`SIGN_ENCRYPT | DECRYPT`) `SYMCIPHER` object:
    //    valid per #364 & `validate_scheme_checks`, so `ActivateCredential`
    //    must NOT reject it with `ATTRIBUTES + H1` (it proceeds to secret
    //    decryption, which our mock rejects as `VALUE + P2`).
    let h_sym_ok = Handle(0x8000_0001);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_sym_ok,
            hierarchy: Handle::RH_OWNER,
            name_alg: TpmiAlgHash::Sha256,
            object_attributes: TpmaObject::SIGN_ENCRYPT
                | TpmaObject::DECRYPT
                | TpmaObject::USER_WITH_AUTH,
            auth_policy: DigestBuf::default(),
            auth_value: AuthBuf::default(),
            seed_value: SeedBuf::default(),
            name: NameBuf::Handle(h_sym_ok),
            qualified_name: NameBuf::Handle(h_sym_ok),
            is_external: false,
            st_clear: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                },
                unique: DigestBuf::from_slice(&[0u8; 32]).unwrap(),
                key: Some(SymKeySecret::new(&[1u8; 16]).unwrap()),
            },
        })
        .unwrap();

    let err = run_command(
        &ActivateCredential {
            activate_handle: obj_handle(h_sym_ok),
            key_handle: obj_handle(h_protector),
            credential_blob: Tpm2bIdObject::default(),
            secret: Tpm2bEncryptedSecret::new(&[0u8; 4]).unwrap(),
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_ne!(
        err,
        ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::handle(1)))
    );

    // 2. Restricted dual-use `SYMCIPHER` object MUST still be rejected with `ATTRIBUTES + H1`.
    let h_sym_restricted = Handle(0x8000_0002);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_sym_restricted,
            hierarchy: Handle::RH_OWNER,
            name_alg: TpmiAlgHash::Sha256,
            object_attributes: TpmaObject::RESTRICTED
                | TpmaObject::SIGN_ENCRYPT
                | TpmaObject::DECRYPT
                | TpmaObject::USER_WITH_AUTH,
            auth_policy: DigestBuf::default(),
            auth_value: AuthBuf::default(),
            seed_value: SeedBuf::default(),
            name: NameBuf::Handle(h_sym_restricted),
            qualified_name: NameBuf::Handle(h_sym_restricted),
            is_external: false,
            st_clear: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                },
                unique: DigestBuf::from_slice(&[0u8; 32]).unwrap(),
                key: Some(SymKeySecret::new(&[2u8; 16]).unwrap()),
            },
        })
        .unwrap();
    let err = run_command(
        &ActivateCredential {
            activate_handle: obj_handle(h_sym_restricted),
            key_handle: obj_handle(h_protector),
            credential_blob: Tpm2bIdObject::default(),
            secret: Tpm2bEncryptedSecret::new(&[0u8; 4]).unwrap(),
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::handle(1)))
    );

    // 3. Dual-use non-`SYMCIPHER` (`KeyedHash`) object MUST still be rejected with `ATTRIBUTES + H1`.
    let h_kh_dual = Handle(0x8000_0003);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_kh_dual,
            hierarchy: Handle::RH_OWNER,
            name_alg: TpmiAlgHash::Sha256,
            object_attributes: TpmaObject::SIGN_ENCRYPT
                | TpmaObject::DECRYPT
                | TpmaObject::USER_WITH_AUTH,
            auth_policy: DigestBuf::default(),
            auth_value: AuthBuf::default(),
            seed_value: SeedBuf::default(),
            name: NameBuf::Handle(h_kh_dual),
            qualified_name: NameBuf::Handle(h_kh_dual),
            is_external: false,
            st_clear: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::KeyedHash {
                scheme: None,
                unique: DigestBuf::from_slice(&[0u8; 32]).unwrap(),
                secret: Some(KeyedHashSecret::new(b"secret").unwrap()),
            },
        })
        .unwrap();
    let err = run_command(
        &ActivateCredential {
            activate_handle: obj_handle(h_kh_dual),
            key_handle: obj_handle(h_protector),
            credential_blob: Tpm2bIdObject::default(),
            secret: Tpm2bEncryptedSecret::new(&[0u8; 4]).unwrap(),
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::handle(1)))
    );
}
