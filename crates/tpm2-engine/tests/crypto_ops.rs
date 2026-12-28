mod common;

use common::TestPlatform;
use tpm2::commands::{Clear, Decapsulate, Encapsulate, HMAC, Startup, Unseal};
use tpm2::crypto::backend::{Cmac, Ecc, Hash, Hmac, Mldsa, Mlkem, Random, Rsa, Symmetric};
use tpm2::crypto::{
    Crypto, CryptoError, MlkemCiphertextBuffer, MlkemPrivateKey, MlkemPubKeyBuffer, MlkemPublicKey,
    MlkemSharedSecretBuffer,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    CommandHeader, Handle, Locality, Marshal, NameBuf, ObjectHandle, ResponseHeader,
    Tpm2bKemCiphertext, Tpm2bMaxBuffer, TpmCc, TpmSu, TpmaObject, TpmiAlgHash, TpmiMlkemParms,
    TpmiStCommandTag, TpmsMlkemParms, TpmtKeyedHashScheme, Unmarshal,
};
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::{AuthBuf, KeyedHashSecret, LoadedObject, ObjectKey, SequenceType};
use tpm2_engine::platform::{EvictData, FixedSlots, Platform};
use tpm2_engine::state::{Session, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, ResponseBufferTooSmall};
use tpm2_rustcrypto::RustCrypto;

type TestClientError = ClientError<ResponseBufferTooSmall>;

#[derive(Default)]
struct CryptoPlatform;

#[derive(Default)]
struct DummyNv;

impl EvictData for DummyNv {}

impl Platform for CryptoPlatform {
    type Crypto = RustCrypto;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type EvictData = DummyNv;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 8>;
    type SessionSlots = FixedSlots<Session, 0>;
    type PcrState = ();

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
        Ok(())
    }

    fn time_ms(&self) -> u64 {
        0
    }

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
    }
}

fn startup(engine: &mut Engine<'_, CryptoPlatform>) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(
        &Startup {
            startup_type: TpmSu::Clear,
        },
        engine,
        &mut rsp,
    )
    .unwrap();
}

fn obj_handle(handle: Handle) -> ObjectHandle<'static> {
    ObjectHandle {
        handle,
        digest: None,
    }
}

fn make_keyed_hash(
    handle: Handle,
    hierarchy: Handle,
    attrs: TpmaObject,
    auth: &[u8],
    scheme: Option<TpmtKeyedHashScheme>,
    secret: Option<&[u8]>,
) -> LoadedObject<RustCrypto> {
    LoadedObject {
        handle,
        hierarchy,
        object_attributes: attrs,
        name_alg: TpmiAlgHash::Sha256,
        name: NameBuf::default(),
        qualified_name: NameBuf::default(),
        auth_value: AuthBuf::from_slice(auth).unwrap(),
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key: ObjectKey::KeyedHash {
            scheme,
            unique: Default::default(),
            secret: secret.map(|s| KeyedHashSecret::new(s).unwrap()),
        },
    }
}

fn make_mlkem(
    handle: Handle,
    hierarchy: Handle,
    attrs: TpmaObject,
    auth: &[u8],
    parameter_set: TpmiMlkemParms,
    include_private: bool,
) -> (
    LoadedObject<RustCrypto>,
    MlkemPrivateKey<RustCrypto>,
    MlkemPublicKey<RustCrypto>,
) {
    let mut rng = <RustCrypto as tpm2::crypto::backend::Random>::Rng::default();
    let priv_key = MlkemPrivateKey::<RustCrypto>::generate(&mut rng, parameter_set).unwrap();
    let mut pk_buf: MlkemPubKeyBuffer = [0u8; TpmiMlkemParms::MAX_PUB_KEY_BYTES];
    let pk_2b = priv_key.public(&mut pk_buf).unwrap();
    let pub_key = MlkemPublicKey::<RustCrypto>::load(parameter_set, pk_2b)
        .unwrap()
        .unwrap();
    let pub_key_copy = MlkemPublicKey::<RustCrypto>::load(parameter_set, pk_2b)
        .unwrap()
        .unwrap();

    let private = if include_private {
        let mut seed_buf = [0u8; 64];
        let seed_2b = priv_key.seed(&mut seed_buf).unwrap();
        let pk_for_priv = MlkemPublicKey::<RustCrypto>::load(parameter_set, pk_2b)
            .unwrap()
            .unwrap();
        Some(
            MlkemPrivateKey::<RustCrypto>::load(pk_for_priv, seed_2b)
                .unwrap()
                .unwrap(),
        )
    } else {
        None
    };

    let obj = LoadedObject {
        handle,
        hierarchy,
        object_attributes: attrs,
        name_alg: TpmiAlgHash::Sha256,
        name: NameBuf::default(),
        qualified_name: NameBuf::default(),
        auth_value: AuthBuf::from_slice(auth).unwrap(),
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key: ObjectKey::Mlkem {
            parms: TpmsMlkemParms {
                symmetric: None,
                parameter_set,
            },
            public: pub_key,
            private,
        },
    };
    (obj, priv_key, pub_key_copy)
}

fn exec_hmac(
    engine: &mut Engine<'_, CryptoPlatform>,
    handle: Handle,
    auth: &[u8],
    buffer: &[u8],
    hash_alg: Option<TpmiAlgHash>,
) -> Result<Vec<u8>, TestClientError> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let pw = PasswordSession::new(auth).unwrap();
    run_command_with_sessions(
        &HMAC {
            handle: obj_handle(handle),
            buffer: Tpm2bMaxBuffer::new(buffer).unwrap(),
            hash_alg,
        },
        pw,
        engine,
        &mut rsp,
    )
    .map(|r| r.out_hmac.as_slice().to_vec())
}

fn exec_unseal(
    engine: &mut Engine<'_, CryptoPlatform>,
    handle: Handle,
    auth: &[u8],
) -> Result<Vec<u8>, TestClientError> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let pw = PasswordSession::new(auth).unwrap();
    run_command_with_sessions(
        &Unseal {
            item_handle: obj_handle(handle),
        },
        pw,
        engine,
        &mut rsp,
    )
    .map(|r| r.out_data.as_slice().to_vec())
}

fn exec_encapsulate(
    engine: &mut Engine<'_, CryptoPlatform>,
    handle: Handle,
) -> Result<(Vec<u8>, Vec<u8>), TestClientError> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(
        &Encapsulate {
            key_handle: obj_handle(handle),
        },
        engine,
        &mut rsp,
    )
    .map(|r| {
        (
            r.shared_secret.as_slice().to_vec(),
            r.ciphertext.as_slice().to_vec(),
        )
    })
}

fn exec_decapsulate(
    engine: &mut Engine<'_, CryptoPlatform>,
    handle: Handle,
    auth: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, TestClientError> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let pw = PasswordSession::new(auth).unwrap();
    run_command_with_sessions(
        &Decapsulate {
            key_handle: obj_handle(handle),
            ciphertext: Tpm2bKemCiphertext::new(ciphertext).unwrap(),
        },
        pw,
        engine,
        &mut rsp,
    )
    .map(|r| r.shared_secret.as_slice().to_vec())
}

fn hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn hmac_rfc4231_vectors_and_scheme_rules() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine);

    // RFC 4231 Test Case 2.
    let key = b"Jefe";
    let msg = b"what do ya want for nothing?";
    let expected_sha256 = hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    let expected_sha384 = hex(
        "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
    );
    let expected_sha512 = hex(
        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
    );

    // Key with fixed HMAC-SHA256 scheme and NO_DA.
    let h_fixed = Handle(0x8000_0000);
    engine
        .state_mut()
        .objects
        .insert(make_keyed_hash(
            h_fixed,
            Handle::RH_OWNER,
            TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH | TpmaObject::NO_DA,
            b"pw",
            Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
            Some(key),
        ))
        .unwrap();

    // Command hash_alg = None inherits the key's default SHA-256.
    assert_eq!(
        exec_hmac(&mut engine, h_fixed, b"pw\x00\x00", msg, None).unwrap(),
        expected_sha256
    );
    // Matching explicit hash_alg succeeds.
    assert_eq!(
        exec_hmac(&mut engine, h_fixed, b"pw", msg, Some(TpmiAlgHash::Sha256)).unwrap(),
        expected_sha256
    );
    // Conflicting hash_alg fails with VALUE + P2.
    assert_eq!(
        exec_hmac(&mut engine, h_fixed, b"pw", msg, Some(TpmiAlgHash::Sha384)),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(2))))
    );
    // Wrong password on NO_DA key fails with BAD_AUTH + S1.
    assert_eq!(
        exec_hmac(&mut engine, h_fixed, b"wrong", msg, None),
        Err(ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1))))
    );

    // Key with explicit HMAC-SHA384 scheme and DA protection enabled (no NO_DA).
    let h_sha384 = Handle(0x8000_0001);
    engine
        .state_mut()
        .objects
        .insert(make_keyed_hash(
            h_sha384,
            Handle::RH_OWNER,
            TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            b"da-pw",
            Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha384)),
            Some(key),
        ))
        .unwrap();

    assert_eq!(
        exec_hmac(&mut engine, h_sha384, b"da-pw", msg, None).unwrap(),
        expected_sha384
    );
    assert_eq!(
        exec_hmac(
            &mut engine,
            h_sha384,
            b"da-pw",
            msg,
            Some(TpmiAlgHash::Sha384)
        )
        .unwrap(),
        expected_sha384
    );
    // Wrong password on DA-protected key returns AUTH_FAIL + S1.
    assert_eq!(
        exec_hmac(
            &mut engine,
            h_sha384,
            b"bad",
            msg,
            Some(TpmiAlgHash::Sha384)
        ),
        Err(ClientError::Tpm(
            TpmRc::AUTH_FAIL.with(Position::session(1))
        ))
    );

    // Key with explicit HMAC-SHA512 scheme.
    let h_sha512 = Handle(0x8000_0002);
    engine
        .state_mut()
        .objects
        .insert(make_keyed_hash(
            h_sha512,
            Handle::RH_OWNER,
            TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            b"pw512",
            Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha512)),
            Some(key),
        ))
        .unwrap();
    assert_eq!(
        exec_hmac(
            &mut engine,
            h_sha512,
            b"pw512",
            msg,
            Some(TpmiAlgHash::Sha512)
        )
        .unwrap(),
        expected_sha512
    );

    // #364: wildcard KEYEDHASH (`scheme == None`) and `Xor` signing keys are rejected
    // with SCHEME + H1 regardless of `cmd.hash_alg`.
    let h_wildcard = Handle(0x8000_0003);
    engine
        .state_mut()
        .objects
        .insert(make_keyed_hash(
            h_wildcard,
            Handle::RH_OWNER,
            TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            b"pw",
            None,
            Some(key),
        ))
        .unwrap();
    assert_eq!(
        exec_hmac(&mut engine, h_wildcard, b"pw", msg, None),
        Err(ClientError::Tpm(TpmRc::SCHEME.with(Position::handle(1))))
    );
    assert_eq!(
        exec_hmac(
            &mut engine,
            h_wildcard,
            b"pw",
            msg,
            Some(TpmiAlgHash::Sha256)
        ),
        Err(ClientError::Tpm(TpmRc::SCHEME.with(Position::handle(1))))
    );

    let h_xor = Handle(0x8000_0004);
    engine
        .state_mut()
        .objects
        .insert(make_keyed_hash(
            h_xor,
            Handle::RH_OWNER,
            TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            b"pw",
            Some(TpmtKeyedHashScheme::Xor(TpmiAlgHash::Sha256)),
            Some(key),
        ))
        .unwrap();
    assert_eq!(
        exec_hmac(&mut engine, h_xor, b"pw", msg, Some(TpmiAlgHash::Sha256)),
        Err(ClientError::Tpm(TpmRc::SCHEME.with(Position::handle(1))))
    );
}

#[test]
fn hmac_rejects_invalid_objects_and_handles() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine);

    let msg = b"hello";

    // Unloaded transient handle -> REFERENCE_H0; unloaded persistent handle -> HANDLE + H1;
    // non-object handle -> VALUE + H1.
    assert_eq!(
        exec_hmac(
            &mut engine,
            Handle(0x8000_0099),
            b"",
            msg,
            Some(TpmiAlgHash::Sha256),
        ),
        Err(ClientError::Tpm(TpmRc::REFERENCE_H0))
    );
    assert_eq!(
        exec_hmac(
            &mut engine,
            Handle(0x8100_0001),
            b"",
            msg,
            Some(TpmiAlgHash::Sha256),
        ),
        Err(ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1))))
    );
    assert_eq!(
        exec_hmac(
            &mut engine,
            Handle::RH_OWNER,
            b"",
            msg,
            Some(TpmiAlgHash::Sha256),
        ),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1))))
    );

    // Public-only keyed hash -> AUTH_UNAVAILABLE.
    let h_pub = Handle(0x8000_0000);
    engine
        .state_mut()
        .objects
        .insert(make_keyed_hash(
            h_pub,
            Handle::RH_OWNER,
            TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            b"",
            Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
            None,
        ))
        .unwrap();
    assert_eq!(
        exec_hmac(&mut engine, h_pub, b"", msg, None),
        Err(ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE))
    );

    // Missing USER_WITH_AUTH -> POLICY_FAIL + S1 (Part 3 §5.6 item 7.1).
    let h_no_user = Handle(0x8000_0001);
    engine
        .state_mut()
        .objects
        .insert(make_keyed_hash(
            h_no_user,
            Handle::RH_OWNER,
            TpmaObject::SIGN_ENCRYPT,
            b"",
            Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
            Some(b"secret"),
        ))
        .unwrap();
    assert_eq!(
        exec_hmac(&mut engine, h_no_user, b"", msg, None),
        Err(ClientError::Tpm(
            TpmRc::POLICY_FAIL.with(Position::session(1))
        ))
    );

    // Restricted signing key -> ATTRIBUTES + H1.
    let h_restricted = Handle(0x8000_0002);
    engine
        .state_mut()
        .objects
        .insert(make_keyed_hash(
            h_restricted,
            Handle::RH_OWNER,
            TpmaObject::RESTRICTED | TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            b"",
            Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
            Some(b"secret"),
        ))
        .unwrap();
    assert_eq!(
        exec_hmac(&mut engine, h_restricted, b"", msg, None),
        Err(ClientError::Tpm(
            TpmRc::ATTRIBUTES.with(Position::handle(1))
        ))
    );

    // #364: dual-use (`SIGN_ENCRYPT | DECRYPT`) and deprecated `X509_SIGN` -> ATTRIBUTES + H1.
    for bad_attr in [TpmaObject::DECRYPT, TpmaObject::X509_SIGN] {
        engine
            .state_mut()
            .objects
            .insert(make_keyed_hash(
                h_restricted,
                Handle::RH_OWNER,
                TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH | bad_attr,
                b"",
                Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
                Some(b"secret"),
            ))
            .unwrap();
        assert_eq!(
            exec_hmac(&mut engine, h_restricted, b"", msg, None),
            Err(ClientError::Tpm(
                TpmRc::ATTRIBUTES.with(Position::handle(1))
            ))
        );
    }

    // Keyed hash without SIGN_ENCRYPT -> KEY + H1.
    let h_no_sign = Handle(0x8000_0003);
    engine
        .state_mut()
        .objects
        .insert(make_keyed_hash(
            h_no_sign,
            Handle::RH_OWNER,
            TpmaObject::USER_WITH_AUTH,
            b"",
            None,
            Some(b"secret"),
        ))
        .unwrap();
    assert_eq!(
        exec_hmac(&mut engine, h_no_sign, b"", msg, Some(TpmiAlgHash::Sha256)),
        Err(ClientError::Tpm(TpmRc::KEY.with(Position::handle(1))))
    );

    // Replace slot 0 with sequence object -> TYPE + H1.
    let mut seq = make_keyed_hash(
        h_pub,
        Handle::RH_OWNER,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        b"",
        None,
        Some(b"secret"),
    );
    seq.sequence = Some(SequenceType::Hash);
    engine.state_mut().objects.insert(seq).unwrap();
    assert_eq!(
        exec_hmac(&mut engine, h_pub, b"", msg, Some(TpmiAlgHash::Sha256)),
        Err(ClientError::Tpm(TpmRc::TYPE.with(Position::handle(1))))
    );

    // Replace slot 1 with Sym object -> TYPE + H1.
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_no_user,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::default(),
            qualified_name: NameBuf::default(),
            auth_value: AuthBuf::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        })
        .unwrap();
    assert_eq!(
        exec_hmac(&mut engine, h_no_user, b"", msg, Some(TpmiAlgHash::Sha256)),
        Err(ClientError::Tpm(TpmRc::TYPE.with(Position::handle(1))))
    );

    // Disabled hierarchy hides transient objects (REFERENCE_H0) and persistent objects (HANDLE + H1).
    let h_persist = Handle(0x8100_0002);
    engine.state_mut().objects.clear();
    engine
        .state_mut()
        .objects
        .insert(make_keyed_hash(
            h_no_sign,
            Handle::RH_OWNER,
            TpmaObject::USER_WITH_AUTH | TpmaObject::NO_DA,
            b"good",
            None,
            Some(b"secret"),
        ))
        .unwrap();
    engine
        .state_mut()
        .objects
        .insert(make_keyed_hash(
            h_persist,
            Handle::RH_OWNER,
            TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            b"",
            Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
            Some(b"secret"),
        ))
        .unwrap();
    engine.state_mut().nv.clear.sh_enable = false;
    assert_eq!(
        exec_hmac(
            &mut engine,
            h_no_sign,
            b"good",
            msg,
            Some(TpmiAlgHash::Sha256)
        ),
        Err(ClientError::Tpm(TpmRc::REFERENCE_H0))
    );
    assert_eq!(
        exec_hmac(&mut engine, h_persist, b"", msg, None),
        Err(ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1))))
    );
    engine.state_mut().nv.clear.sh_enable = true;

    // Authorization failure takes precedence over malformed/truncated parameters.
    let mut bad_auth_body = Vec::new();
    bad_auth_body.extend_from_slice(&h_no_sign.0.to_be_bytes());
    bad_auth_body.extend_from_slice(&12u32.to_be_bytes());
    bad_auth_body.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
    bad_auth_body.extend_from_slice(&[0, 0, 0, 0, 3, b'b', b'a', b'd']);
    bad_auth_body.push(0xFF); // truncated HMAC parameter area
    let mut raw = Vec::new();
    let mut hdr_buf = [0u8; CommandHeader::MAX_SIZE];
    CommandHeader {
        tag: TpmiStCommandTag::Sessions,
        size: (CommandHeader::MAX_SIZE + bad_auth_body.len()) as u32,
        code: TpmCc::HMAC,
    }
    .marshal(&mut hdr_buf);
    raw.extend_from_slice(&hdr_buf);
    raw.extend_from_slice(&bad_auth_body);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let mut cur: &[u8] = engine.execute_command(Locality::ZERO, &raw, &mut rsp);
    let hdr = ResponseHeader::unmarshal(&mut cur).unwrap();
    assert_eq!(hdr.rc, Err(TpmRc::BAD_AUTH.with(Position::session(1))));

    // Missing session -> AUTH_MISSING; extra RS_PW session -> ATTRIBUTES + S2.
    assert_eq!(
        run_command(
            &HMAC {
                handle: obj_handle(h_no_sign),
                buffer: Tpm2bMaxBuffer::new(msg).unwrap(),
                hash_alg: Some(TpmiAlgHash::Sha256),
            },
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::AUTH_MISSING))
    );
    let pw = PasswordSession::new(b"").unwrap();
    assert_eq!(
        run_command_with_sessions(
            &HMAC {
                handle: obj_handle(h_no_sign),
                buffer: Tpm2bMaxBuffer::new(msg).unwrap(),
                hash_alg: Some(TpmiAlgHash::Sha256),
            },
            (pw, pw),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(
            TpmRc::ATTRIBUTES.with(Position::session(2))
        ))
    );
}

#[test]
fn unseal_round_trip_and_validations() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine);

    let h_sealed = Handle(0x8000_0000);
    let payload = [0xABu8; 128];
    engine
        .state_mut()
        .objects
        .insert(make_keyed_hash(
            h_sealed,
            Handle::RH_OWNER,
            TpmaObject::USER_WITH_AUTH | TpmaObject::NO_DA,
            b"seal-pw",
            None,
            Some(&payload),
        ))
        .unwrap();

    // Valid unseal returns exact 128-byte payload (trailing zeros on password ignored).
    assert_eq!(
        exec_unseal(&mut engine, h_sealed, b"seal-pw\x00").unwrap(),
        payload
    );
    // Wrong password -> BAD_AUTH + S1.
    assert_eq!(
        exec_unseal(&mut engine, h_sealed, b"wrong"),
        Err(ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1))))
    );

    // Restricted, decrypt, sign, and deprecated x509sign attributes are each
    // rejected with ATTRIBUTES + H1.
    for bad_attr in [
        TpmaObject::RESTRICTED,
        TpmaObject::DECRYPT,
        TpmaObject::SIGN_ENCRYPT,
        TpmaObject::X509_SIGN,
    ] {
        let h_bad = Handle(0x8000_0001);
        engine
            .state_mut()
            .objects
            .insert(make_keyed_hash(
                h_bad,
                Handle::RH_OWNER,
                TpmaObject::USER_WITH_AUTH | bad_attr,
                b"",
                None,
                Some(b"data"),
            ))
            .unwrap();
        assert_eq!(
            exec_unseal(&mut engine, h_bad, b""),
            Err(ClientError::Tpm(
                TpmRc::ATTRIBUTES.with(Position::handle(1))
            ))
        );
    }

    // #364: Sealed Data must have `scheme == None`; non-null schemes are rejected
    // with ATTRIBUTES + H1.
    for bad_scheme in [
        TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256),
        TpmtKeyedHashScheme::Xor(TpmiAlgHash::Sha256),
    ] {
        let h_bad = Handle(0x8000_0001);
        engine
            .state_mut()
            .objects
            .insert(make_keyed_hash(
                h_bad,
                Handle::RH_OWNER,
                TpmaObject::USER_WITH_AUTH,
                b"",
                Some(bad_scheme),
                Some(b"data"),
            ))
            .unwrap();
        assert_eq!(
            exec_unseal(&mut engine, h_bad, b""),
            Err(ClientError::Tpm(
                TpmRc::ATTRIBUTES.with(Position::handle(1))
            ))
        );
    }

    // Public-only keyed-hash -> AUTH_UNAVAILABLE.
    let h_pub = Handle(0x8000_0002);
    engine
        .state_mut()
        .objects
        .insert(make_keyed_hash(
            h_pub,
            Handle::RH_OWNER,
            TpmaObject::USER_WITH_AUTH,
            b"",
            None,
            None,
        ))
        .unwrap();
    assert_eq!(
        exec_unseal(&mut engine, h_pub, b""),
        Err(ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE))
    );

    // Non-keyed-hash object -> TYPE + H1.
    let h_sym = Handle(0x8000_0003);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_sym,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::default(),
            qualified_name: NameBuf::default(),
            auth_value: AuthBuf::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        })
        .unwrap();
    assert_eq!(
        exec_unseal(&mut engine, h_sym, b""),
        Err(ClientError::Tpm(TpmRc::TYPE.with(Position::handle(1))))
    );

    // Missing session -> AUTH_MISSING.
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    assert_eq!(
        run_command(
            &Unseal {
                item_handle: obj_handle(h_sealed),
            },
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::AUTH_MISSING))
    );
}

#[test]
fn encapsulate_and_decapsulate_all_mlkem_parameter_sets() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine);

    for (idx, param_set) in [
        TpmiMlkemParms::Mlkem512,
        TpmiMlkemParms::Mlkem768,
        TpmiMlkemParms::Mlkem1024,
    ]
    .into_iter()
    .enumerate()
    {
        let h_pair = Handle(0x8000_0000 + idx as u32);
        let (obj, priv_key, pub_key) = make_mlkem(
            h_pair,
            Handle::RH_OWNER,
            TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH | TpmaObject::NO_DA,
            b"kem-pw",
            param_set,
            true,
        );
        engine.state_mut().objects.insert(obj).unwrap();

        // 1. TPM2_Encapsulate -> TPM2_Decapsulate round-trip.
        let (ss1, ct1) = exec_encapsulate(&mut engine, h_pair).unwrap();
        assert_eq!(ss1.len(), TpmiMlkemParms::SHARED_SECRET_BYTES);
        assert_eq!(ct1.len(), param_set.ct_bytes());
        assert_eq!(
            exec_decapsulate(&mut engine, h_pair, b"kem-pw", &ct1).unwrap(),
            ss1,
            "TPM encapsulate/decapsulate mismatch for {param_set:?}"
        );

        // 2. Fresh randomness on each encapsulation.
        let (ss2, ct2) = exec_encapsulate(&mut engine, h_pair).unwrap();
        assert_ne!(ss1, ss2);
        assert_ne!(ct1, ct2);
        assert_eq!(
            exec_decapsulate(&mut engine, h_pair, b"kem-pw", &ct2).unwrap(),
            ss2
        );

        // 3. Direct client encapsulation -> TPM2_Decapsulate.
        let mut rng = <RustCrypto as tpm2::crypto::backend::Random>::Rng::default();
        let mut ct_buf: MlkemCiphertextBuffer = [0u8; TpmiMlkemParms::MAX_CT_BYTES];
        let mut ss_buf: MlkemSharedSecretBuffer = [0u8; TpmiMlkemParms::SHARED_SECRET_BYTES];
        let (client_ct, client_ss) = pub_key
            .encapsulate(&mut rng, &mut ct_buf, &mut ss_buf)
            .unwrap();
        assert_eq!(
            exec_decapsulate(&mut engine, h_pair, b"kem-pw", client_ct.as_slice()).unwrap(),
            client_ss.as_slice()
        );

        // 4. Implicit rejection on tampered ciphertext is deterministic and matches backend.
        let mut tampered = ct1.clone();
        tampered[10] ^= 0x01;
        let rej1 = exec_decapsulate(&mut engine, h_pair, b"kem-pw", &tampered).unwrap();
        let rej2 = exec_decapsulate(&mut engine, h_pair, b"kem-pw", &tampered).unwrap();
        assert_ne!(rej1, ss1);
        assert_eq!(rej1, rej2);
        let mut direct_ss: MlkemSharedSecretBuffer = [0u8; TpmiMlkemParms::SHARED_SECRET_BYTES];
        let direct_rej = priv_key
            .decapsulate(Tpm2bKemCiphertext::new(&tampered).unwrap(), &mut direct_ss)
            .unwrap()
            .unwrap();
        assert_eq!(rej1, direct_rej.as_slice());
    }

    // Public-only ML-KEM key with NO attributes still allows TPM2_Encapsulate
    // (spec: TPM2_Encapsulate ignores objectAttributes) and client decapsulation agrees.
    let h_pub_only = Handle(0x8000_0003);
    let (pub_obj, priv_key, _) = make_mlkem(
        h_pub_only,
        Handle::RH_NULL,
        TpmaObject::empty(),
        b"",
        TpmiMlkemParms::Mlkem768,
        false,
    );
    engine.state_mut().objects.insert(pub_obj).unwrap();

    let (ss, ct) = exec_encapsulate(&mut engine, h_pub_only).unwrap();
    let mut direct_ss: MlkemSharedSecretBuffer = [0u8; TpmiMlkemParms::SHARED_SECRET_BYTES];
    let recovered = priv_key
        .decapsulate(Tpm2bKemCiphertext::new(&ct).unwrap(), &mut direct_ss)
        .unwrap()
        .unwrap();
    assert_eq!(ss, recovered.as_slice());

    // Public-only key cannot be decapsulated -> AUTH_UNAVAILABLE.
    assert_eq!(
        exec_decapsulate(&mut engine, h_pub_only, b"", &ct),
        Err(ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE))
    );
}

#[test]
fn encapsulate_and_decapsulate_error_cases() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine);

    let h_kem = Handle(0x8000_0000);
    let (kem_obj, _, _) = make_mlkem(
        h_kem,
        Handle::RH_OWNER,
        TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH | TpmaObject::NO_DA,
        b"pw",
        TpmiMlkemParms::Mlkem768,
        true,
    );
    engine.state_mut().objects.insert(kem_obj).unwrap();

    // Wrong ciphertext lengths for ML-KEM-768 (1088 bytes) -> bare TPM_RC_PARMS.
    for size in [0usize, 1, 768, 1087, 1089, 1568] {
        let bad_ct = vec![0x5Au8; size];
        assert_eq!(
            exec_decapsulate(&mut engine, h_kem, b"pw", &bad_ct),
            Err(ClientError::Tpm(TpmRc::PARMS.to_rc())),
            "ciphertext length {size}"
        );
    }

    // Wrong password -> BAD_AUTH + S1.
    let (_, ct) = exec_encapsulate(&mut engine, h_kem).unwrap();
    assert_eq!(
        exec_decapsulate(&mut engine, h_kem, b"bad", &ct),
        Err(ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1))))
    );

    // Passing a password session to Encapsulate (0-auth command) -> ATTRIBUTES + S1.
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let pw = PasswordSession::new(b"").unwrap();
    assert_eq!(
        run_command_with_sessions(
            &Encapsulate {
                key_handle: obj_handle(h_kem),
            },
            pw,
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(
            TpmRc::ATTRIBUTES.with(Position::session(1))
        ))
    );

    // Restricted ML-KEM key -> ATTRIBUTES + H1 on Decapsulate, still works on Encapsulate.
    let h_restricted = Handle(0x8000_0001);
    let (restricted_obj, _, _) = make_mlkem(
        h_restricted,
        Handle::RH_OWNER,
        TpmaObject::RESTRICTED | TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH,
        b"",
        TpmiMlkemParms::Mlkem512,
        true,
    );
    engine.state_mut().objects.insert(restricted_obj).unwrap();
    let (_, ct_512) = exec_encapsulate(&mut engine, h_restricted).unwrap();
    assert_eq!(
        exec_decapsulate(&mut engine, h_restricted, b"", &ct_512),
        Err(ClientError::Tpm(
            TpmRc::ATTRIBUTES.with(Position::handle(1))
        ))
    );

    // ML-KEM key without DECRYPT -> ATTRIBUTES + H1 on Decapsulate.
    let h_no_dec = Handle(0x8000_0002);
    let (no_dec_obj, _, _) = make_mlkem(
        h_no_dec,
        Handle::RH_OWNER,
        TpmaObject::USER_WITH_AUTH,
        b"",
        TpmiMlkemParms::Mlkem512,
        true,
    );
    engine.state_mut().objects.insert(no_dec_obj).unwrap();
    assert_eq!(
        exec_decapsulate(&mut engine, h_no_dec, b"", &ct_512),
        Err(ClientError::Tpm(
            TpmRc::ATTRIBUTES.with(Position::handle(1))
        ))
    );

    // #364: dual-use (`DECRYPT | SIGN_ENCRYPT`) and `X509_SIGN` -> ATTRIBUTES + H1
    // on Decapsulate (Encapsulate ignores objectAttributes per Part 3 §14.10).
    for bad_attr in [TpmaObject::SIGN_ENCRYPT, TpmaObject::X509_SIGN] {
        let (bad_obj, _, _) = make_mlkem(
            h_no_dec,
            Handle::RH_OWNER,
            TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH | bad_attr,
            b"",
            TpmiMlkemParms::Mlkem512,
            true,
        );
        engine.state_mut().objects.insert(bad_obj).unwrap();
        let (_, ct_bad) = exec_encapsulate(&mut engine, h_no_dec).unwrap();
        assert_eq!(
            exec_decapsulate(&mut engine, h_no_dec, b"", &ct_bad),
            Err(ClientError::Tpm(
                TpmRc::ATTRIBUTES.with(Position::handle(1))
            ))
        );
    }

    // Non-KEM object (KeyedHash) -> KEY + H1 on both Encapsulate and Decapsulate.
    let h_kh = Handle(0x8000_0003);
    engine
        .state_mut()
        .objects
        .insert(make_keyed_hash(
            h_kh,
            Handle::RH_OWNER,
            TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH,
            b"",
            None,
            Some(b"secret"),
        ))
        .unwrap();
    assert_eq!(
        exec_encapsulate(&mut engine, h_kh),
        Err(ClientError::Tpm(TpmRc::KEY.with(Position::handle(1))))
    );
    assert_eq!(
        exec_decapsulate(&mut engine, h_kh, b"", &ct_512),
        Err(ClientError::Tpm(TpmRc::KEY.with(Position::handle(1))))
    );

    // Unloaded transient handle -> REFERENCE_H0; unloaded persistent -> HANDLE + H1;
    // non-object handle -> VALUE + H1.
    assert_eq!(
        exec_encapsulate(&mut engine, Handle(0x8000_0099)),
        Err(ClientError::Tpm(TpmRc::REFERENCE_H0))
    );
    assert_eq!(
        exec_encapsulate(&mut engine, Handle(0x8100_0099)),
        Err(ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1))))
    );
    assert_eq!(
        exec_encapsulate(&mut engine, Handle::RH_OWNER),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1))))
    );
}

#[test]
fn hmac_validates_cmd_hash_alg_before_object_checks() {
    let mut platform = TestPlatform::default();
    let mut state = State::<TestPlatform>::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    common::startup(&mut engine, TpmSu::Clear).unwrap();

    // 1. Non-KEYEDHASH object (Sym) — would fail with TYPE + H1 if hash wasn't checked first.
    let h_sym = Handle(0x8000_0000);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_sym,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::default(),
            qualified_name: NameBuf::default(),
            auth_value: AuthBuf::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: Some(tpm2_engine::object::SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        })
        .unwrap();

    // 2. Sealed Data (no SIGN_ENCRYPT) — would fail with KEY + H1 if hash wasn't checked first.
    let h_sealed = Handle(0x8000_0001);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_sealed,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::default(),
            qualified_name: NameBuf::default(),
            auth_value: AuthBuf::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::KeyedHash {
                scheme: None,
                unique: Default::default(),
                secret: Some(KeyedHashSecret::new(b"secret").unwrap()),
            },
        })
        .unwrap();

    // 3. HMAC-SHA384 key — passing unsupported SHA-256 would fail with VALUE + P2 if
    //    `cmd.hash_alg` wasn't checked for backend support before scheme comparison.
    let h_hmac = Handle(0x8000_0002);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_hmac,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::default(),
            qualified_name: NameBuf::default(),
            auth_value: AuthBuf::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::KeyedHash {
                scheme: Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha384)),
                unique: Default::default(),
                secret: Some(KeyedHashSecret::new(b"secret").unwrap()),
            },
        })
        .unwrap();

    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    for handle in [h_sym, h_sealed, h_hmac] {
        let pw = PasswordSession::new(b"").unwrap();
        assert_eq!(
            run_command_with_sessions(
                &HMAC {
                    handle: obj_handle(handle),
                    buffer: Tpm2bMaxBuffer::new(b"msg").unwrap(),
                    hash_alg: Some(TpmiAlgHash::Sha256),
                },
                pw,
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::HASH.with(Position::parameter(2)))
        );
    }

    // With `cmd.hash_alg == None`, an unsupported key scheme hash blames H1.
    let pw = PasswordSession::new(b"").unwrap();
    assert_eq!(
        run_command_with_sessions(
            &HMAC {
                handle: obj_handle(h_hmac),
                buffer: Tpm2bMaxBuffer::new(b"msg").unwrap(),
                hash_alg: None,
            },
            pw,
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HASH.with(Position::handle(1)))
    );
}

#[test]
fn clear_flushes_owner_and_endorsement_objects_only() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine);

    let cases = [
        (
            Handle(0x8000_0000),
            Handle::RH_OWNER,
            b"owner-data".as_slice(),
        ),
        (
            Handle(0x8000_0001),
            Handle::RH_ENDORSEMENT,
            b"endorse-data".as_slice(),
        ),
        (
            Handle(0x8000_0002),
            Handle::RH_PLATFORM,
            b"platform-data".as_slice(),
        ),
        (
            Handle(0x8000_0003),
            Handle::RH_NULL,
            b"null-data".as_slice(),
        ),
    ];
    for (handle, hierarchy, secret) in cases {
        engine
            .state_mut()
            .objects
            .insert(make_keyed_hash(
                handle,
                hierarchy,
                TpmaObject::USER_WITH_AUTH,
                b"",
                None,
                Some(secret),
            ))
            .unwrap();
    }

    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let pw = PasswordSession::new(b"").unwrap();
    run_command_with_sessions(
        &Clear {
            auth_handle: Handle::RH_LOCKOUT,
        },
        pw,
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    // Owner and endorsement transient objects were flushed -> REFERENCE_H0.
    assert_eq!(
        exec_unseal(&mut engine, Handle(0x8000_0000), b""),
        Err(ClientError::Tpm(TpmRc::REFERENCE_H0))
    );
    assert_eq!(
        exec_unseal(&mut engine, Handle(0x8000_0001), b""),
        Err(ClientError::Tpm(TpmRc::REFERENCE_H0))
    );
    // Platform and null objects survive TPM2_Clear.
    assert_eq!(
        exec_unseal(&mut engine, Handle(0x8000_0002), b"").unwrap(),
        b"platform-data"
    );
    assert_eq!(
        exec_unseal(&mut engine, Handle(0x8000_0003), b"").unwrap(),
        b"null-data"
    );
}

#[test]
fn hmac_rejects_hash_without_hmac_backend_with_hash_p2() {
    struct HashOnlyCrypto;

    impl Random for HashOnlyCrypto {
        type Rng = common::TestRng;
        type Drbg = common::TestRng;
    }
    impl Hash for HashOnlyCrypto {
        type Sha1 = !;
        type Sha256 = <RustCrypto as Hash>::Sha256;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Hmac for HashOnlyCrypto {
        type Sha1 = !;
        type Sha256 = !;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Cmac for HashOnlyCrypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Symmetric for HashOnlyCrypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Rsa for HashOnlyCrypto {
        type Rsa1024 = !;
        type Rsa2048 = !;
        type Rsa3072 = !;
        type Rsa4096 = !;
    }
    impl Ecc for HashOnlyCrypto {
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
    impl Mldsa for HashOnlyCrypto {
        type Mldsa44 = !;
        type Mldsa65 = !;
        type Mldsa87 = !;
    }
    impl Mlkem for HashOnlyCrypto {
        type Mlkem512 = !;
        type Mlkem768 = !;
        type Mlkem1024 = !;
    }
    impl Crypto for HashOnlyCrypto {
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            a == b
        }
    }

    #[derive(Default)]
    struct HashOnlyPlatform;
    impl Platform for HashOnlyPlatform {
        type Crypto = HashOnlyCrypto;
        type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
        type EvictData = DummyNv;
        type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 2>;
        type SessionSlots = FixedSlots<Session, 0>;
        type PcrState = ();

        fn reseed(&mut self, _rng: &mut common::TestRng) -> Result<(), CryptoError> {
            Ok(())
        }
        fn time_ms(&self) -> u64 {
            0
        }

        fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
            Ok(())
        }
    }

    let mut platform = HashOnlyPlatform;
    let mut state = State::<HashOnlyPlatform>::default();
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

    // Key uses HMAC-SHA384; passing `hash_alg = Some(Sha256)` on a backend with
    // Hash::Sha256 but Hmac::Sha256 = ! must return HASH + P2 before scheme comparison.
    let h = Handle(0x8000_0000);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::default(),
            qualified_name: NameBuf::default(),
            auth_value: AuthBuf::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::KeyedHash {
                scheme: Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha384)),
                unique: Default::default(),
                secret: Some(KeyedHashSecret::new(b"secret").unwrap()),
            },
        })
        .unwrap();

    let pw = PasswordSession::new(b"").unwrap();
    assert_eq!(
        run_command_with_sessions(
            &HMAC {
                handle: obj_handle(h),
                buffer: Tpm2bMaxBuffer::new(b"msg").unwrap(),
                hash_alg: Some(TpmiAlgHash::Sha256),
            },
            pw,
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HASH.with(Position::parameter(2)))
    );
}
