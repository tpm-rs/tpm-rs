mod common;

use tpm2::commands::{
    ActivateCredential, Certify, CertifyCreation, GetSessionAuditDigest, MakeCredential, Quote,
    Shutdown, Startup,
};
use tpm2::crypto::{
    CryptoError, EccCoordBuffer, EccPrivateKey, EccPublicKey, MAX_ECC_COORD_BYTES, MldsaPrivateKey,
    MldsaPubKeyBuffer, MldsaPublicKey, MlkemPrivateKey, MlkemPubKeyBuffer, MlkemPublicKey,
    backend::Random, hash, hmac, kdfa,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    AlgSym, Handle, Marshal, Name, ObjectHandle, Tpm2bData, Tpm2bDigest, Tpm2bEncryptedSecret,
    Tpm2bIdObject, TpmEccCurve, TpmGenerated, TpmSu, TpmaObject, TpmiAlgCipherMode, TpmiAlgHash,
    TpmiAlgSymMode, TpmiMldsaParms, TpmiMlkemParms, TpmlPcrSelection, TpmsAttest, TpmsEccParms,
    TpmsMlkemParms, TpmsPcrSelect, TpmsPcrSelection, TpmtEccScheme, TpmtKeyedHashScheme,
    TpmtSigScheme, TpmtSignature, TpmtSymDefObject, TpmtTkCreation, TpmuAttest,
};
use tpm2_client::{ClientError, run_command};
use tpm2_engine::object::{LoadedObject, MAX_KEYED_HASH_SECRET, NameBuf, ObjectKey};
use tpm2_engine::platform::{EvictData, IndexData, Platform};
use tpm2_engine::state::{AuditSession, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};
use tpm2_rustcrypto::RustCrypto;

#[derive(Default)]
struct DummyIndexData;
impl IndexData for DummyIndexData {}

#[derive(Default)]
struct DummyEvictData;
impl EvictData for DummyEvictData {}

struct CryptoPlatform {
    firmware_version: u64,
}

impl Default for CryptoPlatform {
    fn default() -> Self {
        Self {
            firmware_version: 0x0001_0002_0003_0004,
        }
    }
}

impl Platform for CryptoPlatform {
    type Crypto = RustCrypto;
    type IndexData = DummyIndexData;
    type EvictData = DummyEvictData;

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
        Ok(())
    }

    fn firmware_version(&self) -> u64 {
        self.firmware_version
    }
}

fn start_engine<'a>(
    platform: &'a mut CryptoPlatform,
    state: &'a mut State<CryptoPlatform>,
) -> Engine<'a, CryptoPlatform> {
    let mut engine = Engine::init(platform, state);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(
        &Startup {
            startup_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    engine
}

fn sha256_name(tag: &[u8]) -> NameBuf {
    let mut digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let ha = hash::<RustCrypto>(TpmiAlgHash::Sha256, &[tag], &mut digest).unwrap();
    NameBuf::from_name(Name::Digest(ha))
}

fn make_obj_handle(handle: Handle) -> ObjectHandle<'static> {
    ObjectHandle {
        handle,
        digest: None,
    }
}

fn make_hmac_signer(
    handle: Handle,
    hierarchy: Handle,
    secret_bytes: &[u8],
) -> LoadedObject<RustCrypto> {
    let mut secret = [0u8; MAX_KEYED_HASH_SECRET];
    secret[..secret_bytes.len()].copy_from_slice(secret_bytes);
    LoadedObject {
        handle,
        hierarchy,
        object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        name_alg: Some(TpmiAlgHash::Sha256),
        name: sha256_name(b"hmac-signer-name"),
        qualified_name: sha256_name(b"hmac-signer-qname"),
        is_sequence: false,
        key: ObjectKey::KeyedHash {
            scheme: Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
            secret,
            secret_len: secret_bytes.len(),
        },
    }
}

fn make_ecc_signer(
    handle: Handle,
    hierarchy: Handle,
) -> (LoadedObject<RustCrypto>, EccPublicKey<RustCrypto>) {
    let mut rng = <RustCrypto as Random>::Rng::default();
    let scheme = Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256));
    let priv_key =
        EccPrivateKey::<RustCrypto>::generate(&mut rng, TpmEccCurve::NistP256, scheme).unwrap();
    let mut x_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let mut y_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let point = priv_key.point(&mut x_buf, &mut y_buf).unwrap();

    let pub_key = EccPublicKey::<RustCrypto>::load(TpmEccCurve::NistP256, scheme, point)
        .unwrap()
        .unwrap();
    let verify_key = EccPublicKey::<RustCrypto>::load(TpmEccCurve::NistP256, scheme, point)
        .unwrap()
        .unwrap();

    let obj = LoadedObject {
        handle,
        hierarchy,
        object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::RESTRICTED,
        name_alg: Some(TpmiAlgHash::Sha256),
        name: sha256_name(b"ecc-signer-name"),
        qualified_name: sha256_name(b"ecc-signer-qname"),
        is_sequence: false,
        key: ObjectKey::Ecc {
            parms: TpmsEccParms {
                symmetric: None,
                scheme,
                curve_id: TpmEccCurve::NistP256,
                kdf: None,
            },
            public: pub_key,
            private: Some(priv_key),
        },
    };
    (obj, verify_key)
}

fn make_mldsa_signer(
    handle: Handle,
    hierarchy: Handle,
) -> (LoadedObject<RustCrypto>, MldsaPublicKey<RustCrypto>) {
    let mut rng = <RustCrypto as Random>::Rng::default();
    let priv_key =
        MldsaPrivateKey::<RustCrypto>::generate(&mut rng, TpmiMldsaParms::Mldsa44).unwrap();
    let mut pk_buf: MldsaPubKeyBuffer = [0u8; TpmiMldsaParms::MAX_PUB_KEY_BYTES];
    let pk = priv_key.public(&mut pk_buf).unwrap();

    let pub_key = MldsaPublicKey::<RustCrypto>::load(TpmiMldsaParms::Mldsa44, pk)
        .unwrap()
        .unwrap();
    let verify_key = MldsaPublicKey::<RustCrypto>::load(TpmiMldsaParms::Mldsa44, pk)
        .unwrap()
        .unwrap();

    let obj = LoadedObject {
        handle,
        hierarchy,
        object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::RESTRICTED,
        name_alg: Some(TpmiAlgHash::Sha256),
        name: sha256_name(b"mldsa-signer-name"),
        qualified_name: sha256_name(b"mldsa-signer-qname"),
        is_sequence: false,
        key: ObjectKey::Mldsa {
            parms: TpmiMldsaParms::Mldsa44,
            public: pub_key,
            private: Some(priv_key),
        },
    };
    (obj, verify_key)
}

fn make_mlkem_protector(handle: Handle) -> LoadedObject<RustCrypto> {
    let mut rng = <RustCrypto as Random>::Rng::default();
    let priv_key =
        MlkemPrivateKey::<RustCrypto>::generate(&mut rng, TpmiMlkemParms::Mlkem512).unwrap();
    let mut pk_buf: MlkemPubKeyBuffer = [0u8; TpmiMlkemParms::MAX_PUB_KEY_BYTES];
    let pk = priv_key.public(&mut pk_buf).unwrap();
    let pub_key = MlkemPublicKey::<RustCrypto>::load(TpmiMlkemParms::Mlkem512, pk)
        .unwrap()
        .unwrap();

    LoadedObject {
        handle,
        hierarchy: Handle::RH_ENDORSEMENT,
        object_attributes: TpmaObject::DECRYPT | TpmaObject::RESTRICTED,
        name_alg: Some(TpmiAlgHash::Sha256),
        name: sha256_name(b"mlkem-ek-name"),
        qualified_name: sha256_name(b"mlkem-ek-qname"),
        is_sequence: false,
        key: ObjectKey::Mlkem {
            parms: TpmsMlkemParms {
                symmetric: Some(TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                }),
                parameter_set: TpmiMlkemParms::Mlkem512,
            },
            public: pub_key,
            private: Some(priv_key),
        },
    }
}

fn make_ecc_protector(handle: Handle) -> LoadedObject<RustCrypto> {
    let mut rng = <RustCrypto as Random>::Rng::default();
    let priv_key =
        EccPrivateKey::<RustCrypto>::generate(&mut rng, TpmEccCurve::NistP256, None).unwrap();
    let mut x_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let mut y_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let point = priv_key.point(&mut x_buf, &mut y_buf).unwrap();
    let pub_key = EccPublicKey::<RustCrypto>::load(TpmEccCurve::NistP256, None, point)
        .unwrap()
        .unwrap();

    LoadedObject {
        handle,
        hierarchy: Handle::RH_ENDORSEMENT,
        object_attributes: TpmaObject::DECRYPT | TpmaObject::RESTRICTED,
        name_alg: Some(TpmiAlgHash::Sha256),
        name: sha256_name(b"ecc-ek-name"),
        qualified_name: sha256_name(b"ecc-ek-qname"),
        is_sequence: false,
        key: ObjectKey::Ecc {
            parms: TpmsEccParms {
                symmetric: Some(TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                }),
                scheme: None,
                curve_id: TpmEccCurve::NistP256,
                kdf: None,
            },
            public: pub_key,
            private: Some(priv_key),
        },
    }
}

#[test]
fn make_and_activate_credential_mlkem_and_ecc() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);

    let mlkem_ek = Handle(0x8000_0001);
    let ecc_ek = Handle(0x8000_0002);
    let target = Handle(0x8000_0003);
    let other_target = Handle(0x8000_0004);

    let target_name = sha256_name(b"target-ak");
    let other_name = sha256_name(b"other-ak");

    engine
        .state_mut()
        .objects
        .insert(make_mlkem_protector(mlkem_ek))
        .unwrap();
    engine
        .state_mut()
        .objects
        .insert(make_ecc_protector(ecc_ek))
        .unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: target,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT,
            name_alg: Some(TpmiAlgHash::Sha256),
            name: target_name,
            qualified_name: sha256_name(b"target-ak-qname"),
            is_sequence: false,
            key: ObjectKey::Sym,
        })
        .unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: other_target,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT,
            name_alg: Some(TpmiAlgHash::Sha256),
            name: other_name,
            qualified_name: sha256_name(b"other-ak-qname"),
            is_sequence: false,
            key: ObjectKey::Sym,
        })
        .unwrap();

    let secret_cred = b"secret-credential-value";

    // Test both ML-KEM-512 and ECC NIST P-256 protectors end-to-end.
    for ek_handle in [mlkem_ek, ecc_ek] {
        let mut make_rsp_buf = [0u8; MAX_RESPONSE_SIZE];
        let make_rsp = run_command(
            &MakeCredential {
                handle: make_obj_handle(ek_handle),
                credential: Tpm2bDigest::new(secret_cred).unwrap(),
                object_name: target_name.as_name(),
            },
            &mut engine,
            &mut make_rsp_buf,
        )
        .unwrap();

        let blob_bytes = make_rsp.credential_blob.as_slice().to_vec();
        let secret_bytes = make_rsp.secret.as_slice().to_vec();

        // Successful activation recovers exact credential.
        let mut act_rsp_buf = [0u8; MAX_RESPONSE_SIZE];
        let act_rsp = run_command(
            &ActivateCredential {
                activate_handle: make_obj_handle(target),
                key_handle: make_obj_handle(ek_handle),
                credential_blob: Tpm2bIdObject::new(&blob_bytes).unwrap(),
                secret: Tpm2bEncryptedSecret::new(&secret_bytes).unwrap(),
            },
            &mut engine,
            &mut act_rsp_buf,
        )
        .unwrap();
        assert_eq!(act_rsp.cert_info.as_slice(), secret_cred);

        // Wrong activate_handle fails with INTEGRITY on parameter 1.
        let mut err_buf = [0u8; MAX_RESPONSE_SIZE];
        let err = run_command(
            &ActivateCredential {
                activate_handle: make_obj_handle(other_target),
                key_handle: make_obj_handle(ek_handle),
                credential_blob: Tpm2bIdObject::new(&blob_bytes).unwrap(),
                secret: Tpm2bEncryptedSecret::new(&secret_bytes).unwrap(),
            },
            &mut engine,
            &mut err_buf,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::INTEGRITY.with(Position::parameter(1)))
        );

        // Tampered credential_blob fails with INTEGRITY on parameter 1.
        let mut tampered_blob = blob_bytes.clone();
        let last = tampered_blob.len() - 1;
        tampered_blob[last] ^= 0x01;
        let err = run_command(
            &ActivateCredential {
                activate_handle: make_obj_handle(target),
                key_handle: make_obj_handle(ek_handle),
                credential_blob: Tpm2bIdObject::new(&tampered_blob).unwrap(),
                secret: Tpm2bEncryptedSecret::new(&secret_bytes).unwrap(),
            },
            &mut engine,
            &mut err_buf,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::INTEGRITY.with(Position::parameter(1)))
        );
    }

    // Oversized credential (> SHA-256 digest size) rejected with SIZE + param 1.
    let mut err_buf = [0u8; MAX_RESPONSE_SIZE];
    let oversized = [0x42u8; 33];
    let err = run_command(
        &MakeCredential {
            handle: make_obj_handle(mlkem_ek),
            credential: Tpm2bDigest::new(&oversized).unwrap(),
            object_name: target_name.as_name(),
        },
        &mut engine,
        &mut err_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(1)))
    );

    // Non-restricted/non-decrypt key rejected with TYPE + handle 1 (MakeCredential).
    let err = run_command(
        &MakeCredential {
            handle: make_obj_handle(target),
            credential: Tpm2bDigest::new(secret_cred).unwrap(),
            object_name: target_name.as_name(),
        },
        &mut engine,
        &mut err_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::TYPE.with(Position::handle(1))));
}

#[test]
fn certify_signatures_obfuscation_and_orderly_clear() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    state.nv.persistent.sh_proof = [0xAB; 32];
    state.nv.orderly.clock = 123_456;
    state.nv.orderly.clock_safe = true;
    let mut engine = start_engine(&mut platform, &mut state);

    let hmac_handle = Handle(0x8000_0001);
    let ecc_handle = Handle(0x8000_0002);
    let mldsa_handle = Handle(0x8000_0003);
    let cert_obj_handle = Handle(0x8000_0004);

    let hmac_secret = b"attestation-hmac-key";
    let (ecc_obj, ecc_pub) = make_ecc_signer(ecc_handle, Handle::RH_ENDORSEMENT);
    let (mldsa_obj, mldsa_pub) = make_mldsa_signer(mldsa_handle, Handle::RH_PLATFORM);
    let cert_name = sha256_name(b"certified-obj-name");
    let cert_qname = sha256_name(b"certified-obj-qname");

    engine
        .state_mut()
        .objects
        .insert(make_hmac_signer(hmac_handle, Handle::RH_OWNER, hmac_secret))
        .unwrap();
    engine.state_mut().objects.insert(ecc_obj).unwrap();
    engine.state_mut().objects.insert(mldsa_obj).unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: cert_obj_handle,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT,
            name_alg: Some(TpmiAlgHash::Sha256),
            name: cert_name,
            qualified_name: cert_qname,
            is_sequence: false,
            key: ObjectKey::Sym,
        })
        .unwrap();

    // 1. Certify with ECDSA P-256 (Endorsement hierarchy -> no obfuscation).
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    run_command(
        &Shutdown {
            shutdown_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert_eq!(
        engine.state().nv.persistent.orderly_state,
        Some(TpmSu::Clear)
    );

    let qual = b"nonce-1234";
    let rsp = run_command(
        &Certify {
            object_handle: make_obj_handle(cert_obj_handle),
            sign_handle: Some(make_obj_handle(ecc_handle)),
            qualifying_data: Tpm2bData::new(qual).unwrap(),
            in_scheme: None,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    // Signed attestation clears orderly_state.
    assert_eq!(engine.state().nv.persistent.orderly_state, None);

    let attest = rsp.certify_info.0;
    assert_eq!(attest.magic, TpmGenerated);
    assert_eq!(attest.extra_data.as_slice(), qual);
    assert_eq!(attest.firmware_version, engine.platform().firmware_version);
    assert_eq!(attest.clock_info.clock, 123_456);
    assert_eq!(attest.clock_info.reset_count, 1);
    assert!(attest.clock_info.safe);
    match attest.attested {
        TpmuAttest::Certify(info) => {
            assert_eq!(info.name, cert_name.as_name());
            assert_eq!(info.qualified_name, cert_qname.as_name());
        }
        other => panic!("unexpected attested variant: {other:?}"),
    }

    // Verify ECDSA signature over marshaled TpmsAttest.
    let mut attest_wire = [0u8; TpmsAttest::MAX_SIZE];
    let attest_len = attest.marshal(&mut attest_wire);
    let mut digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let ha = hash::<RustCrypto>(
        TpmiAlgHash::Sha256,
        &[&attest_wire[..attest_len]],
        &mut digest,
    )
    .unwrap();
    assert!(ecc_pub.verify(ha.digest(), rsp.signature.unwrap()).unwrap());

    // 2. Certify with ML-DSA-44 (Platform hierarchy -> no obfuscation).
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp = run_command(
        &Certify {
            object_handle: make_obj_handle(cert_obj_handle),
            sign_handle: Some(make_obj_handle(mldsa_handle)),
            qualifying_data: Tpm2bData::new(qual).unwrap(),
            in_scheme: Some(TpmtSigScheme::Mldsa),
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let attest = rsp.certify_info.0;
    let attest_len = attest.marshal(&mut attest_wire);
    assert!(
        mldsa_pub
            .verify_message(&[], &[&attest_wire[..attest_len]], rsp.signature.unwrap())
            .unwrap()
    );

    // 3. Certify with HMAC signer in Owner hierarchy -> firmware_version/counts obfuscated.
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp = run_command(
        &Certify {
            object_handle: make_obj_handle(cert_obj_handle),
            sign_handle: Some(make_obj_handle(hmac_handle)),
            qualifying_data: Tpm2bData::new(qual).unwrap(),
            in_scheme: None,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let attest = rsp.certify_info.0;
    let mut signer_name_buf = [0u8; Name::MAX_BYTES];
    let signer_name = attest.qualified_signer.to_bytes(&mut signer_name_buf);
    let mut obf = [0u8; 16];
    kdfa::<RustCrypto>(
        TpmiAlgHash::Sha256,
        &[0xAB; 32],
        c"OBFUSCATE",
        (signer_name, &[]),
        &mut obf,
    )
    .unwrap();
    let obf0 = u64::from_le_bytes(obf[..8].try_into().unwrap());
    let obf1 = u64::from_le_bytes(obf[8..].try_into().unwrap());
    assert_eq!(
        attest.firmware_version,
        engine.platform().firmware_version.wrapping_add(obf0)
    );
    assert_eq!(
        attest.clock_info.reset_count,
        1u32.wrapping_add((obf1 >> 32) as u32)
    );
    // Verify HMAC signature.
    let attest_len = attest.marshal(&mut attest_wire);
    let ha = hash::<RustCrypto>(
        TpmiAlgHash::Sha256,
        &[&attest_wire[..attest_len]],
        &mut digest,
    )
    .unwrap();
    let mut mac_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let expected_mac = hmac::<RustCrypto>(
        TpmiAlgHash::Sha256,
        hmac_secret,
        &[ha.digest()],
        &mut mac_buf,
    )
    .unwrap();
    assert_eq!(rsp.signature, Some(TpmtSignature::Hmac(expected_mac)));

    // 4. Certify with TPM_RH_NULL (unsigned) does not clear orderly_state.
    run_command(
        &Shutdown {
            shutdown_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let rsp = run_command(
        &Certify {
            object_handle: make_obj_handle(cert_obj_handle),
            sign_handle: None,
            qualifying_data: Tpm2bData::new(qual).unwrap(),
            in_scheme: None,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert!(rsp.signature.is_none());
    assert_eq!(
        rsp.certify_info.0.qualified_signer,
        Name::Handle(Handle::RH_NULL)
    );
    assert_eq!(
        engine.state().nv.persistent.orderly_state,
        Some(TpmSu::Clear)
    );

    // 5. Non-signing key rejected with KEY + handle 2; conflicting scheme rejected with SCHEME + param 2.
    let err = run_command(
        &Certify {
            object_handle: make_obj_handle(cert_obj_handle),
            sign_handle: Some(make_obj_handle(cert_obj_handle)),
            qualifying_data: Tpm2bData::new(qual).unwrap(),
            in_scheme: None,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::KEY.with(Position::handle(2))));

    let err = run_command(
        &Certify {
            object_handle: make_obj_handle(cert_obj_handle),
            sign_handle: Some(make_obj_handle(ecc_handle)),
            qualifying_data: Tpm2bData::new(qual).unwrap(),
            in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha384)),
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::SCHEME.with(Position::parameter(2)))
    );
}

#[test]
fn certify_creation_valid_and_invalid_tickets() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    state.nv.persistent.eh_proof = [0x33; 32];
    let mut engine = start_engine(&mut platform, &mut state);

    let signer_handle = Handle(0x8000_0001);
    let obj_handle = Handle(0x8000_0002);
    let (ecc_obj, ecc_pub) = make_ecc_signer(signer_handle, Handle::RH_ENDORSEMENT);
    let obj_name = sha256_name(b"created-obj");

    engine.state_mut().objects.insert(ecc_obj).unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: obj_handle,
            hierarchy: Handle::RH_ENDORSEMENT,
            object_attributes: TpmaObject::DECRYPT,
            name_alg: Some(TpmiAlgHash::Sha256),
            name: obj_name,
            qualified_name: sha256_name(b"created-obj-qname"),
            is_sequence: false,
            key: ObjectKey::Sym,
        })
        .unwrap();

    let creation_hash = [0x77u8; 32];
    let mut ticket_mac = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let mac = hmac::<RustCrypto>(
        TpmiAlgHash::Sha256,
        &[0x33; 32],
        &[
            &0x8021u16.to_be_bytes(),
            obj_name.as_bytes(),
            &creation_hash,
        ],
        &mut ticket_mac,
    )
    .unwrap();
    let ticket = TpmtTkCreation::Creation(
        Handle::RH_ENDORSEMENT,
        Tpm2bDigest::new(mac.digest()).unwrap(),
    );

    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp = run_command(
        &CertifyCreation {
            sign_handle: Some(make_obj_handle(signer_handle)),
            object_handle: make_obj_handle(obj_handle),
            qualifying_data: Tpm2bData::new(b"qual").unwrap(),
            creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
            in_scheme: None,
            creation_ticket: ticket,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    let attest = rsp.certify_info.0;
    match attest.attested {
        TpmuAttest::Creation(info) => {
            assert_eq!(info.object_name, obj_name.as_name());
            assert_eq!(info.creation_hash.as_slice(), &creation_hash);
        }
        other => panic!("unexpected attested variant: {other:?}"),
    }
    let mut attest_wire = [0u8; TpmsAttest::MAX_SIZE];
    let attest_len = attest.marshal(&mut attest_wire);
    let mut digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let ha = hash::<RustCrypto>(
        TpmiAlgHash::Sha256,
        &[&attest_wire[..attest_len]],
        &mut digest,
    )
    .unwrap();
    assert!(ecc_pub.verify(ha.digest(), rsp.signature.unwrap()).unwrap());

    // Tampered ticket digest fails with TICKET + parameter 4.
    let mut bad_digest = mac.digest().to_vec();
    bad_digest[0] ^= 0xFF;
    let bad_ticket = TpmtTkCreation::Creation(
        Handle::RH_ENDORSEMENT,
        Tpm2bDigest::new(&bad_digest).unwrap(),
    );
    let err = run_command(
        &CertifyCreation {
            sign_handle: Some(make_obj_handle(signer_handle)),
            object_handle: make_obj_handle(obj_handle),
            qualifying_data: Tpm2bData::new(b"qual").unwrap(),
            creation_hash: Tpm2bDigest::new(&creation_hash).unwrap(),
            in_scheme: None,
            creation_ticket: bad_ticket,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(4)))
    );
}

#[test]
fn get_session_audit_digest_exclusive_non_exclusive_and_errors() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);

    let signer_handle = Handle(0x8000_0001);
    let non_signer_handle = Handle(0x8000_0002);
    let audit_sess = Handle(0x0200_0001);
    let non_audit_sess = Handle(0x0200_0002);

    let (ecc_obj, ecc_pub) = make_ecc_signer(signer_handle, Handle::RH_ENDORSEMENT);
    engine.state_mut().objects.insert(ecc_obj).unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: non_signer_handle,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT,
            name_alg: Some(TpmiAlgHash::Sha256),
            name: sha256_name(b"non-signer"),
            qualified_name: sha256_name(b"non-signer-q"),
            is_sequence: false,
            key: ObjectKey::Sym,
        })
        .unwrap();

    let mut digest_arr = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    digest_arr[..32].copy_from_slice(&[0x5Au8; 32]);
    engine
        .state_mut()
        .audit_sessions
        .insert(AuditSession {
            handle: audit_sess,
            audit_digest: Some((digest_arr, 32)),
        })
        .unwrap();
    engine
        .state_mut()
        .audit_sessions
        .insert(AuditSession {
            handle: non_audit_sess,
            audit_digest: None,
        })
        .unwrap();
    engine.state_mut().audit_sessions.exclusive_audit_session = Some(audit_sess);

    // 1. Exclusive audit session.
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp = run_command(
        &GetSessionAuditDigest {
            privacy_admin_handle: Handle::RH_ENDORSEMENT,
            sign_handle: Some(make_obj_handle(signer_handle)),
            session_handle: audit_sess,
            qualifying_data: Tpm2bData::new(b"audit-q").unwrap(),
            in_scheme: None,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let attest = rsp.audit_info.0;
    match attest.attested {
        TpmuAttest::SessionAudit(info) => {
            assert!(info.exclusive_session);
            assert_eq!(info.session_digest.as_slice(), &[0x5Au8; 32]);
        }
        other => panic!("unexpected attested variant: {other:?}"),
    }
    let mut attest_wire = [0u8; TpmsAttest::MAX_SIZE];
    let attest_len = attest.marshal(&mut attest_wire);
    let mut digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let ha = hash::<RustCrypto>(
        TpmiAlgHash::Sha256,
        &[&attest_wire[..attest_len]],
        &mut digest,
    )
    .unwrap();
    assert!(ecc_pub.verify(ha.digest(), rsp.signature.unwrap()).unwrap());

    // 2. Non-exclusive audit session.
    engine.state_mut().audit_sessions.exclusive_audit_session = None;
    let rsp = run_command(
        &GetSessionAuditDigest {
            privacy_admin_handle: Handle::RH_ENDORSEMENT,
            sign_handle: None,
            session_handle: audit_sess,
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    match rsp.audit_info.0.attested {
        TpmuAttest::SessionAudit(info) => assert!(!info.exclusive_session),
        other => panic!("unexpected attested variant: {other:?}"),
    }

    // 3. Wrong privacy_admin_handle -> VALUE + handle 1.
    let err = run_command(
        &GetSessionAuditDigest {
            privacy_admin_handle: Handle::RH_OWNER,
            sign_handle: None,
            session_handle: audit_sess,
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1)))
    );

    // 4. Non-HMAC session handle -> VALUE + handle 3.
    let err = run_command(
        &GetSessionAuditDigest {
            privacy_admin_handle: Handle::RH_ENDORSEMENT,
            sign_handle: None,
            session_handle: Handle(0x0300_0001),
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::VALUE.with(Position::handle(3)))
    );

    // 5. Non-audit HMAC session -> TYPE + handle 3.
    let err = run_command(
        &GetSessionAuditDigest {
            privacy_admin_handle: Handle::RH_ENDORSEMENT,
            sign_handle: None,
            session_handle: non_audit_sess,
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::TYPE.with(Position::handle(3))));

    // 6. Signer check runs before non-audit session check -> KEY + handle 2.
    let err = run_command(
        &GetSessionAuditDigest {
            privacy_admin_handle: Handle::RH_ENDORSEMENT,
            sign_handle: Some(make_obj_handle(non_signer_handle)),
            session_handle: non_audit_sess,
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::KEY.with(Position::handle(2))));
}

#[test]
fn quote_pcr_filtering_digest_and_pqc_signing() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);

    let ecc_handle = Handle(0x8000_0001);
    let mldsa_handle = Handle(0x8000_0002);
    let (ecc_obj, ecc_pub) = make_ecc_signer(ecc_handle, Handle::RH_ENDORSEMENT);
    let (mldsa_obj, mldsa_pub) = make_mldsa_signer(mldsa_handle, Handle::RH_ENDORSEMENT);
    engine.state_mut().objects.insert(ecc_obj).unwrap();
    engine.state_mut().objects.insert(mldsa_obj).unwrap();

    // Populate SHA-256 PCRs 0 and 7.
    engine.state_mut().pcrs.sha256[0] = [0x11; 32];
    engine.state_mut().pcrs.sha256[7] = [0x22; 32];

    // Request SHA-1 (unallocated -> filtered to 0) + SHA-256 PCRs 0 and 7.
    let pcr_select = TpmlPcrSelection::new(&[
        TpmsPcrSelection {
            hash: TpmiAlgHash::Sha1,
            selection: TpmsPcrSelect::new(&[0x03, 0x00, 0x00]).unwrap(),
        },
        TpmsPcrSelection {
            hash: TpmiAlgHash::Sha256,
            selection: TpmsPcrSelect::new(&[0x81, 0x00, 0x00]).unwrap(),
        },
    ])
    .unwrap();

    let mut expected_pcr_digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let expected_ha = hash::<RustCrypto>(
        TpmiAlgHash::Sha256,
        &[&[0x11; 32], &[0x22; 32]],
        &mut expected_pcr_digest,
    )
    .unwrap();

    // 1. Quote with ECDSA P-256.
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp = run_command(
        &Quote {
            sign_handle: Some(make_obj_handle(ecc_handle)),
            qualifying_data: Tpm2bData::new(b"quote-nonce").unwrap(),
            in_scheme: None,
            pcr_select,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let attest = rsp.quoted.0;
    match attest.attested {
        TpmuAttest::Quote(info) => {
            assert_eq!(info.pcr_select.as_slice().len(), 2);
            // Unallocated SHA-1 bank was filtered to all zeros.
            assert_eq!(info.pcr_select.as_slice()[0].selection.pcrs(), &[0, 0, 0]);
            // Allocated SHA-256 bank kept PCRs 0 and 7 (bit 0 and bit 7 = 0x81).
            assert_eq!(
                info.pcr_select.as_slice()[1].selection.pcrs(),
                &[0x81, 0, 0]
            );
            assert_eq!(info.pcr_digest.as_slice(), expected_ha.digest());
        }
        other => panic!("unexpected attested variant: {other:?}"),
    }
    let mut attest_wire = [0u8; TpmsAttest::MAX_SIZE];
    let attest_len = attest.marshal(&mut attest_wire);
    let mut digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let ha = hash::<RustCrypto>(
        TpmiAlgHash::Sha256,
        &[&attest_wire[..attest_len]],
        &mut digest,
    )
    .unwrap();
    assert!(ecc_pub.verify(ha.digest(), rsp.signature.unwrap()).unwrap());

    // 2. Quote with pure ML-DSA-44 (uses signer's nameAlg = SHA-256 for PCR digest).
    let rsp = run_command(
        &Quote {
            sign_handle: Some(make_obj_handle(mldsa_handle)),
            qualifying_data: Tpm2bData::new(b"pqc-quote").unwrap(),
            in_scheme: None,
            pcr_select,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let attest = rsp.quoted.0;
    match attest.attested {
        TpmuAttest::Quote(info) => {
            assert_eq!(info.pcr_digest.as_slice(), expected_ha.digest());
        }
        other => panic!("unexpected attested variant: {other:?}"),
    }
    let attest_len = attest.marshal(&mut attest_wire);
    assert!(
        mldsa_pub
            .verify_message(&[], &[&attest_wire[..attest_len]], rsp.signature.unwrap())
            .unwrap()
    );

    // 3. Quote with TPM_RH_NULL and a hashed inScheme succeeds with NULL signature
    //    (Part 3 §18.4 v185).
    let rsp = run_command(
        &Quote {
            sign_handle: None,
            qualifying_data: Tpm2bData::new(b"unsigned-quote").unwrap(),
            in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256)),
            pcr_select,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    assert!(rsp.signature.is_none());
    assert_eq!(rsp.quoted.0.qualified_signer, Name::Handle(Handle::RH_NULL));
    match rsp.quoted.0.attested {
        TpmuAttest::Quote(info) => {
            assert_eq!(info.pcr_digest.as_slice(), expected_ha.digest());
        }
        other => panic!("unexpected attested variant: {other:?}"),
    }

    // 4. Quote with TPM_RH_NULL and no hash in inScheme -> SCHEME + parameter 2.
    for scheme in [None, Some(TpmtSigScheme::Eddsa)] {
        let err = run_command(
            &Quote {
                sign_handle: None,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: scheme,
                pcr_select,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::SCHEME.with(Position::parameter(2)))
        );
    }
}

#[test]
fn certify_hash_eddsa_and_unsupported_scheme_does_not_enter_failure_mode() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let mut engine = start_engine(&mut platform, &mut state);

    let eddsa_handle = Handle(0x8000_0001);
    let sm2_handle = Handle(0x8000_0002);
    let target_handle = Handle(0x8000_0003);

    // 1. Ed25519ph (HashEddsa) signer.
    let mut rng = <RustCrypto as Random>::Rng::default();
    let scheme = Some(TpmtEccScheme::HashEddsa);
    let priv_key =
        EccPrivateKey::<RustCrypto>::generate(&mut rng, TpmEccCurve::Curve25519, scheme).unwrap();
    let mut x_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let mut y_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let point = priv_key.point(&mut x_buf, &mut y_buf).unwrap();
    let pub_key = EccPublicKey::<RustCrypto>::load(TpmEccCurve::Curve25519, scheme, point)
        .unwrap()
        .unwrap();
    let verify_key = EccPublicKey::<RustCrypto>::load(TpmEccCurve::Curve25519, scheme, point)
        .unwrap()
        .unwrap();

    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: eddsa_handle,
            hierarchy: Handle::RH_ENDORSEMENT,
            object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::RESTRICTED,
            name_alg: Some(TpmiAlgHash::Sha256),
            name: sha256_name(b"ed25519ph-signer"),
            qualified_name: sha256_name(b"ed25519ph-signer-q"),
            is_sequence: false,
            key: ObjectKey::Ecc {
                parms: TpmsEccParms {
                    symmetric: None,
                    scheme,
                    curve_id: TpmEccCurve::Curve25519,
                    kdf: None,
                },
                public: pub_key,
                private: Some(priv_key),
            },
        })
        .unwrap();

    // 2. ECC P-256 key configured with SM2 scheme (unsupported by RustCrypto).
    let sm2_scheme = Some(TpmtEccScheme::Sm2(TpmiAlgHash::Sha256));
    let sm2_priv =
        EccPrivateKey::<RustCrypto>::generate(&mut rng, TpmEccCurve::NistP256, sm2_scheme).unwrap();
    let sm2_point = sm2_priv.point(&mut x_buf, &mut y_buf).unwrap();
    let sm2_pub = EccPublicKey::<RustCrypto>::load(TpmEccCurve::NistP256, sm2_scheme, sm2_point)
        .unwrap()
        .unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: sm2_handle,
            hierarchy: Handle::RH_ENDORSEMENT,
            object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::RESTRICTED,
            name_alg: Some(TpmiAlgHash::Sha256),
            name: sha256_name(b"sm2-signer"),
            qualified_name: sha256_name(b"sm2-signer-q"),
            is_sequence: false,
            key: ObjectKey::Ecc {
                parms: TpmsEccParms {
                    symmetric: None,
                    scheme: sm2_scheme,
                    curve_id: TpmEccCurve::NistP256,
                    kdf: None,
                },
                public: sm2_pub,
                private: Some(sm2_priv),
            },
        })
        .unwrap();

    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: target_handle,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT,
            name_alg: Some(TpmiAlgHash::Sha256),
            name: sha256_name(b"target"),
            qualified_name: sha256_name(b"target-q"),
            is_sequence: false,
            key: ObjectKey::Sym,
        })
        .unwrap();

    // Certify with HashEddsa succeeds and verifies with SHA-512 prehash.
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp = run_command(
        &Certify {
            object_handle: make_obj_handle(target_handle),
            sign_handle: Some(make_obj_handle(eddsa_handle)),
            qualifying_data: Tpm2bData::new(b"eddsa-nonce").unwrap(),
            in_scheme: Some(TpmtSigScheme::HashEddsa),
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();
    let mut attest_wire = [0u8; TpmsAttest::MAX_SIZE];
    let attest_len = rsp.certify_info.0.marshal(&mut attest_wire);
    let mut digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let ha = hash::<RustCrypto>(
        TpmiAlgHash::Sha512,
        &[&attest_wire[..attest_len]],
        &mut digest,
    )
    .unwrap();
    assert!(
        verify_key
            .verify(ha.digest(), rsp.signature.unwrap())
            .unwrap()
    );

    // Unsupported SM2 signing returns non-fatal TPM_RC_SCHEME and does NOT enter failure mode.
    let err = run_command(
        &Certify {
            object_handle: make_obj_handle(target_handle),
            sign_handle: Some(make_obj_handle(sm2_handle)),
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::SCHEME.to_rc()));
    assert!(engine.state().failure.is_none());
}

#[test]
fn attest_and_quote_reject_unsupported_hashes_with_position() {
    let mut platform = common::TestPlatform::default();
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    run_command(
        &Startup {
            startup_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap();

    // Load a dummy target object so Certify reaches scheme validation.
    let target_handle = Handle(0x8000_0001);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: target_handle,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT,
            name_alg: Some(TpmiAlgHash::Sha256),
            name: sha256_name(b"target"),
            qualified_name: sha256_name(b"target-q"),
            is_sequence: false,
            key: ObjectKey::Sym,
        })
        .unwrap();

    // Unsupported hash in `in_scheme` (P2) is rejected with HASH + P2 even when
    // `sign_handle` is `TPM_RH_NULL`.
    let err = run_command(
        &Certify {
            object_handle: make_obj_handle(target_handle),
            sign_handle: None,
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256)),
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HASH.with(Position::parameter(2)))
    );

    // Unsupported hash in `Quote::pcr_select` (P3) is rejected with HASH + P3.
    let pcr_select = TpmlPcrSelection::new(&[TpmsPcrSelection {
        hash: TpmiAlgHash::Sha256,
        selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
    }])
    .unwrap();
    let err = run_command(
        &Quote {
            sign_handle: None,
            qualifying_data: Tpm2bData::new(b"").unwrap(),
            in_scheme: None,
            pcr_select,
        },
        &mut engine,
        &mut rsp_buf,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HASH.with(Position::parameter(3)))
    );
}
