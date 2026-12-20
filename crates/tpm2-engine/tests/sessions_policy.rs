use core::cell::Cell;

use tpm2::commands::{HierarchyChangeAuth, StartAuthSession, Startup};
use tpm2::crypto::backend::Random;
use tpm2::crypto::{
    CryptoError, EccCoordBuffer, EccPrivateKey, EccPublicKey, MlkemPrivateKey, MlkemPubKeyBuffer,
    MlkemPublicKey, kdfa, kdfe,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    AlgSym, EntityHandle, Handle, Marshal, Name, NameBuf, ObjectHandle, Tpm2bAuth,
    Tpm2bEncryptedSecret, Tpm2bNonce, TpmEccCurve, TpmHt, TpmSe, TpmSu, TpmaObject,
    TpmiAlgCipherMode, TpmiAlgHash, TpmiAlgSymMode, TpmiMlkemParms, TpmsEccParms, TpmsEccPoint,
    TpmsMlkemParms, TpmtEccScheme, TpmtHaBuf, TpmtSymDef, TpmtSymDefObject,
};
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::{AuthBuf, KeyedHashSecret, LoadedObject, ObjectKey};
use tpm2_engine::pcr::PcClientSha256Pcrs;
use tpm2_engine::platform::{EvictData, FixedSlots, Platform};
use tpm2_engine::state::{PersistentData, Session, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, ResponseBufferTooSmall};
use tpm2_rustcrypto::RustCrypto;

type TestClientError = ClientError<ResponseBufferTooSmall>;

#[derive(Default)]
struct DummyEvict;
impl EvictData for DummyEvict {}

#[derive(Default)]
struct PolicyPlatform {
    now_ms: Cell<u64>,
}

impl Platform for PolicyPlatform {
    type Crypto = RustCrypto;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type EvictData = DummyEvict;
    type PcrState = PcClientSha256Pcrs;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 16>;
    type SessionSlots = FixedSlots<Session, 4>;

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
        Ok(())
    }

    fn time_ms(&self) -> u64 {
        self.now_ms.get()
    }
}

fn new_provisioned_state() -> State<PolicyPlatform> {
    let mut state = State::<PolicyPlatform>::default();
    let mut rng = <RustCrypto as Random>::Rng::default();
    state.nv.persistent = PersistentData::provision(&mut rng).unwrap();
    state
}

fn startup(engine: &mut Engine<'_, PolicyPlatform>, su: TpmSu) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Startup { startup_type: su }, engine, &mut rsp).unwrap();
}

fn obj_handle(handle: Handle) -> ObjectHandle<'static> {
    ObjectHandle {
        handle,
        digest: None,
    }
}

fn make_name(tag_byte: u8, alg: TpmiAlgHash) -> NameBuf {
    let mut digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    digest[..alg.digest_size()].fill(tag_byte);
    NameBuf::Digest(TpmtHaBuf::new(alg, &digest[..alg.digest_size()]).unwrap())
}

#[allow(clippy::too_many_arguments)]
fn start_session(
    engine: &mut Engine<'_, PolicyPlatform>,
    tpm_key: Option<Handle>,
    bind: Handle,
    nonce_caller: &[u8],
    encrypted_salt: &[u8],
    session_type: TpmSe,
    symmetric: Option<TpmtSymDef>,
    auth_hash: TpmiAlgHash,
) -> Result<(Handle, Vec<u8>), TestClientError> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let cmd = StartAuthSession {
        tpm_key: tpm_key.map(obj_handle),
        bind: EntityHandle::Handle(bind),
        nonce_caller: Tpm2bNonce::new(nonce_caller).unwrap(),
        encrypted_salt: Tpm2bEncryptedSecret::new(encrypted_salt).unwrap(),
        session_type,
        symmetric,
        auth_hash,
    };
    let out = run_command(&cmd, engine, &mut rsp)?;
    Ok((out.session_handle, out.nonce_tpm.as_slice().to_vec()))
}

fn make_ecdsa_key(
    handle: Handle,
    hierarchy: Handle,
    curve_id: TpmEccCurve,
    scheme: Option<TpmtEccScheme>,
    attrs: TpmaObject,
    include_private: bool,
    auth: &[u8],
) -> (LoadedObject<RustCrypto>, EccPrivateKey<RustCrypto>) {
    let mut rng = <RustCrypto as Random>::Rng::default();
    let priv_key = EccPrivateKey::<RustCrypto>::generate(&mut rng, curve_id, scheme).unwrap();
    let mut x = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let mut y = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let pt = priv_key.point(&mut x, &mut y).unwrap();
    let pub_key = EccPublicKey::<RustCrypto>::load(curve_id, scheme, pt)
        .unwrap()
        .unwrap();
    let priv_clone = if include_private {
        let mut d_buf = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
        let d = priv_key.scalar(&mut d_buf).unwrap();
        let pub_for_priv = EccPublicKey::<RustCrypto>::load(curve_id, scheme, pt)
            .unwrap()
            .unwrap();
        Some(
            EccPrivateKey::<RustCrypto>::load(pub_for_priv, d)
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
        name: make_name(handle.0 as u8, TpmiAlgHash::Sha256),
        qualified_name: make_name((handle.0 as u8).wrapping_add(0x40), TpmiAlgHash::Sha256),
        auth_value: AuthBuf::from_slice(auth).unwrap(),
        sequence: None,
        key: ObjectKey::Ecc {
            parms: TpmsEccParms {
                symmetric: None,
                scheme,
                curve_id,
                kdf: None,
            },
            public: pub_key,
            private: priv_clone,
        },
    };
    (obj, priv_key)
}

#[test]
fn start_auth_session_unbound_salted_bound_and_errors() {
    let mut platform = PolicyPlatform {
        now_ms: Cell::new(5_000),
    };
    let mut state = new_provisioned_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    let nonce_caller = [0x11u8; 20];

    // 1. Unbound, unsalted HMAC, Policy, and Trial sessions.
    let (h_hmac, n_hmac) = start_session(
        &mut engine,
        None,
        Handle::RH_NULL,
        &nonce_caller,
        &[],
        TpmSe::HMAC,
        Some(TpmtSymDef::Obj(TpmtSymDefObject {
            alg: AlgSym::Aes128,
            mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
        })),
        TpmiAlgHash::Sha256,
    )
    .unwrap();
    assert_eq!(h_hmac.handle_type(), Some(TpmHt::HMACSession));
    assert_eq!(n_hmac.len(), nonce_caller.len());
    {
        let sess = engine.state().sessions.get(h_hmac).unwrap();
        assert!(sess.session_key.is_empty());
        assert!(sess.bound_entity.is_none());
        assert_eq!(sess.nonce_tpm.as_slice(), n_hmac.as_slice());
    }

    let (h_policy, _) = start_session(
        &mut engine,
        None,
        Handle::RH_NULL,
        &[0x22u8; 32],
        &[],
        TpmSe::Policy,
        Some(TpmtSymDef::Xor(TpmiAlgHash::Sha256)),
        TpmiAlgHash::Sha256,
    )
    .unwrap();
    assert_eq!(h_policy.handle_type(), Some(TpmHt::PolicySession));
    assert_eq!(
        engine
            .state()
            .sessions
            .get(h_policy)
            .unwrap()
            .policy()
            .unwrap()
            .digest
            .digest(),
        vec![0u8; 32]
    );

    let (h_trial, _) = start_session(
        &mut engine,
        None,
        Handle::RH_NULL,
        &[0x33u8; 48],
        &[],
        TpmSe::Trial,
        None,
        TpmiAlgHash::Sha384,
    )
    .unwrap();
    assert_eq!(h_trial.handle_type(), Some(TpmHt::PolicySession));
    assert_eq!(
        engine
            .state()
            .sessions
            .get(h_trial)
            .unwrap()
            .policy()
            .unwrap()
            .digest
            .digest(),
        vec![0u8; 48]
    );

    // 2. Salted + bound HMAC session using an ECC decryption key and Owner auth.
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command_with_sessions(
        &HierarchyChangeAuth {
            auth_handle: Handle::RH_OWNER,
            new_auth: Tpm2bAuth::new(b"ownerpw\0\0").unwrap(),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    let h_ecc_dec = Handle(0x8000_0001);
    let (ecc_obj, ecc_priv) = make_ecdsa_key(
        h_ecc_dec,
        Handle::RH_OWNER,
        TpmEccCurve::NistP256,
        None,
        TpmaObject::DECRYPT | TpmaObject::RESTRICTED | TpmaObject::FIXED_TPM,
        true,
        b"",
    );
    engine.state_mut().objects.insert(ecc_obj).unwrap();

    // Encrypt salt to `h_ecc_dec` with label `c"SECRET"`.
    let mut rng = <RustCrypto as Random>::Rng::default();
    let eph = EccPrivateKey::<RustCrypto>::generate(&mut rng, TpmEccCurve::NistP256, None).unwrap();
    let mut ex = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let mut ey = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let eph_pt = eph.point(&mut ex, &mut ey).unwrap();
    let mut px = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let mut py = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let parent_pt = ecc_priv.point(&mut px, &mut py).unwrap();
    let parent_pub = EccPublicKey::<RustCrypto>::load(TpmEccCurve::NistP256, None, parent_pt)
        .unwrap()
        .unwrap();
    let mut zx: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let mut zy: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let z = eph.ecdh(&parent_pub, &mut zx, &mut zy).unwrap().unwrap();
    let mut expected_salt = [0u8; 32];
    kdfe::<RustCrypto>(
        TpmiAlgHash::Sha256,
        z.x.as_slice(),
        c"SECRET",
        (eph_pt.x.as_slice(), parent_pt.x.as_slice()),
        &mut expected_salt,
    )
    .unwrap();
    let mut enc_salt_buf = [0u8; TpmsEccPoint::MAX_SIZE];
    let enc_salt_len = eph_pt.marshal(&mut enc_salt_buf);

    let (h_bound, n_bound) = start_session(
        &mut engine,
        Some(h_ecc_dec),
        Handle::RH_OWNER,
        &nonce_caller,
        &enc_salt_buf[..enc_salt_len],
        TpmSe::HMAC,
        None,
        TpmiAlgHash::Sha256,
    )
    .unwrap();
    let mut secret = Vec::new();
    secret.extend_from_slice(b"ownerpw"); // trailing zeros stripped
    secret.extend_from_slice(&expected_salt);
    let mut expected_key = [0u8; 32];
    kdfa::<RustCrypto>(
        TpmiAlgHash::Sha256,
        &secret,
        c"ATH",
        (&n_bound, &nonce_caller),
        &mut expected_key,
    )
    .unwrap();
    {
        let sess = engine.state().sessions.get(h_bound).unwrap();
        assert_eq!(sess.session_key.as_slice(), &expected_key);
        let mut expected_bind = [0u8; Name::MAX_BYTES];
        expected_bind[..4].copy_from_slice(&Handle::RH_OWNER.0.to_be_bytes());
        for (dst, &b) in expected_bind[Name::MAX_BYTES - 7..]
            .iter_mut()
            .zip(b"ownerpw")
        {
            *dst ^= b;
        }
        assert_eq!(sess.bound_entity, Some(expected_bind));
        assert!(!sess.is_da_bound);
    }

    // 3. Session table is now full (4/4) -> SESSION_HANDLES (Part 3 §11.1).
    assert_eq!(
        start_session(
            &mut engine,
            None,
            Handle::RH_NULL,
            &nonce_caller,
            &[],
            TpmSe::Policy,
            None,
            TpmiAlgHash::Sha256,
        ),
        Err(ClientError::Tpm(TpmRc::SESSION_HANDLES))
    );

    // Clear sessions to test policy-lockout bind, ML-KEM salt, and errors.
    engine.state_mut().sessions.clear();

    // Policy session bound to RH_LOCKOUT + salted with ECC key.
    let (h_lockout_sess, n_lockout) = start_session(
        &mut engine,
        Some(h_ecc_dec),
        Handle::RH_LOCKOUT,
        &nonce_caller,
        &enc_salt_buf[..enc_salt_len],
        TpmSe::Policy,
        None,
        TpmiAlgHash::Sha256,
    )
    .unwrap();
    {
        let sess = engine.state().sessions.get(h_lockout_sess).unwrap();
        // Policy sessions are NOT bound (`bound_entity == None`) but DO derive
        // `sessionKey` and DO inherit `is_da_bound` / `is_lockout_bound`.
        assert!(sess.bound_entity.is_none());
        assert!(sess.is_da_bound);
        assert!(sess.is_lockout_bound);
        let mut expected_key = [0u8; 32];
        kdfa::<RustCrypto>(
            TpmiAlgHash::Sha256,
            &expected_salt,
            c"ATH",
            (&n_lockout, &nonce_caller),
            &mut expected_key,
        )
        .unwrap();
        assert_eq!(sess.session_key.as_slice(), &expected_key);
    }

    // ML-KEM salted session.
    let h_mlkem = Handle(0x8000_0003);
    let kem_priv =
        MlkemPrivateKey::<RustCrypto>::generate(&mut rng, TpmiMlkemParms::Mlkem512).unwrap();
    let mut pk_buf: MlkemPubKeyBuffer = [0u8; TpmiMlkemParms::MAX_PUB_KEY_BYTES];
    let pk_bytes = kem_priv.public(&mut pk_buf).unwrap();
    let kem_pub = MlkemPublicKey::<RustCrypto>::load(TpmiMlkemParms::Mlkem512, pk_bytes)
        .unwrap()
        .unwrap();
    let mut ct_buf = [0u8; TpmiMlkemParms::MAX_CT_BYTES];
    let mut ss_buf = [0u8; TpmiMlkemParms::SHARED_SECRET_BYTES];
    let (ct, ss) = kem_pub
        .encapsulate(&mut rng, &mut ct_buf, &mut ss_buf)
        .unwrap();
    let mut expected_kem_salt = [0u8; 32];
    kdfa::<RustCrypto>(
        TpmiAlgHash::Sha256,
        ss.as_slice(),
        c"SECRET",
        (ct.as_slice(), pk_bytes.as_slice()),
        &mut expected_kem_salt,
    )
    .unwrap();
    let kem_pub2 = MlkemPublicKey::<RustCrypto>::load(TpmiMlkemParms::Mlkem512, pk_bytes)
        .unwrap()
        .unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_mlkem,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT | TpmaObject::RESTRICTED,
            name_alg: TpmiAlgHash::Sha256,
            name: make_name(3, TpmiAlgHash::Sha256),
            qualified_name: make_name(0x43, TpmiAlgHash::Sha256),
            auth_value: AuthBuf::default(),
            sequence: None,
            key: ObjectKey::Mlkem {
                parms: TpmsMlkemParms {
                    symmetric: None,
                    parameter_set: TpmiMlkemParms::Mlkem512,
                },
                public: kem_pub2,
                private: Some(kem_priv),
            },
        })
        .unwrap();
    let (h_kem_sess, n_kem) = start_session(
        &mut engine,
        Some(h_mlkem),
        Handle::RH_NULL,
        &nonce_caller,
        ct.as_slice(),
        TpmSe::HMAC,
        None,
        TpmiAlgHash::Sha256,
    )
    .unwrap();
    let mut expected_kem_key = [0u8; 32];
    kdfa::<RustCrypto>(
        TpmiAlgHash::Sha256,
        &expected_kem_salt,
        c"ATH",
        (&n_kem, &nonce_caller),
        &mut expected_kem_key,
    )
    .unwrap();
    assert_eq!(
        engine
            .state()
            .sessions
            .get(h_kem_sess)
            .unwrap()
            .session_key
            .as_slice(),
        &expected_kem_key
    );

    // 4. Error cases.
    // Short / oversized nonceCaller -> SIZE + P1.
    assert_eq!(
        start_session(
            &mut engine,
            None,
            Handle::RH_NULL,
            &[0u8; 15],
            &[],
            TpmSe::Policy,
            None,
            TpmiAlgHash::Sha256,
        ),
        Err(ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(1))))
    );
    assert_eq!(
        start_session(
            &mut engine,
            None,
            Handle::RH_NULL,
            &[0u8; 33],
            &[],
            TpmSe::Policy,
            None,
            TpmiAlgHash::Sha256,
        ),
        Err(ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(1))))
    );
    // tpmKey == RH_NULL with non-empty salt -> VALUE + P2.
    assert_eq!(
        start_session(
            &mut engine,
            None,
            Handle::RH_NULL,
            &nonce_caller,
            &[1, 2, 3],
            TpmSe::Policy,
            None,
            TpmiAlgHash::Sha256,
        ),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(2))))
    );
    // tpmKey != RH_NULL with empty salt -> VALUE + P2.
    assert_eq!(
        start_session(
            &mut engine,
            Some(h_ecc_dec),
            Handle::RH_NULL,
            &nonce_caller,
            &[],
            TpmSe::Policy,
            None,
            TpmiAlgHash::Sha256,
        ),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(2))))
    );
    // Non-CFB mode -> MODE + P4.
    assert_eq!(
        start_session(
            &mut engine,
            None,
            Handle::RH_NULL,
            &nonce_caller,
            &[],
            TpmSe::HMAC,
            Some(TpmtSymDef::Obj(TpmtSymDefObject {
                alg: AlgSym::Aes128,
                mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cbc)),
            })),
            TpmiAlgHash::Sha256,
        ),
        Err(ClientError::Tpm(TpmRc::MODE.with(Position::parameter(4))))
    );
    // Dual-use tpmKey (#364) -> ATTRIBUTES + H1.
    let h_dual = Handle(0x8000_0004);
    let (dual_obj, _) = make_ecdsa_key(
        h_dual,
        Handle::RH_OWNER,
        TpmEccCurve::NistP256,
        None,
        TpmaObject::DECRYPT | TpmaObject::SIGN_ENCRYPT,
        true,
        b"",
    );
    engine.state_mut().objects.insert(dual_obj).unwrap();
    assert_eq!(
        start_session(
            &mut engine,
            Some(h_dual),
            Handle::RH_NULL,
            &nonce_caller,
            &enc_salt_buf[..enc_salt_len],
            TpmSe::HMAC,
            None,
            TpmiAlgHash::Sha256,
        ),
        Err(ClientError::Tpm(
            TpmRc::ATTRIBUTES.with(Position::handle(1))
        ))
    );
    // Public-only tpmKey -> HANDLE + H1; public-only bind -> HANDLE + H2.
    let h_pub_only = Handle(0x8000_0005);
    let (pub_obj, _) = make_ecdsa_key(
        h_pub_only,
        Handle::RH_OWNER,
        TpmEccCurve::NistP256,
        None,
        TpmaObject::DECRYPT,
        false,
        b"",
    );
    engine.state_mut().objects.insert(pub_obj).unwrap();
    assert_eq!(
        start_session(
            &mut engine,
            Some(h_pub_only),
            Handle::RH_NULL,
            &nonce_caller,
            &enc_salt_buf[..enc_salt_len],
            TpmSe::HMAC,
            None,
            TpmiAlgHash::Sha256,
        ),
        Err(ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1))))
    );
    assert_eq!(
        start_session(
            &mut engine,
            None,
            h_pub_only,
            &nonce_caller,
            &[],
            TpmSe::HMAC,
            None,
            TpmiAlgHash::Sha256,
        ),
        Err(ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(2))))
    );
    // Non-asymmetric tpmKey -> KEY + H1.
    let h_kh = Handle(0x8000_0006);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_kh,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT,
            name_alg: TpmiAlgHash::Sha256,
            name: make_name(6, TpmiAlgHash::Sha256),
            qualified_name: make_name(0x46, TpmiAlgHash::Sha256),
            auth_value: AuthBuf::default(),
            sequence: None,
            key: ObjectKey::KeyedHash {
                scheme: None,
                secret: KeyedHashSecret::new(b"secret"),
            },
        })
        .unwrap();
    assert_eq!(
        start_session(
            &mut engine,
            Some(h_kh),
            Handle::RH_NULL,
            &nonce_caller,
            &[1, 2, 3],
            TpmSe::HMAC,
            None,
            TpmiAlgHash::Sha256,
        ),
        Err(ClientError::Tpm(TpmRc::KEY.with(Position::handle(1))))
    );

    // ML-DSA tpmKey with DECRYPT set -> KEY + H1 (not VALUE + P2).
    let h_mldsa = Handle(0x8000_0008);
    let dsa_priv = tpm2::crypto::MldsaPrivateKey::<RustCrypto>::generate(
        &mut rng,
        tpm2::TpmiMldsaParms::Mldsa44,
    )
    .unwrap();
    let mut dsa_pk_buf = [0u8; tpm2::TpmiMldsaParms::MAX_PUB_KEY_BYTES];
    let dsa_pk = dsa_priv.public(&mut dsa_pk_buf).unwrap();
    let dsa_pub =
        tpm2::crypto::MldsaPublicKey::<RustCrypto>::load(tpm2::TpmiMldsaParms::Mldsa44, dsa_pk)
            .unwrap()
            .unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_mldsa,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT,
            name_alg: TpmiAlgHash::Sha256,
            name: make_name(8, TpmiAlgHash::Sha256),
            qualified_name: make_name(0x48, TpmiAlgHash::Sha256),
            auth_value: AuthBuf::default(),
            sequence: None,
            key: ObjectKey::Mldsa {
                parms: tpm2::TpmsMldsaParms {
                    parameter_set: tpm2::TpmiMldsaParms::Mldsa44,
                    allow_external_mu: false,
                },
                public: dsa_pub,
                private: Some(dsa_priv),
            },
        })
        .unwrap();
    assert_eq!(
        start_session(
            &mut engine,
            Some(h_mldsa),
            Handle::RH_NULL,
            &nonce_caller,
            &[1, 2, 3],
            TpmSe::HMAC,
            None,
            TpmiAlgHash::Sha256,
        ),
        Err(ClientError::Tpm(TpmRc::KEY.with(Position::handle(1))))
    );
}

/// Backend supporting AES-128 (not AES-192 or SM4) and Hash-SHA384 (not
/// HMAC-SHA384), used to test backend-level symmetric key-size and HMAC error
/// codes in `TPM2_StartAuthSession`.
struct PartialCrypto;
impl tpm2::crypto::backend::Random for PartialCrypto {
    type Rng = <RustCrypto as Random>::Rng;
    type Drbg = <RustCrypto as Random>::Drbg;
}
impl tpm2::crypto::backend::Hash for PartialCrypto {
    type Sha1 = !;
    type Sha256 = <RustCrypto as tpm2::crypto::backend::Hash>::Sha256;
    type Sha384 = <RustCrypto as tpm2::crypto::backend::Hash>::Sha384;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl tpm2::crypto::backend::Hmac for PartialCrypto {
    type Sha1 = !;
    type Sha256 = <RustCrypto as tpm2::crypto::backend::Hmac>::Sha256;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl tpm2::crypto::backend::Cmac for PartialCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl tpm2::crypto::backend::Symmetric for PartialCrypto {
    type Aes128 = <RustCrypto as tpm2::crypto::backend::Symmetric>::Aes128;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
struct DummyRsa2048;

impl tpm2::crypto::backend::PrivateKey<256, 128, PartialCrypto, u32> for DummyRsa2048 {
    type PublicKey = DummyRsa2048;

    fn generate(_: &mut <PartialCrypto as Random>::Rng, _: u32) -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn generate_deterministic(
        _: &mut <PartialCrypto as Random>::Drbg,
        _: u32,
    ) -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn load(_: Self::PublicKey, _: &[u8; 128]) -> Result<Option<Self>, CryptoError> {
        Ok(Some(Self))
    }
    fn store(&self, _: &mut [u8; 128]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn as_public(&self) -> &Self::PublicKey {
        self
    }
    fn load_public(_: u32, _: &[u8; 256]) -> Result<Option<Self::PublicKey>, CryptoError> {
        Ok(Some(Self))
    }
    fn store_public(_: &Self::PublicKey, out: &mut [u8; 256]) -> Result<(), CryptoError> {
        out.fill(0xFF);
        Ok(())
    }
}

impl tpm2::crypto::backend::RsaKey<256, 128, PartialCrypto> for DummyRsa2048 {
    fn exponent(_: &Self::PublicKey) -> u32 {
        65537
    }
    fn raw_encrypt(
        _: &Self::PublicKey,
        _: &[u8; 256],
        _: &mut [u8; 256],
    ) -> Result<Option<()>, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn raw_decrypt(
        &self,
        _: &mut <PartialCrypto as Random>::Rng,
        _: &[u8; 256],
        _: &mut [u8; 256],
    ) -> Result<Option<()>, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn oaep_encrypt(
        _: &Self::PublicKey,
        _: &mut <PartialCrypto as Random>::Rng,
        _: TpmiAlgHash,
        _: &[u8],
        _: &[u8],
        _: &mut [u8; 256],
    ) -> Result<Option<()>, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn oaep_decrypt(
        &self,
        _: &mut <PartialCrypto as Random>::Rng,
        _: TpmiAlgHash,
        _: &[u8],
        _: &[u8; 256],
        _: &mut [u8; 256],
    ) -> Result<Option<usize>, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn rsaes_encrypt(
        _: &Self::PublicKey,
        _: &mut <PartialCrypto as Random>::Rng,
        _: &[u8],
        _: &mut [u8; 256],
    ) -> Result<Option<()>, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn rsaes_decrypt(
        &self,
        _: &mut <PartialCrypto as Random>::Rng,
        _: &[u8; 256],
        _: &mut [u8; 256],
    ) -> Result<Option<usize>, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn rsassa_sign(
        &self,
        _: &mut <PartialCrypto as Random>::Rng,
        _: tpm2::TpmtHa<'_>,
        _: &mut [u8; 256],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn rsassa_verify(
        _: &Self::PublicKey,
        _: tpm2::TpmtHa<'_>,
        _: &[u8; 256],
    ) -> Result<bool, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn rsapss_sign(
        &self,
        _: &mut <PartialCrypto as Random>::Rng,
        _: tpm2::TpmtHa<'_>,
        _: &mut [u8; 256],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn rsapss_verify(
        _: &Self::PublicKey,
        _: tpm2::TpmtHa<'_>,
        _: &[u8; 256],
    ) -> Result<bool, CryptoError> {
        Err(CryptoError::Unsupported)
    }
}

impl tpm2::crypto::backend::Rsa for PartialCrypto {
    type Rsa1024 = !;
    type Rsa2048 = DummyRsa2048;
    type Rsa3072 = !;
    type Rsa4096 = !;
}
impl tpm2::crypto::backend::Ecc for PartialCrypto {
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
impl tpm2::crypto::backend::Mldsa for PartialCrypto {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}
impl tpm2::crypto::backend::Mlkem for PartialCrypto {
    type Mlkem512 = !;
    type Mlkem768 = !;
    type Mlkem1024 = !;
}
impl tpm2::crypto::Crypto for PartialCrypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        <RustCrypto as tpm2::crypto::Crypto>::ct_eq(a, b)
    }
}

#[derive(Default)]
struct PartialPlatform;
impl Platform for PartialPlatform {
    type Crypto = PartialCrypto;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type EvictData = DummyEvict;
    type PcrState = PcClientSha256Pcrs;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
    type SessionSlots = FixedSlots<Session, 4>;

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
        Ok(())
    }
    fn time_ms(&self) -> u64 {
        0
    }
}

#[test]
fn start_auth_session_partial_backend_error_codes() {
    let mut platform = PartialPlatform;
    let mut state = State::<PartialPlatform>::default();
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

    let nonce_caller = [0x11u8; 20];

    // Unsupported key size in a supported cipher family (AES-192 when AES-128 is supported) -> VALUE + P4.
    assert_eq!(
        run_command(
            &StartAuthSession {
                tpm_key: None,
                bind: EntityHandle::Handle(Handle::RH_NULL),
                nonce_caller: Tpm2bNonce::new(&nonce_caller).unwrap(),
                encrypted_salt: Tpm2bEncryptedSecret::new(&[]).unwrap(),
                session_type: TpmSe::HMAC,
                symmetric: Some(TpmtSymDef::Obj(TpmtSymDefObject {
                    alg: AlgSym::Aes192,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                })),
                auth_hash: TpmiAlgHash::Sha256,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(4)))
    );

    // Unsupported cipher family (SM4) -> SYMMETRIC + P4.
    assert_eq!(
        run_command(
            &StartAuthSession {
                tpm_key: None,
                bind: EntityHandle::Handle(Handle::RH_NULL),
                nonce_caller: Tpm2bNonce::new(&nonce_caller).unwrap(),
                encrypted_salt: Tpm2bEncryptedSecret::new(&[]).unwrap(),
                session_type: TpmSe::HMAC,
                symmetric: Some(TpmtSymDef::Obj(TpmtSymDefObject {
                    alg: AlgSym::Sm4_128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                })),
                auth_hash: TpmiAlgHash::Sha256,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::SYMMETRIC.with(Position::parameter(4)))
    );

    // Hash supported for Hash but NOT Hmac (Sha384): rejected on both xor (P4) and authHash (P5).
    assert_eq!(
        run_command(
            &StartAuthSession {
                tpm_key: None,
                bind: EntityHandle::Handle(Handle::RH_NULL),
                nonce_caller: Tpm2bNonce::new(&nonce_caller).unwrap(),
                encrypted_salt: Tpm2bEncryptedSecret::new(&[]).unwrap(),
                session_type: TpmSe::HMAC,
                symmetric: Some(TpmtSymDef::Xor(TpmiAlgHash::Sha384)),
                auth_hash: TpmiAlgHash::Sha256,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HASH.with(Position::parameter(4)))
    );
    assert_eq!(
        run_command(
            &StartAuthSession {
                tpm_key: None,
                bind: EntityHandle::Handle(Handle::RH_NULL),
                nonce_caller: Tpm2bNonce::new(&nonce_caller).unwrap(),
                encrypted_salt: Tpm2bEncryptedSecret::new(&[]).unwrap(),
                session_type: TpmSe::HMAC,
                symmetric: None,
                auth_hash: TpmiAlgHash::Sha384,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HASH.with(Position::parameter(5)))
    );

    // RSA tpmKey with non-OAEP/non-NULL scheme (RSAES) -> VALUE + H1 (Part 3 §11.1).
    let mut rng = <PartialCrypto as Random>::Rng::default();
    let h_rsa_rsaes = Handle(0x8000_0001);
    let rsa_priv = tpm2::crypto::RsaPrivateKey::<PartialCrypto>::generate(
        &mut rng,
        tpm2::TpmiRsaKeyBits::Rsa2048,
        65537,
    )
    .unwrap();
    let mut mod_buf = [0u8; tpm2::TpmiRsaKeyBits::MAX_PUB_KEY_BYTES];
    let modulus = rsa_priv.modulus(&mut mod_buf).unwrap();
    let rsa_pub = tpm2::crypto::RsaPublicKey::<PartialCrypto>::load(
        tpm2::TpmiRsaKeyBits::Rsa2048,
        65537,
        modulus,
    )
    .unwrap()
    .unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_rsa_rsaes,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT,
            name_alg: TpmiAlgHash::Sha256,
            name: make_name(1, TpmiAlgHash::Sha256),
            qualified_name: make_name(0x41, TpmiAlgHash::Sha256),
            auth_value: AuthBuf::default(),
            sequence: None,
            key: ObjectKey::Rsa {
                parms: tpm2::TpmsRsaParms {
                    symmetric: None,
                    scheme: Some(tpm2::TpmtRsaScheme::Rsaes),
                    key_bits: tpm2::TpmiRsaKeyBits::Rsa2048,
                    exponent: 0,
                },
                public: rsa_pub,
                private: Some(rsa_priv),
            },
        })
        .unwrap();
    assert_eq!(
        run_command(
            &StartAuthSession {
                tpm_key: Some(obj_handle(h_rsa_rsaes)),
                bind: EntityHandle::Handle(Handle::RH_NULL),
                nonce_caller: Tpm2bNonce::new(&nonce_caller).unwrap(),
                encrypted_salt: Tpm2bEncryptedSecret::new(&[1, 2, 3]).unwrap(),
                session_type: TpmSe::HMAC,
                symmetric: None,
                auth_hash: TpmiAlgHash::Sha256,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1)))
    );

    // RSA tpmKey with backend-unsupported OAEP decrypt -> SCHEME + H1 (not VALUE + P2).
    let h_rsa_unsup_oaep = Handle(0x8000_0002);
    let rsa_priv2 = tpm2::crypto::RsaPrivateKey::<PartialCrypto>::generate(
        &mut rng,
        tpm2::TpmiRsaKeyBits::Rsa2048,
        65537,
    )
    .unwrap();
    let mut mod_buf2 = [0u8; tpm2::TpmiRsaKeyBits::MAX_PUB_KEY_BYTES];
    let modulus2 = rsa_priv2.modulus(&mut mod_buf2).unwrap();
    let rsa_pub2 = tpm2::crypto::RsaPublicKey::<PartialCrypto>::load(
        tpm2::TpmiRsaKeyBits::Rsa2048,
        65537,
        modulus2,
    )
    .unwrap()
    .unwrap();
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_rsa_unsup_oaep,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT,
            name_alg: TpmiAlgHash::Sha256,
            name: make_name(2, TpmiAlgHash::Sha256),
            qualified_name: make_name(0x42, TpmiAlgHash::Sha256),
            auth_value: AuthBuf::default(),
            sequence: None,
            key: ObjectKey::Rsa {
                parms: tpm2::TpmsRsaParms {
                    symmetric: None,
                    scheme: Some(tpm2::TpmtRsaScheme::Oaep(TpmiAlgHash::Sha256)),
                    key_bits: tpm2::TpmiRsaKeyBits::Rsa2048,
                    exponent: 0,
                },
                public: rsa_pub2,
                private: Some(rsa_priv2),
            },
        })
        .unwrap();
    assert_eq!(
        run_command(
            &StartAuthSession {
                tpm_key: Some(obj_handle(h_rsa_unsup_oaep)),
                bind: EntityHandle::Handle(Handle::RH_NULL),
                nonce_caller: Tpm2bNonce::new(&nonce_caller).unwrap(),
                encrypted_salt: Tpm2bEncryptedSecret::new(&[0u8; 256]).unwrap(),
                session_type: TpmSe::HMAC,
                symmetric: None,
                auth_hash: TpmiAlgHash::Sha256,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::SCHEME.with(Position::handle(1)))
    );
}
