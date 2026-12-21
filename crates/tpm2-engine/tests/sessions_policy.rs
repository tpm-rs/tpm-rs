mod common;

use core::cell::Cell;

use tpm2::commands::{
    HierarchyChangeAuth, NVDefineSpace, NVReadLock, NVWrite, PCRExtend, PolicyAuthValue,
    PolicyAuthorize, PolicyCommandCode, PolicyGetDigest, PolicyNV, PolicyOR, PolicyPCR,
    PolicyPassword, PolicyRestart, StartAuthSession, Startup, VerifyDigestSignature,
};
use tpm2::crypto::backend::Random;
use tpm2::crypto::{
    CryptoError, EccCoordBuffer, EccPrivateKey, EccPublicKey, MAX_SIGNATURE_BYTES, MlkemPrivateKey,
    MlkemPubKeyBuffer, MlkemPublicKey, SignatureBuffer, hash, hmac, kdfa, kdfe,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    AlgSym, Command, CommandHeader, EntityHandle, Handle, Locality, Marshal, Name, NameBuf,
    NvHandle, ObjectHandle, ResponseHeader, Ticket, Tpm2b, Tpm2bAuth, Tpm2bDigest,
    Tpm2bEncryptedSecret, Tpm2bMaxNvBuffer, Tpm2bNonce, Tpm2bOperand, Tpm2bSignatureCtx, TpmCc,
    TpmEccCurve, TpmEo, TpmHt, TpmSe, TpmSt, TpmSu, TpmaNv, TpmaObject, TpmiAlgCipherMode,
    TpmiAlgHash, TpmiAlgSymMode, TpmiMlkemParms, TpmiStCommandTag, TpmlDigest, TpmlDigestValues,
    TpmlElement, TpmlPcrSelection, TpmsEccParms, TpmsEccPoint, TpmsMlkemParms, TpmsNvPublic,
    TpmsPcrSelect, TpmsPcrSelection, TpmtEccScheme, TpmtHa, TpmtHaBuf, TpmtSigScheme, TpmtSymDef,
    TpmtSymDefObject, TpmtTkVerified, Unmarshal, UnmarshalResponse,
};
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::{AuthBuf, KeyedHashSecret, LoadedObject, ObjectKey};
use tpm2_engine::pcr::PcClientSha256Pcrs;
use tpm2_engine::platform::{EvictData, FixedSlots, Platform};
use tpm2_engine::state::{PersistentData, PolicyState, Session, SessionKind, State};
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

fn exec_verify_digest(
    engine: &mut Engine<'_, PolicyPlatform>,
    cmd: &VerifyDigestSignature<'_>,
) -> Result<(Handle, Vec<u8>), TpmRc> {
    let mut params = [0u8; VerifyDigestSignature::MAX_SIZE];
    let param_len = cmd.marshal(&mut params);
    let total = CommandHeader::MAX_SIZE + Handle::MAX_SIZE + param_len;
    let mut wire = Vec::with_capacity(total);
    let mut hdr = [0u8; CommandHeader::MAX_SIZE];
    CommandHeader {
        tag: TpmiStCommandTag::NoSessions,
        size: total as u32,
        code: VerifyDigestSignature::CMD_CODE,
    }
    .marshal(&mut hdr);
    wire.extend_from_slice(&hdr);
    wire.extend_from_slice(&cmd.key_handle.handle.0.to_be_bytes());
    wire.extend_from_slice(&params[..param_len]);

    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let out = engine.execute_command(Locality::ZERO, &wire, &mut rsp_buf);
    let mut cursor: &[u8] = out;
    let rsp_hdr = ResponseHeader::unmarshal(&mut cursor).unwrap();
    rsp_hdr.rc?;
    let rsp = tpm2::commands::responses::VerifyDigestSignature::unmarshal((), &mut cursor).unwrap();
    assert!(cursor.is_empty());
    Ok((
        rsp.validation.hierarchy(),
        rsp.validation.digest().as_slice().to_vec(),
    ))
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

fn sha256(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    hash::<RustCrypto>(TpmiAlgHash::Sha256, parts, &mut out)
        .unwrap()
        .digest()
        .to_vec()
}

fn sha384(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    hash::<RustCrypto>(TpmiAlgHash::Sha384, parts, &mut out)
        .unwrap()
        .digest()
        .to_vec()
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

fn get_policy_digest(
    engine: &mut Engine<'_, PolicyPlatform>,
    session: Handle,
) -> Result<Vec<u8>, TestClientError> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_command(
        &PolicyGetDigest {
            policy_session: session,
        },
        engine,
        &mut rsp,
    )?;
    Ok(out.policy_digest.as_slice().to_vec())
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
        get_policy_digest(&mut engine, h_policy).unwrap(),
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
        get_policy_digest(&mut engine, h_trial).unwrap(),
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

#[test]
fn policy_basic_commands_or_and_restart() {
    let mut platform = PolicyPlatform::default();
    let mut state = new_provisioned_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    let (h_policy, _) = start_session(
        &mut engine,
        None,
        Handle::RH_NULL,
        &[0x10u8; 16],
        &[],
        TpmSe::Policy,
        None,
        TpmiAlgHash::Sha256,
    )
    .unwrap();
    let (h_trial, _) = start_session(
        &mut engine,
        None,
        Handle::RH_NULL,
        &[0x20u8; 16],
        &[],
        TpmSe::Trial,
        None,
        TpmiAlgHash::Sha256,
    )
    .unwrap();
    let (h_hmac, _) = start_session(
        &mut engine,
        None,
        Handle::RH_NULL,
        &[0x30u8; 16],
        &[],
        TpmSe::HMAC,
        None,
        TpmiAlgHash::Sha256,
    )
    .unwrap();

    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    // 1. PolicyAuthValue vs PolicyPassword produce identical digests (both hash
    //    TPM_CC_PolicyAuthValue), while flipping mutually exclusive session flags.
    run_command(
        &PolicyAuthValue {
            policy_session: h_policy,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let d_auth_val = get_policy_digest(&mut engine, h_policy).unwrap();
    let expected_auth_val = sha256(&[&[0u8; 32], &TpmCc::PolicyAuthValue.code().to_be_bytes()]);
    assert_eq!(d_auth_val, expected_auth_val);
    {
        let p = engine
            .state()
            .sessions
            .get(h_policy)
            .unwrap()
            .policy()
            .unwrap();
        assert!(p.is_auth_value_needed);
        assert!(!p.is_password_needed);
    }

    run_command(
        &PolicyPassword {
            policy_session: h_trial,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(
        get_policy_digest(&mut engine, h_trial).unwrap(),
        expected_auth_val
    );
    {
        let p = engine
            .state()
            .sessions
            .get(h_trial)
            .unwrap()
            .policy()
            .unwrap();
        assert!(!p.is_password_needed);
        assert!(!p.is_auth_value_needed);
    }

    // Restart policy session and verify PolicyPassword sets `is_password_needed`.
    run_command(
        &PolicyRestart {
            session_handle: h_policy,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(
        get_policy_digest(&mut engine, h_policy).unwrap(),
        vec![0u8; 32]
    );
    run_command(
        &PolicyPassword {
            policy_session: h_policy,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(
        get_policy_digest(&mut engine, h_policy).unwrap(),
        expected_auth_val
    );
    {
        let p = engine
            .state()
            .sessions
            .get(h_policy)
            .unwrap()
            .policy()
            .unwrap();
        assert!(p.is_password_needed);
        assert!(!p.is_auth_value_needed);
    }

    // 2. PolicyCommandCode: valid, repeat same code, conflict -> VALUE + P1,
    //    unimplemented -> POLICY_CC + P1.
    run_command(
        &PolicyRestart {
            session_handle: h_policy,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(
        run_command(
            &PolicyCommandCode {
                policy_session: h_policy,
                code: TpmCc::FieldUpgradeStart,
            },
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(
            TpmRc::POLICY_CC.with(Position::parameter(1))
        ))
    );
    run_command(
        &PolicyCommandCode {
            policy_session: h_policy,
            code: TpmCc::Unseal,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let branch_a = get_policy_digest(&mut engine, h_policy).unwrap();
    assert_eq!(
        branch_a,
        sha256(&[
            &[0u8; 32],
            &TpmCc::PolicyCommandCode.code().to_be_bytes(),
            &TpmCc::Unseal.code().to_be_bytes(),
        ])
    );
    // Conflicting code fails with VALUE + P1 even when the new code is unimplemented.
    assert_eq!(
        run_command(
            &PolicyCommandCode {
                policy_session: h_policy,
                code: TpmCc::FieldUpgradeStart,
            },
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
    );
    // Same code again is allowed.
    run_command(
        &PolicyCommandCode {
            policy_session: h_policy,
            code: TpmCc::Unseal,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let branch_a2 = get_policy_digest(&mut engine, h_policy).unwrap();

    // 3. PolicyOR: non-matching list -> VALUE + P1; matching list zeroes and hashes.
    let fake_branch = [0xAAu8; 32];
    let other_branch = [0xBBu8; 32];
    let bad_list = TpmlDigest::new(&[
        Tpm2bDigest::new(&fake_branch).unwrap(),
        Tpm2bDigest::new(&other_branch).unwrap(),
    ])
    .unwrap();
    assert_eq!(
        run_command(
            &PolicyOR {
                policy_session: h_policy,
                p_hash_list: bad_list,
            },
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
    );
    // Trial session accepts any 2..=8 list regardless of current digest.
    let good_list = TpmlDigest::new(&[
        Tpm2bDigest::new(&fake_branch).unwrap(),
        Tpm2bDigest::new(&branch_a2).unwrap(),
    ])
    .unwrap();
    run_command(
        &PolicyOR {
            policy_session: h_policy,
            p_hash_list: good_list,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    run_command(
        &PolicyOR {
            policy_session: h_trial,
            p_hash_list: good_list,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let expected_or = sha256(&[
        &[0u8; 32],
        &TpmCc::PolicyOR.code().to_be_bytes(),
        &fake_branch,
        &branch_a2,
    ]);
    assert_eq!(
        get_policy_digest(&mut engine, h_policy).unwrap(),
        expected_or
    );
    assert_eq!(
        get_policy_digest(&mut engine, h_trial).unwrap(),
        expected_or
    );

    // 4. Policy session handle error checks: in-range unloaded -> REFERENCE_H0,
    //    out-of-range -> VALUE + H1, HMAC session in same 24-bit slot -> HANDLE + H1.
    let unloaded_policy = Handle(0x0300_0003);
    assert_eq!(
        get_policy_digest(&mut engine, unloaded_policy),
        Err(ClientError::Tpm(TpmRc::REFERENCE_H0))
    );
    let out_of_range_policy = Handle(0x0300_0009);
    assert_eq!(
        get_policy_digest(&mut engine, out_of_range_policy),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1))))
    );
    let hmac_slot_as_policy = Handle(0x0300_0000 | (h_hmac.0 & 0x00FF_FFFF));
    assert_eq!(
        get_policy_digest(&mut engine, hmac_slot_as_policy),
        Err(ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1))))
    );
}

#[test]
fn policy_pcr_counter_filtering_and_trial() {
    let mut platform = PolicyPlatform::default();
    let mut state = new_provisioned_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    // Extend PCR 0 (increments pcrUpdateCounter).
    let ext = [0x42u8; 32];
    run_command_with_sessions(
        &PCRExtend {
            pcr_handle: Handle(0),
            digests: TpmlDigestValues::new(&[TpmtHa::Sha256(&ext)]).unwrap(),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    // PCR 0 starts at [0; 32] (locality 0) then extends with `ext`.
    let pcr0_val = sha256(&[&[0u8; 32], &ext]);
    let composite = sha256(&[&pcr0_val]);

    // Selection requests both allocated SHA-256 (PCR 0) and unallocated SHA-384 (PCR 0).
    let sel_in = TpmlPcrSelection::new(&[
        TpmsPcrSelection {
            hash: TpmiAlgHash::Sha256,
            selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
        },
        TpmsPcrSelection {
            hash: TpmiAlgHash::Sha384,
            selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
        },
    ])
    .unwrap();
    let sel_filtered = TpmlPcrSelection::new(&[
        TpmsPcrSelection {
            hash: TpmiAlgHash::Sha256,
            selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
        },
        TpmsPcrSelection {
            hash: TpmiAlgHash::Sha384,
            selection: TpmsPcrSelect::new(&[0x00, 0x00, 0x00]).unwrap(),
        },
    ])
    .unwrap();
    let mut sel_bytes = [0u8; TpmlPcrSelection::MAX_SIZE];
    let sel_len = sel_filtered.marshal(&mut sel_bytes);

    let (h_policy, _) = start_session(
        &mut engine,
        None,
        Handle::RH_NULL,
        &[0x11u8; 16],
        &[],
        TpmSe::Policy,
        None,
        TpmiAlgHash::Sha256,
    )
    .unwrap();
    let (h_trial, _) = start_session(
        &mut engine,
        None,
        Handle::RH_NULL,
        &[0x22u8; 16],
        &[],
        TpmSe::Trial,
        None,
        TpmiAlgHash::Sha256,
    )
    .unwrap();

    // Wrong pcrDigest on non-trial -> VALUE + P1.
    assert_eq!(
        run_command(
            &PolicyPCR {
                policy_session: h_policy,
                pcr_digest: Tpm2bDigest::new(&[0xFFu8; 32]).unwrap(),
                pcrs: sel_in,
            },
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
    );

    // Matching pcrDigest succeeds and produces expected digest.
    run_command(
        &PolicyPCR {
            policy_session: h_policy,
            pcr_digest: Tpm2bDigest::new(&composite).unwrap(),
            pcrs: sel_in,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let expected = sha256(&[
        &[0u8; 32],
        &TpmCc::PolicyPCR.code().to_be_bytes(),
        &sel_bytes[..sel_len],
        &composite,
    ]);
    assert_eq!(get_policy_digest(&mut engine, h_policy).unwrap(), expected);

    // Extending PCR 16 (no_increment) does NOT trigger PCR_CHANGED.
    run_command_with_sessions(
        &PCRExtend {
            pcr_handle: Handle(16),
            digests: TpmlDigestValues::new(&[TpmtHa::Sha256(&ext)]).unwrap(),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    run_command(
        &PolicyPCR {
            policy_session: h_policy,
            pcr_digest: Tpm2bDigest::default(),
            pcrs: sel_in,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    // Extending PCR 1 (increments pcrUpdateCounter) causes PCR_CHANGED.
    run_command_with_sessions(
        &PCRExtend {
            pcr_handle: Handle(1),
            digests: TpmlDigestValues::new(&[TpmtHa::Sha256(&ext)]).unwrap(),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(
        run_command(
            &PolicyPCR {
                policy_session: h_policy,
                pcr_digest: Tpm2bDigest::default(),
                pcrs: sel_in,
            },
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::PCR_CHANGED))
    );

    // Trial session accepts caller-provided arbitrary `pcrDigest` and hashes
    // unmodified input `pcrs` (Part 3 §23.7.1).
    let mut sel_in_bytes = [0u8; TpmlPcrSelection::MAX_SIZE];
    let sel_in_len = sel_in.marshal(&mut sel_in_bytes);
    let custom_digest = [0x99u8; 32];
    run_command(
        &PolicyPCR {
            policy_session: h_trial,
            pcr_digest: Tpm2bDigest::new(&custom_digest).unwrap(),
            pcrs: sel_in,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(
        get_policy_digest(&mut engine, h_trial).unwrap(),
        sha256(&[
            &[0u8; 32],
            &TpmCc::PolicyPCR.code().to_be_bytes(),
            &sel_in_bytes[..sel_in_len],
            &custom_digest,
        ])
    );
}

#[test]
fn policy_nv_all_operations_auth_and_trial() {
    let mut platform = PolicyPlatform::default();
    let mut state = new_provisioned_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let idx = Handle(0x0100_0010);
    let nv_public = TpmsNvPublic {
        nv_index: idx,
        name_alg: TpmiAlgHash::Sha256,
        attributes: TpmaNv::OWNERWRITE
            | TpmaNv::OWNERREAD
            | TpmaNv::AUTHREAD
            | TpmaNv::READ_STCLEAR,
        auth_policy: Tpm2bDigest::default(),
        data_size: 4,
    };
    run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::new(b"nvpw").unwrap(),
            public_info: Tpm2b(nv_public),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    // Compute NV Index Name (`nameAlg || H(TPMS_NV_PUBLIC)`). Note: NV_Write
    // sets `WRITTEN`, which changes `nvName`!
    let (h_policy, _) = start_session(
        &mut engine,
        None,
        Handle::RH_NULL,
        &[0x11u8; 16],
        &[],
        TpmSe::Policy,
        None,
        TpmiAlgHash::Sha256,
    )
    .unwrap();
    let (h_trial, _) = start_session(
        &mut engine,
        None,
        Handle::RH_NULL,
        &[0x22u8; 16],
        &[],
        TpmSe::Trial,
        None,
        TpmiAlgHash::Sha256,
    )
    .unwrap();

    // Unwritten NV index: Policy fails with NV_UNINITIALIZED (even with a wrong
    // self-authorization password, Part 3 §31.1); Trial succeeds when authorized.
    let nv_h = NvHandle {
        handle: idx,
        digest: TpmtHa::DEFAULT,
    };
    assert_eq!(
        run_command_with_sessions(
            &PolicyNV {
                auth_handle: EntityHandle::Handle(idx),
                nv_index: nv_h,
                policy_session: h_policy,
                operand_b: Tpm2bOperand::new(&[0x80, 0x00]).unwrap(),
                offset: 0,
                operation: TpmEo::Eq,
            },
            PasswordSession::new(b"wrong-pw").unwrap(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::NV_UNINITIALIZED))
    );
    assert_eq!(
        run_command_with_sessions(
            &PolicyNV {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_h,
                policy_session: h_policy,
                operand_b: Tpm2bOperand::new(&[0x80, 0x00]).unwrap(),
                offset: 0,
                operation: TpmEo::Eq,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::NV_UNINITIALIZED))
    );
    run_command_with_sessions(
        &PolicyNV {
            auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
            nv_index: nv_h,
            policy_session: h_trial,
            operand_b: Tpm2bOperand::new(&[0x80, 0x00]).unwrap(),
            offset: 0,
            operation: TpmEo::Eq,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    // Trial session still enforces NV read-authorization eligibility (Part 3 §23.9.1 & §31.1):
    // 1) RH_OWNER rejected with NV_AUTHORIZATION when OWNERREAD is CLEAR.
    // 2) Cross-index authHandle (nvIndexA != nvIndexB) rejected with NV_AUTHORIZATION.
    let idx_no_owner_read = Handle(0x0100_0011);
    run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::new(b"otherpw").unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: idx_no_owner_read,
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::OWNERWRITE | TpmaNv::AUTHREAD,
                auth_policy: Tpm2bDigest::default(),
                data_size: 4,
            }),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let nv_no_owner_h = NvHandle {
        handle: idx_no_owner_read,
        digest: TpmtHa::DEFAULT,
    };
    assert_eq!(
        run_command_with_sessions(
            &PolicyNV {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_no_owner_h,
                policy_session: h_trial,
                operand_b: Tpm2bOperand::new(&[0x00, 0x00]).unwrap(),
                offset: 0,
                operation: TpmEo::Eq,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::NV_AUTHORIZATION))
    );
    assert_eq!(
        run_command_with_sessions(
            &PolicyNV {
                auth_handle: EntityHandle::Handle(idx),
                nv_index: nv_no_owner_h,
                policy_session: h_trial,
                operand_b: Tpm2bOperand::new(&[0x00, 0x00]).unwrap(),
                offset: 0,
                operation: TpmEo::Eq,
            },
            PasswordSession::new(b"nvpw").unwrap(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::NV_AUTHORIZATION))
    );

    // Write `[0x80, 0x0F, 0x00, 0x01]` into NV index.
    run_command_with_sessions(
        &NVWrite {
            auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
            nv_index: nv_h,
            data: Tpm2bMaxNvBuffer::new(&[0x80, 0x0F, 0x00, 0x01]).unwrap(),
            offset: 0,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    // Compute written NV Name.
    let mut pub_written = nv_public;
    pub_written.attributes |= TpmaNv::WRITTEN;
    let mut pub_bytes = [0u8; TpmsNvPublic::MAX_SIZE];
    let pub_len = pub_written.marshal(&mut pub_bytes);
    let mut nv_name_buf = [0u8; Name::MAX_BYTES];
    let mut pub_hash = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let nv_ha =
        hash::<RustCrypto>(TpmiAlgHash::Sha256, &[&pub_bytes[..pub_len]], &mut pub_hash).unwrap();
    let nv_name_bytes = Name::Digest(nv_ha).to_bytes(&mut nv_name_buf).to_vec();

    // Test all 12 comparison ops against `operandA = [0x80, 0x0F]` at offset 0:
    // Signed: 0x800F (-32753) < 0x7FFF (+32767); Unsigned: 0x800F (32783) > 0x7FFF (32767).
    let cases: &[(TpmEo, &[u8], bool)] = &[
        (TpmEo::Eq, &[0x80, 0x0F], true),
        (TpmEo::Eq, &[0x80, 0x0E], false),
        (TpmEo::Neq, &[0x80, 0x0E], true),
        (TpmEo::Neq, &[0x80, 0x0F], false),
        (TpmEo::SignedLT, &[0x7F, 0xFF], true),
        (TpmEo::SignedGT, &[0x7F, 0xFF], false),
        (TpmEo::UnsignedGT, &[0x7F, 0xFF], true),
        (TpmEo::UnsignedLT, &[0x7F, 0xFF], false),
        (TpmEo::SignedGE, &[0x80, 0x0F], true),
        (TpmEo::SignedLE, &[0x80, 0x0F], true),
        (TpmEo::UnsignedGE, &[0x80, 0x0F], true),
        (TpmEo::UnsignedLE, &[0x80, 0x0F], true),
        (TpmEo::BitSet, &[0x80, 0x05], true),
        (TpmEo::BitSet, &[0x80, 0x10], false),
        (TpmEo::BitClear, &[0x7F, 0xF0], true),
        (TpmEo::BitClear, &[0x00, 0x01], false),
    ];

    for &(op, operand_b, should_pass) in cases {
        run_command(
            &PolicyRestart {
                session_handle: h_policy,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let res = run_command_with_sessions(
            &PolicyNV {
                auth_handle: EntityHandle::Handle(idx),
                nv_index: nv_h,
                policy_session: h_policy,
                operand_b: Tpm2bOperand::new(operand_b).unwrap(),
                offset: 0,
                operation: op,
            },
            PasswordSession::new(b"nvpw").unwrap(),
            &mut engine,
            &mut rsp,
        );
        if should_pass {
            res.unwrap();
            let args = sha256(&[operand_b, &0u16.to_be_bytes(), &(op as u16).to_be_bytes()]);
            let expected = sha256(&[
                &[0u8; 32],
                &TpmCc::PolicyNV.code().to_be_bytes(),
                &args,
                &nv_name_bytes,
            ]);
            assert_eq!(get_policy_digest(&mut engine, h_policy).unwrap(), expected);
        } else {
            assert_eq!(res, Err(ClientError::Tpm(TpmRc::POLICY)), "op={op:?}");
        }
    }

    // Out-of-bounds offset -> VALUE + P2; operand past end -> NV_RANGE.
    assert_eq!(
        run_command_with_sessions(
            &PolicyNV {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_h,
                policy_session: h_policy,
                operand_b: Tpm2bOperand::new(&[0x01]).unwrap(),
                offset: 5,
                operation: TpmEo::Eq,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(2))))
    );
    assert_eq!(
        run_command_with_sessions(
            &PolicyNV {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_h,
                policy_session: h_policy,
                operand_b: Tpm2bOperand::new(&[0x01, 0x02, 0x03]).unwrap(),
                offset: 2,
                operation: TpmEo::Eq,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::NV_RANGE))
    );

    // Read-locked index -> NV_LOCKED.
    run_command_with_sessions(
        &NVReadLock {
            auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
            nv_index: nv_h,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(
        run_command_with_sessions(
            &PolicyNV {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                nv_index: nv_h,
                policy_session: h_policy,
                operand_b: Tpm2bOperand::new(&[0x80]).unwrap(),
                offset: 0,
                operation: TpmEo::Eq,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::NV_LOCKED))
    );
}

#[test]
fn policy_authorize_end_to_end_with_verify_digest_signature() {
    let mut platform = PolicyPlatform::default();
    let mut state = new_provisioned_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    // Load an ECDSA P-384 authority key.
    let h_auth = Handle(0x8000_0001);
    let (auth_obj, auth_priv) = make_ecdsa_key(
        h_auth,
        Handle::RH_OWNER,
        TpmEccCurve::NistP384,
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha384)),
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        false,
        b"",
    );
    let auth_key_name = auth_obj.name.clone();
    engine.state_mut().objects.insert(auth_obj).unwrap();

    // Build a policy in a session (`PolicyCommandCode(Unseal)`).
    let (h_policy, _) = start_session(
        &mut engine,
        None,
        Handle::RH_NULL,
        &[0x11u8; 16],
        &[],
        TpmSe::Policy,
        None,
        TpmiAlgHash::Sha256,
    )
    .unwrap();
    run_command(
        &PolicyCommandCode {
            policy_session: h_policy,
            code: TpmCc::Unseal,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let approved_policy = get_policy_digest(&mut engine, h_policy).unwrap();
    let policy_ref = b"branch-ref";

    // Sign `H_sha384(approvedPolicy || policyRef)` and verify with `TPM2_VerifyDigestSignature`
    // to obtain a live `TPM_ST_DIGEST_VERIFIED` ticket.
    let a_hash = sha384(&[&approved_policy, policy_ref]);
    let mut rng = <RustCrypto as Random>::Rng::default();
    let mut sig_buf: SignatureBuffer = [0u8; MAX_SIGNATURE_BYTES];
    let sig = auth_priv
        .sign(
            &mut rng,
            TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha384),
            &a_hash,
            &mut sig_buf,
        )
        .unwrap();
    let (ticket_hierarchy, ticket_digest) = exec_verify_digest(
        &mut engine,
        &VerifyDigestSignature {
            key_handle: obj_handle(h_auth),
            context: Tpm2bSignatureCtx::default(),
            digest: Tpm2bDigest::new(&a_hash).unwrap(),
            signature: sig,
        },
    )
    .unwrap();
    assert_eq!(ticket_hierarchy, Handle::RH_OWNER);

    // Mismatched `approvedPolicy` -> VALUE + P1.
    assert_eq!(
        run_command(
            &PolicyAuthorize {
                policy_session: h_policy,
                approved_policy: Tpm2bDigest::new(&[0xEEu8; 32]).unwrap(),
                policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
                key_sign: auth_key_name.as_name(),
                check_ticket: TpmtTkVerified::DigestVerified(
                    ticket_hierarchy,
                    TpmiAlgHash::Sha384,
                    Tpm2bDigest::new(&ticket_digest).unwrap(),
                ),
            },
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
    );

    // NULL ticket rejected -> POLICY (Part 3 §23.16.1).
    assert_eq!(
        run_command(
            &PolicyAuthorize {
                policy_session: h_policy,
                approved_policy: Tpm2bDigest::new(&approved_policy).unwrap(),
                policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
                key_sign: auth_key_name.as_name(),
                check_ticket: TpmtTkVerified::DigestVerified(
                    Handle::RH_NULL,
                    TpmiAlgHash::Sha384,
                    Tpm2bDigest::default(),
                ),
            },
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::POLICY))
    );

    // 4-byte `keySign` with invalid hash prefix -> HASH + P3 (Part 3 §23.16.1).
    assert_eq!(
        run_command(
            &PolicyAuthorize {
                policy_session: h_policy,
                approved_policy: Tpm2bDigest::new(&approved_policy).unwrap(),
                policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
                key_sign: Name::Handle(Handle::RH_OWNER),
                check_ticket: TpmtTkVerified::DigestVerified(
                    ticket_hierarchy,
                    TpmiAlgHash::Sha384,
                    Tpm2bDigest::new(&ticket_digest).unwrap(),
                ),
            },
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::HASH.with(Position::parameter(3))))
    );

    // Unsupported limited-hierarchy tickets (non-empty, empty, and NULL) -> POLICY (Part 3 §23.16.1).
    for (hierarchy, digest) in [
        (Handle::RH_FW_OWNER, &[0x11u8; 32][..]),
        (Handle::RH_FW_OWNER, &[][..]),
        (Handle::RH_FW_NULL, &[0x11u8; 32][..]),
    ] {
        assert_eq!(
            run_command(
                &PolicyAuthorize {
                    policy_session: h_policy,
                    approved_policy: Tpm2bDigest::new(&approved_policy).unwrap(),
                    policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
                    key_sign: auth_key_name.as_name(),
                    check_ticket: TpmtTkVerified::Verified(
                        hierarchy,
                        Tpm2bDigest::new(digest).unwrap(),
                    ),
                },
                &mut engine,
                &mut rsp,
            ),
            Err(ClientError::Tpm(TpmRc::POLICY))
        );
    }

    // Valid ticket whose hierarchy has since been disabled -> POLICY (Part 1 §11.5, Part 3 §23.16.1).
    engine.state_mut().nv.clear.sh_enable = false;
    assert_eq!(
        run_command(
            &PolicyAuthorize {
                policy_session: h_policy,
                approved_policy: Tpm2bDigest::new(&approved_policy).unwrap(),
                policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
                key_sign: auth_key_name.as_name(),
                check_ticket: TpmtTkVerified::DigestVerified(
                    ticket_hierarchy,
                    TpmiAlgHash::Sha384,
                    Tpm2bDigest::new(&ticket_digest).unwrap(),
                ),
            },
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::POLICY))
    );
    engine.state_mut().nv.clear.sh_enable = true;

    // Also verify `eh_enable` and `ph_enable` disabled hierarchies return POLICY
    // for otherwise valid tickets.
    let mut ks_buf_disabled = [0u8; Name::MAX_BYTES];
    let ks_bytes_disabled = auth_key_name.as_name().to_bytes(&mut ks_buf_disabled);
    let mut mac_buf_disabled = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    for (hierarchy, proof) in [
        (
            Handle::RH_ENDORSEMENT,
            engine.state().nv.persistent.eh_proof,
        ),
        (Handle::RH_PLATFORM, engine.state().nv.persistent.ph_proof),
    ] {
        let mac = hmac::<RustCrypto>(
            PolicyPlatform::CONTEXT_INTEGRITY_HASH_ALG,
            &proof,
            &[
                &TpmSt::MESSAGE_VERIFIED.id().to_be_bytes(),
                &approved_policy,
                policy_ref,
                ks_bytes_disabled,
            ],
            &mut mac_buf_disabled,
        )
        .unwrap()
        .digest()
        .to_vec();
        if hierarchy == Handle::RH_ENDORSEMENT {
            engine.state_mut().nv.clear.eh_enable = false;
        } else {
            engine.state_mut().ph_enable = false;
        }
        assert_eq!(
            run_command(
                &PolicyAuthorize {
                    policy_session: h_policy,
                    approved_policy: Tpm2bDigest::new(&approved_policy).unwrap(),
                    policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
                    key_sign: auth_key_name.as_name(),
                    check_ticket: TpmtTkVerified::MessageVerified(
                        hierarchy,
                        Tpm2bDigest::new(&mac).unwrap(),
                    ),
                },
                &mut engine,
                &mut rsp,
            ),
            Err(ClientError::Tpm(TpmRc::POLICY))
        );
        if hierarchy == Handle::RH_ENDORSEMENT {
            engine.state_mut().nv.clear.eh_enable = true;
        } else {
            engine.state_mut().ph_enable = true;
        }
    }

    // Raw wire parameter-ordering checks (Part 2 §10.4.3, Part 3 §5.8.2 & §23.16.1):
    // 1) Malformed `keySign` (unknown hash, 3 bytes) does not mask malformed `checkTicket` (P4).
    let exec_raw_policy_authorize =
        |engine: &mut Engine<'_, PolicyPlatform>, key_sign: &[u8], ticket_bytes: &[u8]| -> TpmRc {
            let mut params = Vec::new();
            params.extend_from_slice(&(approved_policy.len() as u16).to_be_bytes());
            params.extend_from_slice(&approved_policy);
            params.extend_from_slice(&(policy_ref.len() as u16).to_be_bytes());
            params.extend_from_slice(policy_ref);
            params.extend_from_slice(key_sign);
            params.extend_from_slice(ticket_bytes);
            let total = CommandHeader::MAX_SIZE + Handle::MAX_SIZE + params.len();
            let mut wire = Vec::with_capacity(total);
            let mut hdr = [0u8; CommandHeader::MAX_SIZE];
            CommandHeader {
                tag: TpmiStCommandTag::NoSessions,
                size: total as u32,
                code: TpmCc::PolicyAuthorize,
            }
            .marshal(&mut hdr);
            wire.extend_from_slice(&hdr);
            wire.extend_from_slice(&h_policy.0.to_be_bytes());
            wire.extend_from_slice(&params);
            let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
            let out = engine.execute_command(Locality::ZERO, &wire, &mut rsp_buf);
            let mut cursor: &[u8] = out;
            ResponseHeader::unmarshal(&mut cursor)
                .unwrap()
                .rc
                .unwrap_err()
        };
    // Invalid ticket tag `0x0000` must report `TPM_RC_TAG + P4` even when `keySign` has invalid hash.
    assert_eq!(
        exec_raw_policy_authorize(
            &mut engine,
            &[0, 3, 0xFF, 0xFF, 0x00],
            &[0x00, 0x00, 0x40, 0x00, 0x00, 0x01, 0x00, 0x00],
        ),
        TpmRc::TAG.with(Position::parameter(4))
    );
    // Oversized `keySign` (`len > Name::MAX_BYTES`) reports `TPM_RC_SIZE + P3`.
    let oversized_len = ((Name::MAX_BYTES as u16) + 1).to_be_bytes();
    assert_eq!(
        exec_raw_policy_authorize(
            &mut engine,
            &[oversized_len[0], oversized_len[1], 0xFF, 0xFF],
            &[],
        ),
        TpmRc::SIZE.with(Position::parameter(3))
    );

    // Valid `TPM_ST_DIGEST_VERIFIED` ticket succeeds!
    run_command(
        &PolicyAuthorize {
            policy_session: h_policy,
            approved_policy: Tpm2bDigest::new(&approved_policy).unwrap(),
            policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
            key_sign: auth_key_name.as_name(),
            check_ticket: TpmtTkVerified::DigestVerified(
                ticket_hierarchy,
                TpmiAlgHash::Sha384,
                Tpm2bDigest::new(&ticket_digest).unwrap(),
            ),
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    let mut ks_buf = [0u8; Name::MAX_BYTES];
    let ks_bytes = auth_key_name.as_name().to_bytes(&mut ks_buf);
    let step1 = sha256(&[
        &[0u8; 32],
        &TpmCc::PolicyAuthorize.code().to_be_bytes(),
        ks_bytes,
    ]);
    let expected = sha256(&[&step1, policy_ref]);
    assert_eq!(get_policy_digest(&mut engine, h_policy).unwrap(), expected);

    // Trial session skips ticket verification and produces identical digest.
    let (h_trial, _) = start_session(
        &mut engine,
        None,
        Handle::RH_NULL,
        &[0x22u8; 16],
        &[],
        TpmSe::Trial,
        None,
        TpmiAlgHash::Sha256,
    )
    .unwrap();
    run_command(
        &PolicyAuthorize {
            policy_session: h_trial,
            approved_policy: Tpm2bDigest::default(),
            policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
            key_sign: auth_key_name.as_name(),
            check_ticket: TpmtTkVerified::Verified(Handle::RH_NULL, Tpm2bDigest::default()),
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(get_policy_digest(&mut engine, h_trial).unwrap(), expected);

    // Also test `TPM_ST_VERIFIED` and `TPM_ST_MESSAGE_VERIFIED` tickets.
    let sh_proof = engine.state().nv.persistent.sh_proof;
    let cur = get_policy_digest(&mut engine, h_policy).unwrap();
    let verified_a_hash = sha256(&[&cur, policy_ref]); // keySign.nameAlg = SHA-256
    let mut mac_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let verified_mac = hmac::<RustCrypto>(
        PolicyPlatform::CONTEXT_INTEGRITY_HASH_ALG,
        &sh_proof,
        &[
            &TpmSt::VERIFIED.id().to_be_bytes(),
            &verified_a_hash,
            ks_bytes,
        ],
        &mut mac_buf,
    )
    .unwrap()
    .digest()
    .to_vec();
    run_command(
        &PolicyAuthorize {
            policy_session: h_policy,
            approved_policy: Tpm2bDigest::new(&cur).unwrap(),
            policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
            key_sign: auth_key_name.as_name(),
            check_ticket: TpmtTkVerified::Verified(
                Handle::RH_OWNER,
                Tpm2bDigest::new(&verified_mac).unwrap(),
            ),
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    let cur2 = get_policy_digest(&mut engine, h_policy).unwrap();
    let msg_mac = hmac::<RustCrypto>(
        PolicyPlatform::CONTEXT_INTEGRITY_HASH_ALG,
        &sh_proof,
        &[
            &TpmSt::MESSAGE_VERIFIED.id().to_be_bytes(),
            &cur2,
            policy_ref,
            ks_bytes,
        ],
        &mut mac_buf,
    )
    .unwrap()
    .digest()
    .to_vec();
    run_command(
        &PolicyAuthorize {
            policy_session: h_policy,
            approved_policy: Tpm2bDigest::new(&cur2).unwrap(),
            policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
            key_sign: auth_key_name.as_name(),
            check_ticket: TpmtTkVerified::MessageVerified(
                Handle::RH_OWNER,
                Tpm2bDigest::new(&msg_mac).unwrap(),
            ),
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
}

#[test]
fn policy_authorize_rejects_backend_unsupported_key_sign_hash_before_size() {
    let mut platform = common::TestPlatform::default();
    let mut state = State::<common::TestPlatform>::default();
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

    let h_trial = Handle(0x0300_0000);
    engine
        .state_mut()
        .sessions
        .insert(Session::new(
            h_trial,
            SessionKind::Trial(PolicyState::new(TpmiAlgHash::Sha256, 0, 0)),
        ))
        .unwrap();

    // `TestCrypto` omits `Sm3_256` (`type Sm3_256 = !`). A `keySign` starting with
    // `TPM_ALG_SM3_256` (`0x0012`) must fail with `TPM_RC_HASH + P3` regardless
    // of whether its length matches SM3-256's digest size (Part 3 §23.16.1).
    let sm3_id = tpm2::Alg::SM3_256.id().to_be_bytes();
    for total_len in [2usize, 3, 4, 33, 34, 35] {
        let mut params = Vec::new();
        params.extend_from_slice(&0u16.to_be_bytes()); // approvedPolicy
        params.extend_from_slice(&0u16.to_be_bytes()); // policyRef
        params.extend_from_slice(&(total_len as u16).to_be_bytes());
        params.extend_from_slice(&sm3_id);
        params.resize(params.len() + (total_len - 2), 0xAB);
        // Valid NULL `TPM_ST_VERIFIED` checkTicket.
        params.extend_from_slice(&TpmSt::VERIFIED.id().to_be_bytes());
        params.extend_from_slice(&Handle::RH_NULL.0.to_be_bytes());
        params.extend_from_slice(&0u16.to_be_bytes());

        let total = CommandHeader::MAX_SIZE + Handle::MAX_SIZE + params.len();
        let mut wire = Vec::with_capacity(total);
        let mut hdr = [0u8; CommandHeader::MAX_SIZE];
        CommandHeader {
            tag: TpmiStCommandTag::NoSessions,
            size: total as u32,
            code: TpmCc::PolicyAuthorize,
        }
        .marshal(&mut hdr);
        wire.extend_from_slice(&hdr);
        wire.extend_from_slice(&h_trial.0.to_be_bytes());
        wire.extend_from_slice(&params);

        assert_eq!(
            common::exec_rc(&mut engine, &wire),
            TpmRc::HASH.with(Position::parameter(3)),
            "total_len={total_len}"
        );
    }
}
