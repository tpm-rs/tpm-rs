mod common;

use core::cell::Cell;

use tpm2::commands::{
    HierarchyChangeAuth, NVDefineSpace, NVReadLock, NVWrite, PCRExtend, PolicyAuthValue,
    PolicyAuthorize, PolicyCommandCode, PolicyGetDigest, PolicyNV, PolicyOR, PolicyPCR,
    PolicyPassword, PolicyRestart, PolicySecret, PolicySigned, Shutdown, StartAuthSession, Startup,
    VerifyDigestSignature,
};
use tpm2::crypto::backend::{
    Cmac, Ecc, EccCurve, EdwardsCurve, Hash, Hmac, Mldsa, Mlkem, PrivateKey, Random, Rsa, Symmetric,
};
use tpm2::crypto::{
    Crypto, CryptoError, EccCoordBuffer, EccPrivateKey, EccPublicKey, MAX_SIGNATURE_BYTES,
    MldsaPrivateKey, MldsaPublicKey, MlkemPrivateKey, MlkemPubKeyBuffer, MlkemPublicKey,
    SignatureBuffer, hash, hmac, kdfa, kdfe,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    AlgSym, Command, CommandHeader, EntityHandle, Handle, Locality, Marshal, Name, NameBuf,
    NvHandle, ObjectHandle, ResponseHeader, Ticket, Tpm2b, Tpm2bAuth, Tpm2bDigest,
    Tpm2bEccParameter, Tpm2bEncryptedSecret, Tpm2bMaxNvBuffer, Tpm2bNonce, Tpm2bOperand,
    Tpm2bPublicKeyRsa, Tpm2bSignatureCtx, Tpm2bSignatureEddsa, Tpm2bSignatureMldsa, TpmCc,
    TpmEccCurve, TpmEo, TpmHt, TpmSe, TpmSt, TpmSu, TpmaNv, TpmaObject, TpmiAlgCipherMode,
    TpmiAlgHash, TpmiAlgSymMode, TpmiMldsaParms, TpmiMlkemParms, TpmiStCommandTag, TpmlDigest,
    TpmlDigestValues, TpmlElement, TpmlPcrSelection, TpmsEccParms, TpmsEccPoint,
    TpmsHashMldsaParms, TpmsMldsaParms, TpmsMlkemParms, TpmsNvPublic, TpmsPcrSelect,
    TpmsPcrSelection, TpmsSignatureEcc, TpmsSignatureHashMldsa, TpmsSignatureRsa, TpmtEccScheme,
    TpmtHa, TpmtHaBuf, TpmtKeyedHashScheme, TpmtSigScheme, TpmtSignature, TpmtSymDef,
    TpmtSymDefObject, TpmtTkAuth, TpmtTkVerified, Unmarshal, UnmarshalResponse,
};
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::{AuthBuf, KeyedHashSecret, LoadedObject, ObjectKey, SequenceType};
use tpm2_engine::pcr::PcClientSha256Pcrs;
use tpm2_engine::platform::{EvictData, FixedSlots, Platform};
use tpm2_engine::state::{PROOF_SIZE, PersistentData, PolicyState, Session, SessionKind, State};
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

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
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

fn exec_policy_signed(
    engine: &mut Engine<'_, PolicyPlatform>,
    cmd: &PolicySigned<'_>,
) -> Result<(Vec<u8>, Handle, Vec<u8>), TpmRc> {
    let mut params = [0u8; PolicySigned::MAX_SIZE];
    let param_len = cmd.marshal(&mut params);
    let total = CommandHeader::MAX_SIZE + 2 * Handle::MAX_SIZE + param_len;
    let mut wire = Vec::with_capacity(total);
    let mut hdr = [0u8; CommandHeader::MAX_SIZE];
    CommandHeader {
        tag: TpmiStCommandTag::NoSessions,
        size: total as u32,
        code: PolicySigned::CMD_CODE,
    }
    .marshal(&mut hdr);
    wire.extend_from_slice(&hdr);
    wire.extend_from_slice(&cmd.auth_object.handle.0.to_be_bytes());
    wire.extend_from_slice(&cmd.policy_session.0.to_be_bytes());
    wire.extend_from_slice(&params[..param_len]);

    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let out = engine.execute_command(Locality::ZERO, &wire, &mut rsp_buf);
    let mut cursor: &[u8] = out;
    let rsp_hdr = ResponseHeader::unmarshal(&mut cursor).unwrap();
    rsp_hdr.rc?;
    let rsp = tpm2::commands::responses::PolicySigned::unmarshal((), &mut cursor).unwrap();
    assert!(cursor.is_empty());
    assert_eq!(rsp.policy_ticket.tag(), TpmSt::AUTH_SIGNED);
    Ok((
        rsp.timeout.as_slice().to_vec(),
        rsp.policy_ticket.hierarchy(),
        rsp.policy_ticket.digest().as_slice().to_vec(),
    ))
}

fn startup(engine: &mut Engine<'_, PolicyPlatform>, su: TpmSu) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Startup { startup_type: su }, engine, &mut rsp).unwrap();
}

fn shutdown(engine: &mut Engine<'_, PolicyPlatform>, su: TpmSu) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Shutdown { shutdown_type: su }, engine, &mut rsp).unwrap();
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
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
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

fn make_mldsa_key(
    handle: Handle,
    hierarchy: Handle,
    parameter_set: TpmiMldsaParms,
    prehash: Option<TpmiAlgHash>,
    attrs: TpmaObject,
) -> (LoadedObject<RustCrypto>, MldsaPrivateKey<RustCrypto>) {
    let mut rng = <RustCrypto as Random>::Rng::default();
    let priv_key = MldsaPrivateKey::<RustCrypto>::generate(&mut rng, parameter_set).unwrap();
    let mut pk_buf = [0u8; TpmiMldsaParms::MAX_PUB_KEY_BYTES];
    let pk = priv_key.public(&mut pk_buf).unwrap();
    let pub_key = MldsaPublicKey::<RustCrypto>::load(parameter_set, pk)
        .unwrap()
        .unwrap();
    let key = match prehash {
        None => ObjectKey::Mldsa {
            parms: TpmsMldsaParms {
                parameter_set,
                allow_external_mu: false,
            },
            public: pub_key,
            private: None,
        },
        Some(hash_alg) => ObjectKey::HashMldsa {
            parms: TpmsHashMldsaParms {
                parameter_set,
                hash_alg,
            },
            public: pub_key,
            private: None,
        },
    };
    let obj = LoadedObject {
        handle,
        hierarchy,
        object_attributes: attrs,
        name_alg: TpmiAlgHash::Sha256,
        name: make_name(handle.0 as u8, TpmiAlgHash::Sha256),
        qualified_name: make_name((handle.0 as u8).wrapping_add(0x60), TpmiAlgHash::Sha256),
        auth_value: AuthBuf::default(),
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key,
    };
    (obj, priv_key)
}

#[allow(clippy::too_many_arguments)]
fn expected_auth_ticket_hmac(
    proof: &[u8; PROOF_SIZE],
    tag: TpmSt,
    cp_hash_a: &[u8],
    policy_ref: &[u8],
    entity_name: &[u8],
    auth_timeout: u64,
    time_epoch: u32,
    expires_on_reset: bool,
    total_reset_count: u64,
) -> Vec<u8> {
    let tag_bytes = tag.id().to_be_bytes();
    let timeout_masked = (auth_timeout & !(1u64 << 63)).to_be_bytes();
    let epoch_bytes = time_epoch.to_be_bytes();
    let reset_bytes = total_reset_count.to_be_bytes();
    let mut parts: Vec<&[u8]> = vec![
        &tag_bytes,
        cp_hash_a,
        policy_ref,
        entity_name,
        &timeout_masked,
    ];
    if auth_timeout != 0 {
        parts.push(&epoch_bytes);
        if expires_on_reset {
            parts.push(&reset_bytes);
        }
    }
    let mut out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    hmac::<RustCrypto>(
        PolicyPlatform::CONTEXT_INTEGRITY_HASH_ALG,
        proof,
        &parts,
        &mut out,
    )
    .unwrap()
    .digest()
    .to_vec()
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
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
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
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::KeyedHash {
                scheme: None,
                unique: Default::default(),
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
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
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

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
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
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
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
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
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

#[test]
fn policy_secret_entities_timeouts_tickets_and_epoch() {
    let mut platform = PolicyPlatform {
        now_ms: Cell::new(10_250),
    };
    let mut state = new_provisioned_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);
    let epoch1 = engine.state().nv.persistent.time_epoch;
    let total_resets = engine.state().nv.persistent.total_reset_count;
    let sh_proof = engine.state().nv.persistent.sh_proof;
    let null_proof = engine.state().nv.reset.null_proof;

    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    // Set Owner auth to `"secret-pw"`.
    run_command_with_sessions(
        &HierarchyChangeAuth {
            auth_handle: Handle::RH_OWNER,
            new_auth: Tpm2bAuth::new(b"secret-pw").unwrap(),
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    let (h_policy, nonce_tpm) = start_session(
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

    let cp_hash = [0x55u8; 32];
    let policy_ref = b"sec-ref";

    // Wrong password -> BAD_AUTH + S1.
    assert_eq!(
        run_command_with_sessions(
            &PolicySecret {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::new(&nonce_tpm).unwrap(),
                cp_hash_a: Tpm2bDigest::new(&cp_hash).unwrap(),
                policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
                expiration: -10,
            },
            PasswordSession::new(b"wrong").unwrap(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1))))
    );

    // Wrong nonceTPM -> VALUE + P1 (Part 3 §23.2.2 item 1).
    assert_eq!(
        run_command_with_sessions(
            &PolicySecret {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::new(&[0xFFu8; 16]).unwrap(),
                cp_hash_a: Tpm2bDigest::default(),
                policy_ref: Tpm2bNonce::default(),
                expiration: 0,
            },
            PasswordSession::new(b"secret-pw").unwrap(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
    );

    // Valid PolicySecret with negative expiration (-10s relative to start_time = 0)
    // and cpHashA -> returns 8-byte timeout + TpmtTkAuth::Secret ticket.
    let out = run_command_with_sessions(
        &PolicySecret {
            auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
            policy_session: h_policy,
            nonce_tpm: Tpm2bNonce::new(&nonce_tpm).unwrap(),
            cp_hash_a: Tpm2bDigest::new(&cp_hash).unwrap(),
            policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
            expiration: -10,
        },
        PasswordSession::new(b"secret-pw").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let expected_timeout = 10_000u64; // start_time (0) + 10 * 1000
    assert_eq!(out.timeout.as_slice(), &expected_timeout.to_be_bytes());
    let expected_mac = expected_auth_ticket_hmac(
        &sh_proof,
        TpmSt::AUTH_SECRET,
        &cp_hash,
        policy_ref,
        &Handle::RH_OWNER.0.to_be_bytes(),
        expected_timeout,
        epoch1,
        false,
        total_resets,
    );
    assert_eq!(
        out.policy_ticket,
        TpmtTkAuth::Secret(Handle::RH_OWNER, Tpm2bDigest::new(&expected_mac).unwrap())
    );

    // Verify two-step policyDigest matches Trial session.
    let step1 = sha256(&[
        &[0u8; 32],
        &TpmCc::PolicySecret.code().to_be_bytes(),
        &Handle::RH_OWNER.0.to_be_bytes(),
    ]);
    let expected_digest = sha256(&[&step1, policy_ref]);
    assert_eq!(
        get_policy_digest(&mut engine, h_policy).unwrap(),
        expected_digest
    );

    let trial_out = run_command_with_sessions(
        &PolicySecret {
            auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
            policy_session: h_trial,
            nonce_tpm: Tpm2bNonce::default(),
            cp_hash_a: Tpm2bDigest::default(),
            policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
            expiration: -10,
        },
        PasswordSession::new(b"secret-pw").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert!(trial_out.timeout.as_slice().is_empty());
    assert_eq!(
        trial_out.policy_ticket,
        TpmtTkAuth::Secret(Handle::RH_NULL, Tpm2bDigest::default())
    );
    assert_eq!(
        get_policy_digest(&mut engine, h_trial).unwrap(),
        expected_digest
    );

    // Conflicting cpHashA -> CPHASH; wrong length -> SIZE + P2.
    assert_eq!(
        run_command_with_sessions(
            &PolicySecret {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::default(),
                cp_hash_a: Tpm2bDigest::new(&[0x66u8; 32]).unwrap(),
                policy_ref: Tpm2bNonce::default(),
                expiration: 0,
            },
            PasswordSession::new(b"secret-pw").unwrap(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::CPHASH))
    );
    assert_eq!(
        run_command_with_sessions(
            &PolicySecret {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::default(),
                cp_hash_a: Tpm2bDigest::new(&[0x66u8; 16]).unwrap(),
                policy_ref: Tpm2bNonce::default(),
                expiration: 0,
            },
            PasswordSession::new(b"secret-pw").unwrap(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(2))))
    );

    // Empty nonceTPM + negative expiration = i32::MIN (handles abs without overflow,
    // sets expiresOnReset bit 63, includes totalResetCount in ticket HMAC).
    let h_seq = Handle(0x8000_000A);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_seq,
            hierarchy: Handle::RH_NULL,
            object_attributes: TpmaObject::empty(),
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::Empty,
            qualified_name: NameBuf::Empty,
            auth_value: AuthBuf::from_slice(b"seqpw").unwrap(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: Some(SequenceType::Hash),
            key: ObjectKey::Sym {
                parms: tpm2::TpmtSymDefObject {
                    alg: tpm2::AlgSym::Aes128,
                    mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
                },
                unique: Default::default(),
                key: None,
            },
        })
        .unwrap();
    let seq_out = run_command_with_sessions(
        &PolicySecret {
            auth_handle: EntityHandle::Empty(h_seq),
            policy_session: h_policy,
            nonce_tpm: Tpm2bNonce::default(),
            cp_hash_a: Tpm2bDigest::new(&cp_hash).unwrap(),
            policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
            expiration: i32::MIN,
        },
        PasswordSession::new(b"seqpw").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    // time_ms = 0 so time_ms % 1000 = 0; auth_timeout = 2^31 * 1000.
    let min_timeout = (1u64 << 31) * 1000;
    let encoded_min = (min_timeout | (1u64 << 63)).to_be_bytes();
    assert_eq!(seq_out.timeout.as_slice(), &encoded_min);
    let expected_seq_mac = expected_auth_ticket_hmac(
        &null_proof,
        TpmSt::AUTH_SECRET,
        &cp_hash,
        policy_ref,
        &[], // sequence object has empty Name
        min_timeout,
        epoch1,
        true,
        total_resets,
    );
    assert_eq!(
        seq_out.policy_ticket,
        TpmtTkAuth::Secret(
            Handle::RH_NULL,
            Tpm2bDigest::new(&expected_seq_mac).unwrap()
        )
    );

    // Ordinary object with `USER_WITH_AUTH` clear -> POLICY_FAIL + S1 (Part 3 §5.6 item 7.1),
    // while public-only object -> AUTH_UNAVAILABLE (Part 3 §5.6 item 1).
    let h_no_user = Handle(0x8000_000B);
    let (no_user_obj, _) = make_ecdsa_key(
        h_no_user,
        Handle::RH_OWNER,
        TpmEccCurve::NistP256,
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
        TpmaObject::SIGN_ENCRYPT,
        true,
        b"objpw",
    );
    engine.state_mut().objects.insert(no_user_obj).unwrap();
    assert_eq!(
        run_command_with_sessions(
            &PolicySecret {
                auth_handle: EntityHandle::Handle(h_no_user),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::default(),
                cp_hash_a: Tpm2bDigest::default(),
                policy_ref: Tpm2bNonce::default(),
                expiration: 0,
            },
            PasswordSession::new(b"objpw").unwrap(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(
            TpmRc::POLICY_FAIL.with(Position::session(1))
        ))
    );

    let h_pub_only = Handle(0x8000_000C);
    let (pub_only_obj, _) = make_ecdsa_key(
        h_pub_only,
        Handle::RH_OWNER,
        TpmEccCurve::NistP256,
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        false,
        b"objpw",
    );
    engine.state_mut().objects.insert(pub_only_obj).unwrap();
    assert_eq!(
        run_command_with_sessions(
            &PolicySecret {
                auth_handle: EntityHandle::Handle(h_pub_only),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::default(),
                cp_hash_a: Tpm2bDigest::default(),
                policy_ref: Tpm2bNonce::default(),
                expiration: 0,
            },
            PasswordSession::new(b"objpw").unwrap(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE))
    );

    // FW-limited and SVN-limited objects requesting a ticket (`expiration < 0`) must
    // fail closed with FW_LIMITED / SVN_LIMITED + H1 without mutating policyDigest
    // (Part 1 §11.5 & §41.6, Part 2 §10.6.6, Part 3 §23.2.5).
    for (handle, hierarchy, expected_rc) in [
        (
            Handle(0x8000_000D),
            Handle::RH_FW_OWNER,
            TpmRc::FW_LIMITED.with(Position::handle(1)),
        ),
        (
            Handle(0x8000_000E),
            Handle(Handle::RH_SVN_OWNER_BASE.0 + 1),
            TpmRc::SVN_LIMITED.with(Position::handle(1)),
        ),
    ] {
        let (lim_obj, _) = make_ecdsa_key(
            handle,
            hierarchy,
            TpmEccCurve::NistP256,
            Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
            TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            true,
            b"limpw",
        );
        engine.state_mut().objects.insert(lim_obj).unwrap();
        let before = get_policy_digest(&mut engine, h_policy).unwrap();
        assert_eq!(
            run_command_with_sessions(
                &PolicySecret {
                    auth_handle: EntityHandle::Handle(handle),
                    policy_session: h_policy,
                    nonce_tpm: Tpm2bNonce::new(&nonce_tpm).unwrap(),
                    cp_hash_a: Tpm2bDigest::new(&cp_hash).unwrap(),
                    policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
                    expiration: -10,
                },
                PasswordSession::new(b"limpw").unwrap(),
                &mut engine,
                &mut rsp,
            ),
            Err(ClientError::Tpm(expected_rc))
        );
        assert_eq!(get_policy_digest(&mut engine, h_policy).unwrap(), before);
    }

    // Advance platform time past 10_000ms -> expiration of 5s from start_time=0 fails EXPIRED + P4.
    engine
        .platform()
        .now_ms
        .set(engine.platform().now_ms.get() + 15_000);
    assert_eq!(
        run_command_with_sessions(
            &PolicySecret {
                auth_handle: EntityHandle::Handle(Handle::RH_OWNER),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::new(&nonce_tpm).unwrap(),
                cp_hash_a: Tpm2bDigest::default(),
                policy_ref: Tpm2bNonce::default(),
                expiration: 5,
            },
            PasswordSession::new(b"secret-pw").unwrap(),
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(
            TpmRc::EXPIRED.with(Position::parameter(4))
        ))
    );

    // Power cycle (Shutdown(STATE) + Engine::init + Startup(STATE)) advances `time_epoch`.
    shutdown(&mut engine, TpmSu::State);
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::State);
    assert_eq!(
        engine.state().nv.persistent.time_epoch,
        epoch1.wrapping_add(1)
    );
}

#[test]
fn policy_signed_asymmetric_keys_tickets_and_364_restrictions() {
    let mut platform = PolicyPlatform::default();
    let mut state = new_provisioned_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);
    let epoch = engine.state().nv.persistent.time_epoch;
    let total_resets = engine.state().nv.persistent.total_reset_count;
    let sh_proof = engine.state().nv.persistent.sh_proof;

    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let mut rng = <RustCrypto as Random>::Rng::default();

    // Load public-only ECDSA P-256, Ed25519 (EdDSA), pure ML-DSA-44, and HashML-DSA-44 keys.
    let h_ec = Handle(0x8000_0001);
    let (ec_obj, ec_priv) = make_ecdsa_key(
        h_ec,
        Handle::RH_OWNER,
        TpmEccCurve::NistP256,
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
        TpmaObject::SIGN_ENCRYPT,
        false, // public-only signing key MUST work for PolicySigned!
        b"",
    );
    let ec_name = ec_obj.name.clone();
    engine.state_mut().objects.insert(ec_obj).unwrap();

    let h_ed = Handle(0x8000_0002);
    let (ed_obj, ed_priv) = make_ecdsa_key(
        h_ed,
        Handle::RH_OWNER,
        TpmEccCurve::Curve25519,
        Some(TpmtEccScheme::Eddsa),
        TpmaObject::SIGN_ENCRYPT,
        false,
        b"",
    );
    engine.state_mut().objects.insert(ed_obj).unwrap();

    let h_mldsa = Handle(0x8000_0003);
    let (mldsa_obj, mldsa_priv) = make_mldsa_key(
        h_mldsa,
        Handle::RH_OWNER,
        TpmiMldsaParms::Mldsa44,
        None,
        TpmaObject::SIGN_ENCRYPT,
    );
    engine.state_mut().objects.insert(mldsa_obj).unwrap();

    let h_hmldsa = Handle(0x8000_0004);
    let (hmldsa_obj, hmldsa_priv) = make_mldsa_key(
        h_hmldsa,
        Handle::RH_OWNER,
        TpmiMldsaParms::Mldsa44,
        Some(TpmiAlgHash::Sha256),
        TpmaObject::SIGN_ENCRYPT,
    );
    engine.state_mut().objects.insert(hmldsa_obj).unwrap();

    let (h_policy, nonce_tpm) = start_session(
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

    let cp_hash = [0x33u8; 32];
    let policy_ref = b"signed-ref";
    let expiration: i32 = -30;
    let exp_bytes = expiration.to_be_bytes();
    let tbs_digest = sha256(&[&nonce_tpm, &exp_bytes, &cp_hash, policy_ref]);

    // 1. ECDSA P-256 PolicySigned + ticket verification + Trial parity.
    let mut sig_buf: SignatureBuffer = [0u8; MAX_SIGNATURE_BYTES];
    let ec_sig = ec_priv
        .sign(
            &mut rng,
            TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256),
            &tbs_digest,
            &mut sig_buf,
        )
        .unwrap();
    let (out_timeout, out_ticket_hier, out_ticket_digest) = exec_policy_signed(
        &mut engine,
        &PolicySigned {
            auth_object: obj_handle(h_ec),
            policy_session: h_policy,
            nonce_tpm: Tpm2bNonce::new(&nonce_tpm).unwrap(),
            cp_hash_a: Tpm2bDigest::new(&cp_hash).unwrap(),
            policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
            expiration,
            auth: ec_sig,
        },
    )
    .unwrap();
    let expected_timeout = 30_000u64;
    assert_eq!(out_timeout.as_slice(), &expected_timeout.to_be_bytes());
    let mut name_buf = [0u8; Name::MAX_BYTES];
    let ec_name_bytes = ec_name.as_name().to_bytes(&mut name_buf);
    let expected_mac = expected_auth_ticket_hmac(
        &sh_proof,
        TpmSt::AUTH_SIGNED,
        &cp_hash,
        policy_ref,
        ec_name_bytes,
        expected_timeout,
        epoch,
        false,
        total_resets,
    );
    assert_eq!(out_ticket_hier, Handle::RH_OWNER);
    assert_eq!(out_ticket_digest, expected_mac);

    let step1 = sha256(&[
        &[0u8; 32],
        &TpmCc::PolicySigned.code().to_be_bytes(),
        ec_name_bytes,
    ]);
    let expected_digest = sha256(&[&step1, policy_ref]);
    assert_eq!(
        get_policy_digest(&mut engine, h_policy).unwrap(),
        expected_digest
    );

    // Trial session produces identical digest with dummy signature.
    let dummy_sig = TpmtSignature::Hmac(TpmtHa::Sha256(&[0u8; 32]));
    let (trial_timeout, trial_hier, trial_digest) = exec_policy_signed(
        &mut engine,
        &PolicySigned {
            auth_object: obj_handle(h_ec),
            policy_session: h_trial,
            nonce_tpm: Tpm2bNonce::default(),
            cp_hash_a: Tpm2bDigest::default(),
            policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
            expiration,
            auth: dummy_sig,
        },
    )
    .unwrap();
    assert!(trial_timeout.is_empty());
    assert_eq!(trial_hier, Handle::RH_NULL);
    assert!(trial_digest.is_empty());
    assert_eq!(
        get_policy_digest(&mut engine, h_trial).unwrap(),
        expected_digest
    );

    // Corrupted signature -> POLICY_FAIL (Part 3 §23.3.1); wrong scheme (HMAC sig) -> SCHEME + P5.
    assert_eq!(
        exec_policy_signed(
            &mut engine,
            &PolicySigned {
                auth_object: obj_handle(h_ec),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::new(&nonce_tpm).unwrap(),
                cp_hash_a: Tpm2bDigest::new(&cp_hash).unwrap(),
                policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
                expiration,
                auth: dummy_sig,
            },
        ),
        Err(TpmRc::SCHEME.with(Position::parameter(5)))
    );
    let bad_tbs = sha256(&[b"wrong message"]);
    let mut bad_sig_buf: SignatureBuffer = [0u8; MAX_SIGNATURE_BYTES];
    let bad_ec_sig = ec_priv
        .sign(
            &mut rng,
            TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256),
            &bad_tbs,
            &mut bad_sig_buf,
        )
        .unwrap();
    assert_eq!(
        exec_policy_signed(
            &mut engine,
            &PolicySigned {
                auth_object: obj_handle(h_ec),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::new(&nonce_tpm).unwrap(),
                cp_hash_a: Tpm2bDigest::new(&cp_hash).unwrap(),
                policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
                expiration,
                auth: bad_ec_sig,
            },
        ),
        Err(TpmRc::POLICY_FAIL.to_rc())
    );

    // 2. Ed25519 (pure EdDSA) PolicySigned.
    run_command(
        &PolicyRestart {
            session_handle: h_policy,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let mut ed_sig_buf: SignatureBuffer = [0u8; MAX_SIGNATURE_BYTES];
    let ed_sig = ed_priv
        .sign_message(
            &[&nonce_tpm, &exp_bytes, &cp_hash, policy_ref],
            &mut ed_sig_buf,
        )
        .unwrap();
    exec_policy_signed(
        &mut engine,
        &PolicySigned {
            auth_object: obj_handle(h_ed),
            policy_session: h_policy,
            nonce_tpm: Tpm2bNonce::new(&nonce_tpm).unwrap(),
            cp_hash_a: Tpm2bDigest::new(&cp_hash).unwrap(),
            policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
            expiration,
            auth: ed_sig,
        },
    )
    .unwrap();

    // 3. Pure ML-DSA-44 PolicySigned (signs raw `toBeSigned` message with empty context).
    let mut mldsa_sig_buf: SignatureBuffer = [0u8; MAX_SIGNATURE_BYTES];
    let mldsa_sig = mldsa_priv
        .sign_message(
            &mut rng,
            &[],
            &[&nonce_tpm, &exp_bytes, &cp_hash, policy_ref],
            &mut mldsa_sig_buf,
        )
        .unwrap();
    exec_policy_signed(
        &mut engine,
        &PolicySigned {
            auth_object: obj_handle(h_mldsa),
            policy_session: h_policy,
            nonce_tpm: Tpm2bNonce::new(&nonce_tpm).unwrap(),
            cp_hash_a: Tpm2bDigest::new(&cp_hash).unwrap(),
            policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
            expiration,
            auth: mldsa_sig,
        },
    )
    .unwrap();

    // 4. HashML-DSA-44 PolicySigned (signs SHA-256 pre-hash of `toBeSigned`).
    let mut hmldsa_sig_buf: SignatureBuffer = [0u8; MAX_SIGNATURE_BYTES];
    let hmldsa_sig = hmldsa_priv
        .sign_prehash(
            &mut rng,
            TpmiAlgHash::Sha256,
            &[],
            &tbs_digest,
            &mut hmldsa_sig_buf,
        )
        .unwrap();
    exec_policy_signed(
        &mut engine,
        &PolicySigned {
            auth_object: obj_handle(h_hmldsa),
            policy_session: h_policy,
            nonce_tpm: Tpm2bNonce::new(&nonce_tpm).unwrap(),
            cp_hash_a: Tpm2bDigest::new(&cp_hash).unwrap(),
            policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
            expiration,
            auth: hmldsa_sig,
        },
    )
    .unwrap();

    // 5. #364 restrictions & Part 3 §23.1 / §23.3.1 trial-session & check ordering:
    //    - KeyedHash (HMAC) key rejected with KEY + H1 on non-trial `h_policy`,
    //      but succeeds on trial `h_trial` (updating policyDigest with a NULL ticket).
    let h_kh = Handle(0x8000_0005);
    let kh_name = make_name(5, TpmiAlgHash::Sha256);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_kh,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT,
            name_alg: TpmiAlgHash::Sha256,
            name: kh_name.clone(),
            qualified_name: make_name(0x45, TpmiAlgHash::Sha256),
            auth_value: AuthBuf::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::KeyedHash {
                scheme: Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
                unique: Default::default(),
                secret: KeyedHashSecret::new(b"hmac-key"),
            },
        })
        .unwrap();
    assert_eq!(
        exec_policy_signed(
            &mut engine,
            &PolicySigned {
                auth_object: obj_handle(h_kh),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::default(),
                cp_hash_a: Tpm2bDigest::default(),
                policy_ref: Tpm2bNonce::default(),
                expiration: 0,
                auth: dummy_sig,
            },
        ),
        Err(TpmRc::KEY.with(Position::handle(1)))
    );

    let trial_before = get_policy_digest(&mut engine, h_trial).unwrap();
    let (kh_trial_timeout, kh_trial_hier, kh_trial_digest) = exec_policy_signed(
        &mut engine,
        &PolicySigned {
            auth_object: obj_handle(h_kh),
            policy_session: h_trial,
            nonce_tpm: Tpm2bNonce::default(),
            cp_hash_a: Tpm2bDigest::default(),
            policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
            expiration: -10,
            auth: dummy_sig,
        },
    )
    .unwrap();
    assert!(kh_trial_timeout.is_empty());
    assert_eq!(kh_trial_hier, Handle::RH_NULL);
    assert!(kh_trial_digest.is_empty());
    let mut kh_name_buf = [0u8; Name::MAX_BYTES];
    let kh_name_bytes = kh_name.as_name().to_bytes(&mut kh_name_buf);
    let kh_step1 = sha256(&[
        &trial_before,
        &TpmCc::PolicySigned.code().to_be_bytes(),
        kh_name_bytes,
    ]);
    assert_eq!(
        get_policy_digest(&mut engine, h_trial).unwrap(),
        sha256(&[&kh_step1, policy_ref])
    );

    //    - On `h_policy`, parameter checks (`nonceTPM`, `expiration`, `cpHashA`)
    //      take precedence over `H1` key validation (Part 3 §23.3.1).
    assert_eq!(
        exec_policy_signed(
            &mut engine,
            &PolicySigned {
                auth_object: obj_handle(h_kh),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::new(&[0xFFu8; 16]).unwrap(),
                cp_hash_a: Tpm2bDigest::default(),
                policy_ref: Tpm2bNonce::default(),
                expiration: 0,
                auth: dummy_sig,
            },
        ),
        Err(TpmRc::VALUE.with(Position::parameter(1)))
    );
    assert_eq!(
        exec_policy_signed(
            &mut engine,
            &PolicySigned {
                auth_object: obj_handle(h_kh),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::default(),
                cp_hash_a: Tpm2bDigest::new(&[0xAAu8; 16]).unwrap(),
                policy_ref: Tpm2bNonce::default(),
                expiration: 0,
                auth: dummy_sig,
            },
        ),
        Err(TpmRc::SIZE.with(Position::parameter(2)))
    );
    engine.platform().now_ms.set(5_000);
    assert_eq!(
        exec_policy_signed(
            &mut engine,
            &PolicySigned {
                auth_object: obj_handle(h_kh),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::new(&nonce_tpm).unwrap(),
                cp_hash_a: Tpm2bDigest::default(),
                policy_ref: Tpm2bNonce::default(),
                expiration: 1,
                auth: dummy_sig,
            },
        ),
        Err(TpmRc::EXPIRED.with(Position::parameter(4)))
    );
    engine.platform().now_ms.set(0);

    //    - SM2 signing key rejected with SCHEME + H1 on non-trial `h_policy`
    //      (until SM2 `Z_A` curve-parameter hashing is implemented), while
    //      succeeding on trial `h_trial`.
    let h_sm2 = Handle(0x8000_000A);
    let (sm2_obj, _) = make_ecdsa_key(
        h_sm2,
        Handle::RH_OWNER,
        TpmEccCurve::SM2P256,
        Some(TpmtEccScheme::Sm2(TpmiAlgHash::Sha256)),
        TpmaObject::SIGN_ENCRYPT,
        false,
        b"",
    );
    engine.state_mut().objects.insert(sm2_obj).unwrap();
    assert_eq!(
        exec_policy_signed(
            &mut engine,
            &PolicySigned {
                auth_object: obj_handle(h_sm2),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::default(),
                cp_hash_a: Tpm2bDigest::default(),
                policy_ref: Tpm2bNonce::default(),
                expiration: 0,
                auth: dummy_sig,
            },
        ),
        Err(TpmRc::SCHEME.with(Position::handle(1)))
    );
    exec_policy_signed(
        &mut engine,
        &PolicySigned {
            auth_object: obj_handle(h_sm2),
            policy_session: h_trial,
            nonce_tpm: Tpm2bNonce::default(),
            cp_hash_a: Tpm2bDigest::default(),
            policy_ref: Tpm2bNonce::default(),
            expiration: 0,
            auth: dummy_sig,
        },
    )
    .unwrap();

    //    - Unimplemented (`ECDAA`/`ECSchnorr`) and backend-unsupported (`SM2` on
    //      `RustCrypto`) `cmd.auth` signature schemes are rejected with
    //      `TPM_RC_SCHEME + P5` at parameter-unmarshaling time on both Policy
    //      (even with bad `H1` / `P1`) and Trial sessions (Part 3 §5.8.2).
    let ecc_dummy = TpmsSignatureEcc {
        hash: TpmiAlgHash::Sha256,
        signature_r: Tpm2bEccParameter::new(&[1u8; 32]).unwrap(),
        signature_s: Tpm2bEccParameter::new(&[2u8; 32]).unwrap(),
    };
    for bad_sig in [
        TpmtSignature::Ecdaa(ecc_dummy),
        TpmtSignature::Ecschnorr(ecc_dummy),
        TpmtSignature::Sm2(ecc_dummy),
    ] {
        for sess in [h_policy, h_trial] {
            assert_eq!(
                exec_policy_signed(
                    &mut engine,
                    &PolicySigned {
                        auth_object: obj_handle(h_kh),
                        policy_session: sess,
                        nonce_tpm: Tpm2bNonce::new(&[0xFFu8; 16]).unwrap(),
                        cp_hash_a: Tpm2bDigest::default(),
                        policy_ref: Tpm2bNonce::default(),
                        expiration: 0,
                        auth: bad_sig,
                    },
                ),
                Err(TpmRc::SCHEME.with(Position::parameter(5)))
            );
        }
    }

    //    - Dual-use (SIGN_ENCRYPT | DECRYPT) -> ATTRIBUTES + H1.
    let h_dual = Handle(0x8000_0006);
    let (dual_obj, _) = make_ecdsa_key(
        h_dual,
        Handle::RH_OWNER,
        TpmEccCurve::NistP256,
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
        TpmaObject::SIGN_ENCRYPT | TpmaObject::DECRYPT,
        false,
        b"",
    );
    engine.state_mut().objects.insert(dual_obj).unwrap();
    assert_eq!(
        exec_policy_signed(
            &mut engine,
            &PolicySigned {
                auth_object: obj_handle(h_dual),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::default(),
                cp_hash_a: Tpm2bDigest::default(),
                policy_ref: Tpm2bNonce::default(),
                expiration: 0,
                auth: dummy_sig,
            },
        ),
        Err(TpmRc::ATTRIBUTES.with(Position::handle(1)))
    );

    //    - Deprecated `X509_SIGN` -> ATTRIBUTES + H1.
    let h_x509 = Handle(0x8000_0007);
    let (x509_obj, _) = make_ecdsa_key(
        h_x509,
        Handle::RH_OWNER,
        TpmEccCurve::NistP256,
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
        TpmaObject::SIGN_ENCRYPT | TpmaObject::X509_SIGN,
        false,
        b"",
    );
    engine.state_mut().objects.insert(x509_obj).unwrap();
    assert_eq!(
        exec_policy_signed(
            &mut engine,
            &PolicySigned {
                auth_object: obj_handle(h_x509),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::default(),
                cp_hash_a: Tpm2bDigest::default(),
                policy_ref: Tpm2bNonce::default(),
                expiration: 0,
                auth: dummy_sig,
            },
        ),
        Err(TpmRc::ATTRIBUTES.with(Position::handle(1)))
    );

    //    - Wildcard asymmetric scheme (`scheme == None`) -> SCHEME + H1.
    let h_wild = Handle(0x8000_0008);
    let (wild_obj, _) = make_ecdsa_key(
        h_wild,
        Handle::RH_OWNER,
        TpmEccCurve::NistP256,
        None,
        TpmaObject::SIGN_ENCRYPT,
        false,
        b"",
    );
    engine.state_mut().objects.insert(wild_obj).unwrap();
    assert_eq!(
        exec_policy_signed(
            &mut engine,
            &PolicySigned {
                auth_object: obj_handle(h_wild),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::default(),
                cp_hash_a: Tpm2bDigest::default(),
                policy_ref: Tpm2bNonce::default(),
                expiration: 0,
                auth: dummy_sig,
            },
        ),
        Err(TpmRc::SCHEME.with(Position::handle(1)))
    );

    //    - FW-limited key hierarchy when requesting ticket (`expiration < 0`) ->
    //      FW_LIMITED + H1 without mutating policyDigest.
    let h_fw = Handle(0x8000_0009);
    let (fw_obj, fw_priv) = make_ecdsa_key(
        h_fw,
        Handle::RH_FW_OWNER,
        TpmEccCurve::NistP256,
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
        TpmaObject::SIGN_ENCRYPT,
        false,
        b"",
    );
    engine.state_mut().objects.insert(fw_obj).unwrap();
    let before = get_policy_digest(&mut engine, h_policy).unwrap();
    let mut fw_sig_buf: SignatureBuffer = [0u8; MAX_SIGNATURE_BYTES];
    let fw_sig = fw_priv
        .sign(
            &mut rng,
            TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256),
            &tbs_digest,
            &mut fw_sig_buf,
        )
        .unwrap();
    assert_eq!(
        exec_policy_signed(
            &mut engine,
            &PolicySigned {
                auth_object: obj_handle(h_fw),
                policy_session: h_policy,
                nonce_tpm: Tpm2bNonce::new(&nonce_tpm).unwrap(),
                cp_hash_a: Tpm2bDigest::new(&cp_hash).unwrap(),
                policy_ref: Tpm2bNonce::new(policy_ref).unwrap(),
                expiration,
                auth: fw_sig,
            },
        ),
        Err(TpmRc::FW_LIMITED.with(Position::handle(1)))
    );
    assert_eq!(get_policy_digest(&mut engine, h_policy).unwrap(), before);
}

/// Partial crypto backend that enables SHA-256, SHA-384 (Hash only, NOT Hmac),
/// HMAC-SHA-256, and Ed25519, while disabling SHA-512, RSA, Weierstrass ECC,
/// Ed448, and ML-DSA, to verify `TPM2_PolicySigned` parameter-unmarshaling
/// checks on `cmd.auth` (`TPMT_SIGNATURE`, Part 2 §9.37 & Part 3 §5.8.2).
struct PartialSigCrypto;

impl Random for PartialSigCrypto {
    type Rng = <RustCrypto as Random>::Rng;
    type Drbg = <RustCrypto as Random>::Drbg;
}
impl Hash for PartialSigCrypto {
    type Sha1 = !;
    type Sha256 = <RustCrypto as Hash>::Sha256;
    type Sha384 = <RustCrypto as Hash>::Sha384;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Hmac for PartialSigCrypto {
    type Sha1 = !;
    type Sha256 = <RustCrypto as Hmac>::Sha256;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Cmac for PartialSigCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Symmetric for PartialSigCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Rsa for PartialSigCrypto {
    type Rsa1024 = !;
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}
struct DummyEd25519;

impl PrivateKey<32, 32, PartialSigCrypto> for DummyEd25519 {
    type PublicKey = DummyEd25519;

    fn generate(_: &mut <PartialSigCrypto as Random>::Rng, _: ()) -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn generate_deterministic(
        _: &mut <PartialSigCrypto as Random>::Drbg,
        _: (),
    ) -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn load(_: Self::PublicKey, _: &[u8; 32]) -> Result<Option<Self>, CryptoError> {
        Ok(None)
    }
    fn store(&self, _: &mut [u8; 32]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn as_public(&self) -> &Self::PublicKey {
        self
    }
    fn load_public(_: (), _: &[u8; 32]) -> Result<Option<Self::PublicKey>, CryptoError> {
        Ok(None)
    }
    fn store_public(_: &Self::PublicKey, _: &mut [u8; 32]) -> Result<(), CryptoError> {
        Ok(())
    }
}

impl EdwardsCurve<32, PartialSigCrypto> for DummyEd25519 {
    fn sign_message(
        &self,
        _: &[&[u8]],
        _: &mut [u8; 32],
        _: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        Ok(())
    }
    fn sign_prehash(
        &self,
        _: &[u8; 64],
        _: &mut [u8; 32],
        _: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        Ok(())
    }
    fn verify_message(
        _: &Self::PublicKey,
        _: &[&[u8]],
        _: &[u8; 32],
        _: &[u8; 32],
    ) -> Result<bool, CryptoError> {
        Ok(false)
    }
    fn verify_prehash(
        _: &Self::PublicKey,
        _: &[u8; 64],
        _: &[u8; 32],
        _: &[u8; 32],
    ) -> Result<bool, CryptoError> {
        Ok(false)
    }
}

struct DummyP256;

impl PrivateKey<64, 32, PartialSigCrypto> for DummyP256 {
    type PublicKey = DummyP256;

    fn generate(_: &mut <PartialSigCrypto as Random>::Rng, _: ()) -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn generate_deterministic(
        _: &mut <PartialSigCrypto as Random>::Drbg,
        _: (),
    ) -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn load(_: Self::PublicKey, _: &[u8; 32]) -> Result<Option<Self>, CryptoError> {
        Ok(None)
    }
    fn store(&self, _: &mut [u8; 32]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn as_public(&self) -> &Self::PublicKey {
        self
    }
    fn load_public(_: (), _: &[u8; 64]) -> Result<Option<Self::PublicKey>, CryptoError> {
        Ok(None)
    }
    fn store_public(_: &Self::PublicKey, _: &mut [u8; 64]) -> Result<(), CryptoError> {
        Ok(())
    }
}

impl EccCurve<32, 64, PartialSigCrypto> for DummyP256 {
    fn ecdh(
        &self,
        _: &Self::PublicKey,
        _: &mut [u8; 32],
        _: &mut [u8; 32],
    ) -> Result<Option<()>, CryptoError> {
        Ok(None)
    }
    fn sign(
        &self,
        _: &mut <PartialSigCrypto as Random>::Rng,
        _: &[u8],
        _: &mut [u8; 32],
        _: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        Ok(())
    }
    fn verify(
        _: &Self::PublicKey,
        _: &[u8],
        _: &[u8; 32],
        _: &[u8; 32],
    ) -> Result<bool, CryptoError> {
        Ok(false)
    }
}

impl Ecc for PartialSigCrypto {
    type NistP192 = !;
    type NistP224 = !;
    type NistP256 = DummyP256;
    type NistP384 = !;
    type NistP521 = !;
    type BNP256 = !;
    type BNP638 = !;
    type SM2P256 = !;
    type BpP256R1 = !;
    type BpP384R1 = !;
    type BpP512R1 = !;
    type Ed25519 = DummyEd25519;
    type Ed448 = !;
    type X25519 = !;
    type X448 = !;
}
impl Mldsa for PartialSigCrypto {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}
impl Mlkem for PartialSigCrypto {
    type Mlkem512 = !;
    type Mlkem768 = !;
    type Mlkem1024 = !;
}
impl Crypto for PartialSigCrypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        RustCrypto::ct_eq(a, b)
    }
}

#[derive(Default)]
struct PartialSigPlatform;

impl Platform for PartialSigPlatform {
    type Crypto = PartialSigCrypto;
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

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
    }
}

fn send_policy_signed_rc<P: Platform>(
    engine: &mut Engine<'_, P>,
    cmd: &PolicySigned<'_>,
) -> Result<(), TpmRc> {
    let mut params = [0u8; PolicySigned::MAX_SIZE];
    let param_len = cmd.marshal(&mut params);
    let total = CommandHeader::MAX_SIZE + 2 * Handle::MAX_SIZE + param_len;
    let mut wire = Vec::with_capacity(total);
    let mut hdr = [0u8; CommandHeader::MAX_SIZE];
    CommandHeader {
        tag: TpmiStCommandTag::NoSessions,
        size: total as u32,
        code: PolicySigned::CMD_CODE,
    }
    .marshal(&mut hdr);
    wire.extend_from_slice(&hdr);
    wire.extend_from_slice(&cmd.auth_object.handle.0.to_be_bytes());
    wire.extend_from_slice(&cmd.policy_session.0.to_be_bytes());
    wire.extend_from_slice(&params[..param_len]);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let out = engine.execute_command(Locality::ZERO, &wire, &mut rsp_buf);
    let mut cursor: &[u8] = out;
    let rsp_hdr = ResponseHeader::unmarshal(&mut cursor).unwrap();
    rsp_hdr.rc
}

#[test]
fn policy_signed_validates_signature_scheme_and_hash_at_unmarshal() {
    let mut platform = PartialSigPlatform;
    let mut state = State::<PartialSigPlatform>::default();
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

    let h_obj = Handle(0x8000_0001);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_obj,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT,
            name_alg: TpmiAlgHash::Sha256,
            name: make_name(1, TpmiAlgHash::Sha256),
            qualified_name: make_name(0x41, TpmiAlgHash::Sha256),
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
                key: None,
            },
        })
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

    let make_cmd = |auth| PolicySigned {
        auth_object: obj_handle(h_obj),
        policy_session: h_trial,
        nonce_tpm: Tpm2bNonce::default(),
        cp_hash_a: Tpm2bDigest::default(),
        policy_ref: Tpm2bNonce::default(),
        expiration: 0,
        auth,
    };

    let rsa_sig = TpmsSignatureRsa {
        hash: TpmiAlgHash::Sha256,
        sig: Tpm2bPublicKeyRsa::new(&[0u8; 256]).unwrap(),
    };
    let ecc_sig = TpmsSignatureEcc {
        hash: TpmiAlgHash::Sha256,
        signature_r: Tpm2bEccParameter::new(&[1u8; 32]).unwrap(),
        signature_s: Tpm2bEccParameter::new(&[2u8; 32]).unwrap(),
    };
    let ed_sig = Tpm2bSignatureEddsa::new(&[0u8; 64]).unwrap();
    let mldsa_sig = Tpm2bSignatureMldsa::new(&[0u8; 64]).unwrap();
    let hmldsa_sig = TpmsSignatureHashMldsa {
        hash: TpmiAlgHash::Sha256,
        signature: mldsa_sig,
    };

    // Backend-disabled asymmetric families fail with SCHEME + P5 on Trial
    // (including `HashEddsa` because `Sha512 = !` even though `Ed25519` is enabled).
    for sig in [
        TpmtSignature::Rsassa(rsa_sig),
        TpmtSignature::Rsapss(rsa_sig),
        TpmtSignature::Sm2(ecc_sig),
        TpmtSignature::Ecdaa(ecc_sig),
        TpmtSignature::Ecschnorr(ecc_sig),
        TpmtSignature::HashEddsa(ed_sig),
        TpmtSignature::Mldsa(mldsa_sig),
        TpmtSignature::HashMldsa(hmldsa_sig),
    ] {
        assert_eq!(
            send_policy_signed_rc(&mut engine, &make_cmd(sig)),
            Err(TpmRc::SCHEME.with(Position::parameter(5))),
            "expected SCHEME + P5 for {:?}",
            sig.sig_alg()
        );
    }

    // Supported asymmetric family (`Ecdsa` via `NistP256`) checks its embedded
    // hash: unsupported `Sha512` -> HASH + P5; supported `Sha256` -> SUCCESS on Trial.
    let ecc_sha512 = TpmsSignatureEcc {
        hash: TpmiAlgHash::Sha512,
        ..ecc_sig
    };
    assert_eq!(
        send_policy_signed_rc(&mut engine, &make_cmd(TpmtSignature::Ecdsa(ecc_sha512))),
        Err(TpmRc::HASH.with(Position::parameter(5)))
    );
    assert_eq!(
        send_policy_signed_rc(&mut engine, &make_cmd(TpmtSignature::Ecdsa(ecc_sig))),
        Ok(())
    );

    // `Ed25519` is supported -> pure `Eddsa` succeeds on Trial.
    assert_eq!(
        send_policy_signed_rc(&mut engine, &make_cmd(TpmtSignature::Eddsa(ed_sig))),
        Ok(())
    );

    // `Hmac::Sha384 = !` even though `Hash::Sha384` is supported -> HASH + P5.
    assert_eq!(
        send_policy_signed_rc(
            &mut engine,
            &make_cmd(TpmtSignature::Hmac(TpmtHa::Sha384(&[0u8; 48])))
        ),
        Err(TpmRc::HASH.with(Position::parameter(5)))
    );

    // `Hmac::Sha256` + `Hash::Sha256` are both supported -> SUCCESS on Trial.
    assert_eq!(
        send_policy_signed_rc(
            &mut engine,
            &make_cmd(TpmtSignature::Hmac(TpmtHa::Sha256(&[0u8; 32])))
        ),
        Ok(())
    );

    // On `TestCrypto` (all HMACs and Ed25519/Ed448 are `!`), both `Hmac` and
    // `Eddsa` fail with SCHEME + P5.
    let mut test_platform = common::TestPlatform::default();
    let mut test_state = State::<common::TestPlatform>::default();
    let mut test_engine = Engine::init(&mut test_platform, &mut test_state);
    run_command(
        &Startup {
            startup_type: TpmSu::Clear,
        },
        &mut test_engine,
        &mut rsp,
    )
    .unwrap();
    test_engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_obj,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT,
            name_alg: TpmiAlgHash::Sha256,
            name: make_name(1, TpmiAlgHash::Sha256),
            qualified_name: make_name(0x41, TpmiAlgHash::Sha256),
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
                key: None,
            },
        })
        .unwrap();
    test_engine
        .state_mut()
        .sessions
        .insert(Session::new(
            h_trial,
            SessionKind::Trial(PolicyState::new(TpmiAlgHash::Sha256, 0, 0)),
        ))
        .unwrap();
    for sig in [
        TpmtSignature::Hmac(TpmtHa::Sha256(&[0u8; 32])),
        TpmtSignature::Ecdsa(ecc_sig),
        TpmtSignature::Eddsa(ed_sig),
    ] {
        assert_eq!(
            send_policy_signed_rc(&mut test_engine, &make_cmd(sig)),
            Err(TpmRc::SCHEME.with(Position::parameter(5)))
        );
    }
}
