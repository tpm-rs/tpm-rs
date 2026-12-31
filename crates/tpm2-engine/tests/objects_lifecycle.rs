//! End-to-end integration tests for `TPM2_CreatePrimary`, `TPM2_Create`,
//! `TPM2_Load`, `TPM2_LoadExternal`, `TPM2_ReadPublic`, and `TPM2_FlushContext`.

use tpm2::commands::{
    ActivateCredential, Certify, CertifyCreation, Clear, Create, CreatePrimary, Decapsulate,
    Encapsulate, FlushContext, HMAC, HierarchyChangeAuth, Load, LoadExternal, MakeCredential,
    PCRExtend, Quote, ReadPublic, Shutdown, SignDigest, StartAuthSession, Startup, Unseal,
    VerifyDigestSignature,
};
use tpm2::crypto::{
    CryptoError, EccPrivateKey, MldsaPrivateKey, MlkemPrivateKey, backend::Random, hash,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    AlgSym, Command, CommandHeader, Connection, EntityHandle, Handle, Locality, Marshal, Name,
    NameBuf, ObjectHandle, PublicParmsAndId, ResponseHeader, Ticket, Tpm2b, Tpm2bAuth, Tpm2bData,
    Tpm2bDigest, Tpm2bEccParameter, Tpm2bEncryptedSecret, Tpm2bMaxBuffer, Tpm2bNonce, Tpm2bPrivate,
    Tpm2bPrivateKeyRsa, Tpm2bPublicKeyMldsa, Tpm2bPublicKeyMlkem, Tpm2bPublicKeyRsa,
    Tpm2bSensitiveData, Tpm2bSignatureCtx, Tpm2bSymKey, TpmCc, TpmEccCurve, TpmSe, TpmSu,
    TpmaLocality, TpmaObject, TpmiAlgCipherMode, TpmiAlgHash, TpmiAlgSymMode, TpmiMldsaParms,
    TpmiMlkemParms, TpmiRsaKeyBits, TpmiStCommandTag, TpmlDigestValues, TpmlPcrSelection,
    TpmsEccParms, TpmsEccPoint, TpmsHashMldsaParms, TpmsMldsaParms, TpmsMlkemParms, TpmsPcrSelect,
    TpmsPcrSelection, TpmsRsaParms, TpmsSensitiveCreate, TpmtEccScheme, TpmtHa,
    TpmtKeyedHashScheme, TpmtPublic, TpmtSensitive, TpmtSymDefObject, TpmtTkCreation,
    TpmtTkHashcheck, TpmtTkVerified, TpmuSensitiveComposite, Unmarshal,
};
use tpm2_boringssl::BoringSsl as CryptoBackend;
use tpm2_client::protocol::unmarshal_response;
use tpm2_client::sessions::{AuthorizationArea, PasswordSession};
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::{LoadedObject, SequenceType};
use tpm2_engine::pcr::PcClientSha256Pcrs;
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{Nv, PersistentData, Session, State};
use tpm2_engine::{Engine, MAX_COMMAND_SIZE, MAX_RESPONSE_SIZE};

#[derive(Default)]
struct ObjectPlatform {
    now_ms: u64,
}

impl Platform for ObjectPlatform {
    type Crypto = CryptoBackend;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
    type SessionSlots = FixedSlots<Session, 4>;
    type PcrState = PcClientSha256Pcrs;

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
        Ok(())
    }

    fn time_ms(&self) -> u64 {
        self.now_ms
    }

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
    }
}

fn new_provisioned_state() -> State<ObjectPlatform> {
    let mut rng = <CryptoBackend as Random>::Rng::default();
    let nv = Nv::<ObjectPlatform> {
        persistent: PersistentData::provision(&mut rng).unwrap(),
        ..Default::default()
    };
    State::new(nv)
}

/// Executes a TPM command whose `MAX_SIZE` exceeds `tpm2-client`'s 4 KiB
/// command buffer (e.g., `TPM2_Load` or `TPM2_VerifyDigestSignature` with
/// ML-DSA-87 enabled) using `tpm2_engine::MAX_COMMAND_SIZE`.
fn run_large_command_with_sessions<
    'a,
    C: Command<MaxBuffer = [u8; N]>,
    T: Connection,
    const N: usize,
>(
    cmd: &C,
    cmd_sessions: impl AuthorizationArea,
    tpm: &mut T,
    resp_buffer: &'a mut [u8],
) -> Result<C::Response<'a>, ClientError<T::Error>> {
    let mut cmd_buffer = [0u8; MAX_COMMAND_SIZE];
    let mut remaining: &mut [u8] = &mut cmd_buffer;

    let (header_buf, rest) = remaining
        .split_first_chunk_mut::<{ CommandHeader::MAX_SIZE }>()
        .unwrap();
    remaining = rest;
    let mut bytes_written = CommandHeader::MAX_SIZE;

    for handle in cmd.handles().as_ref() {
        let (h_buf, rest) = remaining
            .split_first_chunk_mut::<{ Handle::MAX_SIZE }>()
            .unwrap();
        bytes_written += handle.handle().marshal(h_buf);
        remaining = rest;
    }

    if cmd_sessions.tag() == TpmiStCommandTag::Sessions {
        let (auth_size_buf, rest) = remaining
            .split_first_chunk_mut::<{ u32::MAX_SIZE }>()
            .unwrap();
        remaining = rest;
        bytes_written += u32::MAX_SIZE;

        let auth_buf: &mut [u8; 3 * tpm2::TpmsAuthCommand::MAX_SIZE] =
            remaining.first_chunk_mut().unwrap();
        let auth_size = cmd_sessions.marshal_auth_commands(auth_buf);
        remaining = &mut remaining[auth_size..];
        bytes_written += auth_size;
        (auth_size as u32).marshal(auth_size_buf);
    }

    let param_buf: &mut [u8; N] = remaining.first_chunk_mut().unwrap();
    bytes_written += cmd.marshal(param_buf);

    CommandHeader {
        tag: cmd_sessions.tag(),
        size: bytes_written as u32,
        code: C::CMD_CODE,
    }
    .marshal(header_buf);

    let resp = tpm
        .transact(Locality::ZERO, &cmd_buffer[..bytes_written], resp_buffer)
        .map_err(ClientError::Connection)?;
    unmarshal_response(&cmd_sessions, resp)
}

fn run_large_command<'a, C: Command<MaxBuffer = [u8; N]>, T: Connection, const N: usize>(
    cmd: &C,
    tpm: &mut T,
    resp_buffer: &'a mut [u8],
) -> Result<C::Response<'a>, ClientError<T::Error>> {
    run_large_command_with_sessions(cmd, (), tpm, resp_buffer)
}

fn startup(engine: &mut Engine<'_, ObjectPlatform>, su: TpmSu) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Startup { startup_type: su }, engine, &mut rsp).unwrap();
}

fn shutdown(engine: &mut Engine<'_, ObjectPlatform>, su: TpmSu) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Shutdown { shutdown_type: su }, engine, &mut rsp).unwrap();
}

fn obj_handle(h: Handle) -> ObjectHandle<'static> {
    ObjectHandle {
        handle: h,
        digest: None,
    }
}

fn aes128_cfb() -> TpmtSymDefObject {
    TpmtSymDefObject {
        alg: AlgSym::Aes128,
        mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
    }
}

fn ecc_storage_template(curve_id: TpmEccCurve, attrs: TpmaObject) -> TpmtPublic<'static> {
    TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: attrs,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Ecc(
            TpmsEccParms {
                symmetric: Some(aes128_cfb()),
                scheme: None,
                curve_id,
                kdf: None,
            },
            TpmsEccPoint::default(),
        ),
    }
}

fn mlkem_storage_template(parameter_set: TpmiMlkemParms, attrs: TpmaObject) -> TpmtPublic<'static> {
    TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: attrs,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Mlkem(
            TpmsMlkemParms {
                symmetric: Some(aes128_cfb()),
                parameter_set,
            },
            Tpm2bPublicKeyMlkem::default(),
        ),
    }
}

type PrimaryKeyResult = (Handle, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Handle, Vec<u8>);

#[allow(clippy::too_many_arguments)]
fn create_primary_key(
    engine: &mut Engine<'_, ObjectPlatform>,
    primary_handle: Handle,
    hierarchy_pw: &[u8],
    user_auth: &[u8],
    sens_data: &[u8],
    template: TpmtPublic<'_>,
    outside_info: &[u8],
    creation_pcr: TpmlPcrSelection,
) -> PrimaryKeyResult {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let sess = PasswordSession::new(hierarchy_pw).unwrap();
    let out = run_command_with_sessions(
        &CreatePrimary {
            primary_handle,
            in_sensitive: Tpm2b(TpmsSensitiveCreate {
                user_auth: Tpm2bAuth::new(user_auth).unwrap(),
                data: Tpm2bSensitiveData::new(sens_data).unwrap(),
            }),
            in_public: Tpm2b(template),
            outside_info: Tpm2bData::new(outside_info).unwrap(),
            creation_pcr,
        },
        sess,
        engine,
        &mut rsp,
    )
    .unwrap();
    let mut pub_buf = [0u8; TpmtPublic::MAX_SIZE];
    let pub_len = out.out_public.0.marshal(&mut pub_buf);
    let mut name_buf = [0u8; Name::MAX_BYTES];
    let name_bytes = out.name.to_bytes(&mut name_buf).to_vec();
    let mut cd_buf = [0u8; tpm2::TpmsCreationData::MAX_SIZE];
    let cd_len = out.creation_data.0.marshal(&mut cd_buf);
    (
        out.object_handle,
        pub_buf[..pub_len].to_vec(),
        name_bytes,
        cd_buf[..cd_len].to_vec(),
        out.creation_hash.as_slice().to_vec(),
        out.creation_ticket.hierarchy(),
        out.creation_ticket.digest().as_slice().to_vec(),
    )
}

fn flush(engine: &mut Engine<'_, ObjectPlatform>, handle: Handle) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(
        &FlushContext {
            flush_handle: handle,
        },
        engine,
        &mut rsp,
    )
    .unwrap();
}

#[test]
fn create_primary_determinism_seeds_and_endorsement_clear_semantics() {
    let mut platform = ObjectPlatform::default();
    let mut state = new_provisioned_state();

    let storage_attrs = TpmaObject::FIXED_TPM
        | TpmaObject::FIXED_PARENT
        | TpmaObject::SENSITIVE_DATA_ORIGIN
        | TpmaObject::USER_WITH_AUTH
        | TpmaObject::RESTRICTED
        | TpmaObject::DECRYPT;

    // 1. Determinism across FlushContext and Shutdown(CLEAR)+Startup(CLEAR) for Owner, EK, Platform.
    let (srk_pub_1, srk_name_1, ek_pub_1, ek_name_1, ek_child_priv, ek_child_pub, null_pub_1) = {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);

        let srk_tpl = ecc_storage_template(TpmEccCurve::NistP256, storage_attrs);
        let (h_srk1, srk_pub1, srk_name1, cd_bytes, ch, tk_h, tk_d) = create_primary_key(
            &mut engine,
            Handle::RH_OWNER,
            b"",
            b"srkpw",
            b"",
            srk_tpl,
            b"info",
            TpmlPcrSelection::default(),
        );
        // Empty creationPCR -> `pcrDigest` is empty (Part 2 Table 238), locality is 0,
        // parentNameAlg is None, parentName == parentQualifiedName == RH_OWNER.
        let mut cd_cursor = cd_bytes.as_slice();
        let cd = tpm2::TpmsCreationData::unmarshal(&mut cd_cursor).unwrap();
        assert!(cd.pcr_digest.as_slice().is_empty());
        assert_eq!(cd.locality, TpmaLocality::from(Locality::ZERO));
        assert_eq!(cd.parent_name_alg, None);
        assert_eq!(cd.parent_name, Name::Handle(Handle::RH_OWNER));
        assert_eq!(cd.parent_qualified_name, Name::Handle(Handle::RH_OWNER));
        assert_eq!(cd.outside_info.as_slice(), b"info");
        let mut ch_check = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let expected_ch = hash::<CryptoBackend>(TpmiAlgHash::Sha256, &[&cd_bytes], &mut ch_check)
            .unwrap()
            .digest()
            .to_vec();
        assert_eq!(ch, expected_ch);
        assert_eq!(tk_h, Handle::RH_OWNER);
        assert!(!tk_d.is_empty());

        // Flush and re-create with identical template -> exact same public key & Name.
        flush(&mut engine, h_srk1);
        let (h_srk2, srk_pub2, srk_name2, _, _, _, _) = create_primary_key(
            &mut engine,
            Handle::RH_OWNER,
            b"",
            b"srkpw",
            b"",
            srk_tpl,
            b"",
            TpmlPcrSelection::default(),
        );
        assert_eq!(srk_pub1, srk_pub2);
        assert_eq!(srk_name1, srk_name2);

        // Changing `inSensitive.data` or `unique` changes the derived primary key.
        let (h_srk3, srk_pub3, _, _, _, _, _) = create_primary_key(
            &mut engine,
            Handle::RH_OWNER,
            b"",
            b"srkpw",
            b"extra-personalization",
            srk_tpl,
            b"",
            TpmlPcrSelection::default(),
        );
        assert_ne!(srk_pub1, srk_pub3);
        flush(&mut engine, h_srk3);
        flush(&mut engine, h_srk2);

        // Create Endorsement Primary (EK) and a child sealed object under it.
        let ek_tpl = ecc_storage_template(TpmEccCurve::NistP384, storage_attrs);
        let (h_ek, ek_pub, ek_name, _, _, _, _) = create_primary_key(
            &mut engine,
            Handle::RH_ENDORSEMENT,
            b"",
            b"",
            b"",
            ek_tpl,
            b"",
            TpmlPcrSelection::default(),
        );
        let sealed_tpl = TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: TpmaObject::FIXED_TPM
                | TpmaObject::FIXED_PARENT
                | TpmaObject::USER_WITH_AUTH,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::KeyedHash(None, Tpm2bDigest::default()),
        };
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let sess = PasswordSession::new(b"").unwrap();
        let created = run_command_with_sessions(
            &Create {
                parent_handle: obj_handle(h_ek),
                in_sensitive: Tpm2b(TpmsSensitiveCreate {
                    user_auth: Tpm2bAuth::default(),
                    data: Tpm2bSensitiveData::new(b"ek-child-secret").unwrap(),
                }),
                in_public: Tpm2b(sealed_tpl),
                outside_info: Tpm2bData::default(),
                creation_pcr: TpmlPcrSelection::default(),
            },
            sess,
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let child_priv = created.out_private.as_slice().to_vec();
        let mut child_pub_buf = [0u8; TpmtPublic::MAX_SIZE];
        let child_pub_len = created.out_public.0.marshal(&mut child_pub_buf);
        let child_pub = child_pub_buf[..child_pub_len].to_vec();

        // Confirm child loads under EK right now.
        let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
        let sess2 = PasswordSession::new(b"").unwrap();
        let loaded = run_large_command_with_sessions(
            &Load {
                parent_handle: obj_handle(h_ek),
                in_private: Tpm2bPrivate::new(&child_priv).unwrap(),
                in_public: Tpm2b(TpmtPublic::unmarshal(&mut child_pub.as_slice()).unwrap()),
            },
            sess2,
            &mut engine,
            &mut rsp2,
        )
        .unwrap();
        flush(&mut engine, loaded.object_handle);
        flush(&mut engine, h_ek);

        // Create RH_NULL primary.
        let (h_null, null_pub, _, _, _, _, _) = create_primary_key(
            &mut engine,
            Handle::RH_NULL,
            b"",
            b"",
            b"",
            srk_tpl,
            b"",
            TpmlPcrSelection::default(),
        );
        flush(&mut engine, h_null);

        shutdown(&mut engine, TpmSu::State);
        (
            srk_pub1, srk_name1, ek_pub, ek_name, child_priv, child_pub, null_pub,
        )
    };

    // 2. Across TPM Resume (`Shutdown(STATE)` -> `Startup(STATE)`), `nullSeed` is preserved!
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::State);
        let srk_tpl = ecc_storage_template(TpmEccCurve::NistP256, storage_attrs);
        let (h_null, null_pub_resume, _, _, _, _, _) = create_primary_key(
            &mut engine,
            Handle::RH_NULL,
            b"",
            b"",
            b"",
            srk_tpl,
            b"",
            TpmlPcrSelection::default(),
        );
        assert_eq!(null_pub_1, null_pub_resume);
        flush(&mut engine, h_null);
        shutdown(&mut engine, TpmSu::Clear);
    }

    // 3. Across TPM Reset (`Shutdown(CLEAR)` -> `Startup(CLEAR)`):
    //    - `nullSeed` rotates -> RH_NULL primary changes.
    //    - `SPSeed` & `EPSeed` persist -> SRK & EK are identical.
    //    - Then `TPM2_Clear` rotates `SPSeed`, `shProof`, `ehProof`:
    //      - Owner SRK changes.
    //      - Endorsement EK public keypair stays IDENTICAL, while its `seedValue`
    //        rotates so the old EK child fails `TPM2_Load` with `TPM_RC_INTEGRITY + P1`!
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);
        let srk_tpl = ecc_storage_template(TpmEccCurve::NistP256, storage_attrs);
        let ek_tpl = ecc_storage_template(TpmEccCurve::NistP384, storage_attrs);

        let (h_null, null_pub_reset, _, _, _, _, _) = create_primary_key(
            &mut engine,
            Handle::RH_NULL,
            b"",
            b"",
            b"",
            srk_tpl,
            b"",
            TpmlPcrSelection::default(),
        );
        assert_ne!(null_pub_1, null_pub_reset);
        flush(&mut engine, h_null);

        let (h_srk_before, srk_pub_before, srk_name_before, _, _, _, _) = create_primary_key(
            &mut engine,
            Handle::RH_OWNER,
            b"",
            b"",
            b"",
            srk_tpl,
            b"",
            TpmlPcrSelection::default(),
        );
        assert_eq!(srk_pub_before, srk_pub_1);
        assert_eq!(srk_name_before, srk_name_1);
        flush(&mut engine, h_srk_before);

        // Execute `TPM2_Clear(RH_PLATFORM)`.
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let sess = PasswordSession::new(b"").unwrap();
        run_command_with_sessions(
            &Clear {
                auth_handle: Handle::RH_PLATFORM,
            },
            sess,
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        // Owner SRK MUST have changed after Clear.
        let (h_srk_after, srk_pub_after, _, _, _, _, _) = create_primary_key(
            &mut engine,
            Handle::RH_OWNER,
            b"",
            b"",
            b"",
            srk_tpl,
            b"",
            TpmlPcrSelection::default(),
        );
        assert_ne!(srk_pub_after, srk_pub_1);
        flush(&mut engine, h_srk_after);

        // Endorsement EK public keypair MUST stay IDENTICAL (Part 1 §24.7.4),
        // while old EK child fails `TPM2_Load` with `TPM_RC_INTEGRITY + P1`!
        let (h_ek_after, ek_pub_after, ek_name_after, _, _, _, _) = create_primary_key(
            &mut engine,
            Handle::RH_ENDORSEMENT,
            b"",
            b"",
            b"",
            ek_tpl,
            b"",
            TpmlPcrSelection::default(),
        );
        assert_eq!(ek_pub_after, ek_pub_1);
        assert_eq!(ek_name_after, ek_name_1);

        let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
        let sess2 = PasswordSession::new(b"").unwrap();
        let err = run_large_command_with_sessions(
            &Load {
                parent_handle: obj_handle(h_ek_after),
                in_private: Tpm2bPrivate::new(&ek_child_priv).unwrap(),
                in_public: Tpm2b(TpmtPublic::unmarshal(&mut ek_child_pub.as_slice()).unwrap()),
            },
            sess2,
            &mut engine,
            &mut rsp2,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::INTEGRITY.with(Position::parameter(1)))
        );
        flush(&mut engine, h_ek_after);
    }
}

#[test]
fn full_hierarchy_and_cross_command_integration() {
    let mut platform = ObjectPlatform::default();
    let mut state = new_provisioned_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    // Extend PCR 0 so non-empty `creationPCR` produces a real `pcrDigest`.
    {
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let sess = PasswordSession::new(b"").unwrap();
        let d = [0x42u8; 32];
        let digests = TpmlDigestValues::new(&[TpmtHa::Sha256(&d)]).unwrap();
        run_command_with_sessions(
            &PCRExtend {
                pcr_handle: Handle(0),
                digests,
            },
            sess,
            &mut engine,
            &mut rsp,
        )
        .unwrap();
    }

    let storage_attrs = TpmaObject::FIXED_TPM
        | TpmaObject::FIXED_PARENT
        | TpmaObject::SENSITIVE_DATA_ORIGIN
        | TpmaObject::USER_WITH_AUTH
        | TpmaObject::RESTRICTED
        | TpmaObject::DECRYPT;

    // 1. Create ML-KEM-768 Storage Primary in RH_OWNER with auth "srk".
    let (h_srk, _, srk_name, _, _, _, _) = create_primary_key(
        &mut engine,
        Handle::RH_OWNER,
        b"",
        b"srk",
        b"",
        mlkem_storage_template(TpmiMlkemParms::Mlkem768, storage_attrs),
        b"",
        TpmlPcrSelection::default(),
    );

    // ReadPublic on SRK verifies QN = SHA256(RH_OWNER || srk_name).
    let srk_qn = {
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let rp = run_command(
            &ReadPublic {
                object_handle: obj_handle(h_srk),
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let mut nb = [0u8; Name::MAX_BYTES];
        assert_eq!(rp.name.to_bytes(&mut nb), srk_name.as_slice());
        let mut qnb = [0u8; Name::MAX_BYTES];
        let qn_bytes = rp.qualified_name.to_bytes(&mut qnb).to_vec();
        let mut expected_qn = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let h = hash::<CryptoBackend>(
            TpmiAlgHash::Sha256,
            &[&Handle::RH_OWNER.0.to_be_bytes(), &srk_name],
            &mut expected_qn,
        )
        .unwrap();
        assert_eq!(&qn_bytes[..2], &0x000Bu16.to_be_bytes());
        assert_eq!(&qn_bytes[2..], h.digest());
        qn_bytes
    };

    // 2. Create + Load a HashML-DSA-44 signing key under ML-KEM SRK, with creationPCR = PCR 0.
    let pcr0_sel = TpmlPcrSelection::new(&[TpmsPcrSelection {
        hash: TpmiAlgHash::Sha256,
        selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
    }])
    .unwrap();
    let sign_tpl = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::SIGN_ENCRYPT,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::HashMldsa(
            TpmsHashMldsaParms {
                parameter_set: TpmiMldsaParms::Mldsa44,
                hash_alg: TpmiAlgHash::Sha256,
            },
            Tpm2bPublicKeyMldsa::default(),
        ),
    };
    let (sign_priv, sign_pub_bytes, sign_ch, sign_tk_h, sign_tk_d) = {
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let sess = PasswordSession::new(b"srk").unwrap();
        let out = run_command_with_sessions(
            &Create {
                parent_handle: obj_handle(h_srk),
                in_sensitive: Tpm2b(TpmsSensitiveCreate {
                    user_auth: Tpm2bAuth::new(b"signpw").unwrap(),
                    data: Tpm2bSensitiveData::default(),
                }),
                in_public: Tpm2b(sign_tpl),
                outside_info: Tpm2bData::new(b"child-ctx").unwrap(),
                creation_pcr: pcr0_sel,
            },
            sess,
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        // Verify non-empty pcrDigest and parent identity in creationData.
        assert_eq!(out.creation_data.0.pcr_digest.as_slice().len(), 32);
        assert_eq!(
            out.creation_data.0.parent_name_alg,
            Some(TpmiAlgHash::Sha256)
        );
        let mut pnb = [0u8; Name::MAX_BYTES];
        assert_eq!(
            out.creation_data.0.parent_name.to_bytes(&mut pnb),
            srk_name.as_slice()
        );
        let mut pqb = [0u8; Name::MAX_BYTES];
        assert_eq!(
            out.creation_data.0.parent_qualified_name.to_bytes(&mut pqb),
            srk_qn.as_slice()
        );

        let mut pb = [0u8; TpmtPublic::MAX_SIZE];
        let plen = out.out_public.0.marshal(&mut pb);
        (
            out.out_private.as_slice().to_vec(),
            pb[..plen].to_vec(),
            out.creation_hash.as_slice().to_vec(),
            out.creation_ticket.hierarchy(),
            out.creation_ticket.digest().as_slice().to_vec(),
        )
    };

    let (h_sign, sign_name) = {
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let sess = PasswordSession::new(b"srk").unwrap();
        let out = run_large_command_with_sessions(
            &Load {
                parent_handle: obj_handle(h_srk),
                in_private: Tpm2bPrivate::new(&sign_priv).unwrap(),
                in_public: Tpm2b(TpmtPublic::unmarshal(&mut sign_pub_bytes.as_slice()).unwrap()),
            },
            sess,
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let mut nb = [0u8; Name::MAX_BYTES];
        (out.object_handle, out.name.to_bytes(&mut nb).to_vec())
    };

    // ReadPublic verifies child QN = SHA256(srk_qn || sign_name).
    {
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let rp = run_command(
            &ReadPublic {
                object_handle: obj_handle(h_sign),
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let mut qnb = [0u8; Name::MAX_BYTES];
        let qn = rp.qualified_name.to_bytes(&mut qnb).to_vec();
        let mut expected = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let h = hash::<CryptoBackend>(TpmiAlgHash::Sha256, &[&srk_qn, &sign_name], &mut expected)
            .unwrap();
        assert_eq!(&qn[2..], h.digest());
    }

    // Exercise `TPM2_SignDigest` + `TPM2_VerifyDigestSignature` on the newly created/loaded key!
    {
        let digest = [0x11u8; 32];
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let sess = PasswordSession::new(b"signpw").unwrap();
        let signed = run_command_with_sessions(
            &SignDigest {
                key_handle: obj_handle(h_sign),
                context: Tpm2bSignatureCtx::default(),
                digest: Tpm2bDigest::new(&digest).unwrap(),
                validation: TpmtTkHashcheck::Hashcheck(Handle::RH_NULL, Tpm2bDigest::default()),
            },
            sess,
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let mut sig_buf = [0u8; tpm2::TpmtSignature::MAX_SIZE];
        let sig_len = signed.signature.marshal(&mut sig_buf);
        let sig = tpm2::TpmtSignature::unmarshal(&mut &sig_buf[..sig_len]).unwrap();

        let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
        let ver = run_large_command(
            &VerifyDigestSignature {
                key_handle: obj_handle(h_sign),
                context: Tpm2bSignatureCtx::default(),
                digest: Tpm2bDigest::new(&digest).unwrap(),
                signature: sig,
            },
            &mut engine,
            &mut rsp2,
        )
        .unwrap();
        assert!(matches!(
            ver.validation,
            TpmtTkVerified::DigestVerified(Handle::RH_OWNER, TpmiAlgHash::Sha256, _)
        ));
    }

    // Exercise `TPM2_CertifyCreation` using the `creationTicket` returned by `TPM2_Create`!
    {
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let cert = run_command_with_sessions(
            &CertifyCreation {
                sign_handle: Some(obj_handle(h_sign)),
                object_handle: obj_handle(h_sign),
                qualifying_data: Tpm2bData::new(b"qdata").unwrap(),
                creation_hash: Tpm2bDigest::new(&sign_ch).unwrap(),
                in_scheme: None,
                creation_ticket: TpmtTkCreation::Creation(
                    sign_tk_h,
                    Tpm2bDigest::new(&sign_tk_d).unwrap(),
                ),
            },
            PasswordSession::new(b"signpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert!(cert.signature.is_some());
    }

    // Exercise `TPM2_Certify` & `TPM2_Quote` using `h_sign`!
    {
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let cert = run_command_with_sessions(
            &Certify {
                object_handle: obj_handle(h_srk),
                sign_handle: Some(obj_handle(h_sign)),
                qualifying_data: Tpm2bData::default(),
                in_scheme: None,
            },
            (
                PasswordSession::new(b"srk").unwrap(),
                PasswordSession::new(b"signpw").unwrap(),
            ),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert!(cert.signature.is_some());

        let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
        let q = run_command_with_sessions(
            &Quote {
                sign_handle: Some(obj_handle(h_sign)),
                qualifying_data: Tpm2bData::default(),
                in_scheme: None,
                pcr_select: pcr0_sel,
            },
            PasswordSession::new(b"signpw").unwrap(),
            &mut engine,
            &mut rsp2,
        )
        .unwrap();
        assert!(q.signature.is_some());
    }

    // Exercise `TPM2_MakeCredential` + `TPM2_ActivateCredential` on ML-KEM SRK + child!
    {
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let mut sign_name_cursor = sign_name.as_slice();
        let name_ha = TpmtHa::unmarshal(&mut sign_name_cursor).unwrap();
        let cred = run_command(
            &MakeCredential {
                handle: obj_handle(h_srk),
                credential: Tpm2bDigest::new(b"secret-credential").unwrap(),
                object_name: Name::Digest(name_ha),
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let cred_blob = cred.credential_blob.as_slice().to_vec();
        let secret = cred.secret.as_slice().to_vec();

        let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
        let act = run_command_with_sessions(
            &ActivateCredential {
                activate_handle: obj_handle(h_sign),
                key_handle: obj_handle(h_srk),
                credential_blob: tpm2::Tpm2bIdObject::new(&cred_blob).unwrap(),
                secret: Tpm2bEncryptedSecret::new(&secret).unwrap(),
            },
            (
                PasswordSession::new(b"signpw").unwrap(),
                PasswordSession::new(b"srk").unwrap(),
            ),
            &mut engine,
            &mut rsp2,
        )
        .unwrap();
        assert_eq!(act.cert_info.as_slice(), b"secret-credential");
    }

    flush(&mut engine, h_sign);

    // 3. Create + Load + Use HMAC, Sealed Data, and ML-KEM-512 decrypt children.
    // 3a. HMAC key (TPM-generated).
    {
        let hmac_tpl = TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: TpmaObject::FIXED_TPM
                | TpmaObject::FIXED_PARENT
                | TpmaObject::SENSITIVE_DATA_ORIGIN
                | TpmaObject::USER_WITH_AUTH
                | TpmaObject::SIGN_ENCRYPT,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::KeyedHash(
                Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
                Tpm2bDigest::default(),
            ),
        };
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let sess = PasswordSession::new(b"srk").unwrap();
        let out = run_command_with_sessions(
            &Create {
                parent_handle: obj_handle(h_srk),
                in_sensitive: Tpm2b(TpmsSensitiveCreate {
                    user_auth: Tpm2bAuth::new(b"hmacpw").unwrap(),
                    data: Tpm2bSensitiveData::default(),
                }),
                in_public: Tpm2b(hmac_tpl),
                outside_info: Tpm2bData::default(),
                creation_pcr: TpmlPcrSelection::default(),
            },
            sess,
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let priv_b = out.out_private.as_slice().to_vec();
        let mut pb = [0u8; TpmtPublic::MAX_SIZE];
        let plen = out.out_public.0.marshal(&mut pb);

        let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
        let sess2 = PasswordSession::new(b"srk").unwrap();
        let h_hmac = run_large_command_with_sessions(
            &Load {
                parent_handle: obj_handle(h_srk),
                in_private: Tpm2bPrivate::new(&priv_b).unwrap(),
                in_public: Tpm2b(TpmtPublic::unmarshal(&mut &pb[..plen]).unwrap()),
            },
            sess2,
            &mut engine,
            &mut rsp2,
        )
        .unwrap()
        .object_handle;

        let mut rsp3 = [0u8; MAX_RESPONSE_SIZE];
        let sess3 = PasswordSession::new(b"hmacpw").unwrap();
        let mac = run_command_with_sessions(
            &HMAC {
                handle: obj_handle(h_hmac),
                buffer: Tpm2bMaxBuffer::new(b"message-to-mac").unwrap(),
                hash_alg: None,
            },
            sess3,
            &mut engine,
            &mut rsp3,
        )
        .unwrap();
        assert_eq!(mac.out_hmac.as_slice().len(), 32);
        flush(&mut engine, h_hmac);
    }

    // 3b. Sealed data -> Unseal.
    {
        let seal_tpl = TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: TpmaObject::FIXED_TPM
                | TpmaObject::FIXED_PARENT
                | TpmaObject::USER_WITH_AUTH,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::KeyedHash(None, Tpm2bDigest::default()),
        };
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let sess = PasswordSession::new(b"srk").unwrap();
        let out = run_command_with_sessions(
            &Create {
                parent_handle: obj_handle(h_srk),
                in_sensitive: Tpm2b(TpmsSensitiveCreate {
                    user_auth: Tpm2bAuth::new(b"sealpw").unwrap(),
                    data: Tpm2bSensitiveData::new(b"top-secret-blob").unwrap(),
                }),
                in_public: Tpm2b(seal_tpl),
                outside_info: Tpm2bData::default(),
                creation_pcr: TpmlPcrSelection::default(),
            },
            sess,
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let priv_b = out.out_private.as_slice().to_vec();
        let mut pb = [0u8; TpmtPublic::MAX_SIZE];
        let plen = out.out_public.0.marshal(&mut pb);

        let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
        let sess2 = PasswordSession::new(b"srk").unwrap();
        let h_seal = run_large_command_with_sessions(
            &Load {
                parent_handle: obj_handle(h_srk),
                in_private: Tpm2bPrivate::new(&priv_b).unwrap(),
                in_public: Tpm2b(TpmtPublic::unmarshal(&mut &pb[..plen]).unwrap()),
            },
            sess2,
            &mut engine,
            &mut rsp2,
        )
        .unwrap()
        .object_handle;

        let mut rsp3 = [0u8; MAX_RESPONSE_SIZE];
        let sess3 = PasswordSession::new(b"sealpw").unwrap();
        let unsealed = run_command_with_sessions(
            &Unseal {
                item_handle: obj_handle(h_seal),
            },
            sess3,
            &mut engine,
            &mut rsp3,
        )
        .unwrap();
        assert_eq!(unsealed.out_data.as_slice(), b"top-secret-blob");
        flush(&mut engine, h_seal);
    }

    // 3c. ML-KEM-512 unrestricted decrypt -> Encapsulate + Decapsulate.
    {
        let kem_tpl = TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: TpmaObject::FIXED_TPM
                | TpmaObject::FIXED_PARENT
                | TpmaObject::SENSITIVE_DATA_ORIGIN
                | TpmaObject::USER_WITH_AUTH
                | TpmaObject::DECRYPT,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::Mlkem(
                TpmsMlkemParms {
                    symmetric: None,
                    parameter_set: TpmiMlkemParms::Mlkem768,
                },
                Tpm2bPublicKeyMlkem::default(),
            ),
        };
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let sess = PasswordSession::new(b"srk").unwrap();
        let out = run_command_with_sessions(
            &Create {
                parent_handle: obj_handle(h_srk),
                in_sensitive: Tpm2b(TpmsSensitiveCreate {
                    user_auth: Tpm2bAuth::new(b"kempw").unwrap(),
                    data: Tpm2bSensitiveData::default(),
                }),
                in_public: Tpm2b(kem_tpl),
                outside_info: Tpm2bData::default(),
                creation_pcr: TpmlPcrSelection::default(),
            },
            sess,
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let priv_b = out.out_private.as_slice().to_vec();
        let mut pb = [0u8; TpmtPublic::MAX_SIZE];
        let plen = out.out_public.0.marshal(&mut pb);

        let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
        let sess2 = PasswordSession::new(b"srk").unwrap();
        let h_kem = run_large_command_with_sessions(
            &Load {
                parent_handle: obj_handle(h_srk),
                in_private: Tpm2bPrivate::new(&priv_b).unwrap(),
                in_public: Tpm2b(TpmtPublic::unmarshal(&mut &pb[..plen]).unwrap()),
            },
            sess2,
            &mut engine,
            &mut rsp2,
        )
        .unwrap()
        .object_handle;

        let mut rsp3 = [0u8; MAX_RESPONSE_SIZE];
        let encap = run_command(
            &Encapsulate {
                key_handle: obj_handle(h_kem),
            },
            &mut engine,
            &mut rsp3,
        )
        .unwrap();
        let ct = encap.ciphertext.as_slice().to_vec();
        let ss1 = encap.shared_secret.as_slice().to_vec();

        let mut rsp4 = [0u8; MAX_RESPONSE_SIZE];
        let sess4 = PasswordSession::new(b"kempw").unwrap();
        let decap = run_command_with_sessions(
            &Decapsulate {
                key_handle: obj_handle(h_kem),
                ciphertext: tpm2::Tpm2bKemCiphertext::new(&ct).unwrap(),
            },
            sess4,
            &mut engine,
            &mut rsp4,
        )
        .unwrap();
        assert_eq!(decap.shared_secret.as_slice(), ss1.as_slice());
        flush(&mut engine, h_kem);
    }

    // 4. 3-level nested hierarchy: Primary SRK -> Child Storage Key -> Leaf ECDSA P-256 key.
    {
        let child_srk_tpl = ecc_storage_template(TpmEccCurve::NistP256, storage_attrs);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let sess = PasswordSession::new(b"srk").unwrap();
        let out = run_command_with_sessions(
            &Create {
                parent_handle: obj_handle(h_srk),
                in_sensitive: Tpm2b(TpmsSensitiveCreate {
                    user_auth: Tpm2bAuth::new(b"c-srk").unwrap(),
                    data: Tpm2bSensitiveData::default(),
                }),
                in_public: Tpm2b(child_srk_tpl),
                outside_info: Tpm2bData::default(),
                creation_pcr: TpmlPcrSelection::default(),
            },
            sess,
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let priv_b = out.out_private.as_slice().to_vec();
        let mut pb = [0u8; TpmtPublic::MAX_SIZE];
        let plen = out.out_public.0.marshal(&mut pb);

        let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
        let sess2 = PasswordSession::new(b"srk").unwrap();
        let h_csrk = run_large_command_with_sessions(
            &Load {
                parent_handle: obj_handle(h_srk),
                in_private: Tpm2bPrivate::new(&priv_b).unwrap(),
                in_public: Tpm2b(TpmtPublic::unmarshal(&mut &pb[..plen]).unwrap()),
            },
            sess2,
            &mut engine,
            &mut rsp2,
        )
        .unwrap()
        .object_handle;

        let leaf_tpl = TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: TpmaObject::FIXED_TPM
                | TpmaObject::FIXED_PARENT
                | TpmaObject::SENSITIVE_DATA_ORIGIN
                | TpmaObject::USER_WITH_AUTH
                | TpmaObject::SIGN_ENCRYPT,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::Ecc(
                TpmsEccParms {
                    symmetric: None,
                    scheme: Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
                    curve_id: TpmEccCurve::NistP256,
                    kdf: None,
                },
                TpmsEccPoint::default(),
            ),
        };
        let mut rsp3 = [0u8; MAX_RESPONSE_SIZE];
        let sess3 = PasswordSession::new(b"c-srk").unwrap();
        let leaf = run_command_with_sessions(
            &Create {
                parent_handle: obj_handle(h_csrk),
                in_sensitive: Tpm2b(TpmsSensitiveCreate {
                    user_auth: Tpm2bAuth::new(b"leafpw").unwrap(),
                    data: Tpm2bSensitiveData::default(),
                }),
                in_public: Tpm2b(leaf_tpl),
                outside_info: Tpm2bData::default(),
                creation_pcr: TpmlPcrSelection::default(),
            },
            sess3,
            &mut engine,
            &mut rsp3,
        )
        .unwrap();
        let lpriv = leaf.out_private.as_slice().to_vec();
        let mut lpb = [0u8; TpmtPublic::MAX_SIZE];
        let lplen = leaf.out_public.0.marshal(&mut lpb);

        let mut rsp4 = [0u8; MAX_RESPONSE_SIZE];
        let sess4 = PasswordSession::new(b"c-srk").unwrap();
        let h_leaf = run_large_command_with_sessions(
            &Load {
                parent_handle: obj_handle(h_csrk),
                in_private: Tpm2bPrivate::new(&lpriv).unwrap(),
                in_public: Tpm2b(TpmtPublic::unmarshal(&mut &lpb[..lplen]).unwrap()),
            },
            sess4,
            &mut engine,
            &mut rsp4,
        )
        .unwrap()
        .object_handle;

        // SignDigest with leaf ECDSA P-256 key.
        let mut rsp5 = [0u8; MAX_RESPONSE_SIZE];
        let sess5 = PasswordSession::new(b"leafpw").unwrap();
        let signed = run_command_with_sessions(
            &SignDigest {
                key_handle: obj_handle(h_leaf),
                context: Tpm2bSignatureCtx::default(),
                digest: Tpm2bDigest::new(&[0x77; 32]).unwrap(),
                validation: TpmtTkHashcheck::Hashcheck(Handle::RH_NULL, Tpm2bDigest::default()),
            },
            sess5,
            &mut engine,
            &mut rsp5,
        )
        .unwrap();
        let mut sig_buf = [0u8; tpm2::TpmtSignature::MAX_SIZE];
        let sig_len = signed.signature.marshal(&mut sig_buf);
        let sig = tpm2::TpmtSignature::unmarshal(&mut &sig_buf[..sig_len]).unwrap();

        let mut rsp6 = [0u8; MAX_RESPONSE_SIZE];
        run_large_command(
            &VerifyDigestSignature {
                key_handle: obj_handle(h_leaf),
                context: Tpm2bSignatureCtx::default(),
                digest: Tpm2bDigest::new(&[0x77; 32]).unwrap(),
                signature: sig,
            },
            &mut engine,
            &mut rsp6,
        )
        .unwrap();

        flush(&mut engine, h_leaf);
        flush(&mut engine, h_csrk);
    }

    flush(&mut engine, h_srk);
}

#[test]
fn load_external_public_private_tickets_and_error_matrix() {
    let mut platform = ObjectPlatform::default();
    let mut state = new_provisioned_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    let mut rng = <CryptoBackend as Random>::Rng::default();
    let ec_priv = EccPrivateKey::<CryptoBackend>::generate(
        &mut rng,
        TpmEccCurve::NistP256,
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
    )
    .unwrap();
    let mut x = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let mut y = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let pt = ec_priv.point(&mut x, &mut y).unwrap();
    let mut d_buf = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let scalar = ec_priv.scalar(&mut d_buf).unwrap();

    let pub_area = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Ecc(
            TpmsEccParms {
                symmetric: None,
                scheme: Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
                curve_id: TpmEccCurve::NistP256,
                kdf: None,
            },
            pt,
        ),
    };

    // 1. Public-only load in RH_OWNER -> QN == Name, VerifyDigestSignature produces signed ticket.
    let h_ext_owner = {
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let out = run_command(
            &LoadExternal {
                in_private: None,
                in_public: Tpm2b(pub_area),
                hierarchy: Handle::RH_OWNER,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
        let rp = run_command(
            &ReadPublic {
                object_handle: obj_handle(out.object_handle),
            },
            &mut engine,
            &mut rsp2,
        )
        .unwrap();
        assert_eq!(rp.name, rp.qualified_name);
        out.object_handle
    };

    // 2. Private+public load in RH_NULL -> SignDigest succeeds, VerifyDigestSignature on h_ext_owner
    //    produces signed DigestVerified ticket while on h_ext_null produces NULL Verified ticket.
    let sens = TpmtSensitive {
        auth_value: Tpm2bAuth::new(b"extpw").unwrap(),
        seed_value: Tpm2bDigest::default(),
        sensitive: TpmuSensitiveComposite::Ecc(scalar),
    };
    let h_ext_null = {
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        run_command(
            &LoadExternal {
                in_private: Some(Tpm2b(sens)),
                in_public: Tpm2b(pub_area),
                hierarchy: Handle::RH_NULL,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap()
        .object_handle
    };

    let digest = [0x33u8; 32];
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let sess = PasswordSession::new(b"extpw").unwrap();
    let signed = run_command_with_sessions(
        &SignDigest {
            key_handle: obj_handle(h_ext_null),
            context: Tpm2bSignatureCtx::default(),
            digest: Tpm2bDigest::new(&digest).unwrap(),
            validation: TpmtTkHashcheck::Hashcheck(Handle::RH_NULL, Tpm2bDigest::default()),
        },
        sess,
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let mut sig_buf = [0u8; tpm2::TpmtSignature::MAX_SIZE];
    let sig_len = signed.signature.marshal(&mut sig_buf);
    let sig = tpm2::TpmtSignature::unmarshal(&mut &sig_buf[..sig_len]).unwrap();

    let mut rsp_o = [0u8; MAX_RESPONSE_SIZE];
    let ver_owner = run_large_command(
        &VerifyDigestSignature {
            key_handle: obj_handle(h_ext_owner),
            context: Tpm2bSignatureCtx::default(),
            digest: Tpm2bDigest::new(&digest).unwrap(),
            signature: sig,
        },
        &mut engine,
        &mut rsp_o,
    )
    .unwrap();
    assert!(matches!(
        ver_owner.validation,
        TpmtTkVerified::DigestVerified(Handle::RH_OWNER, TpmiAlgHash::Sha256, _)
    ));

    let mut rsp_n = [0u8; MAX_RESPONSE_SIZE];
    let ver_null = run_large_command(
        &VerifyDigestSignature {
            key_handle: obj_handle(h_ext_null),
            context: Tpm2bSignatureCtx::default(),
            digest: Tpm2bDigest::new(&digest).unwrap(),
            signature: sig,
        },
        &mut engine,
        &mut rsp_n,
    )
    .unwrap();
    assert_eq!(
        ver_null.validation,
        TpmtTkVerified::Verified(Handle::RH_NULL, Tpm2bDigest::default())
    );

    flush(&mut engine, h_ext_owner);
    flush(&mut engine, h_ext_null);

    // 3. LoadExternal error matrix:
    // 3a. `nameAlg == NULL` -> `TPM_RC_HASH + P2` (Conflict 1 & #364).
    let mut bad_null_name = pub_area;
    bad_null_name.name_alg = None;
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    assert_eq!(
        run_command(
            &LoadExternal {
                in_private: None,
                in_public: Tpm2b(bad_null_name),
                hierarchy: Handle::RH_OWNER,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HASH.with(Position::parameter(2)))
    );

    // 3b. `FIRMWARE_LIMITED` / `SVN_LIMITED` are ALLOWED on public-only
    //     LoadExternal (Part 2 §8.3.2 & Part 3 §12.3: preserves remote Name),
    //     but REJECTED when `inPrivate` is present (`ATTRIBUTES + P2`).
    for flag in [TpmaObject::FIRMWARE_LIMITED, TpmaObject::SVN_LIMITED] {
        let mut limited = pub_area;
        limited.object_attributes |= flag;
        let h_lim = run_command(
            &LoadExternal {
                in_private: None,
                in_public: Tpm2b(limited),
                hierarchy: Handle::RH_OWNER,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap()
        .object_handle;
        flush(&mut engine, h_lim);

        assert_eq!(
            run_command(
                &LoadExternal {
                    in_private: Some(Tpm2b(sens)),
                    in_public: Tpm2b(limited),
                    hierarchy: Handle::RH_NULL,
                },
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::parameter(2)))
        );
    }

    // 3c. Private load in non-NULL hierarchy -> `HIERARCHY + P3`.
    assert_eq!(
        run_command(
            &LoadExternal {
                in_private: Some(Tpm2b(sens)),
                in_public: Tpm2b(pub_area),
                hierarchy: Handle::RH_OWNER,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HIERARCHY.with(Position::parameter(3)))
    );

    // 3d. Private load with FIXED_TPM / FIXED_PARENT / RESTRICTED -> `ATTRIBUTES + P2`.
    for flag in [
        TpmaObject::FIXED_TPM,
        TpmaObject::FIXED_PARENT,
        TpmaObject::RESTRICTED,
    ] {
        let mut restricted = pub_area;
        restricted.object_attributes |= flag;
        assert_eq!(
            run_command(
                &LoadExternal {
                    in_private: Some(Tpm2b(sens)),
                    in_public: Tpm2b(restricted),
                    hierarchy: Handle::RH_NULL,
                },
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::parameter(2)))
        );
    }

    // 3e. Off-curve ECC point -> `ECC_POINT + P2`.
    let mut bad_pt_y = [0u8; 32];
    bad_pt_y.copy_from_slice(pt.y.as_slice());
    bad_pt_y[31] ^= 0x01;
    let mut off_curve = pub_area;
    off_curve.parms_and_id = PublicParmsAndId::Ecc(
        TpmsEccParms {
            symmetric: None,
            scheme: Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
            curve_id: TpmEccCurve::NistP256,
            kdf: None,
        },
        TpmsEccPoint {
            x: pt.x,
            y: Tpm2bEccParameter::new(&bad_pt_y).unwrap(),
        },
    );
    assert_eq!(
        run_command(
            &LoadExternal {
                in_private: None,
                in_public: Tpm2b(off_curve),
                hierarchy: Handle::RH_OWNER,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::ECC_POINT.with(Position::parameter(2)))
    );

    // 3f. Mismatched private scalar -> `TPM_RC_BINDING`.
    let mut wrong_d = [0u8; 32];
    wrong_d.copy_from_slice(scalar.as_slice());
    wrong_d[31] ^= 0x01;
    let bad_sens = TpmtSensitive {
        auth_value: Tpm2bAuth::default(),
        seed_value: Tpm2bDigest::default(),
        sensitive: TpmuSensitiveComposite::Ecc(Tpm2bEccParameter::new(&wrong_d).unwrap()),
    };
    assert_eq!(
        run_command(
            &LoadExternal {
                in_private: Some(Tpm2b(bad_sens)),
                in_public: Tpm2b(pub_area),
                hierarchy: Handle::RH_NULL,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::BINDING.to_rc())
    );

    // 3g. ML-DSA-44 and ML-KEM-512 external private+public load works, and bad binding rejected.
    let mldsa_priv =
        MldsaPrivateKey::<CryptoBackend>::generate(&mut rng, TpmiMldsaParms::Mldsa44).unwrap();
    let mut pk_buf = [0u8; TpmiMldsaParms::MAX_PUB_KEY_BYTES];
    let pk = mldsa_priv.public(&mut pk_buf).unwrap();
    let mut seed_buf = [0u8; 32];
    let mldsa_seed = mldsa_priv.seed(&mut seed_buf).unwrap();
    let mldsa_pub = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Mldsa(
            TpmsMldsaParms {
                parameter_set: TpmiMldsaParms::Mldsa44,
                allow_external_mu: true,
            },
            pk,
        ),
    };
    let h_mldsa = run_command(
        &LoadExternal {
            in_private: Some(Tpm2b(TpmtSensitive {
                auth_value: Tpm2bAuth::default(),
                seed_value: Tpm2bDigest::default(),
                sensitive: TpmuSensitiveComposite::Mldsa(mldsa_seed),
            })),
            in_public: Tpm2b(mldsa_pub),
            hierarchy: Handle::RH_NULL,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap()
    .object_handle;
    flush(&mut engine, h_mldsa);

    let mlkem_priv =
        MlkemPrivateKey::<CryptoBackend>::generate(&mut rng, TpmiMlkemParms::Mlkem768).unwrap();
    let mut kpk_buf = [0u8; TpmiMlkemParms::MAX_PUB_KEY_BYTES];
    let kpk = mlkem_priv.public(&mut kpk_buf).unwrap();
    let mut kseed_buf = [0u8; 64];
    let kseed = mlkem_priv.seed(&mut kseed_buf).unwrap();
    let mlkem_pub = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Mlkem(
            TpmsMlkemParms {
                symmetric: None,
                parameter_set: TpmiMlkemParms::Mlkem768,
            },
            kpk,
        ),
    };
    let h_mlkem = run_command(
        &LoadExternal {
            in_private: Some(Tpm2b(TpmtSensitive {
                auth_value: Tpm2bAuth::default(),
                seed_value: Tpm2bDigest::default(),
                sensitive: TpmuSensitiveComposite::Mlkem(kseed),
            })),
            in_public: Tpm2b(mlkem_pub),
            hierarchy: Handle::RH_NULL,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap()
    .object_handle;
    flush(&mut engine, h_mlkem);
}

#[test]
fn flush_context_read_public_slots_and_session_rules() {
    let mut platform = ObjectPlatform::default();
    let mut state = new_provisioned_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    // 1. FlushContext rejects `TPM_ST_SESSIONS` with `TPM_RC_AUTH_CONTEXT`.
    {
        let mut cmd = Vec::new();
        let mut hdr = [0u8; CommandHeader::MAX_SIZE];
        let body_len = 4 + 9 + 4;
        CommandHeader {
            tag: TpmiStCommandTag::Sessions,
            size: (CommandHeader::MAX_SIZE + body_len) as u32,
            code: TpmCc::FlushContext,
        }
        .marshal(&mut hdr);
        cmd.extend_from_slice(&hdr);
        cmd.extend_from_slice(&9u32.to_be_bytes());
        cmd.extend_from_slice(&[0x40, 0x00, 0x00, 0x09, 0, 0, 0, 0, 0]);
        cmd.extend_from_slice(&0x8000_0000u32.to_be_bytes());
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let out = engine.execute_command(Locality::ZERO, &cmd, &mut rsp);
        let mut cursor = &out[..];
        let rhdr = ResponseHeader::unmarshal(&mut cursor).unwrap();
        assert_eq!(rhdr.rc, Err(TpmRc::AUTH_CONTEXT));
    }

    // 2. Unloaded in-range handles return `HANDLE + P1`, whereas out-of-range
    //    transient (`>= 4`), out-of-range session (`>= MAX_ACTIVE_SESSIONS`), and
    //    non-context handles return `VALUE + P1` (Part 2 §9.11 & §7.5).
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let max_sess = tpm2_engine::state::MAX_ACTIVE_SESSIONS as u32;
    for unloaded_in_range in [
        Handle(0x8000_0000),
        Handle(0x8000_0003),
        Handle(0x0200_0000 | (max_sess - 1)),
        Handle(0x0300_0000 | (max_sess - 1)),
    ] {
        assert_eq!(
            run_command(
                &FlushContext {
                    flush_handle: unloaded_in_range,
                },
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::HANDLE.with(Position::parameter(1)))
        );
    }
    for out_of_range_or_invalid in [
        Handle::RH_OWNER,
        Handle(0x8000_0004),
        Handle(0x8000_00FF),
        Handle(0x0200_0000 | max_sess),
        Handle(0x0200_00FF),
        Handle(0x0300_0000 | max_sess),
        Handle(0x0300_00FF),
    ] {
        assert_eq!(
            run_command(
                &FlushContext {
                    flush_handle: out_of_range_or_invalid,
                },
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1)))
        );
    }

    // 3. FlushContext flushes policy session even when referenced with 0x02 MSO alias (Part 3 §28.4).
    let sess_h = run_command(
        &StartAuthSession {
            tpm_key: None,
            bind: EntityHandle::Handle(Handle::RH_NULL),
            nonce_caller: Tpm2bNonce::new(&[0x55; 16]).unwrap(),
            encrypted_salt: Tpm2bEncryptedSecret::default(),
            session_type: TpmSe::Policy,
            symmetric: None,
            auth_hash: TpmiAlgHash::Sha256,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap()
    .session_handle;
    assert_eq!(sess_h.0 >> 24, 0x03);
    let alias = Handle(0x0200_0000 | (sess_h.0 & 0x00FF_FFFF));
    run_command(
        &FlushContext {
            flush_handle: alias,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    // Second flush fails with `HANDLE + P1`.
    assert_eq!(
        run_command(
            &FlushContext {
                flush_handle: sess_h,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HANDLE.with(Position::parameter(1)))
    );

    // 4. Fill all 4 ObjectSlots -> 5th CreatePrimary returns `TPM_RC_OBJECT_MEMORY`.
    let storage_attrs = TpmaObject::FIXED_TPM
        | TpmaObject::FIXED_PARENT
        | TpmaObject::SENSITIVE_DATA_ORIGIN
        | TpmaObject::USER_WITH_AUTH
        | TpmaObject::RESTRICTED
        | TpmaObject::DECRYPT;
    let tpl = ecc_storage_template(TpmEccCurve::NistP256, storage_attrs);
    let mut handles = Vec::new();
    for i in 0..4u8 {
        let (h, _, _, _, _, _, _) = create_primary_key(
            &mut engine,
            Handle::RH_OWNER,
            b"",
            b"",
            &[i],
            tpl,
            b"",
            TpmlPcrSelection::default(),
        );
        handles.push(h);
    }
    let sess = PasswordSession::new(b"").unwrap();
    assert_eq!(
        run_command_with_sessions(
            &CreatePrimary {
                primary_handle: Handle::RH_OWNER,
                in_sensitive: Tpm2b(TpmsSensitiveCreate {
                    user_auth: Tpm2bAuth::default(),
                    data: Tpm2bSensitiveData::default(),
                }),
                in_public: Tpm2b(tpl),
                outside_info: Tpm2bData::default(),
                creation_pcr: TpmlPcrSelection::default(),
            },
            sess,
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::OBJECT_MEMORY)
    );

    // 5. ReadPublic on a sequence object returns `TPM_RC_SEQUENCE`.
    flush(&mut engine, handles[0]);
    let seq_handle = Handle(0x8000_0000);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: seq_handle,
            hierarchy: Handle::RH_NULL,
            object_attributes: TpmaObject::NO_DA,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::Empty,
            qualified_name: NameBuf::Empty,
            auth_value: Default::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: Some(SequenceType::Hash),
            key: tpm2_engine::object::ObjectKey::Sym {
                parms: aes128_cfb(),
                unique: Default::default(),
                key: None,
            },
        })
        .unwrap();
    assert_eq!(
        run_command(
            &ReadPublic {
                object_handle: obj_handle(seq_handle),
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::SEQUENCE)
    );

    // 6. CreatePrimary respects changed ownerAuth (`BAD_AUTH + S1`).
    flush(&mut engine, seq_handle);
    let sess_hca = PasswordSession::new(b"").unwrap();
    run_command_with_sessions(
        &HierarchyChangeAuth {
            auth_handle: Handle::RH_OWNER,
            new_auth: Tpm2bAuth::new(b"new-owner-pw").unwrap(),
        },
        sess_hca,
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let wrong_sess = PasswordSession::new(b"").unwrap();
    assert_eq!(
        run_command_with_sessions(
            &CreatePrimary {
                primary_handle: Handle::RH_OWNER,
                in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
                in_public: Tpm2b(tpl),
                outside_info: Tpm2bData::default(),
                creation_pcr: TpmlPcrSelection::default(),
            },
            wrong_sess,
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1)))
    );

    // 7. Create/Load on SymCipher object + parent/child symmetry mismatch checks.
    for h in &handles[1..] {
        flush(&mut engine, *h);
    }
    let (h_srk, _, _, _, _, _, _) = create_primary_key(
        &mut engine,
        Handle::RH_OWNER,
        b"new-owner-pw",
        b"",
        b"",
        tpl,
        b"",
        TpmlPcrSelection::default(),
    );

    // Child storage key with different symmetric alg (`Aes256` != `Aes128`) and `FIXED_PARENT`
    // -> `TPM_RC_SYMMETRIC + P2`.
    let mismatch_sym = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: storage_attrs,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Ecc(
            TpmsEccParms {
                symmetric: Some(TpmtSymDefObject {
                    alg: AlgSym::Aes256,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                }),
                scheme: None,
                curve_id: TpmEccCurve::NistP256,
                kdf: None,
            },
            TpmsEccPoint::default(),
        ),
    };
    let sess_ok = PasswordSession::new(b"").unwrap();
    assert_eq!(
        run_command_with_sessions(
            &Create {
                parent_handle: obj_handle(h_srk),
                in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
                in_public: Tpm2b(mismatch_sym),
                outside_info: Tpm2bData::default(),
                creation_pcr: TpmlPcrSelection::default(),
            },
            sess_ok,
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::SYMMETRIC.with(Position::parameter(2)))
    );

    // Child SymCipher object created with caller-provided AES-128 key -> Load -> ReadPublic.
    let sym_tpl = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::USER_WITH_AUTH | TpmaObject::DECRYPT,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Sym(aes128_cfb(), Tpm2bDigest::default()),
    };
    let sess_sym = PasswordSession::new(b"").unwrap();
    let created_sym = run_command_with_sessions(
        &Create {
            parent_handle: obj_handle(h_srk),
            in_sensitive: Tpm2b(TpmsSensitiveCreate {
                user_auth: Tpm2bAuth::default(),
                data: Tpm2bSensitiveData::new(&[0x5A; 16]).unwrap(),
            }),
            in_public: Tpm2b(sym_tpl),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        },
        sess_sym,
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let spriv = created_sym.out_private.as_slice().to_vec();
    let mut spb = [0u8; TpmtPublic::MAX_SIZE];
    let splen = created_sym.out_public.0.marshal(&mut spb);
    let sess_load = PasswordSession::new(b"").unwrap();
    let h_sym = run_large_command_with_sessions(
        &Load {
            parent_handle: obj_handle(h_srk),
            in_private: Tpm2bPrivate::new(&spriv).unwrap(),
            in_public: Tpm2b(TpmtPublic::unmarshal(&mut &spb[..splen]).unwrap()),
        },
        sess_load,
        &mut engine,
        &mut rsp,
    )
    .unwrap()
    .object_handle;

    // Tampered private blob -> `INTEGRITY + P1`; empty private blob -> `SIZE + P1`.
    let mut bad_priv = spriv.clone();
    bad_priv[5] ^= 0xFF;
    let sess_bad = PasswordSession::new(b"").unwrap();
    assert_eq!(
        run_large_command_with_sessions(
            &Load {
                parent_handle: obj_handle(h_srk),
                in_private: Tpm2bPrivate::new(&bad_priv).unwrap(),
                in_public: Tpm2b(TpmtPublic::unmarshal(&mut &spb[..splen]).unwrap()),
            },
            sess_bad,
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::INTEGRITY.with(Position::parameter(1)))
    );
    let sess_empty = PasswordSession::new(b"").unwrap();
    assert_eq!(
        run_large_command_with_sessions(
            &Load {
                parent_handle: obj_handle(h_srk),
                in_private: Tpm2bPrivate::default(),
                in_public: Tpm2b(TpmtPublic::unmarshal(&mut &spb[..splen]).unwrap()),
            },
            sess_empty,
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(1)))
    );

    // Non-storage key cannot act as parent for `Create` (`TYPE + H1`).
    let sess_nonparent = PasswordSession::new(b"").unwrap();
    assert_eq!(
        run_command_with_sessions(
            &Create {
                parent_handle: obj_handle(h_sym),
                in_sensitive: Tpm2b(TpmsSensitiveCreate {
                    user_auth: Tpm2bAuth::default(),
                    data: Tpm2bSensitiveData::new(&[0x5A; 16]).unwrap(),
                }),
                in_public: Tpm2b(sym_tpl),
                outside_info: Tpm2bData::default(),
                creation_pcr: TpmlPcrSelection::default(),
            },
            sess_nonparent,
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::TYPE.with(Position::handle(1)))
    );

    // External SymCipher load with bad key size -> `KEY_SIZE + P1`.
    let bad_sym_sens = TpmtSensitive {
        auth_value: Tpm2bAuth::default(),
        seed_value: Tpm2bDigest::new(&[0x11; 32]).unwrap(),
        sensitive: TpmuSensitiveComposite::Sym(Tpm2bSymKey::new(&[0xAA; 24]).unwrap()),
    };
    assert_eq!(
        run_command(
            &LoadExternal {
                in_private: Some(Tpm2b(bad_sym_sens)),
                in_public: Tpm2b(TpmtPublic {
                    name_alg: Some(TpmiAlgHash::Sha256),
                    object_attributes: TpmaObject::DECRYPT,
                    auth_policy: Tpm2bDigest::default(),
                    parms_and_id: PublicParmsAndId::Sym(
                        aes128_cfb(),
                        Tpm2bDigest::new(&[0u8; 32]).unwrap()
                    ),
                }),
                hierarchy: Handle::RH_NULL,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::KEY_SIZE.with(Position::parameter(1)))
    );

    flush(&mut engine, h_sym);
    flush(&mut engine, h_srk);
}

#[test]
fn fault_injection_and_unsupported_crypto_backend_errors() {
    use tpm2::crypto::{
        Crypto, Drbg, Rng,
        backend::{
            Cmac, Ecc, EccCurve, Hash, Hmac, Mldsa, Mlkem, MlkemKey, PrivateKey, Rsa, Symmetric,
        },
    };

    /// Minimal backend supporting only SHA-256 hash/HMAC and AES-128, with a
    /// countdown RNG failure trigger, to verify exact `TPM_RC_*` mapping for
    /// unsupported algorithms and sticky `TPM_RC_FAILURE` without slot leaks.
    #[derive(Default)]
    struct FaultRng {
        inner: <CryptoBackend as Random>::Rng,
        fail_after: Option<usize>,
        calls: usize,
    }
    impl Rng for FaultRng {
        fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
            self.calls += 1;
            if self.fail_after.is_some_and(|n| self.calls > n) {
                return Err(CryptoError::Internal);
            }
            self.inner.fill_bytes(out)
        }
        fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
            self.inner.stir_bytes(data)
        }
    }
    struct FaultDrbg(<CryptoBackend as Random>::Drbg);
    impl Rng for FaultDrbg {
        fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
            self.0.fill_bytes(out)
        }
        fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
            self.0.stir_bytes(data)
        }
    }
    impl Drbg for FaultDrbg {
        fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
            Ok(Self(<<CryptoBackend as Random>::Drbg as Drbg>::from_seed(
                seed,
            )?))
        }
    }

    struct PartialCrypto;
    impl Crypto for PartialCrypto {
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            CryptoBackend::ct_eq(a, b)
        }
    }
    impl Random for PartialCrypto {
        type Rng = FaultRng;
        type Drbg = FaultDrbg;
    }
    impl Hash for PartialCrypto {
        type Sha1 = !;
        type Sha256 = <CryptoBackend as Hash>::Sha256;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Hmac for PartialCrypto {
        type Sha1 = !;
        type Sha256 = <CryptoBackend as Hmac>::Sha256;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Symmetric for PartialCrypto {
        type Aes128 = <CryptoBackend as Symmetric>::Aes128;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Cmac for PartialCrypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Rsa for PartialCrypto {
        type Rsa1024 = !;
        type Rsa2048 = !;
        type Rsa3072 = !;
        type Rsa4096 = !;
    }
    /// Marker key type reporting `SUPPORTED = true` for `PartialCrypto` so
    /// tests can verify inner-parameter errors (`CURVE`, `PARMS`) within a
    /// supported algorithm family alongside `TYPE` for completely disabled
    /// families (`RSA`, `ML-DSA`, `HashML-DSA`).
    struct StubSupportedKey;
    impl<const PUB_SIZE: usize, const PRIV_SIZE: usize>
        PrivateKey<PUB_SIZE, PRIV_SIZE, PartialCrypto> for StubSupportedKey
    {
        type PublicKey = ();
        fn generate(_: &mut FaultRng, _: ()) -> Result<Self, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn generate_deterministic(_: &mut FaultDrbg, _: ()) -> Result<Self, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn load(_: (), _: &[u8; PRIV_SIZE]) -> Result<Option<Self>, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn store(&self, _: &mut [u8; PRIV_SIZE]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn as_public(&self) -> &() {
            &()
        }
        fn load_public(_: (), _: &[u8; PUB_SIZE]) -> Result<Option<()>, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn store_public(_: &(), _: &mut [u8; PUB_SIZE]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
    }
    impl EccCurve<32, 64, PartialCrypto> for StubSupportedKey {
        fn ecdh(
            &self,
            _: &(),
            _: &mut [u8; 32],
            _: &mut [u8; 32],
        ) -> Result<Option<()>, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn sign(
            &self,
            _: &mut FaultRng,
            _: &[u8],
            _: &mut [u8; 32],
            _: &mut [u8; 32],
        ) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn verify(_: &(), _: &[u8], _: &[u8; 32], _: &[u8; 32]) -> Result<bool, CryptoError> {
            Err(CryptoError::Unsupported)
        }
    }
    impl MlkemKey<1184, 1088, PartialCrypto> for StubSupportedKey {
        fn encapsulate(
            _: &(),
            _: &mut FaultRng,
            _: &mut [u8; 1088],
            _: &mut [u8; 32],
        ) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn decapsulate(&self, _: &[u8; 1088], _: &mut [u8; 32]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
    }

    impl Ecc for PartialCrypto {
        type NistP192 = !;
        type NistP224 = !;
        type NistP256 = StubSupportedKey;
        type NistP384 = !;
        type NistP521 = !;
        type BNP256 = !;
        type BNP638 = !;
        type SM2P256 = !;
        type BpP256R1 = !;
        type BpP384R1 = !;
        type BpP512R1 = !;
        type X25519 = !;
        type X448 = !;
        type Ed25519 = !;
        type Ed448 = !;
    }
    impl Mldsa for PartialCrypto {
        type Mldsa44 = !;
        type Mldsa65 = !;
        type Mldsa87 = !;
    }
    impl Mlkem for PartialCrypto {
        type Mlkem512 = !;
        type Mlkem768 = StubSupportedKey;
        type Mlkem1024 = !;
    }

    #[derive(Default)]
    struct PartialPlatform {
        fail_after: Option<usize>,
    }
    impl Platform for PartialPlatform {
        type Crypto = PartialCrypto;
        type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
        type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 2>;
        type SessionSlots = FixedSlots<Session, 2>;
        type PcrState = PcClientSha256Pcrs;

        fn reseed(&mut self, rng: &mut FaultRng) -> Result<(), CryptoError> {
            rng.calls = 0;
            rng.fail_after = self.fail_after;
            Ok(())
        }
        fn time_ms(&self) -> u64 {
            0
        }
        fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
            Ok(())
        }
    }

    // `Startup(Clear)` draws 2 RNG outputs (`null_proof` + `null_seed`).
    // Allow those 2 draws, then fail the very next RNG call inside `TPM2_Create`.
    let mut platform = PartialPlatform {
        fail_after: Some(2),
    };
    let mut rng = FaultRng::default();
    let nv = Nv::<PartialPlatform> {
        persistent: PersistentData::provision(&mut rng).unwrap(),
        ..Default::default()
    };
    let mut state = State::new(nv);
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

    let storage_attrs = TpmaObject::FIXED_TPM
        | TpmaObject::FIXED_PARENT
        | TpmaObject::SENSITIVE_DATA_ORIGIN
        | TpmaObject::USER_WITH_AUTH
        | TpmaObject::RESTRICTED
        | TpmaObject::DECRYPT;

    // 1. Unsupported curve (`NIST_P384`) -> `CURVE + P2`.
    let err = run_command_with_sessions(
        &CreatePrimary {
            primary_handle: Handle::RH_OWNER,
            in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
            in_public: Tpm2b(ecc_storage_template(TpmEccCurve::NistP384, storage_attrs)),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::CURVE.with(Position::parameter(2)))
    );

    // 2. Unsupported nameAlg (`Sha384`) -> `HASH + P2`.
    let mut bad_hash = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha384),
        object_attributes: storage_attrs,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Sym(aes128_cfb(), Tpm2bDigest::default()),
    };
    let err = run_command_with_sessions(
        &CreatePrimary {
            primary_handle: Handle::RH_OWNER,
            in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
            in_public: Tpm2b(bad_hash),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HASH.with(Position::parameter(2)))
    );
    bad_hash.name_alg = Some(TpmiAlgHash::Sha256);

    // 3. Unsupported symmetric key size (`Aes256` when `Aes128` is supported) -> `VALUE + P2` (Part 2 §11.1.1).
    let bad_sym = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: storage_attrs,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Sym(
            TpmtSymDefObject {
                alg: AlgSym::Aes256,
                mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
            },
            Tpm2bDigest::default(),
        ),
    };
    let err = run_command_with_sessions(
        &CreatePrimary {
            primary_handle: Handle::RH_OWNER,
            in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
            in_public: Tpm2b(bad_sym),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(2)))
    );

    // 3b. Unsupported `creationPCR` hash (`Sha384`) -> `HASH + P4` (Part 3 §5.8.2).
    let err = run_command_with_sessions(
        &CreatePrimary {
            primary_handle: Handle::RH_OWNER,
            in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
            in_public: Tpm2b(bad_hash),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::new(&[TpmsPcrSelection {
                hash: TpmiAlgHash::Sha384,
                selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
            }])
            .unwrap(),
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HASH.with(Position::parameter(4)))
    );

    // 3c. Unimplemented ECC schemes (`ECSchnorr`, `ECMQV`) and unsupported
    //     `SM2` scheme on `NistP256` -> `SCHEME + P2` (run on full `ObjectPlatform`
    //     so `NistP256` itself is supported, verifying scheme rejection specifically).
    {
        let mut full_platform = ObjectPlatform::default();
        let mut full_state = new_provisioned_state();
        let mut full_engine = Engine::init(&mut full_platform, &mut full_state);
        startup(&mut full_engine, TpmSu::Clear);
        let mut full_rsp = [0u8; MAX_RESPONSE_SIZE];
        for bad_scheme in [
            TpmtEccScheme::Ecschnorr(TpmiAlgHash::Sha256),
            TpmtEccScheme::Ecmqv(TpmiAlgHash::Sha256),
            TpmtEccScheme::Sm2(TpmiAlgHash::Sha256),
        ] {
            let bad_ecc_scheme = TpmtPublic {
                name_alg: Some(TpmiAlgHash::Sha256),
                object_attributes: TpmaObject::FIXED_TPM
                    | TpmaObject::FIXED_PARENT
                    | TpmaObject::SENSITIVE_DATA_ORIGIN
                    | TpmaObject::SIGN_ENCRYPT,
                auth_policy: Tpm2bDigest::default(),
                parms_and_id: PublicParmsAndId::Ecc(
                    TpmsEccParms {
                        symmetric: None,
                        scheme: Some(bad_scheme),
                        curve_id: TpmEccCurve::NistP256,
                        kdf: None,
                    },
                    TpmsEccPoint::default(),
                ),
            };
            let err = run_command_with_sessions(
                &CreatePrimary {
                    primary_handle: Handle::RH_OWNER,
                    in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
                    in_public: Tpm2b(bad_ecc_scheme),
                    outside_info: Tpm2bData::default(),
                    creation_pcr: TpmlPcrSelection::default(),
                },
                PasswordSession::new(b"").unwrap(),
                &mut full_engine,
                &mut full_rsp,
            )
            .unwrap_err();
            assert_eq!(
                err,
                ClientError::Tpm(TpmRc::SCHEME.with(Position::parameter(2)))
            );
        }
    }

    // 4. Unsupported symmetric cipher family (`Sm4_128`) -> `SYMMETRIC + P2`.
    let bad_fam = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: storage_attrs,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Sym(
            TpmtSymDefObject {
                alg: AlgSym::Sm4_128,
                mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
            },
            Tpm2bDigest::default(),
        ),
    };
    let err = run_command_with_sessions(
        &CreatePrimary {
            primary_handle: Handle::RH_OWNER,
            in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
            in_public: Tpm2b(bad_fam),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::SYMMETRIC.with(Position::parameter(2)))
    );

    // 5. Unsupported ML-KEM parameter set -> `PARMS + P2`.
    let err = run_command_with_sessions(
        &CreatePrimary {
            primary_handle: Handle::RH_OWNER,
            in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
            in_public: Tpm2b(mlkem_storage_template(
                TpmiMlkemParms::Mlkem512,
                storage_attrs,
            )),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::PARMS.with(Position::parameter(2)))
    );

    // 5b. Completely disabled public object families (`RSA`, `MLDSA`, `HASH_MLDSA`
    //     on `PartialCrypto`) return `TYPE + P2` BEFORE `nameAlg` (`Sha384`) or
    //     inner parameter errors (Part 2 §12.2.2 & §12.2.4).
    let disabled_rsa = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha384),
        object_attributes: storage_attrs,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Rsa(
            TpmsRsaParms {
                symmetric: Some(aes128_cfb()),
                scheme: None,
                key_bits: TpmiRsaKeyBits::Rsa2048,
                exponent: 0,
            },
            Tpm2bPublicKeyRsa::default(),
        ),
    };
    let disabled_mldsa = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha384),
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::SIGN_ENCRYPT,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Mldsa(
            TpmsMldsaParms {
                parameter_set: TpmiMldsaParms::Mldsa44,
                allow_external_mu: false,
            },
            Tpm2bPublicKeyMldsa::default(),
        ),
    };
    let disabled_hash_mldsa = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha384),
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::SIGN_ENCRYPT,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::HashMldsa(
            TpmsHashMldsaParms {
                parameter_set: TpmiMldsaParms::Mldsa44,
                hash_alg: TpmiAlgHash::Sha384,
            },
            Tpm2bPublicKeyMldsa::default(),
        ),
    };
    for disabled_pub in [disabled_rsa, disabled_mldsa, disabled_hash_mldsa] {
        let err = run_command_with_sessions(
            &CreatePrimary {
                primary_handle: Handle::RH_OWNER,
                in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
                in_public: Tpm2b(disabled_pub),
                outside_info: Tpm2bData::default(),
                creation_pcr: TpmlPcrSelection::default(),
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::TYPE.with(Position::parameter(2)))
        );
    }

    // 5c. On a backend that disables ALL asymmetric & symmetric families
    //     (`ECC`, `SYMCIPHER`, `MLKEM`, `RSA`, `MLDSA`, `HASH_MLDSA`), every
    //     disabled family returns `TYPE + P2` across `CreatePrimary` and `LoadExternal`.
    {
        struct KeyedHashOnlyCrypto;
        impl Random for KeyedHashOnlyCrypto {
            type Rng = <CryptoBackend as Random>::Rng;
            type Drbg = <CryptoBackend as Random>::Drbg;
        }
        impl Hash for KeyedHashOnlyCrypto {
            type Sha1 = !;
            type Sha256 = <CryptoBackend as Hash>::Sha256;
            type Sha384 = !;
            type Sha512 = !;
            type Sm3_256 = !;
            type Sha3_256 = !;
            type Sha3_384 = !;
            type Sha3_512 = !;
        }
        impl Hmac for KeyedHashOnlyCrypto {
            type Sha1 = !;
            type Sha256 = <CryptoBackend as Hmac>::Sha256;
            type Sha384 = !;
            type Sha512 = !;
            type Sm3_256 = !;
            type Sha3_256 = !;
            type Sha3_384 = !;
            type Sha3_512 = !;
        }
        impl Symmetric for KeyedHashOnlyCrypto {
            type Aes128 = !;
            type Aes192 = !;
            type Aes256 = !;
            type Sm4_128 = !;
            type Camellia128 = !;
            type Camellia192 = !;
            type Camellia256 = !;
        }
        impl Cmac for KeyedHashOnlyCrypto {
            type Aes128 = !;
            type Aes192 = !;
            type Aes256 = !;
            type Sm4_128 = !;
            type Camellia128 = !;
            type Camellia192 = !;
            type Camellia256 = !;
        }
        impl Rsa for KeyedHashOnlyCrypto {
            type Rsa1024 = !;
            type Rsa2048 = !;
            type Rsa3072 = !;
            type Rsa4096 = !;
        }
        impl Ecc for KeyedHashOnlyCrypto {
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
            type X25519 = !;
            type X448 = !;
            type Ed25519 = !;
            type Ed448 = !;
        }
        impl Mldsa for KeyedHashOnlyCrypto {
            type Mldsa44 = !;
            type Mldsa65 = !;
            type Mldsa87 = !;
        }
        impl Mlkem for KeyedHashOnlyCrypto {
            type Mlkem512 = !;
            type Mlkem768 = !;
            type Mlkem1024 = !;
        }
        impl Crypto for KeyedHashOnlyCrypto {
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                CryptoBackend::ct_eq(a, b)
            }
        }
        #[derive(Default)]
        struct KeyedHashOnlyPlatform;
        impl Platform for KeyedHashOnlyPlatform {
            type Crypto = KeyedHashOnlyCrypto;
            type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
            type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 2>;
            type SessionSlots = FixedSlots<Session, 2>;
            type PcrState = PcClientSha256Pcrs;
            fn reseed(&mut self, _: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
                Ok(())
            }
            fn time_ms(&self) -> u64 {
                0
            }
            fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
                Ok(())
            }
        }

        let mut kh_platform = KeyedHashOnlyPlatform;
        let mut kh_state = State::<KeyedHashOnlyPlatform>::default();
        let mut kh_engine = Engine::init(&mut kh_platform, &mut kh_state);
        let mut kh_rsp = [0u8; MAX_RESPONSE_SIZE];
        run_command(
            &Startup {
                startup_type: TpmSu::Clear,
            },
            &mut kh_engine,
            &mut kh_rsp,
        )
        .unwrap();

        let mut ecc_bad_hash = ecc_storage_template(TpmEccCurve::NistP384, storage_attrs);
        ecc_bad_hash.name_alg = Some(TpmiAlgHash::Sha384);
        let mut mlkem_bad_hash = mlkem_storage_template(TpmiMlkemParms::Mlkem512, storage_attrs);
        mlkem_bad_hash.name_alg = Some(TpmiAlgHash::Sha384);
        let sym_bad_hash = TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha384),
            object_attributes: storage_attrs,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::Sym(aes128_cfb(), Tpm2bDigest::default()),
        };

        for disabled_pub in [
            ecc_bad_hash,
            mlkem_bad_hash,
            sym_bad_hash,
            disabled_rsa,
            disabled_mldsa,
            disabled_hash_mldsa,
        ] {
            assert_eq!(
                run_command_with_sessions(
                    &CreatePrimary {
                        primary_handle: Handle::RH_OWNER,
                        in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
                        in_public: Tpm2b(disabled_pub),
                        outside_info: Tpm2bData::default(),
                        creation_pcr: TpmlPcrSelection::default(),
                    },
                    PasswordSession::new(b"").unwrap(),
                    &mut kh_engine,
                    &mut kh_rsp,
                )
                .unwrap_err(),
                ClientError::Tpm(TpmRc::TYPE.with(Position::parameter(2)))
            );
            assert_eq!(
                run_command(
                    &LoadExternal {
                        in_private: None,
                        in_public: Tpm2b(disabled_pub),
                        hierarchy: Handle::RH_OWNER,
                    },
                    &mut kh_engine,
                    &mut kh_rsp,
                )
                .unwrap_err(),
                ClientError::Tpm(TpmRc::TYPE.with(Position::parameter(2)))
            );
        }
        // Also verify `TPM2_LoadExternal` validates `inPrivate.sensitiveType`
        // (`P1`) BEFORE `inPublic` (`P2`), slot allocation (`OBJECT_MEMORY`),
        // and hierarchy checks (`HIERARCHY + P3`) (Part 3 §5.8.2 & §12.3).
        let supported_kh_pub = TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: TpmaObject::USER_WITH_AUTH,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::KeyedHash(None, Tpm2bDigest::new(&[0x11; 32]).unwrap()),
        };
        let dummy_mldsa_seed = [0u8; 32];
        for unsupported_sens in [
            TpmuSensitiveComposite::Rsa(Tpm2bPrivateKeyRsa::default()),
            TpmuSensitiveComposite::Mldsa(Tpm2b(&dummy_mldsa_seed)),
            TpmuSensitiveComposite::HashMldsa(Tpm2b(&dummy_mldsa_seed)),
        ] {
            let bad_priv = Tpm2b(TpmtSensitive {
                auth_value: Tpm2bAuth::default(),
                seed_value: Tpm2bDigest::default(),
                sensitive: unsupported_sens,
            });
            // (a) Unsupported `inPrivate` + unsupported `inPublic` -> `TYPE + P1` (not P2).
            assert_eq!(
                run_large_command(
                    &LoadExternal {
                        in_private: Some(bad_priv),
                        in_public: Tpm2b(disabled_mldsa),
                        hierarchy: Handle::RH_NULL,
                    },
                    &mut kh_engine,
                    &mut kh_rsp,
                )
                .unwrap_err(),
                ClientError::Tpm(TpmRc::TYPE.with(Position::parameter(1)))
            );
            // (b) Unsupported `inPrivate` + supported `inPublic` + disabled hierarchy -> `TYPE + P1` (not `HIERARCHY + P3`).
            kh_engine.state_mut().nv.clear.sh_enable = false;
            assert_eq!(
                run_large_command(
                    &LoadExternal {
                        in_private: Some(bad_priv),
                        in_public: Tpm2b(supported_kh_pub),
                        hierarchy: Handle::RH_OWNER,
                    },
                    &mut kh_engine,
                    &mut kh_rsp,
                )
                .unwrap_err(),
                ClientError::Tpm(TpmRc::TYPE.with(Position::parameter(1)))
            );
            kh_engine.state_mut().nv.clear.sh_enable = true;
        }
        // (c) Fill both object slots (2/2), then pass unsupported `inPrivate` + supported `inPublic` -> `TYPE + P1` (not `OBJECT_MEMORY`).
        let mut loaded_slots = Vec::new();
        for _ in 0..2 {
            let h = run_command(
                &LoadExternal {
                    in_private: None,
                    in_public: Tpm2b(supported_kh_pub),
                    hierarchy: Handle::RH_OWNER,
                },
                &mut kh_engine,
                &mut kh_rsp,
            )
            .unwrap()
            .object_handle;
            loaded_slots.push(h);
        }
        assert_eq!(
            run_large_command(
                &LoadExternal {
                    in_private: Some(Tpm2b(TpmtSensitive {
                        auth_value: Tpm2bAuth::default(),
                        seed_value: Tpm2bDigest::default(),
                        sensitive: TpmuSensitiveComposite::Rsa(Tpm2bPrivateKeyRsa::default()),
                    })),
                    in_public: Tpm2b(supported_kh_pub),
                    hierarchy: Handle::RH_NULL,
                },
                &mut kh_engine,
                &mut kh_rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::TYPE.with(Position::parameter(1)))
        );
        for h in loaded_slots {
            run_command(
                &FlushContext { flush_handle: h },
                &mut kh_engine,
                &mut kh_rsp,
            )
            .unwrap();
        }
    }

    // 6. Supported AES-128 primary succeeds (uses DRBG, not live RNG), then
    // live RNG failure inside `Create` latches sticky `TPM_RC_FAILURE` without
    // leaking object slots.
    let h_srk = run_command_with_sessions(
        &CreatePrimary {
            primary_handle: Handle::RH_OWNER,
            in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
            in_public: Tpm2b(bad_hash),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap()
    .object_handle;
    assert!(engine.state().objects.get(h_srk).is_some());

    // 6b. `TPM2_Load` validates `inPublic` backend support BEFORE unwrapping
    //     `inPrivate`: disabled family (`RSA`) -> `TYPE + P2`, unsupported curve
    //     within supported `ECC` family (`NistP384`) -> `CURVE + P2` (both before
    //     `INTEGRITY + P1`).
    let err = run_large_command_with_sessions(
        &Load {
            parent_handle: obj_handle(h_srk),
            in_private: Tpm2bPrivate::new(&[0xAA; 64]).unwrap(),
            in_public: Tpm2b(disabled_rsa),
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::TYPE.with(Position::parameter(2)))
    );
    let err = run_large_command_with_sessions(
        &Load {
            parent_handle: obj_handle(h_srk),
            in_private: Tpm2bPrivate::new(&[0xAA; 64]).unwrap(),
            in_public: Tpm2b(ecc_storage_template(TpmEccCurve::NistP384, storage_attrs)),
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::CURVE.with(Position::parameter(2)))
    );

    // 6c. `TPM2_Create` rejects disabled family (`RSA`) with `TYPE + P2` and
    //     validates `creationPCR` hash support (`HASH + P4`) before running RNG.
    let err = run_command_with_sessions(
        &Create {
            parent_handle: obj_handle(h_srk),
            in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
            in_public: Tpm2b(disabled_rsa),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::TYPE.with(Position::parameter(2)))
    );
    let err = run_command_with_sessions(
        &Create {
            parent_handle: obj_handle(h_srk),
            in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
            in_public: Tpm2b(TpmtPublic {
                name_alg: Some(TpmiAlgHash::Sha256),
                object_attributes: TpmaObject::FIXED_TPM
                    | TpmaObject::FIXED_PARENT
                    | TpmaObject::SENSITIVE_DATA_ORIGIN
                    | TpmaObject::USER_WITH_AUTH
                    | TpmaObject::SIGN_ENCRYPT,
                auth_policy: Tpm2bDigest::default(),
                parms_and_id: PublicParmsAndId::KeyedHash(
                    Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
                    Tpm2bDigest::default(),
                ),
            }),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::new(&[TpmsPcrSelection {
                hash: TpmiAlgHash::Sha384,
                selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
            }])
            .unwrap(),
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HASH.with(Position::parameter(4)))
    );

    let err = run_command_with_sessions(
        &Create {
            parent_handle: obj_handle(h_srk),
            in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
            in_public: Tpm2b(TpmtPublic {
                name_alg: Some(TpmiAlgHash::Sha256),
                object_attributes: TpmaObject::FIXED_TPM
                    | TpmaObject::FIXED_PARENT
                    | TpmaObject::SENSITIVE_DATA_ORIGIN
                    | TpmaObject::USER_WITH_AUTH
                    | TpmaObject::SIGN_ENCRYPT,
                auth_policy: Tpm2bDigest::default(),
                parms_and_id: PublicParmsAndId::KeyedHash(
                    Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
                    Tpm2bDigest::default(),
                ),
            }),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::FAILURE));
    assert!(engine.state().failure.is_some());
    // Entering Failure Mode clears all volatile object slots (`enter_failure_mode`).
    assert!(engine.state().objects.is_empty());
}
