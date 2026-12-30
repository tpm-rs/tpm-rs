//! End-to-end integration tests for `TPM2_ContextSave` (`0x00000162`),
//! `TPM2_ContextLoad` (`0x00000161`), and saved-session `TPM2_FlushContext` /
//! `TPM2_StartAuthSession` lifecycle (Part 1 §27, Part 3 §28.2–§28.4).

use tpm2::commands::{
    Clear, ContextLoad, ContextSave, Create, CreatePrimary, Decapsulate, Encapsulate, FlushContext,
    GetCapability, GetRandom, GetSessionAuditDigest, HMAC, Load, LoadExternal, PCRExtend,
    PolicyAuthValue, PolicyCommandCode, PolicyGetDigest, PolicyPCR, ReadClock, ReadPublic,
    Shutdown, SignDigest, StartAuthSession, Startup, Unseal, VerifyDigestSignature,
};
use tpm2::crypto::{Block, CipherInput, CryptoError, Direction, SymmetricKey, hash, hmac, kdfa};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Alg, AlgSym, Command, CommandHeader, Connection, EntityHandle, Handle, Locality, Marshal, Name,
    NameBuf, ObjectHandle, PublicParmsAndId, ResponseHeader, Tpm2b, Tpm2bAuth, Tpm2bContextData,
    Tpm2bData, Tpm2bDigest, Tpm2bEncryptedSecret, Tpm2bMaxBuffer, Tpm2bNonce, Tpm2bPrivate,
    Tpm2bSensitiveData, TpmCap, TpmCc, TpmEccCurve, TpmPt, TpmSe, TpmSu, TpmaObject,
    TpmiAlgCipherMode, TpmiAlgHash, TpmiAlgSymMode, TpmiMlkemParms, TpmiStCommandTag,
    TpmlDigestValues, TpmlPcrSelection, TpmsCapabilityData, TpmsContext, TpmsEccParms,
    TpmsEccPoint, TpmsMlkemParms, TpmsPcrSelect, TpmsPcrSelection, TpmsSensitiveCreate,
    TpmtEccScheme, TpmtHa, TpmtHaBuf, TpmtKeyedHashScheme, TpmtPublic, TpmtSymDef,
    TpmtSymDefObject, TpmtTkHashcheck, TpmuAttest, Unmarshal,
};
use tpm2_boringssl::BoringSsl as CryptoBackend;
use tpm2_client::protocol::unmarshal_response;
use tpm2_client::sessions::{AuthorizationArea, PasswordSession};
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::{AuthBuf, DigestBuf, LoadedObject, ObjectKey, SeedBuf, SequenceType};
use tpm2_engine::pcr::PcClientSha256Pcrs;
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{MAX_ACTIVE_SESSIONS, Nv, PersistentData, Session, SessionKind, State};
use tpm2_engine::{Engine, MAX_COMMAND_SIZE, MAX_RESPONSE_SIZE, ResponseBufferTooSmall};

type EngineError = ClientError<ResponseBufferTooSmall>;

#[derive(Default)]
struct ContextPlatform {
    now_ms: u64,
}

impl Platform for ContextPlatform {
    type Crypto = CryptoBackend;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type ObjectSlots = FixedSlots<LoadedObject<CryptoBackend>, 4>;
    type SessionSlots = FixedSlots<Session, 4>;
    type PcrState = PcClientSha256Pcrs;

    fn reseed(
        &mut self,
        _rng: &mut <Self::Crypto as tpm2::crypto::backend::Random>::Rng,
    ) -> Result<(), CryptoError> {
        Ok(())
    }

    fn time_ms(&self) -> u64 {
        self.now_ms
    }

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
    }
}

fn new_provisioned_state() -> State<ContextPlatform> {
    let mut rng = <CryptoBackend as tpm2::crypto::backend::Random>::Rng::default();
    let persistent = PersistentData::provision(&mut rng).unwrap();
    State::new(Nv {
        persistent,
        ..Nv::default()
    })
}

fn startup(engine: &mut Engine<'_, ContextPlatform>, startup_type: TpmSu) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Startup { startup_type }, engine, &mut rsp).unwrap();
}

fn shutdown(engine: &mut Engine<'_, ContextPlatform>, shutdown_type: TpmSu) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Shutdown { shutdown_type }, engine, &mut rsp).unwrap();
}

/// Marshals and executes commands whose `MAX_SIZE` exceeds `tpm2-client`'s
/// 4096-byte stack buffer (e.g. `Load`, `ContextLoad`, `ContextSave`).
fn run_large_with_sessions<'a, C: Command<MaxBuffer = [u8; N]>, T: Connection, const N: usize>(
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

fn run_large<'a, C: Command<MaxBuffer = [u8; N]>, T: Connection, const N: usize>(
    cmd: &C,
    tpm: &mut T,
    resp_buffer: &'a mut [u8],
) -> Result<C::Response<'a>, ClientError<T::Error>> {
    run_large_with_sessions(cmd, (), tpm, resp_buffer)
}

#[derive(Clone)]
struct SavedContextOwned {
    sequence: u64,
    saved_handle: Handle,
    hierarchy: Handle,
    blob: Vec<u8>,
}

impl SavedContextOwned {
    fn as_tpms(&self) -> TpmsContext<'_> {
        TpmsContext {
            sequence: self.sequence,
            saved_handle: self.saved_handle,
            hierarchy: self.hierarchy,
            context_blob: Tpm2bContextData::new(&self.blob).unwrap(),
        }
    }
}

fn save_context(
    engine: &mut Engine<'_, ContextPlatform>,
    handle: Handle,
) -> Result<SavedContextOwned, EngineError> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_large(
        &ContextSave {
            save_handle: handle,
        },
        engine,
        &mut rsp,
    )?;
    Ok(SavedContextOwned {
        sequence: out.context.sequence,
        saved_handle: out.context.saved_handle,
        hierarchy: out.context.hierarchy,
        blob: out.context.context_blob.as_slice().to_vec(),
    })
}

fn load_context(
    engine: &mut Engine<'_, ContextPlatform>,
    ctx: &SavedContextOwned,
) -> Result<Handle, EngineError> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_large(
        &ContextLoad {
            context: ctx.as_tpms(),
        },
        engine,
        &mut rsp,
    )?;
    Ok(out.loaded_handle)
}

fn flush(engine: &mut Engine<'_, ContextPlatform>, handle: Handle) -> Result<(), EngineError> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(
        &FlushContext {
            flush_handle: handle,
        },
        engine,
        &mut rsp,
    )
}

fn aes128_cfb() -> TpmtSymDefObject {
    TpmtSymDefObject {
        alg: AlgSym::Aes128,
        mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
    }
}

fn ecc_storage_template(attrs: TpmaObject) -> TpmtPublic<'static> {
    TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: attrs,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Ecc(
            TpmsEccParms {
                symmetric: Some(aes128_cfb()),
                scheme: None,
                curve_id: TpmEccCurve::NistP256,
                kdf: None,
            },
            TpmsEccPoint::default(),
        ),
    }
}

fn create_primary(
    engine: &mut Engine<'_, ContextPlatform>,
    hierarchy: Handle,
    template: TpmtPublic<'_>,
    user_auth: &[u8],
) -> (Handle, Vec<u8>) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_large_with_sessions(
        &CreatePrimary {
            primary_handle: hierarchy,
            in_sensitive: Tpm2b(TpmsSensitiveCreate {
                user_auth: Tpm2bAuth::new(user_auth).unwrap(),
                data: Tpm2bSensitiveData::default(),
            }),
            in_public: Tpm2b(template),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        },
        PasswordSession::new(&[]).unwrap(),
        engine,
        &mut rsp,
    )
    .unwrap();
    let mut name_buf = [0u8; Name::MAX_BYTES];
    let name_bytes = out.name.to_bytes(&mut name_buf).to_vec();
    (out.object_handle, name_bytes)
}

fn create_and_load_child(
    engine: &mut Engine<'_, ContextPlatform>,
    parent: Handle,
    parent_auth: &[u8],
    template: TpmtPublic<'_>,
    user_auth: &[u8],
    sensitive_data: &[u8],
) -> Handle {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let created = run_large_with_sessions(
        &Create {
            parent_handle: ObjectHandle {
                handle: parent,
                digest: None,
            },
            in_sensitive: Tpm2b(TpmsSensitiveCreate {
                user_auth: Tpm2bAuth::new(user_auth).unwrap(),
                data: Tpm2bSensitiveData::new(sensitive_data).unwrap(),
            }),
            in_public: Tpm2b(template),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        },
        PasswordSession::new(parent_auth).unwrap(),
        engine,
        &mut rsp,
    )
    .unwrap();
    let priv_bytes = created.out_private.as_slice().to_vec();
    let mut pub_buf = [0u8; TpmtPublic::MAX_SIZE];
    let pub_len = created.out_public.0.marshal(&mut pub_buf);
    let mut pub_cursor = &pub_buf[..pub_len];
    let out_pub = TpmtPublic::unmarshal(&mut pub_cursor).unwrap();

    let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
    let loaded = run_large_with_sessions(
        &Load {
            parent_handle: ObjectHandle {
                handle: parent,
                digest: None,
            },
            in_private: Tpm2bPrivate::new(&priv_bytes).unwrap(),
            in_public: Tpm2b(out_pub),
        },
        PasswordSession::new(parent_auth).unwrap(),
        engine,
        &mut rsp2,
    )
    .unwrap();
    loaded.object_handle
}

fn read_public_names(
    engine: &mut Engine<'_, ContextPlatform>,
    handle: Handle,
) -> (Vec<u8>, Vec<u8>) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_large(
        &ReadPublic {
            object_handle: ObjectHandle {
                handle,
                digest: None,
            },
        },
        engine,
        &mut rsp,
    )
    .unwrap();
    let mut nbuf = [0u8; Name::MAX_BYTES];
    let mut qbuf = [0u8; Name::MAX_BYTES];
    (
        out.name.to_bytes(&mut nbuf).to_vec(),
        out.qualified_name.to_bytes(&mut qbuf).to_vec(),
    )
}

fn start_session(
    engine: &mut Engine<'_, ContextPlatform>,
    session_type: TpmSe,
    symmetric: Option<TpmtSymDef>,
) -> Result<Handle, EngineError> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_command(
        &StartAuthSession {
            tpm_key: None,
            bind: EntityHandle::Handle(Handle::RH_NULL),
            nonce_caller: Tpm2bNonce::new(&[0x37u8; 16]).unwrap(),
            encrypted_salt: Tpm2bEncryptedSecret::default(),
            session_type,
            symmetric,
            auth_hash: TpmiAlgHash::Sha256,
        },
        engine,
        &mut rsp,
    )?;
    Ok(out.session_handle)
}

fn get_policy_digest(
    engine: &mut Engine<'_, ContextPlatform>,
    session: Handle,
) -> Result<Vec<u8>, EngineError> {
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

#[test]
fn context_save_and_load_objects_hierarchies_clear_and_st_clear() {
    let mut platform = ContextPlatform::default();
    let mut state = new_provisioned_state();

    let storage_attrs = TpmaObject::FIXED_TPM
        | TpmaObject::FIXED_PARENT
        | TpmaObject::SENSITIVE_DATA_ORIGIN
        | TpmaObject::USER_WITH_AUTH
        | TpmaObject::RESTRICTED
        | TpmaObject::DECRYPT;
    let st_clear_storage_attrs = storage_attrs | TpmaObject::ST_CLEAR;

    let (
        ctx_srk,
        srk_names,
        ctx_ecdsa,
        ecdsa_names,
        ctx_mlkem,
        ctx_sealed,
        ctx_hmac,
        ctx_st_clear_prim,
        ctx_st_clear_child,
        ctx_plat,
        ctx_null,
        ctx_ek,
    ) = {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);

        // 1. Owner SRK + child keys (ECDSA, ML-KEM, Sealed, HMAC).
        let (srk, _) = create_primary(
            &mut engine,
            Handle::RH_OWNER,
            ecc_storage_template(storage_attrs),
            b"srkpw",
        );
        let srk_names = read_public_names(&mut engine, srk);
        let ctx_srk = save_context(&mut engine, srk).unwrap();
        assert_eq!(ctx_srk.saved_handle, Handle(0x8000_0000));
        assert_eq!(ctx_srk.hierarchy, Handle::RH_OWNER);
        assert_eq!(ctx_srk.sequence, 1);
        // Object stays loaded in TPM RAM after ContextSave (Part 1 §27.4).
        assert_eq!(read_public_names(&mut engine, srk), srk_names);

        let ecdsa = create_and_load_child(
            &mut engine,
            srk,
            b"srkpw",
            TpmtPublic {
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
            },
            b"sigpw",
            &[],
        );
        let ecdsa_names = read_public_names(&mut engine, ecdsa);
        let ctx_ecdsa = save_context(&mut engine, ecdsa).unwrap();
        assert_eq!(ctx_ecdsa.saved_handle, Handle(0x8000_0000));
        assert_eq!(ctx_ecdsa.hierarchy, Handle::RH_OWNER);
        assert_eq!(ctx_ecdsa.sequence, 2);
        flush(&mut engine, ecdsa).unwrap();

        let mlkem = create_and_load_child(
            &mut engine,
            srk,
            b"srkpw",
            TpmtPublic {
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
                    tpm2::Tpm2bPublicKeyMlkem::default(),
                ),
            },
            b"kempw",
            &[],
        );
        let ctx_mlkem = save_context(&mut engine, mlkem).unwrap();
        flush(&mut engine, mlkem).unwrap();

        let sealed = create_and_load_child(
            &mut engine,
            srk,
            b"srkpw",
            TpmtPublic {
                name_alg: Some(TpmiAlgHash::Sha256),
                object_attributes: TpmaObject::FIXED_TPM
                    | TpmaObject::FIXED_PARENT
                    | TpmaObject::USER_WITH_AUTH,
                auth_policy: Tpm2bDigest::default(),
                parms_and_id: PublicParmsAndId::KeyedHash(None, Tpm2bDigest::default()),
            },
            b"sealpw",
            b"super-secret-context-payload",
        );
        let ctx_sealed = save_context(&mut engine, sealed).unwrap();
        flush(&mut engine, sealed).unwrap();

        let hmac_key = create_and_load_child(
            &mut engine,
            srk,
            b"srkpw",
            TpmtPublic {
                name_alg: Some(TpmiAlgHash::Sha256),
                object_attributes: TpmaObject::FIXED_TPM
                    | TpmaObject::FIXED_PARENT
                    | TpmaObject::USER_WITH_AUTH
                    | TpmaObject::SIGN_ENCRYPT,
                auth_policy: Tpm2bDigest::default(),
                parms_and_id: PublicParmsAndId::KeyedHash(
                    Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
                    Tpm2bDigest::default(),
                ),
            },
            b"hmacpw",
            b"hmac-key-material-1234",
        );
        let ctx_hmac = save_context(&mut engine, hmac_key).unwrap();
        flush(&mut engine, hmac_key).unwrap();
        flush(&mut engine, srk).unwrap();

        // 2. Direct ST_CLEAR primary AND child without ST_CLEAR bit (must inherit `st_clear` -> `0x8000_0002`!).
        let (st_prim, _) = create_primary(
            &mut engine,
            Handle::RH_OWNER,
            ecc_storage_template(st_clear_storage_attrs),
            b"stpw",
        );
        let ctx_st_clear_prim = save_context(&mut engine, st_prim).unwrap();
        assert_eq!(ctx_st_clear_prim.saved_handle, Handle(0x8000_0002));
        assert_eq!(ctx_st_clear_prim.hierarchy, Handle::RH_OWNER);

        let st_child = create_and_load_child(
            &mut engine,
            st_prim,
            b"stpw",
            TpmtPublic {
                name_alg: Some(TpmiAlgHash::Sha256),
                object_attributes: TpmaObject::FIXED_TPM
                    | TpmaObject::FIXED_PARENT
                    | TpmaObject::USER_WITH_AUTH,
                auth_policy: Tpm2bDigest::default(),
                parms_and_id: PublicParmsAndId::KeyedHash(None, Tpm2bDigest::default()),
            },
            b"childpw",
            b"inherited-st-clear",
        );
        let ctx_st_clear_child = save_context(&mut engine, st_child).unwrap();
        assert_eq!(
            ctx_st_clear_child.saved_handle,
            Handle(0x8000_0002),
            "child of ST_CLEAR parent must inherit 0x8000_0002"
        );
        flush(&mut engine, st_child).unwrap();
        flush(&mut engine, st_prim).unwrap();

        // 3. Platform, Null, and Endorsement primaries.
        let (plat, _) = create_primary(
            &mut engine,
            Handle::RH_PLATFORM,
            ecc_storage_template(storage_attrs),
            &[],
        );
        let ctx_plat = save_context(&mut engine, plat).unwrap();
        assert_eq!(ctx_plat.hierarchy, Handle::RH_PLATFORM);
        flush(&mut engine, plat).unwrap();

        let (null_obj, _) = create_primary(
            &mut engine,
            Handle::RH_NULL,
            ecc_storage_template(storage_attrs),
            &[],
        );
        let ctx_null = save_context(&mut engine, null_obj).unwrap();
        assert_eq!(ctx_null.hierarchy, Handle::RH_NULL);
        flush(&mut engine, null_obj).unwrap();

        let (ek, _) = create_primary(
            &mut engine,
            Handle::RH_ENDORSEMENT,
            ecc_storage_template(storage_attrs),
            &[],
        );
        let ctx_ek = save_context(&mut engine, ek).unwrap();
        assert_eq!(ctx_ek.hierarchy, Handle::RH_ENDORSEMENT);
        flush(&mut engine, ek).unwrap();

        // 4. Reload each child object and exercise actual crypto commands on it!
        let h_ecdsa = load_context(&mut engine, &ctx_ecdsa).unwrap();
        assert_eq!(read_public_names(&mut engine, h_ecdsa), ecdsa_names);
        let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let digest =
            hash::<CryptoBackend>(TpmiAlgHash::Sha256, &[b"msg"], &mut digest_buf).unwrap();
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let sig_rsp = run_command_with_sessions(
            &SignDigest {
                key_handle: ObjectHandle {
                    handle: h_ecdsa,
                    digest: None,
                },
                digest: Tpm2bDigest::new(digest.digest()).unwrap(),
                validation: TpmtTkHashcheck::Hashcheck(Handle::RH_NULL, Tpm2bDigest::default()),
                context: tpm2::Tpm2bSignatureCtx::default(),
            },
            PasswordSession::new(b"sigpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let mut sig_buf = [0u8; tpm2::TpmtSignature::MAX_SIZE];
        let sig_len = sig_rsp.signature.marshal(&mut sig_buf);
        let mut sig_cur = &sig_buf[..sig_len];
        let sig = tpm2::TpmtSignature::unmarshal(&mut sig_cur).unwrap();
        let mut rsp_v = [0u8; MAX_RESPONSE_SIZE];
        run_large(
            &VerifyDigestSignature {
                key_handle: ObjectHandle {
                    handle: h_ecdsa,
                    digest: None,
                },
                digest: Tpm2bDigest::new(digest.digest()).unwrap(),
                signature: sig,
                context: tpm2::Tpm2bSignatureCtx::default(),
            },
            &mut engine,
            &mut rsp_v,
        )
        .unwrap();
        flush(&mut engine, h_ecdsa).unwrap();

        let h_mlkem = load_context(&mut engine, &ctx_mlkem).unwrap();
        let mut rsp_enc = [0u8; MAX_RESPONSE_SIZE];
        let enc = run_large(
            &Encapsulate {
                key_handle: ObjectHandle {
                    handle: h_mlkem,
                    digest: None,
                },
            },
            &mut engine,
            &mut rsp_enc,
        )
        .unwrap();
        let ss_enc = enc.shared_secret.as_slice().to_vec();
        let ct = enc.ciphertext.as_slice().to_vec();
        let mut rsp_dec = [0u8; MAX_RESPONSE_SIZE];
        let dec = run_large_with_sessions(
            &Decapsulate {
                key_handle: ObjectHandle {
                    handle: h_mlkem,
                    digest: None,
                },
                ciphertext: tpm2::Tpm2bKemCiphertext::new(&ct).unwrap(),
            },
            PasswordSession::new(b"kempw").unwrap(),
            &mut engine,
            &mut rsp_dec,
        )
        .unwrap();
        assert_eq!(dec.shared_secret.as_slice(), &ss_enc[..]);
        flush(&mut engine, h_mlkem).unwrap();

        let h_sealed = load_context(&mut engine, &ctx_sealed).unwrap();
        let mut rsp_u = [0u8; MAX_RESPONSE_SIZE];
        let unsealed = run_command_with_sessions(
            &Unseal {
                item_handle: ObjectHandle {
                    handle: h_sealed,
                    digest: None,
                },
            },
            PasswordSession::new(b"sealpw").unwrap(),
            &mut engine,
            &mut rsp_u,
        )
        .unwrap();
        assert_eq!(
            unsealed.out_data.as_slice(),
            b"super-secret-context-payload"
        );
        flush(&mut engine, h_sealed).unwrap();

        let h_hmac = load_context(&mut engine, &ctx_hmac).unwrap();
        let mut rsp_h = [0u8; MAX_RESPONSE_SIZE];
        let h_out = run_command_with_sessions(
            &HMAC {
                handle: ObjectHandle {
                    handle: h_hmac,
                    digest: None,
                },
                buffer: Tpm2bMaxBuffer::new(b"hello-hmac").unwrap(),
                hash_alg: None,
            },
            PasswordSession::new(b"hmacpw").unwrap(),
            &mut engine,
            &mut rsp_h,
        )
        .unwrap();
        let mut expected_hmac = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let exp = hmac::<CryptoBackend>(
            TpmiAlgHash::Sha256,
            b"hmac-key-material-1234",
            &[b"hello-hmac"],
            &mut expected_hmac,
        )
        .unwrap();
        assert_eq!(h_out.out_hmac.as_slice(), exp.digest());
        flush(&mut engine, h_hmac).unwrap();

        // 5. Multiple reloads of the same object context + OBJECT_MEMORY at 4/4 slots.
        let mut copies = Vec::new();
        for _ in 0..4 {
            copies.push(load_context(&mut engine, &ctx_srk).unwrap());
        }
        assert_eq!(
            load_context(&mut engine, &ctx_srk),
            Err(ClientError::Tpm(TpmRc::OBJECT_MEMORY))
        );
        for h in copies {
            assert_eq!(read_public_names(&mut engine, h), srk_names);
            flush(&mut engine, h).unwrap();
        }

        // 6. Disabled hierarchy -> HIERARCHY + P1 (and no slot consumed).
        engine.state_mut().nv.clear.sh_enable = false;
        assert_eq!(
            load_context(&mut engine, &ctx_srk),
            Err(ClientError::Tpm(
                TpmRc::HIERARCHY.with(Position::parameter(1))
            ))
        );
        engine.state_mut().nv.clear.sh_enable = true;
        engine.state_mut().nv.clear.eh_enable = false;
        assert_eq!(
            load_context(&mut engine, &ctx_ek),
            Err(ClientError::Tpm(
                TpmRc::HIERARCHY.with(Position::parameter(1))
            ))
        );
        engine.state_mut().nv.clear.eh_enable = true;
        engine.state_mut().ph_enable = false;
        assert_eq!(
            load_context(&mut engine, &ctx_plat),
            Err(ClientError::Tpm(
                TpmRc::HIERARCHY.with(Position::parameter(1))
            ))
        );
        engine.state_mut().ph_enable = true;

        // 7. Sequence object save & load (`0x8000_0001`, `RH_NULL`).
        let seq_handle = Handle(0x8000_0000);
        engine
            .state_mut()
            .objects
            .insert(LoadedObject {
                handle: seq_handle,
                hierarchy: Handle::RH_NULL,
                object_attributes: TpmaObject::USER_WITH_AUTH,
                name_alg: TpmiAlgHash::Sha256,
                name: NameBuf::Empty,
                qualified_name: NameBuf::Empty,
                auth_value: AuthBuf::from_slice(b"seqpw").unwrap(),
                auth_policy: DigestBuf::default(),
                seed_value: SeedBuf::default(),
                st_clear: false,
                is_external: false,
                is_evict_copy: false,
                sequence: Some(SequenceType::Hash),
                key: ObjectKey::Sym {
                    parms: aes128_cfb(),
                    unique: DigestBuf::default(),
                    key: None,
                },
            })
            .unwrap();
        let ctx_seq = save_context(&mut engine, seq_handle).unwrap();
        assert_eq!(ctx_seq.saved_handle, Handle(0x8000_0001));
        assert_eq!(ctx_seq.hierarchy, Handle::RH_NULL);
        flush(&mut engine, seq_handle).unwrap();
        let reloaded_seq = load_context(&mut engine, &ctx_seq).unwrap();
        assert_eq!(
            engine.state().objects.get(reloaded_seq).unwrap().sequence,
            Some(SequenceType::Hash)
        );
        let mut rsp_rp = [0u8; MAX_RESPONSE_SIZE];
        assert_eq!(
            run_large(
                &ReadPublic {
                    object_handle: ObjectHandle {
                        handle: reloaded_seq,
                        digest: None,
                    },
                },
                &mut engine,
                &mut rsp_rp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::SEQUENCE)
        );
        flush(&mut engine, reloaded_seq).unwrap();

        // 8. LoadExternal public-only object context save/load.
        let mut ext_pub_rsp = [0u8; MAX_RESPONSE_SIZE];
        let h_srk_tmp = load_context(&mut engine, &ctx_srk).unwrap();
        let srk_pub = run_large(
            &ReadPublic {
                object_handle: ObjectHandle {
                    handle: h_srk_tmp,
                    digest: None,
                },
            },
            &mut engine,
            &mut ext_pub_rsp,
        )
        .unwrap();
        let mut pub_copy = [0u8; TpmtPublic::MAX_SIZE];
        let pub_copy_len = srk_pub.out_public.0.marshal(&mut pub_copy);
        let mut pcur = &pub_copy[..pub_copy_len];
        let mut ext_pub = TpmtPublic::unmarshal(&mut pcur).unwrap();
        ext_pub.object_attributes = TpmaObject::DECRYPT | TpmaObject::RESTRICTED;
        flush(&mut engine, h_srk_tmp).unwrap();
        let mut rsp_ext = [0u8; MAX_RESPONSE_SIZE];
        let h_ext = run_large(
            &LoadExternal {
                in_private: None,
                in_public: Tpm2b(ext_pub),
                hierarchy: Handle::RH_OWNER,
            },
            &mut engine,
            &mut rsp_ext,
        )
        .unwrap()
        .object_handle;
        let ctx_ext = save_context(&mut engine, h_ext).unwrap();
        flush(&mut engine, h_ext).unwrap();
        let h_ext_reloaded = load_context(&mut engine, &ctx_ext).unwrap();
        assert!(
            engine
                .state()
                .objects
                .get(h_ext_reloaded)
                .unwrap()
                .is_external
        );
        assert!(
            !engine
                .state()
                .objects
                .get(h_ext_reloaded)
                .unwrap()
                .key
                .has_private()
        );
        flush(&mut engine, h_ext_reloaded).unwrap();

        // Verify Shutdown(STATE) sets orderly_state; ContextLoad of an object
        // does NOT clear orderly_state, whereas ContextSave DOES clear it!
        shutdown(&mut engine, TpmSu::State);
        assert!(engine.state().nv.persistent.orderly_state.is_some());
        let h_loaded_orderly = load_context(&mut engine, &ctx_srk).unwrap();
        assert!(
            engine.state().nv.persistent.orderly_state.is_some(),
            "object ContextLoad must not clear orderly_state"
        );
        let _ = save_context(&mut engine, h_loaded_orderly).unwrap();
        assert!(
            engine.state().nv.persistent.orderly_state.is_none(),
            "ContextSave must clear orderly_state"
        );
        flush(&mut engine, h_loaded_orderly).unwrap();

        // Perform orderly Shutdown(STATE) for Resume test.
        shutdown(&mut engine, TpmSu::State);

        (
            ctx_srk,
            srk_names,
            ctx_ecdsa,
            ecdsa_names,
            ctx_mlkem,
            ctx_sealed,
            ctx_hmac,
            ctx_st_clear_prim,
            ctx_st_clear_child,
            ctx_plat,
            ctx_null,
            ctx_ek,
        )
    };

    // 9. Power-cycle 1: TPM Resume (`Shutdown(STATE)` -> `Startup(STATE)`):
    //    BOTH regular (`0x8000_0000`) AND stClear (`0x8000_0002`, direct & inherited) load!
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::State);

        let h1 = load_context(&mut engine, &ctx_srk).unwrap();
        assert_eq!(read_public_names(&mut engine, h1), srk_names);
        let h2 = load_context(&mut engine, &ctx_st_clear_prim).unwrap();
        let h3 = load_context(&mut engine, &ctx_st_clear_child).unwrap();
        let h4 = load_context(&mut engine, &ctx_ecdsa).unwrap();
        assert_eq!(read_public_names(&mut engine, h4), ecdsa_names);
        for h in [h1, h2, h3, h4] {
            flush(&mut engine, h).unwrap();
        }
        shutdown(&mut engine, TpmSu::State);
    }

    // 10. Power-cycle 2: TPM Restart (`Shutdown(STATE)` -> `Startup(CLEAR)`):
    //     Regular objects load; `stClear` objects (`0x8000_0002`, direct & inherited) fail with `INTEGRITY + P1`!
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);

        let h_srk = load_context(&mut engine, &ctx_srk).unwrap();
        assert_eq!(read_public_names(&mut engine, h_srk), srk_names);
        flush(&mut engine, h_srk).unwrap();

        let h_mlkem = load_context(&mut engine, &ctx_mlkem).unwrap();
        flush(&mut engine, h_mlkem).unwrap();
        let h_sealed = load_context(&mut engine, &ctx_sealed).unwrap();
        flush(&mut engine, h_sealed).unwrap();
        let h_hmac = load_context(&mut engine, &ctx_hmac).unwrap();
        flush(&mut engine, h_hmac).unwrap();

        for st_ctx in [&ctx_st_clear_prim, &ctx_st_clear_child] {
            assert_eq!(
                load_context(&mut engine, st_ctx),
                Err(ClientError::Tpm(
                    TpmRc::INTEGRITY.with(Position::parameter(1))
                ))
            );
        }

        // 11. `TPM2_Clear` invalidates Owner & Endorsement saved contexts,
        //     while Platform and Null saved contexts remain loadable!
        let mut rsp_clr = [0u8; MAX_RESPONSE_SIZE];
        run_command_with_sessions(
            &Clear {
                auth_handle: Handle::RH_LOCKOUT,
            },
            PasswordSession::new(&[]).unwrap(),
            &mut engine,
            &mut rsp_clr,
        )
        .unwrap();

        for invalidated in [&ctx_srk, &ctx_ecdsa, &ctx_ek] {
            assert_eq!(
                load_context(&mut engine, invalidated),
                Err(ClientError::Tpm(
                    TpmRc::INTEGRITY.with(Position::parameter(1))
                ))
            );
        }
        let h_plat = load_context(&mut engine, &ctx_plat).unwrap();
        flush(&mut engine, h_plat).unwrap();
        let h_null = load_context(&mut engine, &ctx_null).unwrap();
        flush(&mut engine, h_null).unwrap();

        shutdown(&mut engine, TpmSu::Clear);
    }

    // 12. Power-cycle 3: TPM Reset (`Shutdown(CLEAR)` -> `Startup(CLEAR)`):
    //     Initially `object_context_id == 0`, so pre-reset contexts fail
    //     pre-crypto sequence range validation with `VALUE + P1` (Part 2 §14.6.1,
    //     Spec Conflict 6). Once a fresh post-reset object is saved (raising
    //     `object_context_id` back to `1 == ctx_srk.sequence`), `ctx_srk` passes
    //     the range check and fails HMAC with `INTEGRITY + P1` (`totalResetCount`).
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);

        for ctx in [&ctx_plat, &ctx_null, &ctx_srk] {
            assert_eq!(
                load_context(&mut engine, ctx),
                Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
            );
        }

        let (fresh, _) = create_primary(
            &mut engine,
            Handle::RH_OWNER,
            ecc_storage_template(storage_attrs),
            &[],
        );
        let fresh_ctx = save_context(&mut engine, fresh).unwrap();
        assert_eq!(fresh_ctx.sequence, ctx_srk.sequence);
        flush(&mut engine, fresh).unwrap();

        assert_eq!(
            load_context(&mut engine, &ctx_srk),
            Err(ClientError::Tpm(
                TpmRc::INTEGRITY.with(Position::parameter(1))
            ))
        );
    }
}

#[test]
fn context_save_and_load_sessions_policy_replay_flush_and_gap() {
    let mut platform = ContextPlatform::default();
    let mut state = new_provisioned_state();

    let (saved_policy, expected_policy_digest) = {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);

        // Extend PCR 0 so `PolicyPCR` records a non-zero `pcr_counter`.
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        run_command_with_sessions(
            &PCRExtend {
                pcr_handle: Handle(0),
                digests: TpmlDigestValues::new(&[TpmtHa::Sha256(&[0x19; 32])]).unwrap(),
            },
            PasswordSession::new(&[]).unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        // 1. Start HMAC (with AES-128-CFB), Policy, and Trial sessions + insert exclusive Audit session.
        let h_hmac = start_session(
            &mut engine,
            TpmSe::HMAC,
            Some(TpmtSymDef::Obj(aes128_cfb())),
        )
        .unwrap();
        let h_policy = start_session(&mut engine, TpmSe::Policy, None).unwrap();
        let h_trial = start_session(&mut engine, TpmSe::Trial, None).unwrap();

        let audit_handle = Handle(0x0200_0003);
        let audit_digest = TpmtHaBuf::new(TpmiAlgHash::Sha256, &[0xAB; 32]).unwrap();
        engine
            .state_mut()
            .sessions
            .insert(Session::new(
                audit_handle,
                SessionKind::Audit {
                    digest: audit_digest,
                    exclusive: true,
                },
            ))
            .unwrap();

        // Build real policy state on `h_policy`.
        run_command(
            &PolicyPCR {
                policy_session: h_policy,
                pcr_digest: Tpm2bDigest::default(),
                pcrs: TpmlPcrSelection::new(&[TpmsPcrSelection {
                    hash: TpmiAlgHash::Sha256,
                    selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
                }])
                .unwrap(),
            },
            &mut engine,
            &mut rsp,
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
        run_command(
            &PolicyAuthValue {
                policy_session: h_policy,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let expected_digest = get_policy_digest(&mut engine, h_policy).unwrap();
        let orig_policy_state = engine
            .state()
            .sessions
            .get(h_policy)
            .unwrap()
            .policy()
            .unwrap()
            .clone();

        // 2. Save all 4 sessions -> verify RAM slots freed and saved handles inaccessible until loaded.
        let ctx_hmac = save_context(&mut engine, h_hmac).unwrap();
        assert_eq!(ctx_hmac.saved_handle, h_hmac);
        assert_eq!(ctx_hmac.hierarchy, Handle::RH_NULL);

        let ctx_policy = save_context(&mut engine, h_policy).unwrap();
        assert_eq!(ctx_policy.saved_handle, h_policy);
        assert_eq!(ctx_policy.hierarchy, Handle::RH_NULL);
        assert_eq!(
            get_policy_digest(&mut engine, h_policy),
            Err(ClientError::Tpm(TpmRc::REFERENCE_H0))
        );
        assert_eq!(
            save_context(&mut engine, h_policy).err(),
            Some(ClientError::Tpm(TpmRc::REFERENCE_H0))
        );

        let ctx_trial = save_context(&mut engine, h_trial).unwrap();
        // Establish audit exclusivity immediately before saving the audit
        // session (the earlier policy commands cleared it).
        engine
            .state_mut()
            .sessions
            .set_exclusive_audit(audit_handle)
            .unwrap();
        let ctx_audit = save_context(&mut engine, audit_handle).unwrap();
        assert_eq!(engine.state().sessions.free_slots(), 4);

        // 3. Reload Audit session with no intervening auditable command ->
        //    `exclusive_session` MUST be preserved as `true` (Part 1 §17.2).
        assert_eq!(load_context(&mut engine, &ctx_audit).unwrap(), audit_handle);
        assert!(
            engine
                .state()
                .sessions
                .get(audit_handle)
                .unwrap()
                .is_exclusive_audit()
        );
        let audit_rsp = run_command(
            &GetSessionAuditDigest {
                privacy_admin_handle: Handle::RH_ENDORSEMENT,
                sign_handle: None,
                session_handle: audit_handle,
                qualifying_data: Tpm2bData::default(),
                in_scheme: None,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        match audit_rsp.audit_info.0.attested {
            TpmuAttest::SessionAudit(info) => {
                assert!(info.exclusive_session);
                assert_eq!(info.session_digest.as_slice(), &[0xAB; 32]);
            }
            other => panic!("unexpected attest: {other:?}"),
        }

        // Executing an auditable command while the exclusive audit session is
        // saved off-chip MUST clear exclusivity before reload.
        engine
            .state_mut()
            .sessions
            .set_exclusive_audit(audit_handle)
            .unwrap();
        let ctx_audit_v2 = save_context(&mut engine, audit_handle).unwrap();
        run_command(&GetRandom { bytes_requested: 4 }, &mut engine, &mut rsp).unwrap();
        assert_eq!(
            load_context(&mut engine, &ctx_audit_v2).unwrap(),
            audit_handle
        );
        assert!(
            !engine
                .state()
                .sessions
                .get(audit_handle)
                .unwrap()
                .is_exclusive_audit()
        );
        let audit_rsp2 = run_command(
            &GetSessionAuditDigest {
                privacy_admin_handle: Handle::RH_ENDORSEMENT,
                sign_handle: None,
                session_handle: audit_handle,
                qualifying_data: Tpm2bData::default(),
                in_scheme: None,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        match audit_rsp2.audit_info.0.attested {
            TpmuAttest::SessionAudit(info) => {
                assert!(!info.exclusive_session);
                assert_eq!(info.session_digest.as_slice(), &[0xAB; 32]);
            }
            other => panic!("unexpected attest: {other:?}"),
        }
        flush(&mut engine, audit_handle).unwrap();

        // 4. Reload Policy session -> verify exact digest, policy fields, and orderly_state cleared!
        shutdown(&mut engine, TpmSu::State);
        assert!(engine.state().nv.persistent.orderly_state.is_some());
        assert_eq!(load_context(&mut engine, &ctx_policy).unwrap(), h_policy);
        assert!(
            engine.state().nv.persistent.orderly_state.is_none(),
            "session ContextLoad must clear orderly_state"
        );
        assert_eq!(
            get_policy_digest(&mut engine, h_policy).unwrap(),
            expected_digest
        );
        assert_eq!(
            engine
                .state()
                .sessions
                .get(h_policy)
                .unwrap()
                .policy()
                .unwrap(),
            &orig_policy_state
        );

        // 5. Replay protection: reloading already-loaded OR stale saved blob returns `HANDLE + P1`.
        assert_eq!(
            load_context(&mut engine, &ctx_policy),
            Err(ClientError::Tpm(TpmRc::HANDLE.with(Position::parameter(1))))
        );
        let ctx_policy_v2 = save_context(&mut engine, h_policy).unwrap();
        assert!(ctx_policy_v2.sequence > ctx_policy.sequence);
        assert_eq!(
            load_context(&mut engine, &ctx_policy),
            Err(ClientError::Tpm(TpmRc::HANDLE.with(Position::parameter(1))))
        );

        // 6. `FlushContext` on a SAVED session using MSO alias (`0x02` for `0x03` policy/trial)
        //    invalidates the saved context (`HANDLE + P1` on subsequent load or flush) AND
        //    clears `orderly_state` (Part 1 §9.3), whereas flushing a loaded transient object does not.
        let (tmp_obj, _) = create_primary(
            &mut engine,
            Handle::RH_NULL,
            ecc_storage_template(
                TpmaObject::FIXED_TPM
                    | TpmaObject::FIXED_PARENT
                    | TpmaObject::SENSITIVE_DATA_ORIGIN
                    | TpmaObject::USER_WITH_AUTH
                    | TpmaObject::RESTRICTED
                    | TpmaObject::DECRYPT,
            ),
            &[],
        );
        shutdown(&mut engine, TpmSu::State);
        assert!(engine.state().nv.persistent.orderly_state.is_some());
        flush(&mut engine, tmp_obj).unwrap();
        assert!(
            engine.state().nv.persistent.orderly_state.is_some(),
            "flushing a transient object must not clear orderly_state"
        );

        let trial_alias = Handle(0x0200_0000 | (h_trial.0 & 0x00FF_FFFF));
        flush(&mut engine, trial_alias).unwrap();
        assert!(
            engine.state().nv.persistent.orderly_state.is_none(),
            "flushing a saved session mutates contextArray and must clear orderly_state"
        );
        assert_eq!(
            load_context(&mut engine, &ctx_trial),
            Err(ClientError::Tpm(TpmRc::HANDLE.with(Position::parameter(1))))
        );
        assert_eq!(
            flush(&mut engine, h_trial),
            Err(ClientError::Tpm(TpmRc::HANDLE.with(Position::parameter(1))))
        );

        // Leave `h_hmac` loaded in RAM and `h_policy` (`ctx_policy_v2`) saved off-chip for power-cycle tests.
        assert_eq!(load_context(&mut engine, &ctx_hmac).unwrap(), h_hmac);
        shutdown(&mut engine, TpmSu::State);
        (ctx_policy_v2, expected_digest)
    };

    // 7. Power-cycle 1 (TPM Restart: `Shutdown(STATE)` -> `Startup(CLEAR)`):
    //    RAM session is discarded, saved session loads cleanly!
    let saved_policy_v3 = {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);
        assert_eq!(engine.state().sessions.free_slots(), 4);
        assert_eq!(
            load_context(&mut engine, &saved_policy).unwrap(),
            saved_policy.saved_handle
        );
        assert_eq!(
            get_policy_digest(&mut engine, saved_policy.saved_handle).unwrap(),
            expected_policy_digest
        );
        let v3 = save_context(&mut engine, saved_policy.saved_handle).unwrap();
        shutdown(&mut engine, TpmSu::State);
        v3
    };

    // 8. Power-cycle 2 (TPM Resume: `Shutdown(STATE)` -> `Startup(STATE)`):
    //    Saved session loads cleanly!
    let saved_policy_v4 = {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::State);
        assert_eq!(
            load_context(&mut engine, &saved_policy_v3).unwrap(),
            saved_policy_v3.saved_handle
        );
        let v4 = save_context(&mut engine, saved_policy_v3.saved_handle).unwrap();
        shutdown(&mut engine, TpmSu::Clear);
        v4
    };

    // 9. Power-cycle 3 (TPM Reset: `Shutdown(CLEAR)` -> `Startup(CLEAR)`):
    //    Immediately after reset `context_counter == 1`, so pre-reset saved
    //    session fails pre-crypto sequence check (`VALUE + P1`, Part 2 §14.6.1).
    //    Once `context_counter` advances past `saved_policy_v4.sequence`, it
    //    fails HMAC (`INTEGRITY + P1`). Then test SESSION_MEMORY, SESSION_HANDLES
    //    (64/64), and CONTEXT_GAP end-to-end!
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);
        assert_eq!(
            load_context(&mut engine, &saved_policy_v4),
            Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
        );
        engine.state_mut().nv.reset.context_counter = saved_policy_v4.sequence + 1;
        assert_eq!(
            load_context(&mut engine, &saved_policy_v4),
            Err(ClientError::Tpm(
                TpmRc::INTEGRITY.with(Position::parameter(1))
            ))
        );
        engine.state_mut().nv.reset.context_counter = 1;

        // Fill all 64 active session handles (61 saved + 3 loaded -> 1 RAM slot free -> SESSION_HANDLES!).
        let mut saved_list = Vec::new();
        let mut loaded_list = Vec::new();
        for i in 0..MAX_ACTIVE_SESSIONS {
            let h = start_session(&mut engine, TpmSe::HMAC, None).unwrap();
            if i < MAX_ACTIVE_SESSIONS - 3 {
                saved_list.push(save_context(&mut engine, h).unwrap());
            } else {
                loaded_list.push(h);
            }
        }
        assert_eq!(engine.state().sessions.free_slots(), 1);
        assert_eq!(
            start_session(&mut engine, TpmSe::HMAC, None),
            Err(ClientError::Tpm(TpmRc::SESSION_HANDLES))
        );

        // Fill the 4th RAM slot by loading one saved session -> SESSION_MEMORY on both StartAuthSession & ContextLoad.
        let loaded_extra = load_context(&mut engine, &saved_list[0]).unwrap();
        assert_eq!(engine.state().sessions.free_slots(), 0);
        assert_eq!(
            start_session(&mut engine, TpmSe::HMAC, None),
            Err(ClientError::Tpm(TpmRc::SESSION_MEMORY))
        );
        assert_eq!(
            load_context(&mut engine, &saved_list[1]),
            Err(ClientError::Tpm(TpmRc::SESSION_MEMORY))
        );

        // Flush everything cleanly.
        flush(&mut engine, loaded_extra).unwrap();
        for h in loaded_list {
            flush(&mut engine, h).unwrap();
        }
        for ctx in &saved_list[1..] {
            flush(&mut engine, ctx.saved_handle).unwrap();
        }
        assert_eq!(engine.state().sessions.free_slots(), 4);

        // End-to-end `TPM_RC_CONTEXT_GAP` and recovery:
        // Save session A (seq = N), session B (seq = N+1), then fast-forward `context_counter`
        // so saving C wraps low 16 bits onto A's entry.
        let ha = start_session(&mut engine, TpmSe::Policy, None).unwrap();
        let ctx_a = save_context(&mut engine, ha).unwrap();
        let hb = start_session(&mut engine, TpmSe::Policy, None).unwrap();
        let ctx_b = save_context(&mut engine, hb).unwrap();

        let target_wrap = (ctx_a.sequence & !0xFFFF) + 0xFFFF;
        engine.state_mut().nv.reset.context_counter = target_wrap;
        let hc = start_session(&mut engine, TpmSe::Policy, None).unwrap();
        let _ctx_c = save_context(&mut engine, hc).unwrap();

        // Advance counter to exact low-16-bit collision with `ctx_a`.
        engine.state_mut().nv.reset.context_counter = ctx_a.sequence + (1u64 << 16);

        // A session sequence older than `context_counter - MAX_CONTEXT_GAP` fails
        // pre-crypto range validation (`VALUE + P1`, Part 2 §14.6.1).
        let mut too_old = ctx_a.clone();
        too_old.sequence = ctx_a.sequence - 1;
        assert_eq!(
            load_context(&mut engine, &too_old),
            Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
        );

        // Occupy 3 of 4 RAM slots (leaving 1 slot free for oldest-session recycling).
        let r1 = start_session(&mut engine, TpmSe::HMAC, None).unwrap();
        let r2 = start_session(&mut engine, TpmSe::HMAC, None).unwrap();
        let r3 = start_session(&mut engine, TpmSe::HMAC, None).unwrap();
        assert_eq!(engine.state().sessions.free_slots(), 1);

        assert_eq!(
            start_session(&mut engine, TpmSe::HMAC, None),
            Err(ClientError::Tpm(TpmRc::CONTEXT_GAP))
        );
        assert_eq!(
            save_context(&mut engine, r1).err(),
            Some(ClientError::Tpm(TpmRc::CONTEXT_GAP))
        );
        assert_eq!(
            load_context(&mut engine, &ctx_b),
            Err(ClientError::Tpm(TpmRc::CONTEXT_GAP))
        );

        // Loading the OLDEST saved session (`ctx_a`) succeeds and resolves the gap!
        assert_eq!(load_context(&mut engine, &ctx_a).unwrap(), ha);
        let ctx_a2 = save_context(&mut engine, ha).unwrap();
        assert_eq!(ctx_a2.sequence, ctx_a.sequence + (1u64 << 16));

        for h in [r1, r2, r3] {
            flush(&mut engine, h).unwrap();
        }
    }
}

#[test]
fn context_wire_errors_tampering_and_failure_mode() {
    let mut platform = ContextPlatform::default();
    let mut state = new_provisioned_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    let send_raw = |engine: &mut Engine<'_, ContextPlatform>,
                    tag: TpmiStCommandTag,
                    code: TpmCc,
                    body: &[u8]|
     -> TpmRc {
        let mut cmd = Vec::with_capacity(CommandHeader::MAX_SIZE + body.len());
        let mut hdr = [0u8; CommandHeader::MAX_SIZE];
        CommandHeader {
            tag,
            size: (CommandHeader::MAX_SIZE + body.len()) as u32,
            code,
        }
        .marshal(&mut hdr);
        cmd.extend_from_slice(&hdr);
        cmd.extend_from_slice(body);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let out = engine.execute_command(Locality::ZERO, &cmd, &mut rsp);
        let mut cur = &out[..];
        ResponseHeader::unmarshal(&mut cur).unwrap().rc.unwrap_err()
    };

    // 1. ContextSave validates `saveHandle` (Part 3 §5.4) before rejecting
    //    `TPM_ST_SESSIONS` with `AUTH_CONTEXT` (Part 3 §5.5 item 1);
    //    ContextLoad has no handle area and immediately returns `AUTH_CONTEXT`.
    let sess_tail: &[u8] = &[0, 0, 0, 9, 0x40, 0x00, 0x00, 0x09, 0, 0, 0, 0, 0];
    // Truncated handle -> `INSUFFICIENT + H1` (before `AUTH_CONTEXT`).
    assert_eq!(
        send_raw(
            &mut engine,
            TpmiStCommandTag::Sessions,
            TpmCc::ContextSave,
            &[0x80, 0x00]
        ),
        TpmRc::INSUFFICIENT.with(Position::handle(1))
    );
    // Invalid handle type -> `VALUE + H1` (before `AUTH_CONTEXT`).
    let mut bad_type_sess = Handle::RH_OWNER.0.to_be_bytes().to_vec();
    bad_type_sess.extend_from_slice(sess_tail);
    assert_eq!(
        send_raw(
            &mut engine,
            TpmiStCommandTag::Sessions,
            TpmCc::ContextSave,
            &bad_type_sess
        ),
        TpmRc::VALUE.with(Position::handle(1))
    );
    // Unloaded transient handle -> `REFERENCE_H0` (before `AUTH_CONTEXT`).
    let mut unloaded_sess = 0x8000_0000u32.to_be_bytes().to_vec();
    unloaded_sess.extend_from_slice(sess_tail);
    assert_eq!(
        send_raw(
            &mut engine,
            TpmiStCommandTag::Sessions,
            TpmCc::ContextSave,
            &unloaded_sess
        ),
        TpmRc::REFERENCE_H0
    );
    // ContextLoad has no handle area -> `AUTH_CONTEXT`.
    assert_eq!(
        send_raw(
            &mut engine,
            TpmiStCommandTag::Sessions,
            TpmCc::ContextLoad,
            sess_tail
        ),
        TpmRc::AUTH_CONTEXT
    );

    // 2. ContextSave handle and parameter errors.
    let h_policy = start_session(&mut engine, TpmSe::Policy, None).unwrap();
    let policy_idx = h_policy.0 & 0x00FF_FFFF;

    // Loaded handle with `TPM_ST_SESSIONS` -> `AUTH_CONTEXT`.
    let mut loaded_sess = h_policy.0.to_be_bytes().to_vec();
    loaded_sess.extend_from_slice(sess_tail);
    assert_eq!(
        send_raw(
            &mut engine,
            TpmiStCommandTag::Sessions,
            TpmCc::ContextSave,
            &loaded_sess
        ),
        TpmRc::AUTH_CONTEXT
    );

    assert_eq!(
        save_context(&mut engine, Handle::RH_OWNER).err(),
        Some(ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1))))
    );
    assert_eq!(
        save_context(&mut engine, Handle(0x8100_0000)).err(),
        Some(ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1))))
    );
    assert_eq!(
        save_context(
            &mut engine,
            Handle(0x0200_0000 | MAX_ACTIVE_SESSIONS as u32)
        )
        .err(),
        Some(ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1))))
    );
    assert_eq!(
        save_context(&mut engine, Handle(0x8000_0000)).err(),
        Some(ClientError::Tpm(TpmRc::REFERENCE_H0))
    );
    assert_eq!(
        save_context(&mut engine, Handle(0x0200_0000 | policy_idx)).err(),
        Some(ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1))))
    );
    // Handle validation precedes trailing parameter byte `SIZE` check.
    let mut bad_handle_and_trailing = Vec::new();
    bad_handle_and_trailing.extend_from_slice(&0x8000_0000u32.to_be_bytes());
    bad_handle_and_trailing.push(0xFF);
    assert_eq!(
        send_raw(
            &mut engine,
            TpmiStCommandTag::NoSessions,
            TpmCc::ContextSave,
            &bad_handle_and_trailing
        ),
        TpmRc::REFERENCE_H0
    );
    // Loaded handle + trailing byte -> `SIZE`.
    let mut good_handle_and_trailing = Vec::new();
    good_handle_and_trailing.extend_from_slice(&h_policy.0.to_be_bytes());
    good_handle_and_trailing.push(0xFF);
    assert_eq!(
        send_raw(
            &mut engine,
            TpmiStCommandTag::NoSessions,
            TpmCc::ContextSave,
            &good_handle_and_trailing
        ),
        TpmRc::SIZE.to_rc()
    );

    // FlushContext out-of-range session index -> `VALUE + P1`.
    assert_eq!(
        flush(
            &mut engine,
            Handle(0x0200_0000 | MAX_ACTIVE_SESSIONS as u32)
        ),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
    );

    // GetSessionAuditDigest out-of-range session index -> `VALUE + H3`.
    {
        let mut rsp_aud = [0u8; MAX_RESPONSE_SIZE];
        assert_eq!(
            run_command(
                &GetSessionAuditDigest {
                    privacy_admin_handle: Handle::RH_ENDORSEMENT,
                    sign_handle: None,
                    session_handle: Handle(0x0200_0000 | MAX_ACTIVE_SESSIONS as u32),
                    qualifying_data: Tpm2bData::default(),
                    in_scheme: None,
                },
                &mut engine,
                &mut rsp_aud,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::VALUE.with(Position::handle(3)))
        );
    }

    // StartAuthSession rejects `Cmac` symmetric mode at parameter validation
    // (P4 -> `MODE + P4`) BEFORE command actions (e.g. non-empty `encryptedSalt`
    // with `RH_NULL` `tpmKey`, which would otherwise return `VALUE + P2`).
    {
        let mut rsp_sas = [0u8; MAX_RESPONSE_SIZE];
        assert_eq!(
            run_command(
                &StartAuthSession {
                    tpm_key: None,
                    bind: EntityHandle::Handle(Handle::RH_NULL),
                    nonce_caller: Tpm2bNonce::new(&[0x37u8; 16]).unwrap(),
                    encrypted_salt: Tpm2bEncryptedSecret::new(&[1, 2, 3]).unwrap(),
                    session_type: TpmSe::HMAC,
                    symmetric: Some(TpmtSymDef::Obj(TpmtSymDefObject {
                        alg: AlgSym::Aes128,
                        mode: Some(TpmiAlgSymMode::Cmac),
                    })),
                    auth_hash: TpmiAlgHash::Sha256,
                },
                &mut engine,
                &mut rsp_sas,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::MODE.with(Position::parameter(4)))
        );
    }

    // 3. ContextLoad malformed fields and tampering checks.
    let (srk, _) = create_primary(
        &mut engine,
        Handle::RH_OWNER,
        ecc_storage_template(
            TpmaObject::FIXED_TPM
                | TpmaObject::FIXED_PARENT
                | TpmaObject::SENSITIVE_DATA_ORIGIN
                | TpmaObject::USER_WITH_AUTH
                | TpmaObject::RESTRICTED
                | TpmaObject::DECRYPT,
        ),
        &[],
    );
    let valid_ctx = save_context(&mut engine, srk).unwrap();
    // Save a second context so `object_context_id == 2`, letting us test BOTH
    // out-of-range (`0`, `3` -> `VALUE + P1`) AND in-range (`2` -> `INTEGRITY + P1`)
    // sequence tampering!
    let _valid_ctx_2 = save_context(&mut engine, srk).unwrap();
    flush(&mut engine, srk).unwrap();

    // Invalid `savedHandle` (`0x8000_0003`, `0x8100_0000`, out-of-range session) -> `VALUE + P1`.
    for bad_sh in [
        Handle(0x8000_0003),
        Handle(0x8100_0000),
        Handle::RH_OWNER,
        Handle(0x0200_0000 | MAX_ACTIVE_SESSIONS as u32),
        Handle(0x0300_0000 | MAX_ACTIVE_SESSIONS as u32),
    ] {
        let mut c = valid_ctx.clone();
        c.saved_handle = bad_sh;
        assert_eq!(
            load_context(&mut engine, &c),
            Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1)))),
            "bad_sh={bad_sh:?}"
        );
    }

    // Invalid `hierarchy` -> `VALUE + P1`; FW/SVN-limited -> `FW_LIMITED`/`SVN_LIMITED + P1`.
    let mut bad_h = valid_ctx.clone();
    bad_h.hierarchy = Handle(0x8000_0000);
    assert_eq!(
        load_context(&mut engine, &bad_h),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
    );
    let mut fw_h = valid_ctx.clone();
    fw_h.hierarchy = Handle::RH_FW_OWNER;
    assert_eq!(
        load_context(&mut engine, &fw_h),
        Err(ClientError::Tpm(
            TpmRc::FW_LIMITED.with(Position::parameter(1))
        ))
    );
    let mut svn_h = valid_ctx.clone();
    svn_h.hierarchy = Handle::RH_SVN_OWNER_BASE;
    assert_eq!(
        load_context(&mut engine, &svn_h),
        Err(ClientError::Tpm(
            TpmRc::SVN_LIMITED.with(Position::parameter(1))
        ))
    );

    // Truncated integrity header -> `INSUFFICIENT + P1`.
    for trunc in [vec![], vec![0x00], vec![0x00, 0x20, 0xAA]] {
        let mut c = valid_ctx.clone();
        c.blob = trunc;
        assert_eq!(
            load_context(&mut engine, &c),
            Err(ClientError::Tpm(
                TpmRc::INSUFFICIENT.with(Position::parameter(1))
            ))
        );
    }

    // Wrong integrity digest size or missing 8-byte fingerprint -> `SIZE + P1`.
    let mut wrong_mac_len = valid_ctx.clone();
    wrong_mac_len.blob = vec![0x00, 0x10];
    wrong_mac_len.blob.extend_from_slice(&[0u8; 16 + 16]);
    assert_eq!(
        load_context(&mut engine, &wrong_mac_len),
        Err(ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(1))))
    );
    let integrity_len = ContextPlatform::CONTEXT_INTEGRITY_HASH_ALG.digest_size();
    let mut short_fp = valid_ctx.clone();
    short_fp.blob = (integrity_len as u16).to_be_bytes().to_vec();
    short_fp.blob.resize(2 + integrity_len + 7, 0);
    assert_eq!(
        load_context(&mut engine, &short_fp),
        Err(ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(1))))
    );

    // Out-of-range `sequence` (`0` and `> object_context_id`) -> `VALUE + P1` (Part 2 §14.6.1).
    for bad_seq in [0u64, 3u64] {
        let mut c = valid_ctx.clone();
        c.sequence = bad_seq;
        assert_eq!(
            load_context(&mut engine, &c),
            Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1)))),
            "bad_seq={bad_seq}"
        );
    }

    // In-range tampered sequence (`2 <= object_context_id`), savedHandle (`0x8000_0002`),
    // hierarchy (`RH_PLATFORM`), MAC bit, ciphertext bit -> `INTEGRITY + P1`.
    let mut t_seq = valid_ctx.clone();
    t_seq.sequence = 2;
    assert_eq!(
        load_context(&mut engine, &t_seq),
        Err(ClientError::Tpm(
            TpmRc::INTEGRITY.with(Position::parameter(1))
        ))
    );
    let mut t_sh = valid_ctx.clone();
    t_sh.saved_handle = Handle(0x8000_0002);
    assert_eq!(
        load_context(&mut engine, &t_sh),
        Err(ClientError::Tpm(
            TpmRc::INTEGRITY.with(Position::parameter(1))
        ))
    );
    let mut t_hier = valid_ctx.clone();
    t_hier.hierarchy = Handle::RH_PLATFORM;
    assert_eq!(
        load_context(&mut engine, &t_hier),
        Err(ClientError::Tpm(
            TpmRc::INTEGRITY.with(Position::parameter(1))
        ))
    );
    let mut t_mac = valid_ctx.clone();
    t_mac.blob[2] ^= 0x01;
    assert_eq!(
        load_context(&mut engine, &t_mac),
        Err(ClientError::Tpm(
            TpmRc::INTEGRITY.with(Position::parameter(1))
        ))
    );
    let mut t_ct = valid_ctx.clone();
    let last = t_ct.blob.len() - 1;
    t_ct.blob[last] ^= 0x80;
    assert_eq!(
        load_context(&mut engine, &t_ct),
        Err(ClientError::Tpm(
            TpmRc::INTEGRITY.with(Position::parameter(1))
        ))
    );

    // None of the above integrity failures should have latched failure mode!
    let ok_h = load_context(&mut engine, &valid_ctx).unwrap();
    flush(&mut engine, ok_h).unwrap();

    // 4. Forged valid HMAC with corrupted decrypted sequence fingerprint -> latches sticky `TPM_RC_FAILURE`!
    {
        let proof = engine.state().nv.persistent.sh_proof;
        let total_reset = engine.state().nv.persistent.total_reset_count.to_be_bytes();
        let seq = valid_ctx.sequence; // in-range (`1 <= object_context_id`) so crypto runs
        let seq_b = seq.to_be_bytes();
        let sh = Handle(0x8000_0000);
        let sh_b = sh.0.to_be_bytes();

        let key_bytes = ContextPlatform::CONTEXT_ENCRYPT_ALG.key_bytes();
        let mut kdf_out = [0u8; AlgSym::MAX_KEY_BYTES + AlgSym::BLOCK_SIZE];
        let mut context_u = [0u8; 16];
        context_u[..8].copy_from_slice(&total_reset);
        context_u[8..].copy_from_slice(&seq_b);
        kdfa::<CryptoBackend>(
            ContextPlatform::CONTEXT_INTEGRITY_HASH_ALG,
            &proof,
            c"CONTEXT_ENCRYPT",
            (&context_u[..], &sh_b[..]),
            &mut kdf_out[..key_bytes + AlgSym::BLOCK_SIZE],
        )
        .unwrap();
        let mut iv: Block = kdf_out[key_bytes..key_bytes + AlgSym::BLOCK_SIZE]
            .try_into()
            .unwrap();
        let mut enc = [0u8; 16];
        enc[..8].copy_from_slice(&(seq ^ 0xFF).to_be_bytes()); // wrong fingerprint!
        enc[8] = 0x01;
        let sym_key =
            SymmetricKey::new(ContextPlatform::CONTEXT_ENCRYPT_ALG, &kdf_out[..key_bytes]).unwrap();
        sym_key
            .crypt::<CryptoBackend>(Direction::Encrypt, CipherInput::Cfb(&mut iv, &mut enc))
            .unwrap();

        let mut mac_out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let mac = hmac::<CryptoBackend>(
            ContextPlatform::CONTEXT_INTEGRITY_HASH_ALG,
            &proof,
            &[&total_reset, &seq_b, &sh_b, &enc],
            &mut mac_out,
        )
        .unwrap();
        let mut forged_blob = Vec::new();
        forged_blob.extend_from_slice(&(mac.digest().len() as u16).to_be_bytes());
        forged_blob.extend_from_slice(mac.digest());
        forged_blob.extend_from_slice(&enc);

        let forged = SavedContextOwned {
            sequence: seq,
            saved_handle: sh,
            hierarchy: Handle::RH_OWNER,
            blob: forged_blob,
        };
        assert_eq!(
            load_context(&mut engine, &forged),
            Err(ClientError::Tpm(TpmRc::FAILURE))
        );
        // Sticky failure mode: subsequent valid commands also return `TPM_RC_FAILURE`.
        assert_eq!(
            load_context(&mut engine, &valid_ctx),
            Err(ClientError::Tpm(TpmRc::FAILURE))
        );
    }

    // 5. `object_context_id == u64::MAX` overflow on `ContextSave` latches sticky `TPM_RC_FAILURE`.
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);
    let (srk2, _) = create_primary(
        &mut engine,
        Handle::RH_OWNER,
        ecc_storage_template(
            TpmaObject::FIXED_TPM
                | TpmaObject::FIXED_PARENT
                | TpmaObject::SENSITIVE_DATA_ORIGIN
                | TpmaObject::USER_WITH_AUTH
                | TpmaObject::RESTRICTED
                | TpmaObject::DECRYPT,
        ),
        &[],
    );
    engine.state_mut().nv.reset.object_context_id = u64::MAX;
    assert_eq!(
        save_context(&mut engine, srk2).err(),
        Some(ClientError::Tpm(TpmRc::FAILURE))
    );
    assert_eq!(
        flush(&mut engine, srk2),
        Err(ClientError::Tpm(TpmRc::FAILURE))
    );
}

#[test]
fn context_encrypt_alg_auto_selects_backend_supported_cipher() {
    use tpm2::crypto::Crypto;
    use tpm2::crypto::backend::{Cmac, Ecc, Hash, Hmac, Mldsa, Mlkem, Random, Rsa, Symmetric};

    struct Aes128OnlyCrypto;
    impl Random for Aes128OnlyCrypto {
        type Rng = <CryptoBackend as Random>::Rng;
        type Drbg = <CryptoBackend as Random>::Drbg;
    }
    impl Hash for Aes128OnlyCrypto {
        type Sha1 = !;
        type Sha256 = <CryptoBackend as Hash>::Sha256;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Hmac for Aes128OnlyCrypto {
        type Sha1 = !;
        type Sha256 = <CryptoBackend as Hmac>::Sha256;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Symmetric for Aes128OnlyCrypto {
        type Aes128 = <CryptoBackend as Symmetric>::Aes128;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Cmac for Aes128OnlyCrypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Rsa for Aes128OnlyCrypto {
        type Rsa1024 = !;
        type Rsa2048 = !;
        type Rsa3072 = !;
        type Rsa4096 = !;
    }
    impl Ecc for Aes128OnlyCrypto {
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
    impl Mldsa for Aes128OnlyCrypto {
        type Mldsa44 = !;
        type Mldsa65 = !;
        type Mldsa87 = !;
    }
    impl Mlkem for Aes128OnlyCrypto {
        type Mlkem512 = !;
        type Mlkem768 = !;
        type Mlkem1024 = !;
    }
    impl Crypto for Aes128OnlyCrypto {
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            CryptoBackend::ct_eq(a, b)
        }
    }

    #[derive(Default)]
    struct Aes128OnlyPlatform;
    impl Platform for Aes128OnlyPlatform {
        type Crypto = Aes128OnlyCrypto;
        type IndexData = RamStorageMock<4096>;
        type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 2>;
        type SessionSlots = FixedSlots<Session, 2>;
        type PcrState = PcClientSha256Pcrs;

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

    // Default `Platform::CONTEXT_ENCRYPT_ALG` and `CONTEXT_INTEGRITY_HASH_ALG`
    // must inspect `Self::Crypto` and pick `Aes128` / `Sha256` rather than
    // failing at runtime with unsupported algorithms!
    assert_eq!(Aes128OnlyPlatform::CONTEXT_ENCRYPT_ALG, AlgSym::Aes128);
    assert_eq!(
        Aes128OnlyPlatform::CONTEXT_INTEGRITY_HASH_ALG,
        TpmiAlgHash::Sha256
    );

    let mut rng = <CryptoBackend as Random>::Rng::default();
    let mut state = State::<Aes128OnlyPlatform>::new(Nv {
        persistent: PersistentData::provision(&mut rng).unwrap(),
        ..Nv::default()
    });
    let mut platform = Aes128OnlyPlatform;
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

    let h = run_command(
        &StartAuthSession {
            tpm_key: None,
            bind: EntityHandle::Handle(Handle::RH_NULL),
            nonce_caller: Tpm2bNonce::new(&[0x55u8; 16]).unwrap(),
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
    let saved = {
        let out = run_large(&ContextSave { save_handle: h }, &mut engine, &mut rsp).unwrap();
        SavedContextOwned {
            sequence: out.context.sequence,
            saved_handle: out.context.saved_handle,
            hierarchy: out.context.hierarchy,
            blob: out.context.context_blob.as_slice().to_vec(),
        }
    };
    let loaded = run_large(
        &ContextLoad {
            context: saved.as_tpms(),
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap()
    .loaded_handle;
    assert_eq!(loaded, h);
}

#[test]
fn get_capability_reports_saved_sessions_and_context_properties() {
    let mut platform = ContextPlatform::default();
    let mut state = new_provisioned_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    let get_pt = |engine: &mut Engine<'_, ContextPlatform>, pt: TpmPt| -> u32 {
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let out = run_command(
            &GetCapability {
                capability: TpmCap::TPMProperties,
                property: u32::from(pt),
                property_count: 1,
            },
            engine,
            &mut rsp,
        )
        .unwrap();
        let TpmsCapabilityData::TpmProperties(props) = out.capability_data else {
            panic!("expected TpmProperties");
        };
        assert_eq!(props.as_slice().len(), 1);
        assert_eq!(props.as_slice()[0].property, pt);
        props.as_slice()[0].value
    };

    assert_eq!(
        get_pt(&mut engine, TpmPt::ActiveSessionsMax),
        MAX_ACTIVE_SESSIONS as u32
    );
    assert_eq!(
        ContextPlatform::CONTEXT_INTEGRITY_HASH_ALG,
        TpmiAlgHash::Sha512
    );
    assert_eq!(
        get_pt(&mut engine, TpmPt::ContextHash),
        u16::from(Alg::from(ContextPlatform::CONTEXT_INTEGRITY_HASH_ALG)) as u32
    );
    assert_eq!(
        get_pt(&mut engine, TpmPt::ContextSym),
        u16::from(Alg::AES) as u32
    );
    assert_eq!(get_pt(&mut engine, TpmPt::ContextSymSize), 256);

    let max_obj_ctx = get_pt(&mut engine, TpmPt::MaxObjectContext);
    let max_sess_ctx = get_pt(&mut engine, TpmPt::MaxSessionContext);
    assert!(max_obj_ctx > 0);
    assert!(max_sess_ctx > 0);
    assert_eq!(get_pt(&mut engine, TpmPt::HRLoaded), 0);
    assert_eq!(get_pt(&mut engine, TpmPt::HRActive), 0);
    assert_eq!(
        get_pt(&mut engine, TpmPt::HRActiveAvail),
        MAX_ACTIVE_SESSIONS as u32
    );

    // Start one HMAC session and one Policy session, then save both.
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let h_hmac = run_command(
        &StartAuthSession {
            tpm_key: None,
            bind: EntityHandle::Handle(Handle::RH_NULL),
            nonce_caller: Tpm2bNonce::new(&[0x11u8; 16]).unwrap(),
            encrypted_salt: Tpm2bEncryptedSecret::default(),
            session_type: TpmSe::HMAC,
            symmetric: None,
            auth_hash: TpmiAlgHash::Sha256,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap()
    .session_handle;
    let h_policy = run_command(
        &StartAuthSession {
            tpm_key: None,
            bind: EntityHandle::Handle(Handle::RH_NULL),
            nonce_caller: Tpm2bNonce::new(&[0x22u8; 16]).unwrap(),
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

    let saved_hmac = save_context(&mut engine, h_hmac).unwrap();
    let saved_policy = save_context(&mut engine, h_policy).unwrap();

    // Verify actual marshaled session context size is within `TPM_PT_MAX_SESSION_CONTEXT`.
    let mut ctx_wire = [0u8; TpmsContext::MAX_SIZE];
    let sess_wire_len = saved_policy.as_tpms().marshal(&mut ctx_wire);
    assert!(sess_wire_len <= max_sess_ctx as usize);

    // Verify object context size is within `TPM_PT_MAX_OBJECT_CONTEXT`.
    let (srk, _) = create_primary(
        &mut engine,
        Handle::RH_OWNER,
        ecc_storage_template(
            TpmaObject::FIXED_TPM
                | TpmaObject::FIXED_PARENT
                | TpmaObject::SENSITIVE_DATA_ORIGIN
                | TpmaObject::USER_WITH_AUTH
                | TpmaObject::RESTRICTED
                | TpmaObject::DECRYPT,
        ),
        &[],
    );
    let saved_obj = save_context(&mut engine, srk).unwrap();
    let obj_wire_len = saved_obj.as_tpms().marshal(&mut ctx_wire);
    assert!(obj_wire_len <= max_obj_ctx as usize);

    // Loaded sessions = 0, active sessions = 2 (both saved).
    assert_eq!(get_pt(&mut engine, TpmPt::HRLoaded), 0);
    assert_eq!(get_pt(&mut engine, TpmPt::HRLoadedAvail), 4);
    assert_eq!(get_pt(&mut engine, TpmPt::HRActive), 2);
    assert_eq!(
        get_pt(&mut engine, TpmPt::HRActiveAvail),
        MAX_ACTIVE_SESSIONS as u32 - 2
    );

    // Query `TPM_HT_SAVED_SESSION` (`0x0300_0000`): both returned with `0x02` MSO (Part 3 §30.2).
    let expected_first = Handle(0x0200_0000 | (h_hmac.0 & 0x00FF_FFFF));
    let expected_second = Handle(0x0200_0000 | (h_policy.0 & 0x00FF_FFFF));
    {
        let out = run_command(
            &GetCapability {
                capability: TpmCap::Handles,
                property: 0x0300_0000,
                property_count: 1,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert!(out.more_data);
        let TpmsCapabilityData::Handles(handles) = out.capability_data else {
            panic!("expected Handles");
        };
        assert_eq!(handles.as_slice(), &[expected_first]);
    }
    {
        let out = run_command(
            &GetCapability {
                capability: TpmCap::Handles,
                property: 0x0300_0000,
                property_count: 8,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert!(!out.more_data);
        let TpmsCapabilityData::Handles(handles) = out.capability_data else {
            panic!("expected Handles");
        };
        assert_eq!(handles.as_slice(), &[expected_first, expected_second]);
    }

    // Loading one moves it from saved -> loaded; active count stays 2.
    assert_eq!(load_context(&mut engine, &saved_hmac).unwrap(), h_hmac);
    assert_eq!(get_pt(&mut engine, TpmPt::HRLoaded), 1);
    assert_eq!(get_pt(&mut engine, TpmPt::HRActive), 2);
    {
        let out = run_command(
            &GetCapability {
                capability: TpmCap::Handles,
                property: 0x0300_0000,
                property_count: 8,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert!(!out.more_data);
        let TpmsCapabilityData::Handles(handles) = out.capability_data else {
            panic!("expected Handles");
        };
        assert_eq!(handles.as_slice(), &[expected_second]);
    }

    // Flushing the remaining saved session empties `TPM_HT_SAVED_SESSION`.
    flush(&mut engine, h_policy).unwrap();
    assert_eq!(get_pt(&mut engine, TpmPt::HRLoaded), 1);
    assert_eq!(get_pt(&mut engine, TpmPt::HRActive), 1);
    {
        let out = run_command(
            &GetCapability {
                capability: TpmCap::Handles,
                property: 0x0300_0000,
                property_count: 8,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert!(!out.more_data);
        let TpmsCapabilityData::Handles(handles) = out.capability_data else {
            panic!("expected Handles");
        };
        assert!(handles.as_slice().is_empty());
    }
}

#[test]
fn context_management_and_read_clock_audit_exclusivity() {
    let mut platform = ContextPlatform::default();
    let mut state = new_provisioned_state();

    let (audit_handle, ctx_saved_across_resume) = {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];

        let (obj_h, _) = create_primary(
            &mut engine,
            Handle::RH_NULL,
            ecc_storage_template(
                TpmaObject::FIXED_TPM
                    | TpmaObject::FIXED_PARENT
                    | TpmaObject::SENSITIVE_DATA_ORIGIN
                    | TpmaObject::USER_WITH_AUTH
                    | TpmaObject::RESTRICTED
                    | TpmaObject::DECRYPT,
            ),
            &[],
        );
        let other_sess = start_session(&mut engine, TpmSe::Policy, None).unwrap();

        let audit_handle = Handle(0x0200_0003);
        engine
            .state_mut()
            .sessions
            .insert(Session::new(
                audit_handle,
                SessionKind::Audit {
                    digest: TpmtHaBuf::new(TpmiAlgHash::Sha256, &[0x5A; 32]).unwrap(),
                    exclusive: true,
                },
            ))
            .unwrap();

        // 1. Unrelated `ContextSave`, `ContextLoad`, and `FlushContext` leave
        //    audit exclusivity intact both while the audit session is loaded
        //    and while it is saved off-chip (Part 1 §17.2).
        let ctx_obj = save_context(&mut engine, obj_h).unwrap();
        flush(&mut engine, obj_h).unwrap();
        let ctx_audit = save_context(&mut engine, audit_handle).unwrap();
        let reloaded_obj = load_context(&mut engine, &ctx_obj).unwrap();
        flush(&mut engine, reloaded_obj).unwrap();
        flush(&mut engine, other_sess).unwrap();
        assert_eq!(
            engine.state().sessions.exclusive_audit(),
            Some(audit_handle)
        );

        assert_eq!(load_context(&mut engine, &ctx_audit).unwrap(), audit_handle);
        assert!(
            engine
                .state()
                .sessions
                .get(audit_handle)
                .unwrap()
                .is_exclusive_audit()
        );

        // 2. Unaudited `TPM2_ReadClock` clears audit exclusivity (Part 3 §29.1,
        //    Spec Bug 8) even while the exclusive audit session is saved.
        let ctx_audit_rc = save_context(&mut engine, audit_handle).unwrap();
        run_command(&ReadClock, &mut engine, &mut rsp).unwrap();
        assert_eq!(engine.state().sessions.exclusive_audit(), None);
        assert_eq!(
            load_context(&mut engine, &ctx_audit_rc).unwrap(),
            audit_handle
        );
        assert!(
            !engine
                .state()
                .sessions
                .get(audit_handle)
                .unwrap()
                .is_exclusive_audit()
        );

        // 3. Flushing a saved exclusive audit session (including via `0x03` MSO
        //    alias) clears `exclusive_audit`.
        let audit2 = Handle(0x0200_0004);
        engine
            .state_mut()
            .sessions
            .insert(Session::new(
                audit2,
                SessionKind::Audit {
                    digest: TpmtHaBuf::new(TpmiAlgHash::Sha256, &[0x6B; 32]).unwrap(),
                    exclusive: true,
                },
            ))
            .unwrap();
        let _ctx_audit2 = save_context(&mut engine, audit2).unwrap();
        assert_eq!(engine.state().sessions.exclusive_audit(), Some(audit2));
        let audit2_policy_alias = Handle(0x0300_0000 | (audit2.0 & 0x00FF_FFFF));
        flush(&mut engine, audit2_policy_alias).unwrap();
        assert_eq!(engine.state().sessions.exclusive_audit(), None);

        // 4. Unaudited `Shutdown(STATE)` + `Startup(STATE)` clears volatile
        //    exclusivity so a saved audit session reloads non-exclusive.
        engine
            .state_mut()
            .sessions
            .set_exclusive_audit(audit_handle)
            .unwrap();
        let ctx_resume = save_context(&mut engine, audit_handle).unwrap();
        shutdown(&mut engine, TpmSu::State);
        assert_eq!(engine.state().sessions.exclusive_audit(), None);
        (audit_handle, ctx_resume)
    };

    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::State);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        assert_eq!(engine.state().sessions.exclusive_audit(), None);
        assert_eq!(
            load_context(&mut engine, &ctx_saved_across_resume).unwrap(),
            audit_handle
        );
        let audit_rsp = run_command(
            &GetSessionAuditDigest {
                privacy_admin_handle: Handle::RH_ENDORSEMENT,
                sign_handle: None,
                session_handle: audit_handle,
                qualifying_data: Tpm2bData::default(),
                in_scheme: None,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        match audit_rsp.audit_info.0.attested {
            TpmuAttest::SessionAudit(info) => assert!(!info.exclusive_session),
            other => panic!("unexpected attest: {other:?}"),
        }
    }
}
