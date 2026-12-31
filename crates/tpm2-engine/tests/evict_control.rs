//! End-to-end integration tests for `TPM2_EvictControl` (Part 3 §28.5),
//! persistent objects (`0x81xx_xxxx`), power-cycle persistence, `TPM2_Clear`,
//! hierarchy enables, slot/NV exhaustion, and atomic NV fault rollback.

use core::cell::Cell;

use tpm2::commands::{
    Certify, Clear, Create, CreatePrimary, EvictControl, FlushContext, Load, LoadExternal,
    NVDefineSpace, ReadPublic, Shutdown, SignDigest, StartAuthSession, Startup,
    VerifyDigestSignature,
};
use tpm2::crypto::{CryptoError, EccCoordBuffer, EccPrivateKey, backend::Random};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    AlgSym, Command, CommandHeader, Connection, EntityHandle, Handle, Locality, Marshal, Name,
    NameBuf, ObjectHandle, PublicParmsAndId, Tpm2b, Tpm2bAuth, Tpm2bData, Tpm2bDigest,
    Tpm2bEncryptedSecret, Tpm2bNonce, Tpm2bPrivate, Tpm2bSensitiveData, Tpm2bSignatureCtx,
    TpmEccCurve, TpmSe, TpmSu, TpmaNv, TpmaObject, TpmiAlgCipherMode, TpmiAlgHash, TpmiAlgSymMode,
    TpmiStCommandTag, TpmlPcrSelection, TpmsEccParms, TpmsEccPoint, TpmsNvPublic,
    TpmsSensitiveCreate, TpmtEccScheme, TpmtPublic, TpmtSymDefObject, TpmtTkHashcheck,
    TpmtTkVerified, Unmarshal,
};
use tpm2_boringssl::BoringSsl as CryptoBackend;
use tpm2_client::protocol::unmarshal_response;
use tpm2_client::sessions::{AuthorizationArea, PasswordSession};
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::manager::MAX_ITEMS;
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::nv::types::ItemMetadata;
use tpm2_engine::nv::{IndexState, StorageError};
use tpm2_engine::object::{LoadedObject, SequenceType};
use tpm2_engine::pcr::PcClientSha256Pcrs;
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{Nv, PersistentData, Session, State};
use tpm2_engine::{Engine, MAX_COMMAND_SIZE, MAX_RESPONSE_SIZE};

#[derive(Default)]
struct EvictPlatform;

impl Platform for EvictPlatform {
    type Crypto = CryptoBackend;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 2>;
    type SessionSlots = FixedSlots<Session, 4>;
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

fn new_state() -> State<EvictPlatform> {
    let mut rng = <CryptoBackend as Random>::Rng::default();
    let nv = Nv::<EvictPlatform> {
        persistent: PersistentData::provision(&mut rng).unwrap(),
        ..Default::default()
    };
    State::new(nv)
}

fn startup<P: Platform>(engine: &mut Engine<'_, P>, su: TpmSu) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Startup { startup_type: su }, engine, &mut rsp).unwrap();
}

fn shutdown<P: Platform>(engine: &mut Engine<'_, P>, su: TpmSu) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Shutdown { shutdown_type: su }, engine, &mut rsp).unwrap();
}

fn obj_handle(handle: Handle) -> ObjectHandle<'static> {
    ObjectHandle {
        handle,
        digest: None,
    }
}

fn aes128_cfb() -> TpmtSymDefObject {
    TpmtSymDefObject {
        alg: AlgSym::Aes128,
        mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
    }
}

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

fn create_primary<P: Platform>(
    engine: &mut Engine<'_, P>,
    hierarchy: Handle,
    template: TpmtPublic<'_>,
) -> Handle {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command_with_sessions(
        &CreatePrimary {
            primary_handle: hierarchy,
            in_sensitive: Tpm2b(TpmsSensitiveCreate {
                user_auth: Tpm2bAuth::new(b"k").unwrap(),
                data: Tpm2bSensitiveData::default(),
            }),
            in_public: Tpm2b(template),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        },
        PasswordSession::new(b"").unwrap(),
        engine,
        &mut rsp,
    )
    .unwrap()
    .object_handle
}

fn storage_template(extra: TpmaObject) -> TpmtPublic<'static> {
    TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::RESTRICTED
            | TpmaObject::DECRYPT
            | extra,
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

fn signing_template(extra: TpmaObject) -> TpmtPublic<'static> {
    TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::SIGN_ENCRYPT
            | extra,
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
    }
}

#[test]
fn evict_control_lifecycle_power_cycles_public_only_and_cross_commands() {
    let mut platform = EvictPlatform;
    let mut state = new_state();

    let p_srk = Handle(0x8100_0001);
    let p_child = Handle(0x8100_0002);
    let p_ext_pub = Handle(0x8100_0003);
    let p_plat = Handle(0x8180_0001);
    let p_ek = Handle(0x8100_0004);

    let (orig_child_name, orig_child_qn) = {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];

        // 1. Create & persist Owner SRK; keep transient copy working until flushed.
        let h_srk = create_primary(
            &mut engine,
            Handle::RH_OWNER,
            storage_template(TpmaObject::empty()),
        );
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(h_srk),
                persistent_handle: p_srk,
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        // Both transient and persistent handle work before flushing transient.
        run_command(
            &ReadPublic {
                object_handle: obj_handle(h_srk),
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        run_command(
            &FlushContext {
                flush_handle: h_srk,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        // 2. Create & Load a child ECDSA signing key directly under persistent `p_srk`!
        let created = run_command_with_sessions(
            &Create {
                parent_handle: obj_handle(p_srk),
                in_sensitive: Tpm2b(TpmsSensitiveCreate {
                    user_auth: Tpm2bAuth::new(b"cpw").unwrap(),
                    data: Tpm2bSensitiveData::default(),
                }),
                in_public: Tpm2b(signing_template(TpmaObject::empty())),
                outside_info: Tpm2bData::default(),
                creation_pcr: TpmlPcrSelection::default(),
            },
            PasswordSession::new(b"k").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let cpriv = created.out_private.as_slice().to_vec();
        let mut cpub_buf = [0u8; TpmtPublic::MAX_SIZE];
        let cpub_len = created.out_public.0.marshal(&mut cpub_buf);

        let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
        let h_child = run_large_with_sessions(
            &Load {
                parent_handle: obj_handle(p_srk),
                in_private: Tpm2bPrivate::new(&cpriv).unwrap(),
                in_public: Tpm2b(TpmtPublic::unmarshal(&mut &cpub_buf[..cpub_len]).unwrap()),
            },
            PasswordSession::new(b"k").unwrap(),
            &mut engine,
            &mut rsp2,
        )
        .unwrap()
        .object_handle;

        let rp_t = run_command(
            &ReadPublic {
                object_handle: obj_handle(h_child),
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let mut nbuf = [0u8; Name::MAX_BYTES];
        let mut qbuf = [0u8; Name::MAX_BYTES];
        let cn = rp_t.name.to_bytes(&mut nbuf).to_vec();
        let cqn = rp_t.qualified_name.to_bytes(&mut qbuf).to_vec();

        // Persist the child signing key and flush the transient copy.
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(h_child),
                persistent_handle: p_child,
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        run_command(
            &FlushContext {
                flush_handle: h_child,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        // 3. v1.85: Persist a public-only `LoadExternal` key in Owner hierarchy!
        let mut rng = <CryptoBackend as Random>::Rng::default();
        let ext_key = EccPrivateKey::<CryptoBackend>::generate(
            &mut rng,
            TpmEccCurve::NistP256,
            Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
        )
        .unwrap();
        let mut ex: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
        let mut ey: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
        let ext_pt = ext_key.point(&mut ex, &mut ey).unwrap();
        let h_ext = run_command(
            &LoadExternal {
                in_private: None,
                in_public: Tpm2b(TpmtPublic {
                    name_alg: Some(TpmiAlgHash::Sha256),
                    object_attributes: TpmaObject::SIGN_ENCRYPT,
                    auth_policy: Tpm2bDigest::default(),
                    parms_and_id: PublicParmsAndId::Ecc(
                        TpmsEccParms {
                            symmetric: None,
                            scheme: Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
                            curve_id: TpmEccCurve::NistP256,
                            kdf: None,
                        },
                        ext_pt,
                    ),
                }),
                hierarchy: Handle::RH_OWNER,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap()
        .object_handle;
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(h_ext),
                persistent_handle: p_ext_pub,
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        run_command(
            &FlushContext {
                flush_handle: h_ext,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        // 4. Persist Platform primary (`0x8180_0001`) and Endorsement primary (`0x8100_0004`).
        let h_plat = create_primary(
            &mut engine,
            Handle::RH_PLATFORM,
            storage_template(TpmaObject::empty()),
        );
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_PLATFORM,
                object_handle: obj_handle(h_plat),
                persistent_handle: p_plat,
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        run_command(
            &FlushContext {
                flush_handle: h_plat,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        let h_ek = create_primary(
            &mut engine,
            Handle::RH_ENDORSEMENT,
            storage_template(TpmaObject::empty()),
        );
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(h_ek),
                persistent_handle: p_ek,
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        run_command(&FlushContext { flush_handle: h_ek }, &mut engine, &mut rsp).unwrap();

        // Keep one transient object loaded to confirm Shutdown(CLEAR)+Startup(CLEAR) clears it.
        let _h_trans = create_primary(
            &mut engine,
            Handle::RH_NULL,
            signing_template(TpmaObject::empty()),
        );

        shutdown(&mut engine, TpmSu::Clear);
        (cn, cqn)
    };

    // 5. Power cycle #1 (`Shutdown(CLEAR)` -> `Engine::init` -> `Startup(CLEAR)`):
    //    All persistent objects survive with identical Name & QualifiedName,
    //    and transient slots are completely empty after every command!
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];

        // Transient handle from previous boot is gone (`REFERENCE_H0`).
        assert_eq!(
            run_command(
                &ReadPublic {
                    object_handle: obj_handle(Handle(0x8000_0000)),
                },
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::REFERENCE_H0)
        );

        // `ReadPublic` on persistent child preserves exact original `Name` and `QualifiedName`.
        let rp = run_command(
            &ReadPublic {
                object_handle: obj_handle(p_child),
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let mut nbuf = [0u8; Name::MAX_BYTES];
        let mut qbuf = [0u8; Name::MAX_BYTES];
        assert_eq!(rp.name.to_bytes(&mut nbuf), orig_child_name.as_slice());
        assert_eq!(
            rp.qualified_name.to_bytes(&mut qbuf),
            orig_child_qn.as_slice()
        );

        // `SignDigest` + `VerifyDigestSignature` on persistent child.
        let digest = [0x55u8; 32];
        let sig_out = run_command_with_sessions(
            &SignDigest {
                key_handle: obj_handle(p_child),
                context: Tpm2bSignatureCtx::default(),
                digest: Tpm2bDigest::new(&digest).unwrap(),
                validation: TpmtTkHashcheck::Hashcheck(Handle::RH_NULL, Tpm2bDigest::default()),
            },
            PasswordSession::new(b"cpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let mut sbuf = [0u8; tpm2::TpmtSignature::MAX_SIZE];
        let slen = sig_out.signature.marshal(&mut sbuf);
        let sig = tpm2::TpmtSignature::unmarshal(&mut &sbuf[..slen]).unwrap();
        let mut rsp_v = [0u8; MAX_RESPONSE_SIZE];
        let ver = run_large(
            &VerifyDigestSignature {
                key_handle: obj_handle(p_child),
                context: Tpm2bSignatureCtx::default(),
                digest: Tpm2bDigest::new(&digest).unwrap(),
                signature: sig,
            },
            &mut engine,
            &mut rsp_v,
        )
        .unwrap();
        assert!(matches!(
            ver.validation,
            TpmtTkVerified::DigestVerified(Handle::RH_OWNER, TpmiAlgHash::Sha256, _)
        ));

        // Dual persistent handles in one command: `Certify(p_srk, p_child)` uses both
        // of our 2 object slots cleanly, and `Certify(p_child, p_child)` aliases into 1 slot!
        run_command_with_sessions(
            &Certify {
                object_handle: obj_handle(p_srk),
                sign_handle: Some(obj_handle(p_child)),
                qualifying_data: Tpm2bData::default(),
                in_scheme: None,
            },
            (
                PasswordSession::new(b"k").unwrap(),
                PasswordSession::new(b"cpw").unwrap(),
            ),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        // Occupy 1 of 2 transient slots so only 1 free slot remains;
        // `Certify(p_child, p_child)` MUST still succeed (reusing the single evict copy),
        // while `Certify(p_srk, p_child)` MUST return `TPM_RC_OBJECT_MEMORY`!
        let h_filler = create_primary(
            &mut engine,
            Handle::RH_NULL,
            signing_template(TpmaObject::empty()),
        );
        run_command_with_sessions(
            &Certify {
                object_handle: obj_handle(p_child),
                sign_handle: Some(obj_handle(p_child)),
                qualifying_data: Tpm2bData::default(),
                in_scheme: None,
            },
            (
                PasswordSession::new(b"cpw").unwrap(),
                PasswordSession::new(b"cpw").unwrap(),
            ),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert_eq!(
            run_command_with_sessions(
                &Certify {
                    object_handle: obj_handle(p_srk),
                    sign_handle: Some(obj_handle(p_child)),
                    qualifying_data: Tpm2bData::default(),
                    in_scheme: None,
                },
                (
                    PasswordSession::new(b"k").unwrap(),
                    PasswordSession::new(b"cpw").unwrap(),
                ),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::OBJECT_MEMORY)
        );
        // Occupy 2nd transient slot -> accessing any persistent object returns `OBJECT_MEMORY`.
        let h_filler2 = create_primary(
            &mut engine,
            Handle::RH_NULL,
            signing_template(TpmaObject::empty()),
        );
        assert_eq!(
            run_command(
                &ReadPublic {
                    object_handle: obj_handle(p_srk),
                },
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::OBJECT_MEMORY)
        );
        run_command(
            &FlushContext {
                flush_handle: h_filler,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        run_command(
            &FlushContext {
                flush_handle: h_filler2,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        // `StartAuthSession` bound to a persistent object works!
        let sess_h = run_command(
            &StartAuthSession {
                tpm_key: None,
                bind: EntityHandle::Empty(p_child),
                nonce_caller: Tpm2bNonce::new(&[0x11; 16]).unwrap(),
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
        run_command(
            &FlushContext {
                flush_handle: sess_h,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        // Public-only persistent object is readable via `ReadPublic`.
        run_command(
            &ReadPublic {
                object_handle: obj_handle(p_ext_pub),
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        shutdown(&mut engine, TpmSu::State);
    }

    // 6. Power cycle #2 (`Shutdown(STATE)` -> `Startup(STATE)` Resume) + hierarchy enable
    //    checks + `TPM2_Clear` deletion of Owner/Endorsement (preserving Platform).
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::State);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];

        // Disable `ehEnable`: `ReadPublic(p_ek)` returns `HANDLE + H1`,
        // but `EvictControl(RH_OWNER, p_ek, p_ek)` STILL succeeds!
        engine.state_mut().nv.clear.eh_enable = false;
        assert_eq!(
            run_command(
                &ReadPublic {
                    object_handle: obj_handle(p_ek),
                },
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1)))
        );
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(p_ek),
                persistent_handle: p_ek,
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        engine.state_mut().nv.clear.eh_enable = true;

        // Disable `shEnable`: Owner persistent object hidden (`HANDLE + H1`).
        engine.state_mut().nv.clear.sh_enable = false;
        assert_eq!(
            run_command(
                &ReadPublic {
                    object_handle: obj_handle(p_srk),
                },
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1)))
        );
        engine.state_mut().nv.clear.sh_enable = true;

        // Disable `phEnable`: Platform persistent object hidden (`HANDLE + H1`).
        engine.state_mut().ph_enable = false;
        assert_eq!(
            run_command(
                &ReadPublic {
                    object_handle: obj_handle(p_plat),
                },
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1)))
        );
        engine.state_mut().ph_enable = true;

        // Re-persist an EK so we verify `TPM2_Clear` deletes BOTH Owner and Endorsement
        // persistent objects while preserving Platform (`p_plat`)!
        let h_ek2 = create_primary(
            &mut engine,
            Handle::RH_ENDORSEMENT,
            storage_template(TpmaObject::empty()),
        );
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(h_ek2),
                persistent_handle: p_ek,
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        run_command(
            &FlushContext {
                flush_handle: h_ek2,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        run_command_with_sessions(
            &Clear {
                auth_handle: Handle::RH_LOCKOUT,
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        for gone in [p_srk, p_child, p_ext_pub, p_ek] {
            assert_eq!(
                run_command(
                    &ReadPublic {
                        object_handle: obj_handle(gone),
                    },
                    &mut engine,
                    &mut rsp,
                )
                .unwrap_err(),
                ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1)))
            );
        }
        // Platform persistent object survived `TPM2_Clear`!
        run_command(
            &ReadPublic {
                object_handle: obj_handle(p_plat),
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
    }
}

#[test]
fn evict_control_auth_range_spec_conflict_5_and_nv_space_matrix() {
    let mut platform = EvictPlatform;
    let mut state = new_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    // 1. `RH_NULL` object -> `ATTRIBUTES + H2`.
    let h_null = create_primary(
        &mut engine,
        Handle::RH_NULL,
        signing_template(TpmaObject::empty()),
    );
    assert_eq!(
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(h_null),
                persistent_handle: Handle(0x8100_0001),
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::handle(2)))
    );
    run_command(
        &FlushContext {
            flush_handle: h_null,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    // 2. Direct `stClear` object AND child of `stClear` parent -> `ATTRIBUTES + H2`.
    let h_stc_parent = create_primary(
        &mut engine,
        Handle::RH_OWNER,
        storage_template(TpmaObject::ST_CLEAR),
    );
    assert_eq!(
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(h_stc_parent),
                persistent_handle: Handle(0x8100_0001),
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::handle(2)))
    );
    let created = run_command_with_sessions(
        &Create {
            parent_handle: obj_handle(h_stc_parent),
            in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
            in_public: Tpm2b(signing_template(TpmaObject::empty())),
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        },
        PasswordSession::new(b"k").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let cpriv = created.out_private.as_slice().to_vec();
    let mut cpub_buf = [0u8; TpmtPublic::MAX_SIZE];
    let cpub_len = created.out_public.0.marshal(&mut cpub_buf);
    let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
    let h_stc_child = run_large_with_sessions(
        &Load {
            parent_handle: obj_handle(h_stc_parent),
            in_private: Tpm2bPrivate::new(&cpriv).unwrap(),
            in_public: Tpm2b(TpmtPublic::unmarshal(&mut &cpub_buf[..cpub_len]).unwrap()),
        },
        PasswordSession::new(b"k").unwrap(),
        &mut engine,
        &mut rsp2,
    )
    .unwrap()
    .object_handle;
    assert_eq!(
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(h_stc_child),
                persistent_handle: Handle(0x8100_0001),
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::handle(2)))
    );
    run_command(
        &FlushContext {
            flush_handle: h_stc_child,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    run_command(
        &FlushContext {
            flush_handle: h_stc_parent,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    // 3. Sequence object -> `ATTRIBUTES + H2`.
    let h_seq = Handle(0x8000_0001);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_seq,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::empty(),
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
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(h_seq),
                persistent_handle: Handle(0x8100_0001),
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::handle(2)))
    );
    run_command(
        &FlushContext {
            flush_handle: h_seq,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    // 4. Hierarchy / range matrix on persist & evict (including Spec Conflict 5).
    let h_owner = create_primary(
        &mut engine,
        Handle::RH_OWNER,
        signing_template(TpmaObject::empty()),
    );
    let h_plat = create_primary(
        &mut engine,
        Handle::RH_PLATFORM,
        signing_template(TpmaObject::empty()),
    );

    // Platform auth on Owner object -> `HIERARCHY + H2`; Owner auth on Platform object -> `HIERARCHY + H2`.
    assert_eq!(
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_PLATFORM,
                object_handle: obj_handle(h_owner),
                persistent_handle: Handle(0x8180_0001),
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HIERARCHY.with(Position::handle(2)))
    );
    assert_eq!(
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(h_plat),
                persistent_handle: Handle(0x8100_0001),
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HIERARCHY.with(Position::handle(2)))
    );

    // Owner auth with Platform handle range -> `RANGE + P1`; Platform auth with Owner range -> `RANGE + P1`.
    assert_eq!(
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(h_owner),
                persistent_handle: Handle(0x8180_0001),
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::RANGE.with(Position::parameter(1)))
    );
    assert_eq!(
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_PLATFORM,
                object_handle: obj_handle(h_plat),
                persistent_handle: Handle(0x8100_0001),
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::RANGE.with(Position::parameter(1)))
    );

    // Persist both cleanly, then verify `NV_DEFINED`.
    let p_owner = Handle(0x8100_0001);
    let p_plat = Handle(0x8180_0001);
    run_command_with_sessions(
        &EvictControl {
            auth: Handle::RH_OWNER,
            object_handle: obj_handle(h_owner),
            persistent_handle: p_owner,
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    run_command_with_sessions(
        &EvictControl {
            auth: Handle::RH_PLATFORM,
            object_handle: obj_handle(h_plat),
            persistent_handle: p_plat,
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(h_owner),
                persistent_handle: p_owner,
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::NV_DEFINED)
    );

    // Free one slot so evict operations can load `p_plat` / `p_owner`.
    run_command(
        &FlushContext {
            flush_handle: h_plat,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    // Spec Conflict 5 (v1.85 Part 3 §28.5 item 8): Owner evicting Platform-range
    // persistent handle returns `TPM_RC_RANGE + H2` (even when `objectHandle != persistentHandle`!).
    assert_eq!(
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(p_plat),
                persistent_handle: p_plat,
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::RANGE.with(Position::handle(2)))
    );
    assert_eq!(
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(p_plat),
                persistent_handle: p_owner,
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::RANGE.with(Position::handle(2)))
    );

    // Item 9: Mismatched `objectHandle != persistentHandle` -> `TPM_RC_HANDLE + H2`.
    assert_eq!(
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_PLATFORM,
                object_handle: obj_handle(p_plat),
                persistent_handle: Handle(0x8180_0002),
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(2)))
    );

    // Platform CAN evict an Owner-range persistent object!
    run_command_with_sessions(
        &EvictControl {
            auth: Handle::RH_PLATFORM,
            object_handle: obj_handle(p_owner),
            persistent_handle: p_owner,
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    // Evicting again returns `HANDLE + H2`.
    assert_eq!(
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(p_owner),
                persistent_handle: p_owner,
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(2)))
    );

    // 5. Fill NV with NV Indices + persistent objects until `TPM_RC_NV_SPACE`.
    for i in 0..8u32 {
        let idx = Handle(0x0140_0000 + i);
        let pub_info = TpmsNvPublic {
            nv_index: idx,
            name_alg: TpmiAlgHash::Sha256,
            attributes: TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
            auth_policy: Tpm2bDigest::default(),
            data_size: 2048,
        };
        let res = run_command_with_sessions(
            &NVDefineSpace {
                auth_handle: Handle::RH_OWNER,
                auth: Tpm2bAuth::default(),
                public_info: Tpm2b(pub_info),
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        );
        if let Err(err) = res {
            assert_eq!(err, ClientError::Tpm(TpmRc::NV_SPACE));
            break;
        }
    }
    let mut hit_nv_space = false;
    for i in 0..20u32 {
        let res = run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(h_owner),
                persistent_handle: Handle(0x8100_0100 + i),
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        );
        if let Err(err) = res {
            assert_eq!(err, ClientError::Tpm(TpmRc::NV_SPACE));
            hit_nv_space = true;
            break;
        }
    }
    assert!(hit_nv_space);
}

#[test]
fn evict_control_nv_write_fault_rolls_back_atomically() {
    #[derive(Default)]
    struct FaultIndexState {
        inner: RamStorageMock<{ NV_MEMORY_SIZE as usize }>,
        write_err: Cell<Option<StorageError>>,
        read_err_handle: Cell<Option<(u32, StorageError)>>,
    }

    impl IndexState for FaultIndexState {
        fn nv_capacity(&self) -> usize {
            self.inner.nv_capacity()
        }
        fn read_reserved(&self, offset: usize, buf: &mut [u8]) -> Result<(), StorageError> {
            self.inner.read_reserved(offset, buf)
        }
        fn write_reserved(&mut self, offset: usize, data: &[u8]) -> Result<(), StorageError> {
            self.inner.write_reserved(offset, data)
        }
        fn items(&self) -> Result<[ItemMetadata; MAX_ITEMS], StorageError> {
            self.inner.items()
        }
        fn define_space(
            &mut self,
            handle: u32,
            size: u16,
            attributes: u32,
        ) -> Result<(), StorageError> {
            self.inner.define_space(handle, size, attributes)
        }
        fn undefine_space(&mut self, handle: u32) -> Result<(), StorageError> {
            self.inner.undefine_space(handle)
        }
        fn resize_item(&mut self, handle: u32, new_size: u16) -> Result<(), StorageError> {
            self.inner.resize_item(handle, new_size)
        }
        fn write_item(
            &mut self,
            handle: u32,
            offset: u16,
            data: &[u8],
        ) -> Result<(), StorageError> {
            if let Some(err) = self.write_err.take() {
                return Err(err);
            }
            self.inner.write_item(handle, offset, data)
        }
        fn read_item(&self, handle: u32, offset: u16, buf: &mut [u8]) -> Result<(), StorageError> {
            if let Some((target, err)) = self.read_err_handle.get()
                && target == handle
            {
                self.read_err_handle.set(None);
                return Err(err);
            }
            self.inner.read_item(handle, offset, buf)
        }
        fn get_metadata(&self, handle: u32) -> Result<ItemMetadata, StorageError> {
            self.inner.get_metadata(handle)
        }
    }

    #[derive(Default)]
    struct FaultPlatform;
    impl Platform for FaultPlatform {
        type Crypto = CryptoBackend;
        type IndexData = FaultIndexState;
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

    let mut platform = FaultPlatform;
    let mut rng = <CryptoBackend as Random>::Rng::default();
    let nv = Nv::<FaultPlatform> {
        persistent: PersistentData::provision(&mut rng).unwrap(),
        ..Default::default()
    };
    let mut state = State::new(nv);
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    let h = create_primary(
        &mut engine,
        Handle::RH_OWNER,
        signing_template(TpmaObject::empty()),
    );
    let p_handle = Handle(0x8100_0055);

    for (err, expected_rc) in [
        (StorageError::Unavailable, TpmRc::NV_UNAVAILABLE),
        (StorageError::RateLimited, TpmRc::NV_RATE),
    ] {
        engine.state().nv.index.write_err.set(Some(err));
        assert_eq!(
            run_command_with_sessions(
                &EvictControl {
                    auth: Handle::RH_OWNER,
                    object_handle: obj_handle(h),
                    persistent_handle: p_handle,
                },
                PasswordSession::new(b"").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(expected_rc)
        );
        // Must not latch Failure Mode and must have rolled back the space definition!
        assert!(engine.state().failure.is_none());
        assert_eq!(
            engine.state().nv.index.get_metadata(p_handle.0),
            Err(StorageError::AccessDenied)
        );
    }

    // Subsequent normal persist into `p_handle` succeeds cleanly!
    run_command_with_sessions(
        &EvictControl {
            auth: Handle::RH_OWNER,
            object_handle: obj_handle(h),
            persistent_handle: p_handle,
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    // `TPM2_Clear` NV atomicity across BOTH Owner NV Indices AND persistent
    // objects: if reading the persistent object header fails during pre-check,
    // `Clear` must return `NV_UNAVAILABLE` / `NV_RATE` without latching
    // Failure Mode and WITHOUT having deleted the Owner NV Index!
    let owner_nv = Handle(0x0140_0001);
    run_command_with_sessions(
        &NVDefineSpace {
            auth_handle: Handle::RH_OWNER,
            auth: Tpm2bAuth::default(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index: owner_nv,
                name_alg: TpmiAlgHash::Sha256,
                attributes: TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
                auth_policy: Tpm2bDigest::default(),
                data_size: 16,
            }),
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    for (err, expected_rc) in [
        (StorageError::Unavailable, TpmRc::NV_UNAVAILABLE),
        (StorageError::RateLimited, TpmRc::NV_RATE),
    ] {
        engine
            .state()
            .nv
            .index
            .read_err_handle
            .set(Some((p_handle.0, err)));
        assert_eq!(
            run_command_with_sessions(
                &Clear {
                    auth_handle: Handle::RH_LOCKOUT,
                },
                PasswordSession::new(b"").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(expected_rc)
        );
        assert!(engine.state().failure.is_none());
        assert!(engine.state().nv.index.get_metadata(owner_nv.0).is_ok());
        assert!(engine.state().nv.index.get_metadata(p_handle.0).is_ok());
    }

    // Once healthy, `TPM2_Clear` deletes both cleanly!
    run_command_with_sessions(
        &Clear {
            auth_handle: Handle::RH_LOCKOUT,
        },
        PasswordSession::new(b"").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(
        engine.state().nv.index.get_metadata(owner_nv.0),
        Err(StorageError::AccessDenied)
    );
    assert_eq!(
        engine.state().nv.index.get_metadata(p_handle.0),
        Err(StorageError::AccessDenied)
    );
}

#[test]
fn evict_control_and_clear_out_of_bounds_corrupt_nv_latches_failure_mode() {
    #[derive(Default)]
    struct OobFaultIndexState {
        inner: RamStorageMock<{ NV_MEMORY_SIZE as usize }>,
        capacity_override: Cell<Option<usize>>,
        /// `(skip_calls, error)`: skips `skip_calls` invocations of `items()`,
        /// then returns `Err(error)` on the next call.
        items_err: Cell<Option<(usize, StorageError)>>,
        define_err: Cell<Option<StorageError>>,
        undefine_err: Cell<Option<StorageError>>,
        write_err: Cell<Option<StorageError>>,
        metadata_err_handle: Cell<Option<(u32, StorageError)>>,
    }

    impl IndexState for OobFaultIndexState {
        fn nv_capacity(&self) -> usize {
            self.capacity_override
                .get()
                .unwrap_or_else(|| self.inner.nv_capacity())
        }
        fn read_reserved(&self, offset: usize, buf: &mut [u8]) -> Result<(), StorageError> {
            self.inner.read_reserved(offset, buf)
        }
        fn write_reserved(&mut self, offset: usize, data: &[u8]) -> Result<(), StorageError> {
            self.inner.write_reserved(offset, data)
        }
        fn items(&self) -> Result<[ItemMetadata; MAX_ITEMS], StorageError> {
            if let Some((skip, err)) = self.items_err.get() {
                if skip == 0 {
                    self.items_err.set(None);
                    return Err(err);
                }
                self.items_err.set(Some((skip - 1, err)));
            }
            self.inner.items()
        }
        fn define_space(
            &mut self,
            handle: u32,
            size: u16,
            attributes: u32,
        ) -> Result<(), StorageError> {
            if let Some(err) = self.define_err.take() {
                return Err(err);
            }
            self.inner.define_space(handle, size, attributes)
        }
        fn undefine_space(&mut self, handle: u32) -> Result<(), StorageError> {
            if let Some(err) = self.undefine_err.take() {
                return Err(err);
            }
            self.inner.undefine_space(handle)
        }
        fn resize_item(&mut self, handle: u32, new_size: u16) -> Result<(), StorageError> {
            self.inner.resize_item(handle, new_size)
        }
        fn write_item(
            &mut self,
            handle: u32,
            offset: u16,
            data: &[u8],
        ) -> Result<(), StorageError> {
            if let Some(err) = self.write_err.take() {
                return Err(err);
            }
            self.inner.write_item(handle, offset, data)
        }
        fn read_item(&self, handle: u32, offset: u16, buf: &mut [u8]) -> Result<(), StorageError> {
            self.inner.read_item(handle, offset, buf)
        }
        fn get_metadata(&self, handle: u32) -> Result<ItemMetadata, StorageError> {
            if let Some((target, err)) = self.metadata_err_handle.get()
                && target == handle
            {
                self.metadata_err_handle.set(None);
                return Err(err);
            }
            self.inner.get_metadata(handle)
        }
    }

    #[derive(Default)]
    struct OobFaultPlatform;
    impl Platform for OobFaultPlatform {
        type Crypto = CryptoBackend;
        type IndexData = OobFaultIndexState;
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

    let new_fault_state = || {
        let mut rng = <CryptoBackend as Random>::Rng::default();
        let nv = Nv::<OobFaultPlatform> {
            persistent: PersistentData::provision(&mut rng).unwrap(),
            ..Default::default()
        };
        State::new(nv)
    };

    // 1. Truncated persistent-object record (< 7 header bytes) in NV causes
    //    `TPM2_Clear` pre-check `read_item` to hit `StorageError::OutOfBounds`,
    //    which must return `TPM_RC_FAILURE` (latching Failure Mode) and leave
    //    other NV indices untouched.
    {
        let mut platform = OobFaultPlatform;
        let mut state = new_fault_state();
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];

        let owner_nv = Handle(0x0140_0001);
        run_command_with_sessions(
            &NVDefineSpace {
                auth_handle: Handle::RH_OWNER,
                auth: Tpm2bAuth::default(),
                public_info: Tpm2b(TpmsNvPublic {
                    nv_index: owner_nv,
                    name_alg: TpmiAlgHash::Sha256,
                    attributes: TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
                    auth_policy: Tpm2bDigest::default(),
                    data_size: 16,
                }),
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        let corrupt_handle = Handle(0x8100_0060);
        engine
            .state_mut()
            .nv
            .index
            .define_space(corrupt_handle.0, 4, 0)
            .unwrap();

        assert_eq!(
            run_command_with_sessions(
                &Clear {
                    auth_handle: Handle::RH_LOCKOUT,
                },
                PasswordSession::new(b"").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::FAILURE)
        );
        assert!(engine.state().failure.is_some());
        assert!(engine.state().nv.index.get_metadata(owner_nv.0).is_ok());
    }

    // 2. `items()` returning `StorageError::OutOfBounds` specifically inside
    //    `nv_precheck_owner_persistent_objects` (the 2nd `items()` call during
    //    `TPM2_Clear`, after `nv_precheck_owner_indices`) must latch Failure
    //    Mode instead of returning `TPM_RC_NV_SPACE`.
    {
        let mut platform = OobFaultPlatform;
        let mut state = new_fault_state();
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];

        engine
            .state()
            .nv
            .index
            .items_err
            .set(Some((1, StorageError::OutOfBounds)));
        assert_eq!(
            run_command_with_sessions(
                &Clear {
                    auth_handle: Handle::RH_LOCKOUT,
                },
                PasswordSession::new(b"").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::FAILURE)
        );
        assert!(engine.state().nv.index.items_err.get().is_none());
        assert!(engine.state().failure.is_some());
    }

    // 3. `undefine_space` returning `StorageError::OutOfBounds` during
    //    `TPM2_EvictControl` eviction must return `TPM_RC_FAILURE` and latch
    //    Failure Mode.
    {
        let mut platform = OobFaultPlatform;
        let mut state = new_fault_state();
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];

        let h = create_primary(
            &mut engine,
            Handle::RH_OWNER,
            signing_template(TpmaObject::empty()),
        );
        let p_handle = Handle(0x8100_0061);
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(h),
                persistent_handle: p_handle,
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        run_command(&FlushContext { flush_handle: h }, &mut engine, &mut rsp).unwrap();

        engine
            .state()
            .nv
            .index
            .undefine_err
            .set(Some(StorageError::OutOfBounds));
        assert_eq!(
            run_command_with_sessions(
                &EvictControl {
                    auth: Handle::RH_OWNER,
                    object_handle: obj_handle(p_handle),
                    persistent_handle: p_handle,
                },
                PasswordSession::new(b"").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::FAILURE)
        );
        assert!(engine.state().failure.is_some());
    }

    // 4. `get_metadata` returning `StorageError::OutOfBounds` during
    //    `TPM2_EvictControl` persist must return `TPM_RC_FAILURE` and latch
    //    Failure Mode.
    {
        let mut platform = OobFaultPlatform;
        let mut state = new_fault_state();
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];

        let h = create_primary(
            &mut engine,
            Handle::RH_OWNER,
            signing_template(TpmaObject::empty()),
        );
        let p_handle = Handle(0x8100_0062);
        engine
            .state()
            .nv
            .index
            .metadata_err_handle
            .set(Some((p_handle.0, StorageError::OutOfBounds)));
        assert_eq!(
            run_command_with_sessions(
                &EvictControl {
                    auth: Handle::RH_OWNER,
                    object_handle: obj_handle(h),
                    persistent_handle: p_handle,
                },
                PasswordSession::new(b"").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::FAILURE)
        );
        assert!(engine.state().failure.is_some());
    }

    // 5. `write_item` returning `StorageError::OutOfBounds` immediately after
    //    `define_space` succeeded must roll back the empty space definition and
    //    return `TPM_RC_FAILURE` (latching Failure Mode).
    {
        let mut platform = OobFaultPlatform;
        let mut state = new_fault_state();
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];

        let h = create_primary(
            &mut engine,
            Handle::RH_OWNER,
            signing_template(TpmaObject::empty()),
        );
        let p_handle = Handle(0x8100_0063);
        engine
            .state()
            .nv
            .index
            .write_err
            .set(Some(StorageError::OutOfBounds));
        assert_eq!(
            run_command_with_sessions(
                &EvictControl {
                    auth: Handle::RH_OWNER,
                    object_handle: obj_handle(h),
                    persistent_handle: p_handle,
                },
                PasswordSession::new(b"").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::FAILURE)
        );
        assert!(engine.state().failure.is_some());
        assert_eq!(
            engine.state().nv.index.get_metadata(p_handle.0),
            Err(StorageError::AccessDenied)
        );
    }

    // 6. `items()` returning `StorageError::OutOfBounds` inside
    //    `nv_capacity::scan` during `TPM2_EvictControl` persist (when NV
    //    capacity itself is sufficient) indicates corrupt NV state and must
    //    return `TPM_RC_FAILURE` (latching Failure Mode).
    {
        let mut platform = OobFaultPlatform;
        let mut state = new_fault_state();
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];

        let h = create_primary(
            &mut engine,
            Handle::RH_OWNER,
            signing_template(TpmaObject::empty()),
        );
        let p_handle = Handle(0x8100_0065);
        engine
            .state()
            .nv
            .index
            .items_err
            .set(Some((0, StorageError::OutOfBounds)));
        assert_eq!(
            run_command_with_sessions(
                &EvictControl {
                    auth: Handle::RH_OWNER,
                    object_handle: obj_handle(h),
                    persistent_handle: p_handle,
                },
                PasswordSession::new(b"").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::FAILURE)
        );
        assert!(engine.state().nv.index.items_err.get().is_none());
        assert!(engine.state().failure.is_some());
    }

    // 7. Allocation paths (undersized `nv_capacity()` and `define_space`) must
    //    STILL map insufficient space / `StorageError::OutOfBounds` to
    //    `TPM_RC_NV_SPACE` without latching Failure Mode.
    {
        let mut platform = OobFaultPlatform;
        let mut state = new_fault_state();
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];

        let h = create_primary(
            &mut engine,
            Handle::RH_OWNER,
            signing_template(TpmaObject::empty()),
        );
        let p_handle = Handle(0x8100_0064);

        // Undersized NV (`nv_capacity() < NV_MEMORY_SIZE`) returns `NV_SPACE` without Failure Mode.
        engine.state().nv.index.capacity_override.set(Some(64));
        assert_eq!(
            run_command_with_sessions(
                &EvictControl {
                    auth: Handle::RH_OWNER,
                    object_handle: obj_handle(h),
                    persistent_handle: p_handle,
                },
                PasswordSession::new(b"").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::NV_SPACE)
        );
        assert!(engine.state().failure.is_none());
        engine.state().nv.index.capacity_override.set(None);

        // `define_space` returning `OutOfBounds` returns `NV_SPACE` without Failure Mode.
        engine
            .state()
            .nv
            .index
            .define_err
            .set(Some(StorageError::OutOfBounds));
        assert_eq!(
            run_command_with_sessions(
                &EvictControl {
                    auth: Handle::RH_OWNER,
                    object_handle: obj_handle(h),
                    persistent_handle: p_handle,
                },
                PasswordSession::new(b"").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::NV_SPACE)
        );
        assert!(engine.state().failure.is_none());
    }
}
