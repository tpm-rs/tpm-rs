//! End-to-end integration tests for `TPM2_Import` (Part 3 §13.3).

use tpm2::commands::{
    CreatePrimary, Decapsulate, Encapsulate, EvictControl, FlushContext, HMAC, Import, Load,
    ReadPublic, SignDigest, Startup, Unseal, VerifyDigestSignature,
};
use tpm2::crypto::{
    Block, CipherInput, CryptoError, Direction, EccCoordBuffer, EccPrivateKey, EccPublicKey,
    MlkemCiphertextBuffer, MlkemPrivateKey, MlkemPublicKey, MlkemSharedSecretBuffer, SymmetricKey,
    backend::Random, hash, hmac, kdfa, kdfe,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    AlgSym, Command, CommandHeader, Connection, Handle, Locality, Marshal, Name, ObjectHandle,
    PublicParmsAndId, Tpm2b, Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bEccParameter,
    Tpm2bEncryptedSecret, Tpm2bKemCiphertext, Tpm2bMaxBuffer, Tpm2bPrivate, Tpm2bPublicKeyMlkem,
    Tpm2bSensitiveData, Tpm2bSignatureCtx, Tpm2bSymKey, TpmEccCurve, TpmSu, TpmaObject,
    TpmiAlgCipherMode, TpmiAlgHash, TpmiAlgSymMode, TpmiMlkemParms, TpmiStCommandTag,
    TpmlPcrSelection, TpmsEccParms, TpmsEccPoint, TpmsMlkemParms, TpmsSensitiveCreate,
    TpmtEccScheme, TpmtKeyedHashScheme, TpmtPublic, TpmtSensitive, TpmtSymDefObject,
    TpmtTkHashcheck, TpmtTkVerified, TpmuSensitiveComposite, Unmarshal,
};
use tpm2_boringssl::BoringSsl as CryptoBackend;
use tpm2_client::protocol::unmarshal_response;
use tpm2_client::sessions::{AuthorizationArea, PasswordSession};
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::LoadedObject;
use tpm2_engine::pcr::PcClientSha256Pcrs;
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{Nv, PersistentData, Session, State};
use tpm2_engine::{Engine, MAX_COMMAND_SIZE, MAX_RESPONSE_SIZE};

#[derive(Default)]
struct ImportPlatform;

impl Platform for ImportPlatform {
    type Crypto = CryptoBackend;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 6>;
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

fn new_state() -> State<ImportPlatform> {
    let mut rng = <CryptoBackend as Random>::Rng::default();
    let nv = Nv::<ImportPlatform> {
        persistent: PersistentData::provision(&mut rng).unwrap(),
        ..Default::default()
    };
    State::new(nv)
}

fn startup(engine: &mut Engine<'_, ImportPlatform>) {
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

fn aes128_cfb() -> TpmtSymDefObject {
    TpmtSymDefObject {
        alg: AlgSym::Aes128,
        mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
    }
}

/// Runs a command whose `MAX_SIZE` exceeds `tpm2-client`'s 4 KiB buffer (`Import`, `Load`, etc.).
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

fn compute_name(public: &TpmtPublic<'_>) -> Vec<u8> {
    let alg = public.name_alg.unwrap();
    let mut pub_buf = [0u8; TpmtPublic::MAX_SIZE];
    let pub_len = public.marshal(&mut pub_buf);
    let mut d_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let digest = hash::<CryptoBackend>(alg, &[&pub_buf[..pub_len]], &mut d_buf).unwrap();
    let mut name_buf = [0u8; Name::MAX_BYTES];
    Name::Digest(digest).to_bytes(&mut name_buf).to_vec()
}

/// Encapsulates a duplication seed under `parent_pub` using the Part 1 §20.3.2
/// `"DUPLICATE"` label (supports ECC ECDH+KDFe and ML-KEM Labeled KEM).
fn encapsulate_duplicate_seed(
    parent_pub: &TpmtPublic<'_>,
    rng: &mut <CryptoBackend as Random>::Rng,
) -> (Vec<u8>, Vec<u8>) {
    let parent_name_alg = parent_pub.name_alg.unwrap();
    let digest_size = parent_name_alg.digest_size();
    let mut seed = vec![0u8; digest_size];
    match parent_pub.parms_and_id {
        PublicParmsAndId::Ecc(parms, point) => {
            let parent_key =
                EccPublicKey::<CryptoBackend>::load(parms.curve_id, parms.scheme, point)
                    .unwrap()
                    .unwrap();
            let eph = EccPrivateKey::<CryptoBackend>::generate(rng, parms.curve_id, None).unwrap();
            let mut ex: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
            let mut ey: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
            let eph_pt = eph.point(&mut ex, &mut ey).unwrap();
            let mut zx: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
            let mut zy: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
            let z = eph.ecdh(&parent_key, &mut zx, &mut zy).unwrap().unwrap();
            kdfe::<CryptoBackend>(
                parent_name_alg,
                z.x.as_slice(),
                c"DUPLICATE",
                (eph_pt.x.as_slice(), point.x.as_slice()),
                &mut seed,
            )
            .unwrap();
            let mut pt_buf = [0u8; TpmsEccPoint::MAX_SIZE];
            let pt_len = eph_pt.marshal(&mut pt_buf);
            (seed, pt_buf[..pt_len].to_vec())
        }
        PublicParmsAndId::Mlkem(parms, pk) => {
            let parent_key = MlkemPublicKey::<CryptoBackend>::load(parms.parameter_set, pk)
                .unwrap()
                .unwrap();
            let mut ct_buf: MlkemCiphertextBuffer = [0u8; TpmiMlkemParms::MAX_CT_BYTES];
            let mut ss_buf: MlkemSharedSecretBuffer = [0u8; TpmiMlkemParms::SHARED_SECRET_BYTES];
            let (ct, ss) = parent_key
                .encapsulate(rng, &mut ct_buf, &mut ss_buf)
                .unwrap();
            kdfa::<CryptoBackend>(
                parent_name_alg,
                ss.as_slice(),
                c"DUPLICATE",
                (ct.as_slice(), pk.as_slice()),
                &mut seed,
            )
            .unwrap();
            (seed, ct.as_slice().to_vec())
        }
        _ => panic!("unsupported parent type in test helper"),
    }
}

/// Builds a Part 1 §20.3.2 duplication blob (`duplicate`, `in_sym_seed`) for
/// `public` + `sensitive` with optional inner and/or outer wrappers.
fn build_duplication_package(
    parent_pub: &TpmtPublic<'_>,
    public: &TpmtPublic<'_>,
    sensitive: &TpmtSensitive<'_>,
    inner: Option<(TpmtSymDefObject, &[u8])>,
    use_outer: bool,
    rng: &mut <CryptoBackend as Random>::Rng,
) -> (Vec<u8>, Vec<u8>) {
    let obj_name_alg = public.name_alg.unwrap();
    let obj_name = compute_name(public);

    let mut sens_buf = [0u8; TpmtSensitive::MAX_SIZE];
    let sens_len = sensitive.marshal(&mut sens_buf);
    let mut payload = Vec::with_capacity(2 + sens_len + 128);
    payload.extend_from_slice(&(sens_len as u16).to_be_bytes());
    payload.extend_from_slice(&sens_buf[..sens_len]);

    // Optional inner wrapper: prepend `TPM2B_DIGEST(H(2b_sens || name))` and CFB-encrypt (zero IV).
    if let Some((sym_def, key_bytes)) = inner {
        let mut d_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let inner_digest = hash::<CryptoBackend>(obj_name_alg, &[&payload, &obj_name], &mut d_buf)
            .unwrap()
            .digest()
            .to_vec();
        let mut wrapped = Vec::with_capacity(2 + inner_digest.len() + payload.len());
        wrapped.extend_from_slice(&(inner_digest.len() as u16).to_be_bytes());
        wrapped.extend_from_slice(&inner_digest);
        wrapped.extend_from_slice(&payload);

        let sym_key = SymmetricKey::new(sym_def.alg, key_bytes).unwrap();
        let mut iv = Block::default();
        sym_key
            .crypt::<CryptoBackend>(Direction::Encrypt, CipherInput::Cfb(&mut iv, &mut wrapped))
            .unwrap();
        payload = wrapped;
    }

    // Optional outer wrapper: encapsulate seed, CFB-encrypt (zero IV), prepend outer HMAC.
    let mut in_sym_seed = Vec::new();
    if use_outer {
        let parent_name_alg = parent_pub.name_alg.unwrap();
        let parent_sym = match parent_pub.parms_and_id {
            PublicParmsAndId::Ecc(p, _) => p.symmetric.unwrap(),
            PublicParmsAndId::Mlkem(p, _) => p.symmetric.unwrap(),
            _ => panic!("expected asymmetric parent"),
        };
        let (seed, enc_seed) = encapsulate_duplicate_seed(parent_pub, rng);
        in_sym_seed = enc_seed;

        let mut sym_key_bytes = vec![0u8; parent_sym.alg.key_bytes()];
        kdfa::<CryptoBackend>(
            parent_name_alg,
            &seed,
            c"STORAGE",
            (&obj_name, &[]),
            &mut sym_key_bytes,
        )
        .unwrap();
        let sym_key = SymmetricKey::new(parent_sym.alg, &sym_key_bytes).unwrap();
        let mut iv = Block::default();
        sym_key
            .crypt::<CryptoBackend>(Direction::Encrypt, CipherInput::Cfb(&mut iv, &mut payload))
            .unwrap();

        let mut hmac_key = vec![0u8; parent_name_alg.digest_size()];
        kdfa::<CryptoBackend>(
            parent_name_alg,
            &seed,
            c"INTEGRITY",
            (&[], &[]),
            &mut hmac_key,
        )
        .unwrap();
        let mut mac_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let mac = hmac::<CryptoBackend>(
            parent_name_alg,
            &hmac_key,
            &[&payload, &obj_name],
            &mut mac_buf,
        )
        .unwrap()
        .digest()
        .to_vec();
        let mut outer = Vec::with_capacity(2 + mac.len() + payload.len());
        outer.extend_from_slice(&(mac.len() as u16).to_be_bytes());
        outer.extend_from_slice(&mac);
        outer.extend_from_slice(&payload);
        payload = outer;
    }

    (payload, in_sym_seed)
}

fn create_primary_storage(
    engine: &mut Engine<'_, ImportPlatform>,
    template: TpmtPublic<'_>,
) -> (Handle, Vec<u8>) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_command_with_sessions(
        &CreatePrimary {
            primary_handle: Handle::RH_OWNER,
            in_sensitive: Tpm2b(TpmsSensitiveCreate {
                user_auth: Tpm2bAuth::new(b"parentpw").unwrap(),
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
    .unwrap();
    let mut pub_buf = [0u8; TpmtPublic::MAX_SIZE];
    let pub_len = out.out_public.0.marshal(&mut pub_buf);
    (out.object_handle, pub_buf[..pub_len].to_vec())
}

#[test]
fn import_all_wrapper_combos_across_ecc_and_mlkem_parents_and_use_keys() {
    let mut platform = ImportPlatform;
    let mut state = new_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine);
    let mut rng = <CryptoBackend as Random>::Rng::default();

    let storage_attrs = TpmaObject::FIXED_TPM
        | TpmaObject::FIXED_PARENT
        | TpmaObject::SENSITIVE_DATA_ORIGIN
        | TpmaObject::USER_WITH_AUTH
        | TpmaObject::RESTRICTED
        | TpmaObject::DECRYPT;

    // Create both an ECC P-256 SRK and an ML-KEM-768 SRK.
    let (h_ecc_srk, ecc_srk_pub_bytes) = create_primary_storage(
        &mut engine,
        TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: storage_attrs,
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
        },
    );
    let (h_mlkem_srk, mlkem_srk_pub_bytes) = create_primary_storage(
        &mut engine,
        TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: storage_attrs,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::Mlkem(
                TpmsMlkemParms {
                    symmetric: Some(aes128_cfb()),
                    parameter_set: TpmiMlkemParms::Mlkem768,
                },
                Tpm2bPublicKeyMlkem::default(),
            ),
        },
    );

    // Persist the ML-KEM SRK so we also exercise importing under a persistent (`0x81`) parent!
    let p_mlkem = Handle(0x8100_0010);
    {
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        run_command_with_sessions(
            &EvictControl {
                auth: Handle::RH_OWNER,
                object_handle: obj_handle(h_mlkem_srk),
                persistent_handle: p_mlkem,
            },
            PasswordSession::new(b"").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        run_command(
            &FlushContext {
                flush_handle: h_mlkem_srk,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();
    }

    // Generate an external ECDSA P-256 signing key to import across all 4 wrapper combos.
    let sign_priv = EccPrivateKey::<CryptoBackend>::generate(
        &mut rng,
        TpmEccCurve::NistP256,
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
    )
    .unwrap();
    let mut sx: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let mut sy: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let sign_pt = sign_priv.point(&mut sx, &mut sy).unwrap();
    let mut sd: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let sign_scalar = sign_priv.scalar(&mut sd).unwrap();

    let inner_key = [0x42u8; 16];
    for (parent_h, parent_pub_bytes) in [
        (h_ecc_srk, ecc_srk_pub_bytes.as_slice()),
        (p_mlkem, mlkem_srk_pub_bytes.as_slice()),
    ] {
        let parent_pub = TpmtPublic::unmarshal(&mut &parent_pub_bytes[..]).unwrap();
        for (use_inner, use_outer) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut attrs = TpmaObject::USER_WITH_AUTH | TpmaObject::SIGN_ENCRYPT;
            if use_inner && use_outer {
                attrs |= TpmaObject::ENCRYPTED_DUPLICATION;
            }
            let obj_pub = TpmtPublic {
                name_alg: Some(TpmiAlgHash::Sha256),
                object_attributes: attrs,
                auth_policy: Tpm2bDigest::default(),
                parms_and_id: PublicParmsAndId::Ecc(
                    TpmsEccParms {
                        symmetric: None,
                        scheme: Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
                        curve_id: TpmEccCurve::NistP256,
                        kdf: None,
                    },
                    sign_pt,
                ),
            };
            let obj_sens = TpmtSensitive {
                auth_value: Tpm2bAuth::new(b"imp-pw").unwrap(),
                seed_value: Tpm2bDigest::default(),
                sensitive: TpmuSensitiveComposite::Ecc(sign_scalar),
            };

            let inner = use_inner.then_some((aes128_cfb(), inner_key.as_slice()));
            let (dup_blob, sym_seed) = build_duplication_package(
                &parent_pub,
                &obj_pub,
                &obj_sens,
                inner,
                use_outer,
                &mut rng,
            );

            let mut rsp = [0u8; MAX_RESPONSE_SIZE];
            let imported = run_large_with_sessions(
                &Import {
                    parent_handle: obj_handle(parent_h),
                    encryption_key: Tpm2bData::new(if use_inner { &inner_key } else { &[] })
                        .unwrap(),
                    object_public: Tpm2b(obj_pub),
                    duplicate: Tpm2bPrivate::new(&dup_blob).unwrap(),
                    in_sym_seed: Tpm2bEncryptedSecret::new(&sym_seed).unwrap(),
                    symmetric_alg: use_inner.then_some(aes128_cfb()),
                },
                PasswordSession::new(b"parentpw").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap();
            let out_priv = imported.out_private.as_slice().to_vec();

            // Load imported object, ReadPublic, SignDigest, and VerifyDigestSignature!
            let mut rsp_load = [0u8; MAX_RESPONSE_SIZE];
            let loaded = run_large_with_sessions(
                &Load {
                    parent_handle: obj_handle(parent_h),
                    in_private: Tpm2bPrivate::new(&out_priv).unwrap(),
                    in_public: Tpm2b(obj_pub),
                },
                PasswordSession::new(b"parentpw").unwrap(),
                &mut engine,
                &mut rsp_load,
            )
            .unwrap();
            let h_imp = loaded.object_handle;

            let mut rsp_rp = [0u8; MAX_RESPONSE_SIZE];
            let rp = run_command(
                &ReadPublic {
                    object_handle: obj_handle(h_imp),
                },
                &mut engine,
                &mut rsp_rp,
            )
            .unwrap();
            let mut nbuf = [0u8; Name::MAX_BYTES];
            assert_eq!(rp.name.to_bytes(&mut nbuf), compute_name(&obj_pub));

            let digest = [0xABu8; 32];
            let mut rsp_sig = [0u8; MAX_RESPONSE_SIZE];
            let sig_out = run_command_with_sessions(
                &SignDigest {
                    key_handle: obj_handle(h_imp),
                    context: Tpm2bSignatureCtx::default(),
                    digest: Tpm2bDigest::new(&digest).unwrap(),
                    validation: TpmtTkHashcheck::Hashcheck(Handle::RH_NULL, Tpm2bDigest::default()),
                },
                PasswordSession::new(b"imp-pw").unwrap(),
                &mut engine,
                &mut rsp_sig,
            )
            .unwrap();
            let mut sbuf = [0u8; tpm2::TpmtSignature::MAX_SIZE];
            let slen = sig_out.signature.marshal(&mut sbuf);
            let sig = tpm2::TpmtSignature::unmarshal(&mut &sbuf[..slen]).unwrap();

            let mut rsp_ver = [0u8; MAX_RESPONSE_SIZE];
            let ver = run_large(
                &VerifyDigestSignature {
                    key_handle: obj_handle(h_imp),
                    context: Tpm2bSignatureCtx::default(),
                    digest: Tpm2bDigest::new(&digest).unwrap(),
                    signature: sig,
                },
                &mut engine,
                &mut rsp_ver,
            )
            .unwrap();
            assert!(matches!(
                ver.validation,
                TpmtTkVerified::DigestVerified(Handle::RH_OWNER, TpmiAlgHash::Sha256, _)
            ));

            let mut rsp_f = [0u8; MAX_RESPONSE_SIZE];
            run_command(
                &FlushContext {
                    flush_handle: h_imp,
                },
                &mut engine,
                &mut rsp_f,
            )
            .unwrap();
        }
    }

    // Also import an HMAC key, a Sealed Data object, and an ML-KEM-512 decrypt key
    // and exercise `HMAC`, `Unseal`, and `Encapsulate`+`Decapsulate` on them!
    let ecc_parent_pub = TpmtPublic::unmarshal(&mut &ecc_srk_pub_bytes[..]).unwrap();
    let seed = [0x11u8; 32];

    // (a) Sealed Data object
    {
        let secret = b"imported-sealed-payload";
        let mut hbuf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let unique = hash::<CryptoBackend>(TpmiAlgHash::Sha256, &[&seed, secret], &mut hbuf)
            .unwrap()
            .digest()
            .to_vec();
        let pub_area = TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: TpmaObject::USER_WITH_AUTH,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::KeyedHash(None, Tpm2bDigest::new(&unique).unwrap()),
        };
        let sens = TpmtSensitive {
            auth_value: Tpm2bAuth::new(b"spw").unwrap(),
            seed_value: Tpm2bDigest::new(&seed).unwrap(),
            sensitive: TpmuSensitiveComposite::KeyedHash(Tpm2bSensitiveData::new(secret).unwrap()),
        };
        let (dup, sym_seed) =
            build_duplication_package(&ecc_parent_pub, &pub_area, &sens, None, true, &mut rng);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let imp = run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_ecc_srk),
                encryption_key: Tpm2bData::default(),
                object_public: Tpm2b(pub_area),
                duplicate: Tpm2bPrivate::new(&dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::new(&sym_seed).unwrap(),
                symmetric_alg: None,
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let out_priv = imp.out_private.as_slice().to_vec();
        let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
        let h_seal = run_large_with_sessions(
            &Load {
                parent_handle: obj_handle(h_ecc_srk),
                in_private: Tpm2bPrivate::new(&out_priv).unwrap(),
                in_public: Tpm2b(pub_area),
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp2,
        )
        .unwrap()
        .object_handle;
        let mut rsp3 = [0u8; MAX_RESPONSE_SIZE];
        let unsealed = run_command_with_sessions(
            &Unseal {
                item_handle: obj_handle(h_seal),
            },
            PasswordSession::new(b"spw").unwrap(),
            &mut engine,
            &mut rsp3,
        )
        .unwrap();
        assert_eq!(unsealed.out_data.as_slice(), secret);
        run_command(
            &FlushContext {
                flush_handle: h_seal,
            },
            &mut engine,
            &mut rsp3,
        )
        .unwrap();
    }

    // (b) HMAC key
    {
        let key_bytes = b"imported-hmac-secret-key";
        let mut hbuf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let unique = hash::<CryptoBackend>(TpmiAlgHash::Sha256, &[&seed, key_bytes], &mut hbuf)
            .unwrap()
            .digest()
            .to_vec();
        let pub_area = TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: TpmaObject::USER_WITH_AUTH | TpmaObject::SIGN_ENCRYPT,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::KeyedHash(
                Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
                Tpm2bDigest::new(&unique).unwrap(),
            ),
        };
        let sens = TpmtSensitive {
            auth_value: Tpm2bAuth::new(b"hpw").unwrap(),
            seed_value: Tpm2bDigest::new(&seed).unwrap(),
            sensitive: TpmuSensitiveComposite::KeyedHash(
                Tpm2bSensitiveData::new(key_bytes).unwrap(),
            ),
        };
        let (dup, sym_seed) = build_duplication_package(
            &ecc_parent_pub,
            &pub_area,
            &sens,
            Some((aes128_cfb(), &inner_key)),
            false,
            &mut rng,
        );
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let imp = run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_ecc_srk),
                encryption_key: Tpm2bData::new(&inner_key).unwrap(),
                object_public: Tpm2b(pub_area),
                duplicate: Tpm2bPrivate::new(&dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::new(&sym_seed).unwrap(),
                symmetric_alg: Some(aes128_cfb()),
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let out_priv = imp.out_private.as_slice().to_vec();
        let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
        let h_hmac = run_large_with_sessions(
            &Load {
                parent_handle: obj_handle(h_ecc_srk),
                in_private: Tpm2bPrivate::new(&out_priv).unwrap(),
                in_public: Tpm2b(pub_area),
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp2,
        )
        .unwrap()
        .object_handle;
        let mut rsp3 = [0u8; MAX_RESPONSE_SIZE];
        let mac = run_command_with_sessions(
            &HMAC {
                handle: obj_handle(h_hmac),
                buffer: Tpm2bMaxBuffer::new(b"hello-import").unwrap(),
                hash_alg: None,
            },
            PasswordSession::new(b"hpw").unwrap(),
            &mut engine,
            &mut rsp3,
        )
        .unwrap();
        let mut exp_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let exp = hmac::<CryptoBackend>(
            TpmiAlgHash::Sha256,
            key_bytes,
            &[b"hello-import"],
            &mut exp_buf,
        )
        .unwrap();
        assert_eq!(mac.out_hmac.as_slice(), exp.digest());
        run_command(
            &FlushContext {
                flush_handle: h_hmac,
            },
            &mut engine,
            &mut rsp3,
        )
        .unwrap();
    }

    // (c) ML-KEM-768 decrypt key
    {
        let kem_priv =
            MlkemPrivateKey::<CryptoBackend>::generate(&mut rng, TpmiMlkemParms::Mlkem768).unwrap();
        let mut pk_buf = [0u8; TpmiMlkemParms::MAX_PUB_KEY_BYTES];
        let pk = kem_priv.public(&mut pk_buf).unwrap();
        let mut seed_buf = [0u8; 64];
        let kem_seed = kem_priv.seed(&mut seed_buf).unwrap();
        let pub_area = TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: TpmaObject::USER_WITH_AUTH | TpmaObject::DECRYPT,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::Mlkem(
                TpmsMlkemParms {
                    symmetric: None,
                    parameter_set: TpmiMlkemParms::Mlkem768,
                },
                pk,
            ),
        };
        let sens = TpmtSensitive {
            auth_value: Tpm2bAuth::new(b"kpw").unwrap(),
            seed_value: Tpm2bDigest::default(),
            sensitive: TpmuSensitiveComposite::Mlkem(kem_seed),
        };
        let (dup, sym_seed) =
            build_duplication_package(&ecc_parent_pub, &pub_area, &sens, None, true, &mut rng);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let imp = run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_ecc_srk),
                encryption_key: Tpm2bData::default(),
                object_public: Tpm2b(pub_area),
                duplicate: Tpm2bPrivate::new(&dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::new(&sym_seed).unwrap(),
                symmetric_alg: None,
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let out_priv = imp.out_private.as_slice().to_vec();
        let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
        let h_kem = run_large_with_sessions(
            &Load {
                parent_handle: obj_handle(h_ecc_srk),
                in_private: Tpm2bPrivate::new(&out_priv).unwrap(),
                in_public: Tpm2b(pub_area),
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp2,
        )
        .unwrap()
        .object_handle;
        let mut rsp3 = [0u8; MAX_RESPONSE_SIZE];
        let enc = run_command(
            &Encapsulate {
                key_handle: obj_handle(h_kem),
            },
            &mut engine,
            &mut rsp3,
        )
        .unwrap();
        let ct = enc.ciphertext.as_slice().to_vec();
        let ss = enc.shared_secret.as_slice().to_vec();
        let mut rsp4 = [0u8; MAX_RESPONSE_SIZE];
        let dec = run_command_with_sessions(
            &Decapsulate {
                key_handle: obj_handle(h_kem),
                ciphertext: Tpm2bKemCiphertext::new(&ct).unwrap(),
            },
            PasswordSession::new(b"kpw").unwrap(),
            &mut engine,
            &mut rsp4,
        )
        .unwrap();
        assert_eq!(dec.shared_secret.as_slice(), ss.as_slice());
        run_command(
            &FlushContext {
                flush_handle: h_kem,
            },
            &mut engine,
            &mut rsp4,
        )
        .unwrap();
    }
}

#[test]
fn import_negative_error_matrix() {
    let mut platform = ImportPlatform;
    let mut state = new_state();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine);
    let mut rng = <CryptoBackend as Random>::Rng::default();

    let storage_attrs = TpmaObject::FIXED_TPM
        | TpmaObject::FIXED_PARENT
        | TpmaObject::SENSITIVE_DATA_ORIGIN
        | TpmaObject::USER_WITH_AUTH
        | TpmaObject::RESTRICTED
        | TpmaObject::DECRYPT;

    let (h_srk, srk_pub_bytes) = create_primary_storage(
        &mut engine,
        TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: storage_attrs,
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
        },
    );
    let srk_pub = TpmtPublic::unmarshal(&mut &srk_pub_bytes[..]).unwrap();

    // Also create a Symmetric storage parent and a non-parent signing key.
    let (h_sym_parent, _) = create_primary_storage(
        &mut engine,
        TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: storage_attrs,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::Sym(aes128_cfb(), Tpm2bDigest::default()),
        },
    );
    let (h_non_parent, _) = create_primary_storage(
        &mut engine,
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
    );

    let key_priv = EccPrivateKey::<CryptoBackend>::generate(
        &mut rng,
        TpmEccCurve::NistP256,
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
    )
    .unwrap();
    let mut kx: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let mut ky: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let pt = key_priv.point(&mut kx, &mut ky).unwrap();
    let mut kd: EccCoordBuffer = [0u8; tpm2::crypto::MAX_ECC_COORD_BYTES];
    let scalar = key_priv.scalar(&mut kd).unwrap();

    let base_pub = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::USER_WITH_AUTH | TpmaObject::SIGN_ENCRYPT,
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
    let base_sens = TpmtSensitive {
        auth_value: Tpm2bAuth::default(),
        seed_value: Tpm2bDigest::default(),
        sensitive: TpmuSensitiveComposite::Ecc(scalar),
    };
    let inner_key = [0x99u8; 16];
    let (valid_dup, valid_seed) = build_duplication_package(
        &srk_pub,
        &base_pub,
        &base_sens,
        Some((aes128_cfb(), &inner_key)),
        true,
        &mut rng,
    );

    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    // 1. `fixedTPM` or `fixedParent` SET -> `ATTRIBUTES + P2`.
    for bad_flag in [TpmaObject::FIXED_TPM, TpmaObject::FIXED_PARENT] {
        let mut p = base_pub;
        p.object_attributes |= bad_flag;
        assert_eq!(
            run_large_with_sessions(
                &Import {
                    parent_handle: obj_handle(h_srk),
                    encryption_key: Tpm2bData::default(),
                    object_public: Tpm2b(p),
                    duplicate: Tpm2bPrivate::new(&valid_dup).unwrap(),
                    in_sym_seed: Tpm2bEncryptedSecret::new(&valid_seed).unwrap(),
                    symmetric_alg: None,
                },
                PasswordSession::new(b"parentpw").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::parameter(2)))
        );
    }

    // 2. Non-storage parent -> `TYPE + H1`.
    assert_eq!(
        run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_non_parent),
                encryption_key: Tpm2bData::default(),
                object_public: Tpm2b(base_pub),
                duplicate: Tpm2bPrivate::new(&valid_dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::default(),
                symmetric_alg: None,
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::TYPE.with(Position::handle(1)))
    );

    // 3. Symmetric storage parent with non-empty `inSymSeed` -> `TYPE + H1`.
    assert_eq!(
        run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_sym_parent),
                encryption_key: Tpm2bData::new(&inner_key).unwrap(),
                object_public: Tpm2b(base_pub),
                duplicate: Tpm2bPrivate::new(&valid_dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::new(&valid_seed).unwrap(),
                symmetric_alg: Some(aes128_cfb()),
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::TYPE.with(Position::handle(1)))
    );

    // 4. `encryptedDuplication` SET with missing inner wrapper (`ATTRIBUTES + P1`)
    //    or missing outer wrapper (`ATTRIBUTES + P4`).
    let mut enc_dup_pub = base_pub;
    enc_dup_pub.object_attributes |= TpmaObject::ENCRYPTED_DUPLICATION;
    assert_eq!(
        run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_srk),
                encryption_key: Tpm2bData::default(),
                object_public: Tpm2b(enc_dup_pub),
                duplicate: Tpm2bPrivate::new(&valid_dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::new(&valid_seed).unwrap(),
                symmetric_alg: None,
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::parameter(1)))
    );
    assert_eq!(
        run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_srk),
                encryption_key: Tpm2bData::new(&inner_key).unwrap(),
                object_public: Tpm2b(enc_dup_pub),
                duplicate: Tpm2bPrivate::new(&valid_dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::default(),
                symmetric_alg: Some(aes128_cfb()),
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::parameter(4)))
    );

    // 5. Wrong `encryptionKey` length (`SIZE + P1`) and non-empty key with NULL alg (`SIZE + P1`).
    assert_eq!(
        run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_srk),
                encryption_key: Tpm2bData::new(&[1u8; 8]).unwrap(),
                object_public: Tpm2b(base_pub),
                duplicate: Tpm2bPrivate::new(&valid_dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::new(&valid_seed).unwrap(),
                symmetric_alg: Some(aes128_cfb()),
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(1)))
    );
    assert_eq!(
        run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_srk),
                encryption_key: Tpm2bData::new(&[1u8; 16]).unwrap(),
                object_public: Tpm2b(base_pub),
                duplicate: Tpm2bPrivate::new(&valid_dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::new(&valid_seed).unwrap(),
                symmetric_alg: None,
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(1)))
    );

    // 6. `symmetricAlg` mode validation (Part 2 Table 152):
    //    `Cmac` is rejected at parameter validation with `MODE + P5` (even
    //    before command actions such as non-storage parent `TYPE + H1`), while
    //    `None` and non-CFB cipher modes (e.g. `Ctr`) are accepted and unwrap
    //    using CFB!
    assert_eq!(
        run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_non_parent),
                encryption_key: Tpm2bData::new(&inner_key).unwrap(),
                object_public: Tpm2b(base_pub),
                duplicate: Tpm2bPrivate::new(&valid_dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::new(&valid_seed).unwrap(),
                symmetric_alg: Some(TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cmac),
                }),
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::MODE.with(Position::parameter(5)))
    );
    for allowed_mode in [None, Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Ctr))] {
        let imported = run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_srk),
                encryption_key: Tpm2bData::new(&inner_key).unwrap(),
                object_public: Tpm2b(base_pub),
                duplicate: Tpm2bPrivate::new(&valid_dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::new(&valid_seed).unwrap(),
                symmetric_alg: Some(TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: allowed_mode,
                }),
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert!(!imported.out_private.as_slice().is_empty());
    }

    // 7. Tampered outer integrity -> `INTEGRITY + P3`.
    let mut bad_outer = valid_dup.clone();
    bad_outer[4] ^= 0xFF;
    assert_eq!(
        run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_srk),
                encryption_key: Tpm2bData::new(&inner_key).unwrap(),
                object_public: Tpm2b(base_pub),
                duplicate: Tpm2bPrivate::new(&bad_outer).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::new(&valid_seed).unwrap(),
                symmetric_alg: Some(aes128_cfb()),
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::INTEGRITY.with(Position::parameter(3)))
    );

    // 8. Wrong inner key -> `INTEGRITY + P3`.
    let mut wrong_inner = inner_key;
    wrong_inner[0] ^= 0x01;
    assert_eq!(
        run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_srk),
                encryption_key: Tpm2bData::new(&wrong_inner).unwrap(),
                object_public: Tpm2b(base_pub),
                duplicate: Tpm2bPrivate::new(&valid_dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::new(&valid_seed).unwrap(),
                symmetric_alg: Some(aes128_cfb()),
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::INTEGRITY.with(Position::parameter(3)))
    );

    // 9. Bad `inSymSeed`: truncated ECC point -> `INSUFFICIENT + P4`;
    //    well-formed empty/off-curve ECC point -> `ECC_POINT + P4`.
    assert_eq!(
        run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_srk),
                encryption_key: Tpm2bData::new(&inner_key).unwrap(),
                object_public: Tpm2b(base_pub),
                duplicate: Tpm2bPrivate::new(&valid_dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::new(&[0u8; 3]).unwrap(),
                symmetric_alg: Some(aes128_cfb()),
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::INSUFFICIENT.with(Position::parameter(4)))
    );
    assert_eq!(
        run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_srk),
                encryption_key: Tpm2bData::new(&inner_key).unwrap(),
                object_public: Tpm2b(base_pub),
                duplicate: Tpm2bPrivate::new(&valid_dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::new(&[0u8; 4]).unwrap(),
                symmetric_alg: Some(aes128_cfb()),
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::ECC_POINT.with(Position::parameter(4)))
    );

    // 10. Mismatched public/sensitive binding under `fixedTPM` parent -> `BINDING`.
    let mut bad_scalar_bytes = scalar.as_slice().to_vec();
    bad_scalar_bytes[31] ^= 0x01;
    let bad_sens = TpmtSensitive {
        auth_value: Tpm2bAuth::default(),
        seed_value: Tpm2bDigest::default(),
        sensitive: TpmuSensitiveComposite::Ecc(Tpm2bEccParameter::new(&bad_scalar_bytes).unwrap()),
    };
    let (bad_bind_dup, bad_bind_seed) =
        build_duplication_package(&srk_pub, &base_pub, &bad_sens, None, true, &mut rng);
    assert_eq!(
        run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_srk),
                encryption_key: Tpm2bData::default(),
                object_public: Tpm2b(base_pub),
                duplicate: Tpm2bPrivate::new(&bad_bind_dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::new(&bad_bind_seed).unwrap(),
                symmetric_alg: None,
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::BINDING.to_rc())
    );

    // 11. Duplicate with mismatched `TpmtSensitive` type (`Sym` vs `Ecc` public) -> `TYPE + P3`.
    let wrong_type_sens = TpmtSensitive {
        auth_value: Tpm2bAuth::default(),
        seed_value: Tpm2bDigest::default(),
        sensitive: TpmuSensitiveComposite::Sym(Tpm2bSymKey::new(&[0xAA; 16]).unwrap()),
    };
    let (wt_dup, wt_seed) =
        build_duplication_package(&srk_pub, &base_pub, &wrong_type_sens, None, true, &mut rng);
    assert_eq!(
        run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_srk),
                encryption_key: Tpm2bData::default(),
                object_public: Tpm2b(base_pub),
                duplicate: Tpm2bPrivate::new(&wt_dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::new(&wt_seed).unwrap(),
                symmetric_alg: None,
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::TYPE.with(Position::parameter(3)))
    );

    // 12. Trailing-zero-padded `sensitive.authValue` > `nameAlg` digest size
    //     (e.g., 40 bytes total with 6 non-zero bytes) MUST succeed under a
    //     `fixedTPM` parent after trailing-zero stripping, and load/sign with
    //     the stripped password!
    let mut padded_auth = [0u8; 40];
    padded_auth[..6].copy_from_slice(b"imp-pw");
    let padded_sens = TpmtSensitive {
        auth_value: Tpm2bAuth::new(&padded_auth).unwrap(),
        seed_value: Tpm2bDigest::default(),
        sensitive: TpmuSensitiveComposite::Ecc(scalar),
    };
    let (pad_dup, pad_seed) =
        build_duplication_package(&srk_pub, &base_pub, &padded_sens, None, true, &mut rng);
    let pad_imported = run_large_with_sessions(
        &Import {
            parent_handle: obj_handle(h_srk),
            encryption_key: Tpm2bData::default(),
            object_public: Tpm2b(base_pub),
            duplicate: Tpm2bPrivate::new(&pad_dup).unwrap(),
            in_sym_seed: Tpm2bEncryptedSecret::new(&pad_seed).unwrap(),
            symmetric_alg: None,
        },
        PasswordSession::new(b"parentpw").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let pad_priv = pad_imported.out_private.as_slice().to_vec();
    let mut rsp_load = [0u8; MAX_RESPONSE_SIZE];
    let h_pad = run_large_with_sessions(
        &Load {
            parent_handle: obj_handle(h_srk),
            in_private: Tpm2bPrivate::new(&pad_priv).unwrap(),
            in_public: Tpm2b(base_pub),
        },
        PasswordSession::new(b"parentpw").unwrap(),
        &mut engine,
        &mut rsp_load,
    )
    .unwrap()
    .object_handle;
    let mut rsp_sig = [0u8; MAX_RESPONSE_SIZE];
    run_command_with_sessions(
        &SignDigest {
            key_handle: obj_handle(h_pad),
            context: Tpm2bSignatureCtx::default(),
            digest: Tpm2bDigest::new(&[0xCDu8; 32]).unwrap(),
            validation: TpmtTkHashcheck::Hashcheck(Handle::RH_NULL, Tpm2bDigest::default()),
        },
        PasswordSession::new(b"imp-pw").unwrap(),
        &mut engine,
        &mut rsp_sig,
    )
    .unwrap();
    run_command(
        &FlushContext {
            flush_handle: h_pad,
        },
        &mut engine,
        &mut rsp_sig,
    )
    .unwrap();

    // 13. Part 3 §5.8.2: unsupported algorithm/scheme in `objectPublic` (P2)
    //     is rejected at parameter validation BEFORE command actions (even
    //     when `parentHandle` is a non-storage key that would otherwise return
    //     `TYPE + H1`).
    let unsupported_scheme_pub = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::USER_WITH_AUTH | TpmaObject::SIGN_ENCRYPT,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Ecc(
            TpmsEccParms {
                symmetric: None,
                scheme: Some(TpmtEccScheme::Ecmqv(TpmiAlgHash::Sha256)),
                curve_id: TpmEccCurve::NistP256,
                kdf: None,
            },
            pt,
        ),
    };
    assert_eq!(
        run_large_with_sessions(
            &Import {
                parent_handle: obj_handle(h_non_parent),
                encryption_key: Tpm2bData::default(),
                object_public: Tpm2b(unsupported_scheme_pub),
                duplicate: Tpm2bPrivate::new(&valid_dup).unwrap(),
                in_sym_seed: Tpm2bEncryptedSecret::default(),
                symmetric_alg: None,
            },
            PasswordSession::new(b"parentpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::SCHEME.with(Position::parameter(2)))
    );
}
