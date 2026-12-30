mod common;

use tpm2::commands::responses::VerifyDigestSignature as VerifyDigestSignatureRsp;
use tpm2::commands::{Shutdown, SignDigest, Startup, VerifyDigestSignature};
use tpm2::crypto::backend::{
    Cmac, Ecc, EccCurve, Hash, Hmac, Mldsa, MldsaKey, Mlkem, PrivateKey, Random, Rsa, RsaKey,
    Symmetric,
};
use tpm2::crypto::{
    Crypto, CryptoError, EccCoordBuffer, EccPrivateKey, EccPublicKey, MldsaPrivateKey,
    MldsaPubKeyBuffer, MldsaPublicKey, MlkemPrivateKey, MlkemPubKeyBuffer, MlkemPublicKey, Rng,
    RsaModulusBuffer, RsaPrivateKey, RsaPublicKey, hash, hmac,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Alg, CommandHeader, Handle, Locality, Marshal, Name, NameBuf, ObjectHandle, ResponseHeader,
    Tpm2bDigest, Tpm2bEccParameter, Tpm2bPublicKeyRsa, Tpm2bSignatureCtx, Tpm2bSignatureEddsa,
    Tpm2bSignatureMldsa, TpmCc, TpmEccCurve, TpmSt, TpmSu, TpmaObject, TpmiAlgHash, TpmiMldsaParms,
    TpmiMlkemParms, TpmiRsaKeyBits, TpmiStCommandTag, TpmsEccParms, TpmsHashMldsaParms,
    TpmsMldsaParms, TpmsMlkemParms, TpmsRsaParms, TpmsSignatureEcc, TpmsSignatureHashMldsa,
    TpmsSignatureRsa, TpmtEccScheme, TpmtHa, TpmtHaBuf, TpmtRsaScheme, TpmtSignature,
    TpmtTkHashcheck, TpmtTkVerified, Unmarshal, UnmarshalResponse,
};
use tpm2_boringssl::BoringSsl as CryptoBackend;
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::{AuthBuf, KeyedHashSecret, LoadedObject, ObjectKey};
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{PROOF_SIZE, Session, State};
use tpm2_engine::{Engine, MAX_COMMAND_SIZE, MAX_RESPONSE_SIZE, ResponseBufferTooSmall};

type TestClientError = ClientError<ResponseBufferTooSmall>;

#[derive(Default)]
struct CryptoPlatform;

impl Platform for CryptoPlatform {
    type Crypto = CryptoBackend;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 16>;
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

fn startup(engine: &mut Engine<'_, CryptoPlatform>, su: TpmSu) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Startup { startup_type: su }, engine, &mut rsp).unwrap();
}

fn shutdown(engine: &mut Engine<'_, CryptoPlatform>, su: TpmSu) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&Shutdown { shutdown_type: su }, engine, &mut rsp).unwrap();
}

fn obj_handle(handle: Handle) -> ObjectHandle<'static> {
    ObjectHandle {
        handle,
        digest: None,
    }
}

fn null_hashcheck() -> TpmtTkHashcheck<'static> {
    TpmtTkHashcheck::Hashcheck(Handle::RH_NULL, Tpm2bDigest::default())
}

fn compute_hashcheck_hmac(
    proof: &[u8; PROOF_SIZE],
    hash_alg: TpmiAlgHash,
    digest: &[u8],
) -> Vec<u8> {
    let tag_bytes = TpmSt::HASHCHECK.id().to_be_bytes();
    let alg_bytes = Alg::from(hash_alg).id().to_be_bytes();
    let mut out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let mac = hmac::<CryptoBackend>(
        CryptoPlatform::CONTEXT_INTEGRITY_HASH_ALG,
        proof,
        &[&tag_bytes, &alg_bytes, digest],
        &mut out,
    )
    .unwrap();
    mac.digest().to_vec()
}

fn compute_verified_hmac(
    proof: &[u8; PROOF_SIZE],
    hash_alg: TpmiAlgHash,
    digest: &[u8],
    name: &NameBuf,
) -> Vec<u8> {
    let tag_bytes = TpmSt::DIGEST_VERIFIED.id().to_be_bytes();
    let alg_bytes = Alg::from(hash_alg).id().to_be_bytes();
    let mut name_buf = [0u8; Name::MAX_BYTES];
    let name_bytes = name.as_name().to_bytes(&mut name_buf);
    let mut out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let mac = hmac::<CryptoBackend>(
        CryptoPlatform::CONTEXT_INTEGRITY_HASH_ALG,
        proof,
        &[&tag_bytes, digest, name_bytes, &alg_bytes],
        &mut out,
    )
    .unwrap();
    mac.digest().to_vec()
}

/// Owned representation of `TpmtSignature` so tests can keep signatures across
/// multiple `Engine` calls.
#[derive(Debug, PartialEq, Eq)]
enum OwnedSignature {
    Mldsa(Vec<u8>),
    HashMldsa {
        hash: TpmiAlgHash,
        signature: Vec<u8>,
    },
    Rsassa {
        hash: TpmiAlgHash,
        sig: Vec<u8>,
    },
    Rsapss {
        hash: TpmiAlgHash,
        sig: Vec<u8>,
    },
    Ecdsa {
        hash: TpmiAlgHash,
        r: Vec<u8>,
        s: Vec<u8>,
    },
    Sm2 {
        hash: TpmiAlgHash,
        r: Vec<u8>,
        s: Vec<u8>,
    },
    HashEddsa(Vec<u8>),
}

impl OwnedSignature {
    fn from_tpmt(sig: TpmtSignature<'_>) -> Self {
        match sig {
            TpmtSignature::Mldsa(b) => Self::Mldsa(b.as_slice().to_vec()),
            TpmtSignature::HashMldsa(h) => Self::HashMldsa {
                hash: h.hash,
                signature: h.signature.as_slice().to_vec(),
            },
            TpmtSignature::Rsassa(r) => Self::Rsassa {
                hash: r.hash,
                sig: r.sig.as_slice().to_vec(),
            },
            TpmtSignature::Rsapss(r) => Self::Rsapss {
                hash: r.hash,
                sig: r.sig.as_slice().to_vec(),
            },
            TpmtSignature::Ecdsa(e) => Self::Ecdsa {
                hash: e.hash,
                r: e.signature_r.as_slice().to_vec(),
                s: e.signature_s.as_slice().to_vec(),
            },
            TpmtSignature::Sm2(e) => Self::Sm2 {
                hash: e.hash,
                r: e.signature_r.as_slice().to_vec(),
                s: e.signature_s.as_slice().to_vec(),
            },
            TpmtSignature::HashEddsa(b) => Self::HashEddsa(b.as_slice().to_vec()),
            other => panic!("unexpected signature variant: {other:?}"),
        }
    }

    fn as_tpmt(&self) -> TpmtSignature<'_> {
        match self {
            Self::Mldsa(b) => TpmtSignature::Mldsa(Tpm2bSignatureMldsa::new(b).unwrap()),
            Self::HashMldsa { hash, signature } => {
                TpmtSignature::HashMldsa(TpmsSignatureHashMldsa {
                    hash: *hash,
                    signature: Tpm2bSignatureMldsa::new(signature).unwrap(),
                })
            }
            Self::Rsassa { hash, sig } => TpmtSignature::Rsassa(TpmsSignatureRsa {
                hash: *hash,
                sig: Tpm2bPublicKeyRsa::new(sig).unwrap(),
            }),
            Self::Rsapss { hash, sig } => TpmtSignature::Rsapss(TpmsSignatureRsa {
                hash: *hash,
                sig: Tpm2bPublicKeyRsa::new(sig).unwrap(),
            }),
            Self::Ecdsa { hash, r, s } => TpmtSignature::Ecdsa(TpmsSignatureEcc {
                hash: *hash,
                signature_r: Tpm2bEccParameter::new(r).unwrap(),
                signature_s: Tpm2bEccParameter::new(s).unwrap(),
            }),
            Self::Sm2 { hash, r, s } => TpmtSignature::Sm2(TpmsSignatureEcc {
                hash: *hash,
                signature_r: Tpm2bEccParameter::new(r).unwrap(),
                signature_s: Tpm2bEccParameter::new(s).unwrap(),
            }),
            Self::HashEddsa(b) => TpmtSignature::HashEddsa(Tpm2bSignatureEddsa::new(b).unwrap()),
        }
    }
}

/// Owned representation of `TpmtTkVerified`.
#[derive(Debug, PartialEq, Eq)]
enum OwnedVerifiedTicket {
    Verified {
        hierarchy: Handle,
        digest: Vec<u8>,
    },
    DigestVerified {
        hierarchy: Handle,
        hash_alg: TpmiAlgHash,
        digest: Vec<u8>,
    },
}

fn exec_sign_digest<P: Platform>(
    engine: &mut Engine<'_, P>,
    handle: Handle,
    auth: &[u8],
    context: &[u8],
    digest: &[u8],
    validation: TpmtTkHashcheck<'_>,
) -> Result<OwnedSignature, TestClientError> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let pw = PasswordSession::new(auth).unwrap();
    let out = run_command_with_sessions(
        &SignDigest {
            key_handle: obj_handle(handle),
            context: Tpm2bSignatureCtx::new(context).unwrap(),
            digest: Tpm2bDigest::new(digest).unwrap(),
            validation,
        },
        pw,
        engine,
        &mut rsp,
    )?;
    Ok(OwnedSignature::from_tpmt(out.signature))
}

/// Executes `TPM2_VerifyDigestSignature` directly over the engine wire interface
/// (supports full ML-DSA-87 signatures exceeding `tpm2-client`'s 4 KiB command buffer).
fn exec_verify_digest<P: Platform>(
    engine: &mut Engine<'_, P>,
    handle: Handle,
    context: &[u8],
    digest: &[u8],
    signature: TpmtSignature<'_>,
) -> Result<OwnedVerifiedTicket, TpmRc> {
    let cmd = VerifyDigestSignature {
        key_handle: obj_handle(handle),
        context: Tpm2bSignatureCtx::new(context).unwrap(),
        digest: Tpm2bDigest::new(digest).unwrap(),
        signature,
    };

    let mut wire = [0u8; MAX_COMMAND_SIZE];
    let mut offset = CommandHeader::MAX_SIZE;
    let mut h_buf = [0u8; Handle::MAX_SIZE];
    let h_len = handle.marshal(&mut h_buf);
    wire[offset..offset + h_len].copy_from_slice(&h_buf[..h_len]);
    offset += h_len;

    let mut p_buf = [0u8; VerifyDigestSignature::MAX_SIZE];
    let p_len = cmd.marshal(&mut p_buf);
    wire[offset..offset + p_len].copy_from_slice(&p_buf[..p_len]);
    offset += p_len;

    let mut hdr_buf = [0u8; CommandHeader::MAX_SIZE];
    CommandHeader {
        tag: TpmiStCommandTag::NoSessions,
        size: offset as u32,
        code: TpmCc::VerifyDigestSignature,
    }
    .marshal(&mut hdr_buf);
    wire[..CommandHeader::MAX_SIZE].copy_from_slice(&hdr_buf);

    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
    let raw = engine.execute_command(Locality::ZERO, &wire[..offset], &mut rsp_buf);
    let mut cursor: &[u8] = raw;
    let hdr = ResponseHeader::unmarshal(&mut cursor).unwrap();
    hdr.rc?;
    assert_eq!(hdr.tag, TpmiStCommandTag::NoSessions);
    let rsp = VerifyDigestSignatureRsp::unmarshal((), &mut cursor).unwrap();
    assert!(cursor.is_empty());

    match rsp.validation {
        TpmtTkVerified::Verified(hierarchy, digest) => Ok(OwnedVerifiedTicket::Verified {
            hierarchy,
            digest: digest.as_slice().to_vec(),
        }),
        TpmtTkVerified::DigestVerified(hierarchy, hash_alg, digest) => {
            Ok(OwnedVerifiedTicket::DigestVerified {
                hierarchy,
                hash_alg,
                digest: digest.as_slice().to_vec(),
            })
        }
        other => panic!("unexpected verified ticket variant: {other:?}"),
    }
}

fn make_mldsa(
    handle: Handle,
    hierarchy: Handle,
    attrs: TpmaObject,
    name_alg: TpmiAlgHash,
    auth: &[u8],
    parms: TpmsMldsaParms,
    include_private: bool,
) -> (LoadedObject<CryptoBackend>, MldsaPublicKey<CryptoBackend>) {
    let parameter_set = parms.parameter_set;
    let mut rng = <CryptoBackend as Random>::Rng::default();
    let priv_key = MldsaPrivateKey::<CryptoBackend>::generate(&mut rng, parameter_set).unwrap();
    let mut pk_buf: MldsaPubKeyBuffer = [0u8; TpmiMldsaParms::MAX_PUB_KEY_BYTES];
    let pk_2b = priv_key.public(&mut pk_buf).unwrap();
    let pub_key = MldsaPublicKey::<CryptoBackend>::load(parameter_set, pk_2b)
        .unwrap()
        .unwrap();
    let pub_key_copy = MldsaPublicKey::<CryptoBackend>::load(parameter_set, pk_2b)
        .unwrap()
        .unwrap();

    let private = if include_private {
        let mut seed_buf = [0u8; 32];
        let seed_2b = priv_key.seed(&mut seed_buf).unwrap();
        let pk_for_priv = MldsaPublicKey::<CryptoBackend>::load(parameter_set, pk_2b)
            .unwrap()
            .unwrap();
        Some(
            MldsaPrivateKey::<CryptoBackend>::load(pk_for_priv, seed_2b)
                .unwrap()
                .unwrap(),
        )
    } else {
        None
    };

    let name = match name_alg {
        TpmiAlgHash::Sha256 => NameBuf::Digest(TpmtHaBuf::Sha256([0x42; 32])),
        TpmiAlgHash::Sha384 => NameBuf::Digest(TpmtHaBuf::Sha384([0x43; 48])),
        TpmiAlgHash::Sha512 => NameBuf::Digest(TpmtHaBuf::Sha512([0x44; 64])),
        _ => NameBuf::Empty,
    };

    let obj = LoadedObject {
        handle,
        hierarchy,
        object_attributes: attrs,
        name_alg,
        name,
        qualified_name: NameBuf::Empty,
        auth_value: AuthBuf::from_slice(auth).unwrap(),
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key: ObjectKey::Mldsa {
            parms,
            public: pub_key,
            private,
        },
    };
    (obj, pub_key_copy)
}

fn make_ecdsa_p384(
    handle: Handle,
    hierarchy: Handle,
    attrs: TpmaObject,
    name_alg: TpmiAlgHash,
    auth: &[u8],
    scheme: Option<TpmtEccScheme>,
    include_private: bool,
) -> (
    LoadedObject<CryptoBackend>,
    EccPublicKey<CryptoBackend>,
    NameBuf,
) {
    let mut rng = <CryptoBackend as Random>::Rng::default();
    let priv_key =
        EccPrivateKey::<CryptoBackend>::generate(&mut rng, TpmEccCurve::NistP384, scheme).unwrap();
    let mut x_buf: EccCoordBuffer = [0u8; TpmEccCurve::MAX_ECC_KEY_BYTES];
    let mut y_buf: EccCoordBuffer = [0u8; TpmEccCurve::MAX_ECC_KEY_BYTES];
    let pt = priv_key.point(&mut x_buf, &mut y_buf).unwrap();
    let pub_key = EccPublicKey::<CryptoBackend>::load(TpmEccCurve::NistP384, scheme, pt)
        .unwrap()
        .unwrap();
    let pub_key_copy = EccPublicKey::<CryptoBackend>::load(TpmEccCurve::NistP384, scheme, pt)
        .unwrap()
        .unwrap();

    let private = if include_private {
        let mut d_buf: EccCoordBuffer = [0u8; TpmEccCurve::MAX_ECC_KEY_BYTES];
        let d = priv_key.scalar(&mut d_buf).unwrap();
        let pk_for_priv = EccPublicKey::<CryptoBackend>::load(TpmEccCurve::NistP384, scheme, pt)
            .unwrap()
            .unwrap();
        Some(
            EccPrivateKey::<CryptoBackend>::load(pk_for_priv, d)
                .unwrap()
                .unwrap(),
        )
    } else {
        None
    };

    let name = match name_alg {
        TpmiAlgHash::Sha256 => NameBuf::Digest(TpmtHaBuf::Sha256([0x77; 32])),
        TpmiAlgHash::Sha384 => NameBuf::Digest(TpmtHaBuf::Sha384([0x88; 48])),
        _ => NameBuf::Empty,
    };

    let obj = LoadedObject {
        handle,
        hierarchy,
        object_attributes: attrs,
        name_alg,
        name: name.clone(),
        qualified_name: NameBuf::Empty,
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
                curve_id: TpmEccCurve::NistP384,
                kdf: None,
            },
            public: pub_key,
            private,
        },
    };
    (obj, pub_key_copy, name)
}

#[test]
fn mldsa_sign_and_verify_digest_all_parameter_sets() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    state.nv.persistent.sh_proof = [0x11; PROOF_SIZE];
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    let mu = [0x5Au8; TpmiMldsaParms::MU_BYTES];

    for (idx, param_set) in [
        TpmiMldsaParms::Mldsa44,
        TpmiMldsaParms::Mldsa65,
        TpmiMldsaParms::Mldsa87,
    ]
    .into_iter()
    .enumerate()
    {
        let h = Handle(0x8000_0000 + idx as u32);
        let name_alg = match idx {
            0 => TpmiAlgHash::Sha256,
            1 => TpmiAlgHash::Sha384,
            _ => TpmiAlgHash::Sha512,
        };
        let (obj, pub_key) = make_mldsa(
            h,
            Handle::RH_OWNER,
            TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH | TpmaObject::NO_DA,
            name_alg,
            b"mldsa-pw",
            TpmsMldsaParms {
                parameter_set: param_set,
                allow_external_mu: true,
            },
            true,
        );
        engine.state_mut().objects.insert(obj).unwrap();

        let sig = exec_sign_digest(&mut engine, h, b"mldsa-pw", b"", &mu, null_hashcheck())
            .unwrap_or_else(|e| panic!("SignDigest failed for {param_set:?}: {e:?}"));

        // Verify signature length and direct backend verification.
        let OwnedSignature::Mldsa(ref sig_bytes) = sig else {
            panic!("expected ML-DSA signature");
        };
        assert_eq!(sig_bytes.len(), param_set.sig_bytes());
        assert!(pub_key.verify(&[], &mu, sig.as_tpmt()).unwrap());

        // TPM2_VerifyDigestSignature succeeds and returns a NULL TPM_ST_VERIFIED
        // ticket per TPM 2.0 v185 Errata v1 §2.5 and Part 2 §10.6.5.
        let ticket = exec_verify_digest(&mut engine, h, b"", &mu, sig.as_tpmt()).unwrap();
        assert_eq!(
            ticket,
            OwnedVerifiedTicket::Verified {
                hierarchy: Handle::RH_NULL,
                digest: Vec::new(),
            }
        );

        // Tampered signature is rejected with SIGNATURE + P3.
        let mut tampered_bytes = sig_bytes.clone();
        tampered_bytes[0] ^= 0xFF;
        let tampered = OwnedSignature::Mldsa(tampered_bytes);
        assert_eq!(
            exec_verify_digest(&mut engine, h, b"", &mu, tampered.as_tpmt()),
            Err(TpmRc::SIGNATURE.with(Position::parameter(3)))
        );

        // Wrong mu is rejected with SIGNATURE + P3.
        let mut wrong_mu = mu;
        wrong_mu[63] ^= 0x01;
        assert_eq!(
            exec_verify_digest(&mut engine, h, b"", &wrong_mu, sig.as_tpmt()),
            Err(TpmRc::SIGNATURE.with(Position::parameter(3)))
        );
    }

    // Public-only ML-DSA key rejects SignDigest (AUTH_UNAVAILABLE) but verifies signatures.
    let h_pub = Handle(0x8000_0003);
    let (pub_obj, _) = make_mldsa(
        h_pub,
        Handle::RH_NULL,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        TpmiAlgHash::Sha256,
        b"",
        TpmsMldsaParms {
            parameter_set: TpmiMldsaParms::Mldsa44,
            allow_external_mu: true,
        },
        false,
    );
    engine.state_mut().objects.insert(pub_obj).unwrap();
    assert_eq!(
        exec_sign_digest(&mut engine, h_pub, b"", b"", &mu, null_hashcheck()),
        Err(ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE))
    );
}

#[test]
fn mldsa_sign_and_verify_digest_error_cases() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    let mu = [0x33u8; TpmiMldsaParms::MU_BYTES];

    // Valid allowExternalMu key for parameter/signature error tests.
    let h_ok = Handle(0x8000_0000);
    let (ok_obj, _) = make_mldsa(
        h_ok,
        Handle::RH_OWNER,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH | TpmaObject::NO_DA,
        TpmiAlgHash::Sha256,
        b"pw",
        TpmsMldsaParms {
            parameter_set: TpmiMldsaParms::Mldsa44,
            allow_external_mu: true,
        },
        true,
    );
    engine.state_mut().objects.insert(ok_obj).unwrap();
    let valid_sig = exec_sign_digest(&mut engine, h_ok, b"pw", b"", &mu, null_hashcheck()).unwrap();

    // Non-empty context -> VALUE + P1 on both commands.
    assert_eq!(
        exec_sign_digest(&mut engine, h_ok, b"pw", b"ctx", &mu, null_hashcheck()),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
    );
    assert_eq!(
        exec_verify_digest(&mut engine, h_ok, b"ctx", &mu, valid_sig.as_tpmt()),
        Err(TpmRc::VALUE.with(Position::parameter(1)))
    );

    // Wrong mu size -> SIZE + P2 on both commands.
    for bad_len in [0usize, 32, 63] {
        let bad_mu = vec![0xAAu8; bad_len];
        assert_eq!(
            exec_sign_digest(&mut engine, h_ok, b"pw", b"", &bad_mu, null_hashcheck()),
            Err(ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(2))))
        );
        assert_eq!(
            exec_verify_digest(&mut engine, h_ok, b"", &bad_mu, valid_sig.as_tpmt()),
            Err(TpmRc::SIZE.with(Position::parameter(2)))
        );
    }

    // Non-empty and half-NULL validation tickets on unrestricted ML-DSA key -> TICKET + P3,
    // checked before digest length (matching ECC).
    let bad_ml_ticket = TpmtTkHashcheck::Hashcheck(
        Handle::RH_OWNER,
        Tpm2bDigest::new(&[0xAB; PROOF_SIZE]).unwrap(),
    );
    assert_eq!(
        exec_sign_digest(&mut engine, h_ok, b"pw", b"", &mu, bad_ml_ticket),
        Err(ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(3))))
    );
    assert_eq!(
        exec_sign_digest(&mut engine, h_ok, b"pw", b"", &[0u8; 32], bad_ml_ticket),
        Err(ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(3))))
    );
    let half_null = TpmtTkHashcheck::Hashcheck(Handle::RH_OWNER, Tpm2bDigest::default());
    assert_eq!(
        exec_sign_digest(&mut engine, h_ok, b"pw", b"", &mu, half_null),
        Err(ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(3))))
    );

    // Wrong signature scheme on VerifyDigestSignature -> SCHEME + P3.
    let wrong_sig = OwnedSignature::Ecdsa {
        hash: TpmiAlgHash::Sha256,
        r: vec![1u8; 48],
        s: vec![2u8; 48],
    };
    assert_eq!(
        exec_verify_digest(&mut engine, h_ok, b"", &mu, wrong_sig.as_tpmt()),
        Err(TpmRc::SCHEME.with(Position::parameter(3)))
    );

    // Wrong password -> BAD_AUTH + S1.
    assert_eq!(
        exec_sign_digest(&mut engine, h_ok, b"wrong", b"", &mu, null_hashcheck()),
        Err(ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1))))
    );

    // Key without allowExternalMu -> ATTRIBUTES + H1 on both commands.
    let h_no_ext = Handle(0x8000_0001);
    let (no_ext_obj, _) = make_mldsa(
        h_no_ext,
        Handle::RH_OWNER,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        TpmiAlgHash::Sha256,
        b"",
        TpmsMldsaParms {
            parameter_set: TpmiMldsaParms::Mldsa44,
            allow_external_mu: false,
        },
        true,
    );
    engine.state_mut().objects.insert(no_ext_obj).unwrap();
    assert_eq!(
        exec_sign_digest(&mut engine, h_no_ext, b"", b"", &mu, null_hashcheck()),
        Err(ClientError::Tpm(
            TpmRc::ATTRIBUTES.with(Position::handle(1))
        ))
    );
    assert_eq!(
        exec_verify_digest(&mut engine, h_no_ext, b"", &mu, valid_sig.as_tpmt()),
        Err(TpmRc::ATTRIBUTES.with(Position::handle(1)))
    );

    // Restricted ML-DSA key -> ATTRIBUTES + H1 on both SignDigest and VerifyDigestSignature.
    let h_restricted = Handle(0x8000_0002);
    let (restricted_obj, _) = make_mldsa(
        h_restricted,
        Handle::RH_OWNER,
        TpmaObject::RESTRICTED | TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        TpmiAlgHash::Sha256,
        b"",
        TpmsMldsaParms {
            parameter_set: TpmiMldsaParms::Mldsa44,
            allow_external_mu: true,
        },
        true,
    );
    engine.state_mut().objects.insert(restricted_obj).unwrap();
    assert_eq!(
        exec_sign_digest(&mut engine, h_restricted, b"", b"", &mu, null_hashcheck()),
        Err(ClientError::Tpm(
            TpmRc::ATTRIBUTES.with(Position::handle(1))
        ))
    );
    assert_eq!(
        exec_verify_digest(&mut engine, h_restricted, b"", &mu, valid_sig.as_tpmt()),
        Err(TpmRc::ATTRIBUTES.with(Position::handle(1)))
    );

    // X509_SIGN key -> ATTRIBUTES + H1 on SignDigest, but allowed on VerifyDigestSignature.
    let h_x509 = Handle(0x8000_0003);
    let (x509_obj, _) = make_mldsa(
        h_x509,
        Handle::RH_OWNER,
        TpmaObject::X509_SIGN | TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        TpmiAlgHash::Sha256,
        b"",
        TpmsMldsaParms {
            parameter_set: TpmiMldsaParms::Mldsa44,
            allow_external_mu: true,
        },
        true,
    );
    engine.state_mut().objects.insert(x509_obj).unwrap();
    assert_eq!(
        exec_sign_digest(&mut engine, h_x509, b"", b"", &mu, null_hashcheck()),
        Err(ClientError::Tpm(
            TpmRc::ATTRIBUTES.with(Position::handle(1))
        ))
    );
    // #364: X509_SIGN is prohibited on both SignDigest and VerifyDigestSignature.
    assert_eq!(
        exec_verify_digest(&mut engine, h_x509, b"", &mu, valid_sig.as_tpmt()),
        Err(TpmRc::ATTRIBUTES.with(Position::handle(1)))
    );
}

#[test]
fn ecdsa_p384_sign_verify_and_tickets() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    state.nv.persistent.sh_proof = [0xA1; PROOF_SIZE];
    state.nv.persistent.eh_proof = [0xB2; PROOF_SIZE];
    state.nv.persistent.ph_proof = [0xC3; PROOF_SIZE];

    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);
    engine.state_mut().nv.reset.null_proof = [0xD4; PROOF_SIZE];

    let digest384 = [0x7Eu8; 48];

    // 1. Unrestricted owner-hierarchy ECDSA-SHA384 key -> signed DigestVerified ticket.
    let h_owner = Handle(0x8000_0000);
    let (owner_obj, owner_pub, owner_name) = make_ecdsa_p384(
        h_owner,
        Handle::RH_OWNER,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH | TpmaObject::NO_DA,
        TpmiAlgHash::Sha256,
        b"ec-pw",
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha384)),
        true,
    );
    engine.state_mut().objects.insert(owner_obj).unwrap();

    let sig = exec_sign_digest(
        &mut engine,
        h_owner,
        b"ec-pw",
        b"",
        &digest384,
        null_hashcheck(),
    )
    .unwrap();
    assert!(owner_pub.verify(&digest384, sig.as_tpmt()).unwrap());

    let ticket = exec_verify_digest(&mut engine, h_owner, b"", &digest384, sig.as_tpmt()).unwrap();
    let expected_ticket_hmac = compute_verified_hmac(
        &[0xA1; PROOF_SIZE],
        TpmiAlgHash::Sha384,
        &digest384,
        &owner_name,
    );
    assert_eq!(
        ticket,
        OwnedVerifiedTicket::DigestVerified {
            hierarchy: Handle::RH_OWNER,
            hash_alg: TpmiAlgHash::Sha384,
            digest: expected_ticket_hmac,
        }
    );

    // 2. RH_NULL key -> NULL TPM_ST_VERIFIED ticket (RH_NULL, empty digest).
    let h_null = Handle(0x8000_0001);
    let (null_obj, _, _) = make_ecdsa_p384(
        h_null,
        Handle::RH_NULL,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        TpmiAlgHash::Sha256,
        b"",
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha384)),
        true,
    );
    engine.state_mut().objects.insert(null_obj).unwrap();
    let null_sig =
        exec_sign_digest(&mut engine, h_null, b"", b"", &digest384, null_hashcheck()).unwrap();
    assert_eq!(
        exec_verify_digest(&mut engine, h_null, b"", &digest384, null_sig.as_tpmt()).unwrap(),
        OwnedVerifiedTicket::Verified {
            hierarchy: Handle::RH_NULL,
            digest: Vec::new(),
        }
    );

    // 3. Limited hierarchies (including FW/SVN-limited NULL hierarchies):
    // Part 1 §41.6 (Table 43) defines distinct derived proofs for limited
    // hierarchies, so all four fail closed with FW_LIMITED / SVN_LIMITED
    // instead of normalizing to RH_NULL.
    for (idx, hierarchy, expected) in [
        (
            0u32,
            Handle::RH_FW_NULL,
            TpmRc::FW_LIMITED.with(Position::handle(1)),
        ),
        (
            1,
            Handle(Handle::RH_SVN_NULL_BASE.0 + 1),
            TpmRc::SVN_LIMITED.with(Position::handle(1)),
        ),
        (
            2,
            Handle::RH_FW_OWNER,
            TpmRc::FW_LIMITED.with(Position::handle(1)),
        ),
        (
            3,
            Handle(Handle::RH_SVN_OWNER_BASE.0 + 1),
            TpmRc::SVN_LIMITED.with(Position::handle(1)),
        ),
    ] {
        let h_lim = Handle(0x8000_0010 + idx);
        let (lim_obj, _, _) = make_ecdsa_p384(
            h_lim,
            hierarchy,
            TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            TpmiAlgHash::Sha256,
            b"",
            Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha384)),
            true,
        );
        engine.state_mut().objects.insert(lim_obj).unwrap();
        let lim_sig =
            exec_sign_digest(&mut engine, h_lim, b"", b"", &digest384, null_hashcheck()).unwrap();
        assert_eq!(
            exec_verify_digest(&mut engine, h_lim, b"", &digest384, lim_sig.as_tpmt()),
            Err(expected)
        );
    }

    // 4. Restricted ECDSA key requires a valid TPMT_TK_HASHCHECK ticket.
    let h_restricted = Handle(0x8000_0003);
    let (res_obj, res_pub, _) = make_ecdsa_p384(
        h_restricted,
        Handle::RH_ENDORSEMENT,
        TpmaObject::RESTRICTED | TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        TpmiAlgHash::Sha256,
        b"",
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha384)),
        true,
    );
    engine.state_mut().objects.insert(res_obj).unwrap();

    // Empty ticket fails with TICKET + P3.
    assert_eq!(
        exec_sign_digest(
            &mut engine,
            h_restricted,
            b"",
            b"",
            &digest384,
            null_hashcheck(),
        ),
        Err(ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(3))))
    );

    // Forged ticket fails with TICKET + P3.
    let bad_ticket = TpmtTkHashcheck::Hashcheck(
        Handle::RH_OWNER,
        Tpm2bDigest::new(&[0xFF; PROOF_SIZE]).unwrap(),
    );
    assert_eq!(
        exec_sign_digest(&mut engine, h_restricted, b"", b"", &digest384, bad_ticket),
        Err(ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(3))))
    );

    // Valid ticket under each of the 4 hierarchies (OWNER, ENDORSEMENT, PLATFORM, NULL).
    for (hierarchy, proof) in [
        (Handle::RH_OWNER, [0xA1; PROOF_SIZE]),
        (Handle::RH_ENDORSEMENT, [0xB2; PROOF_SIZE]),
        (Handle::RH_PLATFORM, [0xC3; PROOF_SIZE]),
        (Handle::RH_NULL, [0xD4; PROOF_SIZE]),
    ] {
        let mac = compute_hashcheck_hmac(&proof, TpmiAlgHash::Sha384, &digest384);
        let ticket = TpmtTkHashcheck::Hashcheck(hierarchy, Tpm2bDigest::new(&mac).unwrap());
        let res_sig =
            exec_sign_digest(&mut engine, h_restricted, b"", b"", &digest384, ticket).unwrap();
        assert!(res_pub.verify(&digest384, res_sig.as_tpmt()).unwrap());
    }

    // Ticket computed with wrong hash algorithm (Sha256 != Sha384) fails with TICKET + P3.
    let wrong_alg_mac =
        compute_hashcheck_hmac(&[0xA1; PROOF_SIZE], TpmiAlgHash::Sha256, &digest384);
    let wrong_alg_ticket =
        TpmtTkHashcheck::Hashcheck(Handle::RH_OWNER, Tpm2bDigest::new(&wrong_alg_mac).unwrap());
    assert_eq!(
        exec_sign_digest(
            &mut engine,
            h_restricted,
            b"",
            b"",
            &digest384,
            wrong_alg_ticket,
        ),
        Err(ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(3))))
    );

    // FW/SVN-limited hierarchies in non-empty validation tickets fail closed with positioned RC;
    // empty-digest tickets always return TICKET + P3 first.
    for (hierarchy, rc) in [
        (
            Handle::RH_FW_OWNER,
            TpmRc::FW_LIMITED.with(Position::parameter(3)),
        ),
        (
            Handle(Handle::RH_SVN_OWNER_BASE.0 + 1),
            TpmRc::SVN_LIMITED.with(Position::parameter(3)),
        ),
    ] {
        let lim_ticket =
            TpmtTkHashcheck::Hashcheck(hierarchy, Tpm2bDigest::new(&[0xAA; PROOF_SIZE]).unwrap());
        assert_eq!(
            exec_sign_digest(&mut engine, h_restricted, b"", b"", &digest384, lim_ticket),
            Err(ClientError::Tpm(rc))
        );
        let empty_lim_ticket = TpmtTkHashcheck::Hashcheck(hierarchy, Tpm2bDigest::default());
        assert_eq!(
            exec_sign_digest(
                &mut engine,
                h_restricted,
                b"",
                b"",
                &digest384,
                empty_lim_ticket,
            ),
            Err(ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(3))))
        );
    }

    // Even an unrestricted key rejects a non-empty invalid or half-NULL ticket with TICKET + P3.
    assert_eq!(
        exec_sign_digest(&mut engine, h_owner, b"ec-pw", b"", &digest384, bad_ticket),
        Err(ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(3))))
    );
    let half_null = TpmtTkHashcheck::Hashcheck(Handle::RH_OWNER, Tpm2bDigest::default());
    assert_eq!(
        exec_sign_digest(&mut engine, h_owner, b"ec-pw", b"", &digest384, half_null),
        Err(ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(3))))
    );

    // Verify ResetData::null_proof survives Shutdown(State) -> Startup(State)
    // and is regenerated to a distinct non-zero value on Reset.
    shutdown(&mut engine, TpmSu::State);
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::State);
    assert_eq!(engine.state().nv.reset.null_proof, [0xD4; PROOF_SIZE]);

    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);
    assert_ne!(engine.state().nv.reset.null_proof, [0xD4; PROOF_SIZE]);
    assert_ne!(engine.state().nv.reset.null_proof, [0u8; PROOF_SIZE]);
}

#[test]
fn ecdsa_and_general_signing_error_cases() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    let digest384 = [0x12u8; 48];

    // Valid ECDSA-SHA384 key.
    let h_ec = Handle(0x8000_0000);
    let (ec_obj, _, _) = make_ecdsa_p384(
        h_ec,
        Handle::RH_OWNER,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        TpmiAlgHash::Sha256,
        b"",
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha384)),
        true,
    );
    engine.state_mut().objects.insert(ec_obj).unwrap();
    let valid_sig =
        exec_sign_digest(&mut engine, h_ec, b"", b"", &digest384, null_hashcheck()).unwrap();

    // Non-empty context -> VALUE + P1.
    assert_eq!(
        exec_sign_digest(&mut engine, h_ec, b"", b"x", &digest384, null_hashcheck()),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
    );
    assert_eq!(
        exec_verify_digest(&mut engine, h_ec, b"x", &digest384, valid_sig.as_tpmt()),
        Err(TpmRc::VALUE.with(Position::parameter(1)))
    );

    // Digest length mismatch (32 != 48) -> SIZE + P2.
    let digest256 = [0x12u8; 32];
    assert_eq!(
        exec_sign_digest(&mut engine, h_ec, b"", b"", &digest256, null_hashcheck()),
        Err(ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(2))))
    );
    assert_eq!(
        exec_verify_digest(&mut engine, h_ec, b"", &digest256, valid_sig.as_tpmt()),
        Err(TpmRc::SIZE.with(Position::parameter(2)))
    );

    // Signature hash mismatch (Sha256 != Sha384) -> SCHEME + P3.
    let OwnedSignature::Ecdsa { ref r, ref s, .. } = valid_sig else {
        panic!("expected ECDSA signature");
    };
    let wrong_hash_sig = OwnedSignature::Ecdsa {
        hash: TpmiAlgHash::Sha256,
        r: r.clone(),
        s: s.clone(),
    };
    assert_eq!(
        exec_verify_digest(&mut engine, h_ec, b"", &digest384, wrong_hash_sig.as_tpmt()),
        Err(TpmRc::SCHEME.with(Position::parameter(3)))
    );

    // Tampered ECDSA signature -> SIGNATURE + P3.
    let mut bad_r = r.clone();
    bad_r[0] ^= 0x01;
    let tampered_sig = OwnedSignature::Ecdsa {
        hash: TpmiAlgHash::Sha384,
        r: bad_r,
        s: s.clone(),
    };
    assert_eq!(
        exec_verify_digest(&mut engine, h_ec, b"", &digest384, tampered_sig.as_tpmt()),
        Err(TpmRc::SIGNATURE.with(Position::parameter(3)))
    );

    // ECC key with NULL scheme -> SCHEME + H1 on both commands (even with non-empty context).
    let h_null_scheme = Handle(0x8000_0001);
    let (null_scheme_obj, _, _) = make_ecdsa_p384(
        h_null_scheme,
        Handle::RH_OWNER,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        TpmiAlgHash::Sha256,
        b"",
        None,
        true,
    );
    engine.state_mut().objects.insert(null_scheme_obj).unwrap();
    assert_eq!(
        exec_sign_digest(
            &mut engine,
            h_null_scheme,
            b"",
            b"ctx",
            &digest384,
            null_hashcheck(),
        ),
        Err(ClientError::Tpm(TpmRc::SCHEME.with(Position::handle(1))))
    );
    assert_eq!(
        exec_verify_digest(
            &mut engine,
            h_null_scheme,
            b"ctx",
            &digest384,
            valid_sig.as_tpmt(),
        ),
        Err(TpmRc::SCHEME.with(Position::handle(1)))
    );

    // Non-signing object (missing SIGN_ENCRYPT) -> KEY + H1 on SignDigest, ATTRIBUTES + H1 on Verify.
    let h_no_sign = Handle(0x8000_0002);
    let (no_sign_obj, _, _) = make_ecdsa_p384(
        h_no_sign,
        Handle::RH_OWNER,
        TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH,
        TpmiAlgHash::Sha256,
        b"",
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha384)),
        true,
    );
    engine.state_mut().objects.insert(no_sign_obj).unwrap();
    assert_eq!(
        exec_sign_digest(
            &mut engine,
            h_no_sign,
            b"",
            b"",
            &digest384,
            null_hashcheck()
        ),
        Err(ClientError::Tpm(TpmRc::KEY.with(Position::handle(1))))
    );
    assert_eq!(
        exec_verify_digest(&mut engine, h_no_sign, b"", &digest384, valid_sig.as_tpmt()),
        Err(TpmRc::ATTRIBUTES.with(Position::handle(1)))
    );

    // KeyedHash signing key (HMAC) is rejected by SignDigest/VerifyDigestSignature with SCHEME + H1.
    let h_hmac = Handle(0x8000_0003);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_hmac,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::Empty,
            qualified_name: NameBuf::Empty,
            auth_value: AuthBuf::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::KeyedHash {
                scheme: Some(tpm2::TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
                unique: Default::default(),
                secret: Some(KeyedHashSecret::new(b"key").unwrap()),
            },
        })
        .unwrap();
    assert_eq!(
        exec_sign_digest(
            &mut engine,
            h_hmac,
            b"",
            b"ctx",
            &digest256,
            null_hashcheck()
        ),
        Err(ClientError::Tpm(TpmRc::SCHEME.with(Position::handle(1))))
    );
    assert_eq!(
        exec_verify_digest(&mut engine, h_hmac, b"ctx", &digest256, valid_sig.as_tpmt()),
        Err(TpmRc::SCHEME.with(Position::handle(1)))
    );

    // Dual-use ECC key (SIGN_ENCRYPT | DECRYPT) -> ATTRIBUTES + H1 on both commands.
    let h_dual = Handle(0x8000_0004);
    let (dual_obj, _, _) = make_ecdsa_p384(
        h_dual,
        Handle::RH_OWNER,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH,
        TpmiAlgHash::Sha256,
        b"",
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha384)),
        true,
    );
    engine.state_mut().objects.insert(dual_obj).unwrap();
    assert_eq!(
        exec_sign_digest(&mut engine, h_dual, b"", b"", &digest384, null_hashcheck()),
        Err(ClientError::Tpm(
            TpmRc::ATTRIBUTES.with(Position::handle(1))
        ))
    );
    assert_eq!(
        exec_verify_digest(&mut engine, h_dual, b"", &digest384, valid_sig.as_tpmt()),
        Err(TpmRc::ATTRIBUTES.with(Position::handle(1)))
    );

    // SYMCIPHER (including SIGN_ENCRYPT | DECRYPT) and ML-KEM objects with SIGN_ENCRYPT set
    // -> KEY + H1 on both commands.
    let h_sym = Handle(0x8000_0005);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_sym,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT
                | TpmaObject::DECRYPT
                | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::Empty,
            qualified_name: NameBuf::Empty,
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
        exec_sign_digest(&mut engine, h_sym, b"", b"", &digest384, null_hashcheck()),
        Err(ClientError::Tpm(TpmRc::KEY.with(Position::handle(1))))
    );
    assert_eq!(
        exec_verify_digest(&mut engine, h_sym, b"", &digest384, valid_sig.as_tpmt()),
        Err(TpmRc::KEY.with(Position::handle(1)))
    );

    let mut kem_rng = <CryptoBackend as Random>::Rng::default();
    let kem_priv =
        MlkemPrivateKey::<CryptoBackend>::generate(&mut kem_rng, TpmiMlkemParms::Mlkem768).unwrap();
    let mut kem_pk_buf: MlkemPubKeyBuffer = [0u8; TpmiMlkemParms::MAX_PUB_KEY_BYTES];
    let kem_pk_2b = kem_priv.public(&mut kem_pk_buf).unwrap();
    let kem_pub = MlkemPublicKey::<CryptoBackend>::load(TpmiMlkemParms::Mlkem768, kem_pk_2b)
        .unwrap()
        .unwrap();
    let h_kem = Handle(0x8000_0006);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_kem,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::Empty,
            qualified_name: NameBuf::Empty,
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
                    parameter_set: TpmiMlkemParms::Mlkem768,
                },
                public: kem_pub,
                private: Some(kem_priv),
            },
        })
        .unwrap();
    assert_eq!(
        exec_sign_digest(&mut engine, h_kem, b"", b"", &digest384, null_hashcheck()),
        Err(ClientError::Tpm(TpmRc::KEY.with(Position::handle(1))))
    );
    assert_eq!(
        exec_verify_digest(&mut engine, h_kem, b"", &digest384, valid_sig.as_tpmt()),
        Err(TpmRc::KEY.with(Position::handle(1)))
    );

    // Missing USER_WITH_AUTH on SignDigest -> POLICY_FAIL + S1 (Part 3 §5.6 item 7.1).
    let h_no_user = Handle(0x8000_0007);
    let (no_user_obj, _, _) = make_ecdsa_p384(
        h_no_user,
        Handle::RH_OWNER,
        TpmaObject::SIGN_ENCRYPT,
        TpmiAlgHash::Sha256,
        b"",
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha384)),
        true,
    );
    engine.state_mut().objects.insert(no_user_obj).unwrap();
    assert_eq!(
        exec_sign_digest(
            &mut engine,
            h_no_user,
            b"",
            b"",
            &digest384,
            null_hashcheck(),
        ),
        Err(ClientError::Tpm(
            TpmRc::POLICY_FAIL.with(Position::session(1))
        ))
    );

    // Missing session on SignDigest -> AUTH_MISSING.
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    assert_eq!(
        run_command(
            &SignDigest {
                key_handle: obj_handle(h_ec),
                context: Tpm2bSignatureCtx::default(),
                digest: Tpm2bDigest::new(&digest384).unwrap(),
                validation: null_hashcheck(),
            },
            &mut engine,
            &mut rsp,
        ),
        Err(ClientError::Tpm(TpmRc::AUTH_MISSING))
    );

    // Passing a password session header to VerifyDigestSignature -> ATTRIBUTES + S1.
    let mut sess_body = Vec::new();
    sess_body.extend_from_slice(&h_ec.0.to_be_bytes());
    sess_body.extend_from_slice(&9u32.to_be_bytes());
    sess_body.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
    sess_body.extend_from_slice(&[0, 0, 0, 0, 0]);
    let mut sess_cmd = Vec::new();
    let mut hdr_buf = [0u8; CommandHeader::MAX_SIZE];
    CommandHeader {
        tag: TpmiStCommandTag::Sessions,
        size: (CommandHeader::MAX_SIZE + sess_body.len()) as u32,
        code: TpmCc::VerifyDigestSignature,
    }
    .marshal(&mut hdr_buf);
    sess_cmd.extend_from_slice(&hdr_buf);
    sess_cmd.extend_from_slice(&sess_body);
    let raw = engine.execute_command(Locality::ZERO, &sess_cmd, &mut rsp);
    let mut cur: &[u8] = raw;
    let hdr = ResponseHeader::unmarshal(&mut cur).unwrap();
    assert_eq!(hdr.rc, Err(TpmRc::ATTRIBUTES.with(Position::session(1))));

    // Unloaded transient handle -> REFERENCE_H0; unloaded persistent -> HANDLE + H1.
    assert_eq!(
        exec_sign_digest(
            &mut engine,
            Handle(0x8000_0099),
            b"",
            b"",
            &digest384,
            null_hashcheck(),
        ),
        Err(ClientError::Tpm(TpmRc::REFERENCE_H0))
    );
    assert_eq!(
        exec_verify_digest(
            &mut engine,
            Handle(0x8000_0099),
            b"",
            &digest384,
            valid_sig.as_tpmt(),
        ),
        Err(TpmRc::REFERENCE_H0)
    );
    assert_eq!(
        exec_verify_digest(
            &mut engine,
            Handle(0x8100_0099),
            b"",
            &digest384,
            valid_sig.as_tpmt(),
        ),
        Err(TpmRc::HANDLE.with(Position::handle(1)))
    );

    // Authorization failure on SignDigest takes precedence over malformed/truncated parameters.
    let mut bad_auth_body = Vec::new();
    bad_auth_body.extend_from_slice(&h_ec.0.to_be_bytes());
    bad_auth_body.extend_from_slice(&12u32.to_be_bytes());
    bad_auth_body.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
    bad_auth_body.extend_from_slice(&[0, 0, 0, 0, 3, b'b', b'a', b'd']);
    bad_auth_body.push(0xFF); // truncated SignDigest parameter area
    let mut bad_auth_cmd = Vec::new();
    CommandHeader {
        tag: TpmiStCommandTag::Sessions,
        size: (CommandHeader::MAX_SIZE + bad_auth_body.len()) as u32,
        code: TpmCc::SignDigest,
    }
    .marshal(&mut hdr_buf);
    bad_auth_cmd.extend_from_slice(&hdr_buf);
    bad_auth_cmd.extend_from_slice(&bad_auth_body);
    let mut cur: &[u8] = engine.execute_command(Locality::ZERO, &bad_auth_cmd, &mut rsp);
    let hdr = ResponseHeader::unmarshal(&mut cur).unwrap();
    assert_eq!(hdr.rc, Err(TpmRc::AUTH_FAIL.with(Position::session(1))));
}

#[test]
fn mldsa_unsupported_external_mu_returns_ext_mu_p2() {
    struct NoExtMuCrypto;
    struct StubMldsa44Pub;
    struct StubMldsa44(StubMldsa44Pub);

    impl Random for NoExtMuCrypto {
        type Rng = common::TestRng;
        type Drbg = common::TestRng;
    }
    impl Hash for NoExtMuCrypto {
        type Sha1 = !;
        type Sha256 = !;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Hmac for NoExtMuCrypto {
        type Sha1 = !;
        type Sha256 = !;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Cmac for NoExtMuCrypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Symmetric for NoExtMuCrypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Rsa for NoExtMuCrypto {
        type Rsa1024 = !;
        type Rsa2048 = !;
        type Rsa3072 = !;
        type Rsa4096 = !;
    }
    impl Ecc for NoExtMuCrypto {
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
    impl PrivateKey<1312, 32, NoExtMuCrypto> for StubMldsa44 {
        type PublicKey = StubMldsa44Pub;

        fn generate(_: &mut common::TestRng, _: ()) -> Result<Self, CryptoError> {
            Ok(Self(StubMldsa44Pub))
        }
        fn generate_deterministic(_: &mut common::TestRng, _: ()) -> Result<Self, CryptoError> {
            Ok(Self(StubMldsa44Pub))
        }
        fn load(public: Self::PublicKey, _: &[u8; 32]) -> Result<Option<Self>, CryptoError> {
            Ok(Some(Self(public)))
        }
        fn store(&self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
            out.fill(0);
            Ok(())
        }
        fn as_public(&self) -> &Self::PublicKey {
            &self.0
        }
        fn load_public(_: (), _: &[u8; 1312]) -> Result<Option<Self::PublicKey>, CryptoError> {
            Ok(Some(StubMldsa44Pub))
        }
        fn store_public(_: &Self::PublicKey, out: &mut [u8; 1312]) -> Result<(), CryptoError> {
            out.fill(0);
            Ok(())
        }
    }
    impl MldsaKey<1312, 2420, NoExtMuCrypto> for StubMldsa44 {
        fn sign_message(
            &self,
            _: &mut common::TestRng,
            _: &[u8],
            _: &[&[u8]],
            _: &mut [u8; 2420],
        ) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn verify_message(
            _: &Self::PublicKey,
            _: &[u8],
            _: &[&[u8]],
            _: &[u8; 2420],
        ) -> Result<bool, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn sign_mu(
            &self,
            _: &mut common::TestRng,
            _: &[u8; 64],
            _: &mut [u8; 2420],
        ) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn verify_mu(
            _: &Self::PublicKey,
            _: &[u8; 64],
            _: &[u8; 2420],
        ) -> Result<bool, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn sign_prehash(
            &self,
            _: &mut common::TestRng,
            _: &[u8],
            _: TpmtHa<'_>,
            _: &mut [u8; 2420],
        ) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn verify_prehash(
            _: &Self::PublicKey,
            _: &[u8],
            _: TpmtHa<'_>,
            _: &[u8; 2420],
        ) -> Result<bool, CryptoError> {
            Err(CryptoError::Unsupported)
        }
    }
    impl Mldsa for NoExtMuCrypto {
        type Mldsa44 = StubMldsa44;
        type Mldsa65 = !;
        type Mldsa87 = !;
    }
    impl Mlkem for NoExtMuCrypto {
        type Mlkem512 = !;
        type Mlkem768 = !;
        type Mlkem1024 = !;
    }
    impl Crypto for NoExtMuCrypto {
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            a == b
        }
    }

    #[derive(Default)]
    struct NoExtMuPlatform;
    impl Platform for NoExtMuPlatform {
        type Crypto = NoExtMuCrypto;
        type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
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

    let mut platform = NoExtMuPlatform;
    let mut state = State::<NoExtMuPlatform>::default();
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

    let mut rng = common::TestRng::default();
    let priv_key =
        MldsaPrivateKey::<NoExtMuCrypto>::generate(&mut rng, TpmiMldsaParms::Mldsa44).unwrap();
    let mut pub_buf: MldsaPubKeyBuffer = [0u8; TpmiMldsaParms::MAX_PUB_KEY_BYTES];
    let pub_2b = priv_key.public(&mut pub_buf).unwrap();
    let pub_key = MldsaPublicKey::<NoExtMuCrypto>::load(TpmiMldsaParms::Mldsa44, pub_2b)
        .unwrap()
        .unwrap();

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
            key: ObjectKey::Mldsa {
                parms: TpmsMldsaParms {
                    parameter_set: TpmiMldsaParms::Mldsa44,
                    allow_external_mu: true,
                },
                public: pub_key,
                private: Some(priv_key),
            },
        })
        .unwrap();

    let mu = [0x42u8; TpmiMldsaParms::MU_BYTES];
    let pw = PasswordSession::new(b"").unwrap();
    assert_eq!(
        run_command_with_sessions(
            &SignDigest {
                key_handle: obj_handle(h),
                context: Tpm2bSignatureCtx::default(),
                digest: Tpm2bDigest::new(&mu).unwrap(),
                validation: null_hashcheck(),
            },
            pw,
            &mut engine,
            &mut rsp,
        )
        .unwrap_err(),
        ClientError::Tpm(TpmRc::EXT_MU.with(Position::parameter(2)))
    );

    let dummy_sig = [0u8; 2420];
    let cmd = VerifyDigestSignature {
        key_handle: obj_handle(h),
        context: Tpm2bSignatureCtx::default(),
        digest: Tpm2bDigest::new(&mu).unwrap(),
        signature: TpmtSignature::Mldsa(Tpm2bSignatureMldsa::new(&dummy_sig).unwrap()),
    };
    let mut wire = [0u8; MAX_COMMAND_SIZE];
    let mut offset = CommandHeader::MAX_SIZE;
    offset += cmd.key_handle.handle.marshal(
        (&mut wire[offset..offset + Handle::MAX_SIZE])
            .try_into()
            .unwrap(),
    );
    offset += cmd.context.marshal(
        (&mut wire[offset..offset + Tpm2bSignatureCtx::MAX_SIZE])
            .try_into()
            .unwrap(),
    );
    offset += cmd.digest.marshal(
        (&mut wire[offset..offset + Tpm2bDigest::MAX_SIZE])
            .try_into()
            .unwrap(),
    );
    offset += cmd.signature.marshal(
        (&mut wire[offset..offset + TpmtSignature::MAX_SIZE])
            .try_into()
            .unwrap(),
    );
    CommandHeader {
        tag: TpmiStCommandTag::NoSessions,
        size: offset as u32,
        code: TpmCc::VerifyDigestSignature,
    }
    .marshal((&mut wire[..CommandHeader::MAX_SIZE]).try_into().unwrap());
    let raw = engine.execute_command(Locality::ZERO, &wire[..offset], &mut rsp);
    let mut cursor: &[u8] = raw;
    let hdr = ResponseHeader::unmarshal(&mut cursor).unwrap();
    assert_eq!(hdr.rc, Err(TpmRc::EXT_MU.with(Position::parameter(2))));
}

#[test]
fn disabled_hierarchy_hashcheck_tickets_are_rejected() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    state.nv.persistent.sh_proof = [0xA1; PROOF_SIZE];
    state.nv.persistent.eh_proof = [0xB2; PROOF_SIZE];
    state.nv.persistent.ph_proof = [0xC3; PROOF_SIZE];

    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    let digest384 = [0x55u8; 48];

    // Place keys in RH_NULL so they remain accessible while Owner, Endorsement,
    // and Platform hierarchies are individually disabled.
    let h_restricted = Handle(0x8000_0000);
    let (res_obj, _, _) = make_ecdsa_p384(
        h_restricted,
        Handle::RH_NULL,
        TpmaObject::RESTRICTED | TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        TpmiAlgHash::Sha256,
        b"",
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha384)),
        true,
    );
    engine.state_mut().objects.insert(res_obj).unwrap();

    let h_unrestricted = Handle(0x8000_0001);
    let (unres_obj, _, _) = make_ecdsa_p384(
        h_unrestricted,
        Handle::RH_NULL,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        TpmiAlgHash::Sha256,
        b"",
        Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha384)),
        true,
    );
    engine.state_mut().objects.insert(unres_obj).unwrap();

    let owner_mac = compute_hashcheck_hmac(&[0xA1; PROOF_SIZE], TpmiAlgHash::Sha384, &digest384);
    let endorse_mac = compute_hashcheck_hmac(&[0xB2; PROOF_SIZE], TpmiAlgHash::Sha384, &digest384);
    let plat_mac = compute_hashcheck_hmac(&[0xC3; PROOF_SIZE], TpmiAlgHash::Sha384, &digest384);

    let owner_tk =
        TpmtTkHashcheck::Hashcheck(Handle::RH_OWNER, Tpm2bDigest::new(&owner_mac).unwrap());
    let endorse_tk = TpmtTkHashcheck::Hashcheck(
        Handle::RH_ENDORSEMENT,
        Tpm2bDigest::new(&endorse_mac).unwrap(),
    );
    let plat_tk =
        TpmtTkHashcheck::Hashcheck(Handle::RH_PLATFORM, Tpm2bDigest::new(&plat_mac).unwrap());

    // All three tickets succeed while their hierarchies are enabled.
    for tk in [owner_tk, endorse_tk, plat_tk] {
        exec_sign_digest(&mut engine, h_restricted, b"", b"", &digest384, tk).unwrap();
    }

    // Disabling sh_enable rejects RH_OWNER tickets on both restricted and unrestricted keys,
    // while Endorsement and Platform tickets continue to succeed (Part 1 §11.5).
    engine.state_mut().nv.clear.sh_enable = false;
    for h in [h_restricted, h_unrestricted] {
        assert_eq!(
            exec_sign_digest(&mut engine, h, b"", b"", &digest384, owner_tk),
            Err(ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(3))))
        );
    }
    exec_sign_digest(&mut engine, h_restricted, b"", b"", &digest384, endorse_tk).unwrap();
    exec_sign_digest(&mut engine, h_restricted, b"", b"", &digest384, plat_tk).unwrap();

    // Disabling eh_enable rejects RH_ENDORSEMENT tickets.
    engine.state_mut().nv.clear.eh_enable = false;
    for h in [h_restricted, h_unrestricted] {
        assert_eq!(
            exec_sign_digest(&mut engine, h, b"", b"", &digest384, endorse_tk),
            Err(ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(3))))
        );
    }
    exec_sign_digest(&mut engine, h_restricted, b"", b"", &digest384, plat_tk).unwrap();

    // Disabling ph_enable rejects RH_PLATFORM tickets.
    engine.state_mut().ph_enable = false;
    for h in [h_restricted, h_unrestricted] {
        assert_eq!(
            exec_sign_digest(&mut engine, h, b"", b"", &digest384, plat_tk),
            Err(ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(3))))
        );
    }

    // Even with all base hierarchies disabled, unsupported FW/SVN-limited
    // hierarchy tickets must still fail consistently with FW_LIMITED /
    // SVN_LIMITED (not TICKET + P3).
    for (hierarchy, expected_rc) in [
        (
            Handle::RH_FW_OWNER,
            TpmRc::FW_LIMITED.with(Position::parameter(3)),
        ),
        (
            Handle::RH_FW_ENDORSEMENT,
            TpmRc::FW_LIMITED.with(Position::parameter(3)),
        ),
        (
            Handle::RH_FW_PLATFORM,
            TpmRc::FW_LIMITED.with(Position::parameter(3)),
        ),
        (
            Handle(Handle::RH_SVN_OWNER_BASE.0 + 1),
            TpmRc::SVN_LIMITED.with(Position::parameter(3)),
        ),
        (
            Handle(Handle::RH_SVN_ENDORSEMENT_BASE.0 + 1),
            TpmRc::SVN_LIMITED.with(Position::parameter(3)),
        ),
        (
            Handle(Handle::RH_SVN_PLATFORM_BASE.0 + 1),
            TpmRc::SVN_LIMITED.with(Position::parameter(3)),
        ),
    ] {
        let lim_tk =
            TpmtTkHashcheck::Hashcheck(hierarchy, Tpm2bDigest::new(&[0xAA; PROOF_SIZE]).unwrap());
        for h in [h_restricted, h_unrestricted] {
            assert_eq!(
                exec_sign_digest(&mut engine, h, b"", b"", &digest384, lim_tk),
                Err(ClientError::Tpm(expected_rc))
            );
        }
    }
}

fn make_hash_mldsa(
    handle: Handle,
    hierarchy: Handle,
    attrs: TpmaObject,
    parms: TpmsHashMldsaParms,
) -> (
    LoadedObject<CryptoBackend>,
    MldsaPublicKey<CryptoBackend>,
    NameBuf,
) {
    let mut rng = <CryptoBackend as Random>::Rng::default();
    let priv_key =
        MldsaPrivateKey::<CryptoBackend>::generate(&mut rng, parms.parameter_set).unwrap();
    let mut pk_buf: MldsaPubKeyBuffer = [0u8; TpmiMldsaParms::MAX_PUB_KEY_BYTES];
    let pk_2b = priv_key.public(&mut pk_buf).unwrap();
    let pub_key = MldsaPublicKey::<CryptoBackend>::load(parms.parameter_set, pk_2b)
        .unwrap()
        .unwrap();
    let pub_key_copy = MldsaPublicKey::<CryptoBackend>::load(parms.parameter_set, pk_2b)
        .unwrap()
        .unwrap();
    let name = NameBuf::Digest(TpmtHaBuf::Sha256([0x61; 32]));
    let obj = LoadedObject {
        handle,
        hierarchy,
        object_attributes: attrs,
        name_alg: TpmiAlgHash::Sha256,
        name: name.clone(),
        qualified_name: NameBuf::Empty,
        auth_value: AuthBuf::default(),
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key: ObjectKey::HashMldsa {
            parms,
            public: pub_key,
            private: Some(priv_key),
        },
    };
    (obj, pub_key_copy, name)
}

#[test]
fn hash_mldsa_sign_verify_context_and_tickets() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    state.nv.persistent.sh_proof = [0x22; PROOF_SIZE];
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    let digest256 = [0x3Au8; 32];
    let digest512 = [0x4Bu8; 64];
    let max_ctx = [0x99u8; TpmtSignature::MAX_CTX_BYTES];

    // 1. Unrestricted HashML-DSA-44/SHA-256 with empty, short, and 255-byte context.
    let h_unres = Handle(0x8000_0000);
    let (obj, pub_key, name) = make_hash_mldsa(
        h_unres,
        Handle::RH_OWNER,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH | TpmaObject::NO_DA,
        TpmsHashMldsaParms {
            parameter_set: TpmiMldsaParms::Mldsa44,
            hash_alg: TpmiAlgHash::Sha256,
        },
    );
    engine.state_mut().objects.insert(obj).unwrap();

    for ctx in [&[][..], b"app-ctx", &max_ctx[..]] {
        let sig =
            exec_sign_digest(&mut engine, h_unres, b"", ctx, &digest256, null_hashcheck()).unwrap();
        let OwnedSignature::HashMldsa {
            hash: sig_hash,
            signature: ref sig_bytes,
        } = sig
        else {
            panic!("expected HashMldsa signature");
        };
        assert_eq!(sig_hash, TpmiAlgHash::Sha256);
        assert_eq!(sig_bytes.len(), TpmiMldsaParms::Mldsa44.sig_bytes());
        assert!(pub_key.verify(ctx, &digest256, sig.as_tpmt()).unwrap());

        let ticket =
            exec_verify_digest(&mut engine, h_unres, ctx, &digest256, sig.as_tpmt()).unwrap();
        if ctx.is_empty() {
            assert_eq!(
                ticket,
                OwnedVerifiedTicket::DigestVerified {
                    hierarchy: Handle::RH_OWNER,
                    hash_alg: TpmiAlgHash::Sha256,
                    digest: compute_verified_hmac(
                        &[0x22; PROOF_SIZE],
                        TpmiAlgHash::Sha256,
                        &digest256,
                        &name,
                    ),
                }
            );
        } else {
            // Non-empty context cannot be bound into `TPM_ST_DIGEST_VERIFIED`,
            // so `TPM2_VerifyDigestSignature` returns a NULL `TPM_ST_VERIFIED`
            // ticket to preserve FIPS 204 §5.4 domain separation for
            // `TPM2_PolicyAuthorize()` (Part 3 §23.16.1, Errata v1 §2.5).
            assert_eq!(
                ticket,
                OwnedVerifiedTicket::Verified {
                    hierarchy: Handle::RH_NULL,
                    digest: Vec::new(),
                }
            );
        }

        // Wrong context on VerifyDigestSignature fails verification (SIGNATURE + P3).
        let wrong_ctx = if ctx.is_empty() {
            &b"other"[..]
        } else {
            &[][..]
        };
        assert_eq!(
            exec_verify_digest(&mut engine, h_unres, wrong_ctx, &digest256, sig.as_tpmt()),
            Err(TpmRc::SIGNATURE.with(Position::parameter(3)))
        );
    }

    // Wrong digest size -> SIZE + P2; wrong signature hash / scheme -> SCHEME + P3.
    assert_eq!(
        exec_sign_digest(
            &mut engine,
            h_unres,
            b"",
            b"ctx",
            &digest512,
            null_hashcheck()
        ),
        Err(ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(2))))
    );
    let sig = exec_sign_digest(
        &mut engine,
        h_unres,
        b"",
        b"ctx",
        &digest256,
        null_hashcheck(),
    )
    .unwrap();
    let OwnedSignature::HashMldsa {
        signature: ref sig_bytes,
        ..
    } = sig
    else {
        panic!("expected HashMldsa signature");
    };
    let wrong_hash_sig = OwnedSignature::HashMldsa {
        hash: TpmiAlgHash::Sha384,
        signature: sig_bytes.clone(),
    };
    assert_eq!(
        exec_verify_digest(
            &mut engine,
            h_unres,
            b"ctx",
            &digest256,
            wrong_hash_sig.as_tpmt()
        ),
        Err(TpmRc::SCHEME.with(Position::parameter(3)))
    );
    let pure_sig = OwnedSignature::Mldsa(sig_bytes.clone());
    assert_eq!(
        exec_verify_digest(&mut engine, h_unres, b"ctx", &digest256, pure_sig.as_tpmt()),
        Err(TpmRc::SCHEME.with(Position::parameter(3)))
    );

    // 2. Restricted HashML-DSA-87/SHA-512 requires a valid TPMT_TK_HASHCHECK ticket.
    let h_res = Handle(0x8000_0001);
    let (res_obj, res_pub, _) = make_hash_mldsa(
        h_res,
        Handle::RH_NULL,
        TpmaObject::RESTRICTED | TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        TpmsHashMldsaParms {
            parameter_set: TpmiMldsaParms::Mldsa87,
            hash_alg: TpmiAlgHash::Sha512,
        },
    );
    engine.state_mut().objects.insert(res_obj).unwrap();

    assert_eq!(
        exec_sign_digest(
            &mut engine,
            h_res,
            b"",
            b"r-ctx",
            &digest512,
            null_hashcheck()
        ),
        Err(ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(3))))
    );
    let mac = compute_hashcheck_hmac(&[0x22; PROOF_SIZE], TpmiAlgHash::Sha512, &digest512);
    let ticket = TpmtTkHashcheck::Hashcheck(Handle::RH_OWNER, Tpm2bDigest::new(&mac).unwrap());
    let res_sig = exec_sign_digest(&mut engine, h_res, b"", b"r-ctx", &digest512, ticket).unwrap();
    assert!(
        res_pub
            .verify(b"r-ctx", &digest512, res_sig.as_tpmt())
            .unwrap()
    );
    assert_eq!(
        exec_verify_digest(&mut engine, h_res, b"r-ctx", &digest512, res_sig.as_tpmt()).unwrap(),
        OwnedVerifiedTicket::Verified {
            hierarchy: Handle::RH_NULL,
            digest: Vec::new(),
        }
    );
}

fn make_ed25519(
    handle: Handle,
    hierarchy: Handle,
    attrs: TpmaObject,
    scheme: TpmtEccScheme,
) -> (
    LoadedObject<CryptoBackend>,
    EccPublicKey<CryptoBackend>,
    NameBuf,
) {
    let mut rng = <CryptoBackend as Random>::Rng::default();
    let priv_key =
        EccPrivateKey::<CryptoBackend>::generate(&mut rng, TpmEccCurve::Curve25519, Some(scheme))
            .unwrap();
    let mut x_buf: EccCoordBuffer = [0u8; TpmEccCurve::MAX_ECC_KEY_BYTES];
    let mut y_buf: EccCoordBuffer = [0u8; TpmEccCurve::MAX_ECC_KEY_BYTES];
    let pt = priv_key.point(&mut x_buf, &mut y_buf).unwrap();
    let pub_key = EccPublicKey::<CryptoBackend>::load(TpmEccCurve::Curve25519, Some(scheme), pt)
        .unwrap()
        .unwrap();
    let pub_key_copy =
        EccPublicKey::<CryptoBackend>::load(TpmEccCurve::Curve25519, Some(scheme), pt)
            .unwrap()
            .unwrap();
    let name = NameBuf::Digest(TpmtHaBuf::Sha256([0x51; 32]));
    let obj = LoadedObject {
        handle,
        hierarchy,
        object_attributes: attrs,
        name_alg: TpmiAlgHash::Sha256,
        name: name.clone(),
        qualified_name: NameBuf::Empty,
        auth_value: AuthBuf::default(),
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key: ObjectKey::Ecc {
            parms: TpmsEccParms {
                symmetric: None,
                scheme: Some(scheme),
                curve_id: TpmEccCurve::Curve25519,
                kdf: None,
            },
            public: pub_key,
            private: Some(priv_key),
        },
    };
    (obj, pub_key_copy, name)
}

#[test]
fn hash_eddsa_curve25519_sign_verify_and_tickets() {
    let mut platform = CryptoPlatform;
    let mut state = State::default();
    state.nv.persistent.sh_proof = [0x33; PROOF_SIZE];
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear);

    let prehash512 = [0x6Cu8; 64];

    // 1. Unrestricted HashEdDSA on Curve25519.
    let h_ph = Handle(0x8000_0000);
    let (obj, pub_key, name) = make_ed25519(
        h_ph,
        Handle::RH_OWNER,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH | TpmaObject::NO_DA,
        TpmtEccScheme::HashEddsa,
    );
    engine.state_mut().objects.insert(obj).unwrap();

    let sig = exec_sign_digest(&mut engine, h_ph, b"", b"", &prehash512, null_hashcheck()).unwrap();
    let OwnedSignature::HashEddsa(ref sig_bytes) = sig else {
        panic!("expected HashEddsa signature");
    };
    assert_eq!(sig_bytes.len(), 64);
    assert!(pub_key.verify(&prehash512, sig.as_tpmt()).unwrap());

    assert_eq!(
        exec_verify_digest(&mut engine, h_ph, b"", &prehash512, sig.as_tpmt()).unwrap(),
        OwnedVerifiedTicket::DigestVerified {
            hierarchy: Handle::RH_OWNER,
            hash_alg: TpmiAlgHash::Sha512,
            digest: compute_verified_hmac(
                &[0x33; PROOF_SIZE],
                TpmiAlgHash::Sha512,
                &prehash512,
                &name,
            ),
        }
    );

    // Non-empty context -> VALUE + P1; wrong prehash length -> SIZE + P2;
    // tampered signature -> SIGNATURE + P3.
    assert_eq!(
        exec_sign_digest(
            &mut engine,
            h_ph,
            b"",
            b"ctx",
            &prehash512,
            null_hashcheck()
        ),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
    );
    assert_eq!(
        exec_verify_digest(&mut engine, h_ph, b"ctx", &prehash512, sig.as_tpmt()),
        Err(TpmRc::VALUE.with(Position::parameter(1)))
    );
    assert_eq!(
        exec_sign_digest(&mut engine, h_ph, b"", b"", &[0u8; 32], null_hashcheck()),
        Err(ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(2))))
    );
    let mut bad_bytes = sig_bytes.clone();
    bad_bytes[0] ^= 0x01;
    assert_eq!(
        exec_verify_digest(
            &mut engine,
            h_ph,
            b"",
            &prehash512,
            OwnedSignature::HashEddsa(bad_bytes).as_tpmt(),
        ),
        Err(TpmRc::SIGNATURE.with(Position::parameter(3)))
    );

    // 2. Restricted HashEdDSA requires a valid SHA-512 TPMT_TK_HASHCHECK ticket.
    let h_res = Handle(0x8000_0001);
    let (res_obj, res_pub, _) = make_ed25519(
        h_res,
        Handle::RH_OWNER,
        TpmaObject::RESTRICTED | TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        TpmtEccScheme::HashEddsa,
    );
    engine.state_mut().objects.insert(res_obj).unwrap();

    assert_eq!(
        exec_sign_digest(&mut engine, h_res, b"", b"", &prehash512, null_hashcheck()),
        Err(ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(3))))
    );
    let mac = compute_hashcheck_hmac(&[0x33; PROOF_SIZE], TpmiAlgHash::Sha512, &prehash512);
    let tk = TpmtTkHashcheck::Hashcheck(Handle::RH_OWNER, Tpm2bDigest::new(&mac).unwrap());
    let res_sig = exec_sign_digest(&mut engine, h_res, b"", b"", &prehash512, tk).unwrap();
    assert!(res_pub.verify(&prehash512, res_sig.as_tpmt()).unwrap());

    // 3. Pure EdDSA is not a digest-signing scheme -> SCHEME + H1 on both commands.
    let h_pure = Handle(0x8000_0002);
    let (pure_obj, _, _) = make_ed25519(
        h_pure,
        Handle::RH_OWNER,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        TpmtEccScheme::Eddsa,
    );
    engine.state_mut().objects.insert(pure_obj).unwrap();
    assert_eq!(
        exec_sign_digest(&mut engine, h_pure, b"", b"", &prehash512, null_hashcheck()),
        Err(ClientError::Tpm(TpmRc::SCHEME.with(Position::handle(1))))
    );
    assert_eq!(
        exec_verify_digest(&mut engine, h_pure, b"", &prehash512, sig.as_tpmt()),
        Err(TpmRc::SCHEME.with(Position::handle(1)))
    );
}

#[test]
fn rsa_and_sm2_sign_and_verify_digest() {
    struct RsaSm2Crypto;

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct MockRsaPub([u8; 256]);
    struct MockRsaPriv {
        public: MockRsaPub,
        prime: [u8; 128],
    }

    impl PrivateKey<256, 128, RsaSm2Crypto, u32> for MockRsaPriv {
        type PublicKey = MockRsaPub;

        fn generate(rng: &mut common::TestRng, _: u32) -> Result<Self, CryptoError> {
            let mut modulus = [0u8; 256];
            let mut prime = [0u8; 128];
            rng.fill_bytes(&mut modulus)?;
            rng.fill_bytes(&mut prime)?;
            modulus[0] |= 0x80;
            modulus[255] |= 1;
            Ok(Self {
                public: MockRsaPub(modulus),
                prime,
            })
        }
        fn generate_deterministic(drbg: &mut common::TestRng, e: u32) -> Result<Self, CryptoError> {
            Self::generate(drbg, e)
        }
        fn load(public: MockRsaPub, prime: &[u8; 128]) -> Result<Option<Self>, CryptoError> {
            Ok(Some(Self {
                public,
                prime: *prime,
            }))
        }
        fn store(&self, out: &mut [u8; 128]) -> Result<(), CryptoError> {
            *out = self.prime;
            Ok(())
        }
        fn as_public(&self) -> &MockRsaPub {
            &self.public
        }
        fn load_public(_: u32, modulus: &[u8; 256]) -> Result<Option<MockRsaPub>, CryptoError> {
            Ok(Some(MockRsaPub(*modulus)))
        }
        fn store_public(public: &MockRsaPub, out: &mut [u8; 256]) -> Result<(), CryptoError> {
            *out = public.0;
            Ok(())
        }
    }

    fn mock_rsa_sig(domain: &[u8], modulus: &[u8; 256], digest: TpmtHa<'_>, out: &mut [u8; 256]) {
        let alg = Alg::from(digest.hash_alg()).id().to_be_bytes();
        out.fill(0);
        let _ = hash::<CryptoBackend>(
            TpmiAlgHash::Sha256,
            &[domain, modulus, &alg, digest.digest()],
            &mut out[..32],
        )
        .unwrap();
    }

    impl RsaKey<256, 128, RsaSm2Crypto> for MockRsaPriv {
        fn exponent(_: &MockRsaPub) -> u32 {
            65537
        }
        fn raw_encrypt(
            _: &MockRsaPub,
            _: &[u8; 256],
            _: &mut [u8; 256],
        ) -> Result<Option<()>, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn raw_decrypt(
            &self,
            _: &mut common::TestRng,
            _: &[u8; 256],
            _: &mut [u8; 256],
        ) -> Result<Option<()>, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn oaep_encrypt(
            _: &MockRsaPub,
            _: &mut common::TestRng,
            _: TpmiAlgHash,
            _: &[u8],
            _: &[u8],
            _: &mut [u8; 256],
        ) -> Result<Option<()>, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn oaep_decrypt(
            &self,
            _: &mut common::TestRng,
            _: TpmiAlgHash,
            _: &[u8],
            _: &[u8; 256],
            _: &mut [u8; 256],
        ) -> Result<Option<usize>, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn rsaes_encrypt(
            _: &MockRsaPub,
            _: &mut common::TestRng,
            _: &[u8],
            _: &mut [u8; 256],
        ) -> Result<Option<()>, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn rsaes_decrypt(
            &self,
            _: &mut common::TestRng,
            _: &[u8; 256],
            _: &mut [u8; 256],
        ) -> Result<Option<usize>, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn rsassa_sign(
            &self,
            _: &mut common::TestRng,
            digest: TpmtHa<'_>,
            out: &mut [u8; 256],
        ) -> Result<(), CryptoError> {
            mock_rsa_sig(b"RSASSA", &self.public.0, digest, out);
            Ok(())
        }
        fn rsassa_verify(
            public: &MockRsaPub,
            digest: TpmtHa<'_>,
            sig: &[u8; 256],
        ) -> Result<bool, CryptoError> {
            let mut expected = [0u8; 256];
            mock_rsa_sig(b"RSASSA", &public.0, digest, &mut expected);
            Ok(sig == &expected)
        }
        fn rsapss_sign(
            &self,
            _: &mut common::TestRng,
            digest: TpmtHa<'_>,
            out: &mut [u8; 256],
        ) -> Result<(), CryptoError> {
            mock_rsa_sig(b"RSAPSS", &self.public.0, digest, out);
            Ok(())
        }
        fn rsapss_verify(
            public: &MockRsaPub,
            digest: TpmtHa<'_>,
            sig: &[u8; 256],
        ) -> Result<bool, CryptoError> {
            let mut expected = [0u8; 256];
            mock_rsa_sig(b"RSAPSS", &public.0, digest, &mut expected);
            Ok(sig == &expected)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct MockSm2Pub([u8; 64]);
    struct MockSm2Priv {
        public: MockSm2Pub,
        scalar: [u8; 32],
    }

    impl PrivateKey<64, 32, RsaSm2Crypto> for MockSm2Priv {
        type PublicKey = MockSm2Pub;

        fn generate(rng: &mut common::TestRng, _: ()) -> Result<Self, CryptoError> {
            let mut point = [0u8; 64];
            let mut scalar = [0u8; 32];
            rng.fill_bytes(&mut point)?;
            rng.fill_bytes(&mut scalar)?;
            Ok(Self {
                public: MockSm2Pub(point),
                scalar,
            })
        }
        fn generate_deterministic(drbg: &mut common::TestRng, _: ()) -> Result<Self, CryptoError> {
            Self::generate(drbg, ())
        }
        fn load(public: MockSm2Pub, scalar: &[u8; 32]) -> Result<Option<Self>, CryptoError> {
            Ok(Some(Self {
                public,
                scalar: *scalar,
            }))
        }
        fn store(&self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
            *out = self.scalar;
            Ok(())
        }
        fn as_public(&self) -> &MockSm2Pub {
            &self.public
        }
        fn load_public(_: (), point: &[u8; 64]) -> Result<Option<MockSm2Pub>, CryptoError> {
            Ok(Some(MockSm2Pub(*point)))
        }
        fn store_public(public: &MockSm2Pub, out: &mut [u8; 64]) -> Result<(), CryptoError> {
            *out = public.0;
            Ok(())
        }
    }

    impl EccCurve<32, 64, RsaSm2Crypto> for MockSm2Priv {
        fn ecdh(
            &self,
            _: &MockSm2Pub,
            _: &mut [u8; 32],
            _: &mut [u8; 32],
        ) -> Result<Option<()>, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn sign(
            &self,
            _: &mut common::TestRng,
            _: &[u8],
            _: &mut [u8; 32],
            _: &mut [u8; 32],
        ) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn verify(
            _: &MockSm2Pub,
            _: &[u8],
            _: &[u8; 32],
            _: &[u8; 32],
        ) -> Result<bool, CryptoError> {
            Err(CryptoError::Unsupported)
        }
        const SM2_SUPPORTED: bool = true;

        fn sm2_sign(
            &self,
            _: &mut common::TestRng,
            e: &[u8],
            out_r: &mut [u8; 32],
            out_s: &mut [u8; 32],
        ) -> Result<(), CryptoError> {
            let _ =
                hash::<CryptoBackend>(TpmiAlgHash::Sha256, &[b"SM2-R", &self.public.0, e], out_r)?;
            let _ =
                hash::<CryptoBackend>(TpmiAlgHash::Sha256, &[b"SM2-S", &self.public.0, e], out_s)?;
            Ok(())
        }
        fn sm2_verify(
            public: &MockSm2Pub,
            e: &[u8],
            sig_r: &[u8; 32],
            sig_s: &[u8; 32],
        ) -> Result<bool, CryptoError> {
            let mut r = [0u8; 32];
            let mut s = [0u8; 32];
            let _ = hash::<CryptoBackend>(TpmiAlgHash::Sha256, &[b"SM2-R", &public.0, e], &mut r)?;
            let _ = hash::<CryptoBackend>(TpmiAlgHash::Sha256, &[b"SM2-S", &public.0, e], &mut s)?;
            Ok(sig_r == &r && sig_s == &s)
        }
    }

    impl Random for RsaSm2Crypto {
        type Rng = common::TestRng;
        type Drbg = common::TestRng;
    }
    impl Hash for RsaSm2Crypto {
        type Sha1 = !;
        type Sha256 = <CryptoBackend as Hash>::Sha256;
        type Sha384 = <CryptoBackend as Hash>::Sha384;
        type Sha512 = <CryptoBackend as Hash>::Sha512;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Hmac for RsaSm2Crypto {
        type Sha1 = !;
        type Sha256 = <CryptoBackend as Hmac>::Sha256;
        type Sha384 = <CryptoBackend as Hmac>::Sha384;
        type Sha512 = <CryptoBackend as Hmac>::Sha512;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Cmac for RsaSm2Crypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Symmetric for RsaSm2Crypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Rsa for RsaSm2Crypto {
        type Rsa1024 = !;
        type Rsa2048 = MockRsaPriv;
        type Rsa3072 = !;
        type Rsa4096 = !;
    }
    impl Ecc for RsaSm2Crypto {
        type NistP192 = !;
        type NistP224 = !;
        type NistP256 = MockSm2Priv;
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
    impl Mldsa for RsaSm2Crypto {
        type Mldsa44 = !;
        type Mldsa65 = !;
        type Mldsa87 = !;
    }
    impl Mlkem for RsaSm2Crypto {
        type Mlkem512 = !;
        type Mlkem768 = !;
        type Mlkem1024 = !;
    }
    impl Crypto for RsaSm2Crypto {
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            a == b
        }
    }

    #[derive(Default)]
    struct RsaSm2Platform;
    impl Platform for RsaSm2Platform {
        type Crypto = RsaSm2Crypto;
        type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
        type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 8>;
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

    let mut platform = RsaSm2Platform;
    let mut state = State::<RsaSm2Platform>::default();
    state.nv.persistent.sh_proof = [0x44; PROOF_SIZE];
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

    let mut rng = common::TestRng::default();
    let make_rsa = |rng: &mut common::TestRng,
                    handle: Handle,
                    attrs: TpmaObject,
                    scheme: Option<TpmtRsaScheme>,
                    name_byte: u8| {
        let priv_key =
            RsaPrivateKey::<RsaSm2Crypto>::generate(rng, TpmiRsaKeyBits::Rsa2048, 0).unwrap();
        let mut mod_buf: RsaModulusBuffer = [0u8; TpmiRsaKeyBits::MAX_PUB_KEY_BYTES];
        let modulus = priv_key.modulus(&mut mod_buf).unwrap();
        let pub_key = RsaPublicKey::<RsaSm2Crypto>::load(TpmiRsaKeyBits::Rsa2048, 0, modulus)
            .unwrap()
            .unwrap();
        let name = NameBuf::Digest(TpmtHaBuf::Sha256([name_byte; 32]));
        let obj = LoadedObject {
            handle,
            hierarchy: Handle::RH_OWNER,
            object_attributes: attrs,
            name_alg: TpmiAlgHash::Sha256,
            name: name.clone(),
            qualified_name: NameBuf::Empty,
            auth_value: AuthBuf::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Rsa {
                parms: TpmsRsaParms {
                    symmetric: None,
                    scheme,
                    key_bits: TpmiRsaKeyBits::Rsa2048,
                    exponent: 0,
                },
                public: pub_key,
                private: Some(priv_key),
            },
        };
        (obj, name)
    };

    let digest256 = [0x11u8; 32];
    let digest384 = [0x22u8; 48];

    // 1. RSA RSASSA-SHA256 sign + verify + DigestVerified ticket.
    let h_rsassa = Handle(0x8000_0000);
    let (rsassa_obj, rsassa_name) = make_rsa(
        &mut rng,
        h_rsassa,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        Some(TpmtRsaScheme::Rsassa(TpmiAlgHash::Sha256)),
        0xA1,
    );
    engine.state_mut().objects.insert(rsassa_obj).unwrap();

    let rsassa_sig = exec_sign_digest(
        &mut engine,
        h_rsassa,
        b"",
        b"",
        &digest256,
        null_hashcheck(),
    )
    .unwrap();
    let OwnedSignature::Rsassa {
        hash: sig_hash,
        sig: ref sig_bytes,
    } = rsassa_sig
    else {
        panic!("expected RSASSA signature");
    };
    assert_eq!(sig_hash, TpmiAlgHash::Sha256);
    assert_eq!(sig_bytes.len(), 256);
    assert_eq!(
        exec_verify_digest(&mut engine, h_rsassa, b"", &digest256, rsassa_sig.as_tpmt()).unwrap(),
        OwnedVerifiedTicket::DigestVerified {
            hierarchy: Handle::RH_OWNER,
            hash_alg: TpmiAlgHash::Sha256,
            digest: compute_verified_hmac(
                &[0x44; PROOF_SIZE],
                TpmiAlgHash::Sha256,
                &digest256,
                &rsassa_name,
            ),
        }
    );

    // Non-empty context -> VALUE + P1; wrong digest size -> SIZE + P2; tampered -> SIGNATURE + P3.
    assert_eq!(
        exec_sign_digest(
            &mut engine,
            h_rsassa,
            b"",
            b"ctx",
            &digest256,
            null_hashcheck()
        ),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
    );
    assert_eq!(
        exec_sign_digest(
            &mut engine,
            h_rsassa,
            b"",
            b"",
            &digest384,
            null_hashcheck()
        ),
        Err(ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(2))))
    );
    let mut bad_rsa = sig_bytes.clone();
    bad_rsa[0] ^= 0xFF;
    assert_eq!(
        exec_verify_digest(
            &mut engine,
            h_rsassa,
            b"",
            &digest256,
            OwnedSignature::Rsassa {
                hash: TpmiAlgHash::Sha256,
                sig: bad_rsa,
            }
            .as_tpmt(),
        ),
        Err(TpmRc::SIGNATURE.with(Position::parameter(3)))
    );

    // 2. Restricted RSA RSAPSS-SHA384 requires TPMT_TK_HASHCHECK and rejects
    // RSASSA signatures with SCHEME + P3.
    let h_rsapss = Handle(0x8000_0001);
    let (rsapss_obj, rsapss_name) = make_rsa(
        &mut rng,
        h_rsapss,
        TpmaObject::RESTRICTED | TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        Some(TpmtRsaScheme::Rsapss(TpmiAlgHash::Sha384)),
        0xA2,
    );
    engine.state_mut().objects.insert(rsapss_obj).unwrap();

    assert_eq!(
        exec_sign_digest(
            &mut engine,
            h_rsapss,
            b"",
            b"",
            &digest384,
            null_hashcheck()
        ),
        Err(ClientError::Tpm(TpmRc::TICKET.with(Position::parameter(3))))
    );
    let pss_mac = compute_hashcheck_hmac(&[0x44; PROOF_SIZE], TpmiAlgHash::Sha384, &digest384);
    let pss_tk = TpmtTkHashcheck::Hashcheck(Handle::RH_OWNER, Tpm2bDigest::new(&pss_mac).unwrap());
    let rsapss_sig = exec_sign_digest(&mut engine, h_rsapss, b"", b"", &digest384, pss_tk).unwrap();
    assert_eq!(
        exec_verify_digest(&mut engine, h_rsapss, b"", &digest384, rsapss_sig.as_tpmt()).unwrap(),
        OwnedVerifiedTicket::DigestVerified {
            hierarchy: Handle::RH_OWNER,
            hash_alg: TpmiAlgHash::Sha384,
            digest: compute_verified_hmac(
                &[0x44; PROOF_SIZE],
                TpmiAlgHash::Sha384,
                &digest384,
                &rsapss_name,
            ),
        }
    );
    assert_eq!(
        exec_verify_digest(&mut engine, h_rsapss, b"", &digest384, rsassa_sig.as_tpmt()),
        Err(TpmRc::SCHEME.with(Position::parameter(3)))
    );

    // Non-signing RSA scheme (OAEP) -> SCHEME + H1 on both commands.
    let h_oaep = Handle(0x8000_0002);
    let (oaep_obj, _) = make_rsa(
        &mut rng,
        h_oaep,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        Some(TpmtRsaScheme::Oaep(TpmiAlgHash::Sha256)),
        0xA3,
    );
    engine.state_mut().objects.insert(oaep_obj).unwrap();
    assert_eq!(
        exec_sign_digest(&mut engine, h_oaep, b"", b"", &digest256, null_hashcheck()),
        Err(ClientError::Tpm(TpmRc::SCHEME.with(Position::handle(1))))
    );
    assert_eq!(
        exec_verify_digest(&mut engine, h_oaep, b"", &digest256, rsassa_sig.as_tpmt()),
        Err(TpmRc::SCHEME.with(Position::handle(1)))
    );

    // 3. ECC SM2-SHA256 sign + verify + DigestVerified ticket
    // (context must be empty, Part 3 §20.1).
    let h_sm2 = Handle(0x8000_0003);
    let sm2_scheme = Some(TpmtEccScheme::Sm2(TpmiAlgHash::Sha256));
    let sm2_priv =
        EccPrivateKey::<RsaSm2Crypto>::generate(&mut rng, TpmEccCurve::NistP256, sm2_scheme)
            .unwrap();
    let mut x_buf: EccCoordBuffer = [0u8; TpmEccCurve::MAX_ECC_KEY_BYTES];
    let mut y_buf: EccCoordBuffer = [0u8; TpmEccCurve::MAX_ECC_KEY_BYTES];
    let sm2_pt = sm2_priv.point(&mut x_buf, &mut y_buf).unwrap();
    let sm2_pub = EccPublicKey::<RsaSm2Crypto>::load(TpmEccCurve::NistP256, sm2_scheme, sm2_pt)
        .unwrap()
        .unwrap();
    let sm2_name = NameBuf::Digest(TpmtHaBuf::Sha256([0xA4; 32]));
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_sm2,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: sm2_name.clone(),
            qualified_name: NameBuf::Empty,
            auth_value: AuthBuf::default(),
            auth_policy: Default::default(),
            seed_value: Default::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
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

    let sm2_sig =
        exec_sign_digest(&mut engine, h_sm2, b"", b"", &digest256, null_hashcheck()).unwrap();
    let OwnedSignature::Sm2 {
        hash: sm2_hash,
        ref r,
        ref s,
    } = sm2_sig
    else {
        panic!("expected SM2 signature");
    };
    assert_eq!(sm2_hash, TpmiAlgHash::Sha256);
    assert_eq!(
        exec_verify_digest(&mut engine, h_sm2, b"", &digest256, sm2_sig.as_tpmt()).unwrap(),
        OwnedVerifiedTicket::DigestVerified {
            hierarchy: Handle::RH_OWNER,
            hash_alg: TpmiAlgHash::Sha256,
            digest: compute_verified_hmac(
                &[0x44; PROOF_SIZE],
                TpmiAlgHash::Sha256,
                &digest256,
                &sm2_name,
            ),
        }
    );
    // SM2 forbids non-empty context on SignDigest/VerifyDigestSignature (Part 3 §20.1).
    assert_eq!(
        exec_sign_digest(&mut engine, h_sm2, b"", b"id", &digest256, null_hashcheck()),
        Err(ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(1))))
    );
    assert_eq!(
        exec_verify_digest(&mut engine, h_sm2, b"id", &digest256, sm2_sig.as_tpmt()),
        Err(TpmRc::VALUE.with(Position::parameter(1)))
    );
    // ECDSA signature rejected on SM2 key with SCHEME + P3.
    let ecdsa_wrong = OwnedSignature::Ecdsa {
        hash: TpmiAlgHash::Sha256,
        r: r.clone(),
        s: s.clone(),
    };
    assert_eq!(
        exec_verify_digest(&mut engine, h_sm2, b"", &digest256, ecdsa_wrong.as_tpmt()),
        Err(TpmRc::SCHEME.with(Position::parameter(3)))
    );

    // Unsupported embedded hash in `cmd.signature` returns HASH + P3 during
    // parameter unmarshaling (before context/digest/scheme checks), whereas a
    // supported mismatched hash returns SCHEME + P3.
    let sha1_rsa = OwnedSignature::Rsassa {
        hash: TpmiAlgHash::Sha1,
        sig: sig_bytes.clone(),
    };
    assert_eq!(
        exec_verify_digest(
            &mut engine,
            h_rsassa,
            b"bad-ctx",
            &[0u8; 1],
            sha1_rsa.as_tpmt()
        ),
        Err(TpmRc::HASH.with(Position::parameter(3)))
    );
    let sha384_rsa = OwnedSignature::Rsassa {
        hash: TpmiAlgHash::Sha384,
        sig: sig_bytes.clone(),
    };
    assert_eq!(
        exec_verify_digest(&mut engine, h_rsassa, b"", &digest256, sha384_rsa.as_tpmt()),
        Err(TpmRc::SCHEME.with(Position::parameter(3)))
    );
    let sm3_sm2 = OwnedSignature::Sm2 {
        hash: TpmiAlgHash::Sm3_256,
        r: r.clone(),
        s: s.clone(),
    };
    assert_eq!(
        exec_verify_digest(&mut engine, h_sm2, b"bad-ctx", &[0u8; 1], sm3_sm2.as_tpmt()),
        Err(TpmRc::HASH.with(Position::parameter(3)))
    );
}

#[test]
fn verify_digest_signature_validates_signature_hash_alg_before_command_actions() {
    // `common::TestPlatform` binds all `Hash` types to `!`, so any signature
    // carrying a `TPMI_ALG_HASH` must fail with `TPM_RC_HASH + P3` immediately
    // after parameter unmarshaling—before object attribute, key type, or scheme
    // checks—while hashless signatures proceed to object checks.
    let mut platform = common::TestPlatform::default();
    let mut state = State::<common::TestPlatform>::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    common::startup(&mut engine, TpmSu::Clear).unwrap();

    // 1. Non-signing key (would fail with ATTRIBUTES + H1).
    let h_no_sign = Handle(0x8000_0000);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_no_sign,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::default(),
            qualified_name: NameBuf::Empty,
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

    // 2. SYMCIPHER key with SIGN_ENCRYPT (would fail with KEY + H1).
    let h_sym = Handle(0x8000_0001);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_sym,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::default(),
            qualified_name: NameBuf::Empty,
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

    // 3. KeyedHash signing key (would fail with SCHEME + H1).
    let h_kh = Handle(0x8000_0002);
    engine
        .state_mut()
        .objects
        .insert(LoadedObject {
            handle: h_kh,
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::default(),
            qualified_name: NameBuf::Empty,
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

    let hmac_bytes = [0x11u8; 32];
    let rsa_bytes = [0x22u8; 16];
    let ecc_coord = [0x33u8; 32];
    let mldsa_bytes = [0x44u8; 16];
    let eddsa_bytes = [0x55u8; 64];

    let hashed_sigs = [
        TpmtSignature::Hmac(TpmtHa::Sha256(&hmac_bytes)),
        TpmtSignature::Rsassa(TpmsSignatureRsa {
            hash: TpmiAlgHash::Sha1,
            sig: Tpm2bPublicKeyRsa::new(&rsa_bytes).unwrap(),
        }),
        TpmtSignature::Rsapss(TpmsSignatureRsa {
            hash: TpmiAlgHash::Sha256,
            sig: Tpm2bPublicKeyRsa::new(&rsa_bytes).unwrap(),
        }),
        TpmtSignature::Ecdsa(TpmsSignatureEcc {
            hash: TpmiAlgHash::Sha384,
            signature_r: Tpm2bEccParameter::new(&ecc_coord).unwrap(),
            signature_s: Tpm2bEccParameter::new(&ecc_coord).unwrap(),
        }),
        TpmtSignature::Ecdaa(TpmsSignatureEcc {
            hash: TpmiAlgHash::Sha512,
            signature_r: Tpm2bEccParameter::new(&ecc_coord).unwrap(),
            signature_s: Tpm2bEccParameter::new(&ecc_coord).unwrap(),
        }),
        TpmtSignature::Sm2(TpmsSignatureEcc {
            hash: TpmiAlgHash::Sm3_256,
            signature_r: Tpm2bEccParameter::new(&ecc_coord).unwrap(),
            signature_s: Tpm2bEccParameter::new(&ecc_coord).unwrap(),
        }),
        TpmtSignature::Ecschnorr(TpmsSignatureEcc {
            hash: TpmiAlgHash::Sha3_256,
            signature_r: Tpm2bEccParameter::new(&ecc_coord).unwrap(),
            signature_s: Tpm2bEccParameter::new(&ecc_coord).unwrap(),
        }),
        TpmtSignature::HashMldsa(TpmsSignatureHashMldsa {
            hash: TpmiAlgHash::Sha3_512,
            signature: Tpm2bSignatureMldsa::new(&mldsa_bytes).unwrap(),
        }),
    ];

    for handle in [h_no_sign, h_sym, h_kh] {
        for sig in hashed_sigs {
            assert_eq!(
                exec_verify_digest(&mut engine, handle, b"ctx", &[0u8; 1], sig),
                Err(TpmRc::HASH.with(Position::parameter(3))),
                "expected HASH + P3 for {sig:?} on {handle:?}"
            );
        }
    }

    // Hashless signature variants bypass the `TPMI_ALG_HASH` check and reach
    // the object checks normally.
    let hashless_sigs = [
        TpmtSignature::Mldsa(Tpm2bSignatureMldsa::new(&mldsa_bytes).unwrap()),
        TpmtSignature::Eddsa(Tpm2bSignatureEddsa::new(&eddsa_bytes).unwrap()),
        TpmtSignature::HashEddsa(Tpm2bSignatureEddsa::new(&eddsa_bytes).unwrap()),
    ];
    for sig in hashless_sigs {
        assert_eq!(
            exec_verify_digest(&mut engine, h_no_sign, b"", &[0u8; 32], sig),
            Err(TpmRc::ATTRIBUTES.with(Position::handle(1)))
        );
        assert_eq!(
            exec_verify_digest(&mut engine, h_sym, b"", &[0u8; 32], sig),
            Err(TpmRc::KEY.with(Position::handle(1)))
        );
        assert_eq!(
            exec_verify_digest(&mut engine, h_kh, b"", &[0u8; 32], sig),
            Err(TpmRc::SCHEME.with(Position::handle(1)))
        );
    }
}
