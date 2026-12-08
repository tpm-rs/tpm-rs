use common::marshal_to_slice;

use tpm2::{Marshal, Unmarshal};
mod common;

use common::{
    FakePlatform, FakeStorage, FakeTimer, RealCryptoEngine, RealCryptoPlatform, RealCryptoState,
    TestCryptoProvider,
};
use hex_literal::hex;
use tpm2::commands::{Command, Response, UnmarshalResponse};
use tpm2::crypto::backend::Random;
use tpm2::crypto::{
    EccCoordBuffer, EccPrivateKey, MAX_ECC_COORD_BYTES, RsaModulusBuffer, RsaPrimeBuffer,
    RsaPrivateKey,
};
use tpm2::errors::TpmRc;
use tpm2::{
    AlgSym, EntityHandle, Name, ObjectHandle, PublicParmsAndId, Tpm2bAuth, Tpm2bData, Tpm2bDigest,
    Tpm2bEncryptedSecret, Tpm2bNonce, TpmaObject, TpmaSession, TpmiAlgCipherMode, TpmiAlgHash,
    TpmiAlgSymMode, TpmsAuthCommand, TpmsRsaParms, TpmtPublic, TpmtSymDefObject,
};
use tpm2::{Handle, TpmCc, TpmSe};
use tpm2_engine::handler::TransientObject;
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, State};

fn leak_bytes(bytes: &[u8]) -> &'static [u8] {
    std::vec::Vec::leak(bytes.to_vec())
}

fn setup_tpm<'a, 'b>(
    platform: &'a mut RealCryptoPlatform<'b>,
    state: &'a mut RealCryptoState<'b>,
) -> RealCryptoEngine<'a, 'b> {
    let mut tpm = Engine::init(platform, state);
    tpm.init_storage();
    tpm.state_mut().nv_available = true;
    tpm.state_mut().locality = 0;
    tpm.state_mut().g_nv_ok = true;

    // Startup
    let startup_request = hex!("8001 0000000c 00000144 0000");
    let mut startup_response = [0u8; MAX_RESPONSE_SIZE];
    tpm.execute_command(
        tpm2::Locality::ZERO,
        &startup_request[..],
        &mut startup_response,
    );
    tpm
}

/// `TPM2_PolicyCommandCode(TPM_CC_Duplicate)` policy digest (SHA-256), used as the authPolicy of
/// the test objects: the DUP role of `TPM2_Duplicate` always requires a policy session in the C
/// reference (`IsPolicySessionRequired`), so the objects must carry a satisfiable policy.
const DUP_POLICY_DIGEST: [u8; 32] =
    hex!("bef56b8c1cc84e11edd717528d2cd99356bd2bbf8f015209c3f84aeeaba8e8a2");

/// Starts a policy session with `auth_hash`, runs `PolicyCommandCode(TPM_CC_Duplicate)` on it,
/// and returns the authorization that uses it for `TPM2_Duplicate`.
///
/// This is a separate, non-generic function so that the generic bounds of
/// [`execute_tpm_command`] do not interfere with resolving the bounds for these commands.
fn start_duplicate_policy_session(
    tpm: &mut RealCryptoEngine<'_, '_>,
    auth_hash: TpmiAlgHash,
) -> Result<TpmsAuthCommand<'static>, u32> {
    use tpm2::commands::{PolicyCommandCode, StartAuthSession};
    let session = execute_tpm_command_raw(
        tpm,
        &StartAuthSession {
            tpm_key: None,
            bind: EntityHandle::Handle(Handle::RH_NULL),
            nonce_caller: Tpm2bNonce::from_bytes(&[0x5A; 16]).unwrap(),
            encrypted_salt: Tpm2bEncryptedSecret::default(),
            session_type: TpmSe::Policy,
            symmetric: None,
            auth_hash,
        },
        &[],
    )?;
    execute_tpm_command_raw(
        tpm,
        &PolicyCommandCode {
            policy_session: session.session_handle,
            code: TpmCc::Duplicate,
        },
        &[],
    )?;
    Ok(TpmsAuthCommand {
        session_handle: session.session_handle,
        nonce: Tpm2bNonce::from_bytes(&[0xA5; 16]).unwrap(),
        session_attributes: TpmaSession(0),
        hmac: Tpm2bAuth::default(),
    })
}

/// Executes `cmd`. When `auths` is empty, the authorizations the C reference requires for the
/// command's authorization handles are supplied automatically (it returns
/// `TPM_RC_AUTH_MISSING` otherwise): empty password sessions for USER/ADMIN handles, and for
/// `TPM2_Duplicate` a policy session that satisfied `PolicyCommandCode(TPM_CC_Duplicate)`.
fn execute_tpm_command<C: Command>(
    tpm: &mut RealCryptoEngine<'_, '_>,
    cmd: &C,
    auths: &[TpmsAuthCommand],
) -> Result<C::Response<'static>, u32>
where
    for<'b> &'b mut <C as Marshal>::MaxBuffer: TryFrom<&'b mut [u8]>,
{
    if !auths.is_empty() {
        return execute_tpm_command_raw(tpm, cmd, auths);
    }
    let password = TpmsAuthCommand {
        session_handle: Handle::RS_PW,
        nonce: Tpm2bNonce::default(),
        session_attributes: TpmaSession(1),
        hmac: Tpm2bAuth::default(),
    };
    match C::CMD_CODE {
        TpmCc::Duplicate => {
            // The policy session's hash must be the object's nameAlg (objectHandle comes first).
            let object_handle = cmd.handles().as_ref()[0].handle().0;
            let auth_hash = tpm
                .state()
                .transient_objects
                .iter()
                .flatten()
                .find(|o| o.handle == object_handle)
                .and_then(|o| o.public.name_alg)
                .unwrap_or(TpmiAlgHash::Sha256);
            let policy = start_duplicate_policy_session(tpm, auth_hash)?;
            execute_tpm_command_raw(tpm, cmd, &[policy])
        }
        TpmCc::ActivateCredential => execute_tpm_command_raw(tpm, cmd, &[password, password]),
        TpmCc::Load | TpmCc::Import | TpmCc::Create | TpmCc::CreatePrimary => {
            execute_tpm_command_raw(tpm, cmd, &[password])
        }
        _ => execute_tpm_command_raw(tpm, cmd, &[]),
    }
}

fn execute_tpm_command_raw<C: Command>(
    tpm: &mut RealCryptoEngine<'_, '_>,
    cmd: &C,
    auths: &[TpmsAuthCommand],
) -> Result<C::Response<'static>, u32>
where
    for<'b> &'b mut <C as Marshal>::MaxBuffer: TryFrom<&'b mut [u8]>,
{
    let mut request_buf = [0u8; 16384];
    let mut offset = 10;

    if auths.is_empty() {
        request_buf[0..2].copy_from_slice(&0x8001u16.to_be_bytes());
    } else {
        request_buf[0..2].copy_from_slice(&0x8002u16.to_be_bytes());
    }

    request_buf[6..10].copy_from_slice(&(C::CMD_CODE.code()).to_be_bytes());

    for handle in cmd.handles().as_ref() {
        request_buf[offset..offset + 4].copy_from_slice(&handle.handle().0.to_be_bytes());
        offset += 4;
    }

    if !auths.is_empty() {
        let auth_len_offset = offset;
        offset += 4;
        let auth_start = offset;
        for auth in auths {
            let auth_slice: &mut [u8; TpmsAuthCommand::MAX_SIZE] = (&mut request_buf
                [offset..offset + TpmsAuthCommand::MAX_SIZE])
                .try_into()
                .map_err(|_| ())
                .unwrap();
            let auth_len = auth.marshal(auth_slice);
            offset += auth_len;
        }
        let auth_len = (offset - auth_start) as u32;
        request_buf[auth_len_offset..auth_len_offset + 4].copy_from_slice(&auth_len.to_be_bytes());
    }

    let cmd_slice: &mut <C as Marshal>::MaxBuffer = (&mut request_buf
        [offset..offset + <C as Marshal>::MAX_SIZE])
        .try_into()
        .map_err(|_| ())
        .unwrap();
    let cmd_len = cmd.marshal(cmd_slice);
    offset += cmd_len;
    request_buf[2..6].copy_from_slice(&(offset as u32).to_be_bytes());

    let mut response_buf = [0u8; MAX_RESPONSE_SIZE];
    let resp_size = tpm
        .execute_command(
            tpm2::Locality::ZERO,
            &request_buf[..offset],
            &mut response_buf,
        )
        .len();

    let rc = u32::from_be_bytes(response_buf[6..10].try_into().unwrap());
    if rc != 0 {
        return Err(rc);
    }

    let mut resp_offset = 10;
    let mut handles_slice = &response_buf[resp_offset..resp_size];
    let orig_handles_len = handles_slice.len();
    let resp_handle =
        <<C::Response<'static> as Response>::Handle as Unmarshal>::unmarshal(&mut handles_slice)
            .map_err(|_| TpmRc::FAILURE.get())?;

    let handles_len = orig_handles_len - handles_slice.len();
    resp_offset += handles_len;

    let resp_tag = u16::from_be_bytes([response_buf[0], response_buf[1]]);
    if resp_tag == 0x8002 {
        resp_offset += 4; // Skip parameter size
    }

    let mut params_slice = leak_bytes(&response_buf[resp_offset..resp_size]);
    let resp = <C::Response<'static>>::unmarshal(resp_handle, &mut params_slice)
        .map_err(|_| TpmRc::FAILURE.get())?;

    Ok(resp)
}

fn compute_key_name(public: &TpmtPublic) -> tpm2_engine::owned::OwnedName {
    let mut buf = [0u8; 1024];
    let len = marshal_to_slice(public, &mut buf);
    let alg = public.name_alg.unwrap_or(TpmiAlgHash::Sha256);
    let mut name_bytes = [0u8; 66];
    name_bytes[0..2].copy_from_slice(&tpm2::Alg::from(alg).id().to_be_bytes());
    let mut out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let digest = tpm2::crypto::hash::<TestCryptoProvider>(alg, &[&buf[..len]], &mut out)
        .unwrap()
        .digest();
    name_bytes[2..2 + digest.len()].copy_from_slice(digest);
    tpm2_engine::owned::OwnedTpm2b::new(&name_bytes[..2 + digest.len()]).unwrap()
}

fn create_transient_key(handle: u32, attrs: TpmaObject) -> TransientObject {
    let mut rng = <TestCryptoProvider as Random>::Rng::default();
    let key =
        RsaPrivateKey::<TestCryptoProvider>::generate(&mut rng, tpm2::TpmiRsaKeyBits::Rsa2048, 0)
            .unwrap();
    let mut modulus: RsaModulusBuffer = [0; tpm2::TpmiRsaKeyBits::MAX_PUB_KEY_BYTES];
    let unique = key.modulus(&mut modulus).unwrap();
    // The private key of an RSA object is its prime p.
    let mut prime: RsaPrimeBuffer = [0; tpm2::TpmiRsaKeyBits::MAX_PRIV_KEY_BYTES];
    let prime = key.prime_p(&mut prime).unwrap();
    let priv_bytes = prime.as_slice();
    let priv_len = priv_bytes.len();

    let public = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: attrs,
        auth_policy: Tpm2bDigest::from_bytes(&DUP_POLICY_DIGEST).unwrap(),
        parms_and_id: PublicParmsAndId::Rsa(
            TpmsRsaParms {
                symmetric: None,
                scheme: None,
                key_bits: tpm2::TpmiRsaKeyBits::Rsa2048,
                exponent: 0,
            },
            unique,
        ),
    };
    let name = compute_key_name(&public);
    let mut private = [0u8; tpm2_engine::handler::MAX_PRIVATE_KEY_SIZE];
    private[..priv_len].copy_from_slice(priv_bytes);
    TransientObject {
        handle,
        seed: [0u8; 64],
        seed_len: 32,
        external: false,
        public_only: false,
        name,
        auth: Tpm2bAuth::default().into(),
        public: public.into(),
        private,
        private_len: priv_len,
        qualified_name: name,
        hierarchy: 0x40000001,
        st_clear: false,
    }
}

fn create_transient_ecc_key(
    handle: u32,
    attrs: TpmaObject,
    curve: tpm2::TpmEccCurve,
) -> TransientObject {
    use tpm2::TpmEccCurve;

    let ecc_curve = if (curve as u16) == u16::from(tpm2::TpmEccCurve::NistP256) {
        TpmEccCurve::NistP256
    } else if (curve as u16) == u16::from(tpm2::TpmEccCurve::BNP256) {
        TpmEccCurve::BNP256
    } else {
        panic!("unsupported curve: {:?}", curve);
    };

    let mut rng = <TestCryptoProvider as Random>::Rng::default();
    let key = EccPrivateKey::<TestCryptoProvider>::generate(&mut rng, ecc_curve, None).unwrap();
    let (mut x, mut y): (EccCoordBuffer, EccCoordBuffer) =
        ([0; MAX_ECC_COORD_BYTES], [0; MAX_ECC_COORD_BYTES]);
    let unique = key.point(&mut x, &mut y).unwrap();
    let mut d: EccCoordBuffer = [0; MAX_ECC_COORD_BYTES];
    let scalar = key.scalar(&mut d).unwrap();
    let priv_bytes = scalar.as_slice();
    let priv_len = priv_bytes.len();

    let public = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: attrs,
        auth_policy: Tpm2bDigest::from_bytes(&DUP_POLICY_DIGEST).unwrap(),
        parms_and_id: PublicParmsAndId::Ecc(
            tpm2::TpmsEccParms {
                symmetric: None,
                scheme: None,
                curve_id: tpm2::TpmEccCurve::try_from(curve as u16).unwrap(),
                kdf: None,
            },
            unique,
        ),
    };
    let name = compute_key_name(&public);
    let mut private = [0u8; tpm2_engine::handler::MAX_PRIVATE_KEY_SIZE];
    private[..priv_len].copy_from_slice(priv_bytes);
    TransientObject {
        handle,
        seed: [0u8; 64],
        seed_len: 32,
        external: false,
        public_only: false,
        name,
        auth: Tpm2bAuth::default().into(),
        public: public.into(),
        private,
        private_len: priv_len,
        qualified_name: name,
        hierarchy: 0x40000001,
        st_clear: false,
    }
}

#[test]
fn test_duplicate_unsupported_curve() {
    let mut crypto = common::test_crypto();
    let mut storage = FakeStorage::default();
    let mut timer = FakeTimer;
    let mut platform = FakePlatform::new(&mut crypto, &mut timer);
    let mut state = State::new(&mut storage);
    let mut tpm = setup_tpm(&mut platform, &mut state);

    // 1. Create parent key with an unsupported curve (e.g. 999)
    let mut parent = create_transient_ecc_key(
        0x80000001,
        TpmaObject::DECRYPT | TpmaObject::RESTRICTED | TpmaObject::USER_WITH_AUTH,
        tpm2::TpmEccCurve::NistP256,
    );
    if let tpm2_engine::owned::OwnedPublicParmsAndId::Ecc(ref mut parms, _) =
        parent.public.parms_and_id
    {
        parms.curve_id = tpm2::TpmEccCurve::NistP224;
    }
    // Update name
    parent.name = compute_key_name(&parent.public.as_tpmt());
    parent.qualified_name = parent.name;
    tpm.state_mut().transient_objects[0] = Some(parent);

    // 2. Create target signing key
    let target = create_transient_key(
        0x80000002,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
    );
    tpm.state_mut().transient_objects[1] = Some(target.clone());

    // 3. Execute Duplicate on target under parent -> should fail with Value error (132)
    use tpm2::commands::Duplicate;
    let dup_cmd = Duplicate {
        object_handle: ObjectHandle {
            handle: Handle(0x80000002),
            digest: None,
        },
        new_parent_handle: Some(ObjectHandle {
            handle: Handle(0x80000001),
            digest: None,
        }),
        encryption_key_in: Tpm2bData::default(),
        symmetric_alg: None,
    };

    let res = execute_tpm_command(&mut tpm, &dup_cmd, &[]);
    assert_eq!(
        res.as_ref().err().copied(),
        Some(TpmRc::VALUE.to_rc().get())
    );
    println!("Duplicate with unsupported curve result: {:?}", res);
}

#[test]
fn test_make_credential_panic_vulnerability_oversized_ecc_point() {
    let mut crypto = common::test_crypto();
    let mut storage = FakeStorage::default();
    let mut timer = FakeTimer;
    let mut platform = FakePlatform::new(&mut crypto, &mut timer);
    let mut state = State::new(&mut storage);
    let mut tpm = setup_tpm(&mut platform, &mut state);

    // 1. Create a protector ECC key at 0x80000001
    let mut protector = create_transient_ecc_key(
        0x80000001,
        TpmaObject::DECRYPT | TpmaObject::RESTRICTED | TpmaObject::USER_WITH_AUTH,
        tpm2::TpmEccCurve::NistP256,
    );
    if let tpm2_engine::owned::OwnedPublicParmsAndId::Ecc(ref mut parms, _) =
        protector.public.parms_and_id
    {
        parms.symmetric = Some(TpmtSymDefObject {
            alg: AlgSym::Aes128,
            mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
        });
    }

    // Modify its public unique coordinates to be oversized (33 bytes)
    if let tpm2_engine::owned::OwnedPublicParmsAndId::Ecc(_, ref mut point) =
        protector.public.parms_and_id
    {
        point.x = tpm2_engine::owned::OwnedTpm2b::new(&[0u8; 33]).unwrap();
    }
    tpm.state_mut().transient_objects[0] = Some(protector);

    // 2. MakeCredential
    use tpm2::commands::MakeCredential;
    let mc_cmd = MakeCredential {
        handle: ObjectHandle {
            handle: Handle(0x80000001),
            digest: None,
        },
        credential: Tpm2bDigest::from_bytes(b"credential").unwrap(),
        object_name: Name::Handle(Handle(0x0102_0304)),
    };

    // This should NOT panic. C CryptSecretEncrypt returns a bare TPM_RC_KEY when the ECDH point
    // multiplication with the (invalid) protector public key fails (CryptUtil.c).
    let res = execute_tpm_command(&mut tpm, &mc_cmd, &[]);
    assert_eq!(res.err(), Some(TpmRc::KEY.to_rc().get()));
}

#[test]
fn test_cpc_2_14_01_01_create_sym_under_null_parent() {
    use tpm2::TpmsSensitiveCreate;
    let mut crypto = common::test_crypto();
    let mut storage = FakeStorage::default();
    let mut timer = FakeTimer;
    let mut platform = FakePlatform::new(&mut crypto, &mut timer);
    let mut state = State::new(&mut storage);
    let mut tpm = setup_tpm(&mut platform, &mut state);

    // 1. Create parent RSA key with symmetric: Null
    let mut parent = create_transient_key(
        0x80000001,
        TpmaObject::DECRYPT | TpmaObject::RESTRICTED | TpmaObject::USER_WITH_AUTH,
    );
    if let tpm2_engine::owned::OwnedPublicParmsAndId::Rsa(ref mut parms, _) =
        parent.public.parms_and_id
    {
        parms.symmetric = None;
    }
    parent.name = compute_key_name(&parent.public.as_tpmt());
    parent.qualified_name = parent.name;
    tpm.state_mut().transient_objects[0] = Some(parent);

    // 2. Execute Create for a SymCipher object with SHA1 name_alg
    use tpm2::commands::Create;
    let data_buf = [0xAAu8; 16];
    let data = tpm2::Tpm2bSensitiveData::from_bytes(&data_buf).unwrap();
    let cmd = Create {
        parent_handle: ObjectHandle {
            handle: Handle(0x80000001),
            digest: None,
        },
        in_sensitive: tpm2::Tpm2b(TpmsSensitiveCreate {
            user_auth: Tpm2bAuth::from_bytes(&[1, 2, 3]).unwrap(),
            data,
        }),
        in_public: tpm2::Tpm2b(TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha1),
            object_attributes: TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::Sym(
                TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                },
                Tpm2bDigest::default(),
            ),
        }),
        outside_info: tpm2::Tpm2bData::default(),
        creation_pcr: tpm2::TpmlPcrSelection::default(),
    };

    let res = execute_tpm_command(&mut tpm, &cmd, &[]);
    assert!(res.is_ok(), "Create failed: {:?}", res.err());
}
