use common::marshal_to_slice;
use tpm2::Alg;
use tpm2::errors::TpmRc;

use tpm2::{Marshal, Unmarshal};
mod common;

use common::{
    FakePlatform, FakeStorage, FakeTimer, RealCryptoEngine, RealCryptoPlatform, RealCryptoState,
    TestCryptoProvider,
};
use hex_literal::hex;
use tpm2::Handle;
use tpm2::commands::{Command, Response, UnmarshalResponse};
use tpm2::crypto::backend::Random;
use tpm2::crypto::{
    EccCoordBuffer, EccPrivateKey, MAX_ECC_COORD_BYTES, RsaModulusBuffer, RsaPrimeBuffer,
    RsaPrivateKey,
};
use tpm2::{
    ObjectHandle, PublicParmsAndId, Tpm2bAuth, Tpm2bData, Tpm2bDigest, TpmaObject, TpmiAlgHash,
    TpmsAuthCommand, TpmsRsaParms, TpmtPublic, TpmtSymDefObject,
};
use tpm2_engine::handler::TransientObject;
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, State};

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

fn execute_tpm_command<C: Command>(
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
        let handle_slice: &mut <tpm2::Handle as Marshal>::MaxBuffer = (&mut request_buf
            [offset..offset + tpm2::Handle::MAX_SIZE])
            .try_into()
            .map_err(|_| ())
            .unwrap();
        let handle_len = handle.handle().marshal(handle_slice);
        offset += handle_len;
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

    let mut params_slice: &'static [u8] =
        std::vec::Vec::leak(response_buf[resp_offset..resp_size].to_vec());
    let resp_params =
        <C::Response<'static> as UnmarshalResponse>::unmarshal(resp_handle, &mut params_slice)
            .map_err(|_| TpmRc::FAILURE.get())?;

    Ok(resp_params)
}

fn compute_key_name(public: &TpmtPublic) -> tpm2_engine::owned::OwnedName {
    let mut buf = [0u8; 1024];
    let len = marshal_to_slice(public, &mut buf);
    let mut out = [0u8; tpm2::TpmtHa::MAX_DIGEST_SIZE];
    let digest =
        tpm2::crypto::hash::<TestCryptoProvider>(TpmiAlgHash::Sha256, &[&buf[..len]], &mut out)
            .unwrap()
            .digest();

    let mut name_bytes = [0u8; 34];
    name_bytes[0..2].copy_from_slice(&Alg::from(TpmiAlgHash::Sha256).id().to_be_bytes());
    name_bytes[2..34].copy_from_slice(digest);
    tpm2_engine::owned::OwnedTpm2b::new(&name_bytes[..34]).unwrap()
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
    let priv_len = prime.as_slice().len();

    let public = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: attrs,
        auth_policy: Tpm2bDigest::default(),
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
    private[..priv_len].copy_from_slice(prime.as_slice());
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
    let priv_len = scalar.as_slice().len();

    let public = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: attrs,
        auth_policy: Tpm2bDigest::default(),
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
    private[..priv_len].copy_from_slice(scalar.as_slice());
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

/// `TPM2_Duplicate` requires the DUP role, which always needs a policy session whose
/// `commandCode` is `TPM2_Duplicate` (C `IsPolicySessionRequired()` / `CheckPolicyAuthSession()`).
/// Installs such a session (its policyDigest equals the object's empty authPolicy) and returns the
/// authorization that uses it.
fn dup_policy_auth<P: tpm2_engine::Platform>(
    global_state: &mut tpm2_engine::State<P>,
) -> TpmsAuthCommand<'static> {
    const SESSION: u32 = 0x0300_0000;
    let _ = global_state.flush_session(SESSION);
    let mut session = common::make_test_session_state(
        SESSION,
        tpm2::TpmSe::Policy,
        TpmiAlgHash::Sha256,
        Default::default(),
        &[],
        None,
    );
    session.command_code = u32::from(tpm2::TpmCc::Duplicate);
    global_state.add_session(session).unwrap();
    TpmsAuthCommand {
        session_handle: Handle(SESSION),
        nonce: Default::default(),
        session_attributes: tpm2::TpmaSession(0),
        hmac: Default::default(),
    }
}

#[test]
fn test_duplicate_invalid_parent_coordinates_zero_size() {
    let mut crypto = common::test_crypto();
    let mut storage = FakeStorage::default();
    let mut timer = FakeTimer;
    let mut platform = FakePlatform::new(&mut crypto, &mut timer);
    let mut state = State::new(&mut storage);
    let mut tpm = setup_tpm(&mut platform, &mut state);

    // 1. Create a parent ECC storage key at 0x80000001
    let mut parent = create_transient_ecc_key(
        0x80000001,
        TpmaObject::DECRYPT | TpmaObject::RESTRICTED | TpmaObject::USER_WITH_AUTH,
        tpm2::TpmEccCurve::NistP256,
    );
    // Tamper with the parent ECC key's coordinates: make unique.x and unique.y empty
    // Also set its symmetric algorithm to be non-Null so that outer wrapper encryption is performed.
    let mut pub_t = parent.public.as_tpmt();
    if let PublicParmsAndId::Ecc(ref mut parms, ref mut point) = pub_t.parms_and_id {
        parms.symmetric = Some(TpmtSymDefObject {
            alg: tpm2::AlgSym::Aes128,
            mode: Some(tpm2::TpmiAlgSymMode::Cipher(tpm2::TpmiAlgCipherMode::Cfb)),
        });
        point.x = tpm2::Tpm2bEccParameter::default(); // 0 size!
        point.y = tpm2::Tpm2bEccParameter::default(); // 0 size!
    }
    parent.public = pub_t.into();
    tpm.state_mut().transient_objects[0] = Some(parent.clone());

    // 2. Create target signing key (handle 0x80000002)
    let target = create_transient_key(
        0x80000002,
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
    );
    tpm.state_mut().transient_objects[1] = Some(target.clone());

    // 3. Call Duplicate on target under the tampered parent key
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

    // This should not panic or underflow. It should return Failure because ECDH point multiply fails with invalid coordinates
    let dup_auth = dup_policy_auth(tpm.state_mut());
    let res = execute_tpm_command(&mut tpm, &dup_cmd, &[dup_auth]);
    assert_eq!(res.err(), Some(TpmRc::FAILURE.get()));
}
