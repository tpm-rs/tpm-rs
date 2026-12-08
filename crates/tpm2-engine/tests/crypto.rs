mod common;

use common::FakePlatform;
use common::{FakeCrypto, FakeStorage, FakeTimer};
use hex_literal::hex;
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, State};

use tpm2::{PublicParmsAndId, Tpm2bAuth, Tpm2bDigest, TpmaObject, TpmiAlgHash, TpmtPublic};
use tpm2_engine::handler::TransientObject;

/// Converts a `TPM_ST_NO_SESSIONS` request with `num_handles` handles into a `TPM_ST_SESSIONS`
/// request carrying one empty password session. Commands whose handles have an authorization
/// role need a session in the C reference (`TPM_RC_AUTH_MISSING` otherwise, CheckAuthNoSession).
fn with_pw_session(request: &[u8], num_handles: usize) -> Vec<u8> {
    let split = 10 + 4 * num_handles;
    // authorizationSize (9) || TPM_RS_PW || empty nonce || continueSession || empty hmac
    let session: [u8; 13] = [0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 0x01, 0, 0];
    let mut out = Vec::with_capacity(request.len() + session.len());
    out.extend_from_slice(&[0x80, 0x02]);
    out.extend_from_slice(&((request.len() + session.len()) as u32).to_be_bytes());
    out.extend_from_slice(&request[6..split]);
    out.extend_from_slice(&session);
    out.extend_from_slice(&request[split..]);
    out
}

type FakeTestPlatform<'a> = FakePlatform<'a, FakeCrypto, &'a mut FakeStorage, FakeTimer>;

fn setup_tpm_with_fake_platform<'a, 'b>(
    platform: &'a mut FakeTestPlatform<'b>,
    state: &'a mut State<FakeTestPlatform<'b>>,
) -> Engine<'a, FakeTestPlatform<'b>> {
    let mut tpm = Engine::init(platform, state);
    tpm.init_storage();

    // Startup first
    let startup_request = hex!("8001 0000000c 00000144 0000");
    let mut startup_response = [0u8; MAX_RESPONSE_SIZE];
    tpm.execute_command(
        tpm2::Locality::ZERO,
        &startup_request[..],
        &mut startup_response,
    );
    tpm
}

#[test]
fn test_adv_mac_unsupported_hash() {
    let mut crypto = FakeCrypto;
    let mut storage = FakeStorage::default();
    let mut timer = FakeTimer;
    let mut platform = FakePlatform::new(&mut crypto, &mut timer);
    let mut state = State::new(&mut storage);
    let mut tpm = setup_tpm_with_fake_platform(&mut platform, &mut state);
    let key_handle = 0x80000001;

    let public = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::KeyedHash(None, tpm2::Tpm2bDigest::default()),
    };

    let obj = TransientObject {
        handle: key_handle,
        seed: [0u8; 64],
        seed_len: 32,
        external: false,
        public_only: false,
        name: Default::default(),
        auth: (Tpm2bAuth::default()).into(),
        public: public.into(),
        private: [0xee; tpm2_engine::handler::MAX_PRIVATE_KEY_SIZE],
        private_len: 32,
        qualified_name: Default::default(),
        hierarchy: 0x40000001,
        st_clear: false,
    };
    tpm.state_mut().transient_objects[0] = Some(obj);

    let request = hex!(
        "8001"
        "00000017"
        "00000155"
        "80000001"
        "0005 68656c6c6f" // "hello"
        "0012"            // SM3256 (unsupported by fake crypto)
    );

    let mut response = [0u8; MAX_RESPONSE_SIZE];
    let _rsp = tpm.execute_command(
        tpm2::Locality::ZERO,
        &with_pw_session(&request, 1)[..],
        &mut response,
    );
    let error_code = u32::from_be_bytes([response[6], response[7], response[8], response[9]]);

    // `TPM2_HMAC`'s `hashAlg` is a `TPMI_ALG_HASH+` (TPM_RC_HASH); with CMAC the TPM implements
    // `TPM2_MAC`, whose `inScheme` is a `TPMI_ALG_MAC_SCHEME+` (TPM_RC_SYMMETRIC).
    let expected = if cfg!(feature = "cmac") {
        0x000002D6
    } else {
        0x000002C3
    };
    assert_eq!(
        error_code, expected,
        "Expected TPM_RC_HASH (TPM_RC_SYMMETRIC with CMAC) with parameter 2, got 0x{:08X}",
        error_code
    );
}

#[test]
fn test_ecdh_zgen_scheme_error() {
    let mut crypto = FakeCrypto;
    let mut storage = FakeStorage::default();
    let mut timer = FakeTimer;
    let mut platform = FakePlatform::new(&mut crypto, &mut timer);
    let mut state = State::new(&mut storage);
    let mut tpm = setup_tpm_with_fake_platform(&mut platform, &mut state);
    let key_handle = 0x80000001;

    // Key with ECDSA scheme (invalid for ECDH_ZGen)
    let public = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Ecc(
            tpm2::TpmsEccParms {
                symmetric: None,
                scheme: Some(tpm2::TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
                curve_id: tpm2::TpmEccCurve::NistP256,
                kdf: None,
            },
            tpm2::TpmsEccPoint {
                x: tpm2::Tpm2bEccParameter::default(),
                y: tpm2::Tpm2bEccParameter::default(),
            },
        ),
    };

    let obj = TransientObject {
        handle: key_handle,
        seed: [0u8; 64],
        seed_len: 32,
        external: false,
        public_only: false,
        name: Default::default(),
        auth: (Tpm2bAuth::default()).into(),
        public: public.into(),
        private: [0xbb; tpm2_engine::handler::MAX_PRIVATE_KEY_SIZE],
        private_len: 32,
        qualified_name: Default::default(),
        hierarchy: 0x40000001,
        st_clear: false,
    };
    tpm.state_mut().transient_objects[0] = Some(obj);

    let request = hex!(
        "8001"
        "00000054"
        "00000154"
        "80000001"
        "0044"
        "0020"
        "3561244d853489754cf0710d875a7ba4b2aca9cc38a5d02985d4ceb83bcbd0a2"
        "0020"
        "f8f0b6850f0925254ff63a19a01125a88994fc866060354d9305a711686d7177"
    );

    let mut response = [0u8; MAX_RESPONSE_SIZE];
    tpm.execute_command(
        tpm2::Locality::ZERO,
        &with_pw_session(&request, 1)[..],
        &mut response,
    );
    let error_code = u32::from_be_bytes([response[6], response[7], response[8], response[9]]);

    assert_eq!(
        error_code,
        0x00000192, // TPM_RC_SCHEME | Position::Handle | Position::handle(1)
        "Expected TPM_RC_SCHEME + Handle + Pos1 (0x192), got error_code = 0x{:08X}",
        error_code
    );
}

#[test]
fn test_ecdh_zgen_public_only_key_error() {
    let mut crypto = FakeCrypto;
    let mut storage = FakeStorage::default();
    let mut timer = FakeTimer;
    let mut platform = FakePlatform::new(&mut crypto, &mut timer);
    let mut state = State::new(&mut storage);
    let mut tpm = setup_tpm_with_fake_platform(&mut platform, &mut state);
    let key_handle = 0x80000001;

    // ECC key but private_len = 0
    let public = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Ecc(
            tpm2::TpmsEccParms {
                symmetric: None,
                scheme: None,
                curve_id: tpm2::TpmEccCurve::NistP256,
                kdf: None,
            },
            tpm2::TpmsEccPoint {
                x: tpm2::Tpm2bEccParameter::default(),
                y: tpm2::Tpm2bEccParameter::default(),
            },
        ),
    };

    let obj = TransientObject {
        handle: key_handle,
        seed: [0u8; 64],
        seed_len: 32,
        external: false,
        public_only: false,
        name: Default::default(),
        auth: (Tpm2bAuth::default()).into(),
        public: public.into(),
        private: [0u8; tpm2_engine::handler::MAX_PRIVATE_KEY_SIZE],
        private_len: 0,
        qualified_name: Default::default(),
        hierarchy: 0x40000001,
        st_clear: false,
    };
    tpm.state_mut().transient_objects[0] = Some(obj);

    let request = hex!(
        "8001"
        "00000054"
        "00000154"
        "80000001"
        "0044"
        "0020"
        "3561244d853489754cf0710d875a7ba4b2aca9cc38a5d02985d4ceb83bcbd0a2"
        "0020"
        "f8f0b6850f0925254ff63a19a01125a88994fc866060354d9305a711686d7177"
    );

    let mut response = [0u8; MAX_RESPONSE_SIZE];
    tpm.execute_command(
        tpm2::Locality::ZERO,
        &with_pw_session(&request, 1)[..],
        &mut response,
    );
    let error_code = u32::from_be_bytes([response[6], response[7], response[8], response[9]]);

    assert_eq!(
        error_code,
        0x0000019C, // TPM_RC_KEY | Position::Handle | Position::handle(1)
        "Expected TPM_RC_KEY + Handle + Pos1 (0x19C) for public-only key! error_code = 0x{:08X}",
        error_code
    );
}
