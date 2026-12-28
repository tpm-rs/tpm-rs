mod common;

use common::{SESSIONS, parse_error_response, raw_cmd};
use tpm2::commands::{
    NVCertify, NVDefineSpace, NVReadLock, NVReadPublic, NVWrite, Shutdown, Startup,
};
use tpm2::crypto::{
    Crypto, CryptoError, EccCoordBuffer, EccPrivateKey, EccPublicKey, MAX_ECC_COORD_BYTES,
    MldsaPrivateKey, MldsaPubKeyBuffer, MldsaPublicKey,
    backend::{Cmac, Ecc, Hash, Hmac, Mldsa, Mlkem, Random, Rsa, Symmetric},
    hash, hmac,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::limits::MAX_NV_BUFFER_SIZE;
use tpm2::{
    CommandHeader, EntityHandle, Handle, Locality, Marshal, Name, NameBuf, NvHandle, ObjectHandle,
    Tpm2b, Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bMaxNvBuffer, TpmCc, TpmEccCurve, TpmGenerated,
    TpmSu, TpmaNv, TpmaObject, TpmiAlgHash, TpmiMldsaParms, TpmsEccParms, TpmsHashMldsaParms,
    TpmsMldsaParms, TpmsNvPublic, TpmtEccScheme, TpmtHa, TpmtKeyedHashScheme, TpmtSigScheme,
    TpmtSignature, TpmuAttest,
};
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::nv_capacity::NV_MEMORY_SIZE;
use tpm2_engine::nv::ram_storage_mock::RamStorageMock;
use tpm2_engine::object::{AuthBuf, KeyedHashSecret, LoadedObject, ObjectKey};
use tpm2_engine::platform::{EvictData, FixedSlots, Platform};
use tpm2_engine::state::{OrderlyState, Session, State};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};
use tpm2_rustcrypto::RustCrypto;

const MAX_NV_INDEX_SIZE: u16 = 2048;

#[derive(Default)]
struct DummyEvictData;
impl EvictData for DummyEvictData {}

#[derive(Default)]
struct CryptoPlatform {
    now_ms: u64,
    fw_version: u64,
}

impl Platform for CryptoPlatform {
    type Crypto = RustCrypto;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type EvictData = DummyEvictData;
    type PcrState = ();
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
    type SessionSlots = FixedSlots<Session, 4>;

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
        Ok(())
    }

    fn time_ms(&self) -> u64 {
        self.now_ms
    }

    fn firmware_version(&self) -> u64 {
        self.fw_version
    }

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
    }
}

/// Restricted crypto backend supporting only SHA-256 (other hash algorithms
/// bound to `!`) to test `TPM_RC_HASH` rejection on unsupported algorithms.
struct Sha256OnlyCrypto;

impl Random for Sha256OnlyCrypto {
    type Rng = <RustCrypto as Random>::Rng;
    type Drbg = <RustCrypto as Random>::Drbg;
}
impl Hash for Sha256OnlyCrypto {
    type Sha1 = !;
    type Sha256 = <RustCrypto as Hash>::Sha256;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Hmac for Sha256OnlyCrypto {
    type Sha1 = !;
    type Sha256 = <RustCrypto as Hmac>::Sha256;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}
impl Cmac for Sha256OnlyCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Symmetric for Sha256OnlyCrypto {
    type Aes128 = !;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Rsa for Sha256OnlyCrypto {
    type Rsa1024 = !;
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}
impl Ecc for Sha256OnlyCrypto {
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
impl Mldsa for Sha256OnlyCrypto {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}
impl Mlkem for Sha256OnlyCrypto {
    type Mlkem512 = !;
    type Mlkem768 = !;
    type Mlkem1024 = !;
}
impl Crypto for Sha256OnlyCrypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        RustCrypto::ct_eq(a, b)
    }
}

#[derive(Default)]
struct Sha256OnlyPlatform;

impl Platform for Sha256OnlyPlatform {
    type Crypto = Sha256OnlyCrypto;
    type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
    type EvictData = DummyEvictData;
    type PcrState = ();
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 2>;
    type SessionSlots = FixedSlots<Session, 2>;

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

fn start_engine<'a, P: Platform>(platform: &'a mut P, state: &'a mut State<P>) -> Engine<'a, P> {
    let mut engine = Engine::init(platform, state);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(
        &Startup {
            startup_type: TpmSu::Clear,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    engine
}

fn nv_handle(handle: Handle) -> NvHandle<'static> {
    static ZERO: [u8; 32] = [0u8; 32];
    NvHandle {
        handle,
        digest: TpmtHa::Sha256(&ZERO),
    }
}

fn obj_handle(handle: Handle) -> ObjectHandle<'static> {
    ObjectHandle {
        handle,
        digest: None,
    }
}

fn entity_handle(handle: Handle) -> EntityHandle<'static> {
    if handle.handle_type() == Some(tpm2::TpmHt::NVIndex) {
        EntityHandle::from(nv_handle(handle))
    } else {
        EntityHandle::Handle(handle)
    }
}

fn define_index<P: Platform>(
    engine: &mut Engine<'_, P>,
    auth_handle: Handle,
    nv_index: Handle,
    auth: &[u8],
    attrs: TpmaNv,
    data_size: u16,
) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let mut attributes = attrs;
    if auth_handle == Handle::RH_PLATFORM {
        attributes |= TpmaNv::PLATFORMCREATE;
    }
    run_command_with_sessions(
        &NVDefineSpace {
            auth_handle,
            auth: Tpm2bAuth::new(auth).unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index,
                name_alg: TpmiAlgHash::Sha256,
                attributes,
                auth_policy: Tpm2bDigest::default(),
                data_size,
            }),
        },
        PasswordSession::default(),
        engine,
        &mut rsp,
    )
    .unwrap();
}

fn write_index<P: Platform>(
    engine: &mut Engine<'_, P>,
    auth_handle: Handle,
    nv_index: Handle,
    pw: &[u8],
    offset: u16,
    data: &[u8],
) {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command_with_sessions(
        &NVWrite {
            auth_handle: entity_handle(auth_handle),
            nv_index: nv_handle(nv_index),
            data: Tpm2bMaxNvBuffer::new(data).unwrap(),
            offset,
        },
        PasswordSession::new(pw).unwrap(),
        engine,
        &mut rsp,
    )
    .unwrap();
}

fn read_nv_name<P: Platform>(engine: &mut Engine<'_, P>, nv_index: Handle) -> NameBuf {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let out = run_command(
        &NVReadPublic {
            nv_index: nv_handle(nv_index),
        },
        engine,
        &mut rsp,
    )
    .unwrap();
    match out.nv_name {
        Name::Digest(ha) => NameBuf::Digest(ha.to_buf()),
        other => panic!("unexpected NV name variant: {other:?}"),
    }
}

fn make_ecdsa_signer(
    rng: &mut <RustCrypto as Random>::Rng,
    handle: Handle,
    hierarchy: Handle,
    auth: &[u8],
    attrs: TpmaObject,
) -> (LoadedObject<RustCrypto>, EccPublicKey<RustCrypto>) {
    let scheme = Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256));
    let priv_key =
        EccPrivateKey::<RustCrypto>::generate(rng, TpmEccCurve::NistP256, scheme).unwrap();
    let mut x_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let mut y_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let point = priv_key.point(&mut x_buf, &mut y_buf).unwrap();
    let pub_key = EccPublicKey::<RustCrypto>::load(TpmEccCurve::NistP256, scheme, point)
        .unwrap()
        .unwrap();
    let verify_key = EccPublicKey::<RustCrypto>::load(TpmEccCurve::NistP256, scheme, point)
        .unwrap()
        .unwrap();
    let mut qn_buf = [0u8; 32];
    qn_buf[0] = 0xAA;
    let qn = NameBuf::Digest(TpmtHa::Sha256(&qn_buf).to_buf());
    let obj = LoadedObject {
        handle,
        hierarchy,
        name_alg: TpmiAlgHash::Sha256,
        object_attributes: attrs,
        name: qn.clone(),
        qualified_name: qn,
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
                curve_id: TpmEccCurve::NistP256,
                kdf: None,
            },
            public: pub_key,
            private: Some(priv_key),
        },
    };
    (obj, verify_key)
}

fn make_ed25519_signer(
    rng: &mut <RustCrypto as Random>::Rng,
    handle: Handle,
    scheme: TpmtEccScheme,
    name_alg: TpmiAlgHash,
) -> LoadedObject<RustCrypto> {
    let priv_key =
        EccPrivateKey::<RustCrypto>::generate(rng, TpmEccCurve::Curve25519, Some(scheme)).unwrap();
    let mut x_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let mut y_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
    let point = priv_key.point(&mut x_buf, &mut y_buf).unwrap();
    let pub_key = EccPublicKey::<RustCrypto>::load(TpmEccCurve::Curve25519, Some(scheme), point)
        .unwrap()
        .unwrap();
    let qn = NameBuf::Digest(TpmtHa::Sha256(&[0xBB; 32]).to_buf());
    LoadedObject {
        handle,
        hierarchy: Handle::RH_ENDORSEMENT,
        name_alg,
        object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        name: qn.clone(),
        qualified_name: qn,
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
    }
}

fn make_mldsa_signer(
    rng: &mut <RustCrypto as Random>::Rng,
    handle: Handle,
    name_alg: TpmiAlgHash,
) -> LoadedObject<RustCrypto> {
    let priv_key = MldsaPrivateKey::<RustCrypto>::generate(rng, TpmiMldsaParms::Mldsa44).unwrap();
    let mut pk_buf: MldsaPubKeyBuffer = [0u8; TpmiMldsaParms::MAX_PUB_KEY_BYTES];
    let pk = priv_key.public(&mut pk_buf).unwrap();
    let pub_key = MldsaPublicKey::<RustCrypto>::load(TpmiMldsaParms::Mldsa44, pk)
        .unwrap()
        .unwrap();
    let qn = NameBuf::Digest(TpmtHa::Sha256(&[0xCC; 32]).to_buf());
    LoadedObject {
        handle,
        hierarchy: Handle::RH_ENDORSEMENT,
        name_alg,
        object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        name: qn.clone(),
        qualified_name: qn,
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
                allow_external_mu: false,
            },
            public: pub_key,
            private: Some(priv_key),
        },
    }
}

fn make_hash_mldsa_signer(
    rng: &mut <RustCrypto as Random>::Rng,
    handle: Handle,
    prehash: TpmiAlgHash,
) -> LoadedObject<RustCrypto> {
    let priv_key = MldsaPrivateKey::<RustCrypto>::generate(rng, TpmiMldsaParms::Mldsa44).unwrap();
    let mut pk_buf: MldsaPubKeyBuffer = [0u8; TpmiMldsaParms::MAX_PUB_KEY_BYTES];
    let pk = priv_key.public(&mut pk_buf).unwrap();
    let pub_key = MldsaPublicKey::<RustCrypto>::load(TpmiMldsaParms::Mldsa44, pk)
        .unwrap()
        .unwrap();
    let qn = NameBuf::Digest(TpmtHa::Sha256(&[0xDD; 32]).to_buf());
    LoadedObject {
        handle,
        hierarchy: Handle::RH_ENDORSEMENT,
        name_alg: TpmiAlgHash::Sha256,
        object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        name: qn.clone(),
        qualified_name: qn,
        auth_value: AuthBuf::default(),
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key: ObjectKey::HashMldsa {
            parms: TpmsHashMldsaParms {
                parameter_set: TpmiMldsaParms::Mldsa44,
                hash_alg: prehash,
            },
            public: pub_key,
            private: Some(priv_key),
        },
    }
}

fn make_hmac_signer(handle: Handle, secret: &[u8]) -> LoadedObject<RustCrypto> {
    let qn = NameBuf::Digest(TpmtHa::Sha256(&[0xEE; 32]).to_buf());
    LoadedObject {
        handle,
        hierarchy: Handle::RH_OWNER,
        name_alg: TpmiAlgHash::Sha256,
        object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        name: qn.clone(),
        qualified_name: qn,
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
            secret: Some(KeyedHashSecret::new(secret).unwrap()),
        },
    }
}

#[test]
fn unsigned_range_certify_and_boundaries() {
    let mut platform = CryptoPlatform {
        now_ms: 1000,
        fw_version: 0x0001_0002_0003_0004,
    };
    let mut state = State::default();
    let idx = Handle(0x0150_0001);
    let payload: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));

    let mut engine = start_engine(&mut platform, &mut state);
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        idx,
        b"",
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        32,
    );
    write_index(&mut engine, Handle::RH_OWNER, idx, b"", 0, &payload);
    let expected_name = read_nv_name(&mut engine, idx);

    // Orderly state must be cleared even on unsigned attestations.
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(
        &Shutdown {
            shutdown_type: TpmSu::State,
        },
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert!(matches!(
        engine.state().nv.persistent.orderly_state,
        Some(OrderlyState::State { .. })
    ));

    // Sub-range certification with qualifyingData.
    let qual = b"nonce-1234";
    let out = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::new(qual).unwrap(),
            in_scheme: None,
            size: 12,
            offset: 4,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    assert_eq!(out.signature, None);
    let attest = out.certify_info.0;
    assert_eq!(attest.magic, TpmGenerated);
    assert_eq!(attest.qualified_signer, Name::Handle(Handle::RH_NULL));
    assert_eq!(attest.extra_data.as_slice(), qual);
    // Unsigned attestation obfuscates firmware_version.
    assert_ne!(attest.firmware_version, 0x0001_0002_0003_0004);
    match attest.attested {
        TpmuAttest::Nv(info) => {
            assert_eq!(info.index_name, expected_name.as_name());
            assert_eq!(info.offset, 4);
            assert_eq!(info.nv_contents.as_slice(), &payload[4..16]);
        }
        other => panic!("expected TpmuAttest::Nv, got {other:?}"),
    }
    assert_eq!(engine.state().nv.persistent.orderly_state, None);

    // `size == 0` with `offset > 0` produces `TPMS_NV_CERTIFY_INFO` with empty contents.
    let out = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 0,
            offset: 32,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    match out.certify_info.0.attested {
        TpmuAttest::Nv(info) => {
            assert_eq!(info.offset, 32);
            assert!(info.nv_contents.as_slice().is_empty());
        }
        other => panic!("expected TpmuAttest::Nv, got {other:?}"),
    }

    // End boundary succeeds (`offset + size == data_size`).
    run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 8,
            offset: 24,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    // Past end boundary and `u16` wraparound -> `TPM_RC_NV_RANGE`.
    for (size, offset) in [(9, 24), (0, 33), (u16::MAX, 1), (1, u16::MAX)] {
        let err = run_command_with_sessions(
            &NVCertify {
                sign_handle: None,
                auth_handle: entity_handle(Handle::RH_OWNER),
                nv_index: nv_handle(idx),
                qualifying_data: Tpm2bData::default(),
                in_scheme: None,
                size,
                offset,
            },
            (PasswordSession::default(), PasswordSession::default()),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::NV_RANGE));
    }
}

#[test]
fn large_index_digest_certify_and_size_limit() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let idx = Handle(0x0150_0002);
    let full_data: Vec<u8> = (0..usize::from(MAX_NV_INDEX_SIZE))
        .map(|i| ((i * 31) ^ (i >> 3)) as u8)
        .collect();

    let mut engine = start_engine(&mut platform, &mut state);
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        idx,
        b"",
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        MAX_NV_INDEX_SIZE,
    );
    // Write 2048 bytes in two 1024-byte chunks.
    write_index(
        &mut engine,
        Handle::RH_OWNER,
        idx,
        b"",
        0,
        &full_data[..MAX_NV_BUFFER_SIZE],
    );
    write_index(
        &mut engine,
        Handle::RH_OWNER,
        idx,
        b"",
        MAX_NV_BUFFER_SIZE as u16,
        &full_data[MAX_NV_BUFFER_SIZE..],
    );
    let expected_name = read_nv_name(&mut engine, idx);

    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    // `size > MAX_NV_BUFFER_SIZE` (within `data_size`) -> `TPM_RC_VALUE + P3`.
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: (MAX_NV_BUFFER_SIZE + 1) as u16,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(3)))
    );

    // `size > data_size` (and `> MAX_NV_BUFFER_SIZE`) -> `TPM_RC_NV_RANGE` (range checked first).
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: MAX_NV_INDEX_SIZE + 1,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::NV_RANGE));

    // Unsigned whole-index digest (`size == 0, offset == 0`):
    // - `inScheme == None` or hashless scheme -> `TPM_RC_SCHEME + P2` (v185).
    for bad_scheme in [None, Some(TpmtSigScheme::Mldsa), Some(TpmtSigScheme::Eddsa)] {
        let err = run_command_with_sessions(
            &NVCertify {
                sign_handle: None,
                auth_handle: entity_handle(Handle::RH_OWNER),
                nv_index: nv_handle(idx),
                qualifying_data: Tpm2bData::default(),
                in_scheme: bad_scheme,
                size: 0,
                offset: 0,
            },
            (PasswordSession::default(), PasswordSession::default()),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::SCHEME.with(Position::parameter(2)))
        );
    }

    // - `inScheme == Some(Ecdsa(Sha384))` -> computes SHA-384 over all 2048 bytes.
    let out = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: Some(TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha384)),
            size: 0,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(out.signature, None);
    let mut expected_digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let expected_digest =
        hash::<RustCrypto>(TpmiAlgHash::Sha384, &[&full_data], &mut expected_digest_buf).unwrap();
    match out.certify_info.0.attested {
        TpmuAttest::NvDigest(info) => {
            assert_eq!(info.index_name, expected_name.as_name());
            assert_eq!(info.nv_digest.as_slice(), expected_digest.digest());
        }
        other => panic!("expected TpmuAttest::NvDigest, got {other:?}"),
    }
}

#[test]
fn signed_certify_ecdsa_hmac_eddsa_mldsa_and_obfuscation() {
    let mut platform = CryptoPlatform {
        now_ms: 42_000,
        fw_version: 0xDEAD_BEEF_CAFE_BABE,
    };
    let mut state = State::<CryptoPlatform>::default();
    let idx = Handle(0x0150_0003);
    let data = b"certified-nv-payload-0123456789";

    let mut engine = start_engine(&mut platform, &mut state);
    let mut rng = <RustCrypto as Random>::Rng::default();
    let ecdsa_handle = Handle(0x8000_0000);
    let (ecdsa_obj, ecdsa_verify_key) = make_ecdsa_signer(
        &mut rng,
        ecdsa_handle,
        Handle::RH_ENDORSEMENT,
        b"sign-pw",
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
    );
    let ecdsa_qn = ecdsa_obj.qualified_name.clone();
    engine.state_mut().objects.insert(ecdsa_obj).unwrap();

    let hmac_handle = Handle(0x8000_0001);
    let hmac_secret = b"my-hmac-key-secret";
    engine
        .state_mut()
        .objects
        .insert(make_hmac_signer(hmac_handle, hmac_secret))
        .unwrap();

    let mldsa_handle = Handle(0x8000_0002);
    let mldsa_obj = make_mldsa_signer(&mut rng, mldsa_handle, TpmiAlgHash::Sha384);
    engine.state_mut().objects.insert(mldsa_obj).unwrap();

    let hmldsa_handle = Handle(0x8000_0003);
    let hmldsa_obj = make_hash_mldsa_signer(&mut rng, hmldsa_handle, TpmiAlgHash::Sha512);
    engine.state_mut().objects.insert(hmldsa_obj).unwrap();
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        idx,
        b"",
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        data.len() as u16,
    );
    write_index(&mut engine, Handle::RH_OWNER, idx, b"", 0, data);

    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let mut attest_buf = [0u8; tpm2::TpmsAttest::MAX_SIZE];
    let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];

    // 1. Endorsement-hierarchy ECDSA signer: un-obfuscated firmware_version, valid signature.
    let out = run_command_with_sessions(
        &NVCertify {
            sign_handle: Some(obj_handle(ecdsa_handle)),
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::new(b"qd").unwrap(),
            in_scheme: None,
            size: 10,
            offset: 2,
        },
        (
            PasswordSession::new(b"sign-pw").unwrap(),
            PasswordSession::default(),
        ),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_eq!(out.certify_info.0.qualified_signer, ecdsa_qn.as_name());
    assert_eq!(out.certify_info.0.firmware_version, 0xDEAD_BEEF_CAFE_BABE);
    assert!(matches!(out.signature, Some(TpmtSignature::Ecdsa(_))));
    let attest_len = out.certify_info.0.marshal(&mut attest_buf);
    let attest_digest = hash::<RustCrypto>(
        TpmiAlgHash::Sha256,
        &[&attest_buf[..attest_len]],
        &mut digest_buf,
    )
    .unwrap();
    assert!(
        ecdsa_verify_key
            .verify(attest_digest.digest(), out.signature.unwrap())
            .unwrap()
    );

    // 2. Owner-hierarchy HMAC signer: obfuscated firmware_version, verifiable HMAC signature.
    let out = run_command_with_sessions(
        &NVCertify {
            sign_handle: Some(obj_handle(hmac_handle)),
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: Some(TpmtSigScheme::Hmac(TpmiAlgHash::Sha256)),
            size: 0,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert_ne!(out.certify_info.0.firmware_version, 0xDEAD_BEEF_CAFE_BABE);
    let attest_len = out.certify_info.0.marshal(&mut attest_buf);
    let attest_digest = hash::<RustCrypto>(
        TpmiAlgHash::Sha256,
        &[&attest_buf[..attest_len]],
        &mut digest_buf,
    )
    .unwrap();
    let mut mac_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let expected_mac = hmac::<RustCrypto>(
        TpmiAlgHash::Sha256,
        hmac_secret,
        &[attest_digest.digest()],
        &mut mac_buf,
    )
    .unwrap();
    assert_eq!(out.signature, Some(TpmtSignature::Hmac(expected_mac)));

    // 3. Pure ML-DSA (`name_alg = Sha384`): digest uses `name_alg` (Errata v1).
    let out = run_command_with_sessions(
        &NVCertify {
            sign_handle: Some(obj_handle(mldsa_handle)),
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 0,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert!(matches!(out.signature, Some(TpmtSignature::Mldsa(_))));
    let expected = hash::<RustCrypto>(TpmiAlgHash::Sha384, &[data], &mut digest_buf).unwrap();
    match out.certify_info.0.attested {
        TpmuAttest::NvDigest(info) => assert_eq!(info.nv_digest.as_slice(), expected.digest()),
        other => panic!("expected NvDigest, got {other:?}"),
    }

    // 4. HashML-DSA (`prehash = Sha512`, `name_alg = Sha256`): digest uses `parms.hash_alg` (SHA-512).
    let out = run_command_with_sessions(
        &NVCertify {
            sign_handle: Some(obj_handle(hmldsa_handle)),
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: Some(TpmtSigScheme::HashMldsa),
            size: 0,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert!(matches!(out.signature, Some(TpmtSignature::HashMldsa(_))));
    let expected = hash::<RustCrypto>(TpmiAlgHash::Sha512, &[data], &mut digest_buf).unwrap();
    match out.certify_info.0.attested {
        TpmuAttest::NvDigest(info) => assert_eq!(info.nv_digest.as_slice(), expected.digest()),
        other => panic!("expected NvDigest, got {other:?}"),
    }
}

#[test]
fn ed25519_eddsa_and_hasheddsa_nv_digest_hash_selection() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::<CryptoPlatform>::default();
    let idx = Handle(0x0150_0004);
    let data = b"ed25519-digest-selection";

    let mut engine = start_engine(&mut platform, &mut state);
    let mut rng = <RustCrypto as Random>::Rng::default();
    // Pure Ed25519 (`name_alg = Sha384`) -> uses `name_alg` (SHA-384).
    let ed_handle = Handle(0x8000_0000);
    let ed_obj = make_ed25519_signer(
        &mut rng,
        ed_handle,
        TpmtEccScheme::Eddsa,
        TpmiAlgHash::Sha384,
    );
    engine.state_mut().objects.insert(ed_obj).unwrap();

    // HashEdDSA on Curve25519 (`name_alg = Sha256`) -> uses fixed SHA-512 pre-hash (`SpecBugs.md`).
    let hed_handle = Handle(0x8000_0001);
    let hed_obj = make_ed25519_signer(
        &mut rng,
        hed_handle,
        TpmtEccScheme::HashEddsa,
        TpmiAlgHash::Sha256,
    );
    engine.state_mut().objects.insert(hed_obj).unwrap();
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        idx,
        b"",
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        data.len() as u16,
    );
    write_index(&mut engine, Handle::RH_OWNER, idx, b"", 0, data);

    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];

    let out = run_command_with_sessions(
        &NVCertify {
            sign_handle: Some(obj_handle(ed_handle)),
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 0,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert!(matches!(out.signature, Some(TpmtSignature::Eddsa(_))));
    let expected = hash::<RustCrypto>(TpmiAlgHash::Sha384, &[data], &mut digest_buf).unwrap();
    match out.certify_info.0.attested {
        TpmuAttest::NvDigest(info) => assert_eq!(info.nv_digest.as_slice(), expected.digest()),
        other => panic!("expected NvDigest, got {other:?}"),
    }

    let out = run_command_with_sessions(
        &NVCertify {
            sign_handle: Some(obj_handle(hed_handle)),
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 0,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    assert!(matches!(out.signature, Some(TpmtSignature::HashEddsa(_))));
    let expected = hash::<RustCrypto>(TpmiAlgHash::Sha512, &[data], &mut digest_buf).unwrap();
    match out.certify_info.0.attested {
        TpmuAttest::NvDigest(info) => assert_eq!(info.nv_digest.as_slice(), expected.digest()),
        other => panic!("expected NvDigest, got {other:?}"),
    }
}

#[test]
fn nv_access_unwritten_self_auth_and_read_lock() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::default();
    let idx = Handle(0x0150_0005);

    let mut engine = start_engine(&mut platform, &mut state);
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        idx,
        b"idx-secret",
        TpmaNv::OWNERWRITE | TpmaNv::AUTHREAD | TpmaNv::READ_STCLEAR,
        16,
    );

    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    // Part 3 §31.1: self-authorized `NV_Certify` on an unwritten index returns
    // `TPM_RC_NV_UNINITIALIZED` BEFORE verifying the NV index `authValue`.
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(idx),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: Some(TpmtSigScheme::Rsassa(TpmiAlgHash::Sha256)),
            size: 0,
            offset: 0,
        },
        (
            PasswordSession::default(),
            PasswordSession::new(b"wrong-password").unwrap(),
        ),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::NV_UNINITIALIZED));

    // Owner auth on an index without `OWNERREAD` -> `TPM_RC_NV_AUTHORIZATION`
    // (precedes `NV_UNINITIALIZED`).
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 4,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::NV_AUTHORIZATION));

    // Write the index. Now wrong self-auth password returns `AUTH_FAIL + S2`.
    write_index(&mut engine, Handle::RH_OWNER, idx, b"", 0, &[0x55; 16]);
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(idx),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 8,
            offset: 0,
        },
        (
            PasswordSession::default(),
            PasswordSession::new(b"wrong-password").unwrap(),
        ),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::AUTH_FAIL.with(Position::session(2)))
    );

    // Correct self-auth succeeds.
    run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(idx),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 8,
            offset: 0,
        },
        (
            PasswordSession::default(),
            PasswordSession::new(b"idx-secret").unwrap(),
        ),
        &mut engine,
        &mut rsp,
    )
    .unwrap();

    // Read-lock the index; `NV_Certify` now returns `TPM_RC_NV_LOCKED`.
    run_command_with_sessions(
        &NVReadLock {
            auth_handle: entity_handle(idx),
            nv_index: nv_handle(idx),
        },
        PasswordSession::new(b"idx-secret").unwrap(),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(idx),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 8,
            offset: 0,
        },
        (
            PasswordSession::default(),
            PasswordSession::new(b"idx-secret").unwrap(),
        ),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::NV_LOCKED));

    // Self-auth on an index without `AUTHREAD` returns `TPM_RC_AUTH_UNAVAILABLE`
    // even when unwritten.
    let idx_no_authread = Handle(0x0150_0006);
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        idx_no_authread,
        b"pw",
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        8,
    );
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(idx_no_authread),
            nv_index: nv_handle(idx_no_authread),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 4,
            offset: 0,
        },
        (
            PasswordSession::default(),
            PasswordSession::new(b"pw").unwrap(),
        ),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE));
}

#[test]
fn handle_session_auth_and_scheme_validation_order() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::<CryptoPlatform>::default();
    let idx = Handle(0x0150_0007);

    let mut engine = start_engine(&mut platform, &mut state);
    let mut rng = <RustCrypto as Random>::Rng::default();
    let signer_handle = Handle(0x8000_0000);
    let (signer_obj, _) = make_ecdsa_signer(
        &mut rng,
        signer_handle,
        Handle::RH_OWNER,
        b"",
        TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
    );
    engine.state_mut().objects.insert(signer_obj).unwrap();

    let non_sign_handle = Handle(0x8000_0001);
    let (non_sign, _) = make_ecdsa_signer(
        &mut rng,
        non_sign_handle,
        Handle::RH_OWNER,
        b"",
        TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH,
    );
    engine.state_mut().objects.insert(non_sign).unwrap();

    let dual_handle = Handle(0x8000_0002);
    let (dual, _) = make_ecdsa_signer(
        &mut rng,
        dual_handle,
        Handle::RH_OWNER,
        b"",
        TpmaObject::SIGN_ENCRYPT | TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH,
    );
    engine.state_mut().objects.insert(dual).unwrap();

    let no_uwa_handle = Handle(0x8000_0003);
    let (no_uwa, _) = make_ecdsa_signer(
        &mut rng,
        no_uwa_handle,
        Handle::RH_OWNER,
        b"",
        TpmaObject::SIGN_ENCRYPT,
    );
    engine.state_mut().objects.insert(no_uwa).unwrap();
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        idx,
        b"",
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        16,
    );

    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    // 1. Unloaded `signHandle` -> `TPM_RC_REFERENCE_H0` before `nvIndex` checks.
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: Some(obj_handle(Handle(0x8000_00FF))),
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(Handle(0x0150_9999)),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 4,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::REFERENCE_H0));

    // 2. Missing `nvIndex` -> `TPM_RC_HANDLE + H3`.
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(Handle(0x0150_9999)),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 4,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(3)))
    );

    // 3. Invalid `authHandle` type (`RH_ENDORSEMENT`) -> `TPM_RC_VALUE + H2`.
    let mut raw_body = Vec::new();
    raw_body.extend_from_slice(&Handle::RH_NULL.0.to_be_bytes());
    raw_body.extend_from_slice(&Handle::RH_ENDORSEMENT.0.to_be_bytes());
    raw_body.extend_from_slice(&idx.0.to_be_bytes());
    let cmd = raw_cmd(
        SESSIONS,
        (CommandHeader::MAX_SIZE + raw_body.len()) as u32,
        TpmCc::NVCertify,
        &raw_body,
    );
    let rc = parse_error_response(engine.execute_command(Locality::ZERO, &cmd, &mut rsp));
    assert_eq!(rc, TpmRc::VALUE.with(Position::handle(2)));

    // 4. Only 1 session (even with `signHandle == TPM_RH_NULL`) -> `TPM_RC_AUTH_MISSING`.
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 4,
            offset: 0,
        },
        PasswordSession::default(),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_MISSING));

    // 5. Wrong password on `TPM_RH_NULL` signHandle -> `TPM_RC_BAD_AUTH + S1`.
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 4,
            offset: 0,
        },
        (
            PasswordSession::new(b"non-empty").unwrap(),
            PasswordSession::default(),
        ),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1)))
    );

    // 6. Signer scheme mismatch is checked BEFORE `NV_UNINITIALIZED` (on unwritten index).
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: Some(obj_handle(signer_handle)),
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: Some(TpmtSigScheme::Rsassa(TpmiAlgHash::Sha256)),
            size: 4,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::SCHEME.with(Position::parameter(2)))
    );

    // 7. Non-signing key -> `TPM_RC_KEY + H1` before `NV_UNINITIALIZED`.
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: Some(obj_handle(non_sign_handle)),
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 4,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(err, ClientError::Tpm(TpmRc::KEY.with(Position::handle(1))));

    // 8. Dual-use key (#364) -> `TPM_RC_ATTRIBUTES + H1`.
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: Some(obj_handle(dual_handle)),
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 4,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::ATTRIBUTES.with(Position::handle(1)))
    );

    // 9. `userWithAuth` clear on signer -> `TPM_RC_POLICY_FAIL + S1`.
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: Some(obj_handle(no_uwa_handle)),
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 4,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::POLICY_FAIL.with(Position::session(1)))
    );
}

#[test]
fn unsupported_in_scheme_hash_returns_rc_hash_p2() {
    let mut platform = Sha256OnlyPlatform;
    let mut state = State::default();
    let idx = Handle(0x0150_0008);

    let mut engine = start_engine(&mut platform, &mut state);
    define_index(
        &mut engine,
        Handle::RH_OWNER,
        idx,
        b"",
        TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        8,
    );
    write_index(&mut engine, Handle::RH_OWNER, idx, b"", 0, &[0x11; 8]);

    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    // Supported scheme family (`HMAC`) with an unsupported hash (`SHA-384`) -> `TPM_RC_HASH + P2`.
    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(Handle::RH_OWNER),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: Some(TpmtSigScheme::Hmac(TpmiAlgHash::Sha384)),
            size: 0,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HASH.with(Position::parameter(2)))
    );

    // Backend-disabled (`RSASSA`) and unimplemented (`ECSCHNORR`) schemes -> `TPM_RC_SCHEME + P2`
    // even when paired with an unsupported hash or `TPM_RH_NULL`.
    for bad_scheme in [
        TpmtSigScheme::Rsassa(TpmiAlgHash::Sha256),
        TpmtSigScheme::Rsassa(TpmiAlgHash::Sha384),
        TpmtSigScheme::Ecschnorr(TpmiAlgHash::Sha256),
    ] {
        let err = run_command_with_sessions(
            &NVCertify {
                sign_handle: None,
                auth_handle: entity_handle(Handle::RH_OWNER),
                nv_index: nv_handle(idx),
                qualifying_data: Tpm2bData::default(),
                in_scheme: Some(bad_scheme),
                size: 0,
                offset: 0,
            },
            (PasswordSession::default(), PasswordSession::default()),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::SCHEME.with(Position::parameter(2)))
        );
    }

    // Wire-order validation: truncated `ECDAA` (missing count + P3/P4) and
    // unsupported `HMAC(Sha384)` with truncated P3/P4 fail at P2 before reading
    // P3/P4 or trailing bytes.
    let build_raw_nv_certify = |params: &[u8]| -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&Handle::RH_NULL.0.to_be_bytes());
        body.extend_from_slice(&Handle::RH_OWNER.0.to_be_bytes());
        body.extend_from_slice(&idx.0.to_be_bytes());
        // Two empty password sessions (9 bytes each = 18 bytes).
        let mut sess = Vec::new();
        for _ in 0..2 {
            sess.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
            sess.extend_from_slice(&0u16.to_be_bytes()); // nonce
            sess.push(0u8); // attributes
            sess.extend_from_slice(&0u16.to_be_bytes()); // hmac
        }
        body.extend_from_slice(&(sess.len() as u32).to_be_bytes());
        body.extend_from_slice(&sess);
        body.extend_from_slice(params);
        let total = 10 + body.len();
        let mut cmd = Vec::with_capacity(total);
        cmd.extend_from_slice(&0x8002u16.to_be_bytes()); // TPM_ST_SESSIONS
        cmd.extend_from_slice(&(total as u32).to_be_bytes());
        cmd.extend_from_slice(&tpm2::TpmCc::NVCertify.code().to_be_bytes());
        cmd.extend_from_slice(&body);
        cmd
    };

    // P1 = empty qualifyingData (0x00, 0x00), P2 = ECDAA (0x00, 0x1A) + Sha256 (0x00, 0x0B), truncated before count/P3/P4.
    let ecdaa_trunc = build_raw_nv_certify(&[0x00, 0x00, 0x00, 0x1A, 0x00, 0x0B]);
    let mut rsp_slice: &[u8] = engine.execute_command(Locality::ZERO, &ecdaa_trunc, &mut rsp);
    let hdr = <tpm2::ResponseHeader as tpm2::Unmarshal>::unmarshal(&mut rsp_slice).unwrap();
    assert_eq!(hdr.rc, Err(TpmRc::SCHEME.with(Position::parameter(2))));

    // P1 = empty, P2 = HMAC (0x00, 0x05) + Sha384 (0x00, 0x0C), truncated before P3/P4.
    let hmac_bad_hash_trunc = build_raw_nv_certify(&[0x00, 0x00, 0x00, 0x05, 0x00, 0x0C]);
    let mut rsp_slice: &[u8] =
        engine.execute_command(Locality::ZERO, &hmac_bad_hash_trunc, &mut rsp);
    let hdr = <tpm2::ResponseHeader as tpm2::Unmarshal>::unmarshal(&mut rsp_slice).unwrap();
    assert_eq!(hdr.rc, Err(TpmRc::HASH.with(Position::parameter(2))));
}

#[test]
fn disabled_platform_hierarchy_rejects_platform_auth_handle() {
    let mut platform = CryptoPlatform::default();
    let mut state = State::<CryptoPlatform>::default();
    let idx = Handle(0x0150_0009);

    let mut engine = start_engine(&mut platform, &mut state);
    define_index(
        &mut engine,
        Handle::RH_PLATFORM,
        idx,
        b"pw",
        TpmaNv::PLATFORMCREATE | TpmaNv::PPWRITE | TpmaNv::PPREAD | TpmaNv::AUTHREAD,
        4,
    );
    write_index(&mut engine, Handle::RH_PLATFORM, idx, b"", 0, b"data");

    // Disable `phEnable` while keeping `phEnableNV` set: the platform NV Index
    // remains accessible, but `authHandle = TPM_RH_PLATFORM` must fail with
    // `TPM_RC_HIERARCHY + H2` (Part 3 §5.4 item 2.5).
    engine.state_mut().ph_enable = false;
    assert!(engine.state().nv.clear.ph_enable_nv);
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];

    let err = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(Handle::RH_PLATFORM),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 4,
            offset: 0,
        },
        (PasswordSession::default(), PasswordSession::default()),
        &mut engine,
        &mut rsp,
    )
    .unwrap_err();
    assert_eq!(
        err,
        ClientError::Tpm(TpmRc::HIERARCHY.with(Position::handle(2)))
    );

    // Self-authorization on the same index still succeeds while `phEnableNV` is set.
    let out = run_command_with_sessions(
        &NVCertify {
            sign_handle: None,
            auth_handle: entity_handle(idx),
            nv_index: nv_handle(idx),
            qualifying_data: Tpm2bData::default(),
            in_scheme: None,
            size: 4,
            offset: 0,
        },
        (
            PasswordSession::default(),
            PasswordSession::new(b"pw").unwrap(),
        ),
        &mut engine,
        &mut rsp,
    )
    .unwrap();
    match out.certify_info.0.attested {
        TpmuAttest::Nv(info) => assert_eq!(info.nv_contents.as_slice(), b"data"),
        other => panic!("expected TpmuAttest::Nv, got {other:?}"),
    }
}
