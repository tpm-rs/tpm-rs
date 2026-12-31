mod common;

use core::cell::Cell;

use common::{
    NO_SESSIONS, SESSIONS, TestIndexData, TestPlatform, TestRng, raw_cmd, set_primary_policy,
    shutdown, startup,
};
use tpm2::commands::{GetCapability, GetTestResult, SelfTest, StartAuthSession, TestParms};
use tpm2::crypto::backend::{
    Cmac, Ecc, EccCurve, EdwardsCurve, Hash, HashState, Hmac, HmacState, Mldsa, MldsaKey, Mlkem,
    MlkemKey, PrivateKey, Random, Rsa, RsaKey, Symmetric, SymmetricState,
};
use tpm2::crypto::{Block, Crypto, CryptoError, Direction};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Alg, AlgSym, EntityHandle, Handle, Hkdf, Locality, Marshal, ResponseHeader, Tpm2bNonce, TpmCap,
    TpmCc, TpmEccCurve, TpmPt, TpmPtPcr, TpmSe, TpmSu, TpmaCc, TpmaMlParameterSet, TpmaPermanent,
    TpmaStartupClear, TpmiAlgCipherMode, TpmiAlgHash, TpmiAlgSymMode, TpmiMldsaParms,
    TpmiMlkemParms, TpmiRsaKeyBits, TpmsCapabilityData, TpmsEccParms, TpmsHashMldsaParms,
    TpmsMldsaParms, TpmsMlkemParms, TpmsPcrSelect, TpmsRsaParms, TpmtEccScheme, TpmtHa,
    TpmtKeyedHashScheme, TpmtPublicParms, TpmtRsaScheme, TpmtSymDefObject, Unmarshal,
    UnmarshalResponse,
};
use tpm2_client::{ClientError, run_command};
use tpm2_engine::nv::StorageError;
use tpm2_engine::object::LoadedObject;
use tpm2_engine::pcr::{PcClientBank, PcClientPcrs, alg as pcr_alg};
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{Session, State};
use tpm2_engine::{Engine, MAX_COMMAND_SIZE, MAX_RESPONSE_SIZE};

// ---------------------------------------------------------------------------
// Backend-agnostic partial mock Crypto for capability & TestParms tests
// ---------------------------------------------------------------------------

struct FakeHash32;
impl HashState<32> for FakeHash32 {
    fn init() -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn update(&mut self, _: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        out.fill(0xA5);
        Ok(())
    }
}

struct FakeHash48;
impl HashState<48> for FakeHash48 {
    fn init() -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn update(&mut self, _: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn finalize(&mut self, out: &mut [u8; 48]) -> Result<(), CryptoError> {
        out.fill(0xA5);
        Ok(())
    }
}

struct FakeHmac32;
impl HmacState<32> for FakeHmac32 {
    fn init(_: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn update(&mut self, _: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        out.fill(0x5A);
        Ok(())
    }
}

struct FakeAes128;
impl SymmetricState<16> for FakeAes128 {
    fn init(_: &[u8; 16]) -> Result<Self, CryptoError> {
        Ok(Self)
    }
    fn ctr(&self, _: &mut Block, _: &mut [u8]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn ofb(&self, _: &mut Block, _: &mut [u8]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn cbc(&self, _: Direction, _: &mut Block, _: &mut [Block]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn cfb(&self, _: Direction, _: &mut Block, _: &mut [u8]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn ecb(&self, _: Direction, _: &mut [Block]) -> Result<(), CryptoError> {
        Ok(())
    }
}

struct FakeKey;

impl<const PUB: usize, const PRIV: usize, R: Random + ?Sized, P> PrivateKey<PUB, PRIV, R, P>
    for FakeKey
{
    type PublicKey = FakeKey;
    fn generate(_: &mut R::Rng, _: P) -> Result<Self, CryptoError> {
        Ok(FakeKey)
    }
    fn generate_deterministic(_: &mut R::Drbg, _: P) -> Result<Self, CryptoError> {
        Ok(FakeKey)
    }
    fn load(_: Self::PublicKey, _: &[u8; PRIV]) -> Result<Option<Self>, CryptoError> {
        Ok(Some(FakeKey))
    }
    fn store(&self, out: &mut [u8; PRIV]) -> Result<(), CryptoError> {
        out.fill(0);
        Ok(())
    }
    fn as_public(&self) -> &Self::PublicKey {
        self
    }
    fn load_public(_: P, _: &[u8; PUB]) -> Result<Option<Self::PublicKey>, CryptoError> {
        Ok(Some(FakeKey))
    }
    fn store_public(_: &Self::PublicKey, out: &mut [u8; PUB]) -> Result<(), CryptoError> {
        out.fill(0);
        Ok(())
    }
}

impl<R: Random + ?Sized> RsaKey<256, 128, R> for FakeKey {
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
        _: &mut R::Rng,
        _: &[u8; 256],
        _: &mut [u8; 256],
    ) -> Result<Option<()>, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn oaep_encrypt(
        _: &Self::PublicKey,
        _: &mut R::Rng,
        _: TpmiAlgHash,
        _: &[u8],
        _: &[u8],
        _: &mut [u8; 256],
    ) -> Result<Option<()>, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn oaep_decrypt(
        &self,
        _: &mut R::Rng,
        _: TpmiAlgHash,
        _: &[u8],
        _: &[u8; 256],
        _: &mut [u8; 256],
    ) -> Result<Option<usize>, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn rsaes_encrypt(
        _: &Self::PublicKey,
        _: &mut R::Rng,
        _: &[u8],
        _: &mut [u8; 256],
    ) -> Result<Option<()>, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn rsaes_decrypt(
        &self,
        _: &mut R::Rng,
        _: &[u8; 256],
        _: &mut [u8; 256],
    ) -> Result<Option<usize>, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn rsassa_sign(
        &self,
        _: &mut R::Rng,
        _: TpmtHa<'_>,
        _: &mut [u8; 256],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn rsassa_verify(
        _: &Self::PublicKey,
        _: TpmtHa<'_>,
        _: &[u8; 256],
    ) -> Result<bool, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn rsapss_sign(
        &self,
        _: &mut R::Rng,
        _: TpmtHa<'_>,
        _: &mut [u8; 256],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn rsapss_verify(
        _: &Self::PublicKey,
        _: TpmtHa<'_>,
        _: &[u8; 256],
    ) -> Result<bool, CryptoError> {
        Err(CryptoError::Unsupported)
    }
}

impl<R: Random + ?Sized> EccCurve<32, 64, R> for FakeKey {
    fn ecdh(
        &self,
        _: &Self::PublicKey,
        _: &mut [u8; 32],
        _: &mut [u8; 32],
    ) -> Result<Option<()>, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn sign(
        &self,
        _: &mut R::Rng,
        _: &[u8],
        _: &mut [u8; 32],
        _: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn verify(
        _: &Self::PublicKey,
        _: &[u8],
        _: &[u8; 32],
        _: &[u8; 32],
    ) -> Result<bool, CryptoError> {
        Err(CryptoError::Unsupported)
    }
}

impl<R: Random + ?Sized> EdwardsCurve<32, R> for FakeKey {
    fn sign_message(
        &self,
        _: &[&[u8]],
        _: &mut [u8; 32],
        _: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn sign_prehash(
        &self,
        _: &[u8; 64],
        _: &mut [u8; 32],
        _: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn verify_message(
        _: &Self::PublicKey,
        _: &[&[u8]],
        _: &[u8; 32],
        _: &[u8; 32],
    ) -> Result<bool, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn verify_prehash(
        _: &Self::PublicKey,
        _: &[u8; 64],
        _: &[u8; 32],
        _: &[u8; 32],
    ) -> Result<bool, CryptoError> {
        Err(CryptoError::Unsupported)
    }
}

impl<R: Random + ?Sized> MldsaKey<1952, 3309, R> for FakeKey {
    fn sign_message(
        &self,
        _: &mut R::Rng,
        _: &[u8],
        _: &[&[u8]],
        _: &mut [u8; 3309],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn verify_message(
        _: &Self::PublicKey,
        _: &[u8],
        _: &[&[u8]],
        _: &[u8; 3309],
    ) -> Result<bool, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn sign_mu(&self, _: &mut R::Rng, _: &[u8; 64], _: &mut [u8; 3309]) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn verify_mu(_: &Self::PublicKey, _: &[u8; 64], _: &[u8; 3309]) -> Result<bool, CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn sign_prehash(
        &self,
        _: &mut R::Rng,
        _: &[u8],
        _: TpmtHa<'_>,
        _: &mut [u8; 3309],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn verify_prehash(
        _: &Self::PublicKey,
        _: &[u8],
        _: TpmtHa<'_>,
        _: &[u8; 3309],
    ) -> Result<bool, CryptoError> {
        Err(CryptoError::Unsupported)
    }
}

impl<R: Random + ?Sized> MlkemKey<1184, 1088, R> for FakeKey {
    fn encapsulate(
        _: &Self::PublicKey,
        _: &mut R::Rng,
        _: &mut [u8; 1088],
        _: &mut [u8; 32],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
    fn decapsulate(&self, _: &[u8; 1088], _: &mut [u8; 32]) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
}

/// Partial crypto backend supporting a specific subset:
/// SHA-256, SHA3-384, HMAC-SHA256, AES-128, RSA-2048, NIST P-256, Ed25519,
/// ML-DSA-65, ML-KEM-768.
struct PartialCrypto;

impl Random for PartialCrypto {
    type Rng = TestRng;
    type Drbg = TestRng;
}
impl Hash for PartialCrypto {
    type Sha1 = !;
    type Sha256 = FakeHash32;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = FakeHash48;
    type Sha3_512 = !;
}
impl Hmac for PartialCrypto {
    type Sha1 = !;
    type Sha256 = FakeHmac32;
    type Sha384 = !;
    type Sha512 = !;
    type Sm3_256 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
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
impl Symmetric for PartialCrypto {
    type Aes128 = FakeAes128;
    type Aes192 = !;
    type Aes256 = !;
    type Sm4_128 = !;
    type Camellia128 = !;
    type Camellia192 = !;
    type Camellia256 = !;
}
impl Rsa for PartialCrypto {
    type Rsa1024 = !;
    type Rsa2048 = FakeKey;
    type Rsa3072 = !;
    type Rsa4096 = !;
}
impl Ecc for PartialCrypto {
    type NistP192 = !;
    type NistP224 = !;
    type NistP256 = FakeKey;
    type NistP384 = !;
    type NistP521 = !;
    type BNP256 = !;
    type BNP638 = !;
    type SM2P256 = !;
    type BpP256R1 = !;
    type BpP384R1 = !;
    type BpP512R1 = !;
    type Ed25519 = FakeKey;
    type Ed448 = !;
    type X25519 = !;
    type X448 = !;
}
impl Mldsa for PartialCrypto {
    type Mldsa44 = !;
    type Mldsa65 = FakeKey;
    type Mldsa87 = !;
}
impl Mlkem for PartialCrypto {
    type Mlkem512 = !;
    type Mlkem768 = FakeKey;
    type Mlkem1024 = !;
}
impl Crypto for PartialCrypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a == b
    }
}

struct CapPlatform {
    manufacturer: u32,
    vendor_strings: [u32; 4],
    vendor_tpm_type: u32,
    firmware_version: u64,
    firmware_svn: (u16, u16),
    fail_load_nv: bool,
    fail_self_test: Cell<bool>,
    self_test_calls: Cell<u32>,
    last_full_test: Cell<Option<bool>>,
}

impl Default for CapPlatform {
    fn default() -> Self {
        Self {
            manufacturer: u32::from_be_bytes(*b"TPMR"),
            vendor_strings: [
                u32::from_be_bytes(*b"tpm-"),
                u32::from_be_bytes(*b"rs  "),
                0,
                0,
            ],
            vendor_tpm_type: 1,
            firmware_version: 0x0001_0002_0003_0004,
            firmware_svn: (2, 10),
            fail_load_nv: false,
            fail_self_test: Cell::new(false),
            self_test_calls: Cell::new(0),
            last_full_test: Cell::new(None),
        }
    }
}

impl Platform for CapPlatform {
    type Crypto = PartialCrypto;
    type IndexData = TestIndexData;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
    type SessionSlots = FixedSlots<Session, 4>;
    type PcrState = PcClientPcrs<PcClientBank<pcr_alg::Sha256, 32>>;

    fn reseed(&mut self, _rng: &mut TestRng) -> Result<(), CryptoError> {
        Ok(())
    }

    fn time_ms(&self) -> u64 {
        0
    }

    fn firmware_version(&self) -> u64 {
        self.firmware_version
    }

    fn manufacturer(&self) -> u32 {
        self.manufacturer
    }

    fn vendor_strings(&self) -> [u32; 4] {
        self.vendor_strings
    }

    fn vendor_tpm_type(&self) -> u32 {
        self.vendor_tpm_type
    }

    fn firmware_svn(&self) -> (u16, u16) {
        self.firmware_svn
    }

    fn load_nv(&mut self, _nv: &mut tpm2_engine::state::Nv<Self>) -> Result<(), StorageError> {
        if self.fail_load_nv {
            return Err(StorageError::HardwareError);
        }
        Ok(())
    }

    fn self_test(&mut self, full_test: bool) -> Result<(), CryptoError> {
        self.self_test_calls.set(self.self_test_calls.get() + 1);
        self.last_full_test.set(Some(full_test));
        if self.fail_self_test.get() {
            return Err(CryptoError::Internal);
        }
        Ok(())
    }
}

fn exec_self_test<P: Platform>(
    engine: &mut Engine<'_, P>,
    full_test: bool,
) -> Result<(), ClientError<tpm2_engine::ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&SelfTest { full_test }, engine, &mut rsp)
}

fn exec_test_parms<P: Platform>(
    engine: &mut Engine<'_, P>,
    parameters: TpmtPublicParms,
) -> Result<(), ClientError<tpm2_engine::ResponseBufferTooSmall>> {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command(&TestParms { parameters }, engine, &mut rsp)
}

fn exec_raw_rc<P: Platform>(engine: &mut Engine<'_, P>, cmd: &[u8]) -> TpmRc {
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let mut slice: &[u8] = engine.execute_command(Locality::ZERO, cmd, &mut rsp);
    ResponseHeader::unmarshal(&mut slice)
        .unwrap()
        .rc
        .unwrap_err()
}

fn exec_get_cap<'a, P: Platform>(
    engine: &mut Engine<'_, P>,
    capability: TpmCap,
    property: u32,
    property_count: u32,
    rsp_buf: &'a mut [u8; MAX_RESPONSE_SIZE],
) -> Result<(bool, TpmsCapabilityData<'a>), TpmRc> {
    let mut cmd_buf = [0u8; MAX_COMMAND_SIZE];
    let cmd = GetCapability {
        capability,
        property,
        property_count,
    };
    let mut param_buf = [0u8; GetCapability::MAX_SIZE];
    let param_len = cmd.marshal(&mut param_buf);
    let total = 10 + param_len;
    cmd_buf[0..2].copy_from_slice(&NO_SESSIONS.to_be_bytes());
    cmd_buf[2..6].copy_from_slice(&(total as u32).to_be_bytes());
    cmd_buf[6..10].copy_from_slice(&TpmCc::GetCapability.code().to_be_bytes());
    cmd_buf[10..total].copy_from_slice(&param_buf[..param_len]);

    let out_len = engine
        .execute_command(Locality::ZERO, &cmd_buf[..total], rsp_buf)
        .len();
    let mut slice = &rsp_buf[..out_len];
    let hdr = ResponseHeader::unmarshal(&mut slice).unwrap();
    hdr.rc?;
    let rsp = <GetCapability as tpm2::Command>::Response::unmarshal((), &mut slice).unwrap();
    assert!(slice.is_empty());
    Ok((rsp.more_data, rsp.capability_data))
}

fn exec_get_test_result<P: Platform>(
    engine: &mut Engine<'_, P>,
    rsp_buf: &mut [u8; MAX_RESPONSE_SIZE],
) -> Result<Result<(), TpmRc>, TpmRc> {
    let req = raw_cmd(NO_SESSIONS, 10, TpmCc::GetTestResult, &[]);
    let out_len = engine.execute_command(Locality::ZERO, &req, rsp_buf).len();
    let mut slice = &rsp_buf[..out_len];
    let hdr = ResponseHeader::unmarshal(&mut slice).unwrap();
    hdr.rc?;
    let rsp = <GetTestResult as tpm2::Command>::Response::unmarshal((), &mut slice).unwrap();
    assert!(slice.is_empty());
    assert!(rsp.out_data.as_slice().is_empty());
    Ok(rsp.test_result)
}

// ---------------------------------------------------------------------------
// SelfTest & GetTestResult tests
// ---------------------------------------------------------------------------

#[test]
fn self_test_and_get_test_result_lifecycle() {
    let mut platform = CapPlatform::default();
    let mut state = State::default();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    {
        let mut engine = Engine::init(&mut platform, &mut state);

        // Before Startup, both return TPM_RC_INITIALIZE.
        assert_eq!(
            exec_self_test(&mut engine, false),
            Err(ClientError::Tpm(TpmRc::INITIALIZE))
        );
        assert_eq!(
            exec_get_test_result(&mut engine, &mut rsp_buf),
            Err(TpmRc::INITIALIZE)
        );

        startup(&mut engine, TpmSu::Clear).unwrap();

        // Trailing bytes rejected with TPM_RC_SIZE.
        assert_eq!(
            exec_raw_rc(
                &mut engine,
                &raw_cmd(NO_SESSIONS, 12, TpmCc::SelfTest, &[0, 0])
            ),
            TpmRc::SIZE.to_rc()
        );
        assert_eq!(
            exec_raw_rc(
                &mut engine,
                &raw_cmd(NO_SESSIONS, 11, TpmCc::GetTestResult, &[0])
            ),
            TpmRc::SIZE.to_rc()
        );

        // Before SelfTest, GetTestResult returns TPM_RC_NEEDS_TEST.
        assert_eq!(
            exec_get_test_result(&mut engine, &mut rsp_buf),
            Ok(Err(TpmRc::NEEDS_TEST))
        );

        // SelfTest(false) runs platform self_test once.
        exec_self_test(&mut engine, false).unwrap();
        assert_eq!(engine.platform().self_test_calls.get(), 1);
        assert_eq!(engine.platform().last_full_test.get(), Some(false));

        // GetTestResult now returns TPM_RC_SUCCESS.
        assert_eq!(exec_get_test_result(&mut engine, &mut rsp_buf), Ok(Ok(())));

        // Subsequent SelfTest(false) is a no-op since all tests already ran.
        exec_self_test(&mut engine, false).unwrap();
        assert_eq!(engine.platform().self_test_calls.get(), 1);

        // SelfTest(true) always re-runs platform self_test.
        exec_self_test(&mut engine, true).unwrap();
        assert_eq!(engine.platform().self_test_calls.get(), 2);
        assert_eq!(engine.platform().last_full_test.get(), Some(true));
    }

    // Re-init clears self_test_done back to NEEDS_TEST.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        assert_eq!(
            exec_get_test_result(&mut engine, &mut rsp_buf),
            Ok(Err(TpmRc::NEEDS_TEST))
        );
    }
}

#[test]
fn failure_mode_get_test_result_and_get_capability() {
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    // Case 1: Failure during _TPM_Init (load_nv fails before Startup).
    {
        let mut platform = CapPlatform {
            fail_load_nv: true,
            ..Default::default()
        };
        let mut state = State::default();
        let mut engine = Engine::init(&mut platform, &mut state);

        // Other commands fail with TPM_RC_FAILURE.
        assert_eq!(
            startup(&mut engine, TpmSu::Clear),
            Err(ClientError::Tpm(TpmRc::FAILURE))
        );

        // GetTestResult works in failure mode even before Startup.
        assert_eq!(
            exec_get_test_result(&mut engine, &mut rsp_buf),
            Ok(Err(TpmRc::FAILURE))
        );

        // GetTestResult with TPM_ST_SESSIONS or trailing bytes returns TPM_RC_FAILURE.
        assert_eq!(
            exec_raw_rc(
                &mut engine,
                &raw_cmd(SESSIONS, 10, TpmCc::GetTestResult, &[])
            ),
            TpmRc::FAILURE
        );
        assert_eq!(
            exec_raw_rc(
                &mut engine,
                &raw_cmd(NO_SESSIONS, 11, TpmCc::GetTestResult, &[0])
            ),
            TpmRc::FAILURE
        );

        // GetCapability(TPMProperties) returns the 8 mandatory vendor/firmware properties.
        let (more, data) =
            exec_get_cap(&mut engine, TpmCap::TPMProperties, 0, 16, &mut rsp_buf).unwrap();
        assert!(!more);
        let TpmsCapabilityData::TpmProperties(props) = data else {
            panic!("expected TpmProperties");
        };
        let slice = props.as_slice();
        assert_eq!(slice.len(), 8);
        assert_eq!(slice[0].property, TpmPt::Manufacturer);
        assert_eq!(slice[0].value, u32::from_be_bytes(*b"TPMR"));
        assert_eq!(slice[6].property, TpmPt::FirmwareVersion1);
        assert_eq!(slice[6].value, 0x0001_0002);
        assert_eq!(slice[7].property, TpmPt::FirmwareVersion2);
        assert_eq!(slice[7].value, 0x0003_0004);

        // Property beyond FirmwareVersion2 returns empty list with moreData = false.
        let (more, data) = exec_get_cap(
            &mut engine,
            TpmCap::TPMProperties,
            u32::from(TpmPt::InputBuffer),
            8,
            &mut rsp_buf,
        )
        .unwrap();
        assert!(!more);
        let TpmsCapabilityData::TpmProperties(props) = data else {
            panic!("expected TpmProperties");
        };
        assert!(props.as_slice().is_empty());

        // Other capabilities return empty list with moreData = false in failure mode.
        let (more, data) = exec_get_cap(&mut engine, TpmCap::Algs, 0, 8, &mut rsp_buf).unwrap();
        assert!(!more);
        let TpmsCapabilityData::Algorithms(algs) = data else {
            panic!("expected Algorithms");
        };
        assert!(algs.as_slice().is_empty());

        // GetCapability with TPM_ST_SESSIONS returns TPM_RC_FAILURE in failure mode.
        assert_eq!(
            exec_raw_rc(
                &mut engine,
                &raw_cmd(SESSIONS, 22, TpmCc::GetCapability, &[0; 12])
            ),
            TpmRc::FAILURE
        );
    }

    // Case 2: Failure triggered by SelfTest.
    {
        let mut platform = CapPlatform {
            fail_self_test: Cell::new(true),
            ..Default::default()
        };
        let mut state = State::default();
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();

        assert_eq!(
            exec_self_test(&mut engine, true),
            Err(ClientError::Tpm(TpmRc::FAILURE))
        );
        assert_eq!(
            exec_get_test_result(&mut engine, &mut rsp_buf),
            Ok(Err(TpmRc::FAILURE))
        );
    }
}

// ---------------------------------------------------------------------------
// TestParms tests
// ---------------------------------------------------------------------------

#[test]
fn test_parms_partial_backend_and_364_rules() {
    let mut platform = CapPlatform::default();
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);

    // Pre-startup rejected.
    assert_eq!(
        exec_test_parms(&mut engine, TpmtPublicParms::KeyedHash(None)),
        Err(ClientError::Tpm(TpmRc::INITIALIZE))
    );

    startup(&mut engine, TpmSu::Clear).unwrap();

    let p1 = Position::parameter(1);

    // Supported cases.
    let valid_cases = [
        TpmtPublicParms::KeyedHash(None),
        TpmtPublicParms::KeyedHash(Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256))),
        TpmtPublicParms::Sym(TpmtSymDefObject {
            alg: AlgSym::Aes128,
            mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
        }),
        TpmtPublicParms::Rsa(TpmsRsaParms {
            symmetric: None,
            scheme: Some(TpmtRsaScheme::Rsassa(TpmiAlgHash::Sha256)),
            key_bits: TpmiRsaKeyBits::Rsa2048,
            exponent: 0,
        }),
        TpmtPublicParms::Rsa(TpmsRsaParms {
            symmetric: Some(TpmtSymDefObject {
                alg: AlgSym::Aes128,
                mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
            }),
            scheme: None,
            key_bits: TpmiRsaKeyBits::Rsa2048,
            exponent: 65537,
        }),
        TpmtPublicParms::Ecc(TpmsEccParms {
            symmetric: None,
            scheme: Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
            curve_id: TpmEccCurve::NistP256,
            kdf: None,
        }),
        TpmtPublicParms::Ecc(TpmsEccParms {
            symmetric: None,
            scheme: Some(TpmtEccScheme::Eddsa),
            curve_id: TpmEccCurve::Curve25519,
            kdf: None,
        }),
        TpmtPublicParms::Mldsa(TpmsMldsaParms {
            parameter_set: TpmiMldsaParms::Mldsa65,
            allow_external_mu: true,
        }),
        TpmtPublicParms::HashMldsa(TpmsHashMldsaParms {
            parameter_set: TpmiMldsaParms::Mldsa65,
            hash_alg: TpmiAlgHash::Sha3_384,
        }),
        TpmtPublicParms::Mlkem(TpmsMlkemParms {
            symmetric: Some(TpmtSymDefObject {
                alg: AlgSym::Aes128,
                mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
            }),
            parameter_set: TpmiMlkemParms::Mlkem768,
        }),
    ];
    for parameters in valid_cases {
        exec_test_parms(&mut engine, parameters)
            .unwrap_or_else(|e| panic!("expected {parameters:?} to succeed, got {e:?}"));
    }

    // Rejected cases: #364, Spec Bugs 2 & 6, and unsupported backend algorithms.
    let invalid_cases = [
        // #364: Derivation Parent (KEYEDHASH + XOR)
        (
            TpmtPublicParms::KeyedHash(Some(TpmtKeyedHashScheme::Xor(TpmiAlgHash::Sha256))),
            TpmRc::VALUE.with(p1),
        ),
        // Unsupported HMAC hash
        (
            TpmtPublicParms::KeyedHash(Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha512))),
            TpmRc::HASH.with(p1),
        ),
        // #364: CMAC mode rejected
        (
            TpmtPublicParms::Sym(TpmtSymDefObject {
                alg: AlgSym::Aes128,
                mode: Some(TpmiAlgSymMode::Cmac),
            }),
            TpmRc::MODE.with(p1),
        ),
        // Unsupported AES key size (AES family supported -> TPM_RC_VALUE)
        (
            TpmtPublicParms::Sym(TpmtSymDefObject {
                alg: AlgSym::Aes256,
                mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
            }),
            TpmRc::VALUE.with(p1),
        ),
        // Unsupported symmetric cipher family -> TPM_RC_SYMMETRIC
        (
            TpmtPublicParms::Sym(TpmtSymDefObject {
                alg: AlgSym::Camellia128,
                mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
            }),
            TpmRc::SYMMETRIC.with(p1),
        ),
        // Unsupported RSA key size
        (
            TpmtPublicParms::Rsa(TpmsRsaParms {
                symmetric: None,
                scheme: Some(TpmtRsaScheme::Rsassa(TpmiAlgHash::Sha256)),
                key_bits: TpmiRsaKeyBits::Rsa4096,
                exponent: 0,
            }),
            TpmRc::VALUE.with(p1),
        ),
        // Unsupported RSA scheme hash
        (
            TpmtPublicParms::Rsa(TpmsRsaParms {
                symmetric: None,
                scheme: Some(TpmtRsaScheme::Rsapss(TpmiAlgHash::Sha384)),
                key_bits: TpmiRsaKeyBits::Rsa2048,
                exponent: 0,
            }),
            TpmRc::HASH.with(p1),
        ),
        // Unsupported ECC curve
        (
            TpmtPublicParms::Ecc(TpmsEccParms {
                symmetric: None,
                scheme: Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
                curve_id: TpmEccCurve::NistP384,
                kdf: None,
            }),
            TpmRc::CURVE.with(p1),
        ),
        // Spec Bug 2: Curve25519 rejects ECDSA
        (
            TpmtPublicParms::Ecc(TpmsEccParms {
                symmetric: None,
                scheme: Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
                curve_id: TpmEccCurve::Curve25519,
                kdf: None,
            }),
            TpmRc::SCHEME.with(p1),
        ),
        // Spec Bug 2: Weierstrass curve rejects EdDSA
        (
            TpmtPublicParms::Ecc(TpmsEccParms {
                symmetric: None,
                scheme: Some(TpmtEccScheme::Eddsa),
                curve_id: TpmEccCurve::NistP256,
                kdf: None,
            }),
            TpmRc::SCHEME.with(p1),
        ),
        // Curve25519 HashEdDSA rejected because Sha512 = !
        (
            TpmtPublicParms::Ecc(TpmsEccParms {
                symmetric: None,
                scheme: Some(TpmtEccScheme::HashEddsa),
                curve_id: TpmEccCurve::Curve25519,
                kdf: None,
            }),
            TpmRc::SCHEME.with(p1),
        ),
        // Curve25519 Storage Key (TPM_ALG_NULL) rejected because X25519 = !
        (
            TpmtPublicParms::Ecc(TpmsEccParms {
                symmetric: None,
                scheme: None,
                curve_id: TpmEccCurve::Curve25519,
                kdf: None,
            }),
            TpmRc::SCHEME.with(p1),
        ),
        // Curve25519 ECDH rejected because X25519 = !
        (
            TpmtPublicParms::Ecc(TpmsEccParms {
                symmetric: None,
                scheme: Some(TpmtEccScheme::Ecdh(TpmiAlgHash::Sha256)),
                curve_id: TpmEccCurve::Curve25519,
                kdf: None,
            }),
            TpmRc::SCHEME.with(p1),
        ),
        // Spec Bug 6: non-null ECC KDF rejected
        (
            TpmtPublicParms::Ecc(TpmsEccParms {
                symmetric: None,
                scheme: Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
                curve_id: TpmEccCurve::NistP256,
                kdf: Some(Hkdf(TpmiAlgHash::Sha256)),
            }),
            TpmRc::KDF.with(p1),
        ),
        // Unsupported ML-DSA parameter set
        (
            TpmtPublicParms::Mldsa(TpmsMldsaParms {
                parameter_set: TpmiMldsaParms::Mldsa44,
                allow_external_mu: false,
            }),
            TpmRc::PARMS.with(p1),
        ),
        // FIPS 204 §5.4: SHA-256 is too weak for ML-DSA-65
        (
            TpmtPublicParms::HashMldsa(TpmsHashMldsaParms {
                parameter_set: TpmiMldsaParms::Mldsa65,
                hash_alg: TpmiAlgHash::Sha256,
            }),
            TpmRc::HASH.with(p1),
        ),
        // Unsupported HashML-DSA hash
        (
            TpmtPublicParms::HashMldsa(TpmsHashMldsaParms {
                parameter_set: TpmiMldsaParms::Mldsa65,
                hash_alg: TpmiAlgHash::Sha512,
            }),
            TpmRc::HASH.with(p1),
        ),
        // Unsupported ML-KEM parameter set
        (
            TpmtPublicParms::Mlkem(TpmsMlkemParms {
                symmetric: None,
                parameter_set: TpmiMlkemParms::Mlkem512,
            }),
            TpmRc::PARMS.with(p1),
        ),
    ];

    for (parameters, expected) in invalid_cases {
        assert_eq!(
            exec_test_parms(&mut engine, parameters),
            Err(ClientError::Tpm(expected)),
            "case {parameters:?}"
        );
    }
}

#[test]
fn test_parms_rejects_unsupported_families_with_type() {
    let mut platform = TestPlatform::default();
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear).unwrap();

    let p1 = Position::parameter(1);
    for parameters in [
        TpmtPublicParms::Rsa(TpmsRsaParms {
            symmetric: None,
            scheme: None,
            key_bits: TpmiRsaKeyBits::Rsa2048,
            exponent: 0,
        }),
        TpmtPublicParms::Ecc(TpmsEccParms {
            symmetric: None,
            scheme: None,
            curve_id: TpmEccCurve::NistP256,
            kdf: None,
        }),
        TpmtPublicParms::Mldsa(TpmsMldsaParms {
            parameter_set: TpmiMldsaParms::Mldsa65,
            allow_external_mu: false,
        }),
        TpmtPublicParms::Mlkem(TpmsMlkemParms {
            symmetric: None,
            parameter_set: TpmiMlkemParms::Mlkem768,
        }),
    ] {
        assert_eq!(
            exec_test_parms(&mut engine, parameters),
            Err(ClientError::Tpm(TpmRc::TYPE.with(p1)))
        );
    }
}

// ---------------------------------------------------------------------------
// GetCapability tests
// ---------------------------------------------------------------------------

#[test]
fn get_capability_algs_curves_and_commands() {
    let mut platform = CapPlatform::default();
    let mut state = State::default();
    let mut engine = Engine::init(&mut platform, &mut state);
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    // Pre-startup rejected.
    assert_eq!(
        exec_get_cap(&mut engine, TpmCap::Algs, 0, 10, &mut rsp_buf),
        Err(TpmRc::INITIALIZE)
    );

    startup(&mut engine, TpmSu::Clear).unwrap();

    // TpmCap::Algs reflects PartialCrypto and omits CMAC (#364).
    let (more, data) = exec_get_cap(&mut engine, TpmCap::Algs, 0, 64, &mut rsp_buf).unwrap();
    assert!(!more);
    let TpmsCapabilityData::Algorithms(algs) = data else {
        panic!("expected Algorithms");
    };
    let ids: Vec<Alg> = algs.as_slice().iter().map(|a| a.alg).collect();
    assert!(ids.windows(2).all(|w| u16::from(w[0]) < u16::from(w[1])));
    assert!(ids.contains(&Alg::RSA));
    assert!(ids.contains(&Alg::SHA256));
    assert!(ids.contains(&Alg::SHA3_384));
    assert!(ids.contains(&Alg::HMAC));
    assert!(ids.contains(&Alg::AES));
    assert!(ids.contains(&Alg::ECC));
    assert!(ids.contains(&Alg::KDF1_SP800_56A));
    assert!(ids.contains(&Alg::EDDSA));
    assert!(ids.contains(&Alg::MLDSA));
    assert!(ids.contains(&Alg::HASH_MLDSA));
    assert!(ids.contains(&Alg::MLKEM));
    assert!(!ids.contains(&Alg::SHA1));
    assert!(!ids.contains(&Alg::SHA512));
    assert!(!ids.contains(&Alg::CAMELLIA));
    assert!(!ids.contains(&Alg::CMAC));

    // A backend with hashes and Ed25519 (no Weierstrass/Montgomery ECDH) omits KDF1_SP800_56A.
    struct NoEcdhCrypto;
    impl Random for NoEcdhCrypto {
        type Rng = TestRng;
        type Drbg = TestRng;
    }
    impl Hash for NoEcdhCrypto {
        type Sha1 = !;
        type Sha256 = FakeHash32;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Hmac for NoEcdhCrypto {
        type Sha1 = !;
        type Sha256 = FakeHmac32;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Cmac for NoEcdhCrypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Symmetric for NoEcdhCrypto {
        type Aes128 = FakeAes128;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Rsa for NoEcdhCrypto {
        type Rsa1024 = !;
        type Rsa2048 = !;
        type Rsa3072 = !;
        type Rsa4096 = !;
    }
    impl Ecc for NoEcdhCrypto {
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
        type Ed25519 = FakeKey;
        type Ed448 = !;
        type X25519 = !;
        type X448 = !;
    }
    impl Mldsa for NoEcdhCrypto {
        type Mldsa44 = !;
        type Mldsa65 = !;
        type Mldsa87 = !;
    }
    impl Mlkem for NoEcdhCrypto {
        type Mlkem512 = !;
        type Mlkem768 = !;
        type Mlkem1024 = !;
    }
    impl Crypto for NoEcdhCrypto {
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            a == b
        }
    }
    struct NoEcdhPlatform;
    impl Platform for NoEcdhPlatform {
        type Crypto = NoEcdhCrypto;
        type IndexData = TestIndexData;
        type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
        type SessionSlots = FixedSlots<Session, 4>;
        type PcrState = PcClientPcrs<PcClientBank<pcr_alg::Sha256, 32>>;
        fn reseed(&mut self, _: &mut TestRng) -> Result<(), CryptoError> {
            Ok(())
        }
        fn time_ms(&self) -> u64 {
            0
        }
        fn self_test(&mut self, _: bool) -> Result<(), CryptoError> {
            Ok(())
        }
    }
    let mut no_ecdh_platform = NoEcdhPlatform;
    let mut no_ecdh_state = State::default();
    let mut no_ecdh_engine = Engine::init(&mut no_ecdh_platform, &mut no_ecdh_state);
    startup(&mut no_ecdh_engine, TpmSu::Clear).unwrap();
    let (_, no_ecdh_data) =
        exec_get_cap(&mut no_ecdh_engine, TpmCap::Algs, 0, 64, &mut rsp_buf).unwrap();
    let TpmsCapabilityData::Algorithms(no_ecdh_algs) = no_ecdh_data else {
        panic!("expected Algorithms");
    };
    let no_ecdh_ids: Vec<Alg> = no_ecdh_algs.as_slice().iter().map(|a| a.alg).collect();
    assert!(no_ecdh_ids.contains(&Alg::SHA256));
    assert!(no_ecdh_ids.contains(&Alg::ECC));
    assert!(no_ecdh_ids.contains(&Alg::EDDSA));
    assert!(!no_ecdh_ids.contains(&Alg::ECDH));
    assert!(!no_ecdh_ids.contains(&Alg::KDF1_SP800_56A));

    // Pagination on TpmCap::Algs.
    let (more, data) = exec_get_cap(&mut engine, TpmCap::Algs, 0, 2, &mut rsp_buf).unwrap();
    assert!(more);
    let TpmsCapabilityData::Algorithms(page) = data else {
        panic!("expected Algorithms");
    };
    assert_eq!(page.as_slice().len(), 2);

    // TpmCap::ECCCurves reports only NistP256 and Curve25519.
    let (more, data) = exec_get_cap(&mut engine, TpmCap::ECCCurves, 0, 16, &mut rsp_buf).unwrap();
    assert!(!more);
    let TpmsCapabilityData::EccCurves(curves) = data else {
        panic!("expected EccCurves");
    };
    assert_eq!(
        curves.as_slice(),
        &[TpmEccCurve::NistP256, TpmEccCurve::Curve25519]
    );

    // TpmCap::Commands includes our 4 new commands, sorted strictly ascending.
    let (more, data) = exec_get_cap(&mut engine, TpmCap::Commands, 0, 128, &mut rsp_buf).unwrap();
    assert!(!more);
    let TpmsCapabilityData::Command(cmds) = data else {
        panic!("expected Command");
    };
    let codes: Vec<u16> = cmds
        .as_slice()
        .iter()
        .map(|c| c.get_command_index())
        .collect();
    assert!(codes.windows(2).all(|w| w[0] < w[1]));
    for expected in [
        TpmCc::SelfTest,
        TpmCc::GetCapability,
        TpmCc::GetTestResult,
        TpmCc::TestParms,
    ] {
        assert!(codes.contains(&(expected.code() as u16)));
    }
    // Check StartAuthSession has R_HANDLE and 2 command handles.
    let sas = cmds
        .as_slice()
        .iter()
        .find(|c| c.get_command_index() == TpmCc::StartAuthSession.code() as u16)
        .unwrap();
    assert!(sas.contains(TpmaCc::R_HANDLE));
    assert_eq!(sas.get_c_handles(), 2);
}

#[test]
fn get_capability_tpm_properties_pcrs_handles_and_auth_policies() {
    let mut platform = CapPlatform::default();
    let mut state = State::default();
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    // Boot 1 -> Shutdown(Clear) -> Boot 2 so TPMA_STARTUP_CLEAR::ORDERLY is set.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        shutdown(&mut engine, TpmSu::Clear).unwrap();
    }

    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear).unwrap();

    // PT_FIXED properties.
    let (more, data) = exec_get_cap(
        &mut engine,
        TpmCap::TPMProperties,
        0, // clamps to PT_FIXED (0x100)
        64,
        &mut rsp_buf,
    )
    .unwrap();
    assert!(!more);
    let TpmsCapabilityData::TpmProperties(fixed) = data else {
        panic!("expected TpmProperties");
    };
    let find_pt = |props: &[tpm2::TpmsTaggedProperty], pt: TpmPt| {
        props.iter().find(|p| p.property == pt).map(|p| p.value)
    };
    let fs = fixed.as_slice();
    // Group boundary: no PT_VAR properties in PT_FIXED response.
    assert!(fs.iter().all(|p| u32::from(p.property) < 0x200));
    assert_eq!(
        find_pt(fs, TpmPt::FamilyIndicator),
        Some(u32::from_be_bytes(*b"2.0\0"))
    );
    assert_eq!(find_pt(fs, TpmPt::Revision), Some(185));
    assert_eq!(find_pt(fs, TpmPt::DayofYear), Some(1));
    assert_eq!(find_pt(fs, TpmPt::Year), Some(0));
    assert_eq!(
        find_pt(fs, TpmPt::Manufacturer),
        Some(engine.platform().manufacturer)
    );
    assert_eq!(find_pt(fs, TpmPt::PCRCount), Some(24));
    assert_eq!(find_pt(fs, TpmPt::MaxDigest), Some(48));
    assert_eq!(
        find_pt(fs, TpmPt::MaxCommandSize),
        Some(MAX_COMMAND_SIZE as u32)
    );
    assert_eq!(
        find_pt(fs, TpmPt::MaxResponseSize),
        Some(MAX_RESPONSE_SIZE as u32)
    );
    assert_eq!(find_pt(fs, TpmPt::FirmwareSVN), Some(2));
    assert_eq!(find_pt(fs, TpmPt::FirmwareMaxSVN), Some(10));
    assert_eq!(
        find_pt(fs, TpmPt::MLParameterSets),
        Some(
            (TpmaMlParameterSet::ML_KEM_768
                | TpmaMlParameterSet::ML_DSA_65
                | TpmaMlParameterSet::EXT_MU)
                .bits()
        )
    );

    // PT_VAR properties.
    let (more, data) = exec_get_cap(
        &mut engine,
        TpmCap::TPMProperties,
        u32::from(TpmPt::Permanent),
        64,
        &mut rsp_buf,
    )
    .unwrap();
    assert!(!more);
    let TpmsCapabilityData::TpmProperties(var) = data else {
        panic!("expected TpmProperties");
    };
    let vs = var.as_slice();
    assert_eq!(
        find_pt(vs, TpmPt::Permanent),
        Some(TpmaPermanent::TPM_GENERATED_EPS.bits())
    );
    let sc = TpmaStartupClear::from_bits_truncate(find_pt(vs, TpmPt::StartupClear).unwrap());
    assert!(sc.contains(
        TpmaStartupClear::PH_ENABLE
            | TpmaStartupClear::SH_ENABLE
            | TpmaStartupClear::EH_ENABLE
            | TpmaStartupClear::PH_ENABLE_NV
            | TpmaStartupClear::ORDERLY
    ));
    assert_eq!(find_pt(vs, TpmPt::LoadedCurves), Some(2));
    assert_eq!(find_pt(vs, TpmPt::HRLoaded), Some(0));
    assert_eq!(find_pt(vs, TpmPt::HRLoadedAvail), Some(4));

    // Start an HMAC session and verify Handles(LOADED_SESSION) + HRLoaded.
    let mut sas_buf = [0u8; MAX_RESPONSE_SIZE];
    let sas_rsp = run_command(
        &StartAuthSession {
            tpm_key: None,
            bind: EntityHandle::Handle(Handle::RH_NULL),
            nonce_caller: Tpm2bNonce::new(&[1u8; 16]).unwrap(),
            encrypted_salt: Default::default(),
            session_type: TpmSe::HMAC,
            symmetric: None,
            auth_hash: TpmiAlgHash::Sha256,
        },
        &mut engine,
        &mut sas_buf,
    )
    .unwrap();
    let (more, data) =
        exec_get_cap(&mut engine, TpmCap::Handles, 0x0200_0000, 16, &mut rsp_buf).unwrap();
    assert!(!more);
    let TpmsCapabilityData::Handles(h) = data else {
        panic!("expected Handles");
    };
    assert_eq!(h.as_slice(), &[sas_rsp.session_handle]);

    // Unsupported handle MSO returns TPM_RC_HANDLE + P2.
    assert_eq!(
        exec_get_cap(&mut engine, TpmCap::Handles, 0x9900_0000, 1, &mut rsp_buf),
        Err(TpmRc::HANDLE.with(Position::parameter(2)))
    );

    // Permanent handles omit unimplemented FW/SVN handles even when firmware_svn().1 > 0.
    let (more, data) =
        exec_get_cap(&mut engine, TpmCap::Handles, 0x4000_0000, 32, &mut rsp_buf).unwrap();
    assert!(!more);
    let TpmsCapabilityData::Handles(perm) = data else {
        panic!("expected Handles");
    };
    assert!(perm.as_slice().contains(&Handle::RH_OWNER));
    assert!(!perm.as_slice().contains(&Handle::RH_SVN_OWNER_BASE));
    assert!(!perm.as_slice().contains(&Handle::RH_FW_OWNER));

    // TpmCap::PCRs: property != 0 -> TPM_RC_VALUE + P2; property == 0 -> SHA-256 bank.
    assert_eq!(
        exec_get_cap(&mut engine, TpmCap::PCRs, 1, 8, &mut rsp_buf),
        Err(TpmRc::VALUE.with(Position::parameter(2)))
    );
    let (more, data) = exec_get_cap(&mut engine, TpmCap::PCRs, 0, 0, &mut rsp_buf).unwrap();
    assert!(more);
    let TpmsCapabilityData::AssignedPcr(empty_pcrs) = data else {
        panic!("expected AssignedPcr");
    };
    assert!(empty_pcrs.as_slice().is_empty());

    let (more, data) = exec_get_cap(&mut engine, TpmCap::PCRs, 0, 8, &mut rsp_buf).unwrap();
    assert!(!more);
    let TpmsCapabilityData::AssignedPcr(pcrs) = data else {
        panic!("expected AssignedPcr");
    };
    assert_eq!(pcrs.as_slice().len(), 1);
    assert_eq!(pcrs.as_slice()[0].hash, TpmiAlgHash::Sha256);
    assert_eq!(
        pcrs.as_slice()[0].selection,
        TpmsPcrSelect::new(&[0xFF, 0xFF, 0xFF]).unwrap()
    );

    // TpmCap::PCRProperties.
    let (more, data) =
        exec_get_cap(&mut engine, TpmCap::PCRProperties, 0, 32, &mut rsp_buf).unwrap();
    assert!(!more);
    let TpmsCapabilityData::PcrProperties(pcr_props) = data else {
        panic!("expected PcrProperties");
    };
    assert_eq!(pcr_props.as_slice().len(), 13);
    assert_eq!(pcr_props.as_slice()[0].tag, TpmPtPcr::Save);
    // PCR 0..=15 have save_state = true.
    assert_eq!(
        pcr_props.as_slice()[0].selection,
        TpmsPcrSelect::new(&[0xFF, 0xFF, 0x00]).unwrap()
    );

    // TpmCap::AuthPolicies: non-permanent handle -> TPM_RC_VALUE + P2.
    assert_eq!(
        exec_get_cap(
            &mut engine,
            TpmCap::AuthPolicies,
            0x8000_0000,
            4,
            &mut rsp_buf
        ),
        Err(TpmRc::VALUE.with(Position::parameter(2)))
    );

    // Set owner policy and verify AuthPolicies reports it while others are None.
    let policy_digest = [0x42u8; 32];
    set_primary_policy(
        &mut engine,
        Handle::RH_OWNER,
        &[],
        Some(TpmiAlgHash::Sha256),
        &policy_digest,
    )
    .unwrap();

    let (more, data) = exec_get_cap(
        &mut engine,
        TpmCap::AuthPolicies,
        0x4000_0000,
        16,
        &mut rsp_buf,
    )
    .unwrap();
    assert!(!more);
    let TpmsCapabilityData::AuthPolicies(policies) = data else {
        panic!("expected AuthPolicies");
    };
    let owner_entry = policies
        .as_slice()
        .iter()
        .find(|p| p.handle == Handle::RH_OWNER)
        .unwrap();
    assert_eq!(
        owner_entry.policy_hash,
        Some(TpmtHa::Sha256(&policy_digest))
    );
    let lockout_entry = policies
        .as_slice()
        .iter()
        .find(|p| p.handle == Handle::RH_LOCKOUT)
        .unwrap();
    assert_eq!(lockout_entry.policy_hash, None);

    // ACT -> TPM_RC_VALUE + P2; PubKeys / SpdmSessionInfo -> TPM_RC_VALUE + P1.
    assert_eq!(
        exec_get_cap(&mut engine, TpmCap::ACT, 0x4000_0110, 1, &mut rsp_buf),
        Err(TpmRc::VALUE.with(Position::parameter(2)))
    );
    assert_eq!(
        exec_get_cap(&mut engine, TpmCap::PubKeys, 0, 1, &mut rsp_buf),
        Err(TpmRc::VALUE.with(Position::parameter(1)))
    );
    assert_eq!(
        exec_get_cap(&mut engine, TpmCap::SpdmSessionInfo, 0, 1, &mut rsp_buf),
        Err(TpmRc::VALUE.with(Position::parameter(1)))
    );
}

#[test]
fn on_demand_self_test_and_failure_mode_zeroization() {
    let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];

    // On-demand self-test runs automatically on first cryptographic command.
    {
        let mut platform = CapPlatform::default();
        let mut state = State::default();
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();

        assert_eq!(
            exec_get_test_result(&mut engine, &mut rsp_buf),
            Ok(Err(TpmRc::NEEDS_TEST))
        );
        assert_eq!(engine.platform().self_test_calls.get(), 0);

        let mut sas_buf = [0u8; MAX_RESPONSE_SIZE];
        run_command(
            &StartAuthSession {
                tpm_key: None,
                bind: EntityHandle::Handle(Handle::RH_NULL),
                nonce_caller: Tpm2bNonce::new(&[1u8; 16]).unwrap(),
                encrypted_salt: Default::default(),
                session_type: TpmSe::HMAC,
                symmetric: None,
                auth_hash: TpmiAlgHash::Sha256,
            },
            &mut engine,
            &mut sas_buf,
        )
        .unwrap();

        assert_eq!(engine.platform().self_test_calls.get(), 1);
        assert_eq!(engine.platform().last_full_test.get(), Some(false));
        assert_eq!(exec_get_test_result(&mut engine, &mut rsp_buf), Ok(Ok(())));
        assert_eq!(engine.state().sessions.len(), 1);

        // Triggering Failure mode clears loaded sessions and objects, and rejects ACT.
        engine.platform().fail_self_test.set(true);
        assert_eq!(
            exec_self_test(&mut engine, true),
            Err(ClientError::Tpm(TpmRc::FAILURE))
        );
        assert_eq!(engine.state().sessions.len(), 0);
        assert_eq!(
            exec_get_cap(&mut engine, TpmCap::ACT, 0x4000_0110, 1, &mut rsp_buf),
            Err(TpmRc::FAILURE)
        );
    }

    // Failed on-demand self-test latches Failure mode before running command.
    {
        let mut platform = CapPlatform {
            fail_self_test: Cell::new(true),
            ..Default::default()
        };
        let mut state = State::default();
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();

        let err = run_command(
            &tpm2::commands::GetRandom { bytes_requested: 8 },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::FAILURE));
        assert_eq!(
            exec_get_test_result(&mut engine, &mut rsp_buf),
            Ok(Err(TpmRc::FAILURE))
        );
    }
}

#[test]
fn test_parms_rsa_exponent_and_wire_order_selectors() {
    let p1 = Position::parameter(1);

    // RSA invalid exponents (1, 2, even) rejected with TPM_RC_VALUE + P1.
    {
        let mut platform = CapPlatform::default();
        let mut state = State::default();
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();

        for bad_exp in [1u32, 2, 4, 65536] {
            assert_eq!(
                exec_test_parms(
                    &mut engine,
                    TpmtPublicParms::Rsa(TpmsRsaParms {
                        symmetric: None,
                        scheme: None,
                        key_bits: TpmiRsaKeyBits::Rsa2048,
                        exponent: bad_exp,
                    }),
                ),
                Err(ClientError::Tpm(TpmRc::VALUE.with(p1))),
                "exponent {bad_exp}"
            );
        }

        // KEYEDHASH + XOR + SHA256 + TPM_ALG_NULL -> TPM_RC_VALUE + P1 (not KDF).
        let xor_null_kdf = raw_cmd(
            NO_SESSIONS,
            18,
            TpmCc::TestParms,
            &[
                0x00, 0x08, // TPM_ALG_KEYEDHASH
                0x00, 0x0A, // TPM_ALG_XOR
                0x00, 0x0B, // TPM_ALG_SHA256
                0x00, 0x10, // TPM_ALG_NULL
            ],
        );
        assert_eq!(
            exec_raw_rc(&mut engine, &xor_null_kdf),
            TpmRc::VALUE.with(p1)
        );

        // KEYEDHASH + XOR truncated -> TPM_RC_VALUE + P1 (not INSUFFICIENT).
        let xor_trunc = raw_cmd(NO_SESSIONS, 14, TpmCc::TestParms, &[0x00, 0x08, 0x00, 0x0A]);
        assert_eq!(exec_raw_rc(&mut engine, &xor_trunc), TpmRc::VALUE.with(p1));

        // ECC + ECDAA/ECSCHNORR/ECMQV truncated -> TPM_RC_SCHEME + P1 (not INSUFFICIENT).
        for scheme_be in [[0x00u8, 0x1A], [0x00, 0x1C], [0x00, 0x1D]] {
            let ecc_trunc = raw_cmd(
                NO_SESSIONS,
                16,
                TpmCc::TestParms,
                &[
                    0x00,
                    0x23, // TPM_ALG_ECC
                    0x00,
                    0x10, // symmetric = TPM_ALG_NULL
                    scheme_be[0],
                    scheme_be[1], // unimplemented scheme selector, truncated payload
                ],
            );
            assert_eq!(exec_raw_rc(&mut engine, &ecc_trunc), TpmRc::SCHEME.with(p1));
        }
    }

    // Disabled object family with truncated inner payload -> TPM_RC_TYPE + P1.
    {
        let mut platform = TestPlatform::default();
        let mut state = State::default();
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();

        for type_be in [[0x00u8, 0x01], [0x00, 0x23], [0x00, 0xA0], [0x00, 0xA1]] {
            let truncated = raw_cmd(NO_SESSIONS, 12, TpmCc::TestParms, &type_be);
            assert_eq!(exec_raw_rc(&mut engine, &truncated), TpmRc::TYPE.with(p1));
        }
    }
}
