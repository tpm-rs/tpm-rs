use super::*;
use crate::sessions::{HmacSession, NullHmacSession, PasswordSession, ResponseData, Session};
use crate::test_crypto::{TestCrypto, hex};
use tpm2::*;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
struct TransportError;

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "transport error")
    }
}

impl core::error::Error for TransportError {}

// A Tpm that just returns a transport failure error.
struct ErrorTpm();
impl Connection for ErrorTpm {
    type Error = TransportError;
    fn transact<'a>(
        &mut self,
        _: Locality,
        _: &[u8],
        _: &'a mut [u8],
    ) -> Result<&'a mut [u8], TransportError> {
        Err(TransportError)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct TestCommand(u32);
impl Command for TestCommand {
    const CMD_CODE: TpmCc = TpmCc::NVUndefineSpaceSpecial;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = TestCommand;
}
impl Response for TestCommand {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for TestCommand {
    const MAX_SIZE: usize = 4;
    type MaxBuffer = [u8; 4];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.0.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for TestCommand {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        let val = u32::unmarshal(src)?;
        Ok(Self(val))
    }
}

#[test]
fn test_tpm_error() {
    let mut fake_tpm = ErrorTpm();
    let cmd = TestCommand(56789);
    let mut resp_buffer = [0u8; RESP_BUFFER_SIZE];
    assert_eq!(
        run_command(&cmd, &mut fake_tpm, &mut resp_buffer),
        Err(ClientError::Connection(TransportError))
    );
}

// FakeU32LoopbackTpm reads/stores the command header and a u32 "command".
// It responds with a response header and the same u32 "response".
struct FakeU32LoopbackTpm {
    rxed_header: Option<CommandHeader>,
    rxed_bytes: usize,
}
impl Connection for FakeU32LoopbackTpm {
    type Error = !;
    fn transact<'a>(
        &mut self,
        locality: Locality,
        command: &[u8],
        response: &'a mut [u8],
    ) -> Result<&'a mut [u8], !> {
        assert_eq!(locality, Locality::ZERO);
        self.rxed_bytes = command.len();
        let mut slice = command;
        self.rxed_header = Some(CommandHeader::unmarshal(&mut slice).unwrap());
        let rxed_value = u32::unmarshal(&mut slice).unwrap();

        let mut tx_header = ResponseHeader {
            tag: tpm2::TpmiStCommandTag::NoSessions,
            size: 0,
            rc: Ok(()),
        };
        let mut written = tx_header.marshal(
            (&mut response[0..ResponseHeader::MAX_SIZE])
                .try_into()
                .unwrap(),
        );
        written += rxed_value.marshal((&mut response[written..written + 4]).try_into().unwrap());
        tx_header.size = written as u32;
        // Update the size.
        tx_header.marshal(
            (&mut response[0..ResponseHeader::MAX_SIZE])
                .try_into()
                .unwrap(),
        );
        Ok(&mut response[..written])
    }
}

#[test]
fn test_fake_command() {
    let mut fake_tpm = FakeU32LoopbackTpm {
        rxed_header: None,
        rxed_bytes: 0,
    };
    let cmd = TestCommand(56789);
    let mut resp_buffer = [0u8; RESP_BUFFER_SIZE];
    let result = run_command(&cmd, &mut fake_tpm, &mut resp_buffer);
    assert_eq!(fake_tpm.rxed_header.unwrap().code, TestCommand::CMD_CODE);
    assert_eq!(result.unwrap(), cmd);
}

// EvilSizeTpm writes a response header whose size does not match the returned slice length.
struct EvilSizeTpm();
impl Connection for EvilSizeTpm {
    type Error = !;
    fn transact<'a>(
        &mut self,
        _: Locality,
        _: &[u8],
        response: &'a mut [u8],
    ) -> Result<&'a mut [u8], !> {
        let tx_header = ResponseHeader {
            tag: tpm2::TpmiStCommandTag::NoSessions,
            size: response.len() as u32 + 2,
            rc: Ok(()),
        };
        let written = tx_header.marshal(
            (&mut response[0..ResponseHeader::MAX_SIZE])
                .try_into()
                .unwrap(),
        );
        // Return the slice of the response that was written.
        Ok(&mut response[..written])
    }
}

#[test]
fn test_bad_response_size() {
    let mut fake_tpm = EvilSizeTpm();
    let cmd = TestCommand(2);
    let mut resp_buffer = [0u8; RESP_BUFFER_SIZE];
    assert_eq!(
        run_command(&cmd, &mut fake_tpm, &mut resp_buffer),
        Err(ClientError::InvalidResponseSize)
    );
}

// FakeTpm records the command, and responds with `header` and the data added
// with `add_to_response()`.
pub struct FakeTpm {
    len: usize,
    response: [u8; RESP_BUFFER_SIZE],
    header: ResponseHeader,
    command: [u8; CMD_BUFFER_SIZE],
    command_len: usize,
}
impl Default for FakeTpm {
    fn default() -> Self {
        FakeTpm {
            len: 0,
            response: [0; RESP_BUFFER_SIZE],
            header: ResponseHeader {
                tag: tpm2::TpmiStCommandTag::NoSessions,
                size: 0,
                rc: Ok(()),
            },
            command: [0; CMD_BUFFER_SIZE],
            command_len: 0,
        }
    }
}
impl Connection for FakeTpm {
    type Error = !;
    fn transact<'a>(
        &mut self,
        _: Locality,
        command: &[u8],
        response: &'a mut [u8],
    ) -> Result<&'a mut [u8], !> {
        self.command[..command.len()].copy_from_slice(command);
        self.command_len = command.len();
        let off = self.header.marshal(
            (&mut response[0..ResponseHeader::MAX_SIZE])
                .try_into()
                .unwrap(),
        );
        let length = off + self.len;
        response[off..length].copy_from_slice(&self.response[..self.len]);
        self.header.size = length as u32;
        self.header.marshal(
            (&mut response[0..ResponseHeader::MAX_SIZE])
                .try_into()
                .unwrap(),
        );
        Ok(&mut response[..length])
    }
}
impl FakeTpm {
    /// A successful response with sessions, whose parameters are `params`.
    /// Add the response authorizations with `add_to_response()`.
    fn with_sessions(params: &[u8]) -> Self {
        let mut tpm = FakeTpm::default();
        tpm.header.tag = TpmiStCommandTag::Sessions;
        tpm.add_to_response(&(params.len() as u32));
        tpm.response[tpm.len..tpm.len + params.len()].copy_from_slice(params);
        tpm.len += params.len();
        tpm
    }
    fn add_to_response<M: Marshal<MaxBuffer = [u8; N]>, const N: usize>(&mut self, val: &M) {
        let mut tmp = [0u8; N];
        let written = val.marshal(&mut tmp);
        self.response[self.len..self.len + written].copy_from_slice(&tmp[..written]);
        self.len += written;
    }
    /// The last command received.
    fn command(&self) -> &[u8] {
        &self.command[..self.command_len]
    }
}

struct TestSessionsCommand();
impl Marshal for TestSessionsCommand {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl Command for TestSessionsCommand {
    const CMD_CODE: TpmCc = TpmCc::NVUndefineSpaceSpecial;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = ();
}

#[test]
fn test_response_missing_sessions() {
    let mut fake_tpm = FakeTpm::default();
    let cmd = TestSessionsCommand();
    let mut session = PasswordSession::default();
    let mut resp_buffer = [0u8; RESP_BUFFER_SIZE];
    assert_eq!(
        run_command_with_sessions(&cmd, &mut session, &mut fake_tpm, &mut resp_buffer),
        Err(ClientError::UnexpectedTag)
    );
}

#[test]
fn test_response_session_fails_validation() {
    let mut fake_tpm = FakeTpm::default();
    fake_tpm.header.tag = tpm2::TpmiStCommandTag::Sessions;
    fake_tpm.add_to_response(&0u32);
    let invalid_auth = TpmsAuthResponse {
        session_attributes: TpmaSession(0xf),
        ..Default::default()
    };
    let rsp_data = ResponseData {
        code: TestSessionsCommand::CMD_CODE,
        params: &[],
    };
    let validation_failure =
        PasswordSession::default().validate_auth_response(&rsp_data, &invalid_auth);
    assert!(validation_failure.is_err());
    fake_tpm.add_to_response(&invalid_auth);

    let cmd = TestSessionsCommand();
    let mut session = PasswordSession::default();
    let mut resp_buffer = [0u8; RESP_BUFFER_SIZE];
    assert_eq!(
        run_command_with_sessions(&cmd, &mut session, &mut fake_tpm, &mut resp_buffer),
        Err(ClientError::Auth(validation_failure.err().unwrap()))
    );
}

#[test]
fn test_command_handles() {
    use crate::protocol::{CMD_BUFFER_SIZE, marshal_command};
    use tpm2::commands::ReadPublic;

    // Only the handle goes on the wire, not its Name.
    let digest = [0x11; 32];
    let object = ObjectHandle {
        handle: Handle(0x8000_0042),
        digest: Some(TpmtHa::Sha256(&digest)),
    };
    let cmd = ReadPublic {
        object_handle: object,
    };
    let mut cmd_buf = [0u8; CMD_BUFFER_SIZE];
    let written = marshal_command(&cmd, &mut (), &mut cmd_buf).unwrap();
    assert_eq!(written, CommandHeader::MAX_SIZE + Handle::MAX_SIZE);

    let mut slice = &cmd_buf[..written];
    let header = CommandHeader::unmarshal(&mut slice).unwrap();
    assert_eq!(header.tag, TpmiStCommandTag::NoSessions);
    assert_eq!(header.size as usize, written);
    assert_eq!(header.code, TpmCc::ReadPublic);
    assert_eq!(Handle::unmarshal(&mut slice).unwrap(), object.handle);
    assert!(slice.is_empty());
}

#[test]
fn test_response_handles() {
    use crate::protocol::unmarshal_response;
    use tpm2::commands::responses;

    // Response handles are plain handles.
    let digest = [0x11; 32];
    let object = ObjectHandle {
        handle: Handle(0x8000_0042),
        digest: Some(TpmtHa::Sha256(&digest)),
    };
    let name = object.name();
    let mut fake_tpm = FakeTpm::default();
    fake_tpm.add_to_response(&object.handle);
    fake_tpm.add_to_response(&name);
    let mut resp_buf = [0u8; RESP_BUFFER_SIZE];
    let raw_resp = fake_tpm
        .transact(Locality::ZERO, &[], &mut resp_buf)
        .unwrap();
    let load_rsp: responses::Load<'_> =
        unmarshal_response::<_, !>(TpmCc::Load, &mut (), raw_resp).unwrap();
    assert_eq!(load_rsp.object_handle, object.handle);
    assert_eq!(load_rsp.name, name);

    let seq_handle = Handle(0x8000_0099);
    let mut fake_seq_tpm = FakeTpm::default();
    fake_seq_tpm.add_to_response(&seq_handle);
    let mut seq_buf = [0u8; RESP_BUFFER_SIZE];
    let raw_seq_resp = fake_seq_tpm
        .transact(Locality::ZERO, &[], &mut seq_buf)
        .unwrap();
    let seq_rsp: responses::HashSequenceStart =
        unmarshal_response::<_, !>(TpmCc::HashSequenceStart, &mut (), raw_seq_resp).unwrap();
    assert_eq!(seq_rsp.sequence_handle, SequenceHandle(seq_handle));
}

#[test]
fn test_client_error_fmt1() {
    use tpm2::errors::Position;

    let err: ClientError<!> = ClientError::Tpm(TpmRc::VALUE.with(Position::parameter(2)));
    assert_eq!(err, TpmRc::VALUE);
    assert_ne!(err, TpmRc::SIZE);
}

#[test]
fn test_client_error_unmarshal_display() {
    extern crate std;

    let unm: ClientError<!> = ClientError::Unmarshal(UnmarshalError::Insufficient);
    assert_eq!(
        std::format!("{unm}"),
        "unmarshal error: Insufficient (TPM_RC(0x09A))"
    );
}

#[test]
fn test_nv_name() {
    let mut public = TpmsNvPublic {
        nv_index: Handle(0x01422224),
        name_alg: TpmiAlgHash::Sha256,
        attributes: TpmaNv::from(TpmNt::Ordinary) | TpmaNv::OWNERREAD | TpmaNv::OWNERWRITE,
        auth_policy: Tpm2bDigest::default(),
        data_size: 16,
    };
    let name = nv_name::<CryptoBackend>(&public).unwrap();

    // Name := nameAlg || H(nvIndex || nameAlg || attributes || authPolicy || dataSize)
    //       = 000B || H(01422224 || 000B || 00020002 || 0000 || 0010)
    let digest: [u8; 32] = hex("1ab3ac2e334861a72ca644f54dd4c356786379ecd2cea6b334cfec0d494b7413");
    let mut name_buf = [0u8; Name::MAX_BYTES];
    let bytes = name.as_name().to_bytes(&mut name_buf);
    assert_eq!(bytes.len(), 2 + 32);
    assert_eq!(bytes[..2], 0x000Bu16.to_be_bytes());
    assert_eq!(bytes[2..], digest);

    // Setting TPMA_NV_WRITTEN changes the Name.
    public.attributes |= TpmaNv::WRITTEN;
    let written_name = nv_name::<CryptoBackend>(&public).unwrap();
    assert_ne!(written_name, name);
}

#[test]
fn test_marshal_command_with_sessions() {
    let cmd = TestCommand(0x11223344);
    let mut session = PasswordSession::new("pw").unwrap();
    let mut buf = [0u8; CMD_BUFFER_SIZE];
    let written = marshal_command(&cmd, &mut session, &mut buf).unwrap();

    // TPMS_AUTH_COMMAND: handle (4) + nonce (2 + 0) + attributes (1) + hmac (2 + 2)
    let auth_size = 4 + 2 + 1 + 2 + 2;
    assert_eq!(written, CommandHeader::MAX_SIZE + 4 + auth_size + 4);

    let mut src = &buf[..written];
    let header = CommandHeader::unmarshal(&mut src).unwrap();
    assert_eq!(header.tag, TpmiStCommandTag::Sessions);
    assert_eq!(header.size as usize, written);
    assert_eq!(u32::unmarshal(&mut src).unwrap() as usize, auth_size);
    let auth = TpmsAuthCommand::unmarshal(&mut src).unwrap();
    assert_eq!(auth.session_handle, Handle::RS_PW);
    assert_eq!(auth.hmac.as_slice(), b"pw");
    // The parameters directly follow the authorization area.
    assert_eq!(src, 0x11223344u32.to_be_bytes());
}

const SESSION_HANDLE: Handle = Handle(0x02000000);
const NULL_SESSION_HANDLE: Handle = Handle(0x02000001);
const NONCE_TPM: [u8; 32] = [0x22; 32];
const NEW_NONCE_TPM: [u8; 32] = [0x33; 32];
const CONTINUE: TpmaSession = TpmaSession::CONTINUE_SESSION;
const COMMAND: TestCommand = TestCommand(0x11223344);
const RESPONSE: TestCommand = TestCommand(0x55667788);
const RESPONSE_PARAMS: [u8; 4] = RESPONSE.0.to_be_bytes();

// Known-answer values (see `sessions/tests.rs`) for `COMMAND` and `RESPONSE`,
// where `A1` is the first nonce from `TestCrypto`:

/// `HMAC("auth", H(CC_NV_UndefineSpaceSpecial || 11223344) || A1 || 22 || 01)`
const CMD_HMAC: [u8; 32] = hex("5bd557d9a6c00f11a706730e521f9460f38a2f9b231a8208a3c616461b06ea8f");
/// `HMAC("auth", H(00000000 || CC_NV_UndefineSpaceSpecial || 55667788) || 33 || A1 || 01)`
const RSP_HMAC: [u8; 32] = hex("33a3cfc5d5d3200e87ddd48786e3ac33097fb8783f64da4602ed99f098fdb9b4");

/// An HMAC session with the authValue "auth".
fn hmac_session() -> HmacSession<TestCrypto> {
    let mut session = HmacSession::new(
        SESSION_HANDLE,
        TpmiAlgHash::Sha256,
        Tpm2bNonce::new(&[0x11; 32]).unwrap(),
        Tpm2bNonce::new(&NONCE_TPM).unwrap(),
    );
    session.set_auth_value(Tpm2bAuth::new(b"auth").unwrap());
    session
}

fn null_hmac_session() -> NullHmacSession<TestCrypto> {
    NullHmacSession::new(
        NULL_SESSION_HANDLE,
        TpmiAlgHash::Sha256,
        Tpm2bNonce::new(&[0x11; 32]).unwrap(),
        Tpm2bNonce::new(&NONCE_TPM).unwrap(),
    )
}

fn auth_response<'a>(
    nonce: &'a [u8],
    session_attributes: TpmaSession,
    hmac: &'a [u8],
) -> TpmsAuthResponse<'a> {
    TpmsAuthResponse {
        nonce: Tpm2bNonce::new(nonce).unwrap(),
        session_attributes,
        hmac: Tpm2bData::new(hmac).unwrap(),
    }
}

/// The response authorization of a password session.
fn password_response() -> TpmsAuthResponse<'static> {
    auth_response(&[], CONTINUE, &[])
}

#[test]
fn test_run_command_with_hmac_session() {
    // The session is given the command's code and marshaled parameters, and
    // the response's code and parameters (so it accepts `RSP_HMAC`).
    let mut session = hmac_session();
    let mut tpm = FakeTpm::with_sessions(&RESPONSE_PARAMS);
    tpm.add_to_response(&auth_response(&NEW_NONCE_TPM, CONTINUE, &RSP_HMAC));
    let mut resp_buffer = [0u8; RESP_BUFFER_SIZE];
    let resp = run_command_with_sessions(&COMMAND, &mut session, &mut tpm, &mut resp_buffer);
    assert_eq!(resp, Ok(RESPONSE));

    let mut src = tpm.command();
    CommandHeader::unmarshal(&mut src).unwrap();
    u32::unmarshal(&mut src).unwrap(); // authorizationSize
    let auth = TpmsAuthCommand::unmarshal(&mut src).unwrap();
    assert_eq!(auth.hmac.as_slice(), CMD_HMAC);
}

#[test]
fn test_run_command_with_hmac_session_tampered_response() {
    // The response HMAC covers the response parameters, so a response whose
    // parameters were changed is rejected.
    let mut session = hmac_session();
    let mut tpm = FakeTpm::with_sessions(&0x55667789u32.to_be_bytes());
    tpm.add_to_response(&auth_response(&NEW_NONCE_TPM, CONTINUE, &RSP_HMAC));
    let mut resp_buffer = [0u8; RESP_BUFFER_SIZE];
    assert_eq!(
        run_command_with_sessions(&COMMAND, &mut session, &mut tpm, &mut resp_buffer),
        Err(ClientError::Auth(AuthError::InvalidResponse))
    );
}

#[test]
fn test_run_command_with_three_sessions() {
    let mut hmac = hmac_session();
    let mut password = PasswordSession::new("pw").unwrap();
    let mut null = null_hmac_session();
    let null_nonce_tpm = [0x44; 32];
    let mut tpm = FakeTpm::with_sessions(&RESPONSE_PARAMS);
    tpm.add_to_response(&auth_response(&NEW_NONCE_TPM, CONTINUE, &RSP_HMAC));
    tpm.add_to_response(&password_response());
    tpm.add_to_response(&auth_response(&null_nonce_tpm, CONTINUE, &[]));
    let mut resp_buffer = [0u8; RESP_BUFFER_SIZE];
    let resp = run_command_with_sessions(
        &COMMAND,
        &mut (&mut hmac, &mut password, &mut null),
        &mut tpm,
        &mut resp_buffer,
    );
    // Each session validated its own response authorization.
    assert_eq!(resp, Ok(RESPONSE));
    assert_eq!(null.nonce_tpm().as_slice(), null_nonce_tpm);

    // The sessions are sent in order.
    let mut src = tpm.command();
    CommandHeader::unmarshal(&mut src).unwrap();
    u32::unmarshal(&mut src).unwrap(); // authorizationSize
    let auth = TpmsAuthCommand::unmarshal(&mut src).unwrap();
    assert_eq!(auth.session_handle, SESSION_HANDLE);
    assert_eq!(auth.hmac.as_slice(), CMD_HMAC);
    let auth = TpmsAuthCommand::unmarshal(&mut src).unwrap();
    assert_eq!(auth.session_handle, Handle::RS_PW);
    assert_eq!(auth.hmac.as_slice(), b"pw");
    let auth = TpmsAuthCommand::unmarshal(&mut src).unwrap();
    assert_eq!(auth.session_handle, NULL_SESSION_HANDLE);
}

#[test]
fn test_command_session_fails() {
    // A session that fails to authorize the command fails the command,
    // which isn't sent, whichever session it is.
    TestCrypto::fail_rng(true);
    let mut resp_buffer = [0u8; RESP_BUFFER_SIZE];
    let failed = Err(ClientError::Auth(AuthError::Crypto(
        tpm2::crypto::CryptoError::Internal,
    )));

    let mut tpm = FakeTpm::default();
    let sessions = &mut hmac_session();
    assert_eq!(
        run_command_with_sessions(&COMMAND, sessions, &mut tpm, &mut resp_buffer),
        failed
    );
    let sessions = &mut (PasswordSession::default(), hmac_session());
    assert_eq!(
        run_command_with_sessions(&COMMAND, sessions, &mut tpm, &mut resp_buffer),
        failed
    );
    let sessions = &mut (
        PasswordSession::default(),
        PasswordSession::default(),
        hmac_session(),
    );
    assert_eq!(
        run_command_with_sessions(&COMMAND, sessions, &mut tpm, &mut resp_buffer),
        failed
    );
    assert!(tpm.command().is_empty());
    TestCrypto::fail_rng(false);
}
