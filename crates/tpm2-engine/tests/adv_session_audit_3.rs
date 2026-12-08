use common::marshal_to_slice;

extern crate alloc;

mod common;

use common::FakePlatform;
use common::{FakeStorage, FakeTimer};
use tpm2::commands::{Command, FlushContext};
use tpm2::{Handle, Marshal};
use tpm2::{TpmiAlgHash, TpmsAuthCommand};
use tpm2_engine::handler::SessionState;
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, State};

struct StressTestCrypto;

// The provider CSPRNG fills every buffer with `0xaa` bytes.
impl_fake_crypto!(common, StressTestCrypto, common::ConstRng<0xaa>);

type StressPlatform<'a> = FakePlatform<'a, StressTestCrypto, &'a mut FakeStorage, FakeTimer>;

fn setup_tpm<'a, 'b>(
    platform: &'a mut StressPlatform<'b>,
    state: &'a mut State<StressPlatform<'b>>,
) -> Engine<'a, StressPlatform<'b>> {
    let mut tpm = Engine::init(platform, state);
    tpm.init_storage();
    tpm.state_mut().nv_available = true;
    tpm.state_mut().locality = 0;
    tpm.state_mut().g_nv_ok = true;

    // Startup
    let startup_request = hex_literal::hex!("8001 0000000c 00000144 0000");
    let mut startup_response = [0u8; MAX_RESPONSE_SIZE];
    tpm.execute_command(
        tpm2::Locality::ZERO,
        &startup_request[..],
        &mut startup_response,
    );
    tpm
}

fn execute_tpm_command_with_auths<C: Command>(
    tpm: &mut Engine<'_, StressPlatform<'_>>,
    cmd: &C,
    auths: &[TpmsAuthCommand],
) -> Result<(), u32>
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
        let mut handle_buf = [0u8; Handle::MAX_SIZE];
        let handle_len = handle.handle().marshal(&mut handle_buf);
        request_buf[offset..offset + handle_len].copy_from_slice(&handle_buf[..handle_len]);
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

    offset += marshal_to_slice(cmd, &mut request_buf[offset..]);

    request_buf[2..6].copy_from_slice(&(offset as u32).to_be_bytes());

    let mut response_buf = [0u8; MAX_RESPONSE_SIZE];
    let rsp_slice = tpm.execute_command(
        tpm2::Locality::ZERO,
        &request_buf[..offset],
        &mut response_buf,
    );

    let rc = u32::from_be_bytes(rsp_slice[6..10].try_into().unwrap());
    if rc != 0 {
        return Err(rc);
    }

    Ok(())
}

// 4. Flushing the exclusive audit session via FlushContext must clear global exclusive session state.
#[test]
fn test_flush_exclusive_audit_session_clears_exclusivity() {
    let mut crypto = StressTestCrypto;
    let mut storage = FakeStorage::default();
    let mut timer = FakeTimer;
    let mut platform = FakePlatform::new(&mut crypto, &mut timer);
    let mut state = State::new(&mut storage);
    let mut tpm = setup_tpm(&mut platform, &mut state);

    let session_handle = 0x02000001;

    let s = SessionState {
        session_handle,
        session_type: tpm2::TpmSe::HMAC,
        auth_hash: TpmiAlgHash::Sha256,
        nonce_tpm: (tpm2::Tpm2bNonce::default()).into(),
        session_key: [0; 128],
        session_key_len: 32,
        symmetric: None,
        bound_entity: Default::default(),
        audit_digest: Some([0xab; 64]),
        audit_digest_len: 32,
        policy_hash: [0u8; 64],
        policy_hash_len: 0,
        is_cp_hash_defined: false,
        is_template_hash_defined: false,
        is_parameters_hash_defined: false,
        is_pp_required: false,
        policy_digest: [0u8; 64],
        policy_digest_len: 0,
        command_code: 0,
        start_time: 0,
        timeout: 0,
        epoch: tpm.state().nv.persistent.time_epoch,
        is_auth_value_needed: false,
        is_password_needed: false,
        pcr_counter: None,
        check_nv_written: false,
        nv_written_state: false,
        command_locality: 0,
        include_auth: false,
        is_da_bound: false,
        is_lockout_bound: false,
        sec_channel: Default::default(),
    };
    tpm.state_mut().add_session(s).unwrap();
    tpm.state_mut().exclusive_audit_session = Some(session_handle);

    let flush_cmd = FlushContext {
        flush_handle: Handle(session_handle),
    };

    execute_tpm_command_with_auths(&mut tpm, &flush_cmd, &[]).expect("Flush failed");

    assert_eq!(
        tpm.state().exclusive_audit_session,
        None,
        "Exclusivity state should be cleared after flushing the session."
    );
}
