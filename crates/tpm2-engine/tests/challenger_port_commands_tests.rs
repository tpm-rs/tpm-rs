use common::marshal_to_slice;
use tpm2::errors::{Position, TpmRc};

use tpm2::Unmarshal;
extern crate alloc;

mod common;

use common::FakePlatform;
use common::{FakeStorage, FakeTimer};
use tpm2::commands::{Command, Response, UnmarshalResponse};
use tpm2::{
    AlgSym, Name, ObjectHandle, PublicParmsAndId, Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bPrivate,
    Tpm2bPublicKeyRsa, TpmaObject, TpmiAlgCipherMode, TpmiAlgHash, TpmsAuthCommand, TpmtPublic,
    TpmtSymDefObject,
};
use tpm2::{Handle, Marshal};
use tpm2_engine::handler::TransientObject;
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, State};

use hex_literal::hex;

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
    let startup_request = hex!("8001 0000000c 00000144 0000");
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
) -> Result<C::Response<'static>, u32>
where
    for<'b> &'b mut <C as Marshal>::MaxBuffer: TryFrom<&'b mut [u8]>,
{
    execute_tpm_command_with_patched_parameters(tpm, cmd, auths, |_| {})
}

/// Like [`execute_tpm_command_with_auths`], but `patch` may modify the marshaled parameter area
/// before the command is sent (e.g. to send a value the `tpm2` types cannot represent).
fn execute_tpm_command_with_patched_parameters<C: Command>(
    tpm: &mut Engine<'_, StressPlatform<'_>>,
    cmd: &C,
    auths: &[TpmsAuthCommand],
    patch: impl FnOnce(&mut [u8]),
) -> Result<C::Response<'static>, u32>
where
    for<'b> &'b mut <C as Marshal>::MaxBuffer: TryFrom<&'b mut [u8]>,
{
    let mut request_buf = [0u8; 16384];
    let mut offset = 10;

    // Tag
    if auths.is_empty() {
        request_buf[0..2].copy_from_slice(&0x8001u16.to_be_bytes());
    } else {
        request_buf[0..2].copy_from_slice(&0x8002u16.to_be_bytes());
    }

    // Command code
    request_buf[6..10].copy_from_slice(&(C::CMD_CODE.code()).to_be_bytes());

    for handle in cmd.handles().as_ref() {
        let handle_slice: &mut [u8; Handle::MAX_SIZE] = (&mut request_buf
            [offset..offset + Handle::MAX_SIZE])
            .try_into()
            .map_err(|_| ())
            .unwrap();
        offset += handle.handle().marshal(handle_slice);
    }

    // Marshal auth area if tag is 0x8002
    if !auths.is_empty() {
        let auth_len_offset = offset;
        offset += 4; // place holder for auth size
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
    patch(&mut request_buf[offset..offset + cmd_len]);
    offset += cmd_len;

    // Fill in total Size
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

    let resp_tag = u16::from_be_bytes([response_buf[0], response_buf[1]]);
    // Skip the header (10), then read the response handles.
    let mut unmarshal_buf: &'static [u8] =
        std::vec::Vec::leak(response_buf[10..resp_size].to_vec());
    let resp_handle =
        <<C::Response<'static> as Response>::Handle as Unmarshal>::unmarshal(&mut unmarshal_buf)
            .map_err(|_| TpmRc::FAILURE.get())?;
    if resp_tag == 0x8002 {
        // Skip the parameter size (4).
        unmarshal_buf = &unmarshal_buf[4..];
    }
    let resp = <C::Response<'static>>::unmarshal(resp_handle, &mut unmarshal_buf)
        .map_err(|_| TpmRc::FAILURE.get())?;
    Ok(resp)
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
fn test_duplicate_import_load_roundtrip() {
    let mut crypto = StressTestCrypto;
    let mut storage = FakeStorage::default();
    let mut timer = FakeTimer;
    let mut platform = FakePlatform::new(&mut crypto, &mut timer);
    let mut state = State::new(&mut storage);
    let mut tpm = setup_tpm(&mut platform, &mut state);

    // 1. Setup target object (the key to duplicate)
    let target_handle = 0x80000001;
    let target_public = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH, // fixedParent and fixedTPM are clear
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Rsa(
            tpm2::TpmsRsaParms {
                symmetric: None,
                scheme: None,
                key_bits: tpm2::TpmiRsaKeyBits::Rsa2048,
                exponent: 0,
            },
            // The modulus MSB must be set for a valid RSA public key (C `CryptValidateKeys()`).
            Tpm2bPublicKeyRsa::from_bytes(&[0x91; 256]).unwrap(),
        ),
    };
    let mut pub_buf = [0u8; 1024];
    let pub_len = marshal_to_slice(&target_public, &mut pub_buf);
    let target_name = tpm
        .compute_name(target_public.name_alg, &pub_buf[..pub_len])
        .unwrap();

    let target_obj = TransientObject {
        handle: target_handle,
        seed: {
            let mut s = [0u8; 64];
            s[..32].copy_from_slice(&[2u8; 32]);
            s
        },
        seed_len: 32,
        external: false,
        public_only: false,
        name: target_name,
        auth: (Tpm2bAuth::default()).into(),
        public: (target_public).into(),
        // The private key is the prime p, which must have its MSB set (C `CryptValidateKeys()`),
        // or loading the imported object fails with TPM_RC_KEY_SIZE.
        private: [0xb3; tpm2_engine::handler::MAX_PRIVATE_KEY_SIZE],
        private_len: 128,
        qualified_name: target_name,
        hierarchy: 0x40000001,
        st_clear: false,
    };
    tpm.state_mut().transient_objects[0] = Some(target_obj.clone());

    // 2. Setup parent key P
    let parent_handle = 0x80000002;
    let parent_obj = TransientObject {
        handle: parent_handle,
        seed: {
            let mut s = [0u8; 64];
            s[..32].copy_from_slice(&[3u8; 32]);
            s
        },
        seed_len: 32,
        external: false,
        public_only: false,
        name: tpm2_engine::owned::OwnedName::new(&[4, 5, 6]).unwrap(),
        auth: (Tpm2bAuth::default()).into(),
        public: (TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            // Restricted storage key attributes: DECRYPT | RESTRICTED | USER_WITH_AUTH
            object_attributes: TpmaObject::DECRYPT
                | TpmaObject::RESTRICTED
                | TpmaObject::USER_WITH_AUTH,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::Rsa(
                tpm2::TpmsRsaParms {
                    symmetric: Some(TpmtSymDefObject {
                        alg: AlgSym::Aes128,
                        mode: Some(TpmiAlgCipherMode::Cfb.into()),
                    }),
                    scheme: None,
                    key_bits: tpm2::TpmiRsaKeyBits::Rsa2048,
                    exponent: 0,
                },
                Tpm2bPublicKeyRsa::from_bytes(&[0xbb; 256]).unwrap(), // unique parent modulus
            ),
        })
        .into(),
        private: [0x55; tpm2_engine::handler::MAX_PRIVATE_KEY_SIZE],
        private_len: 128,
        qualified_name: tpm2_engine::owned::OwnedName::new(&[4, 5, 6]).unwrap(),
        hierarchy: 0x40000001,
        st_clear: false,
    };
    tpm.state_mut().transient_objects[1] = Some(parent_obj);

    let obj_handle = |h: u32| ObjectHandle {
        handle: Handle(h),
        digest: None,
    };

    // 3. Test Duplicate Edge Cases:
    // A. Invalid target object handle -> returns TpmRc::HANDLE.with(Position::handle(1))
    let dup_cmd = tpm2::commands::Duplicate {
        object_handle: obj_handle(target_handle),
        new_parent_handle: Some(obj_handle(parent_handle)),
        encryption_key_in: Tpm2bData::default(),
        symmetric_alg: None,
    };
    // An in-range transient handle that references no loaded object (with
    // `MAX_LOADED_OBJECTS = 3`, a handle beyond `TRANSIENT_LAST` would be `TPM_RC_VALUE`).
    let dup_cmd_bad = tpm2::commands::Duplicate {
        object_handle: obj_handle(0x80000000),
        ..dup_cmd
    };
    let res = execute_tpm_command_with_auths(&mut tpm, &dup_cmd_bad, &[]);
    assert_eq!(res.err(), Some(TpmRc::REFERENCE_H0.get()));

    // B. Target object has fixedParent attribute -> returns TpmRc::ATTRIBUTES.with(Position::handle(1))
    tpm.state_mut().transient_objects[0]
        .as_mut()
        .unwrap()
        .public
        .object_attributes
        .insert(TpmaObject::FIXED_PARENT);
    let dup_auth = dup_policy_auth(tpm.state_mut());
    let res = execute_tpm_command_with_auths(&mut tpm, &dup_cmd, &[dup_auth]);
    assert_eq!(
        res.err(),
        Some(TpmRc::ATTRIBUTES.with(Position::handle(1)).get())
    );
    // restore FIXED_PARENT
    tpm.state_mut().transient_objects[0]
        .as_mut()
        .unwrap()
        .public
        .object_attributes
        .remove(TpmaObject::FIXED_PARENT);

    // C. New parent handle not found -> returns TpmRc::HANDLE.with(Position::handle(2))
    let dup_cmd_bad_parent = tpm2::commands::Duplicate {
        new_parent_handle: Some(obj_handle(0x80000000)),
        ..dup_cmd
    };
    let res = execute_tpm_command_with_auths(&mut tpm, &dup_cmd_bad_parent, &[]);
    assert_eq!(res.err(), Some(TpmRc::REFERENCE_H1.get()));

    // D. New parent is not asymmetric -> returns TpmRc::TYPE.with(Position::handle(2))
    let bad_parent_obj = TransientObject {
        handle: 0x80000000,
        seed: [0u8; 64],
        seed_len: 32,
        external: false,
        public_only: false,
        name: Default::default(),
        auth: (Tpm2bAuth::default()).into(),
        public: (TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: TpmaObject::DECRYPT,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: PublicParmsAndId::Sym(
                TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgCipherMode::Cfb.into()),
                },
                Tpm2bDigest::default(),
            ),
        })
        .into(),
        private: [0; tpm2_engine::handler::MAX_PRIVATE_KEY_SIZE],
        private_len: 16,
        qualified_name: Default::default(),
        hierarchy: 0x40000001,
        st_clear: false,
    };
    tpm.state_mut().transient_objects[2] = Some(bad_parent_obj);
    let dup_cmd_bad_type = tpm2::commands::Duplicate {
        new_parent_handle: Some(obj_handle(0x80000000)),
        ..dup_cmd
    };
    let dup_auth = dup_policy_auth(tpm.state_mut());
    let res = execute_tpm_command_with_auths(&mut tpm, &dup_cmd_bad_type, &[dup_auth]);
    assert_eq!(res.err(), Some(TpmRc::TYPE.with(Position::handle(2)).get()));
    tpm.state_mut().transient_objects[2] = None;

    // 4. Success Duplicate with inner wrapper (AES-128 CFB)
    let sym_alg = TpmtSymDefObject {
        alg: AlgSym::Aes128,
        mode: Some(TpmiAlgCipherMode::Cfb.into()),
    };
    let dup_cmd_sym = tpm2::commands::Duplicate {
        object_handle: obj_handle(target_handle),
        new_parent_handle: Some(obj_handle(parent_handle)),
        encryption_key_in: Tpm2bData::default(), // TPM should generate one
        symmetric_alg: Some(sym_alg),
    };
    let dup_auth = dup_policy_auth(tpm.state_mut());
    let dup_resp = execute_tpm_command_with_auths(&mut tpm, &dup_cmd_sym, &[dup_auth])
        .expect("Duplicate failed");
    assert!(dup_resp.encryption_key_out.get_size() > 0);
    assert!(dup_resp.duplicate.get_size() > 0);
    assert!(dup_resp.out_sym_seed.get_size() > 0);

    // 5. Test Import Edge Cases:
    let object_public_2b = tpm2::Tpm2b(target_public);
    // A. Object attributes contains fixedTPM or fixedParent -> returns TpmRc::ATTRIBUTES.with(Position::parameter(2))
    let mut bad_target_public = target_public;
    bad_target_public
        .object_attributes
        .insert(TpmaObject::FIXED_TPM);
    let bad_object_public_2b = tpm2::Tpm2b(bad_target_public);
    let import_cmd_bad = tpm2::commands::Import {
        parent_handle: obj_handle(parent_handle),
        encryption_key: dup_resp.encryption_key_out,
        object_public: bad_object_public_2b,
        duplicate: dup_resp.duplicate,
        in_sym_seed: dup_resp.out_sym_seed,
        symmetric_alg: Some(sym_alg),
    };
    let res =
        execute_tpm_command_with_auths(&mut tpm, &import_cmd_bad, &[common::password_auth(b"")]);
    assert_eq!(
        res.err(),
        Some(TpmRc::ATTRIBUTES.with(Position::parameter(2)).get())
    );

    // B. Encryption key size mismatch -> returns TpmRc::SIZE.with(Position::parameter(1))
    let import_cmd_bad_key = tpm2::commands::Import {
        parent_handle: obj_handle(parent_handle),
        encryption_key: Tpm2bData::from_bytes(&[0u8; 32]).unwrap(), // 32 bytes instead of 16
        object_public: object_public_2b,
        duplicate: dup_resp.duplicate,
        in_sym_seed: dup_resp.out_sym_seed,
        symmetric_alg: Some(sym_alg),
    };
    let res = execute_tpm_command_with_auths(
        &mut tpm,
        &import_cmd_bad_key,
        &[common::password_auth(b"")],
    );
    assert_eq!(
        res.err(),
        Some(TpmRc::SIZE.with(Position::parameter(1)).get())
    );

    // C. Outer integrity HMAC mismatch -> returns TpmRc::INTEGRITY
    let mut tampered_bytes = dup_resp.duplicate.get_buffer().to_vec();
    let last_idx = tampered_bytes.len() - 1;
    tampered_bytes[last_idx] ^= 1; // Tamper with the duplicate bytes
    let tampered_duplicate = Tpm2bPrivate::from_bytes(&tampered_bytes).unwrap();
    let import_cmd_bad_hmac = tpm2::commands::Import {
        parent_handle: obj_handle(parent_handle),
        encryption_key: dup_resp.encryption_key_out,
        object_public: object_public_2b,
        duplicate: tampered_duplicate,
        in_sym_seed: dup_resp.out_sym_seed,
        symmetric_alg: Some(sym_alg),
    };
    let res = execute_tpm_command_with_auths(
        &mut tpm,
        &import_cmd_bad_hmac,
        &[common::password_auth(b"")],
    );
    // C TPM2_Import: DuplicateToSensitive's TPM_RC_INTEGRITY is reported against `duplicate`
    // (RcSafeAddToResult(result, RC_Import_duplicate), +P3).
    assert_eq!(
        res.err(),
        Some(TpmRc::INTEGRITY.with(Position::parameter(3)).get())
    );

    // 6. Success Import
    let import_cmd = tpm2::commands::Import {
        parent_handle: obj_handle(parent_handle),
        encryption_key: dup_resp.encryption_key_out,
        object_public: object_public_2b,
        duplicate: dup_resp.duplicate,
        in_sym_seed: dup_resp.out_sym_seed,
        symmetric_alg: Some(sym_alg),
    };
    let import_resp =
        execute_tpm_command_with_auths(&mut tpm, &import_cmd, &[common::password_auth(b"")])
            .expect("Import failed");
    assert!(import_resp.out_private.get_size() > 0);

    // 7. Test Load Edge Cases:
    // A. Parent transient object not found -> returns TpmRc::HANDLE
    let load_cmd = tpm2::commands::Load {
        parent_handle: obj_handle(parent_handle),
        in_private: import_resp.out_private,
        in_public: object_public_2b,
    };
    let load_cmd_bad = tpm2::commands::Load {
        parent_handle: obj_handle(0x80000000),
        ..load_cmd
    };
    let res =
        execute_tpm_command_with_auths(&mut tpm, &load_cmd_bad, &[common::password_auth(b"")]);
    assert_eq!(res.err(), Some(TpmRc::REFERENCE_H0.get()));

    // B. Parent key does not have DECRYPT and RESTRICTED -> returns TpmRc::TYPE.with(Position::handle(1))
    // Modify parent's attributes to remove RESTRICTED
    tpm.state_mut().transient_objects[1]
        .as_mut()
        .unwrap()
        .public
        .object_attributes
        .remove(TpmaObject::RESTRICTED);
    let res = execute_tpm_command_with_auths(&mut tpm, &load_cmd, &[common::password_auth(b"")]);
    assert_eq!(res.err(), Some(TpmRc::TYPE.with(Position::handle(1)).get()));
    // restore attributes
    tpm.state_mut().transient_objects[1]
        .as_mut()
        .unwrap()
        .public
        .object_attributes
        .insert(TpmaObject::RESTRICTED);

    // C. Integrity HMAC verification failed for load -> returns TpmRc::INTEGRITY
    let mut tampered_bytes = import_resp.out_private.get_buffer().to_vec();
    let last_idx = tampered_bytes.len() - 1;
    tampered_bytes[last_idx] ^= 1; // Tamper with the private bytes
    let tampered_private = Tpm2bPrivate::from_bytes(&tampered_bytes).unwrap();
    let load_cmd_bad_hmac = tpm2::commands::Load {
        parent_handle: obj_handle(parent_handle),
        in_private: tampered_private,
        in_public: object_public_2b,
    };
    let res =
        execute_tpm_command_with_auths(&mut tpm, &load_cmd_bad_hmac, &[common::password_auth(b"")]);
    // C TPM2_Load: PrivateToSensitive's TPM_RC_INTEGRITY is reported against `inPrivate`
    // (RcSafeAddToResult(result, RC_Load_inPrivate), +P1).
    assert_eq!(
        res.err(),
        Some(TpmRc::INTEGRITY.with(Position::parameter(1)).get())
    );

    // D. Name alg is not implemented (SM3_256, which the `tpm2` types of this TPM cannot represent,
    // so it is patched into the marshaled `inPublic`).
    let load_cmd_bad_alg = tpm2::commands::Load {
        parent_handle: obj_handle(parent_handle),
        in_private: import_resp.out_private,
        in_public: tpm2::Tpm2b(target_public),
    };
    let res = execute_tpm_command_with_patched_parameters(
        &mut tpm,
        &load_cmd_bad_alg,
        &[common::password_auth(b"")],
        |params| {
            // inPrivate (UINT16 size and buffer), then inPublic: UINT16 size, type, nameAlg.
            let private_size = usize::from(u16::from_be_bytes([params[0], params[1]]));
            let name_alg = 2 + private_size + 2 + 2;
            params[name_alg..name_alg + 2].copy_from_slice(&tpm2::Alg::SM3_256.id().to_be_bytes());
        },
    );
    // SM3_256 is not implemented: TPMT_PUBLIC unmarshal of nameAlg fails with TPM_RC_HASH,
    // reported against inPublic (+P2).
    assert_eq!(
        res.err(),
        Some(TpmRc::HASH.with(Position::parameter(2)).get())
    );

    // 8. Success Load
    let load_resp =
        execute_tpm_command_with_auths(&mut tpm, &load_cmd, &[common::password_auth(b"")])
            .expect("Load failed");
    assert_ne!(load_resp.name, Name::Empty);
    let mut name_buf = [0u8; Name::MAX_BYTES];
    let load_name_bytes = load_resp.name.to_bytes(&mut name_buf);

    // Verify loaded object is now in transient storage and matches target
    let loaded_obj = tpm
        .state()
        .transient_objects
        .iter()
        .flatten()
        .find(|obj| obj.name.get_buffer() == load_name_bytes)
        .expect("Loaded object not found in transient objects");
    assert_eq!(loaded_obj.auth.get_buffer(), target_obj.auth.get_buffer());
    assert_eq!(
        &loaded_obj.private[..loaded_obj.private_len],
        &target_obj.private[..target_obj.private_len]
    );
}
