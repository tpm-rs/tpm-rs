use tpm2::commands::{responses, *};
use tpm2::errors::UnmarshalError;
use tpm2::*;

/// Marshals a message's handle area: each handle as a big-endian `u32`.
fn marshal_handles(handles: &[Handle]) -> Vec<u8> {
    let mut out = Vec::new();
    for handle in handles {
        let mut buf = [0u8; Handle::MAX_SIZE];
        let len = handle.marshal(&mut buf);
        out.extend_from_slice(&buf[..len]);
    }
    out
}

/// Unmarshals a handle area of `N` plain handles.
fn unmarshal_handles<const N: usize>(src: &mut &[u8]) -> Result<[Handle; N], UnmarshalError> {
    let mut handles = [Handle::default(); N];
    for handle in &mut handles {
        *handle = Handle::unmarshal(src)?;
    }
    Ok(handles)
}

#[test]
fn test_marshal_struct_derive() {
    let name_buffer: [u8; 4] = [1, 2, 3, 4];
    let index_name = Name::Handle(Handle(u32::from_be_bytes(name_buffer)));
    let nv_buffer = [24u8; 10];
    let nv_contents = Tpm2bMaxNvBuffer::new(&nv_buffer).unwrap();
    let info: TpmsNvCertifyInfo = TpmsNvCertifyInfo {
        index_name,
        offset: 10,
        nv_contents,
    };
    let mut marshal_buffer = [0u8; TpmsNvCertifyInfo::MAX_SIZE];
    let bytes = info.marshal(&mut marshal_buffer);

    // Build the expected output manually.
    let mut expected = Vec::with_capacity(bytes);
    expected.extend_from_slice(&(name_buffer.len() as u16).to_be_bytes());
    expected.extend_from_slice(&name_buffer);
    expected.extend_from_slice(&info.offset.to_be_bytes());
    expected.extend_from_slice(&(nv_contents.as_slice().len() as u16).to_be_bytes());
    expected.extend_from_slice(&nv_buffer);

    assert_eq!(expected.len(), bytes);
    assert_eq!(expected, marshal_buffer[..expected.len()]);

    let mut slice = &marshal_buffer[..];
    let unmarshaled = TpmsNvCertifyInfo::unmarshal(&mut slice);
    assert_eq!(unmarshaled.unwrap(), info);
}

#[test]
fn test_marshal_enum_override() {
    let scheme = Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256));
    let mut buffer = [0u8; <Option<TpmtKeyedHashScheme>>::MAX_SIZE];
    assert!(scheme.marshal(&mut buffer) > 0);
}

#[test]
#[cfg(feature = "sha256")]
fn test_keyedhash_scheme_xor() {
    let scheme = Some(TpmtKeyedHashScheme::Xor(TpmsSchemeXor {
        hash_alg: TpmiAlgHash::Sha256,
        kdf: Some(TpmiAlgKdf::Kdf1Sp800_108),
    }));
    let mut buf = [0u8; <Option<TpmtKeyedHashScheme>>::MAX_SIZE];
    let n = scheme.marshal(&mut buf);
    assert_eq!(n, 6);
    assert_eq!(
        &buf[..n],
        [
            Alg::XOR.id().to_be_bytes(),
            Alg::SHA256.id().to_be_bytes(),
            Alg::KDF1_SP800_108.id().to_be_bytes(),
        ]
        .concat()
        .as_slice()
    );
    assert_eq!(
        Option::<TpmtKeyedHashScheme>::unmarshal(&mut &buf[..n]),
        Ok(scheme)
    );

    // Accept TPM_ALG_NULL and other implemented KDFs per TPM 2.0 Part 2 Table 166 (`TPMI_ALG_KDF+`).
    for (wire_alg, expected_kdf) in [
        (Alg::NULL, None),
        (Alg::KDF2, Some(TpmiAlgKdf::Kdf2)),
        (Alg::KDF1_SP800_56A, Some(TpmiAlgKdf::Kdf1Sp800_56a)),
        (Alg::MGF1, Some(TpmiAlgKdf::Mgf1)),
    ] {
        let wire = [
            Alg::XOR.id().to_be_bytes(),
            Alg::SHA256.id().to_be_bytes(),
            wire_alg.id().to_be_bytes(),
        ]
        .concat();
        assert_eq!(
            Option::<TpmtKeyedHashScheme>::unmarshal(&mut wire.as_slice()),
            Ok(Some(TpmtKeyedHashScheme::Xor(TpmsSchemeXor {
                hash_alg: TpmiAlgHash::Sha256,
                kdf: expected_kdf,
            })))
        );
    }

    // Reject non-KDF algorithms with UnmarshalError::Kdf.
    for bad_kdf in [Alg::SHA256, Alg::HMAC] {
        let wire = [
            Alg::XOR.id().to_be_bytes(),
            Alg::SHA256.id().to_be_bytes(),
            bad_kdf.id().to_be_bytes(),
        ]
        .concat();
        assert_eq!(
            Option::<TpmtKeyedHashScheme>::unmarshal(&mut wire.as_slice()),
            Err(UnmarshalError::Kdf)
        );
    }

    // Reject NULL hash with UnmarshalError::Hash.
    let bad_hash = [
        Alg::XOR.id().to_be_bytes(),
        Alg::NULL.id().to_be_bytes(),
        Alg::KDF1_SP800_108.id().to_be_bytes(),
    ]
    .concat();
    assert_eq!(
        Option::<TpmtKeyedHashScheme>::unmarshal(&mut bad_hash.as_slice()),
        Err(UnmarshalError::Hash)
    );
}

#[test]
#[cfg(feature = "sha256")]
fn test_kdf_schemes() {
    fn check<T>(val: T, expected_alg: Alg, bad_algs: &[Alg])
    where
        T: Copy + Eq + core::fmt::Debug,
        Option<T>: Marshal<MaxBuffer = [u8; 4]> + for<'a> Unmarshal<'a>,
    {
        // None <-> Alg::NULL
        let mut buf = [0u8; 4];
        let none: Option<T> = None;
        let n = none.marshal(&mut buf);
        assert_eq!(n, 2);
        assert_eq!(&buf[..n], &Alg::NULL.id().to_be_bytes());
        assert_eq!(Option::<T>::unmarshal(&mut &buf[..n]), Ok(None));

        // Some(val) <-> [expected_alg, SHA256]
        let some = Some(val);
        let n = some.marshal(&mut buf);
        assert_eq!(n, 4);
        assert_eq!(
            &buf[..n],
            [
                expected_alg.id().to_be_bytes(),
                Alg::SHA256.id().to_be_bytes(),
            ]
            .concat()
            .as_slice()
        );
        assert_eq!(Option::<T>::unmarshal(&mut &buf[..n]), Ok(Some(val)));

        // Reject other KDF / non-KDF algs with UnmarshalError::Kdf.
        for &bad_alg in bad_algs {
            let wire = [bad_alg.id().to_be_bytes(), Alg::SHA256.id().to_be_bytes()].concat();
            assert_eq!(
                Option::<T>::unmarshal(&mut wire.as_slice()),
                Err(UnmarshalError::Kdf)
            );
        }

        // Reject NULL hash with UnmarshalError::Hash.
        let bad_hash = [
            expected_alg.id().to_be_bytes(),
            Alg::NULL.id().to_be_bytes(),
        ]
        .concat();
        assert_eq!(
            Option::<T>::unmarshal(&mut bad_hash.as_slice()),
            Err(UnmarshalError::Hash)
        );
    }

    #[cfg(feature = "hkdf")]
    check(
        Hkdf(TpmiAlgHash::Sha256),
        Alg::HKDF,
        &[
            Alg::KDF2,
            Alg::KDF1_SP800_56A,
            Alg::KDF1_SP800_108,
            Alg::MGF1,
            Alg::SHA256,
        ],
    );
    #[cfg(not(feature = "hkdf"))]
    {
        assert_eq!(<Option<Hkdf>>::MAX_SIZE, Alg::MAX_SIZE);
        let mut buf = [0u8; <Option<Hkdf>>::MAX_SIZE];
        let none: Option<Hkdf> = None;
        let n = none.marshal(&mut buf);
        assert_eq!(n, 2);
        assert_eq!(&buf[..n], &Alg::NULL.id().to_be_bytes());
        let None = Option::<Hkdf>::unmarshal(&mut &buf[..n]).unwrap();
        for bad_alg in [Alg::HKDF, Alg::KDF2, Alg::KDF1_SP800_56A, Alg::SHA256] {
            let wire = [bad_alg.id().to_be_bytes(), Alg::SHA256.id().to_be_bytes()].concat();
            assert_eq!(
                Option::<Hkdf>::unmarshal(&mut wire.as_slice()),
                Err(UnmarshalError::Kdf)
            );
        }
    }
    check(
        Kdf2(TpmiAlgHash::Sha256),
        Alg::KDF2,
        &[
            Alg::HKDF,
            Alg::KDF1_SP800_56A,
            Alg::KDF1_SP800_108,
            Alg::MGF1,
            Alg::SHA256,
        ],
    );
    check(
        Kdf1Sp800_56a(TpmiAlgHash::Sha256),
        Alg::KDF1_SP800_56A,
        &[
            Alg::HKDF,
            Alg::KDF2,
            Alg::KDF1_SP800_108,
            Alg::MGF1,
            Alg::SHA256,
        ],
    );
}

#[test]
#[cfg(all(
    feature = "sha256",
    feature = "aes128",
    feature = "rsassa",
    feature = "rsa2048"
))]
fn test_marshal_tpmt_public() {
    let aes_sym_def_obj = Some(TpmtSymDefObject {
        alg: AlgSym::Aes128,
        mode: Some(TpmiAlgCipherMode::Cfb.into()),
    });
    let mut buffer = [0u8; <Option<TpmtSymDefObject>>::MAX_SIZE];
    let marsh = aes_sym_def_obj.marshal(&mut buffer);
    assert_eq!(marsh, buffer.len());
    let rsa_scheme = Some(TpmtRsaScheme::Rsassa(TpmiAlgHash::Sha256));

    let rsa_parms = TpmsRsaParms {
        symmetric: aes_sym_def_obj,
        scheme: rsa_scheme,
        key_bits: TpmiRsaKeyBits::Rsa2048,
        exponent: 2,
    };

    let pubkey_buf = [9u8; 24];
    let pubkey = Tpm2bPublicKeyRsa::new(&pubkey_buf).unwrap();

    let example = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::RESTRICTED | TpmaObject::SENSITIVE_DATA_ORIGIN,
        auth_policy: Tpm2bDigest::new(&[2, 2, 4, 4]).unwrap(),
        parms_and_id: PublicParmsAndId::Rsa(rsa_parms, pubkey),
    };

    // Test a round-trip marshaling and unmarshaling, confirm that we get the same output.
    let mut buffer = [0u8; TpmtPublic::MAX_SIZE];
    let marsh = example.marshal(&mut buffer);
    let expected: [u8; 56] = [
        0, 1, 0, 11, 0, 1, 0, 32, 0, 4, 2, 2, 4, 4, 0, 6, 0, 128, 0, 67, 0, 20, 0, 11, 8, 0, 0, 0,
        0, 2, 0, 24, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
    ];
    assert_eq!(marsh, expected.len());
    assert_eq!(&buffer[..marsh], &expected[..]);
    let mut slice = &buffer[..];
    let mut unmarsh = TpmtPublic::unmarshal(&mut slice);
    let bytes_example = unmarsh.unwrap();
    assert_eq!(bytes_example.object_attributes, example.object_attributes);
    let mut remarsh_buffer = [1u8; TpmtPublic::MAX_SIZE];
    let remarsh = bytes_example.marshal(&mut remarsh_buffer);
    assert_eq!(remarsh, marsh);
    assert_eq!(remarsh_buffer[..marsh], buffer[..marsh]);

    // Test invalid selector value.
    let mut alg_buf = [0u8; Alg::MAX_SIZE];
    assert!(Alg::SHA256.marshal(&mut alg_buf) > 0);
    let mut alg_slice = &alg_buf[..];
    unmarsh = TpmtPublic::unmarshal(&mut alg_slice);
    assert_eq!(unmarsh.err(), Some(tpm2::errors::UnmarshalError::Type));

    // Test insufficient buffer.
    let mut short_slice = &[0x00u8][..];
    unmarsh = TpmtPublic::unmarshal(&mut short_slice);
    assert_eq!(
        unmarsh.err(),
        Some(tpm2::errors::UnmarshalError::Insufficient)
    );
}

#[test]
fn test_2b_struct() {
    let creation_data = TpmsCreationData {
        pcr_select: TpmlPcrSelection::from_slice(&[TpmsPcrSelection::new(
            TpmiAlgHash::Sha256,
            &[0xF, 0xF, 0xF],
        )
        .unwrap()])
        .unwrap(),
        pcr_digest: Tpm2bDigest::new(&[0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9]).unwrap(),
        locality: TpmaLocality(0xA),
        parent_name_alg: Some(TpmiAlgHash::Sha256),
        parent_name: Name::Digest(TpmtHa::Sha256(&[0xA; 32])),
        parent_qualified_name: Name::Empty,
        outside_info: Tpm2bData::new(&[0x1; 32]).unwrap(),
    };
    let creation_data_2b: Tpm2bCreationData = Tpm2b(creation_data);
    let out_creation_data = creation_data_2b.0;
    assert_eq!(creation_data, out_creation_data);
}

#[test]
fn test_start_auth_session_marshalling() {
    // 1. Initialize all fields
    let nonce_caller_bytes = [0x11; 20];
    let nonce_caller = Tpm2bNonce::new(&nonce_caller_bytes).unwrap();
    let encrypted_salt_bytes = [0x22; 32];
    let encrypted_salt = Tpm2bEncryptedSecret::new(&encrypted_salt_bytes).unwrap();
    let symmetric = Some(TpmtSymDef::Cipher(TpmtSymDefObject {
        alg: AlgSym::Aes128,
        mode: Some(TpmiAlgCipherMode::Cfb.into()),
    }));

    let cmd = StartAuthSession {
        tpm_key: None,
        bind: EntityHandle::NULL,
        nonce_caller,
        encrypted_salt,
        session_type: TpmSe::Policy,
        symmetric,
        auth_hash: TpmiAlgHash::Sha256,
    };

    let nonce_tpm_bytes = [0x33; 20];
    let nonce_tpm = Tpm2bNonce::new(&nonce_tpm_bytes).unwrap();
    let rsp = responses::StartAuthSession {
        session_handle: Handle(0x02000001),
        nonce_tpm,
    };

    // 2. Test marshalling and check expected layout & size
    // Handles
    let handles_buf = marshal_handles(&cmd.handles().map(EntityHandle::handle));
    assert_eq!(handles_buf.len(), 8);
    let expected_handles: [u8; 8] = [
        0x40, 0x00, 0x00, 0x07, // tpm_key: RHNull (0x40000007)
        0x40, 0x00, 0x00, 0x07, // bind: RHNull (0x40000007)
    ];
    assert_eq!(handles_buf, expected_handles);

    // Command parameters
    let mut cmd_buf = [0u8; StartAuthSession::MAX_SIZE];
    let cmd_len = cmd.marshal(&mut cmd_buf);

    // Expected command parameters serialization layout:
    // - nonce_caller: 2 bytes size (20 = 0x0014) + 20 bytes [0x11; 20]
    // - encrypted_salt: 2 bytes size (32 = 0x0020) + 32 bytes [0x22; 32]
    // - session_type: 1 byte: TpmSe::Policy = 0x01
    // - symmetric: TpmtSymDefObject::Aes -> 2 bytes alg (AES = 0x0006) + 2 bytes keyBits (128 = 0x0080) + 2 bytes mode (CFB = 0x0043)
    // - auth_hash: TpmiAlgHash::Sha256 -> 2 bytes (0x000B)
    let mut expected_cmd = Vec::new();
    expected_cmd.extend_from_slice(&(20u16).to_be_bytes());
    expected_cmd.extend_from_slice(&nonce_caller_bytes);
    expected_cmd.extend_from_slice(&(32u16).to_be_bytes());
    expected_cmd.extend_from_slice(&encrypted_salt_bytes);
    expected_cmd.push(0x01); // session_type: Policy
    expected_cmd.extend_from_slice(&0x0006u16.to_be_bytes()); // AES
    expected_cmd.extend_from_slice(&128u16.to_be_bytes()); // 128 key bits
    expected_cmd.extend_from_slice(&0x0043u16.to_be_bytes()); // CFB mode
    expected_cmd.extend_from_slice(&0x000Bu16.to_be_bytes()); // SHA256

    assert_eq!(cmd_len, expected_cmd.len());
    assert_eq!(&cmd_buf[..cmd_len], expected_cmd.as_slice());

    // Resp Handles
    let resp_handles_buf = marshal_handles(&[rsp.handle()]);
    assert_eq!(resp_handles_buf.len(), 4);
    let expected_resp_handles: [u8; 4] = [0x02, 0x00, 0x00, 0x01];
    assert_eq!(resp_handles_buf, expected_resp_handles);

    // Response parameters
    let mut rsp_buf = [0u8; <StartAuthSession as Command>::Response::MAX_SIZE];
    let rsp_len = rsp.marshal(&mut rsp_buf);
    // Expected response parameters serialization layout:
    // - nonce_tpm: 2 bytes size (20 = 0x0014) + 20 bytes [0x33; 20]
    let mut expected_rsp = Vec::new();
    expected_rsp.extend_from_slice(&(20u16).to_be_bytes());
    expected_rsp.extend_from_slice(&nonce_tpm_bytes);

    assert_eq!(rsp_len, expected_rsp.len());
    assert_eq!(&rsp_buf[..rsp_len], expected_rsp.as_slice());

    // 3. Test unmarshalling recovers exact original struct values
    let mut handles_slice = &handles_buf[..];
    let unmarshalled_handles = unmarshal_handles(&mut handles_slice).unwrap();
    assert!(handles_slice.is_empty());
    assert_eq!(
        unmarshalled_handles,
        cmd.handles().map(EntityHandle::handle)
    );

    let mut cmd_slice = &cmd_buf[..cmd_len];
    let unmarshalled_cmd = StartAuthSession::unmarshal(&cmd.handles(), &mut cmd_slice).unwrap();
    assert_eq!(unmarshalled_cmd, cmd);

    let mut resp_handles_slice = &resp_handles_buf[..];
    let [unmarshalled_resp_handle] = unmarshal_handles(&mut resp_handles_slice).unwrap();
    assert!(resp_handles_slice.is_empty());
    assert_eq!(unmarshalled_resp_handle, rsp.handle());

    let mut rsp_slice = &rsp_buf[..rsp_len];
    let unmarshalled_rsp = <StartAuthSession as Command>::Response::unmarshal(
        unmarshalled_resp_handle,
        &mut rsp_slice,
    )
    .unwrap();
    assert_eq!(unmarshalled_rsp, rsp);
}

#[test]
fn test_hash_and_sequence_marshalling() {
    // ---- Test TPM2_Hash ----
    let data_bytes = [0x55; 32];
    let data = Tpm2bMaxBuffer::new(&data_bytes).unwrap();
    let hash_cmd = Hash {
        data,
        hash_alg: TpmiAlgHash::Sha256,
        hierarchy: Handle::RH_NULL,
    };
    let mut hash_cmd_buf = [0u8; Hash::MAX_SIZE];
    let hash_cmd_len = hash_cmd.marshal(&mut hash_cmd_buf);

    let mut expected_hash_cmd = Vec::new();
    expected_hash_cmd.extend_from_slice(&(32u16).to_be_bytes());
    expected_hash_cmd.extend_from_slice(&data_bytes);
    expected_hash_cmd.extend_from_slice(&0x000Bu16.to_be_bytes()); // SHA256
    expected_hash_cmd.extend_from_slice(&0x40000007u32.to_be_bytes()); // RHNull (0x40000007)
    assert_eq!(hash_cmd_len, expected_hash_cmd.len());
    assert_eq!(&hash_cmd_buf[..hash_cmd_len], expected_hash_cmd.as_slice());

    let mut hash_cmd_slice = &hash_cmd_buf[..hash_cmd_len];
    let unmarshalled_hash_cmd = Hash::unmarshal(&[], &mut hash_cmd_slice).unwrap();
    assert_eq!(unmarshalled_hash_cmd, hash_cmd);

    let out_hash = Tpm2bDigest::new(&[0x66; 32]).unwrap();
    let validation =
        TpmtTkHashcheck::Hashcheck(Handle::RH_NULL, Tpm2bDigest::new(&[0x77; 32]).unwrap());
    let hash_resp = responses::Hash {
        out_hash,
        validation,
    };
    let mut hash_resp_buf = [0u8; <Hash as Command>::Response::MAX_SIZE];
    let hash_resp_len = hash_resp.marshal(&mut hash_resp_buf);

    let mut hash_resp_slice = &hash_resp_buf[..hash_resp_len];
    let unmarshalled_hash_resp =
        <Hash as Command>::Response::unmarshal((), &mut hash_resp_slice).unwrap();
    assert_eq!(unmarshalled_hash_resp, hash_resp);

    // ---- Test TPM2_HashSequenceStart ----
    let auth = Tpm2bAuth::new(&[0x88; 20]).unwrap();
    let hash_seq_start_cmd = HashSequenceStart {
        auth,
        hash_alg: Some(TpmiAlgHash::Sha256),
    };
    let mut hash_seq_start_cmd_buf = [0u8; HashSequenceStart::MAX_SIZE];
    let hash_seq_start_cmd_len = hash_seq_start_cmd.marshal(&mut hash_seq_start_cmd_buf);
    let mut hash_seq_start_cmd_slice = &hash_seq_start_cmd_buf[..hash_seq_start_cmd_len];
    let unmarshalled_hash_seq_start_cmd =
        HashSequenceStart::unmarshal(&[], &mut hash_seq_start_cmd_slice).unwrap();
    assert_eq!(unmarshalled_hash_seq_start_cmd, hash_seq_start_cmd);

    let hash_seq_start_null_cmd = HashSequenceStart {
        auth,
        hash_alg: None,
    };
    let mut hash_seq_start_null_buf = [0u8; HashSequenceStart::MAX_SIZE];
    let hash_seq_start_null_len = hash_seq_start_null_cmd.marshal(&mut hash_seq_start_null_buf);
    let mut hash_seq_start_null_slice = &hash_seq_start_null_buf[..hash_seq_start_null_len];
    let unmarshalled_null_cmd =
        HashSequenceStart::unmarshal(&[], &mut hash_seq_start_null_slice).unwrap();
    assert_eq!(unmarshalled_null_cmd, hash_seq_start_null_cmd);

    // The sequence handle is returned in the response handle area.
    let hash_seq_start_rsp = responses::HashSequenceStart {
        sequence_handle: SequenceHandle(Handle(0x80000001)),
    };
    let hash_seq_start_handles_buf = marshal_handles(&[hash_seq_start_rsp.handle()]);
    let mut hash_seq_start_handles_slice = &hash_seq_start_handles_buf[..];
    let [unmarshalled_hash_seq_start_handle] =
        unmarshal_handles(&mut hash_seq_start_handles_slice).unwrap();
    assert_eq!(
        unmarshalled_hash_seq_start_handle,
        hash_seq_start_rsp.handle()
    );
    let mut hash_seq_start_rsp_slice: &[u8] = &[];
    assert_eq!(
        responses::HashSequenceStart::unmarshal(
            unmarshalled_hash_seq_start_handle,
            &mut hash_seq_start_rsp_slice
        )
        .unwrap(),
        hash_seq_start_rsp
    );

    // ---- Test TPM2_SetPrimaryPolicy ----
    let set_primary_policy_cmd = SetPrimaryPolicy {
        auth_handle: Handle::RH_OWNER,
        auth_policy: Tpm2bDigest::default(),
        hash_alg: None,
    };
    let mut set_primary_policy_buf = [0u8; SetPrimaryPolicy::MAX_SIZE];
    let set_primary_policy_len = set_primary_policy_cmd.marshal(&mut set_primary_policy_buf);
    let mut set_primary_policy_slice = &set_primary_policy_buf[..set_primary_policy_len];
    let unmarshalled_set_primary_policy = SetPrimaryPolicy::unmarshal(
        &set_primary_policy_cmd.handles(),
        &mut set_primary_policy_slice,
    )
    .unwrap();
    assert_eq!(unmarshalled_set_primary_policy, set_primary_policy_cmd);

    // ---- Test TPM2_SequenceUpdate ----
    let update_data = Tpm2bMaxBuffer::new(&[0x99; 64]).unwrap();
    let seq_update_cmd = SequenceUpdate {
        sequence_handle: SequenceHandle(Handle(0x80000001)),
        buffer: update_data,
    };
    let seq_update_handles_buf =
        marshal_handles(&seq_update_cmd.handles().map(EntityHandle::handle));
    let mut seq_update_handles_slice = &seq_update_handles_buf[..];
    let unmarshalled_seq_update_handles = unmarshal_handles(&mut seq_update_handles_slice).unwrap();
    assert_eq!(
        unmarshalled_seq_update_handles,
        seq_update_cmd.handles().map(EntityHandle::handle)
    );

    let mut seq_update_cmd_buf = [0u8; SequenceUpdate::MAX_SIZE];
    let seq_update_cmd_len = seq_update_cmd.marshal(&mut seq_update_cmd_buf);
    let mut seq_update_cmd_slice = &seq_update_cmd_buf[..seq_update_cmd_len];
    let unmarshalled_seq_update_cmd =
        SequenceUpdate::unmarshal(&seq_update_cmd.handles(), &mut seq_update_cmd_slice).unwrap();
    assert_eq!(unmarshalled_seq_update_cmd, seq_update_cmd);

    // ---- Test TPM2_SequenceComplete ----
    let final_data = Tpm2bMaxBuffer::new(&[0xAA; 16]).unwrap();
    let seq_complete_cmd = SequenceComplete {
        sequence_handle: SequenceHandle(Handle(0x80000001)),
        buffer: final_data,
        hierarchy: Handle::RH_NULL,
    };
    let seq_complete_handles_buf =
        marshal_handles(&seq_complete_cmd.handles().map(EntityHandle::handle));
    let mut seq_complete_handles_slice = &seq_complete_handles_buf[..];
    let unmarshalled_seq_complete_handles =
        unmarshal_handles(&mut seq_complete_handles_slice).unwrap();
    assert_eq!(
        unmarshalled_seq_complete_handles,
        seq_complete_cmd.handles().map(EntityHandle::handle)
    );

    let mut seq_complete_cmd_buf = [0u8; SequenceComplete::MAX_SIZE];
    let seq_complete_cmd_len = seq_complete_cmd.marshal(&mut seq_complete_cmd_buf);
    let mut seq_complete_cmd_slice = &seq_complete_cmd_buf[..seq_complete_cmd_len];
    let unmarshalled_seq_complete_cmd =
        SequenceComplete::unmarshal(&seq_complete_cmd.handles(), &mut seq_complete_cmd_slice)
            .unwrap();
    assert_eq!(unmarshalled_seq_complete_cmd, seq_complete_cmd);

    let result = Tpm2bDigest::new(&[0xBB; 32]).unwrap();
    let seq_complete_resp = responses::SequenceComplete { result, validation };
    let mut seq_complete_resp_buf = [0u8; <SequenceComplete as Command>::Response::MAX_SIZE];
    let seq_complete_resp_len = seq_complete_resp.marshal(&mut seq_complete_resp_buf);
    let mut seq_complete_resp_slice = &seq_complete_resp_buf[..seq_complete_resp_len];
    let unmarshalled_seq_complete_resp =
        <SequenceComplete as Command>::Response::unmarshal((), &mut seq_complete_resp_slice)
            .unwrap();
    assert_eq!(unmarshalled_seq_complete_resp, seq_complete_resp);

    // ---- Test TPM2_HMAC_Start ----
    let auth = Tpm2bAuth::new(&[0x12; 20]).unwrap();
    let hmac_cmd = HMACStart {
        handle: ObjectHandle {
            handle: Handle(0x80000001),
            digest: None,
        },
        auth,
        hash_alg: Some(TpmiAlgHash::Sha256),
    };
    let hmac_handles_buf = marshal_handles(&hmac_cmd.handles().map(EntityHandle::handle));
    let mut hmac_handles_slice = &hmac_handles_buf[..];
    let unmarshalled_hmac_handles = unmarshal_handles(&mut hmac_handles_slice).unwrap();
    assert_eq!(
        unmarshalled_hmac_handles,
        hmac_cmd.handles().map(EntityHandle::handle)
    );

    let mut hmac_cmd_buf = [0u8; HMACStart::MAX_SIZE];
    let hmac_cmd_len = hmac_cmd.marshal(&mut hmac_cmd_buf);
    let mut hmac_cmd_slice = &hmac_cmd_buf[..hmac_cmd_len];
    let unmarshalled_hmac_cmd =
        HMACStart::unmarshal(&hmac_cmd.handles(), &mut hmac_cmd_slice).unwrap();
    assert_eq!(unmarshalled_hmac_cmd, hmac_cmd);

    let hmac_rsp = responses::HMACStart {
        sequence_handle: SequenceHandle(Handle(0x80000002)),
    };
    let hmac_resp_handles_buf = marshal_handles(&[hmac_rsp.handle()]);
    let mut hmac_resp_handles_slice = &hmac_resp_handles_buf[..];
    let [unmarshalled_hmac_resp_handle] = unmarshal_handles(&mut hmac_resp_handles_slice).unwrap();
    assert_eq!(unmarshalled_hmac_resp_handle, hmac_rsp.handle());
    let mut hmac_rsp_slice: &[u8] = &[];
    assert_eq!(
        responses::HMACStart::unmarshal(unmarshalled_hmac_resp_handle, &mut hmac_rsp_slice)
            .unwrap(),
        hmac_rsp
    );
}

#[test]
fn test_tpml_digest_values_marshalling() {
    let lp =
        TpmlDigestValues::new(&[TpmtHa::Sha256(&[0xaa; 32]), TpmtHa::Sha256(&[0xbb; 32])]).unwrap();

    let mut buf = [0u8; TpmlDigestValues::MAX_SIZE];
    let len = lp.marshal(&mut buf);

    let mut reader = &buf[..len];
    let unmarshaled = TpmlDigestValues::unmarshal(&mut reader).unwrap();
    assert_eq!(unmarshaled, lp);

    // Test count > TPM2_NUM_PCR_BANKS (HASH_COUNT) fails with SIZE error.
    for invalid_count in [(TpmiAlgHash::HASH_COUNT + 1) as u32, 16, 17] {
        let mut invalid_buf = [0u8; 1024];
        invalid_buf[0..4].copy_from_slice(&invalid_count.to_be_bytes());
        let mut offset = 4;
        for _ in 0..invalid_count {
            invalid_buf[offset..offset + 2]
                .copy_from_slice(&Alg::from(TpmiAlgHash::Sha256).id().to_be_bytes());
            offset += 2 + 32; // 2 bytes alg ID + 32 bytes SHA256 digest
        }

        let mut reader = &invalid_buf[..offset];
        let err = TpmlDigestValues::unmarshal(&mut reader).unwrap_err();
        assert_eq!(err, tpm2::errors::UnmarshalError::Size);
    }
}

#[test]
fn test_tpml_pcr_selection_marshalling() {
    let selection = TpmsPcrSelection::new(TpmiAlgHash::Sha256, &[0xF, 0xF, 0xF]).unwrap();
    let lp = TpmlPcrSelection::new(&[selection]).unwrap();

    let mut buf = [0u8; TpmlPcrSelection::MAX_SIZE];
    let len = lp.marshal(&mut buf);

    let mut reader = &buf[..len];
    let unmarshaled = TpmlPcrSelection::unmarshal(&mut reader).unwrap();
    assert_eq!(unmarshaled, lp);

    // Test count > TPM2_NUM_PCR_BANKS (HASH_COUNT) fails with SIZE error.
    for invalid_count in [(TpmiAlgHash::HASH_COUNT + 1) as u32, 16, 17] {
        let mut invalid_buf = [0u8; 512];
        invalid_buf[0..4].copy_from_slice(&invalid_count.to_be_bytes());
        let mut offset = 4;
        for _ in 0..invalid_count {
            invalid_buf[offset..offset + 2]
                .copy_from_slice(&Alg::from(TpmiAlgHash::Sha256).id().to_be_bytes());
            invalid_buf[offset + 2] = 3; // sizeof_select
            invalid_buf[offset + 3..offset + 6].copy_from_slice(&[0u8; 3]); // pcr_select
            offset += 6;
        }

        let mut reader = &invalid_buf[..offset];
        let err = TpmlPcrSelection::unmarshal(&mut reader).unwrap_err();
        assert_eq!(err, tpm2::errors::UnmarshalError::Size);
    }

    // Verifying constructing TpmsPcrSelection with invalid bounds (length > 3) fails
    assert!(TpmsPcrSelection::new(TpmiAlgHash::Sha256, &[0xF, 0xF, 0xF, 0xF]).is_err());

    // Verifying constructing TpmsPcrSelect with invalid bounds (length > MAX or < MIN) fails
    assert!(TpmsPcrSelect::new(&[0xF; TpmsPcrSelect::MAX + 1]).is_err());
    assert!(TpmsPcrSelect::new(&[0xF; TpmsPcrSelect::MIN - 1]).is_err());

    // Verifying unmarshalling invalid bounds (sizeof_select > MAX) fails
    let mut invalid_select_buf = [0u8; 10];
    invalid_select_buf[0..2].copy_from_slice(&Alg::from(TpmiAlgHash::Sha256).id().to_be_bytes());
    invalid_select_buf[2] = 4; // sizeof_select = 4 (invalid, != 3)
    invalid_select_buf[3..7].copy_from_slice(&[0xF; 4]);

    let mut reader = &invalid_select_buf[..7];
    let err = TpmsPcrSelection::unmarshal(&mut reader).unwrap_err();
    assert_eq!(err, tpm2::errors::UnmarshalError::Value);
}

#[test]
fn test_nv_undefine_space_marshalling() {
    let nv_digest = [0x42u8; 32];
    let cmd = NVUndefineSpace {
        auth_handle: Handle::RH_OWNER,
        nv_index: NvHandle {
            handle: Handle(0x01000001),
            digest: TpmtHa::Sha256(&nv_digest),
        },
    };
    let handles_buf = marshal_handles(&cmd.handles().map(EntityHandle::handle));

    let mut expected_handles = Vec::new();
    expected_handles.extend_from_slice(&0x40000001u32.to_be_bytes()); // RHOwner (0x40000001)
    expected_handles.extend_from_slice(&0x01000001u32.to_be_bytes()); // NV Index 0x01000001

    assert_eq!(handles_buf.len(), expected_handles.len());
    assert_eq!(handles_buf.as_slice(), expected_handles.as_slice());

    let mut handles_slice = &handles_buf[..];
    let unmarshalled_handles = unmarshal_handles(&mut handles_slice).unwrap();
    assert_eq!(
        unmarshalled_handles,
        cmd.handles().map(EntityHandle::handle)
    );

    let mut cmd_buf = [0u8; NVUndefineSpace::MAX_SIZE];
    let cmd_len = cmd.marshal(&mut cmd_buf);
    assert_eq!(cmd_len, 0);

    let mut cmd_slice = &cmd_buf[..cmd_len];
    let unmarshalled_cmd = NVUndefineSpace::unmarshal(&cmd.handles(), &mut cmd_slice).unwrap();
    assert_eq!(unmarshalled_cmd, cmd);
}

#[test]
#[cfg(all(feature = "sha256", feature = "aes128", feature = "nist_p256"))]
fn test_print_ecc_parent() {
    let public_area = TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::RESTRICTED
            | TpmaObject::DECRYPT,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Ecc(
            TpmsEccParms {
                symmetric: Some(TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgCipherMode::Cfb.into()),
                }),
                scheme: None,
                curve_id: TpmEccCurve::NistP256,
                kdf: None,
            },
            TpmsEccPoint::default(),
        ),
    };
    let tpm2b_pub: Tpm2bPublic = Tpm2b(public_area);
    let mut buf = [0u8; Tpm2bPublic::MAX_SIZE];
    let len = tpm2b_pub.marshal(&mut buf);
    println!(
        "ECC Parent Tpm2bPublic bytes (len={}): {:02x?}",
        len,
        &buf[..len]
    );
}

#[test]
fn test_command_and_struct_validated_spec_types() {
    use tpm2::errors::UnmarshalError;

    // 1. HierarchyControl: state must be bool (TPMI_YES_NO)
    let hc = HierarchyControl {
        auth_handle: Handle::RH_PLATFORM,
        enable: Handle::RH_OWNER,
        state: true,
    };
    let mut hc_buf = [0u8; HierarchyControl::MAX_SIZE];
    let hc_len = hc.marshal(&mut hc_buf);
    assert_eq!(&hc_buf[..hc_len], &[0x40, 0x00, 0x00, 0x01, 0x01]);
    let mut hc_slice = &hc_buf[..hc_len];
    assert_eq!(
        HierarchyControl::unmarshal(&hc.handles(), &mut hc_slice),
        Ok(hc)
    );

    // Invalid state (2, 0xFF) must fail unmarshalling with VALUE in parameter 2
    for invalid_state in [2u8, 0xFFu8] {
        let invalid_buf = [0x40, 0x00, 0x00, 0x01, invalid_state];
        let mut src = &invalid_buf[..];
        assert_eq!(
            HierarchyControl::unmarshal(&hc.handles(), &mut src),
            Err(UnmarshalError::Value.with(tpm2::errors::Position::parameter(2)))
        );
    }

    // 2. ClearControl: disable must be bool (TPMI_YES_NO)
    let cc = ClearControl {
        auth: Handle::RH_PLATFORM,
        disable: false,
    };
    let mut cc_buf = [0u8; ClearControl::MAX_SIZE];
    let cc_len = cc.marshal(&mut cc_buf);
    assert_eq!(&cc_buf[..cc_len], &[0x00]);
    let mut cc_slice = &cc_buf[..cc_len];
    assert_eq!(
        ClearControl::unmarshal(&cc.handles(), &mut cc_slice),
        Ok(cc)
    );

    // Invalid disable (2, 0xFF) must fail unmarshalling with VALUE in parameter 1
    for invalid_disable in [2u8, 0xFFu8] {
        let invalid_buf = [invalid_disable];
        let mut src = &invalid_buf[..];
        assert_eq!(
            ClearControl::unmarshal(&cc.handles(), &mut src),
            Err(UnmarshalError::Value.with(tpm2::errors::Position::parameter(1)))
        );
    }

    // 3. ClockRateAdjust: rate_adjust must be TpmClockAdjust (TPM_CLOCK_ADJUST)
    let cra = ClockRateAdjust {
        auth: Handle::RH_OWNER,
        rate_adjust: TpmClockAdjust::CoarseSlower,
    };
    let mut cra_buf = [0u8; ClockRateAdjust::MAX_SIZE];
    let cra_len = cra.marshal(&mut cra_buf);
    assert_eq!(&cra_buf[..cra_len], &[(-3i8) as u8]);
    let mut cra_slice = &cra_buf[..cra_len];
    assert_eq!(
        ClockRateAdjust::unmarshal(&cra.handles(), &mut cra_slice),
        Ok(cra)
    );

    // Invalid rate_adjust (-4, 4, 42) must fail unmarshalling with VALUE in parameter 1
    for invalid_adj in [-4i8, 4i8, 42i8] {
        let invalid_buf = [invalid_adj as u8];
        let mut src = &invalid_buf[..];
        assert_eq!(
            ClockRateAdjust::unmarshal(&cra.handles(), &mut src),
            Err(UnmarshalError::Value.with(tpm2::errors::Position::parameter(1)))
        );
    }

    // 4. TpmsCommandAuditInfo: digest_alg must be Alg (TPM_ALG_ID)
    let audit_info = TpmsCommandAuditInfo {
        audit_counter: 42,
        digest_alg: Alg::SHA256,
        audit_digest: Tpm2bDigest::default(),
        command_digest: Tpm2bDigest::default(),
    };
    let mut audit_buf = [0u8; TpmsCommandAuditInfo::MAX_SIZE];
    let audit_len = audit_info.marshal(&mut audit_buf);
    let mut audit_slice = &audit_buf[..audit_len];
    assert_eq!(
        TpmsCommandAuditInfo::unmarshal(&mut audit_slice),
        Ok(audit_info)
    );

    // Reserved algorithm IDs (0x0000, 0x00C1, 0x8000, 0xFFFF) unmarshal cleanly as TPM_ALG_ID (UINT16 Constants)
    for raw_alg in [0x0000u16, 0x00C1u16, 0x8000u16, 0xFFFFu16] {
        let mut raw_buf = audit_buf;
        raw_buf[8..10].copy_from_slice(&raw_alg.to_be_bytes());
        let mut src = &raw_buf[..audit_len];
        let info = TpmsCommandAuditInfo::unmarshal(&mut src).unwrap();
        assert_eq!(info.digest_alg, Alg::from(raw_alg));
    }
}

#[test]
fn test_nv_digest_certify_info_and_tpmu_attest() {
    let nv_digest_info = TpmsNvDigestCertifyInfo {
        index_name: Name::Digest(TpmtHa::Sha256(&[0x11; 32])),
        nv_digest: Tpm2bDigest::new(&[0xAA; 32]).unwrap(),
    };

    let mut info_buf = [0u8; TpmsNvDigestCertifyInfo::MAX_SIZE];
    let info_len = nv_digest_info.marshal(&mut info_buf);
    let mut reader = &info_buf[..info_len];
    let unmarshaled_info = TpmsNvDigestCertifyInfo::unmarshal(&mut reader).unwrap();
    assert_eq!(unmarshaled_info, nv_digest_info);
    assert!(reader.is_empty());

    let attest = TpmsAttest {
        magic: TpmGenerated,
        qualified_signer: Name::Digest(TpmtHa::Sha256(&[0x33; 32])),
        extra_data: Tpm2bData::new(&[0x55, 0x66]).unwrap(),
        clock_info: TpmsClockInfo {
            clock: 12345,
            reset_count: 1,
            restart_count: 2,
            safe: true,
        },
        firmware_version: 0x0001_0002_0003_0004,
        attested: TpmuAttest::NvDigest(nv_digest_info),
    };
    assert_eq!(attest.attested_type(), TpmSt::ATTEST_NV_DIGEST);

    let mut attest_buf = [0u8; TpmsAttest::MAX_SIZE];
    let attest_len = attest.marshal(&mut attest_buf);
    let mut reader = &attest_buf[..attest_len];
    let unmarshaled_attest = TpmsAttest::unmarshal(&mut reader).unwrap();
    assert_eq!(unmarshaled_attest, attest);
    assert!(reader.is_empty());
}

#[test]
fn test_tpms_capability_data_all_variants() {
    // 1. TPM_CAP_ACT -> TpmsCapabilityData::ActData
    let act_entry = TpmsActData {
        handle: Handle(0x4000_0110),
        timeout: 3600,
        attributes: TpmaAct::SIGNALED | TpmaAct::PRESERVE_SIGNALED,
    };
    let act_list = TpmlActData::from_slice(&[act_entry]).unwrap();
    let cap_act = TpmsCapabilityData::ActData(act_list);
    let mut buf = [0u8; TpmsCapabilityData::MAX_SIZE];
    let len = cap_act.marshal(&mut buf);
    let mut reader = &buf[..len];
    assert_eq!(TpmsCapabilityData::unmarshal(&mut reader).unwrap(), cap_act);
    assert!(reader.is_empty());

    // Verify reserved bits in TpmaAct fail with RESERVED_BITS
    // Construct full 16-byte entry: 4 handle + 4 timeout + 4 attributes (with bit 2 set)
    let mut full_bad_act = [0u8; 20];
    full_bad_act[0..4].copy_from_slice(&(TpmCap::ACT as u32).to_be_bytes());
    full_bad_act[4..8].copy_from_slice(&1u32.to_be_bytes());
    full_bad_act[8..12].copy_from_slice(&0x4000_0110u32.to_be_bytes());
    full_bad_act[12..16].copy_from_slice(&100u32.to_be_bytes());
    full_bad_act[16..20].copy_from_slice(&0x0000_0004u32.to_be_bytes());
    let mut bad_reader = &full_bad_act[..];
    assert_eq!(
        TpmsCapabilityData::unmarshal(&mut bad_reader),
        Err(UnmarshalError::ReservedBits)
    );

    // 2. TPM_CAP_PUB_KEYS -> TpmsCapabilityData::PubKeys
    let pub_key_list = TpmlPubKey::from_slice(&[]).unwrap();
    let cap_pub_keys = TpmsCapabilityData::PubKeys(pub_key_list);
    let len = cap_pub_keys.marshal(&mut buf);
    let mut reader = &buf[..len];
    assert_eq!(
        TpmsCapabilityData::unmarshal(&mut reader).unwrap(),
        cap_pub_keys
    );
    assert!(reader.is_empty());

    // 3. TPM_CAP_SPDM_SESSION_INFO -> TpmsCapabilityData::SpdmSessionInfo
    let spdm_info = TpmsSpdmSessionInfo {
        req_key_name: Name::Digest(TpmtHa::Sha256(&[0x01; 32])),
        tpm_key_name: Name::Digest(TpmtHa::Sha256(&[0x03; 32])),
    };
    let spdm_list = TpmlSpdmSessionInfo::from_slice(&[spdm_info]).unwrap();
    let cap_spdm = TpmsCapabilityData::SpdmSessionInfo(spdm_list);
    let len = cap_spdm.marshal(&mut buf);
    let mut reader = &buf[..len];
    assert_eq!(
        TpmsCapabilityData::unmarshal(&mut reader).unwrap(),
        cap_spdm
    );
    assert!(reader.is_empty());

    // 4. TPM_CAP_VENDOR_PROPERTY -> TpmsCapabilityData::VendorProperty
    let vendor_prop = Tpm2bVendorProperty::new(b"google-tpm-rs").unwrap();
    let vendor_list = TpmlVendorProperty::from_slice(&[vendor_prop]).unwrap();
    let cap_vendor = TpmsCapabilityData::VendorProperty(vendor_list);
    let len = cap_vendor.marshal(&mut buf);
    let mut reader = &buf[..len];
    assert_eq!(
        TpmsCapabilityData::unmarshal(&mut reader).unwrap(),
        cap_vendor
    );
    assert!(reader.is_empty());

    // Verify Tpm2bVendorProperty rejects size > 512
    assert!(Tpm2bVendorProperty::new(&[0u8; 513]).is_none());
}

#[test]
fn test_tpml_digest_count_validation() {
    let policy_handles = [EntityHandle::Handle(Handle(0x0300_0000))];
    let d1 = Tpm2bDigest::new(&[0x11; 32]).unwrap();
    let d2 = Tpm2bDigest::new(&[0x22; 32]).unwrap();

    // count = 0 -> TpmlDigest::unmarshal succeeds (valid for TPM2_PCR_Read with 0 PCRs)
    let zero_buf = 0u32.to_be_bytes();
    let mut src = &zero_buf[..];
    assert_eq!(TpmlDigest::unmarshal(&mut src).unwrap().as_slice().len(), 0);
    // PolicyOR::unmarshal rejects count = 0 with parameter 1 SIZE error
    let mut src = &zero_buf[..];
    assert_eq!(
        commands::PolicyOR::unmarshal(&policy_handles, &mut src),
        Err(UnmarshalError::Size.with(tpm2::errors::Position::parameter(1)))
    );

    // count = 1 with no element bytes -> PolicyOR::unmarshal returns SIZE error immediately (before INSUFFICIENT)
    let one_no_elem_buf = 1u32.to_be_bytes();
    let mut src = &one_no_elem_buf[..];
    assert_eq!(
        commands::PolicyOR::unmarshal(&policy_handles, &mut src),
        Err(UnmarshalError::Size.with(tpm2::errors::Position::parameter(1)))
    );
    // whereas general TpmlDigest::unmarshal attempts to read 1 element and returns INSUFFICIENT
    let mut src = &one_no_elem_buf[..];
    assert_eq!(
        TpmlDigest::unmarshal(&mut src),
        Err(UnmarshalError::Insufficient)
    );

    // count = 1 with element -> TpmlDigest::unmarshal succeeds (valid for TPM2_PCR_Read with 1 PCR)
    let one_list = TpmlDigest::from_slice(&[d1]).unwrap();
    let mut one_buf = [0u8; TpmlDigest::MAX_SIZE];
    let one_len = one_list.marshal(&mut one_buf);
    let mut src = &one_buf[..one_len];
    assert_eq!(TpmlDigest::unmarshal(&mut src).unwrap(), one_list);
    // PolicyOR::unmarshal rejects count = 1 with parameter 1 SIZE error
    let mut src = &one_buf[..one_len];
    assert_eq!(
        commands::PolicyOR::unmarshal(&policy_handles, &mut src),
        Err(UnmarshalError::Size.with(tpm2::errors::Position::parameter(1)))
    );

    // count = 9 (> TPML_DIGEST_MAX_DIGESTS) -> SIZE error immediately
    let nine_buf = 9u32.to_be_bytes();
    let mut src = &nine_buf[..];
    assert_eq!(TpmlDigest::unmarshal(&mut src), Err(UnmarshalError::Size));
    let mut src = &nine_buf[..];
    assert_eq!(
        commands::PolicyOR::unmarshal(&policy_handles, &mut src),
        Err(UnmarshalError::Size.with(tpm2::errors::Position::parameter(1)))
    );

    // count = 2 -> succeeds for both TpmlDigest::unmarshal and PolicyOR::unmarshal
    let two_list = TpmlDigest::from_slice(&[d1, d2]).unwrap();
    let mut two_buf = [0u8; TpmlDigest::MAX_SIZE];
    let two_len = two_list.marshal(&mut two_buf);
    let mut src = &two_buf[..two_len];
    assert_eq!(TpmlDigest::unmarshal(&mut src).unwrap(), two_list);
    let mut src = &two_buf[..two_len];
    assert_eq!(
        commands::PolicyOR::unmarshal(&policy_handles, &mut src)
            .unwrap()
            .p_hash_list,
        two_list
    );
}

#[test]
fn test_ticket_and_context_hierarchy_and_tag_validation() {
    let valid_hierarchies = [
        Handle::RH_OWNER,
        Handle::RH_PLATFORM,
        Handle::RH_ENDORSEMENT,
        Handle::RH_NULL,
        Handle::RH_FW_OWNER,
        Handle::RH_FW_ENDORSEMENT,
        Handle::RH_FW_PLATFORM,
        Handle::RH_FW_NULL,
        Handle(0x4001_0000),
        Handle(0x4001_FFFF),
        Handle(0x4002_0005),
        Handle(0x4003_1234),
        Handle(0x4004_FFFF),
    ];

    for h in valid_hierarchies {
        let tk_creation = TpmtTkCreation::new(h, Tpm2bDigest::default());
        let mut buf = [0u8; TpmtTkCreation::MAX_SIZE];
        let len = tk_creation.marshal(&mut buf);
        let mut src = &buf[..len];
        assert_eq!(TpmtTkCreation::unmarshal(&mut src).unwrap(), tk_creation);

        let tk_verified = TpmtTkVerified::new(h, Tpm2bDigest::default());
        let mut verified_buf = [0u8; TpmtTkVerified::MAX_SIZE];
        let len = tk_verified.marshal(&mut verified_buf);
        let mut src = &verified_buf[..len];
        assert_eq!(TpmtTkVerified::unmarshal(&mut src).unwrap(), tk_verified);

        let tk_hashcheck = TpmtTkHashcheck::new(h, Tpm2bDigest::default());
        let len = tk_hashcheck.marshal(&mut buf);
        let mut src = &buf[..len];
        assert_eq!(TpmtTkHashcheck::unmarshal(&mut src).unwrap(), tk_hashcheck);

        let tk_auth = TpmtTkAuth::Signed(h, Tpm2bDigest::default());
        let len = tk_auth.marshal(&mut buf);
        let mut src = &buf[..len];
        assert_eq!(TpmtTkAuth::unmarshal(&mut src).unwrap(), tk_auth);
    }

    // Invalid tag AND invalid hierarchy must return TAG error first (not VALUE)
    let mut bad_tag_and_hierarchy = [0u8; 8];
    bad_tag_and_hierarchy[0..2].copy_from_slice(&0x9999u16.to_be_bytes()); // invalid tag
    bad_tag_and_hierarchy[2..6].copy_from_slice(&0x8000_0000u32.to_be_bytes()); // invalid hierarchy
    bad_tag_and_hierarchy[6..8].copy_from_slice(&0u16.to_be_bytes()); // empty digest
    let mut src = &bad_tag_and_hierarchy[..];
    assert_eq!(
        TpmtTkCreation::unmarshal(&mut src),
        Err(UnmarshalError::Tag)
    );
    let mut src = &bad_tag_and_hierarchy[..];
    assert_eq!(TpmtTkAuth::unmarshal(&mut src), Err(UnmarshalError::Tag));
    let mut src = &bad_tag_and_hierarchy[..];
    assert_eq!(
        TpmtTkVerified::unmarshal(&mut src),
        Err(UnmarshalError::Tag)
    );
    let mut src = &bad_tag_and_hierarchy[..];
    assert_eq!(
        TpmtTkHashcheck::unmarshal(&mut src),
        Err(UnmarshalError::Tag)
    );

    // Valid tag with invalid hierarchy must return VALUE
    let invalid_hierarchies = [
        0x8000_0000u32,
        0x0100_0000,
        0x4000_0002,
        0x4000_0144,
        0x4005_0000,
    ];
    for bad_h in invalid_hierarchies {
        let mut bad_h_buf = [0u8; 8];
        bad_h_buf[0..2].copy_from_slice(&TpmSt::CREATION.id().to_be_bytes());
        bad_h_buf[2..6].copy_from_slice(&bad_h.to_be_bytes());
        bad_h_buf[6..8].copy_from_slice(&0u16.to_be_bytes());
        let mut src = &bad_h_buf[..];
        assert_eq!(
            TpmtTkCreation::unmarshal(&mut src),
            Err(UnmarshalError::Value)
        );
    }
}

#[test]
fn test_command_handles_and_parameters_tpmi_validation() {
    use tpm2::commands::*;

    // 1. Command Handles validation & error position modifiers (.in_handle(n))
    // Handles are plain `Handle`s in the commands; the TPM checks each handle of
    // the handle area against its `TPMI_*` interface type, in handle order, and
    // attributes a failure to that handle. The checks below use the same
    // interface types and positions as the old typed handle areas.

    // Create: parent_handle must be TPMI_DH_OBJECT (non-null)
    let create_handles = |src: &mut &[u8]| -> Result<[Handle; 1], tpm2::errors::TpmRc> {
        let parent_handle = TpmiDhObject::<false>::unmarshal(src)
            .map_err(|e| e.with(tpm2::errors::Position::handle(1)))?;
        Ok([parent_handle.into()])
    };
    let mut slice = &[0x40, 0x00, 0x00, 0x07][..]; // RH_NULL not allowed
    assert_eq!(
        create_handles(&mut slice),
        Err(UnmarshalError::Value.with(tpm2::errors::Position::handle(1)))
    );

    // Certify: object_handle (H1: non-null object), sign_handle (H2: nullable object)
    let certify_handles = |src: &mut &[u8]| -> Result<[Handle; 2], tpm2::errors::TpmRc> {
        let object_handle = TpmiDhObject::<false>::unmarshal(src)
            .map_err(|e| e.with(tpm2::errors::Position::handle(1)))?;
        let sign_handle = TpmiDhObject::<true>::unmarshal(src)
            .map_err(|e| e.with(tpm2::errors::Position::handle(2)))?;
        Ok([object_handle.into(), sign_handle.into()])
    };
    let mut slice = &[0x80, 0x00, 0x00, 0x01, 0x40, 0x00, 0x00, 0x01][..]; // H2 = RH_OWNER invalid
    assert_eq!(
        certify_handles(&mut slice),
        Err(UnmarshalError::Value.with(tpm2::errors::Position::handle(2)))
    );

    // PolicyNV: auth_handle (H1: NV_AUTH), nv_index (H2: NV_INDEX), policy_session (H3: SH_POLICY)
    let policy_nv_handles = |src: &mut &[u8]| -> Result<[Handle; 3], tpm2::errors::TpmRc> {
        let auth_handle =
            TpmiRhNvAuth::unmarshal(src).map_err(|e| e.with(tpm2::errors::Position::handle(1)))?;
        let nv_index =
            TpmiRhNvIndex::unmarshal(src).map_err(|e| e.with(tpm2::errors::Position::handle(2)))?;
        let policy_session =
            TpmiShPolicy::unmarshal(src).map_err(|e| e.with(tpm2::errors::Position::handle(3)))?;
        Ok([auth_handle.into(), nv_index.into(), policy_session.into()])
    };
    let mut slice = &[
        0x40, 0x00, 0x00, 0x01, // H1: RH_OWNER (valid)
        0x01, 0x00, 0x00, 0x01, // H2: NV index (valid)
        0x02, 0x00, 0x00, 0x00, // H3: HMAC session (invalid for SH_POLICY)
    ][..];
    assert_eq!(
        policy_nv_handles(&mut slice),
        Err(UnmarshalError::Value.with(tpm2::errors::Position::handle(3)))
    );

    // PCRExtend: pcr_handle (H1: TPMI_DH_PCR 0..=23)
    let pcr_extend_handles = |src: &mut &[u8]| -> Result<[Handle; 1], tpm2::errors::TpmRc> {
        let pcr_handle = TpmiDhPcr::<true>::unmarshal(src)
            .map_err(|e| e.with(tpm2::errors::Position::handle(1)))?;
        Ok([pcr_handle.into()])
    };
    let mut slice = &24u32.to_be_bytes()[..];
    assert_eq!(
        pcr_extend_handles(&mut slice),
        Err(UnmarshalError::Value.with(tpm2::errors::Position::handle(1)))
    );

    // 2. Handle-typed command parameters validation & error position modifiers (.in_parameter(n))
    // Hash: parameter 3 (hierarchy: TPMI_RH_HIERARCHY)
    let bad_hash = Hash {
        data: Tpm2bMaxBuffer::default(),
        hash_alg: TpmiAlgHash::Sha256,
        hierarchy: Handle(0x8000_0000),
    };
    let mut buf = [0u8; Hash::MAX_SIZE];
    let len = bad_hash.marshal(&mut buf);
    let mut slice = &buf[..len];
    assert_eq!(
        Hash::unmarshal(&[], &mut slice),
        Err(UnmarshalError::Value.with(tpm2::errors::Position::parameter(3)))
    );

    // SequenceComplete: parameter 2 (hierarchy: TPMI_RH_HIERARCHY)
    let bad_seq_complete = SequenceComplete {
        sequence_handle: SequenceHandle(Handle(0x8000_0001)),
        buffer: Tpm2bMaxBuffer::default(),
        hierarchy: Handle(0x8000_0000),
    };
    let mut buf = [0u8; SequenceComplete::MAX_SIZE];
    let len = bad_seq_complete.marshal(&mut buf);
    let mut slice = &buf[..len];
    assert_eq!(
        SequenceComplete::unmarshal(&bad_seq_complete.handles(), &mut slice),
        Err(UnmarshalError::Value.with(tpm2::errors::Position::parameter(2)))
    );

    // EvictControl: parameter 1 (persistent_handle: TPMI_DH_PERSISTENT)
    let bad_evict = EvictControl {
        auth: Handle::RH_OWNER,
        object_handle: ObjectHandle {
            handle: Handle(0x8000_0001),
            digest: None,
        },
        persistent_handle: Handle(0x8000_0000), // Transient instead of Persistent
    };
    let mut buf = [0u8; EvictControl::MAX_SIZE];
    let len = bad_evict.marshal(&mut buf);
    let mut slice = &buf[..len];
    assert_eq!(
        EvictControl::unmarshal(&bad_evict.handles(), &mut slice),
        Err(UnmarshalError::Value.with(tpm2::errors::Position::parameter(1)))
    );

    // HierarchyControl: parameter 1 (enable: TPMI_RH_ENABLES)
    let bad_hc = HierarchyControl {
        auth_handle: Handle::RH_PLATFORM,
        enable: Handle(0x4000_0007), // RH_NULL not in TPMI_RH_ENABLES (non-nullable)
        state: true,
    };
    let mut buf = [0u8; HierarchyControl::MAX_SIZE];
    let len = bad_hc.marshal(&mut buf);
    let mut slice = &buf[..len];
    assert_eq!(
        HierarchyControl::unmarshal(&bad_hc.handles(), &mut slice),
        Err(UnmarshalError::Value.with(tpm2::errors::Position::parameter(1)))
    );

    // PCRSetAuthPolicy: parameter 3 (pcr_num: TPMI_DH_PCR)
    let bad_pcr_policy = PCRSetAuthPolicy {
        auth_handle: Handle::RH_PLATFORM,
        auth_policy: Tpm2bDigest::default(),
        hash_alg: Some(TpmiAlgHash::Sha256),
        pcr_num: Handle(24),
    };
    let mut buf = [0u8; PCRSetAuthPolicy::MAX_SIZE];
    let len = bad_pcr_policy.marshal(&mut buf);
    let mut slice = &buf[..len];
    assert_eq!(
        PCRSetAuthPolicy::unmarshal(&bad_pcr_policy.handles(), &mut slice),
        Err(UnmarshalError::Value.with(tpm2::errors::Position::parameter(3)))
    );

    // 3. Structure handle validation
    // TpmsAuthCommand with invalid session handle (0x80000000)
    let bad_auth = TpmsAuthCommand {
        session_handle: Handle(0x8000_0000),
        nonce: Tpm2bNonce::default(),
        session_attributes: TpmaSession(0),
        hmac: Tpm2bAuth::default(),
    };
    let mut buf = [0u8; TpmsAuthCommand::MAX_SIZE];
    let len = bad_auth.marshal(&mut buf);
    let mut slice = &buf[..len];
    assert_eq!(
        TpmsAuthCommand::unmarshal(&mut slice),
        Err(UnmarshalError::Value)
    );
}

#[test]
#[allow(deprecated)] // The TPM2_VerifySignature response is deprecated.
fn test_tpmt_tk_verified_all_variants_and_metadata() {
    use tpm2::commands::PolicyAuthorize;
    use tpm2::commands::responses::{
        VerifyDigestSignature as VerifyDigestSignatureRsp,
        VerifySequenceComplete as VerifySequenceCompleteRsp, VerifySignature as VerifySignatureRsp,
    };

    assert_eq!(
        TpmtTkVerified::MAX_SIZE,
        TpmSt::MAX_SIZE + Handle::MAX_SIZE + TpmiAlgHash::MAX_SIZE + Tpm2bDigest::MAX_SIZE
    );

    let hmac_bytes = [0xAAu8; 32];
    let hmac_digest = Tpm2bDigest::from_bytes(&hmac_bytes).unwrap();

    // 1. TPM_ST_VERIFIED (0x8022)
    let tk_v = TpmtTkVerified::new(Handle::RH_OWNER, hmac_digest);
    assert_eq!(tk_v.tag(), TpmSt::VERIFIED.id());
    assert_eq!(Ticket::tag(&tk_v), TpmSt::VERIFIED);
    assert_eq!(tk_v.hierarchy(), Handle::RH_OWNER);
    assert_eq!(tk_v.metadata(), TpmuTkVerifiedMeta::Verified);
    assert_eq!(tk_v.digest(), &hmac_digest);
    assert_eq!(tk_v.hmac(), &hmac_digest);

    let mut buf = [0u8; TpmtTkVerified::MAX_SIZE];
    let len = tk_v.marshal(&mut buf);
    assert_eq!(len, 2 + 4 + 2 + 32);
    assert_eq!(&buf[0..2], &0x8022u16.to_be_bytes());
    let mut src = &buf[..len];
    let unmarshaled_v = TpmtTkVerified::unmarshal(&mut src).unwrap();
    assert_eq!(unmarshaled_v, tk_v);
    assert!(src.is_empty());

    // 2. TPM_ST_MESSAGE_VERIFIED (0x8026)
    let tk_mv = TpmtTkVerified::new_message_verified(Handle::RH_ENDORSEMENT, hmac_digest);
    assert_eq!(tk_mv.tag(), TpmSt::MESSAGE_VERIFIED.id());
    assert_eq!(Ticket::tag(&tk_mv), TpmSt::MESSAGE_VERIFIED);
    assert_eq!(tk_mv.hierarchy(), Handle::RH_ENDORSEMENT);
    assert_eq!(tk_mv.metadata(), TpmuTkVerifiedMeta::MessageVerified);
    assert_eq!(tk_mv.digest(), &hmac_digest);
    assert_eq!(tk_mv.hmac(), &hmac_digest);

    let len = tk_mv.marshal(&mut buf);
    assert_eq!(len, 2 + 4 + 2 + 32);
    assert_eq!(&buf[0..2], &0x8026u16.to_be_bytes());
    let mut src = &buf[..len];
    let unmarshaled_mv = TpmtTkVerified::unmarshal(&mut src).unwrap();
    assert_eq!(unmarshaled_mv, tk_mv);
    assert!(src.is_empty());

    // VerifySequenceCompleteRsp round-trip with MessageVerified ticket
    let vsc_rsp = VerifySequenceCompleteRsp { validation: tk_mv };
    let mut rsp_buf = [0u8; VerifySequenceCompleteRsp::MAX_SIZE];
    let rsp_len = vsc_rsp.marshal(&mut rsp_buf);
    let mut rsp_src = &rsp_buf[..rsp_len];
    assert_eq!(
        VerifySequenceCompleteRsp::unmarshal((), &mut rsp_src).unwrap(),
        vsc_rsp
    );

    // 3. TPM_ST_DIGEST_VERIFIED (0x8027) with TPMI_ALG_HASH metadata
    let tk_dv =
        TpmtTkVerified::new_digest_verified(Handle::RH_PLATFORM, TpmiAlgHash::Sha256, hmac_digest);
    assert_eq!(tk_dv.tag(), TpmSt::DIGEST_VERIFIED.id());
    assert_eq!(Ticket::tag(&tk_dv), TpmSt::DIGEST_VERIFIED);
    assert_eq!(tk_dv.hierarchy(), Handle::RH_PLATFORM);
    assert_eq!(
        tk_dv.metadata(),
        TpmuTkVerifiedMeta::DigestVerified(TpmiAlgHash::Sha256)
    );
    assert_eq!(tk_dv.digest(), &hmac_digest);
    assert_eq!(tk_dv.hmac(), &hmac_digest);

    let len = tk_dv.marshal(&mut buf);
    assert_eq!(len, 2 + 4 + 2 + 2 + 32);
    assert_eq!(&buf[0..2], &0x8027u16.to_be_bytes());
    assert_eq!(&buf[2..6], &Handle::RH_PLATFORM.0.to_be_bytes());
    assert_eq!(&buf[6..8], &Alg::SHA256.id().to_be_bytes());
    assert_eq!(&buf[8..10], &32u16.to_be_bytes());
    assert_eq!(&buf[10..42], &hmac_bytes);

    let mut src = &buf[..len];
    let unmarshaled_dv = TpmtTkVerified::unmarshal(&mut src).unwrap();
    assert_eq!(unmarshaled_dv, tk_dv);
    assert!(src.is_empty());

    // VerifyDigestSignatureRsp round-trip with DigestVerified ticket
    let vds_rsp = VerifyDigestSignatureRsp { validation: tk_dv };
    let mut rsp_buf = [0u8; VerifyDigestSignatureRsp::MAX_SIZE];
    let rsp_len = vds_rsp.marshal(&mut rsp_buf);
    let mut rsp_src = &rsp_buf[..rsp_len];
    assert_eq!(
        VerifyDigestSignatureRsp::unmarshal((), &mut rsp_src).unwrap(),
        vds_rsp
    );

    // PolicyAuthorize round-trip with MessageVerified and DigestVerified tickets
    for check_ticket in [tk_v, tk_mv, tk_dv] {
        let pa = PolicyAuthorize {
            policy_session: Handle(0x0300_0000),
            approved_policy: hmac_digest,
            policy_ref: Tpm2bNonce::from_bytes(&[1, 2, 3, 4]).unwrap(),
            key_sign: Name::Digest(TpmtHa::Sha256(&[0x11; 32])),
            check_ticket,
        };
        let mut pa_buf = [0u8; PolicyAuthorize::MAX_SIZE];
        let pa_len = pa.marshal(&mut pa_buf);
        let mut pa_src = &pa_buf[..pa_len];
        assert_eq!(
            PolicyAuthorize::unmarshal(&pa.handles(), &mut pa_src).unwrap(),
            pa
        );
        assert!(pa_src.is_empty());
    }

    // 4. Error cases for DigestVerified metadata
    // Invalid hash alg (0x0010 = TPM_ALG_NULL) in TPM_ST_DIGEST_VERIFIED must return HASH
    let mut bad_meta_buf = [0u8; 10];
    bad_meta_buf[0..2].copy_from_slice(&0x8027u16.to_be_bytes());
    bad_meta_buf[2..6].copy_from_slice(&Handle::RH_OWNER.0.to_be_bytes());
    bad_meta_buf[6..8].copy_from_slice(&Alg::NULL.id().to_be_bytes());
    bad_meta_buf[8..10].copy_from_slice(&0u16.to_be_bytes());
    let mut src = &bad_meta_buf[..];
    assert_eq!(
        TpmtTkVerified::unmarshal(&mut src),
        Err(UnmarshalError::Hash)
    );

    // Truncated before metadata in TPM_ST_DIGEST_VERIFIED must return INSUFFICIENT
    let mut src = &bad_meta_buf[..6];
    assert_eq!(
        TpmtTkVerified::unmarshal(&mut src),
        Err(UnmarshalError::Insufficient)
    );

    // VerifySignatureRsp round-trip
    let vs_rsp = VerifySignatureRsp { validation: tk_v };
    let mut rsp_buf = [0u8; VerifySignatureRsp::MAX_SIZE];
    let rsp_len = vs_rsp.marshal(&mut rsp_buf);
    let mut rsp_src = &rsp_buf[..rsp_len];
    assert_eq!(
        VerifySignatureRsp::unmarshal((), &mut rsp_src).unwrap(),
        vs_rsp
    );
}

#[test]
fn test_bool_unmarshal() {
    // Invalid byte value (2) should return VALUE error and leave slice advanced by 1 byte (matching Marshal.c).
    let buf = [2u8, 0xAA, 0xBB];
    let mut src = &buf[..];
    assert_eq!(bool::unmarshal(&mut src), Err(UnmarshalError::Value));
    assert_eq!(src, &[0xAA, 0xBB]);

    // Invalid byte value (0xFF) should return VALUE error and consume the byte.
    let buf2 = [0xFFu8];
    let mut src2 = &buf2[..];
    assert_eq!(bool::unmarshal(&mut src2), Err(UnmarshalError::Value));
    assert!(src2.is_empty());

    // Empty slice should return INSUFFICIENT.
    let empty: [u8; 0] = [];
    let mut src3 = &empty[..];
    assert_eq!(
        bool::unmarshal(&mut src3),
        Err(UnmarshalError::Insufficient)
    );

    // Valid boolean unmarshal advances slice by 1 byte.
    let valid = [1u8, 0xCC];
    let mut src4 = &valid[..];
    assert_eq!(bool::unmarshal(&mut src4), Ok(true));
    assert_eq!(src4, &[0xCC]);
}

#[test]
fn test_specific_unmarshal_error_codes_and_positions() {
    use tpm2::{
        Kdf2, Tpm2bNvPublic, Tpm2bPublic,
        commands::{CreatePrimary, NVDefineSpace},
        errors::{Position, TpmRc},
    };

    // 1. Option<Kdf2> with invalid KDF alg (0x000B SHA256) -> UnmarshalError::Kdf
    let bad_kdf_buf = [0x00u8, 0x0B, 0x00, 0x0B];
    let mut src_scheme = &bad_kdf_buf[..];
    assert_eq!(
        <Option<Kdf2>>::unmarshal(&mut src_scheme),
        Err(UnmarshalError::Kdf),
        "Invalid KDF scheme selector must return UnmarshalError::Kdf"
    );

    // 2. Tpm2bPublic with size == 0 -> UnmarshalError::Size
    let zero_pub_buf = [0x00u8, 0x00];
    let mut src_pub = &zero_pub_buf[..];
    assert_eq!(
        Tpm2bPublic::unmarshal(&mut src_pub),
        Err(UnmarshalError::Size),
        "Tpm2bPublic with size == 0 must return UnmarshalError::Size"
    );

    // 3. Tpm2bNvPublic with size == 0 -> UnmarshalError::Size
    let zero_nv_buf = [0x00u8, 0x00];
    let mut src_nv = &zero_nv_buf[..];
    assert_eq!(
        Tpm2bNvPublic::unmarshal(&mut src_nv),
        Err(UnmarshalError::Size),
        "Tpm2bNvPublic with size == 0 must return UnmarshalError::Size"
    );

    // 4. Tpm2bNvPublic with reserved bits in TPMA_NV (bit 8 = 0x00000100) -> UnmarshalError::ReservedBits
    let default_hash_bytes = tpm2::Alg::from(tpm2::TpmiAlgHash::DEFAULT_HASH)
        .id()
        .to_be_bytes();
    let bad_nv_pub_buf = [
        0x00,
        0x0E, // size = 14
        0x01,
        0x00,
        0x00,
        0x01, // nvIndex
        default_hash_bytes[0],
        default_hash_bytes[1], // nameAlg = DEFAULT_HASH
        0x00,
        0x00,
        0x01,
        0x00, // attributes with reserved bit 8 set
        0x00,
        0x00, // authPolicy = empty
        0x00,
        0x00, // dataSize = 0
    ];
    let mut src_bad_nv = &bad_nv_pub_buf[..];
    assert_eq!(
        Tpm2bNvPublic::unmarshal(&mut src_bad_nv),
        Err(UnmarshalError::ReservedBits),
        "Tpm2bNvPublic with reserved TPMA_NV bits must return UnmarshalError::ReservedBits"
    );

    // 5. NVDefineSpace command unmarshalling attaches Parameter 2 position to publicInfo errors
    let mut nv_def_cmd_buf = [0u8; 18];
    nv_def_cmd_buf[0..2].copy_from_slice(&[0x00, 0x00]); // auth
    nv_def_cmd_buf[2..18].copy_from_slice(&bad_nv_pub_buf);
    let mut src_nv_cmd = &nv_def_cmd_buf[..];
    let err = NVDefineSpace::unmarshal(&[EntityHandle::OWNER], &mut src_nv_cmd).unwrap_err();
    assert_eq!(
        err,
        TpmRc::RESERVED_BITS.with(Position::parameter(2)),
        "NVDefineSpace unmarshal must attach Position::parameter(2) to publicInfo errors"
    );

    // 6. CreatePrimary command unmarshalling with size == 0 inPublic attaches Parameter 2 position to SIZE error
    let cp_cmd_buf = [0x00u8, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let mut src_cp_cmd = &cp_cmd_buf[..];
    let err_cp = CreatePrimary::unmarshal(&[EntityHandle::OWNER], &mut src_cp_cmd).unwrap_err();
    assert_eq!(
        err_cp,
        TpmRc::SIZE.with(Position::parameter(2)),
        "CreatePrimary unmarshal with size == 0 inPublic must return TPM_RC_SIZE + P2"
    );
}

#[test]
fn test_rsa_key_bits_and_sensitive_and_ecc_point_unmarshalling() {
    use tpm2::commands::{CreatePrimary, ECDHZGen, LoadExternal};
    use tpm2::errors::{Position, TpmRc};
    use tpm2::{
        Tpm2bEccPoint, Tpm2bSensitive, Tpm2bSensitiveCreate, TpmiRsaKeyBits, TpmsNvPublic,
        TpmsRsaParms,
    };

    // 1. TpmiRsaKeyBits::try_from rejects unsupported key bit lengths (e.g. 512) with UnmarshalError::Value
    assert_eq!(
        TpmiRsaKeyBits::try_from(512),
        Err(UnmarshalError::Value),
        "TpmiRsaKeyBits::try_from(512) must fail with UnmarshalError::Value"
    );
    #[cfg(feature = "rsa2048")]
    assert_eq!(TpmiRsaKeyBits::try_from(2048), Ok(TpmiRsaKeyBits::Rsa2048));

    // TpmsRsaParms::unmarshal with invalid scheme (0x0099) returns UnmarshalError::Value
    let bad_rsa_parms_buf = [0x00u8, 0x10, 0x00, 0x99, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00];
    let mut src_bad_parms = &bad_rsa_parms_buf[..];
    assert_eq!(
        TpmsRsaParms::unmarshal(&mut src_bad_parms),
        Err(UnmarshalError::Value),
        "TpmsRsaParms::unmarshal with invalid scheme must return UnmarshalError::Value"
    );

    // TpmsNvPublic::unmarshal with invalid nvIndex (0x00000001) and invalid nameAlg (0x0001) returns UnmarshalError::Value (field 1 precedence)
    let bad_nv_pub_order = [
        0x00u8, 0x00, 0x00, 0x01, // nvIndex = 0x00000001 (invalid NV index handle)
        0x00, 0x01, // nameAlg = 0x0001 (RSA, invalid hash)
        0x00, 0x02, 0x00, 0x02, // attributes
        0x00, 0x00, // authPolicy
        0x00, 0x04, // dataSize
    ];
    let mut src_nv_order = &bad_nv_pub_order[..];
    assert_eq!(
        TpmsNvPublic::unmarshal(&mut src_nv_order),
        Err(UnmarshalError::Value),
        "TpmsNvPublic::unmarshal with invalid nvIndex must return UnmarshalError::Value before checking nameAlg"
    );

    // 2. Tpm2bSensitiveCreate rejects size == 0 with UnmarshalError::Size
    let zero_sens = [0x00u8, 0x00];
    let mut src_zero_sens = &zero_sens[..];
    assert_eq!(
        Tpm2bSensitiveCreate::unmarshal(&mut src_zero_sens),
        Err(UnmarshalError::Size),
        "Tpm2bSensitiveCreate with size == 0 must return UnmarshalError::Size"
    );

    // CreatePrimary with size == 0 inSensitive (param 1) returns TPM_RC_SIZE + P1
    let cp_zero_sens = [0x00u8, 0x00, 0x00, 0x00];
    let mut src_cp_zero = &cp_zero_sens[..];
    let err_cp_p1 = CreatePrimary::unmarshal(&[EntityHandle::OWNER], &mut src_cp_zero).unwrap_err();
    assert_eq!(
        err_cp_p1,
        TpmRc::SIZE.with(Position::parameter(1)),
        "CreatePrimary with size == 0 inSensitive must return TPM_RC_SIZE + P1"
    );

    // 3. Tpm2bSensitive with non-zero size validates inner TpmtSensitive
    let bad_sens = [0x00u8, 0x02, 0x00, 0x99];
    let mut src_bad_sens = &bad_sens[..];
    assert_eq!(
        Tpm2bSensitive::unmarshal(&mut src_bad_sens),
        Err(UnmarshalError::Type),
        "Tpm2bSensitive with invalid sensitiveType must return UnmarshalError::Type"
    );

    // LoadExternal with bad inPrivate (param 1) returns TPM_RC_TYPE + P1 even when inPublic (param 2) is size 0
    let le_bad_priv = [0x00u8, 0x02, 0x00, 0x99, 0x00, 0x00, 0x40, 0x00, 0x00, 0x07];
    let mut src_le = &le_bad_priv[..];
    let err_le = LoadExternal::unmarshal(&[], &mut src_le).unwrap_err();
    assert_eq!(
        err_le,
        TpmRc::TYPE.with(Position::parameter(1)),
        "LoadExternal with invalid inPrivate sensitiveType must return TPM_RC_TYPE + P1"
    );

    // 4. Tpm2bEccPoint with non-zero size validates inner TpmsEccPoint
    let bad_pt = [0x00u8, 0x02, 0x00, 0x00];
    let mut src_bad_pt = &bad_pt[..];
    assert_eq!(
        Tpm2bEccPoint::unmarshal(&mut src_bad_pt),
        Err(UnmarshalError::Insufficient),
        "Tpm2bEccPoint with truncated inner TpmsEccPoint must return UnmarshalError::Insufficient"
    );
    let bad_pt_size = [0x00u8, 0x02, 0x00, 0x00, 0x00, 0x00];
    let mut src_bad_pt_size = &bad_pt_size[..];
    assert_eq!(
        Tpm2bEccPoint::unmarshal(&mut src_bad_pt_size),
        Err(UnmarshalError::Size),
        "Tpm2bEccPoint with mismatched inner TpmsEccPoint size must return UnmarshalError::Size"
    );

    // ECDHZGen rejects size == 0 inPoint with TPM_RC_SIZE + P1
    let zero_pt = [0x00u8, 0x00];
    let mut src_ecdh = &zero_pt[..];
    let ecdh_handles = [EntityHandle::from(ObjectHandle {
        handle: Handle(0x8000_0001),
        digest: None,
    })];
    let err_ecdh = ECDHZGen::unmarshal(&ecdh_handles, &mut src_ecdh).unwrap_err();
    assert_eq!(
        err_ecdh,
        TpmRc::SIZE.with(Position::parameter(1)),
        "ECDHZGen with size == 0 inPoint must return TPM_RC_SIZE + P1"
    );
}

#[test]
fn test_comprehensive_unmarshal_error_codes_and_handle_positions() {
    use tpm2::errors::{Position, TpmRc};
    use tpm2::{
        TpmEccCurve, TpmaAlgorithm, TpmaNv, TpmaObject, TpmaSession, TpmiAlgHash, TpmiAlgSymMode,
        TpmtKeyedHashScheme, TpmtSigScheme, TpmtSymDefObject,
    };

    /// The `TPM2_Duplicate` handle area: H1 `TPMI_DH_OBJECT`, H2 `TPMI_DH_OBJECT+`, each
    /// checked against its interface type and attributed to its handle position.
    fn unmarshal_duplicate_handles(src: &mut &[u8]) -> Result<[Handle; 2], TpmRc> {
        let object_handle =
            TpmiDhObject::<false>::unmarshal(src).map_err(|e| e.with(Position::handle(1)))?;
        let new_parent_handle =
            TpmiDhObject::<true>::unmarshal(src).map_err(|e| e.with(Position::handle(2)))?;
        Ok([object_handle.into(), new_parent_handle.into()])
    }

    // 1. Primitive integer buffer underflow -> INSUFFICIENT (0x09A)
    let mut empty = &[][..];
    assert_eq!(u8::unmarshal(&mut empty), Err(UnmarshalError::Insufficient));
    let mut one_byte = &[0x01u8][..];
    assert_eq!(
        u16::unmarshal(&mut one_byte),
        Err(UnmarshalError::Insufficient)
    );
    let mut three_bytes = &[0x01u8, 0x02, 0x03][..];
    assert_eq!(
        u32::unmarshal(&mut three_bytes),
        Err(UnmarshalError::Insufficient)
    );
    let mut seven_bytes = &[0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07][..];
    assert_eq!(
        u64::unmarshal(&mut seven_bytes),
        Err(UnmarshalError::Insufficient)
    );

    // 2. Reserved bits in attribute structures -> RESERVED_BITS (0x0A1)
    let mut alg_res = &0x0000_0010u32.to_be_bytes()[..];
    assert_eq!(
        TpmaAlgorithm::unmarshal(&mut alg_res),
        Err(UnmarshalError::ReservedBits)
    );
    let mut obj_res = &0x0000_0001u32.to_be_bytes()[..];
    assert_eq!(
        TpmaObject::unmarshal(&mut obj_res),
        Err(UnmarshalError::ReservedBits)
    );
    let mut obj_res_bit3 = &0x0000_0008u32.to_be_bytes()[..];
    assert_eq!(
        TpmaObject::unmarshal(&mut obj_res_bit3),
        Err(UnmarshalError::ReservedBits)
    );
    let mut sess_res = &[0x08u8][..];
    assert_eq!(
        TpmaSession::unmarshal(&mut sess_res),
        Err(UnmarshalError::ReservedBits)
    );
    let mut nv_res = &0x0000_0100u32.to_be_bytes()[..];
    assert_eq!(
        TpmaNv::unmarshal(&mut nv_res),
        Err(UnmarshalError::ReservedBits)
    );

    // 3. Curve, Hash, Mode, Scheme, Symmetric specific error codes
    let mut bad_curve = &0x9999u16.to_be_bytes()[..];
    assert_eq!(
        TpmEccCurve::unmarshal(&mut bad_curve),
        Err(UnmarshalError::Curve)
    );
    let mut bad_hash = &0x0001u16.to_be_bytes()[..]; // RSA is not a hash
    assert_eq!(
        TpmiAlgHash::unmarshal(&mut bad_hash),
        Err(UnmarshalError::Hash)
    );
    let mut bad_mode = &0x0001u16.to_be_bytes()[..];
    assert_eq!(
        <Option<TpmiAlgSymMode>>::unmarshal(&mut bad_mode),
        Err(UnmarshalError::Mode)
    );
    let mut bad_sig_scheme = &0x0001u16.to_be_bytes()[..];
    assert_eq!(
        <Option<TpmtSigScheme>>::unmarshal(&mut bad_sig_scheme),
        Err(UnmarshalError::Scheme)
    );
    let mut bad_kh_scheme = &0x0001u16.to_be_bytes()[..];
    assert_eq!(
        <Option<TpmtKeyedHashScheme>>::unmarshal(&mut bad_kh_scheme),
        Err(UnmarshalError::Value)
    );
    let mut bad_sym = &0x0001u16.to_be_bytes()[..];
    assert_eq!(
        TpmtSymDefObject::unmarshal(&mut bad_sym),
        Err(UnmarshalError::Symmetric)
    );

    // 4. Handle position modifiers (H1 / H2) on handle unmarshalling failure
    let mut h1_short = &[0x80u8, 0x00][..];
    let err_h1 = unmarshal_duplicate_handles(&mut h1_short).unwrap_err();
    assert_eq!(err_h1, TpmRc::INSUFFICIENT.with(Position::handle(1)));

    let mut h2_short = &[0x80u8, 0x00, 0x00, 0x01, 0x80, 0x00][..];
    let err_h2 = unmarshal_duplicate_handles(&mut h2_short).unwrap_err();
    assert_eq!(err_h2, TpmRc::INSUFFICIENT.with(Position::handle(2)));
}

#[test]
fn test_tpml_and_unmarshal_ref_on_failure() {
    use tpm2::{TpmlDigestValues, TpmlPcrSelection};

    let default_hash_bytes = tpm2::Alg::from(tpm2::TpmiAlgHash::DEFAULT_HASH)
        .id()
        .to_be_bytes();
    let tpml_pcr_buf = [
        0x00,
        0x00,
        0x00,
        0x01, // count = 1
        default_hash_bytes[0],
        default_hash_bytes[1],
        0x03,
        0xFF, // elem 0: truncated
    ];
    let mut src = &tpml_pcr_buf[..];
    assert_eq!(
        TpmlPcrSelection::unmarshal(&mut src),
        Err(UnmarshalError::Insufficient)
    );

    let tpml_ha_buf = [0x00, 0x00, 0x00, 0x01, 0x00, 0x01];
    let mut src_ha = &tpml_ha_buf[..];
    assert!(TpmlDigestValues::unmarshal(&mut src_ha).is_err());

    let elem =
        tpm2::TpmsPcrSelection::new(tpm2::TpmiAlgHash::DEFAULT_HASH, &[0xAA, 0xBB, 0xCC]).unwrap();
    let mut target_tpml = TpmlPcrSelection::from_slice(&[elem]).unwrap();
    let original_tpml = target_tpml;

    // 1. count > CAP
    let over_cap_buf = 100u32.to_be_bytes();
    assert_eq!(
        target_tpml.unmarshal_ref(&over_cap_buf),
        Err(UnmarshalError::Size)
    );
    assert_eq!(target_tpml.count(), 1);
    assert_eq!(target_tpml.as_slice(), &[elem]);
    assert_eq!(target_tpml, original_tpml);

    // 2. count < min_count
    let zero_count_buf = 0u32.to_be_bytes();
    assert_eq!(
        target_tpml.unmarshal_ref_with_min_count::<1>(&zero_count_buf),
        Err(UnmarshalError::Size)
    );
    assert_eq!(target_tpml.count(), 1);
    assert_eq!(target_tpml.as_slice(), &[elem]);
    assert_eq!(target_tpml, original_tpml);

    // 3. Truncated element buffer
    assert_eq!(
        target_tpml.unmarshal_ref(&tpml_pcr_buf),
        Err(UnmarshalError::Insufficient)
    );
    assert_eq!(target_tpml.count(), 1);
    assert_eq!(target_tpml.as_slice(), &[elem]);
    assert_eq!(target_tpml, original_tpml);

    let mut target_clock = tpm2::TpmsClockInfo {
        clock: 42,
        reset_count: 7,
        restart_count: 3,
        safe: true,
    };
    let original_clock = target_clock;
    let bad_clock_buf = [0u8; 10];
    assert_eq!(
        target_clock.unmarshal_ref(&bad_clock_buf),
        Err(UnmarshalError::Insufficient)
    );
    assert_eq!(
        target_clock, original_clock,
        "unmarshal_ref modified target struct on failure"
    );

    let mut clock_bad_safe = [0u8; 18];
    clock_bad_safe[16] = 2;
    clock_bad_safe[17] = 0xEE;
    let mut src_clock = &clock_bad_safe[..];
    assert_eq!(
        tpm2::TpmsClockInfo::unmarshal(&mut src_clock),
        Err(UnmarshalError::Value)
    );
    assert_eq!(
        src_clock,
        &[0xEE],
        "Composite unmarshal must leave slice advanced past failed field"
    );
}

#[test]
fn test_tpm2b_template_and_context_data_raw_unmarshalling() {
    use tpm2::{Tpm2bContextData, Tpm2bTemplate};

    let empty_2b = [0x00u8, 0x00];
    let mut src_tmpl = &empty_2b[..];
    let tmpl = Tpm2bTemplate::unmarshal(&mut src_tmpl).expect("TPM2B_TEMPLATE size 0 valid");
    assert_eq!(tmpl.get_size(), 0);

    let arbitrary_tmpl = [0x00u8, 0x03, 0xDE, 0xAD, 0xBE];
    let mut src_tmpl2 = &arbitrary_tmpl[..];
    let tmpl2 = Tpm2bTemplate::unmarshal(&mut src_tmpl2).expect("TPM2B_TEMPLATE raw bytes valid");
    assert_eq!(tmpl2.get_buffer(), &[0xDE, 0xAD, 0xBE]);

    let mut src_ctx = &empty_2b[..];
    let ctx = Tpm2bContextData::unmarshal(&mut src_ctx).expect("TPM2B_CONTEXT_DATA size 0 valid");
    assert_eq!(ctx.get_size(), 0);

    let arbitrary_ctx = [0x00u8, 0x04, 0x01, 0x02, 0x03, 0x04];
    let mut src_ctx2 = &arbitrary_ctx[..];
    let ctx2 =
        Tpm2bContextData::unmarshal(&mut src_ctx2).expect("TPM2B_CONTEXT_DATA opaque bytes valid");
    assert_eq!(ctx2.get_buffer(), &[0x01, 0x02, 0x03, 0x04]);
}

#[test]
fn test_tpms_capability_data_act_marshalling() {
    let act_data = TpmsActData {
        handle: Handle::RH_ACT_0,
        timeout: 30,
        attributes: TpmaAct::SIGNALED,
    };
    let cap_data = TpmsCapabilityData::ActData(TpmlActData::new(&[act_data]).unwrap());

    let mut buf = [0u8; TpmsCapabilityData::MAX_SIZE];
    let len = cap_data.marshal(&mut buf);
    let mut reader = &buf[..len];
    let unmarshaled = TpmsCapabilityData::unmarshal(&mut reader).unwrap();
    assert_eq!(unmarshaled, cap_data);
    assert!(reader.is_empty());
}

#[test]
fn test_tpmt_nv_public_2_marshalling() {
    let public = TpmsNvPublic {
        nv_index: Handle(0x01000001),
        name_alg: TpmiAlgHash::Sha256,
        attributes: TpmaNv::from(TpmNt::Ordinary) | TpmaNv::AUTHWRITE | TpmaNv::AUTHREAD,
        auth_policy: Tpm2bDigest::default(),
        data_size: 32,
    };
    let nv_public = TpmtNvPublic2::new(TpmuNvPublic2::NvIndex(public));
    assert_eq!(nv_public.handle_type(), TpmHt::NVIndex);

    let mut buf = [0u8; TpmtNvPublic2::MAX_SIZE];
    let len = nv_public.marshal(&mut buf);
    let mut reader = &buf[..len];
    let unmarshaled = TpmtNvPublic2::unmarshal(&mut reader).unwrap();
    assert_eq!(unmarshaled, nv_public);
    assert!(reader.is_empty());

    // Test a handle type that does not match the nvIndex handle fails.
    let mismatched = TpmtNvPublic2::new(TpmuNvPublic2::PermanentNv(public));
    let len = mismatched.marshal(&mut buf);
    let mut reader = &buf[..len];
    let err = TpmtNvPublic2::unmarshal(&mut reader).unwrap_err();
    assert_eq!(err, UnmarshalError::Value);

    // Test TpmsNvPublicExpAttr::unmarshal and TpmtNvPublic2::ExternalNv validate
    // TPMI_RH_NV_EXP_INDEX before nameAlg/attributes.
    let mut bad_exp = [0u8; 1 + 4 + 2 + 8 + 2 + 2];
    bad_exp[0] = TpmHt::ExternalNV as u8;
    bad_exp[1..5].copy_from_slice(&0x0100_0001u32.to_be_bytes());
    bad_exp[5..7].copy_from_slice(&0xFFFFu16.to_be_bytes()); // invalid nameAlg
    assert_eq!(
        TpmsNvPublicExpAttr::unmarshal(&mut &bad_exp[1..]).unwrap_err(),
        UnmarshalError::Value
    );
    assert_eq!(
        TpmtNvPublic2::unmarshal(&mut &bad_exp[..]).unwrap_err(),
        UnmarshalError::Value
    );
}

#[test]
fn test_unmarshal_tpma_reserved_bits() {
    // Reserved bits of TPM 2.0 Part 2: Structures (v185), Table 37 (TPMA_OBJECT),
    // Table 249 (TPMA_NV) and Table 250 (TPMA_NV_EXP).
    const TPMA_OBJECT_RESERVED: u32 = 0xFFF0_F009;
    const TPMA_NV_RESERVED: u32 = 0x01F0_0300;
    const TPMA_NV_EXP_RESERVED: u64 = 0xFFFF_FFF8_01F0_0300;

    // Each single bit unmarshals only if it is not reserved.
    for bit in 0..u32::BITS {
        let value = 1u32 << bit;
        assert_eq!(
            TpmaObject::unmarshal(&mut &value.to_be_bytes()[..]).is_ok(),
            value & TPMA_OBJECT_RESERVED == 0,
            "TPMA_OBJECT bit {bit}"
        );
        assert_eq!(
            TpmaNv::unmarshal(&mut &value.to_be_bytes()[..]).is_ok(),
            value & TPMA_NV_RESERVED == 0,
            "TPMA_NV bit {bit}"
        );
    }
    for bit in 0..u64::BITS {
        let value = 1u64 << bit;
        assert_eq!(
            TpmaNvExp::unmarshal(&mut &value.to_be_bytes()[..]).is_ok(),
            value & TPMA_NV_EXP_RESERVED == 0,
            "TPMA_NV_EXP bit {bit}"
        );
    }

    // All defined bits together still unmarshal.
    assert_eq!(
        TpmaObject::unmarshal(&mut &(!TPMA_OBJECT_RESERVED).to_be_bytes()[..]),
        Ok(TpmaObject(!TPMA_OBJECT_RESERVED))
    );
    assert_eq!(
        TpmaNv::unmarshal(&mut &(!TPMA_NV_RESERVED).to_be_bytes()[..]),
        Ok(TpmaNv(!TPMA_NV_RESERVED))
    );
    assert_eq!(
        TpmaNvExp::unmarshal(&mut &(!TPMA_NV_EXP_RESERVED).to_be_bytes()[..]),
        Ok(TpmaNvExp(!TPMA_NV_EXP_RESERVED))
    );

    // A reserved bit next to defined bits is rejected.
    let object = 0x0006_0072u32;
    assert!(TpmaObject::unmarshal(&mut &object.to_be_bytes()[..]).is_ok());
    for reserved in [1u32 << 0, 1 << 3] {
        let value = object | reserved;
        assert_eq!(
            TpmaObject::unmarshal(&mut &value.to_be_bytes()[..]),
            Err(tpm2::errors::UnmarshalError::ReservedBits)
        );
    }
    assert_eq!(
        TpmaNv::unmarshal(&mut &0x0004_0104u32.to_be_bytes()[..]),
        Err(tpm2::errors::UnmarshalError::ReservedBits)
    );
    assert_eq!(
        TpmaNvExp::unmarshal(&mut &0x0000_0008_0004_0004u64.to_be_bytes()[..]),
        Err(tpm2::errors::UnmarshalError::ReservedBits)
    );
}

// Hierarchies that are and are not values of `TPMI_RH_HIERARCHY+`, defined in TPM 2.0 Part 2:
// Structures (v185), Section 9.13 (Table 59).
const HIERARCHIES: [Handle; 14] = [
    Handle::RH_OWNER,
    Handle::RH_ENDORSEMENT,
    Handle::RH_PLATFORM,
    Handle::RH_NULL,
    Handle::RH_FW_OWNER,
    Handle::RH_FW_ENDORSEMENT,
    Handle::RH_FW_PLATFORM,
    Handle::RH_FW_NULL,
    Handle::RH_SVN_OWNER_BASE,
    Handle(0x4001_FFFF),
    Handle::RH_SVN_ENDORSEMENT_BASE,
    Handle::RH_SVN_PLATFORM_BASE,
    Handle::RH_SVN_NULL_BASE,
    Handle(0x4004_FFFF),
];
const NOT_HIERARCHIES: [Handle; 8] = [
    Handle(0),
    Handle(0x4000_0002),
    Handle::RS_PW,
    Handle::RH_LOCKOUT,
    Handle::RH_PLATFORM_NV,
    Handle(0x4000_FFFF),
    Handle(0x4005_0000),
    Handle(0x8000_0000),
];

fn tpms_context_unmarshals(saved_handle: Handle, hierarchy: Handle) -> bool {
    let context = TpmsContext {
        sequence: 1,
        saved_handle,
        hierarchy,
        context_blob: Tpm2bContextData::new(&[1, 2, 3, 4]).unwrap(),
    };
    let mut buffer = [0u8; TpmsContext::MAX_SIZE];
    let len = context.marshal(&mut buffer);
    match TpmsContext::unmarshal(&mut &buffer[..len]) {
        Ok(unmarshaled) => {
            assert_eq!(unmarshaled, context);
            true
        }
        Err(_) => false,
    }
}

#[test]
fn test_unmarshal_tpms_context_handles() {
    // `savedHandle` is a `TPMI_DH_SAVED`, defined in Section 9.12 (Table 58).
    for saved_handle in [
        Handle::HMAC_SESSION_FIRST.0,
        0x0200_0001,
        Handle::HMAC_SESSION_LAST.0,
        Handle::POLICY_SESSION_FIRST.0,
        Handle::POLICY_SESSION_LAST.0,
        0x8000_0000,
        0x8000_0001,
        0x8000_0002,
    ] {
        assert!(
            tpms_context_unmarshals(Handle(saved_handle), Handle::RH_OWNER),
            "savedHandle {saved_handle:#010x}"
        );
    }
    for saved_handle in [
        0x0000_0000,
        0x0100_0000,
        0x0400_0000,
        0x4000_0001,
        0x7FFF_FFFF,
        0x8000_0003,
        0x80FF_FFFF,
        0x8100_0001,
    ] {
        assert!(
            !tpms_context_unmarshals(Handle(saved_handle), Handle::RH_OWNER),
            "savedHandle {saved_handle:#010x}"
        );
    }

    for hierarchy in HIERARCHIES {
        assert!(
            tpms_context_unmarshals(Handle(0x8000_0000), hierarchy),
            "hierarchy {hierarchy:?}"
        );
    }
    for hierarchy in NOT_HIERARCHIES {
        assert!(
            !tpms_context_unmarshals(Handle(0x8000_0000), hierarchy),
            "hierarchy {hierarchy:?}"
        );
    }
}

#[test]
fn test_unmarshal_ticket_hierarchy() {
    // A ticket is a tag, a hierarchy and a digest (Section 10.6, Tables 110, 113, 114 and 115).
    // The digest of `TPM_ST_DIGEST_VERIFIED` follows a hash algorithm.
    fn ticket_bytes(tag: TpmSt, hierarchy: Handle) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut tag_buffer = [0u8; TpmSt::MAX_SIZE];
        let len = tag.marshal(&mut tag_buffer);
        bytes.extend_from_slice(&tag_buffer[..len]);
        bytes.extend_from_slice(&hierarchy.0.to_be_bytes());
        if tag == TpmSt::DIGEST_VERIFIED {
            let mut alg_buffer = [0u8; Alg::MAX_SIZE];
            let len = Alg::SHA256.marshal(&mut alg_buffer);
            bytes.extend_from_slice(&alg_buffer[..len]);
        }
        bytes.extend_from_slice(&[0, 4, 1, 2, 3, 4]);
        bytes
    }
    fn ticket_unmarshals(tag: TpmSt, hierarchy: Handle) -> bool {
        let bytes = ticket_bytes(tag, hierarchy);
        let mut src = &bytes[..];
        let unmarshaled = match tag {
            TpmSt::CREATION => TpmtTkCreation::unmarshal(&mut src).is_ok(),
            TpmSt::VERIFIED | TpmSt::MESSAGE_VERIFIED | TpmSt::DIGEST_VERIFIED => {
                TpmtTkVerified::unmarshal(&mut src).is_ok()
            }
            TpmSt::AUTH_SIGNED | TpmSt::AUTH_SECRET => TpmtTkAuth::unmarshal(&mut src).is_ok(),
            _ => TpmtTkHashcheck::unmarshal(&mut src).is_ok(),
        };
        assert!(!unmarshaled || src.is_empty());
        unmarshaled
    }

    for (name, tag) in [
        ("CREATION", TpmSt::CREATION),
        ("VERIFIED", TpmSt::VERIFIED),
        ("MESSAGE_VERIFIED", TpmSt::MESSAGE_VERIFIED),
        ("DIGEST_VERIFIED", TpmSt::DIGEST_VERIFIED),
        ("AUTH_SIGNED", TpmSt::AUTH_SIGNED),
        ("AUTH_SECRET", TpmSt::AUTH_SECRET),
        ("HASHCHECK", TpmSt::HASHCHECK),
    ] {
        for hierarchy in HIERARCHIES {
            assert!(ticket_unmarshals(tag, hierarchy), "{name} {hierarchy:?}");
        }
        for hierarchy in NOT_HIERARCHIES {
            assert!(!ticket_unmarshals(tag, hierarchy), "{name} {hierarchy:?}");
        }
    }
}
