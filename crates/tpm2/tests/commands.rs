#![cfg(feature = "sha256")]

use tpm2::commands::{
    ContextSave, Create, CreatePrimary, EvictControl, FlushContext, Hash, HierarchyControl, Import,
    Load, LoadExternal, NVRead, PCRSetAuthPolicy, PolicyOR, SequenceComplete, responses,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Alg, Command, EntityHandle, Handle, Marshal, Name, NvHandle, ObjectHandle, PublicParmsAndId,
    Response, SequenceHandle, Tpm2b, Tpm2bData, Tpm2bDigest, Tpm2bEncryptedSecret, Tpm2bPrivate,
    Tpm2bPublic, TpmaObject, TpmiAlgHash, TpmlDigest, TpmlPcrSelection, TpmsPcrSelect,
    TpmsSensitiveCreate, TpmtHa, TpmtPublic, Unmarshal, UnmarshalCommand, UnmarshalResponse,
};

const DIGEST: [u8; 32] = [7; 32];
const NV: NvHandle<'static> = NvHandle {
    handle: Handle(0x0150_0001),
    digest: TpmtHa::Sha256(&DIGEST),
};

#[test]
fn command_and_response_handles() {
    let cmd = NVRead {
        auth_handle: EntityHandle::OWNER,
        nv_index: NV,
        size: 8,
        offset: 2,
    };
    let handles = cmd.handles();
    assert_eq!(
        handles.map(EntityHandle::handle),
        [Handle::RH_OWNER, NV.handle]
    );
    assert_eq!(
        handles.map(EntityHandle::name),
        [Name::Handle(Handle::RH_OWNER), NV.name()]
    );

    let mut buf = [0u8; NVRead::MAX_SIZE];
    let n = cmd.marshal(&mut buf);
    let params = &buf[..n];
    let mut rest = params;
    assert_eq!(NVRead::unmarshal(&handles, &mut rest), Ok(cmd));
    assert!(rest.is_empty());

    // Wrong Name form is rejected with the handle's 1-based position.
    let wrong_form = [EntityHandle::OWNER, EntityHandle::OWNER];
    assert_eq!(
        NVRead::unmarshal(&wrong_form, &mut &params[..]),
        Err(TpmRc::HANDLE.with(Position::handle(2)))
    );

    // Parameter errors report 1-based parameter position; trailing bytes are left in `src`.
    assert_eq!(
        NVRead::unmarshal(&handles, &mut &params[..1]),
        Err(TpmRc::INSUFFICIENT.with(Position::parameter(1)))
    );
    assert_eq!(
        NVRead::unmarshal(&handles, &mut &params[..3]),
        Err(TpmRc::INSUFFICIENT.with(Position::parameter(2)))
    );
    let mut with_trailing = params.to_vec();
    with_trailing.push(0xAA);
    let mut rest = with_trailing.as_slice();
    assert_eq!(NVRead::unmarshal(&handles, &mut rest), Ok(cmd));
    assert_eq!(rest, &[0xAA]);

    let seq = Handle(0x8000_0005);
    let rsp = responses::HMACStart::unmarshal(seq, &mut &[][..]).unwrap();
    assert_eq!(rsp.sequence_handle, SequenceHandle(seq));
    assert_eq!(rsp.handle(), seq);
}

#[test]
fn context_save_accepts_all_saved_entity_kinds() {
    let session = Handle(0x0200_0000);
    let obj = Handle(0x8000_0001);
    let seq = Handle(0x8000_0005);

    for entity in [
        EntityHandle::Handle(session),
        EntityHandle::Digest(obj, TpmtHa::Sha256(&DIGEST)),
        EntityHandle::Empty(seq),
    ] {
        let cs = ContextSave::unmarshal(&[entity], &mut &[][..]).unwrap();
        assert_eq!(cs.save_handle, entity.handle());
        assert_eq!(cs.handles(), [EntityHandle::Handle(entity.handle())]);
    }
    let mut rest: &[u8] = &[0];
    assert!(ContextSave::unmarshal(&[EntityHandle::Handle(session)], &mut rest).is_ok());
    assert_eq!(rest, &[0]);
}

#[test]
fn policy_or_requires_at_least_two_digests() {
    let session = EntityHandle::Handle(Handle(0x0300_0000));
    let one = TpmlDigest::new(&[Tpm2bDigest::new(&[1; 32]).unwrap()]).unwrap();
    let mut buf = [0u8; TpmlDigest::MAX_SIZE];
    let n = one.marshal(&mut buf);
    assert_eq!(
        PolicyOR::unmarshal(&[session], &mut &buf[..n]),
        Err(TpmRc::SIZE.with(Position::parameter(1)))
    );
    // `count < 2` is rejected with `TPM_RC_SIZE + P1` before unmarshaling
    // array elements, even when element bytes are missing/truncated.
    assert_eq!(
        PolicyOR::unmarshal(&[session], &mut &[0, 0, 0, 1][..]),
        Err(TpmRc::SIZE.with(Position::parameter(1)))
    );
    assert_eq!(
        PolicyOR::unmarshal(&[session], &mut &[0, 0, 0, 1, 0, 32][..]),
        Err(TpmRc::SIZE.with(Position::parameter(1)))
    );
    // Handle error takes precedence over parameter validation.
    assert_eq!(
        PolicyOR::unmarshal(&[EntityHandle::from(NV)], &mut &buf[..n]),
        Err(TpmRc::HANDLE.with(Position::handle(1)))
    );
}

#[test]
fn flush_context_validates_context_handle() {
    assert_eq!(<FlushContext as Command>::NUM_HANDLES, 0);
    assert_eq!(
        FlushContext::unmarshal(&[], &mut &[0x80u8, 0x00][..]),
        Err(TpmRc::INSUFFICIENT.with(Position::parameter(1)))
    );
    for invalid in [
        0x8100_0001u32,
        Handle::RH_OWNER.0,
        Handle::RH_NULL.0,
        Handle::RS_PW.0,
        0x0100_0001,
        0x0000_0000,
    ] {
        let bytes = invalid.to_be_bytes();
        assert_eq!(
            FlushContext::unmarshal(&[], &mut &bytes[..]),
            Err(TpmRc::VALUE.with(Position::parameter(1))),
            "FlushContext should reject 0x{invalid:08X}"
        );
    }
    for valid in [0x8000_0001u32, 0x0200_0005, 0x0300_0006] {
        let cmd = FlushContext {
            flush_handle: Handle(valid),
        };
        let mut buf = [0u8; FlushContext::MAX_SIZE];
        let n = cmd.marshal(&mut buf);
        let mut rest = &buf[..n];
        assert_eq!(FlushContext::unmarshal(&[], &mut rest), Ok(cmd));
        assert!(rest.is_empty());
    }
}

#[test]
fn evict_control_validates_persistent_handle() {
    let handles = [
        EntityHandle::OWNER,
        EntityHandle::from(ObjectHandle {
            handle: Handle(0x8000_0001),
            digest: None,
        }),
    ];
    for invalid in [0x8000_0001u32, Handle::RH_OWNER.0, 0x0100_0001] {
        let bytes = invalid.to_be_bytes();
        assert_eq!(
            EvictControl::unmarshal(&handles, &mut &bytes[..]),
            Err(TpmRc::VALUE.with(Position::parameter(1)))
        );
    }
    let bytes = 0x8100_0001u32.to_be_bytes();
    let mut rest = &bytes[..];
    let cmd = EvictControl::unmarshal(&handles, &mut rest).unwrap();
    assert_eq!(cmd.persistent_handle, Handle(0x8100_0001));
    assert!(rest.is_empty());
}

#[test]
fn hierarchy_control_validates_enable_handle() {
    for invalid in [Handle::RH_NULL, Handle::RH_LOCKOUT, Handle(0x8000_0001)] {
        let mut buf = [0u8; 5];
        buf[0..4].copy_from_slice(&invalid.0.to_be_bytes());
        buf[4] = 1;
        assert_eq!(
            HierarchyControl::unmarshal(&[EntityHandle::PLATFORM], &mut &buf[..]),
            Err(TpmRc::VALUE.with(Position::parameter(1)))
        );
    }
    for valid in [
        Handle::RH_OWNER,
        Handle::RH_PLATFORM,
        Handle::RH_ENDORSEMENT,
        Handle::RH_PLATFORM_NV,
    ] {
        let mut buf = [0u8; 5];
        buf[0..4].copy_from_slice(&valid.0.to_be_bytes());
        buf[4] = 1;
        let mut rest = &buf[..];
        let cmd = HierarchyControl::unmarshal(&[EntityHandle::PLATFORM], &mut rest).unwrap();
        assert_eq!(cmd.enable, valid);
        assert!(cmd.state);
        assert!(rest.is_empty());
    }
}

#[test]
fn pcr_set_auth_policy_validates_pcr_num() {
    let mut buf = [0u8; 8];
    buf[0..2].copy_from_slice(&0u16.to_be_bytes()); // empty auth_policy
    buf[2..4].copy_from_slice(&Alg::NULL.id().to_be_bytes()); // hash_alg = NULL

    for invalid in [Handle::RH_NULL.0, TpmsPcrSelect::MAX_PCRS as u32] {
        buf[4..8].copy_from_slice(&invalid.to_be_bytes());
        assert_eq!(
            PCRSetAuthPolicy::unmarshal(&[EntityHandle::PLATFORM], &mut &buf[..]),
            Err(TpmRc::VALUE.with(Position::parameter(3)))
        );
    }
    for valid in [0u32, (TpmsPcrSelect::MAX_PCRS - 1) as u32] {
        buf[4..8].copy_from_slice(&valid.to_be_bytes());
        let mut rest = &buf[..];
        let cmd = PCRSetAuthPolicy::unmarshal(&[EntityHandle::PLATFORM], &mut rest).unwrap();
        assert_eq!(cmd.pcr_num, Handle(valid));
        assert!(rest.is_empty());
    }
}

#[test]
fn hierarchy_parameters_validated_on_unmarshal() {
    // Hash: param 3 = hierarchy
    let mut hash_buf = [0u8; 8];
    hash_buf[0..2].copy_from_slice(&0u16.to_be_bytes()); // empty data
    hash_buf[2..4].copy_from_slice(&Alg::SHA256.id().to_be_bytes());
    hash_buf[4..8].copy_from_slice(&0x8000_0001u32.to_be_bytes());
    assert_eq!(
        Hash::unmarshal(&[], &mut &hash_buf[..]),
        Err(TpmRc::VALUE.with(Position::parameter(3)))
    );
    hash_buf[4..8].copy_from_slice(&Handle::RH_NULL.0.to_be_bytes());
    assert_eq!(
        Hash::unmarshal(&[], &mut &hash_buf[..]).unwrap().hierarchy,
        Handle::RH_NULL
    );

    // SequenceComplete: param 2 = hierarchy
    let seq_handles = [EntityHandle::from(SequenceHandle(Handle(0x8000_0001)))];
    let mut seq_buf = [0u8; 6];
    seq_buf[0..2].copy_from_slice(&0u16.to_be_bytes()); // empty buffer
    seq_buf[2..6].copy_from_slice(&0x0100_0001u32.to_be_bytes());
    assert_eq!(
        SequenceComplete::unmarshal(&seq_handles, &mut &seq_buf[..]),
        Err(TpmRc::VALUE.with(Position::parameter(2)))
    );
    seq_buf[2..6].copy_from_slice(&Handle::RH_OWNER.0.to_be_bytes());
    assert_eq!(
        SequenceComplete::unmarshal(&seq_handles, &mut &seq_buf[..])
            .unwrap()
            .hierarchy,
        Handle::RH_OWNER
    );

    // LoadExternal: param 2 = in_public (size 0 fails before hierarchy), param 3 = hierarchy
    let mut le_zero_pub = [0u8; 8];
    le_zero_pub[4..8].copy_from_slice(&0x8000_0001u32.to_be_bytes());
    assert_eq!(
        LoadExternal::unmarshal(&[], &mut &le_zero_pub[..]),
        Err(TpmRc::SIZE.with(Position::parameter(2)))
    );
    assert_eq!(
        LoadExternal::unmarshal(&[], &mut &le_zero_pub[..4]),
        Err(TpmRc::SIZE.with(Position::parameter(2)))
    );
}

#[test]
fn nullable_public_name_alg_unmarshalling() {
    let null_pub = Tpm2b(TpmtPublic {
        name_alg: None,
        object_attributes: TpmaObject::default(),
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::KeyedHash(None, Tpm2bDigest::default()),
    });
    let mut pub_buf = [0u8; Tpm2bPublic::MAX_SIZE];
    let pub_len = null_pub.marshal(&mut pub_buf);

    // Tpm2bPublic::unmarshal accepts TPM_ALG_NULL name_alg (validated per-command).
    assert_eq!(
        Tpm2bPublic::unmarshal(&mut &pub_buf[..pub_len]),
        Ok(null_pub)
    );

    // Create rejects TPM_ALG_NULL name_alg at parameter 2.
    let parent = ObjectHandle {
        handle: Handle(0x8000_0001),
        digest: Some(TpmtHa::Sha256(&DIGEST)),
    };
    let create = Create {
        parent_handle: parent,
        in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
        in_public: null_pub,
        outside_info: Tpm2bData::default(),
        creation_pcr: TpmlPcrSelection::default(),
    };
    let mut create_buf = [0u8; Create::MAX_SIZE];
    let create_len = create.marshal(&mut create_buf);
    assert_eq!(
        Create::unmarshal(&create.handles(), &mut &create_buf[..create_len]),
        Err(TpmRc::HASH.with(Position::parameter(2)))
    );

    // CreatePrimary rejects TPM_ALG_NULL name_alg at parameter 2.
    let create_primary = CreatePrimary {
        primary_handle: Handle::RH_OWNER,
        in_sensitive: Tpm2b(TpmsSensitiveCreate::default()),
        in_public: null_pub,
        outside_info: Tpm2bData::default(),
        creation_pcr: TpmlPcrSelection::default(),
    };
    let mut cp_buf = [0u8; CreatePrimary::MAX_SIZE];
    let cp_len = create_primary.marshal(&mut cp_buf);
    assert_eq!(
        CreatePrimary::unmarshal(&create_primary.handles(), &mut &cp_buf[..cp_len]),
        Err(TpmRc::HASH.with(Position::parameter(2)))
    );

    // Load rejects TPM_ALG_NULL name_alg at parameter 2.
    let load = Load {
        parent_handle: parent,
        in_private: Tpm2bPrivate::default(),
        in_public: null_pub,
    };
    let mut load_buf = [0u8; Load::MAX_SIZE];
    let load_len = load.marshal(&mut load_buf);
    assert_eq!(
        Load::unmarshal(&load.handles(), &mut &load_buf[..load_len]),
        Err(TpmRc::HASH.with(Position::parameter(2)))
    );

    // Import rejects TPM_ALG_NULL name_alg at parameter 2.
    let import = Import {
        parent_handle: parent,
        encryption_key: Tpm2bData::default(),
        object_public: null_pub,
        duplicate: Tpm2bPrivate::default(),
        in_sym_seed: Tpm2bEncryptedSecret::default(),
        symmetric_alg: None,
    };
    let mut import_buf = [0u8; Import::MAX_SIZE];
    let import_len = import.marshal(&mut import_buf);
    assert_eq!(
        Import::unmarshal(&import.handles(), &mut &import_buf[..import_len]),
        Err(TpmRc::HASH.with(Position::parameter(2)))
    );

    // LoadExternal accepts TPM_ALG_NULL name_alg, and validates hierarchy at parameter 3.
    let le = LoadExternal {
        in_private: None,
        in_public: null_pub,
        hierarchy: Handle::RH_NULL,
    };
    let mut le_buf = [0u8; LoadExternal::MAX_SIZE];
    let le_len = le.marshal(&mut le_buf);
    let mut rest = &le_buf[..le_len];
    assert_eq!(LoadExternal::unmarshal(&[], &mut rest), Ok(le));
    assert!(rest.is_empty());

    let le_bad_hierarchy = LoadExternal {
        hierarchy: Handle(0x8000_0001),
        ..le
    };
    let le_bad_len = le_bad_hierarchy.marshal(&mut le_buf);
    assert_eq!(
        LoadExternal::unmarshal(&[], &mut &le_buf[..le_bad_len]),
        Err(TpmRc::VALUE.with(Position::parameter(3)))
    );

    // ReadPublicRsp accepts TPM_ALG_NULL name_alg.
    let rsp = responses::ReadPublic {
        out_public: null_pub,
        name: Name::Empty,
        qualified_name: Name::Empty,
    };
    let mut rsp_buf = [0u8; responses::ReadPublic::MAX_SIZE];
    let rsp_len = rsp.marshal(&mut rsp_buf);
    let mut rest = &rsp_buf[..rsp_len];
    assert_eq!(responses::ReadPublic::unmarshal((), &mut rest), Ok(rsp));
    assert!(rest.is_empty());

    // Sanity check: non-null name_alg still unmarshals via default Tpm2bPublic::unmarshal.
    let sha256_pub = Tpm2b(TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        ..null_pub.0
    });
    let sha256_len = sha256_pub.marshal(&mut pub_buf);
    assert_eq!(
        Tpm2bPublic::unmarshal(&mut &pub_buf[..sha256_len]),
        Ok(sha256_pub)
    );
}

#[test]
fn unmarshal_handles_validates_ranges() {
    use tpm2::commands::{
        ActivateCredential, Certify, CreatePrimary, GetRandom, GetSessionAuditDigest,
        HierarchyChangeAuth, HierarchyControl, NVDefineSpace, NVReadPublic2, NVUndefineSpace,
        NVUndefineSpaceSpecial, PCRExtend, PolicyRestart, PolicySecret, SetPrimaryPolicy,
        StartAuthSession,
    };

    // Zero-handle command consumes nothing.
    let mut empty: &[u8] = &[0xAA];
    assert_eq!(GetRandom::unmarshal_handles(&mut empty), Ok([]));
    assert_eq!(empty, &[0xAA]);

    // Object handles accept transient/persistent, reject others with position.
    let mut raw = [0u8; 8];
    raw[..4].copy_from_slice(&0x8000_0001u32.to_be_bytes());
    raw[4..].copy_from_slice(&0x8100_0002u32.to_be_bytes());
    let mut cursor = &raw[..];
    assert_eq!(
        ActivateCredential::unmarshal_handles(&mut cursor),
        Ok([Handle(0x8000_0001), Handle(0x8100_0002)])
    );
    assert!(cursor.is_empty());

    raw[4..].copy_from_slice(&Handle::RH_NULL.0.to_be_bytes());
    assert_eq!(
        ActivateCredential::unmarshal_handles(&mut &raw[..]),
        Err(TpmRc::VALUE.with(Position::handle(2)))
    );

    // Certify allows TPM_RH_NULL on handle 2 (TPMI_DH_OBJECT+), rejects on handle 1.
    assert_eq!(
        Certify::unmarshal_handles(&mut &raw[..]),
        Ok([Handle(0x8000_0001), Handle::RH_NULL])
    );

    // GetSessionAuditDigest checks endorsement, object+, and HMAC session.
    let mut gsad = [0u8; 12];
    gsad[..4].copy_from_slice(&Handle::RH_ENDORSEMENT.0.to_be_bytes());
    gsad[4..8].copy_from_slice(&Handle::RH_NULL.0.to_be_bytes());
    gsad[8..].copy_from_slice(&0x0200_0001u32.to_be_bytes());
    assert_eq!(
        GetSessionAuditDigest::unmarshal_handles(&mut &gsad[..]),
        Ok([Handle::RH_ENDORSEMENT, Handle::RH_NULL, Handle(0x0200_0001)])
    );
    gsad[8..].copy_from_slice(&0x0300_0001u32.to_be_bytes());
    assert_eq!(
        GetSessionAuditDigest::unmarshal_handles(&mut &gsad[..]),
        Err(TpmRc::VALUE.with(Position::handle(3)))
    );

    // Truncated handle area reports INSUFFICIENT with handle position.
    assert_eq!(
        GetSessionAuditDigest::unmarshal_handles(&mut &gsad[..6]),
        Err(TpmRc::INSUFFICIENT.with(Position::handle(2)))
    );

    // Spot-check other handle interface types.
    assert_eq!(
        PCRExtend::unmarshal_handles(&mut &Handle::RH_NULL.0.to_be_bytes()[..]),
        Ok([Handle::RH_NULL])
    );
    assert_eq!(
        PCRExtend::unmarshal_handles(&mut &32u32.to_be_bytes()[..]),
        Err(TpmRc::VALUE.with(Position::handle(1)))
    );

    // TPMI_RH_BASE_HIERARCHY (HierarchyControl) accepts only OWNER, PLATFORM, ENDORSEMENT.
    for h in [
        Handle::RH_OWNER,
        Handle::RH_PLATFORM,
        Handle::RH_ENDORSEMENT,
    ] {
        assert_eq!(
            HierarchyControl::unmarshal_handles(&mut &h.0.to_be_bytes()[..]),
            Ok([h])
        );
    }
    for bad in [
        Handle::RH_NULL,
        Handle::RH_FW_OWNER,
        Handle::RH_SVN_OWNER_BASE,
    ] {
        assert_eq!(
            HierarchyControl::unmarshal_handles(&mut &bad.0.to_be_bytes()[..]),
            Err(TpmRc::VALUE.with(Position::handle(1)))
        );
        // TPMI_RH_HIERARCHY (CreatePrimary) accepts NULL, FW, and SVN hierarchies.
        assert_eq!(
            CreatePrimary::unmarshal_handles(&mut &bad.0.to_be_bytes()[..]),
            Ok([bad])
        );
    }

    // TPMI_RH_HIERARCHY_POLICY (SetPrimaryPolicy) allows ACT handles;
    // TPMI_RH_HIERARCHY_AUTH (HierarchyChangeAuth) does not.
    for h in [
        Handle::RH_OWNER,
        Handle::RH_LOCKOUT,
        Handle::RH_ACT_0,
        Handle::RH_ACT_F,
    ] {
        assert_eq!(
            SetPrimaryPolicy::unmarshal_handles(&mut &h.0.to_be_bytes()[..]),
            Ok([h])
        );
    }
    assert_eq!(
        SetPrimaryPolicy::unmarshal_handles(&mut &Handle::RH_NULL.0.to_be_bytes()[..]),
        Err(TpmRc::VALUE.with(Position::handle(1)))
    );
    assert_eq!(
        HierarchyChangeAuth::unmarshal_handles(&mut &Handle::RH_LOCKOUT.0.to_be_bytes()[..]),
        Ok([Handle::RH_LOCKOUT])
    );
    assert_eq!(
        HierarchyChangeAuth::unmarshal_handles(&mut &Handle::RH_ACT_0.0.to_be_bytes()[..]),
        Err(TpmRc::VALUE.with(Position::handle(1)))
    );

    assert_eq!(
        NVDefineSpace::unmarshal_handles(&mut &Handle::RH_OWNER.0.to_be_bytes()[..]),
        Ok([Handle::RH_OWNER])
    );
    assert_eq!(
        NVDefineSpace::unmarshal_handles(&mut &Handle::RH_ENDORSEMENT.0.to_be_bytes()[..]),
        Err(TpmRc::VALUE.with(Position::handle(1)))
    );

    // TPMI_RH_NV_INDEX accepts NVIndex, ExternalNV, and PermanentNV.
    let nv_legacy = Handle(0x0100_0001);
    let nv_external = Handle(0x1100_0001);
    let nv_permanent = Handle(0x1200_0001);
    for h in [nv_legacy, nv_external, nv_permanent] {
        assert_eq!(
            NVReadPublic2::unmarshal_handles(&mut &h.0.to_be_bytes()[..]),
            Ok([h])
        );
    }
    assert_eq!(
        NVReadPublic2::unmarshal_handles(&mut &Handle::RH_OWNER.0.to_be_bytes()[..]),
        Err(TpmRc::VALUE.with(Position::handle(1)))
    );

    // TPMI_RH_NV_DEFINED_INDEX accepts NVIndex and ExternalNV, rejects PermanentNV.
    for h in [nv_legacy, nv_external] {
        let undef = [Handle::RH_OWNER.0, h.0].map(u32::to_be_bytes).concat();
        assert_eq!(
            NVUndefineSpace::unmarshal_handles(&mut &undef[..]),
            Ok([Handle::RH_OWNER, h])
        );
        let undef_sp = [h.0, Handle::RH_PLATFORM.0].map(u32::to_be_bytes).concat();
        assert_eq!(
            NVUndefineSpaceSpecial::unmarshal_handles(&mut &undef_sp[..]),
            Ok([h, Handle::RH_PLATFORM])
        );
    }
    let undef_perm = [Handle::RH_OWNER.0, nv_permanent.0]
        .map(u32::to_be_bytes)
        .concat();
    assert_eq!(
        NVUndefineSpace::unmarshal_handles(&mut &undef_perm[..]),
        Err(TpmRc::VALUE.with(Position::handle(2)))
    );
    let undef_sp_perm = [nv_permanent.0, Handle::RH_PLATFORM.0]
        .map(u32::to_be_bytes)
        .concat();
    assert_eq!(
        NVUndefineSpaceSpecial::unmarshal_handles(&mut &undef_sp_perm[..]),
        Err(TpmRc::VALUE.with(Position::handle(1)))
    );

    // TPMI_SH_POLICY (PolicyRestart) accepts PolicySession, rejects HMACSession.
    assert_eq!(
        PolicyRestart::unmarshal_handles(&mut &0x0300_0000u32.to_be_bytes()[..]),
        Ok([Handle(0x0300_0000)])
    );
    assert_eq!(
        PolicyRestart::unmarshal_handles(&mut &0x0200_0000u32.to_be_bytes()[..]),
        Err(TpmRc::VALUE.with(Position::handle(1)))
    );

    // TPMI_DH_ENTITY / TPMI_DH_ENTITY+ accept RH_AUTH_00..=RH_AUTH_FF and reject FW/ExternalNV.
    for auth in [Handle::RH_AUTH_00, Handle::RH_AUTH_FF] {
        let ps_auth = [auth.0, 0x0300_0000u32].map(u32::to_be_bytes).concat();
        assert_eq!(
            PolicySecret::unmarshal_handles(&mut &ps_auth[..]),
            Ok([auth, Handle(0x0300_0000)])
        );
        let sas_auth = [Handle::RH_NULL.0, auth.0].map(u32::to_be_bytes).concat();
        assert_eq!(
            StartAuthSession::unmarshal_handles(&mut &sas_auth[..]),
            Ok([Handle::RH_NULL, auth])
        );
    }
    for bad in [
        Handle::RH_FW_OWNER,
        Handle::RH_FW_NULL,
        Handle::RH_ACT_0,
        nv_external,
    ] {
        let sas_bad = [Handle::RH_NULL.0, bad.0].map(u32::to_be_bytes).concat();
        assert_eq!(
            StartAuthSession::unmarshal_handles(&mut &sas_bad[..]),
            Err(TpmRc::VALUE.with(Position::handle(2)))
        );
    }
    let sas_null = [Handle::RH_NULL.0, Handle::RH_NULL.0]
        .map(u32::to_be_bytes)
        .concat();
    assert_eq!(
        StartAuthSession::unmarshal_handles(&mut &sas_null[..]),
        Ok([Handle::RH_NULL, Handle::RH_NULL])
    );

    let mut ps = [0u8; 8];
    ps[..4].copy_from_slice(&Handle::RH_NULL.0.to_be_bytes());
    ps[4..].copy_from_slice(&0x0300_0000u32.to_be_bytes());
    assert_eq!(
        PolicySecret::unmarshal_handles(&mut &ps[..]),
        Err(TpmRc::VALUE.with(Position::handle(1)))
    );
}

#[test]
fn nv_auth_handle_rejects_external_nv_and_other_invalid_handles() {
    use tpm2::commands::{
        NVCertify, NVExtend, NVIncrement, NVRead, NVReadLock, NVSetBits, NVWrite, NVWriteLock,
        PolicyAuthorizeNV, PolicyNV,
    };

    let nv_idx = 0x0100_0001u32;
    let session = 0x0300_0000u32;
    let invalid_auth_handles = [
        0x1100_0000u32, // TpmHt::ExternalNV
        0x1200_0000u32, // TpmHt::PermanentNV
        Handle::RH_ENDORSEMENT.0,
        Handle::RH_NULL.0,
        Handle::RH_LOCKOUT.0,
        0x8000_0001u32,
    ];
    let valid_auth_handles = [Handle::RH_OWNER.0, Handle::RH_PLATFORM.0, nv_idx];

    for bad in invalid_auth_handles {
        let two = [bad, nv_idx].map(u32::to_be_bytes).concat();
        for (name, res) in [
            (
                "NVWrite",
                NVWrite::unmarshal_handles(&mut &two[..]).map(|_| ()),
            ),
            (
                "NVIncrement",
                NVIncrement::unmarshal_handles(&mut &two[..]).map(|_| ()),
            ),
            (
                "NVExtend",
                NVExtend::unmarshal_handles(&mut &two[..]).map(|_| ()),
            ),
            (
                "NVSetBits",
                NVSetBits::unmarshal_handles(&mut &two[..]).map(|_| ()),
            ),
            (
                "NVWriteLock",
                NVWriteLock::unmarshal_handles(&mut &two[..]).map(|_| ()),
            ),
            (
                "NVRead",
                NVRead::unmarshal_handles(&mut &two[..]).map(|_| ()),
            ),
            (
                "NVReadLock",
                NVReadLock::unmarshal_handles(&mut &two[..]).map(|_| ()),
            ),
        ] {
            assert_eq!(
                res,
                Err(TpmRc::VALUE.with(Position::handle(1))),
                "{name} should reject auth handle 0x{bad:08x}"
            );
        }

        let three_policy = [bad, nv_idx, session].map(u32::to_be_bytes).concat();
        assert_eq!(
            PolicyNV::unmarshal_handles(&mut &three_policy[..]),
            Err(TpmRc::VALUE.with(Position::handle(1))),
            "PolicyNV should reject auth handle 0x{bad:08x}"
        );
        assert_eq!(
            PolicyAuthorizeNV::unmarshal_handles(&mut &three_policy[..]),
            Err(TpmRc::VALUE.with(Position::handle(1))),
            "PolicyAuthorizeNV should reject auth handle 0x{bad:08x}"
        );

        let three_certify = [Handle::RH_NULL.0, bad, nv_idx]
            .map(u32::to_be_bytes)
            .concat();
        assert_eq!(
            NVCertify::unmarshal_handles(&mut &three_certify[..]),
            Err(TpmRc::VALUE.with(Position::handle(2))),
            "NVCertify should reject auth handle 0x{bad:08x}"
        );
    }

    for good in valid_auth_handles {
        let two = [good, nv_idx].map(u32::to_be_bytes).concat();
        assert_eq!(
            NVWrite::unmarshal_handles(&mut &two[..]),
            Ok([Handle(good), Handle(nv_idx)])
        );
        let three_policy = [good, nv_idx, session].map(u32::to_be_bytes).concat();
        assert_eq!(
            PolicyNV::unmarshal_handles(&mut &three_policy[..]),
            Ok([Handle(good), Handle(nv_idx), Handle(session)])
        );
        let three_certify = [Handle::RH_NULL.0, good, nv_idx]
            .map(u32::to_be_bytes)
            .concat();
        assert_eq!(
            NVCertify::unmarshal_handles(&mut &three_certify[..]),
            Ok([Handle::RH_NULL, Handle(good), Handle(nv_idx)])
        );
    }
}
