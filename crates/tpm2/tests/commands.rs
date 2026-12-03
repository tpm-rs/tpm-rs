#![cfg(feature = "sha256")]

use tpm2::commands::{ContextSave, NVRead, PolicyOR, responses};
use tpm2::errors::UnmarshalError;
use tpm2::{
    Command, EntityHandle, Handle, Marshal, Name, NvHandle, Response, SequenceHandle, Tpm2bDigest,
    TpmlDigest, TpmtHa, UnmarshalCommand, UnmarshalResponse,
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
    assert_eq!(
        NVRead::unmarshal_command(&handles, &mut &params[..]),
        Ok(cmd)
    );

    // Wrong Name form, too few handles, and too many handles are all rejected.
    let wrong_form = [EntityHandle::OWNER, EntityHandle::OWNER];
    let too_many = [
        EntityHandle::OWNER,
        EntityHandle::from(NV),
        EntityHandle::NULL,
    ];
    assert!(NVRead::unmarshal_command(&wrong_form, &mut &params[..]).is_err());
    assert!(NVRead::unmarshal_command(&[EntityHandle::OWNER], &mut &params[..]).is_err());
    assert!(NVRead::unmarshal_command(&too_many, &mut &params[..]).is_err());

    let seq = Handle(0x8000_0005);
    let rsp = responses::HMACStart::unmarshal_response(seq, &mut &[][..]).unwrap();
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
        let cs = ContextSave::unmarshal_command(&[entity], &mut &[][..]).unwrap();
        assert_eq!(cs.save_handle, entity.handle());
        assert_eq!(cs.handles(), [EntityHandle::Handle(entity.handle())]);
    }
}

#[test]
fn policy_or_requires_at_least_two_digests() {
    let session = EntityHandle::Handle(Handle(0x0300_0000));
    let one = TpmlDigest::new(&[Tpm2bDigest::new(&[1; 32]).unwrap()]).unwrap();
    let mut buf = [0u8; TpmlDigest::MAX_SIZE];
    let n = one.marshal(&mut buf);
    assert_eq!(
        PolicyOR::unmarshal_command(&[session], &mut &buf[..n]),
        Err(UnmarshalError::Size)
    );
    // Truncated count < 2 fails with Size before element unmarshaling.
    assert_eq!(
        PolicyOR::unmarshal_command(&[session], &mut &[0, 0, 0, 1][..]),
        Err(UnmarshalError::Size)
    );
    // Handle error takes precedence over parameter validation.
    assert_eq!(
        PolicyOR::unmarshal_command(&[EntityHandle::from(NV)], &mut &buf[..n]),
        Err(UnmarshalError::Handle)
    );
}
