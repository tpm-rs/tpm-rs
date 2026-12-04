#![cfg(feature = "sha256")]

use tpm2::commands::{ContextSave, NVRead, responses};
use tpm2::{
    Command, EntityHandle, Handle, Marshal, Name, NvHandle, Response, SequenceHandle, TpmtHa,
    UnmarshalCommand, UnmarshalResponse,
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
