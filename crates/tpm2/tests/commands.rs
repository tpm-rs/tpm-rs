#![cfg(feature = "sha256")]

use tpm2::commands::{ContextSave, NVRead, PolicyOR, responses};
use tpm2::errors::{Position, TpmRc};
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
    // Truncated count < 2 fails with SIZE before element unmarshaling.
    assert_eq!(
        PolicyOR::unmarshal(&[session], &mut &[0, 0, 0, 1][..]),
        Err(TpmRc::SIZE.with(Position::parameter(1)))
    );
    // Handle error takes precedence over parameter validation.
    assert_eq!(
        PolicyOR::unmarshal(&[EntityHandle::from(NV)], &mut &buf[..n]),
        Err(TpmRc::HANDLE.with(Position::handle(1)))
    );
}
