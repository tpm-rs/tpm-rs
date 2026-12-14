#![cfg(feature = "sha256")]

use tpm2::errors::UnmarshalError;
use tpm2::{
    EntityHandle, Handle, Name, NvHandle, ObjectHandle, SequenceHandle, TpmHt, TpmiShPolicy, TpmtHa,
};

const DIGEST: [u8; 32] = [7; 32];
const NV: NvHandle<'static> = NvHandle {
    handle: Handle(0x0150_0001),
    digest: TpmtHa::Sha256(&DIGEST),
};

#[test]
fn handle_types() {
    assert_eq!(Handle::RH_OWNER.0, 0x40000001);
    for (raw, expected) in [
        (Handle::RH_OWNER.0, Some(TpmHt::Permanent)),
        (0x0000_0001, Some(TpmHt::PCR)),
        (0x0100_0001, Some(TpmHt::NVIndex)),
        (0x0200_0001, Some(TpmHt::HMACSession)),
        (0x0300_0001, Some(TpmHt::PolicySession)),
        (0x1100_0001, Some(TpmHt::ExternalNV)),
        (0x1200_0001, Some(TpmHt::PermanentNV)),
        (0x8000_0001, Some(TpmHt::Transient)),
        (0x8100_0001, Some(TpmHt::Persistent)),
        (0x9000_0001, Some(TpmHt::AC)),
        (0xFF00_0001, None),
    ] {
        assert_eq!(Handle(raw).handle_type(), expected, "{raw:#010x}");
    }
}

#[test]
fn entity_handle_conversions() {
    let seq = SequenceHandle(Handle(0x8000_0002));
    let obj_empty = ObjectHandle {
        handle: Handle(0x8000_0001),
        digest: None,
    };
    let obj_digest = ObjectHandle {
        handle: Handle(0x8000_0003),
        digest: Some(TpmtHa::Sha256(&DIGEST)),
    };

    let e = EntityHandle::from(seq);
    assert_eq!((e.handle(), e.name()), (seq.0, Name::Empty));
    assert_eq!(SequenceHandle::try_from(e), Ok(seq));

    let e = EntityHandle::from(obj_empty);
    assert_eq!((e.handle(), e.name()), (obj_empty.handle, obj_empty.name()));
    assert_eq!(ObjectHandle::try_from(e), Ok(obj_empty));

    let e = EntityHandle::from(NV);
    assert_eq!((e.handle(), e.name()), (NV.handle, NV.name()));
    assert_eq!(NvHandle::try_from(e), Ok(NV));
    assert_eq!(EntityHandle::OWNER.name(), Name::Handle(Handle::RH_OWNER));

    // Conversions back check the form of the Name.
    assert_eq!(Handle::try_from(EntityHandle::NULL), Ok(Handle::RH_NULL));
    assert_eq!(
        Handle::try_from(EntityHandle::from(NV)),
        Err(UnmarshalError::Handle)
    );
    assert_eq!(
        NvHandle::try_from(EntityHandle::from(obj_empty)),
        Err(UnmarshalError::Handle)
    );
    assert_eq!(
        ObjectHandle::try_from(EntityHandle::OWNER),
        Err(UnmarshalError::Handle)
    );
    assert_eq!(
        SequenceHandle::try_from(EntityHandle::from(NV)),
        Err(UnmarshalError::Handle)
    );

    // Option<ObjectHandle> maps None <-> EntityHandle::NULL and rejects other fixed handles.
    assert_eq!(
        EntityHandle::from(Option::<ObjectHandle>::None),
        EntityHandle::NULL
    );
    assert_eq!(
        Option::<ObjectHandle>::try_from(EntityHandle::NULL),
        Ok(None)
    );
    assert_eq!(
        Option::<ObjectHandle>::try_from(EntityHandle::from(Some(obj_digest))),
        Ok(Some(obj_digest))
    );
    assert_eq!(
        Option::<ObjectHandle>::try_from(EntityHandle::OWNER),
        Err(UnmarshalError::Handle)
    );
}

#[test]
fn handle_from_name() {
    let obj_empty = ObjectHandle {
        handle: Handle(0x8000_0001),
        digest: None,
    };
    let obj_digest = ObjectHandle {
        handle: Handle(0x8000_0003),
        digest: Some(TpmtHa::Sha256(&DIGEST)),
    };

    assert_eq!(NvHandle::from_name(NV.handle, NV.name()), Some(NV));
    assert_eq!(NvHandle::from_name(NV.handle, Name::Empty), None);

    assert_eq!(
        ObjectHandle::from_name(obj_empty.handle, Name::Empty),
        Some(obj_empty)
    );
    assert_eq!(
        ObjectHandle::from_name(obj_digest.handle, obj_digest.name()),
        Some(obj_digest)
    );
    assert_eq!(
        ObjectHandle::from_name(Handle::RH_OWNER, Name::Handle(Handle::RH_OWNER)),
        None
    );

    assert_eq!(
        EntityHandle::from_name(NV.handle, NV.name()),
        Some(EntityHandle::from(NV))
    );
    assert_eq!(
        EntityHandle::from_name(Handle::RH_OWNER, Name::Handle(Handle::RH_OWNER)),
        Some(EntityHandle::OWNER)
    );
    assert_eq!(
        EntityHandle::from_name(Handle::RH_OWNER, Name::Handle(Handle::RH_PLATFORM)),
        None
    );
}

#[test]
fn tpmi_sh_policy() {
    for raw in [0x0300_0000, 0x0300_0001, 0x03FF_FFFF] {
        let h = TpmiShPolicy::try_from(Handle(raw)).unwrap();
        assert_eq!(h.handle(), Handle(raw));
        assert_eq!(Handle::from(h), Handle(raw));
        assert_eq!(
            TpmiShPolicy::try_from(EntityHandle::Handle(Handle(raw))),
            Ok(h)
        );
    }
    for raw in [
        0x0200_0001,
        Handle::RH_OWNER.0,
        0x0000_0001,
        0x0100_0001,
        0x8000_0000,
    ] {
        assert_eq!(
            TpmiShPolicy::try_from(Handle(raw)),
            Err(UnmarshalError::Value)
        );
    }
    let digest = EntityHandle::Digest(Handle(0x0300_0001), TpmtHa::Sha256(&DIGEST));
    assert_eq!(TpmiShPolicy::try_from(digest), Err(UnmarshalError::Handle));
}
