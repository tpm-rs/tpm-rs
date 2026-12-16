//! TPM 2.0 Duplication Commands
//!
//! This module implements the "Duplication Commands" commands defined in
//! **Section 13** of the TPM 2.0 Specification.
use super::{
    Command, Response, UnmarshalCommand, UnmarshalResponse, try_from_entity_handle,
    unmarshal_handle, unmarshal_parameter,
};
use crate::{
    errors::{TpmRc, UnmarshalError},
    marshal::marshal_helper,
    *,
};

/// TPM2_Duplicate (Command)
#[doc(alias = "TPM2_Duplicate")]
#[doc(alias = "Duplicate_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Duplicate<'a> {
    pub object_handle: ObjectHandle<'a>,
    pub new_parent_handle: Option<ObjectHandle<'a>>,
    pub encryption_key_in: Tpm2bData<'a>,
    pub symmetric_alg: Option<TpmtSymDefObject>,
}
/// TPM2_Duplicate (Response)
#[doc(alias = "Duplicate_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct DuplicateRsp<'a> {
    pub encryption_key_out: Tpm2bData<'a>,
    pub duplicate: Tpm2bPrivate<'a>,
    pub out_sym_seed: Tpm2bEncryptedSecret<'a>,
}

impl Command for Duplicate<'_> {
    const CMD_CODE: TpmCc = TpmCc::Duplicate;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.object_handle.into(), self.new_parent_handle.into()]
    }
    type Response<'a> = DuplicateRsp<'a>;
}
impl Marshal for Duplicate<'_> {
    const MAX_SIZE: usize = Tpm2bData::MAX_SIZE + <Option<TpmtSymDefObject>>::MAX_SIZE;
    type MaxBuffer = [u8; Duplicate::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.encryption_key_in, dst, 0);
        marshal_helper(&self.symmetric_alg, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for Duplicate<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_object))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_object_or_null))?,
        ])
    }
    fn unmarshal(
        &[object_handle, new_parent_handle]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            object_handle: try_from_entity_handle::<1, _>(object_handle)?,
            new_parent_handle: try_from_entity_handle::<2, _>(new_parent_handle)?,
            encryption_key_in: unmarshal_parameter::<1, _>(src, None)?,
            symmetric_alg: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

impl Response for DuplicateRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for DuplicateRsp<'_> {
    const MAX_SIZE: usize =
        Tpm2bData::MAX_SIZE + Tpm2bPrivate::MAX_SIZE + Tpm2bEncryptedSecret::MAX_SIZE;
    type MaxBuffer = [u8; DuplicateRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.encryption_key_out, dst, 0);
        let count = marshal_helper(&self.duplicate, dst, count);
        marshal_helper(&self.out_sym_seed, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for DuplicateRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            encryption_key_out: Unmarshal::unmarshal(src)?,
            duplicate: Unmarshal::unmarshal(src)?,
            out_sym_seed: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_Rewrap (Command)
#[doc(alias = "TPM2_Rewrap")]
#[doc(alias = "Rewrap_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Rewrap<'a> {
    pub old_parent: Option<ObjectHandle<'a>>,
    pub new_parent: Option<ObjectHandle<'a>>,
    pub in_duplicate: Tpm2bPrivate<'a>,
    pub name: Name<'a>,
    pub in_sym_seed: Tpm2bEncryptedSecret<'a>,
}
/// TPM2_Rewrap (Response)
#[doc(alias = "Rewrap_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct RewrapRsp<'a> {
    pub out_duplicate: Tpm2bPrivate<'a>,
    pub out_sym_seed: Tpm2bEncryptedSecret<'a>,
}

impl Command for Rewrap<'_> {
    const CMD_CODE: TpmCc = TpmCc::Rewrap;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.old_parent.into(), self.new_parent.into()]
    }
    type Response<'a> = RewrapRsp<'a>;
}
impl Marshal for Rewrap<'_> {
    const MAX_SIZE: usize =
        Tpm2bPrivate::MAX_SIZE + Name::MAX_SIZE + Tpm2bEncryptedSecret::MAX_SIZE;
    type MaxBuffer = [u8; Rewrap::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.in_duplicate, dst, 0);
        let count = marshal_helper(&self.name, dst, count);
        marshal_helper(&self.in_sym_seed, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for Rewrap<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_object_or_null))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_object_or_null))?,
        ])
    }
    fn unmarshal(
        &[old_parent, new_parent]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            old_parent: try_from_entity_handle::<1, _>(old_parent)?,
            new_parent: try_from_entity_handle::<2, _>(new_parent)?,
            in_duplicate: unmarshal_parameter::<1, _>(src, None)?,
            name: unmarshal_parameter::<2, _>(src, None)?,
            in_sym_seed: unmarshal_parameter::<3, _>(src, None)?,
        })
    }
}

impl Response for RewrapRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for RewrapRsp<'_> {
    const MAX_SIZE: usize = Tpm2bPrivate::MAX_SIZE + Tpm2bEncryptedSecret::MAX_SIZE;
    type MaxBuffer = [u8; RewrapRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.out_duplicate, dst, 0);
        marshal_helper(&self.out_sym_seed, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for RewrapRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_duplicate: Unmarshal::unmarshal(src)?,
            out_sym_seed: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_Import (Command)
#[doc(alias = "TPM2_Import")]
#[doc(alias = "Import_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Import<'a> {
    pub parent_handle: ObjectHandle<'a>,
    pub encryption_key: Tpm2bData<'a>,
    pub object_public: Tpm2bPublic<'a>,
    pub duplicate: Tpm2bPrivate<'a>,
    pub in_sym_seed: Tpm2bEncryptedSecret<'a>,
    pub symmetric_alg: Option<TpmtSymDefObject>,
}
/// TPM2_Import (Response)
#[doc(alias = "Import_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ImportRsp<'a> {
    pub out_private: Tpm2bPrivate<'a>,
}

impl Command for Import<'_> {
    const CMD_CODE: TpmCc = TpmCc::Import;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.parent_handle.into()]
    }
    type Response<'a> = ImportRsp<'a>;
}
impl Marshal for Import<'_> {
    const MAX_SIZE: usize = Tpm2bData::MAX_SIZE
        + Tpm2bPublic::MAX_SIZE
        + Tpm2bPrivate::MAX_SIZE
        + Tpm2bEncryptedSecret::MAX_SIZE
        + <Option<TpmtSymDefObject>>::MAX_SIZE;
    type MaxBuffer = [u8; Import::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.encryption_key, dst, 0);
        let count = marshal_helper(&self.object_public, dst, count);
        let count = marshal_helper(&self.duplicate, dst, count);
        let count = marshal_helper(&self.in_sym_seed, dst, count);
        marshal_helper(&self.symmetric_alg, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for Import<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_object))?])
    }
    fn unmarshal(
        &[parent_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            parent_handle: try_from_entity_handle::<1, _>(parent_handle)?,
            encryption_key: unmarshal_parameter::<1, _>(src, None)?,
            object_public: unmarshal_parameter::<2, _>(src, Some(Tpm2bPublic::validate_name_alg))?,
            duplicate: unmarshal_parameter::<3, _>(src, None)?,
            in_sym_seed: unmarshal_parameter::<4, _>(src, None)?,
            symmetric_alg: unmarshal_parameter::<5, _>(src, None)?,
        })
    }
}

impl Response for ImportRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for ImportRsp<'_> {
    const MAX_SIZE: usize = Tpm2bPrivate::MAX_SIZE;
    type MaxBuffer = [u8; ImportRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.out_private.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for ImportRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_private: Unmarshal::unmarshal(src)?,
        })
    }
}
