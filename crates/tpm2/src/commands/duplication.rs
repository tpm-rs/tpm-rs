//! TPM 2.0 Duplication Commands
//!
//! This module implements the "Duplication Commands" commands defined in
//! **Section 13** of the TPM 2.0 Specification.
//!
//! These commands allow duplicating (migrating) a private key structure from one parent
//! hierarchy to another parent, permitting secure key deployment.
//!
//! Each command includes its corresponding request parameters, handle list,
//! response parameters, and [`Command`] trait implementation.
use super::{Command, Response, UnmarshalCommand, UnmarshalResponse};
use crate::{errors::UnmarshalError, marshal::marshal_helper, *};

/// [TPM2.0 1.83] 13.1 TPM2_Duplicate (Command)
#[doc(alias = "TPM2_Duplicate")]
#[doc(alias = "Duplicate_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Duplicate<'a> {
    pub object_handle: ObjectHandle<'a>,
    pub new_parent_handle: Option<ObjectHandle<'a>>,
    pub encryption_key_in: Tpm2bData<'a>,
    pub symmetric_alg: Option<TpmtSymDefObject>,
}
/// [TPM2.0 1.83] 13.1 TPM2_Duplicate (Response)
#[doc(alias = "Duplicate_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct DuplicateRsp<'a> {
    pub encryption_key_out: Tpm2bData<'a>,
    pub duplicate: Tpm2bPrivate<'a>,
    pub out_sym_seed: Tpm2bEncryptedSecret<'a>,
}

impl<'a> Command for Duplicate<'a> {
    const CMD_CODE: TpmCc = TpmCc::Duplicate;
    type Handles = [EntityHandle<'a>; 2];
    type Response<'r> = DuplicateRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.object_handle.into(), self.new_parent_handle.into()]
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[object_handle, new_parent_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            object_handle: object_handle.try_into()?,
            new_parent_handle: new_parent_handle.try_into()?,
            encryption_key_in: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            symmetric_alg: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            encryption_key_out: Unmarshal::unmarshal(src)?,
            duplicate: Unmarshal::unmarshal(src)?,
            out_sym_seed: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 13.2 TPM2_Rewrap (Command)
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
/// [TPM2.0 1.83] 13.2 TPM2_Rewrap (Response)
#[doc(alias = "Rewrap_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct RewrapRsp<'a> {
    pub out_duplicate: Tpm2bPrivate<'a>,
    pub out_sym_seed: Tpm2bEncryptedSecret<'a>,
}

impl<'a> Command for Rewrap<'a> {
    const CMD_CODE: TpmCc = TpmCc::Rewrap;
    type Handles = [EntityHandle<'a>; 2];
    type Response<'r> = RewrapRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.old_parent.into(), self.new_parent.into()]
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[old_parent, new_parent] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            old_parent: old_parent.try_into()?,
            new_parent: new_parent.try_into()?,
            in_duplicate: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            name: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
            in_sym_seed: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(3))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_duplicate: Unmarshal::unmarshal(src)?,
            out_sym_seed: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 13.3 TPM2_Import (Command)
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
/// [TPM2.0 1.83] 13.3 TPM2_Import (Response)
#[doc(alias = "Import_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct ImportRsp<'a> {
    pub out_private: Tpm2bPrivate<'a>,
}

impl<'a> Command for Import<'a> {
    const CMD_CODE: TpmCc = TpmCc::Import;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = ImportRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.parent_handle.into()]
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[parent_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            parent_handle: parent_handle.try_into()?,
            encryption_key: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            object_public: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
            duplicate: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(3))?,
            in_sym_seed: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(4))?,
            symmetric_alg: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(5))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_private: Unmarshal::unmarshal(src)?,
        })
    }
}
