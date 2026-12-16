//! TPM 2.0 Hierarchy Commands
//!
//! This module implements the "Hierarchy Commands" commands defined in
//! **Section 24** of the TPM 2.0 Specification.
use super::{
    Command, Response, UnmarshalCommand, UnmarshalResponse, try_from_entity_handle,
    unmarshal_handle, unmarshal_parameter,
};
use crate::{
    errors::{TpmRc, UnmarshalError},
    marshal::marshal_helper,
    *,
};

/// TPM2_CreatePrimary (Command)
#[doc(alias = "TPM2_CreatePrimary")]
#[doc(alias = "CreatePrimary_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct CreatePrimary<'a> {
    pub primary_handle: Handle,
    pub in_sensitive: Tpm2bSensitiveCreate<'a>,
    pub in_public: Tpm2bPublic<'a>,
    pub outside_info: Tpm2bData<'a>,
    pub creation_pcr: TpmlPcrSelection,
}
/// TPM2_CreatePrimary (Response)
#[doc(alias = "CreatePrimary_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct CreatePrimaryRsp<'a> {
    pub object_handle: Handle,
    pub out_public: Tpm2bPublic<'a>,
    pub creation_data: Tpm2bCreationData<'a>,
    pub creation_hash: Tpm2bDigest<'a>,
    pub creation_ticket: TpmtTkCreation<'a>,
    pub name: Name<'a>,
}

impl Command for CreatePrimary<'_> {
    const CMD_CODE: TpmCc = TpmCc::CreatePrimary;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.primary_handle)]
    }
    type Response<'a> = CreatePrimaryRsp<'a>;
}
impl Marshal for CreatePrimary<'_> {
    const MAX_SIZE: usize = Tpm2bSensitiveCreate::MAX_SIZE
        + Tpm2bPublic::MAX_SIZE
        + Tpm2bData::MAX_SIZE
        + TpmlPcrSelection::MAX_SIZE;
    type MaxBuffer = [u8; CreatePrimary::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.in_sensitive, dst, 0);
        let count = marshal_helper(&self.in_public, dst, count);
        let count = marshal_helper(&self.outside_info, dst, count);
        marshal_helper(&self.creation_pcr, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for CreatePrimary<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(
            src,
            Some(Handle::validate_hierarchy),
        )?])
    }
    fn unmarshal(
        &[primary_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            primary_handle: try_from_entity_handle::<1, _>(primary_handle)?,
            in_sensitive: unmarshal_parameter::<1, _>(src, None)?,
            in_public: unmarshal_parameter::<2, _>(src, Some(Tpm2bPublic::validate_name_alg))?,
            outside_info: unmarshal_parameter::<3, _>(src, None)?,
            creation_pcr: unmarshal_parameter::<4, _>(src, None)?,
        })
    }
}

impl Response for CreatePrimaryRsp<'_> {
    type Handle = Handle;
    fn handle(&self) -> Handle {
        self.object_handle
    }
}
impl Marshal for CreatePrimaryRsp<'_> {
    const MAX_SIZE: usize = Tpm2bPublic::MAX_SIZE
        + Tpm2bCreationData::MAX_SIZE
        + Tpm2bDigest::MAX_SIZE
        + TpmtTkCreation::MAX_SIZE
        + Name::MAX_SIZE;
    type MaxBuffer = [u8; CreatePrimaryRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.out_public, dst, 0);
        let count = marshal_helper(&self.creation_data, dst, count);
        let count = marshal_helper(&self.creation_hash, dst, count);
        let count = marshal_helper(&self.creation_ticket, dst, count);
        marshal_helper(&self.name, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for CreatePrimaryRsp<'a> {
    fn unmarshal(object_handle: Handle, src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            object_handle,
            out_public: Unmarshal::unmarshal(src)?,
            creation_data: Unmarshal::unmarshal(src)?,
            creation_hash: Unmarshal::unmarshal(src)?,
            creation_ticket: Unmarshal::unmarshal(src)?,
            name: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_HierarchyControl (Command)
#[doc(alias = "TPM2_HierarchyControl")]
#[doc(alias = "HierarchyControl_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct HierarchyControl {
    pub auth_handle: Handle,
    pub enable: Handle,
    pub state: bool,
}

impl Command for HierarchyControl {
    const CMD_CODE: TpmCc = TpmCc::HierarchyControl;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth_handle)]
    }
    type Response<'a> = ();
}
impl Marshal for HierarchyControl {
    const MAX_SIZE: usize = Handle::MAX_SIZE + bool::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.enable, dst, 0);
        marshal_helper(&self.state, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for HierarchyControl {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(
            src,
            Some(Handle::validate_base_hierarchy),
        )?])
    }
    fn unmarshal(
        &[auth_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle: try_from_entity_handle::<1, _>(auth_handle)?,
            // `enable` is a `TPMI_RH_ENABLES` parameter (no `TPM_RH_NULL`).
            enable: unmarshal_parameter::<1, _>(src, Some(Handle::validate_enable))?,
            state: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

/// TPM2_SetPrimaryPolicy (Command)
#[doc(alias = "TPM2_SetPrimaryPolicy")]
#[doc(alias = "SetPrimaryPolicy_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SetPrimaryPolicy<'a> {
    pub auth_handle: Handle,
    pub auth_policy: Tpm2bDigest<'a>,
    pub hash_alg: Option<TpmiAlgHash>,
}

impl Command for SetPrimaryPolicy<'_> {
    const CMD_CODE: TpmCc = TpmCc::SetPrimaryPolicy;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth_handle)]
    }
    type Response<'a> = ();
}
impl Marshal for SetPrimaryPolicy<'_> {
    const MAX_SIZE: usize = Tpm2bDigest::MAX_SIZE + <Option<TpmiAlgHash>>::MAX_SIZE;
    type MaxBuffer = [u8; SetPrimaryPolicy::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.auth_policy, dst, 0);
        marshal_helper(&self.hash_alg, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for SetPrimaryPolicy<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(
            src,
            Some(Handle::validate_hierarchy_auth),
        )?])
    }
    fn unmarshal(
        &[auth_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle: try_from_entity_handle::<1, _>(auth_handle)?,
            auth_policy: unmarshal_parameter::<1, _>(src, None)?,
            hash_alg: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

/// TPM2_ChangePPS (Command)
#[doc(alias = "TPM2_ChangePPS")]
#[doc(alias = "ChangePPS_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ChangePPS {
    pub auth_handle: Handle,
}

impl Command for ChangePPS {
    const CMD_CODE: TpmCc = TpmCc::ChangePPS;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth_handle)]
    }
    type Response<'a> = ();
}
impl Marshal for ChangePPS {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for ChangePPS {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_platform))?])
    }
    fn unmarshal(&[auth_handle]: &[EntityHandle<'a>; 1], _: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle: try_from_entity_handle::<1, _>(auth_handle)?,
        })
    }
}

/// TPM2_ChangeEPS (Command)
#[doc(alias = "TPM2_ChangeEPS")]
#[doc(alias = "ChangeEPS_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ChangeEPS {
    pub auth_handle: Handle,
}

impl Command for ChangeEPS {
    const CMD_CODE: TpmCc = TpmCc::ChangeEPS;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth_handle)]
    }
    type Response<'a> = ();
}
impl Marshal for ChangeEPS {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for ChangeEPS {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_platform))?])
    }
    fn unmarshal(&[auth_handle]: &[EntityHandle<'a>; 1], _: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle: try_from_entity_handle::<1, _>(auth_handle)?,
        })
    }
}

/// TPM2_Clear (Command)
#[doc(alias = "TPM2_Clear")]
#[doc(alias = "Clear_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Clear {
    pub auth_handle: Handle,
}

impl Command for Clear {
    const CMD_CODE: TpmCc = TpmCc::Clear;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth_handle)]
    }
    type Response<'a> = ();
}
impl Marshal for Clear {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for Clear {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_clear))?])
    }
    fn unmarshal(&[auth_handle]: &[EntityHandle<'a>; 1], _: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle: try_from_entity_handle::<1, _>(auth_handle)?,
        })
    }
}

/// TPM2_ClearControl (Command)
#[doc(alias = "TPM2_ClearControl")]
#[doc(alias = "ClearControl_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ClearControl {
    pub auth: Handle,
    pub disable: bool,
}

impl Command for ClearControl {
    const CMD_CODE: TpmCc = TpmCc::ClearControl;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth)]
    }
    type Response<'a> = ();
}
impl Marshal for ClearControl {
    const MAX_SIZE: usize = bool::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.disable.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for ClearControl {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_clear))?])
    }
    fn unmarshal(&[auth]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            auth: try_from_entity_handle::<1, _>(auth)?,
            disable: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

/// TPM2_HierarchyChangeAuth (Command)
#[doc(alias = "TPM2_HierarchyChangeAuth")]
#[doc(alias = "HierarchyChangeAuth_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct HierarchyChangeAuth<'a> {
    pub auth_handle: Handle,
    pub new_auth: Tpm2bAuth<'a>,
}

impl Command for HierarchyChangeAuth<'_> {
    const CMD_CODE: TpmCc = TpmCc::HierarchyChangeAuth;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth_handle)]
    }
    type Response<'a> = ();
}
impl Marshal for HierarchyChangeAuth<'_> {
    const MAX_SIZE: usize = Tpm2bAuth::MAX_SIZE;
    type MaxBuffer = [u8; HierarchyChangeAuth::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.new_auth.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for HierarchyChangeAuth<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(
            src,
            Some(Handle::validate_hierarchy_auth),
        )?])
    }
    fn unmarshal(
        &[auth_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle: try_from_entity_handle::<1, _>(auth_handle)?,
            new_auth: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

/// TPM2_ReadOnlyControl (Command)
#[doc(alias = "TPM2_ReadOnlyControl")]
#[doc(alias = "ReadOnlyControl_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ReadOnlyControl {
    pub auth_handle: Handle,
    pub state: bool,
}

impl Command for ReadOnlyControl {
    const CMD_CODE: TpmCc = TpmCc::ReadOnlyControl;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth_handle)]
    }
    type Response<'a> = ();
}
impl Marshal for ReadOnlyControl {
    const MAX_SIZE: usize = bool::MAX_SIZE;
    type MaxBuffer = [u8; ReadOnlyControl::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.state.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for ReadOnlyControl {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_platform))?])
    }
    fn unmarshal(
        &[auth_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle: try_from_entity_handle::<1, _>(auth_handle)?,
            state: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}
