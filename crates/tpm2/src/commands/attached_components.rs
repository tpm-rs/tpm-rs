//! TPM 2.0 Attached Components Commands
//!
//! This module implements the "Attached Components" commands defined in
//! **Section 32** of the TPM 2.0 Specification.
//!
//! These commands provide:
//! - Retrieval of capabilities of attached components
//! - Sending commands to attached components
//! - Restricting attached component policies
//!
//! Each command includes its corresponding request parameters, handle list,
//! response parameters, and [`Command`] trait implementation.
//!
//! The "Attached Components" commands are deprecated in v184 of the
//! specification. Following the policy described in the
//! [`commands`](crate::commands) module docs, the command and response types in
//! this module are therefore annotated with Rust's `#[deprecated]` attribute.
#![allow(deprecated)] // So we can define the now-deprecated Commands / impls.
use super::{
    Command, Response, UnmarshalCommand, UnmarshalResponse, try_from_entity_handle,
    unmarshal_handle, unmarshal_parameter,
};
use crate::{
    errors::{TpmRc, UnmarshalError},
    marshal::marshal_helper,
    *,
};

/// [TPM2.0 1.83] 32.2 TPM2_AC_GetCapability (Command)
#[doc(alias = "TPM2_AC_GetCapability")]
#[doc(alias = "AC_GetCapability_In")]
#[deprecated]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ACGetCapability {
    /// Handle indicating the Attached Component (`TPMI_RH_AC`).
    pub ac: Handle,
    /// Starting info type.
    pub capability: TpmAt,
    /// Maximum number of values to return.
    pub count: u32,
}
/// [TPM2.0 1.83] 32.2 TPM2_AC_GetCapability (Response)
#[doc(alias = "AC_GetCapability_Out")]
#[deprecated]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ACGetCapabilityRsp {
    /// Flag to indicate whether there are more values.
    pub more_data: bool,
    /// List of capabilities.
    pub capabilities_data: TpmlAcCapabilities,
}

impl Command for ACGetCapability {
    const CMD_CODE: TpmCc = TpmCc::ACGetCapability;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.ac)]
    }
    type Response<'a> = ACGetCapabilityRsp;
}
impl Marshal for ACGetCapability {
    const MAX_SIZE: usize = TpmAt::MAX_SIZE + u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.capability, dst, 0);
        marshal_helper(&self.count, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for ACGetCapability {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_ac)?])
    }
    fn unmarshal(&[ac]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            ac: try_from_entity_handle::<1, _>(ac)?,
            capability: unmarshal_parameter::<1, _>(src, None)?,
            count: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

impl Response for ACGetCapabilityRsp {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for ACGetCapabilityRsp {
    const MAX_SIZE: usize = bool::MAX_SIZE + TpmlAcCapabilities::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.more_data, dst, 0);
        marshal_helper(&self.capabilities_data, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for ACGetCapabilityRsp {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            more_data: Unmarshal::unmarshal(src)?,
            capabilities_data: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 32.3 TPM2_AC_Send (Command)
#[doc(alias = "TPM2_AC_Send")]
#[doc(alias = "AC_Send_In")]
#[deprecated]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ACSend<'a> {
    /// Handle of the object being sent to the AC (`TPMI_DH_OBJECT`).
    pub send_object: ObjectHandle<'a>,
    /// The handle indicating the source of the authorization value
    /// (`TPMI_RH_NV_AUTH`).
    pub auth_handle: EntityHandle<'a>,
    /// Handle indicating the AC that is to receive the object (`TPMI_RH_AC`).
    pub ac: Handle,
    /// Optional non-sensitive information related to the object.
    pub ac_in: Tpm2bMaxBuffer<'a>,
}
/// [TPM2.0 1.83] 32.3 TPM2_AC_Send (Response)
#[doc(alias = "AC_Send_Out")]
#[deprecated]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ACSendRsp {
    /// May include AC specific data or information about an error.
    pub ac_out: TpmsAcOutput,
}

impl Command for ACSend<'_> {
    const CMD_CODE: TpmCc = TpmCc::ACSend;
    const NUM_HANDLES: usize = 3;
    type HandleArray<T> = [T; 3];
    fn handles(&self) -> [EntityHandle<'_>; 3] {
        [
            self.send_object.into(),
            self.auth_handle,
            EntityHandle::Handle(self.ac),
        ]
    }
    type Response<'a> = ACSendRsp;
}
impl Marshal for ACSend<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE;
    type MaxBuffer = [u8; ACSend::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.ac_in.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for ACSend<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 3], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Handle::validate_object)?,
            unmarshal_handle::<2>(src, Handle::validate_nv_auth)?,
            unmarshal_handle::<3>(src, Handle::validate_ac)?,
        ])
    }
    fn unmarshal(
        &[send_object, auth_handle, ac]: &[EntityHandle<'a>; 3],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            send_object: try_from_entity_handle::<1, _>(send_object)?,
            auth_handle,
            ac: try_from_entity_handle::<3, _>(ac)?,
            ac_in: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

impl Response for ACSendRsp {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for ACSendRsp {
    const MAX_SIZE: usize = TpmsAcOutput::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.ac_out.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for ACSendRsp {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            ac_out: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 32.4 TPM2_Policy_AC_SendSelect (Command)
#[doc(alias = "TPM2_Policy_AC_SendSelect")]
#[doc(alias = "Policy_AC_SendSelect_In")]
#[deprecated]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct PolicyACSendSelect<'a> {
    /// Handle for the policy session being extended (`TPMI_SH_POLICY`).
    pub policy_session: Handle,
    /// The Name of the Object to be sent.
    pub object_name: Name<'a>,
    /// The Name associated with `authHandle` used in the `TPM2_AC_Send` command.
    pub auth_object_name: Name<'a>,
    /// The Name of the Attached Component to which the Object will be sent.
    pub ac_name: Name<'a>,
    /// If SET, `object_name` will be included in the value in
    /// `policySession->policyDigest`.
    pub include_object: bool,
}

impl Command for PolicyACSendSelect<'_> {
    const CMD_CODE: TpmCc = TpmCc::PolicyACSendSelect;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.policy_session)]
    }
    type Response<'a> = ();
}
impl Marshal for PolicyACSendSelect<'_> {
    const MAX_SIZE: usize = Name::MAX_SIZE + Name::MAX_SIZE + Name::MAX_SIZE + bool::MAX_SIZE;
    type MaxBuffer = [u8; PolicyACSendSelect::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.object_name, dst, 0);
        let count = marshal_helper(&self.auth_object_name, dst, count);
        let count = marshal_helper(&self.ac_name, dst, count);
        marshal_helper(&self.include_object, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for PolicyACSendSelect<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_policy_session)?])
    }
    fn unmarshal(
        &[policy_session]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            policy_session: try_from_entity_handle::<1, _>(policy_session)?,
            object_name: unmarshal_parameter::<1, _>(src, None)?,
            auth_object_name: unmarshal_parameter::<2, _>(src, None)?,
            ac_name: unmarshal_parameter::<3, _>(src, None)?,
            include_object: unmarshal_parameter::<4, _>(src, None)?,
        })
    }
}
