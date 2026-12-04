//! TPM 2.0 Capability Commands
//!
//! This module implements the "Capability Commands" commands defined in
//! **Section 30** of the TPM 2.0 Specification.
//!
//! These commands provide queries for TPM configuration, supported algorithms,
//! commands, attributes, and property values.
//!
//! Each command includes its request (handles first, then parameters), its
//! response, and the [`Command`] / [`Response`] / [`UnmarshalCommand`] / [`UnmarshalResponse`] trait
//! implementations.
use super::{Command, Response, UnmarshalCommand, UnmarshalResponse};
use crate::{errors::UnmarshalError, marshal::marshal_helper, *};

/// [TPM2.0 1.83] 30.2 TPM2_GetCapability (Command)
#[doc(alias = "TPM2_GetCapability")]
#[doc(alias = "GetCapability_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct GetCapability {
    pub capability: TpmCap,
    pub property: u32,
    pub property_count: u32,
}
/// [TPM2.0 1.83] 30.2 TPM2_GetCapability (Response)
#[doc(alias = "GetCapability_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct GetCapabilityRsp<'a> {
    pub more_data: bool,
    pub capability_data: TpmsCapabilityData<'a>,
}

impl Command for GetCapability {
    const CMD_CODE: TpmCc = TpmCc::GetCapability;
    type Handles = [EntityHandle<'static>; 0];
    type Response<'a> = GetCapabilityRsp<'a>;
    fn handles(&self) -> Self::Handles {
        []
    }
}
impl Marshal for GetCapability {
    const MAX_SIZE: usize = TpmCap::MAX_SIZE + u32::MAX_SIZE + u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.capability, dst, 0);
        let count = marshal_helper(&self.property, dst, count);
        marshal_helper(&self.property_count, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for GetCapability {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            capability: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            property: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
            property_count: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(3))?,
        })
    }
}

impl Response for GetCapabilityRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for GetCapabilityRsp<'_> {
    const MAX_SIZE: usize = bool::MAX_SIZE + TpmsCapabilityData::MAX_SIZE;
    type MaxBuffer = [u8; GetCapabilityRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.more_data, dst, 0);
        marshal_helper(&self.capability_data, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for GetCapabilityRsp<'a> {
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            more_data: Unmarshal::unmarshal(src)?,
            capability_data: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 30.3 TPM2_TestParms (Command)
#[doc(alias = "TPM2_TestParms")]
#[doc(alias = "TestParms_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct TestParms {
    pub parameters: TpmtPublicParms,
}

impl Command for TestParms {
    const CMD_CODE: TpmCc = TpmCc::TestParms;
    type Handles = [EntityHandle<'static>; 0];
    type Response<'a> = ();
    fn handles(&self) -> Self::Handles {
        []
    }
}
impl Marshal for TestParms {
    const MAX_SIZE: usize = TpmtPublicParms::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.parameters.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for TestParms {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            parameters: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
        })
    }
}

/// [TPM2.0 1.83] 30.4 TPM2_SetCapability (Command)
#[doc(alias = "TPM2_SetCapability")]
#[doc(alias = "SetCapability_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SetCapability<'a> {
    pub auth_handle: Handle,
    pub set_capability_data: Tpm2bSetCapabilityData<'a>,
}

impl Command for SetCapability<'_> {
    const CMD_CODE: TpmCc = TpmCc::SetCapability;
    type Handles = [EntityHandle<'static>; 1];
    type Response<'a> = ();
    fn handles(&self) -> Self::Handles {
        [EntityHandle::Handle(self.auth_handle)]
    }
}
impl Marshal for SetCapability<'_> {
    const MAX_SIZE: usize = Tpm2bSetCapabilityData::MAX_SIZE;
    type MaxBuffer = [u8; SetCapability::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.set_capability_data.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for SetCapability<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[auth_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            auth_handle: auth_handle.try_into()?,
            set_capability_data: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
        })
    }
}
