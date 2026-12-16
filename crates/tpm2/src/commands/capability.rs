//! TPM 2.0 Capability Commands
//!
//! This module implements the "Capability Commands" commands defined in
//! **Section 30** of the TPM 2.0 Specification.
use super::{Command, Response, UnmarshalCommand, UnmarshalResponse, unmarshal_parameter};
use crate::{
    errors::{TpmRc, UnmarshalError},
    marshal::marshal_helper,
    *,
};

/// TPM2_GetCapability (Command)
#[doc(alias = "TPM2_GetCapability")]
#[doc(alias = "GetCapability_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct GetCapability {
    pub capability: TpmCap,
    pub property: u32,
    pub property_count: u32,
}
/// TPM2_GetCapability (Response)
#[doc(alias = "GetCapability_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct GetCapabilityRsp<'a> {
    pub more_data: bool,
    pub capability_data: TpmsCapabilityData<'a>,
}

impl Command for GetCapability {
    const CMD_CODE: TpmCc = TpmCc::GetCapability;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = GetCapabilityRsp<'a>;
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
    fn unmarshal_handles(_: &mut &'a [u8]) -> Result<[Handle; 0], TpmRc> {
        Ok([])
    }
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            capability: unmarshal_parameter::<1, _>(src, None)?,
            property: unmarshal_parameter::<2, _>(src, None)?,
            property_count: unmarshal_parameter::<3, _>(src, None)?,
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
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            more_data: Unmarshal::unmarshal(src)?,
            capability_data: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_TestParms (Command)
#[doc(alias = "TPM2_TestParms")]
#[doc(alias = "TestParms_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct TestParms {
    pub parameters: TpmtPublicParms,
}

impl Command for TestParms {
    const CMD_CODE: TpmCc = TpmCc::TestParms;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = ();
}
impl Marshal for TestParms {
    const MAX_SIZE: usize = TpmtPublicParms::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.parameters.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for TestParms {
    fn unmarshal_handles(_: &mut &'a [u8]) -> Result<[Handle; 0], TpmRc> {
        Ok([])
    }
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            parameters: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}
