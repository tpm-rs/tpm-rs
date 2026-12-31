//! TPM 2.0 Integrity Collection (PCR) Commands
//!
//! This module implements the "Integrity Collection (PCR)" commands defined in
//! **Section 22** of the TPM 2.0 Specification.
use super::{
    Command, Response, UnmarshalCommand, UnmarshalResponse, try_from_entity_handle,
    unmarshal_handle, unmarshal_parameter,
};
use crate::{
    errors::{TpmRc, UnmarshalError},
    marshal::marshal_helper,
    *,
};

/// TPM2_PCR_Extend (Command)
#[doc(alias = "TPM2_PCR_Extend")]
#[doc(alias = "PCR_Extend_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct PCRExtend<'a> {
    pub pcr_handle: Handle,
    pub digests: TpmlDigestValues<'a>,
}

impl Command for PCRExtend<'_> {
    const CMD_CODE: TpmCc = TpmCc::PCRExtend;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.pcr_handle)]
    }
    type Response<'a> = ();
}
impl Marshal for PCRExtend<'_> {
    const MAX_SIZE: usize = TpmlDigestValues::MAX_SIZE;
    type MaxBuffer = [u8; PCRExtend::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.digests.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for PCRExtend<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_pcr_or_null)?])
    }
    fn unmarshal(&[pcr_handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            pcr_handle: try_from_entity_handle::<1, _>(pcr_handle)?,
            digests: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

/// TPM2_PCR_Event (Command)
#[doc(alias = "TPM2_PCR_Event")]
#[doc(alias = "PCR_Event_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct PCREvent<'a> {
    pub pcr_handle: Handle,
    pub event_data: Tpm2bEvent<'a>,
}
/// TPM2_PCR_Event (Response)
#[doc(alias = "PCR_Event_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct PCREventRsp<'a> {
    pub digests: TpmlDigestValues<'a>,
}

impl Command for PCREvent<'_> {
    const CMD_CODE: TpmCc = TpmCc::PCREvent;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.pcr_handle)]
    }
    type Response<'a> = PCREventRsp<'a>;
}
impl Marshal for PCREvent<'_> {
    const MAX_SIZE: usize = Tpm2bEvent::MAX_SIZE;
    type MaxBuffer = [u8; PCREvent::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.event_data.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for PCREvent<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_pcr_or_null)?])
    }
    fn unmarshal(&[pcr_handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            pcr_handle: try_from_entity_handle::<1, _>(pcr_handle)?,
            event_data: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

impl Response for PCREventRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for PCREventRsp<'_> {
    const MAX_SIZE: usize = TpmlDigestValues::MAX_SIZE;
    type MaxBuffer = [u8; PCREventRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.digests.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for PCREventRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            digests: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_PCR_Read (Command)
#[doc(alias = "TPM2_PCR_Read")]
#[doc(alias = "PCR_Read_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct PCRRead {
    pub pcr_selection_in: TpmlPcrSelection,
}
/// TPM2_PCR_Read (Response)
#[doc(alias = "PCR_Read_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct PCRReadRsp<'a> {
    pub pcr_update_counter: u32,
    pub pcr_selection_out: TpmlPcrSelection,
    pub pcr_values: TpmlDigest<'a>,
}

impl Command for PCRRead {
    const CMD_CODE: TpmCc = TpmCc::PCRRead;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = PCRReadRsp<'a>;
}
impl Marshal for PCRRead {
    const MAX_SIZE: usize = TpmlPcrSelection::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.pcr_selection_in.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for PCRRead {
    fn unmarshal_handles(_: &mut &[u8]) -> Result<[Handle; 0], TpmRc> {
        Ok([])
    }
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            pcr_selection_in: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

impl Response for PCRReadRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for PCRReadRsp<'_> {
    const MAX_SIZE: usize = u32::MAX_SIZE + TpmlPcrSelection::MAX_SIZE + TpmlDigest::MAX_SIZE;
    type MaxBuffer = [u8; PCRReadRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.pcr_update_counter, dst, 0);
        let count = marshal_helper(&self.pcr_selection_out, dst, count);
        marshal_helper(&self.pcr_values, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for PCRReadRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            pcr_update_counter: Unmarshal::unmarshal(src)?,
            pcr_selection_out: Unmarshal::unmarshal(src)?,
            pcr_values: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_PCR_Allocate (Command)
#[doc(alias = "TPM2_PCR_Allocate")]
#[doc(alias = "PCR_Allocate_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct PCRAllocate {
    pub auth_handle: Handle,
    pub pcr_allocation: TpmlPcrSelection,
}
/// TPM2_PCR_Allocate (Response)
#[doc(alias = "PCR_Allocate_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct PCRAllocateRsp {
    pub allocation_success: bool,
    pub max_pcr: u32,
    pub size_needed: u32,
    pub size_available: u32,
}

impl Command for PCRAllocate {
    const CMD_CODE: TpmCc = TpmCc::PCRAllocate;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth_handle)]
    }
    type Response<'a> = PCRAllocateRsp;
}
impl Marshal for PCRAllocate {
    const MAX_SIZE: usize = TpmlPcrSelection::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.pcr_allocation.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for PCRAllocate {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_platform)?])
    }
    fn unmarshal(
        &[auth_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle: try_from_entity_handle::<1, _>(auth_handle)?,
            pcr_allocation: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

impl Response for PCRAllocateRsp {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for PCRAllocateRsp {
    const MAX_SIZE: usize = bool::MAX_SIZE + u32::MAX_SIZE + u32::MAX_SIZE + u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.allocation_success, dst, 0);
        let count = marshal_helper(&self.max_pcr, dst, count);
        let count = marshal_helper(&self.size_needed, dst, count);
        marshal_helper(&self.size_available, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for PCRAllocateRsp {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            allocation_success: Unmarshal::unmarshal(src)?,
            max_pcr: Unmarshal::unmarshal(src)?,
            size_needed: Unmarshal::unmarshal(src)?,
            size_available: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_PCR_Reset (Command)
#[doc(alias = "TPM2_PCR_Reset")]
#[doc(alias = "PCR_Reset_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct PCRReset {
    pub pcr_handle: Handle,
}

impl Command for PCRReset {
    const CMD_CODE: TpmCc = TpmCc::PCRReset;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.pcr_handle)]
    }
    type Response<'a> = ();
}
impl Marshal for PCRReset {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for PCRReset {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_pcr)?])
    }
    fn unmarshal(&[pcr_handle]: &[EntityHandle<'a>; 1], _: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            pcr_handle: try_from_entity_handle::<1, _>(pcr_handle)?,
        })
    }
}
