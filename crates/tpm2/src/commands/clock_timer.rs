//! TPM 2.0 Clocks and Timers Commands
//!
//! This module implements the "Clocks and Timers" commands defined in
//! **Section 29** of the TPM 2.0 Specification.
use super::{
    Command, Response, UnmarshalCommand, UnmarshalResponse, try_from_entity_handle,
    unmarshal_handle, unmarshal_parameter,
};
use crate::{
    errors::{TpmRc, UnmarshalError},
    *,
};

/// TPM2_ReadClock (Command)
#[doc(alias = "TPM2_ReadClock")]
#[doc(alias = "ReadClock_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ReadClock;
/// TPM2_ReadClock (Response)
#[doc(alias = "ReadClock_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ReadClockRsp {
    pub current_time: TpmsTimeInfo,
}

impl Command for ReadClock {
    const CMD_CODE: TpmCc = TpmCc::ReadClock;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = ReadClockRsp;
}
impl Marshal for ReadClock {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for ReadClock {
    fn unmarshal_handles(_: &mut &'a [u8]) -> Result<[Handle; 0], TpmRc> {
        Ok([])
    }
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], _: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self)
    }
}

impl Response for ReadClockRsp {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for ReadClockRsp {
    const MAX_SIZE: usize = TpmsTimeInfo::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.current_time.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for ReadClockRsp {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            current_time: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_ClockSet (Command)
#[doc(alias = "TPM2_ClockSet")]
#[doc(alias = "ClockSet_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ClockSet {
    pub auth: Handle,
    pub new_time: u64,
}

impl Command for ClockSet {
    const CMD_CODE: TpmCc = TpmCc::ClockSet;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth)]
    }
    type Response<'a> = ();
}
impl Marshal for ClockSet {
    const MAX_SIZE: usize = u64::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.new_time.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for ClockSet {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(
            src,
            Some(Handle::validate_provision),
        )?])
    }
    fn unmarshal(&[auth]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            auth: try_from_entity_handle::<1, _>(auth)?,
            new_time: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

/// TPM2_ClockRateAdjust (Command)
#[doc(alias = "TPM2_ClockRateAdjust")]
#[doc(alias = "ClockRateAdjust_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ClockRateAdjust {
    pub auth: Handle,
    pub rate_adjust: TpmClockAdjust,
}

impl Command for ClockRateAdjust {
    const CMD_CODE: TpmCc = TpmCc::ClockRateAdjust;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth)]
    }
    type Response<'a> = ();
}
impl Marshal for ClockRateAdjust {
    const MAX_SIZE: usize = TpmClockAdjust::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.rate_adjust.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for ClockRateAdjust {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(
            src,
            Some(Handle::validate_provision),
        )?])
    }
    fn unmarshal(&[auth]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            auth: try_from_entity_handle::<1, _>(auth)?,
            rate_adjust: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

/// TPM2_ACT_SetTimeout (Command)
#[doc(alias = "TPM2_ACT_SetTimeout")]
#[doc(alias = "ACT_SetTimeout_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ACTSetTimeout {
    pub act_handle: Handle,
    pub start_timeout: u32,
}

impl Command for ACTSetTimeout {
    const CMD_CODE: TpmCc = TpmCc::ACTSetTimeout;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.act_handle)]
    }
    type Response<'a> = ();
}
impl Marshal for ACTSetTimeout {
    const MAX_SIZE: usize = u32::MAX_SIZE;
    type MaxBuffer = [u8; ACTSetTimeout::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.start_timeout.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for ACTSetTimeout {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_act))?])
    }
    fn unmarshal(&[act_handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            act_handle: try_from_entity_handle::<1, _>(act_handle)?,
            start_timeout: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}
