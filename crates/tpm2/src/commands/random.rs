//! TPM 2.0 Random Number Generator Commands
//!
//! This module implements the "Random Number Generator" commands defined in
//! **Section 16** of the TPM 2.0 Specification.
//!
//! These commands allow drawing entropy/random bytes from the TPM and stirring external
//! entropy back into the state.
//!
//! Each command includes its corresponding request parameters, handle list,
//! response parameters, and [`Command`] trait implementation.
use super::{Command, Response, UnmarshalCommand, UnmarshalResponse, unmarshal_parameter};
use crate::{
    errors::{TpmRc, UnmarshalError},
    *,
};

/// TPM2_GetRandom (Command)
#[doc(alias = "TPM2_GetRandom")]
#[doc(alias = "GetRandom_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct GetRandom {
    pub bytes_requested: u16,
}
/// TPM2_GetRandom (Response)
#[doc(alias = "GetRandom_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct GetRandomRsp<'a> {
    pub random_bytes: Tpm2bDigest<'a>,
}

impl Command for GetRandom {
    const CMD_CODE: TpmCc = TpmCc::GetRandom;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = GetRandomRsp<'a>;
}
impl Marshal for GetRandom {
    const MAX_SIZE: usize = u16::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.bytes_requested.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for GetRandom {
    fn unmarshal_handles(_: &mut &'a [u8]) -> Result<[Handle; 0], TpmRc> {
        Ok([])
    }
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            bytes_requested: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

impl Response for GetRandomRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for GetRandomRsp<'_> {
    const MAX_SIZE: usize = Tpm2bDigest::MAX_SIZE;
    type MaxBuffer = [u8; GetRandomRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.random_bytes.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for GetRandomRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            random_bytes: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_StirRandom (Command)
#[doc(alias = "TPM2_StirRandom")]
#[doc(alias = "StirRandom_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct StirRandom<'a> {
    pub in_data: Tpm2bSensitiveData<'a>,
}

impl Command for StirRandom<'_> {
    const CMD_CODE: TpmCc = TpmCc::StirRandom;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = ();
}
impl Marshal for StirRandom<'_> {
    const MAX_SIZE: usize = Tpm2bSensitiveData::MAX_SIZE;
    type MaxBuffer = [u8; StirRandom::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.in_data.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for StirRandom<'a> {
    fn unmarshal_handles(_: &mut &'a [u8]) -> Result<[Handle; 0], TpmRc> {
        Ok([])
    }
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            in_data: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}
