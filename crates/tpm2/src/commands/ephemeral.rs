//! TPM 2.0 Ephemeral EC Keys Commands
//!
//! This module implements the "Ephemeral EC Keys" commands defined in
//! **Section 19** of the TPM 2.0 Specification.
use super::{
    Command, Response, UnmarshalCommand, UnmarshalResponse, try_from_entity_handle,
    unmarshal_handle, unmarshal_parameter,
};
use crate::{
    errors::{TpmRc, UnmarshalError},
    marshal::marshal_helper,
    *,
};

/// TPM2_Commit (Command)
#[doc(alias = "TPM2_Commit")]
#[doc(alias = "Commit_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Commit<'a> {
    pub sign_handle: ObjectHandle<'a>,
    pub p1: Tpm2bEccPoint<'a>,
    pub s2: Tpm2bSensitiveData<'a>,
    pub y2: Tpm2bEccParameter<'a>,
}
/// TPM2_Commit (Response)
#[doc(alias = "Commit_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct CommitRsp<'a> {
    pub k: Tpm2bEccPoint<'a>,
    pub l: Tpm2bEccPoint<'a>,
    pub e: Tpm2bEccPoint<'a>,
    pub counter: u16,
}

impl Command for Commit<'_> {
    const CMD_CODE: TpmCc = TpmCc::Commit;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.sign_handle.into()]
    }
    type Response<'a> = CommitRsp<'a>;
}
impl Marshal for Commit<'_> {
    const MAX_SIZE: usize =
        Tpm2bEccPoint::MAX_SIZE + Tpm2bSensitiveData::MAX_SIZE + Tpm2bEccParameter::MAX_SIZE;
    type MaxBuffer = [u8; Commit::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.p1, dst, 0);
        let count = marshal_helper(&self.s2, dst, count);
        marshal_helper(&self.y2, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for Commit<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_object))?])
    }
    fn unmarshal(
        &[sign_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            sign_handle: try_from_entity_handle::<1, _>(sign_handle)?,
            p1: unmarshal_parameter::<1, _>(src, None)?,
            s2: unmarshal_parameter::<2, _>(src, None)?,
            y2: unmarshal_parameter::<3, _>(src, None)?,
        })
    }
}

impl Response for CommitRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for CommitRsp<'_> {
    const MAX_SIZE: usize =
        Tpm2bEccPoint::MAX_SIZE + Tpm2bEccPoint::MAX_SIZE + Tpm2bEccPoint::MAX_SIZE + u16::MAX_SIZE;
    type MaxBuffer = [u8; CommitRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.k, dst, 0);
        let count = marshal_helper(&self.l, dst, count);
        let count = marshal_helper(&self.e, dst, count);
        marshal_helper(&self.counter, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for CommitRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            k: Unmarshal::unmarshal(src)?,
            l: Unmarshal::unmarshal(src)?,
            e: Unmarshal::unmarshal(src)?,
            counter: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_EC_Ephemeral (Command)
#[doc(alias = "TPM2_EC_Ephemeral")]
#[doc(alias = "EC_Ephemeral_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ECEphemeral {
    pub curve_id: TpmEccCurve,
}
/// TPM2_EC_Ephemeral (Response)
#[doc(alias = "EC_Ephemeral_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ECEphemeralRsp<'a> {
    pub q: Tpm2bEccPoint<'a>,
    pub counter: u16,
}

impl Command for ECEphemeral {
    const CMD_CODE: TpmCc = TpmCc::ECEphemeral;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = ECEphemeralRsp<'a>;
}
impl Marshal for ECEphemeral {
    const MAX_SIZE: usize = TpmEccCurve::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.curve_id.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for ECEphemeral {
    fn unmarshal_handles(_: &mut &'a [u8]) -> Result<[Handle; 0], TpmRc> {
        Ok([])
    }
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            curve_id: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

impl Response for ECEphemeralRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for ECEphemeralRsp<'_> {
    const MAX_SIZE: usize = Tpm2bEccPoint::MAX_SIZE + u16::MAX_SIZE;
    type MaxBuffer = [u8; ECEphemeralRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.q, dst, 0);
        marshal_helper(&self.counter, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for ECEphemeralRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            q: Unmarshal::unmarshal(src)?,
            counter: Unmarshal::unmarshal(src)?,
        })
    }
}
