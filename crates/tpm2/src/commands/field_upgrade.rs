//! TPM 2.0 Field Upgrade Commands
//!
//! This module implements the "Field Upgrade" commands defined in
//! **Section 27** of the TPM 2.0 Specification.
use super::{
    Command, Response, UnmarshalCommand, UnmarshalResponse, try_from_entity_handle,
    unmarshal_handle, unmarshal_parameter,
};
use crate::{
    errors::{TpmRc, UnmarshalError},
    marshal::marshal_helper,
    *,
};

/// TPM2_FieldUpgradeStart (Command)
#[doc(alias = "TPM2_FieldUpgradeStart")]
#[doc(alias = "FieldUpgradeStart_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct FieldUpgradeStart<'a> {
    pub authorization: Handle,
    pub key_handle: ObjectHandle<'a>,
    pub fu_digest: Tpm2bDigest<'a>,
    pub manifest_signature: TpmtSignature<'a>,
}

impl Command for FieldUpgradeStart<'_> {
    const CMD_CODE: TpmCc = TpmCc::FieldUpgradeStart;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [
            EntityHandle::Handle(self.authorization),
            self.key_handle.into(),
        ]
    }
    type Response<'a> = ();
}
impl Marshal for FieldUpgradeStart<'_> {
    const MAX_SIZE: usize = Tpm2bDigest::MAX_SIZE + TpmtSignature::MAX_SIZE;
    type MaxBuffer = [u8; FieldUpgradeStart::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.fu_digest, dst, 0);
        marshal_helper(&self.manifest_signature, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for FieldUpgradeStart<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_platform))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_object))?,
        ])
    }
    fn unmarshal(
        &[authorization, key_handle]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            authorization: try_from_entity_handle::<1, _>(authorization)?,
            key_handle: try_from_entity_handle::<2, _>(key_handle)?,
            fu_digest: unmarshal_parameter::<1, _>(src, None)?,
            manifest_signature: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

/// TPM2_FieldUpgradeData (Command)
#[doc(alias = "TPM2_FieldUpgradeData")]
#[doc(alias = "FieldUpgradeData_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct FieldUpgradeData<'a> {
    pub fu_data: Tpm2bMaxBuffer<'a>,
}
/// TPM2_FieldUpgradeData (Response)
#[doc(alias = "FieldUpgradeData_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct FieldUpgradeDataRsp<'a> {
    pub next_digest: Option<TpmtHa<'a>>,
    pub first_digest: TpmtHa<'a>,
}

impl Command for FieldUpgradeData<'_> {
    const CMD_CODE: TpmCc = TpmCc::FieldUpgradeData;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = FieldUpgradeDataRsp<'a>;
}
impl Marshal for FieldUpgradeData<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE;
    type MaxBuffer = [u8; FieldUpgradeData::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.fu_data.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for FieldUpgradeData<'a> {
    fn unmarshal_handles(_: &mut &'a [u8]) -> Result<[Handle; 0], TpmRc> {
        Ok([])
    }
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            fu_data: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

impl Response for FieldUpgradeDataRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for FieldUpgradeDataRsp<'_> {
    const MAX_SIZE: usize = <Option<TpmtHa>>::MAX_SIZE + TpmtHa::MAX_SIZE;
    type MaxBuffer = [u8; FieldUpgradeDataRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.next_digest, dst, 0);
        marshal_helper(&self.first_digest, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for FieldUpgradeDataRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            next_digest: Unmarshal::unmarshal(src)?,
            first_digest: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_FirmwareRead (Command)
#[doc(alias = "TPM2_FirmwareRead")]
#[doc(alias = "FirmwareRead_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct FirmwareRead {
    pub sequence_number: u32,
}
/// TPM2_FirmwareRead (Response)
#[doc(alias = "FirmwareRead_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct FirmwareReadRsp<'a> {
    pub fu_data: Tpm2bMaxBuffer<'a>,
}

impl Command for FirmwareRead {
    const CMD_CODE: TpmCc = TpmCc::FirmwareRead;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = FirmwareReadRsp<'a>;
}
impl Marshal for FirmwareRead {
    const MAX_SIZE: usize = u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.sequence_number.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for FirmwareRead {
    fn unmarshal_handles(_: &mut &'a [u8]) -> Result<[Handle; 0], TpmRc> {
        Ok([])
    }
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            sequence_number: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

impl Response for FirmwareReadRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for FirmwareReadRsp<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE;
    type MaxBuffer = [u8; FirmwareReadRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.fu_data.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for FirmwareReadRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            fu_data: Unmarshal::unmarshal(src)?,
        })
    }
}
