//! TPM 2.0 Field Upgrade Commands
//!
//! This module implements the "Field Upgrade" commands defined in
//! **Section 27** of the TPM 2.0 Specification.
//!
//! These commands provide a mechanism to safely upgrade TPM firmware
//! and retrieve testing/firmware parameters.
//!
//! Each command includes its corresponding request parameters, handle list,
//! response parameters, and [`Command`] trait implementation.
use super::{Command, Response, UnmarshalCommand, UnmarshalResponse};
use crate::{errors::UnmarshalError, marshal::marshal_helper, *};

/// [TPM2.0 1.83] 27.2 TPM2_FieldUpgradeStart (Command)
#[doc(alias = "TPM2_FieldUpgradeStart")]
#[doc(alias = "FieldUpgradeStart_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct FieldUpgradeStart<'a> {
    pub authorization: Handle,
    pub key_handle: ObjectHandle<'a>,
    pub fu_digest: Tpm2bDigest<'a>,
    pub manifest_signature: TpmtSignature<'a>,
}

impl<'a> Command for FieldUpgradeStart<'a> {
    const CMD_CODE: TpmCc = TpmCc::FieldUpgradeStart;
    type Handles = [EntityHandle<'a>; 2];
    type Response<'r> = ();
    fn handles(&self) -> Self::Handles {
        [
            EntityHandle::Handle(self.authorization),
            self.key_handle.into(),
        ]
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[authorization, key_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            authorization: authorization.try_into()?,
            key_handle: key_handle.try_into()?,
            fu_digest: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            manifest_signature: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
        })
    }
}

/// [TPM2.0 1.83] 27.3 TPM2_FieldUpgradeData (Command)
#[doc(alias = "TPM2_FieldUpgradeData")]
#[doc(alias = "FieldUpgradeData_In")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct FieldUpgradeData<'a> {
    pub fu_data: Tpm2bMaxBuffer<'a>,
}
/// [TPM2.0 1.83] 27.3 TPM2_FieldUpgradeData (Response)
#[doc(alias = "FieldUpgradeData_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct FieldUpgradeDataRsp<'a> {
    /// Tagged digest of the next block (`TPMT_HA+`); `None` (`TPM_ALG_NULL`)
    /// if the field upgrade is complete.
    pub next_digest: Option<TpmtHa<'a>>,
    /// Tagged digest of the first block of the sequence.
    pub first_digest: TpmtHa<'a>,
}

impl<'a> Command for FieldUpgradeData<'a> {
    const CMD_CODE: TpmCc = TpmCc::FieldUpgradeData;
    type Handles = [EntityHandle<'a>; 0];
    type Response<'r> = FieldUpgradeDataRsp<'r>;
    fn handles(&self) -> Self::Handles {
        []
    }
}
impl Marshal for FieldUpgradeData<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE;
    type MaxBuffer = [u8; FieldUpgradeData::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.fu_data.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for FieldUpgradeData<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            fu_data: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            next_digest: Unmarshal::unmarshal(src)?,
            first_digest: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 27.4 TPM2_FirmwareRead (Command)
#[doc(alias = "TPM2_FirmwareRead")]
#[doc(alias = "FirmwareRead_In")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct FirmwareRead {
    pub sequence_number: u32,
}
/// [TPM2.0 1.83] 27.4 TPM2_FirmwareRead (Response)
#[doc(alias = "FirmwareRead_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct FirmwareReadRsp<'a> {
    pub fu_data: Tpm2bMaxBuffer<'a>,
}

impl Command for FirmwareRead {
    const CMD_CODE: TpmCc = TpmCc::FirmwareRead;
    type Handles = [EntityHandle<'static>; 0];
    type Response<'a> = FirmwareReadRsp<'a>;
    fn handles(&self) -> Self::Handles {
        []
    }
}
impl Marshal for FirmwareRead {
    const MAX_SIZE: usize = u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.sequence_number.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for FirmwareRead {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            sequence_number: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            fu_data: Unmarshal::unmarshal(src)?,
        })
    }
}
