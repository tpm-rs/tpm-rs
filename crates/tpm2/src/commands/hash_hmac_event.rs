//! TPM 2.0 Hash/HMAC/Event Sequences Commands
//!
//! This module implements the "Hash/HMAC/Event Sequences" commands defined in
//! **Section 17** of the TPM 2.0 Specification.
//!
//! These commands support streaming operations for hashing, HMAC calculation,
//! signing or signature verification, or adding events to a PCR bank.
use super::{Command, Response, UnmarshalCommand, UnmarshalResponse};
use crate::{errors::UnmarshalError, marshal::marshal_helper, *};

/// [TPM2.0 1.83] 17.2 TPM2_HMAC_Start (Command)
///
/// This type also serves `TPM2_MAC_Start` (17.3), which shares its command code
/// (`0x0000015B`); `hash_alg` is `TPMI_ALG_HASH+` rather than `TPMI_ALG_MAC_SCHEME+`.
#[doc(alias = "TPM2_HMAC_Start")]
#[doc(alias = "HMAC_Start_In")]
#[doc(alias = "TPM2_MAC_Start")]
#[doc(alias = "MAC_Start_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct HMACStart<'a> {
    pub handle: ObjectHandle<'a>,
    pub auth: Tpm2bAuth<'a>,
    pub hash_alg: Option<TpmiAlgHash>,
}
/// [TPM2.0 1.83] 17.2 TPM2_HMAC_Start (Response)
#[doc(alias = "HMAC_Start_Out")]
#[doc(alias = "MAC_Start_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct HMACStartRsp {
    pub sequence_handle: SequenceHandle,
}

impl<'a> Command for HMACStart<'a> {
    const CMD_CODE: TpmCc = TpmCc::HMACStart;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = HMACStartRsp;
    fn handles(&self) -> Self::Handles {
        [self.handle.into()]
    }
}
impl Marshal for HMACStart<'_> {
    const MAX_SIZE: usize = Tpm2bAuth::MAX_SIZE + <Option<TpmiAlgHash>>::MAX_SIZE;
    type MaxBuffer = [u8; HMACStart::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.auth, dst, 0);
        marshal_helper(&self.hash_alg, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for HMACStart<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            handle: handle.try_into()?,
            auth: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            hash_alg: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
        })
    }
}

impl Response for HMACStartRsp {
    type Handle = Handle;
    fn handle(&self) -> Handle {
        self.sequence_handle.0
    }
}
impl Marshal for HMACStartRsp {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalResponse<'a> for HMACStartRsp {
    fn unmarshal_response(
        sequence_handle: Handle,
        _: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        Ok(Self {
            sequence_handle: SequenceHandle(sequence_handle),
        })
    }
}

/// [TPM2.0 1.83] 17.3 TPM2_MAC_Start (Command)
///
/// `TPM2_MAC_Start` shares its command code with `TPM2_HMAC_Start` ([`HMACStart`]); a TPM
/// implements one of them (a TPM with `TPM_ALG_CMAC` implements `TPM2_MAC_Start`). Its last
/// parameter `inScheme` is a `TPMI_ALG_MAC_SCHEME+` rather than a `TPMI_ALG_HASH+`. The response
/// has the layout of [`HMACStartRsp`].
#[doc(alias = "TPM2_MAC_Start")]
#[doc(alias = "MAC_Start_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct MACStart<'a> {
    pub handle: ObjectHandle<'a>,
    pub auth: Tpm2bAuth<'a>,
    pub in_scheme: Option<TpmiAlgMacScheme>,
}

impl<'a> Command for MACStart<'a> {
    const CMD_CODE: TpmCc = TpmCc::MACStart;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = HMACStartRsp;
    fn handles(&self) -> Self::Handles {
        [self.handle.into()]
    }
}
impl Marshal for MACStart<'_> {
    const MAX_SIZE: usize = Tpm2bAuth::MAX_SIZE + <Option<TpmiAlgMacScheme>>::MAX_SIZE;
    type MaxBuffer = [u8; MACStart::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.auth, dst, 0);
        marshal_helper(&self.in_scheme, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for MACStart<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            handle: handle.try_into()?,
            auth: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            in_scheme: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
        })
    }
}

/// [TPM2.0 1.83] 17.4 TPM2_HashSequenceStart (Command)
#[doc(alias = "TPM2_HashSequenceStart")]
#[doc(alias = "HashSequenceStart_In")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct HashSequenceStart<'a> {
    pub auth: Tpm2bAuth<'a>,
    pub hash_alg: Option<TpmiAlgHash>,
}
/// [TPM2.0 1.83] 17.4 TPM2_HashSequenceStart (Response)
#[doc(alias = "HashSequenceStart_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct HashSequenceStartRsp {
    pub sequence_handle: SequenceHandle,
}

impl<'a> Command for HashSequenceStart<'a> {
    const CMD_CODE: TpmCc = TpmCc::HashSequenceStart;
    type Handles = [EntityHandle<'a>; 0];
    type Response<'r> = HashSequenceStartRsp;
    fn handles(&self) -> Self::Handles {
        []
    }
}
impl Marshal for HashSequenceStart<'_> {
    const MAX_SIZE: usize = Tpm2bAuth::MAX_SIZE + <Option<TpmiAlgHash>>::MAX_SIZE;
    type MaxBuffer = [u8; HashSequenceStart::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.auth, dst, 0);
        marshal_helper(&self.hash_alg, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for HashSequenceStart<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            auth: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            hash_alg: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
        })
    }
}

impl Response for HashSequenceStartRsp {
    type Handle = Handle;
    fn handle(&self) -> Handle {
        self.sequence_handle.0
    }
}
impl Marshal for HashSequenceStartRsp {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalResponse<'a> for HashSequenceStartRsp {
    fn unmarshal_response(
        sequence_handle: Handle,
        _: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        Ok(Self {
            sequence_handle: SequenceHandle(sequence_handle),
        })
    }
}

/// [TPM2.0 1.83] 17.5 TPM2_SignSequenceStart (Command)
#[doc(alias = "TPM2_SignSequenceStart")]
#[doc(alias = "SignSequenceStart_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SignSequenceStart<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub auth: Tpm2bAuth<'a>,
    pub context: Tpm2bSignatureCtx<'a>,
}
/// [TPM2.0 1.83] 17.5 TPM2_SignSequenceStart (Response)
#[doc(alias = "SignSequenceStart_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SignSequenceStartRsp {
    pub sequence_handle: SequenceHandle,
}

impl<'a> Command for SignSequenceStart<'a> {
    const CMD_CODE: TpmCc = TpmCc::SignSequenceStart;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = SignSequenceStartRsp;
    fn handles(&self) -> Self::Handles {
        [self.key_handle.into()]
    }
}
impl Marshal for SignSequenceStart<'_> {
    const MAX_SIZE: usize = Tpm2bAuth::MAX_SIZE + Tpm2bSignatureCtx::MAX_SIZE;
    type MaxBuffer = [u8; SignSequenceStart::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.auth, dst, 0);
        marshal_helper(&self.context, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for SignSequenceStart<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[key_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            key_handle: key_handle.try_into()?,
            auth: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            context: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
        })
    }
}

impl Response for SignSequenceStartRsp {
    type Handle = Handle;
    fn handle(&self) -> Handle {
        self.sequence_handle.0
    }
}
impl Marshal for SignSequenceStartRsp {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalResponse<'a> for SignSequenceStartRsp {
    fn unmarshal_response(
        sequence_handle: Handle,
        _: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        Ok(Self {
            sequence_handle: SequenceHandle(sequence_handle),
        })
    }
}

/// [TPM2.0 1.83] 17.6 TPM2_VerifySequenceStart (Command)
#[doc(alias = "TPM2_VerifySequenceStart")]
#[doc(alias = "VerifySequenceStart_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct VerifySequenceStart<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub auth: Tpm2bAuth<'a>,
    pub hint: Tpm2bSignatureHint<'a>,
    pub context: Tpm2bSignatureCtx<'a>,
}
/// [TPM2.0 1.83] 17.6 TPM2_VerifySequenceStart (Response)
#[doc(alias = "VerifySequenceStart_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct VerifySequenceStartRsp {
    pub sequence_handle: SequenceHandle,
}

impl<'a> Command for VerifySequenceStart<'a> {
    const CMD_CODE: TpmCc = TpmCc::VerifySequenceStart;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = VerifySequenceStartRsp;
    fn handles(&self) -> Self::Handles {
        [self.key_handle.into()]
    }
}
impl Marshal for VerifySequenceStart<'_> {
    const MAX_SIZE: usize =
        Tpm2bAuth::MAX_SIZE + Tpm2bSignatureHint::MAX_SIZE + Tpm2bSignatureCtx::MAX_SIZE;
    type MaxBuffer = [u8; VerifySequenceStart::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.auth, dst, 0);
        let count = marshal_helper(&self.hint, dst, count);
        marshal_helper(&self.context, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for VerifySequenceStart<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[key_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            key_handle: key_handle.try_into()?,
            auth: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            hint: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
            context: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(3))?,
        })
    }
}

impl Response for VerifySequenceStartRsp {
    type Handle = Handle;
    fn handle(&self) -> Handle {
        self.sequence_handle.0
    }
}
impl Marshal for VerifySequenceStartRsp {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalResponse<'a> for VerifySequenceStartRsp {
    fn unmarshal_response(
        sequence_handle: Handle,
        _: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        Ok(Self {
            sequence_handle: SequenceHandle(sequence_handle),
        })
    }
}

/// [TPM2.0 1.83] 17.7 TPM2_SequenceUpdate (Command)
#[doc(alias = "TPM2_SequenceUpdate")]
#[doc(alias = "SequenceUpdate_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SequenceUpdate<'a> {
    pub sequence_handle: SequenceHandle,
    pub buffer: Tpm2bMaxBuffer<'a>,
}

impl<'a> Command for SequenceUpdate<'a> {
    const CMD_CODE: TpmCc = TpmCc::SequenceUpdate;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = ();
    fn handles(&self) -> Self::Handles {
        [self.sequence_handle.into()]
    }
}
impl Marshal for SequenceUpdate<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE;
    type MaxBuffer = [u8; SequenceUpdate::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.buffer.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for SequenceUpdate<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[sequence_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            sequence_handle: sequence_handle.try_into()?,
            buffer: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
        })
    }
}

/// [TPM2.0 1.83] 17.8 TPM2_SequenceComplete (Command)
#[doc(alias = "TPM2_SequenceComplete")]
#[doc(alias = "SequenceComplete_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SequenceComplete<'a> {
    pub sequence_handle: SequenceHandle,
    pub buffer: Tpm2bMaxBuffer<'a>,
    pub hierarchy: Handle,
}
/// [TPM2.0 1.83] 17.8 TPM2_SequenceComplete (Response)
#[doc(alias = "SequenceComplete_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SequenceCompleteRsp<'a> {
    pub result: Tpm2bDigest<'a>,
    pub validation: TpmtTkHashcheck<'a>,
}

impl<'a> Command for SequenceComplete<'a> {
    const CMD_CODE: TpmCc = TpmCc::SequenceComplete;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = SequenceCompleteRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.sequence_handle.into()]
    }
}
impl Marshal for SequenceComplete<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE + Handle::MAX_SIZE;
    type MaxBuffer = [u8; SequenceComplete::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.buffer, dst, 0);
        marshal_helper(&self.hierarchy, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for SequenceComplete<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[sequence_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            sequence_handle: sequence_handle.try_into()?,
            buffer: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            // `hierarchy` is a `TPMI_RH_HIERARCHY+` parameter.
            hierarchy: TpmiRhHierarchy::unmarshal(src)
                .map_err(|e| e.in_parameter(2))?
                .0,
        })
    }
}

impl Response for SequenceCompleteRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for SequenceCompleteRsp<'_> {
    const MAX_SIZE: usize = Tpm2bDigest::MAX_SIZE + TpmtTkHashcheck::MAX_SIZE;
    type MaxBuffer = [u8; SequenceCompleteRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.result, dst, 0);
        marshal_helper(&self.validation, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for SequenceCompleteRsp<'a> {
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            result: Unmarshal::unmarshal(src)?,
            validation: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 17.9 TPM2_EventSequenceComplete (Command)
#[doc(alias = "TPM2_EventSequenceComplete")]
#[doc(alias = "EventSequenceComplete_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct EventSequenceComplete<'a> {
    pub pcr_handle: Handle,
    pub sequence_handle: SequenceHandle,
    pub buffer: Tpm2bMaxBuffer<'a>,
}
/// [TPM2.0 1.83] 17.9 TPM2_EventSequenceComplete (Response)
#[doc(alias = "EventSequenceComplete_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct EventSequenceCompleteRsp<'a> {
    pub results: TpmlDigestValues<'a>,
}

impl<'a> Command for EventSequenceComplete<'a> {
    const CMD_CODE: TpmCc = TpmCc::EventSequenceComplete;
    type Handles = [EntityHandle<'a>; 2];
    type Response<'r> = EventSequenceCompleteRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [
            EntityHandle::Handle(self.pcr_handle),
            self.sequence_handle.into(),
        ]
    }
}
impl Marshal for EventSequenceComplete<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE;
    type MaxBuffer = [u8; EventSequenceComplete::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.buffer.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for EventSequenceComplete<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[pcr_handle, sequence_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            pcr_handle: pcr_handle.try_into()?,
            sequence_handle: sequence_handle.try_into()?,
            buffer: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
        })
    }
}

impl Response for EventSequenceCompleteRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for EventSequenceCompleteRsp<'_> {
    const MAX_SIZE: usize = TpmlDigestValues::MAX_SIZE;
    type MaxBuffer = [u8; EventSequenceCompleteRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.results.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for EventSequenceCompleteRsp<'a> {
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            results: Unmarshal::unmarshal(src)?,
        })
    }
}
