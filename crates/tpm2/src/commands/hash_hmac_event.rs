//! TPM 2.0 Hash/HMAC/Event Sequences Commands
//!
//! This module implements the "Hash/HMAC/Event Sequences" commands defined in
//! **Section 17** of the TPM 2.0 Specification.
use super::{
    Command, Response, UnmarshalCommand, UnmarshalResponse, try_from_entity_handle,
    unmarshal_handle, unmarshal_parameter,
};
use crate::{
    errors::{TpmRc, UnmarshalError},
    marshal::marshal_helper,
    *,
};

/// TPM2_HMAC_Start (Command)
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
/// TPM2_HMAC_Start (Response)
#[doc(alias = "HMAC_Start_Out")]
#[doc(alias = "MAC_Start_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct HMACStartRsp {
    pub sequence_handle: SequenceHandle,
}

impl Command for HMACStart<'_> {
    const CMD_CODE: TpmCc = TpmCc::HMACStart;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.handle.into()]
    }
    type Response<'a> = HMACStartRsp;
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
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(&[handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            handle: try_from_entity_handle::<1, _>(handle)?,
            auth: unmarshal_parameter::<1, _>(src, None)?,
            hash_alg: unmarshal_parameter::<2, _>(src, None)?,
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
    fn unmarshal(sequence_handle: Handle, _: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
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

impl Command for MACStart<'_> {
    const CMD_CODE: TpmCc = TpmCc::MACStart;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.handle.into()]
    }
    type Response<'a> = HMACStartRsp;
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
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(&[handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            handle: try_from_entity_handle::<1, _>(handle)?,
            auth: unmarshal_parameter::<1, _>(src, None)?,
            in_scheme: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

/// [TPM2.0 1.83] 17.4 TPM2_HashSequenceStart (Command)
#[doc(alias = "TPM2_HashSequenceStart")]
#[doc(alias = "HashSequenceStart_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct HashSequenceStart<'a> {
    pub auth: Tpm2bAuth<'a>,
    pub hash_alg: Option<TpmiAlgHash>,
}
/// TPM2_HashSequenceStart (Response)
#[doc(alias = "HashSequenceStart_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct HashSequenceStartRsp {
    pub sequence_handle: SequenceHandle,
}

impl Command for HashSequenceStart<'_> {
    const CMD_CODE: TpmCc = TpmCc::HashSequenceStart;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = HashSequenceStartRsp;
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
    fn unmarshal_handles(_: &mut &[u8]) -> Result<[Handle; 0], TpmRc> {
        Ok([])
    }
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            auth: unmarshal_parameter::<1, _>(src, None)?,
            hash_alg: unmarshal_parameter::<2, _>(src, None)?,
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
    fn unmarshal(sequence_handle: Handle, _: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            sequence_handle: SequenceHandle(sequence_handle),
        })
    }
}

/// TPM2_SignSequenceStart (Command)
#[doc(alias = "TPM2_SignSequenceStart")]
#[doc(alias = "SignSequenceStart_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SignSequenceStart<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub auth: Tpm2bAuth<'a>,
    pub context: Tpm2bSignatureCtx<'a>,
}
/// TPM2_SignSequenceStart (Response)
#[doc(alias = "SignSequenceStart_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SignSequenceStartRsp {
    pub sequence_handle: SequenceHandle,
}

impl Command for SignSequenceStart<'_> {
    const CMD_CODE: TpmCc = TpmCc::SignSequenceStart;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.key_handle.into()]
    }
    type Response<'a> = SignSequenceStartRsp;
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
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(&[key_handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            key_handle: try_from_entity_handle::<1, _>(key_handle)?,
            auth: unmarshal_parameter::<1, _>(src, None)?,
            context: unmarshal_parameter::<2, _>(src, None)?,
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
    fn unmarshal(sequence_handle: Handle, _: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            sequence_handle: SequenceHandle(sequence_handle),
        })
    }
}

/// TPM2_VerifySequenceStart (Command)
#[doc(alias = "TPM2_VerifySequenceStart")]
#[doc(alias = "VerifySequenceStart_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct VerifySequenceStart<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub auth: Tpm2bAuth<'a>,
    pub hint: Tpm2bSignatureHint<'a>,
    pub context: Tpm2bSignatureCtx<'a>,
}
/// TPM2_VerifySequenceStart (Response)
#[doc(alias = "VerifySequenceStart_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct VerifySequenceStartRsp {
    pub sequence_handle: SequenceHandle,
}

impl Command for VerifySequenceStart<'_> {
    const CMD_CODE: TpmCc = TpmCc::VerifySequenceStart;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.key_handle.into()]
    }
    type Response<'a> = VerifySequenceStartRsp;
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
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(&[key_handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            key_handle: try_from_entity_handle::<1, _>(key_handle)?,
            auth: unmarshal_parameter::<1, _>(src, None)?,
            hint: unmarshal_parameter::<2, _>(src, None)?,
            context: unmarshal_parameter::<3, _>(src, None)?,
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
    fn unmarshal(sequence_handle: Handle, _: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            sequence_handle: SequenceHandle(sequence_handle),
        })
    }
}

/// TPM2_SequenceUpdate (Command)
#[doc(alias = "TPM2_SequenceUpdate")]
#[doc(alias = "SequenceUpdate_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SequenceUpdate<'a> {
    pub sequence_handle: SequenceHandle,
    pub buffer: Tpm2bMaxBuffer<'a>,
}

impl Command for SequenceUpdate<'_> {
    const CMD_CODE: TpmCc = TpmCc::SequenceUpdate;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.sequence_handle.into()]
    }
    type Response<'a> = ();
}
impl Marshal for SequenceUpdate<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE;
    type MaxBuffer = [u8; SequenceUpdate::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.buffer.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for SequenceUpdate<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(
        &[sequence_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            sequence_handle: try_from_entity_handle::<1, _>(sequence_handle)?,
            buffer: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

/// TPM2_SequenceComplete (Command)
#[doc(alias = "TPM2_SequenceComplete")]
#[doc(alias = "SequenceComplete_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SequenceComplete<'a> {
    pub sequence_handle: SequenceHandle,
    pub buffer: Tpm2bMaxBuffer<'a>,
    pub hierarchy: Handle,
}
/// TPM2_SequenceComplete (Response)
#[doc(alias = "SequenceComplete_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SequenceCompleteRsp<'a> {
    pub result: Tpm2bDigest<'a>,
    pub validation: TpmtTkHashcheck<'a>,
}

impl Command for SequenceComplete<'_> {
    const CMD_CODE: TpmCc = TpmCc::SequenceComplete;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.sequence_handle.into()]
    }
    type Response<'a> = SequenceCompleteRsp<'a>;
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
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(
        &[sequence_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            sequence_handle: try_from_entity_handle::<1, _>(sequence_handle)?,
            buffer: unmarshal_parameter::<1, _>(src, None)?,
            // `hierarchy` is a `TPMI_RH_HIERARCHY+` parameter.
            hierarchy: unmarshal_parameter::<2, _>(src, Some(Handle::validate_hierarchy))?,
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
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            result: Unmarshal::unmarshal(src)?,
            validation: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_EventSequenceComplete (Command)
#[doc(alias = "TPM2_EventSequenceComplete")]
#[doc(alias = "EventSequenceComplete_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct EventSequenceComplete<'a> {
    pub pcr_handle: Handle,
    pub sequence_handle: SequenceHandle,
    pub buffer: Tpm2bMaxBuffer<'a>,
}
/// TPM2_EventSequenceComplete (Response)
#[doc(alias = "EventSequenceComplete_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct EventSequenceCompleteRsp<'a> {
    pub results: TpmlDigestValues<'a>,
}

impl Command for EventSequenceComplete<'_> {
    const CMD_CODE: TpmCc = TpmCc::EventSequenceComplete;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [
            EntityHandle::Handle(self.pcr_handle),
            self.sequence_handle.into(),
        ]
    }
    type Response<'a> = EventSequenceCompleteRsp<'a>;
}
impl Marshal for EventSequenceComplete<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE;
    type MaxBuffer = [u8; EventSequenceComplete::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.buffer.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for EventSequenceComplete<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Handle::validate_pcr_or_null)?,
            unmarshal_handle::<2>(src, Handle::validate_object)?,
        ])
    }
    fn unmarshal(
        &[pcr_handle, sequence_handle]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            pcr_handle: try_from_entity_handle::<1, _>(pcr_handle)?,
            sequence_handle: try_from_entity_handle::<2, _>(sequence_handle)?,
            buffer: unmarshal_parameter::<1, _>(src, None)?,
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
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            results: Unmarshal::unmarshal(src)?,
        })
    }
}
