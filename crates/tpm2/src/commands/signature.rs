//! TPM 2.0 Signing and Signature Verification Commands
//!
//! This module implements the "Signing and Signature Verification" commands defined in
//! **Section 20** of the TPM 2.0 Specification.
use super::{
    Command, Response, UnmarshalCommand, UnmarshalResponse, try_from_entity_handle,
    unmarshal_handle, unmarshal_parameter,
};
use crate::{
    errors::{TpmRc, UnmarshalError},
    marshal::marshal_helper,
    *,
};

/// TPM2_VerifySignature (Command)
#[doc(alias = "TPM2_VerifySignature")]
#[doc(alias = "VerifySignature_In")]
#[deprecated]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct VerifySignature<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub digest: Tpm2bDigest<'a>,
    pub signature: TpmtSignature<'a>,
}
/// TPM2_VerifySignature (Response)
#[doc(alias = "VerifySignature_Out")]
#[deprecated]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct VerifySignatureRsp<'a> {
    pub validation: TpmtTkVerified<'a>,
}

impl Command for VerifySignature<'_> {
    const CMD_CODE: TpmCc = TpmCc::VerifySignature;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.key_handle.into()]
    }
    type Response<'a> = VerifySignatureRsp<'a>;
}
impl Marshal for VerifySignature<'_> {
    const MAX_SIZE: usize = Tpm2bDigest::MAX_SIZE + TpmtSignature::MAX_SIZE;
    type MaxBuffer = [u8; VerifySignature::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.digest, dst, 0);
        marshal_helper(&self.signature, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for VerifySignature<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_object))?])
    }
    fn unmarshal(&[key_handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            key_handle: try_from_entity_handle::<1, _>(key_handle)?,
            digest: unmarshal_parameter::<1, _>(src, None)?,
            signature: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

impl Response for VerifySignatureRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for VerifySignatureRsp<'_> {
    const MAX_SIZE: usize = TpmtTkVerified::MAX_SIZE;
    type MaxBuffer = [u8; VerifySignatureRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.validation.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for VerifySignatureRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            validation: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_Sign (Command)
#[doc(alias = "TPM2_Sign")]
#[doc(alias = "Sign_In")]
#[deprecated]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Sign<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub digest: Tpm2bDigest<'a>,
    pub in_scheme: Option<TpmtSigScheme>,
    pub validation: TpmtTkHashcheck<'a>,
}
/// TPM2_Sign (Response)
#[doc(alias = "Sign_Out")]
#[deprecated]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SignRsp<'a> {
    pub signature: TpmtSignature<'a>,
}

impl Command for Sign<'_> {
    const CMD_CODE: TpmCc = TpmCc::Sign;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.key_handle.into()]
    }
    type Response<'a> = SignRsp<'a>;
}
impl Marshal for Sign<'_> {
    const MAX_SIZE: usize =
        Tpm2bDigest::MAX_SIZE + <Option<TpmtSigScheme>>::MAX_SIZE + TpmtTkHashcheck::MAX_SIZE;
    type MaxBuffer = [u8; Sign::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.digest, dst, 0);
        let count = marshal_helper(&self.in_scheme, dst, count);
        marshal_helper(&self.validation, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for Sign<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_object))?])
    }
    fn unmarshal(&[key_handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            key_handle: try_from_entity_handle::<1, _>(key_handle)?,
            digest: unmarshal_parameter::<1, _>(src, None)?,
            in_scheme: unmarshal_parameter::<2, _>(src, None)?,
            validation: unmarshal_parameter::<3, _>(src, None)?,
        })
    }
}

impl Response for SignRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for SignRsp<'_> {
    const MAX_SIZE: usize = TpmtSignature::MAX_SIZE;
    type MaxBuffer = [u8; SignRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.signature.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for SignRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            signature: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_SignSequenceComplete (Command)
#[doc(alias = "TPM2_SignSequenceComplete")]
#[doc(alias = "SignSequenceComplete_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SignSequenceComplete<'a> {
    pub sequence_handle: SequenceHandle,
    pub key_handle: ObjectHandle<'a>,
    pub buffer: Tpm2bMaxBuffer<'a>,
}
/// TPM2_SignSequenceComplete (Response)
#[doc(alias = "SignSequenceComplete_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SignSequenceCompleteRsp<'a> {
    pub signature: TpmtSignature<'a>,
}

impl Command for SignSequenceComplete<'_> {
    const CMD_CODE: TpmCc = TpmCc::SignSequenceComplete;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.sequence_handle.into(), self.key_handle.into()]
    }
    type Response<'a> = SignSequenceCompleteRsp<'a>;
}
impl Marshal for SignSequenceComplete<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE;
    type MaxBuffer = [u8; SignSequenceComplete::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.buffer.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for SignSequenceComplete<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_object))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_object))?,
        ])
    }
    fn unmarshal(
        &[sequence_handle, key_handle]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            sequence_handle: try_from_entity_handle::<1, _>(sequence_handle)?,
            key_handle: try_from_entity_handle::<2, _>(key_handle)?,
            buffer: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

impl Response for SignSequenceCompleteRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for SignSequenceCompleteRsp<'_> {
    const MAX_SIZE: usize = TpmtSignature::MAX_SIZE;
    type MaxBuffer = [u8; SignSequenceCompleteRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.signature.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for SignSequenceCompleteRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            signature: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_VerifySequenceComplete (Command)
#[doc(alias = "TPM2_VerifySequenceComplete")]
#[doc(alias = "VerifySequenceComplete_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct VerifySequenceComplete<'a> {
    pub sequence_handle: SequenceHandle,
    pub key_handle: ObjectHandle<'a>,
    pub signature: TpmtSignature<'a>,
}
/// TPM2_VerifySequenceComplete (Response)
#[doc(alias = "VerifySequenceComplete_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct VerifySequenceCompleteRsp<'a> {
    pub validation: TpmtTkVerified<'a>,
}

impl Command for VerifySequenceComplete<'_> {
    const CMD_CODE: TpmCc = TpmCc::VerifySequenceComplete;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.sequence_handle.into(), self.key_handle.into()]
    }
    type Response<'a> = VerifySequenceCompleteRsp<'a>;
}
impl Marshal for VerifySequenceComplete<'_> {
    const MAX_SIZE: usize = TpmtSignature::MAX_SIZE;
    type MaxBuffer = [u8; VerifySequenceComplete::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.signature.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for VerifySequenceComplete<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_object))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_object))?,
        ])
    }
    fn unmarshal(
        &[sequence_handle, key_handle]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            sequence_handle: try_from_entity_handle::<1, _>(sequence_handle)?,
            key_handle: try_from_entity_handle::<2, _>(key_handle)?,
            signature: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

impl Response for VerifySequenceCompleteRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for VerifySequenceCompleteRsp<'_> {
    const MAX_SIZE: usize = TpmtTkVerified::MAX_SIZE;
    type MaxBuffer = [u8; VerifySequenceCompleteRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.validation.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for VerifySequenceCompleteRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            validation: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_SignDigest (Command)
#[doc(alias = "TPM2_SignDigest")]
#[doc(alias = "SignDigest_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SignDigest<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub context: Tpm2bSignatureCtx<'a>,
    pub digest: Tpm2bDigest<'a>,
    pub validation: TpmtTkHashcheck<'a>,
}
/// TPM2_SignDigest (Response)
#[doc(alias = "SignDigest_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SignDigestRsp<'a> {
    pub signature: TpmtSignature<'a>,
}

impl Command for SignDigest<'_> {
    const CMD_CODE: TpmCc = TpmCc::SignDigest;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.key_handle.into()]
    }
    type Response<'a> = SignDigestRsp<'a>;
}
impl Marshal for SignDigest<'_> {
    const MAX_SIZE: usize =
        Tpm2bSignatureCtx::MAX_SIZE + Tpm2bDigest::MAX_SIZE + TpmtTkHashcheck::MAX_SIZE;
    type MaxBuffer = [u8; SignDigest::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.context, dst, 0);
        let count = marshal_helper(&self.digest, dst, count);
        marshal_helper(&self.validation, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for SignDigest<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_object))?])
    }
    fn unmarshal(&[key_handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            key_handle: try_from_entity_handle::<1, _>(key_handle)?,
            context: unmarshal_parameter::<1, _>(src, None)?,
            digest: unmarshal_parameter::<2, _>(src, None)?,
            validation: unmarshal_parameter::<3, _>(src, None)?,
        })
    }
}

impl Response for SignDigestRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for SignDigestRsp<'_> {
    const MAX_SIZE: usize = TpmtSignature::MAX_SIZE;
    type MaxBuffer = [u8; SignDigestRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.signature.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for SignDigestRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            signature: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_VerifyDigestSignature (Command)
#[doc(alias = "TPM2_VerifyDigestSignature")]
#[doc(alias = "VerifyDigestSignature_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct VerifyDigestSignature<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub context: Tpm2bSignatureCtx<'a>,
    pub digest: Tpm2bDigest<'a>,
    pub signature: TpmtSignature<'a>,
}
/// TPM2_VerifyDigestSignature (Response)
#[doc(alias = "VerifyDigestSignature_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct VerifyDigestSignatureRsp<'a> {
    pub validation: TpmtTkVerified<'a>,
}

impl Command for VerifyDigestSignature<'_> {
    const CMD_CODE: TpmCc = TpmCc::VerifyDigestSignature;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.key_handle.into()]
    }
    type Response<'a> = VerifyDigestSignatureRsp<'a>;
}
impl Marshal for VerifyDigestSignature<'_> {
    const MAX_SIZE: usize =
        Tpm2bSignatureCtx::MAX_SIZE + Tpm2bDigest::MAX_SIZE + TpmtSignature::MAX_SIZE;
    type MaxBuffer = [u8; VerifyDigestSignature::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.context, dst, 0);
        let count = marshal_helper(&self.digest, dst, count);
        marshal_helper(&self.signature, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for VerifyDigestSignature<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_object))?])
    }
    fn unmarshal(&[key_handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            key_handle: try_from_entity_handle::<1, _>(key_handle)?,
            context: unmarshal_parameter::<1, _>(src, None)?,
            digest: unmarshal_parameter::<2, _>(src, None)?,
            signature: unmarshal_parameter::<3, _>(src, None)?,
        })
    }
}

impl Response for VerifyDigestSignatureRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for VerifyDigestSignatureRsp<'_> {
    const MAX_SIZE: usize = TpmtTkVerified::MAX_SIZE;
    type MaxBuffer = [u8; VerifyDigestSignatureRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.validation.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for VerifyDigestSignatureRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            validation: Unmarshal::unmarshal(src)?,
        })
    }
}
