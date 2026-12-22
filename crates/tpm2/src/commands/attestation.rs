//! TPM 2.0 Attestation Commands
//!
//! This module implements the "Attestation Commands" commands defined in
//! **Section 18** of the TPM 2.0 Specification.
use super::{
    Command, Response, UnmarshalCommand, UnmarshalResponse, try_from_entity_handle,
    unmarshal_handle, unmarshal_parameter,
};
use crate::{
    errors::{TpmRc, UnmarshalError},
    marshal::marshal_helper,
    *,
};

/// TPM2_Certify (Command)
#[doc(alias = "TPM2_Certify")]
#[doc(alias = "Certify_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Certify<'a> {
    pub object_handle: ObjectHandle<'a>,
    pub sign_handle: Option<ObjectHandle<'a>>,
    pub qualifying_data: Tpm2bData<'a>,
    pub in_scheme: Option<TpmtSigScheme>,
}
/// TPM2_Certify (Response)
#[doc(alias = "Certify_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct CertifyRsp<'a> {
    pub certify_info: Tpm2bAttest<'a>,
    pub signature: Option<TpmtSignature<'a>>,
}

impl Command for Certify<'_> {
    const CMD_CODE: TpmCc = TpmCc::Certify;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.object_handle.into(), self.sign_handle.into()]
    }
    type Response<'a> = CertifyRsp<'a>;
}
impl Marshal for Certify<'_> {
    const MAX_SIZE: usize = Tpm2bData::MAX_SIZE + <Option<TpmtSigScheme>>::MAX_SIZE;
    type MaxBuffer = [u8; Certify::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.qualifying_data, dst, 0);
        marshal_helper(&self.in_scheme, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for Certify<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Handle::validate_object)?,
            unmarshal_handle::<2>(src, Handle::validate_object_or_null)?,
        ])
    }
    fn unmarshal(
        &[object_handle, sign_handle]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            object_handle: try_from_entity_handle::<1, _>(object_handle)?,
            sign_handle: try_from_entity_handle::<2, _>(sign_handle)?,
            qualifying_data: unmarshal_parameter::<1, _>(src, None)?,
            in_scheme: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

impl Response for CertifyRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for CertifyRsp<'_> {
    const MAX_SIZE: usize = Tpm2bAttest::MAX_SIZE + <Option<TpmtSignature>>::MAX_SIZE;
    type MaxBuffer = [u8; CertifyRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.certify_info, dst, 0);
        marshal_helper(&self.signature, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for CertifyRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            certify_info: Unmarshal::unmarshal(src)?,
            signature: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_CertifyCreation (Command)
#[doc(alias = "TPM2_CertifyCreation")]
#[doc(alias = "CertifyCreation_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct CertifyCreation<'a> {
    pub sign_handle: Option<ObjectHandle<'a>>,
    pub object_handle: ObjectHandle<'a>,
    pub qualifying_data: Tpm2bData<'a>,
    pub creation_hash: Tpm2bDigest<'a>,
    pub in_scheme: Option<TpmtSigScheme>,
    pub creation_ticket: TpmtTkCreation<'a>,
}
/// TPM2_CertifyCreation (Response)
#[doc(alias = "CertifyCreation_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct CertifyCreationRsp<'a> {
    pub certify_info: Tpm2bAttest<'a>,
    pub signature: Option<TpmtSignature<'a>>,
}

impl Command for CertifyCreation<'_> {
    const CMD_CODE: TpmCc = TpmCc::CertifyCreation;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.sign_handle.into(), self.object_handle.into()]
    }
    type Response<'a> = CertifyCreationRsp<'a>;
}
impl Marshal for CertifyCreation<'_> {
    const MAX_SIZE: usize = Tpm2bData::MAX_SIZE
        + Tpm2bDigest::MAX_SIZE
        + <Option<TpmtSigScheme>>::MAX_SIZE
        + TpmtTkCreation::MAX_SIZE;
    type MaxBuffer = [u8; CertifyCreation::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.qualifying_data, dst, 0);
        let count = marshal_helper(&self.creation_hash, dst, count);
        let count = marshal_helper(&self.in_scheme, dst, count);
        marshal_helper(&self.creation_ticket, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for CertifyCreation<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Handle::validate_object_or_null)?,
            unmarshal_handle::<2>(src, Handle::validate_object)?,
        ])
    }
    fn unmarshal(
        &[sign_handle, object_handle]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            sign_handle: try_from_entity_handle::<1, _>(sign_handle)?,
            object_handle: try_from_entity_handle::<2, _>(object_handle)?,
            qualifying_data: unmarshal_parameter::<1, _>(src, None)?,
            creation_hash: unmarshal_parameter::<2, _>(src, None)?,
            in_scheme: unmarshal_parameter::<3, _>(src, None)?,
            creation_ticket: unmarshal_parameter::<4, _>(src, None)?,
        })
    }
}

impl Response for CertifyCreationRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for CertifyCreationRsp<'_> {
    const MAX_SIZE: usize = Tpm2bAttest::MAX_SIZE + <Option<TpmtSignature>>::MAX_SIZE;
    type MaxBuffer = [u8; CertifyCreationRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.certify_info, dst, 0);
        marshal_helper(&self.signature, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for CertifyCreationRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            certify_info: Unmarshal::unmarshal(src)?,
            signature: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_Quote (Command)
#[doc(alias = "TPM2_Quote")]
#[doc(alias = "Quote_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Quote<'a> {
    pub sign_handle: Option<ObjectHandle<'a>>,
    pub qualifying_data: Tpm2bData<'a>,
    pub in_scheme: Option<TpmtSigScheme>,
    pub pcr_select: TpmlPcrSelection,
}
/// TPM2_Quote (Response)
#[doc(alias = "Quote_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct QuoteRsp<'a> {
    pub quoted: Tpm2bAttest<'a>,
    pub signature: Option<TpmtSignature<'a>>,
}

impl Command for Quote<'_> {
    const CMD_CODE: TpmCc = TpmCc::Quote;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.sign_handle.into()]
    }
    type Response<'a> = QuoteRsp<'a>;
}
impl Marshal for Quote<'_> {
    const MAX_SIZE: usize =
        Tpm2bData::MAX_SIZE + <Option<TpmtSigScheme>>::MAX_SIZE + TpmlPcrSelection::MAX_SIZE;
    type MaxBuffer = [u8; Quote::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.qualifying_data, dst, 0);
        let count = marshal_helper(&self.in_scheme, dst, count);
        marshal_helper(&self.pcr_select, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for Quote<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object_or_null)?])
    }
    fn unmarshal(
        &[sign_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            sign_handle: try_from_entity_handle::<1, _>(sign_handle)?,
            qualifying_data: unmarshal_parameter::<1, _>(src, None)?,
            in_scheme: unmarshal_parameter::<2, _>(src, None)?,
            pcr_select: unmarshal_parameter::<3, _>(src, None)?,
        })
    }
}

impl Response for QuoteRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for QuoteRsp<'_> {
    const MAX_SIZE: usize = Tpm2bAttest::MAX_SIZE + <Option<TpmtSignature>>::MAX_SIZE;
    type MaxBuffer = [u8; QuoteRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.quoted, dst, 0);
        marshal_helper(&self.signature, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for QuoteRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            quoted: Unmarshal::unmarshal(src)?,
            signature: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_GetSessionAuditDigest (Command)
#[doc(alias = "TPM2_GetSessionAuditDigest")]
#[doc(alias = "GetSessionAuditDigest_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct GetSessionAuditDigest<'a> {
    pub privacy_admin_handle: Handle,
    pub sign_handle: Option<ObjectHandle<'a>>,
    pub session_handle: Handle,
    pub qualifying_data: Tpm2bData<'a>,
    pub in_scheme: Option<TpmtSigScheme>,
}
/// TPM2_GetSessionAuditDigest (Response)
#[doc(alias = "GetSessionAuditDigest_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct GetSessionAuditDigestRsp<'a> {
    pub audit_info: Tpm2bAttest<'a>,
    pub signature: Option<TpmtSignature<'a>>,
}

impl Command for GetSessionAuditDigest<'_> {
    const CMD_CODE: TpmCc = TpmCc::GetSessionAuditDigest;
    const NUM_HANDLES: usize = 3;
    type HandleArray<T> = [T; 3];
    fn handles(&self) -> [EntityHandle<'_>; 3] {
        [
            EntityHandle::Handle(self.privacy_admin_handle),
            self.sign_handle.into(),
            EntityHandle::Handle(self.session_handle),
        ]
    }
    type Response<'a> = GetSessionAuditDigestRsp<'a>;
}
impl Marshal for GetSessionAuditDigest<'_> {
    const MAX_SIZE: usize = Tpm2bData::MAX_SIZE + <Option<TpmtSigScheme>>::MAX_SIZE;
    type MaxBuffer = [u8; GetSessionAuditDigest::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.qualifying_data, dst, 0);
        marshal_helper(&self.in_scheme, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for GetSessionAuditDigest<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 3], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Handle::validate_endorsement)?,
            unmarshal_handle::<2>(src, Handle::validate_object_or_null)?,
            unmarshal_handle::<3>(src, Handle::validate_hmac_session)?,
        ])
    }
    fn unmarshal(
        &[privacy_admin_handle, sign_handle, session_handle]: &[EntityHandle<'a>; 3],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            privacy_admin_handle: try_from_entity_handle::<1, _>(privacy_admin_handle)?,
            sign_handle: try_from_entity_handle::<2, _>(sign_handle)?,
            session_handle: try_from_entity_handle::<3, _>(session_handle)?,
            qualifying_data: unmarshal_parameter::<1, _>(src, None)?,
            in_scheme: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

impl Response for GetSessionAuditDigestRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for GetSessionAuditDigestRsp<'_> {
    const MAX_SIZE: usize = Tpm2bAttest::MAX_SIZE + <Option<TpmtSignature>>::MAX_SIZE;
    type MaxBuffer = [u8; GetSessionAuditDigestRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.audit_info, dst, 0);
        marshal_helper(&self.signature, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for GetSessionAuditDigestRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            audit_info: Unmarshal::unmarshal(src)?,
            signature: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_GetCommandAuditDigest (Command)
#[doc(alias = "TPM2_GetCommandAuditDigest")]
#[doc(alias = "GetCommandAuditDigest_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct GetCommandAuditDigest<'a> {
    pub privacy_handle: Handle,
    pub sign_handle: Option<ObjectHandle<'a>>,
    pub qualifying_data: Tpm2bData<'a>,
    pub in_scheme: Option<TpmtSigScheme>,
}
/// TPM2_GetCommandAuditDigest (Response)
#[doc(alias = "GetCommandAuditDigest_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct GetCommandAuditDigestRsp<'a> {
    pub audit_info: Tpm2bAttest<'a>,
    pub signature: Option<TpmtSignature<'a>>,
}

impl Command for GetCommandAuditDigest<'_> {
    const CMD_CODE: TpmCc = TpmCc::GetCommandAuditDigest;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [
            EntityHandle::Handle(self.privacy_handle),
            self.sign_handle.into(),
        ]
    }
    type Response<'a> = GetCommandAuditDigestRsp<'a>;
}
impl Marshal for GetCommandAuditDigest<'_> {
    const MAX_SIZE: usize = Tpm2bData::MAX_SIZE + <Option<TpmtSigScheme>>::MAX_SIZE;
    type MaxBuffer = [u8; GetCommandAuditDigest::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.qualifying_data, dst, 0);
        marshal_helper(&self.in_scheme, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for GetCommandAuditDigest<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Handle::validate_endorsement)?,
            unmarshal_handle::<2>(src, Handle::validate_object_or_null)?,
        ])
    }
    fn unmarshal(
        &[privacy_handle, sign_handle]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            privacy_handle: try_from_entity_handle::<1, _>(privacy_handle)?,
            sign_handle: try_from_entity_handle::<2, _>(sign_handle)?,
            qualifying_data: unmarshal_parameter::<1, _>(src, None)?,
            in_scheme: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

impl Response for GetCommandAuditDigestRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for GetCommandAuditDigestRsp<'_> {
    const MAX_SIZE: usize = Tpm2bAttest::MAX_SIZE + <Option<TpmtSignature>>::MAX_SIZE;
    type MaxBuffer = [u8; GetCommandAuditDigestRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.audit_info, dst, 0);
        marshal_helper(&self.signature, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for GetCommandAuditDigestRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            audit_info: Unmarshal::unmarshal(src)?,
            signature: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_GetTime (Command)
#[doc(alias = "TPM2_GetTime")]
#[doc(alias = "GetTime_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct GetTime<'a> {
    pub privacy_admin_handle: Handle,
    pub sign_handle: Option<ObjectHandle<'a>>,
    pub qualifying_data: Tpm2bData<'a>,
    pub in_scheme: Option<TpmtSigScheme>,
}
/// TPM2_GetTime (Response)
#[doc(alias = "GetTime_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct GetTimeRsp<'a> {
    pub time_info: Tpm2bAttest<'a>,
    pub signature: Option<TpmtSignature<'a>>,
}

impl Command for GetTime<'_> {
    const CMD_CODE: TpmCc = TpmCc::GetTime;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [
            EntityHandle::Handle(self.privacy_admin_handle),
            self.sign_handle.into(),
        ]
    }
    type Response<'a> = GetTimeRsp<'a>;
}
impl Marshal for GetTime<'_> {
    const MAX_SIZE: usize = Tpm2bData::MAX_SIZE + <Option<TpmtSigScheme>>::MAX_SIZE;
    type MaxBuffer = [u8; GetTime::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.qualifying_data, dst, 0);
        marshal_helper(&self.in_scheme, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for GetTime<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Handle::validate_endorsement)?,
            unmarshal_handle::<2>(src, Handle::validate_object_or_null)?,
        ])
    }
    fn unmarshal(
        &[privacy_admin_handle, sign_handle]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            privacy_admin_handle: try_from_entity_handle::<1, _>(privacy_admin_handle)?,
            sign_handle: try_from_entity_handle::<2, _>(sign_handle)?,
            qualifying_data: unmarshal_parameter::<1, _>(src, None)?,
            in_scheme: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

impl Response for GetTimeRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for GetTimeRsp<'_> {
    const MAX_SIZE: usize = Tpm2bAttest::MAX_SIZE + <Option<TpmtSignature>>::MAX_SIZE;
    type MaxBuffer = [u8; GetTimeRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.time_info, dst, 0);
        marshal_helper(&self.signature, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for GetTimeRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            time_info: Unmarshal::unmarshal(src)?,
            signature: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 18.8 TPM2_CertifyX509 (Command)
#[doc(alias = "TPM2_CertifyX509")]
#[doc(alias = "CertifyX509_In")]
#[deprecated]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct CertifyX509<'a> {
    pub object_handle: ObjectHandle<'a>,
    pub sign_handle: Option<ObjectHandle<'a>>,
    pub reserved: Tpm2bData<'a>,
    pub in_scheme: Option<TpmtSigScheme>,
    pub partial_certificate: Tpm2bMaxBuffer<'a>,
}
/// [TPM2.0 1.83] 18.8 TPM2_CertifyX509 (Response)
#[doc(alias = "CertifyX509_Out")]
#[deprecated]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct CertifyX509Rsp<'a> {
    pub added_to_certificate: Tpm2bMaxBuffer<'a>,
    pub tbs_digest: Tpm2bDigest<'a>,
    pub signature: TpmtSignature<'a>,
}

impl Command for CertifyX509<'_> {
    const CMD_CODE: TpmCc = TpmCc::CertifyX509;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.object_handle.into(), self.sign_handle.into()]
    }
    type Response<'a> = CertifyX509Rsp<'a>;
}
impl Marshal for CertifyX509<'_> {
    const MAX_SIZE: usize =
        Tpm2bData::MAX_SIZE + <Option<TpmtSigScheme>>::MAX_SIZE + Tpm2bMaxBuffer::MAX_SIZE;
    type MaxBuffer = [u8; CertifyX509::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.reserved, dst, 0);
        let count = marshal_helper(&self.in_scheme, dst, count);
        marshal_helper(&self.partial_certificate, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for CertifyX509<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Handle::validate_object)?,
            unmarshal_handle::<2>(src, Handle::validate_object_or_null)?,
        ])
    }
    fn unmarshal(
        &[object_handle, sign_handle]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            object_handle: try_from_entity_handle::<1, _>(object_handle)?,
            sign_handle: try_from_entity_handle::<2, _>(sign_handle)?,
            reserved: unmarshal_parameter::<1, _>(src, None)?,
            in_scheme: unmarshal_parameter::<2, _>(src, None)?,
            partial_certificate: unmarshal_parameter::<3, _>(src, None)?,
        })
    }
}

impl Response for CertifyX509Rsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for CertifyX509Rsp<'_> {
    const MAX_SIZE: usize =
        Tpm2bMaxBuffer::MAX_SIZE + Tpm2bDigest::MAX_SIZE + TpmtSignature::MAX_SIZE;
    type MaxBuffer = [u8; CertifyX509Rsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.added_to_certificate, dst, 0);
        let count = marshal_helper(&self.tbs_digest, dst, count);
        marshal_helper(&self.signature, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for CertifyX509Rsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            added_to_certificate: Unmarshal::unmarshal(src)?,
            tbs_digest: Unmarshal::unmarshal(src)?,
            signature: Unmarshal::unmarshal(src)?,
        })
    }
}
