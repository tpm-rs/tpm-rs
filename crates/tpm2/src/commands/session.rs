//! TPM 2.0 Session Commands
//!
//! This module implements the "Session Commands" commands defined in
//! **Section 11** of the TPM 2.0 Specification.
use super::{
    Command, Response, UnmarshalCommand, UnmarshalResponse, try_from_entity_handle,
    unmarshal_handle, unmarshal_parameter,
};
use crate::{
    errors::{TpmRc, UnmarshalError},
    marshal::marshal_helper,
    *,
};

/// TPM2_StartAuthSession (Command)
#[doc(alias = "TPM2_StartAuthSession")]
#[doc(alias = "StartAuthSession_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct StartAuthSession<'a> {
    pub tpm_key: Option<ObjectHandle<'a>>,
    pub bind: EntityHandle<'a>,
    pub nonce_caller: Tpm2bNonce<'a>,
    pub encrypted_salt: Tpm2bEncryptedSecret<'a>,
    pub session_type: TpmSe,
    pub symmetric: Option<TpmtSymDef>,
    pub auth_hash: TpmiAlgHash,
}
/// TPM2_StartAuthSession (Response)
#[doc(alias = "StartAuthSession_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct StartAuthSessionRsp<'a> {
    pub session_handle: Handle,
    pub nonce_tpm: Tpm2bNonce<'a>,
}

impl Command for StartAuthSession<'_> {
    const CMD_CODE: TpmCc = TpmCc::StartAuthSession;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.tpm_key.into(), self.bind]
    }
    type Response<'a> = StartAuthSessionRsp<'a>;
}
impl Marshal for StartAuthSession<'_> {
    const MAX_SIZE: usize = Tpm2bNonce::MAX_SIZE
        + Tpm2bEncryptedSecret::MAX_SIZE
        + TpmSe::MAX_SIZE
        + <Option<TpmtSymDef>>::MAX_SIZE
        + TpmiAlgHash::MAX_SIZE;
    type MaxBuffer = [u8; StartAuthSession::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.nonce_caller, dst, 0);
        let count = marshal_helper(&self.encrypted_salt, dst, count);
        let count = marshal_helper(&self.session_type, dst, count);
        let count = marshal_helper(&self.symmetric, dst, count);
        marshal_helper(&self.auth_hash, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for StartAuthSession<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_object_or_null))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_entity_or_null))?,
        ])
    }
    fn unmarshal(
        &[tpm_key, bind]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            tpm_key: try_from_entity_handle::<1, _>(tpm_key)?,
            bind,
            nonce_caller: unmarshal_parameter::<1, _>(src, None)?,
            encrypted_salt: unmarshal_parameter::<2, _>(src, None)?,
            session_type: unmarshal_parameter::<3, _>(src, None)?,
            symmetric: unmarshal_parameter::<4, _>(src, None)?,
            auth_hash: unmarshal_parameter::<5, _>(src, None)?,
        })
    }
}

impl Response for StartAuthSessionRsp<'_> {
    type Handle = Handle;
    fn handle(&self) -> Handle {
        self.session_handle
    }
}
impl Marshal for StartAuthSessionRsp<'_> {
    const MAX_SIZE: usize = Tpm2bNonce::MAX_SIZE;
    type MaxBuffer = [u8; StartAuthSessionRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.nonce_tpm.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for StartAuthSessionRsp<'a> {
    fn unmarshal(session_handle: Handle, src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            session_handle,
            nonce_tpm: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_PolicyRestart (Command)
#[doc(alias = "TPM2_PolicyRestart")]
#[doc(alias = "PolicyRestart_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct PolicyRestart {
    pub session_handle: Handle,
}

impl Command for PolicyRestart {
    const CMD_CODE: TpmCc = TpmCc::PolicyRestart;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.session_handle)]
    }
    type Response<'a> = ();
}
impl Marshal for PolicyRestart {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for PolicyRestart {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(
            src,
            Some(Handle::validate_auth_session),
        )?])
    }
    fn unmarshal(
        &[session_handle]: &[EntityHandle<'a>; 1],
        _: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            session_handle: try_from_entity_handle::<1, _>(session_handle)?,
        })
    }
}
