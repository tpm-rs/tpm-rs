//! TPM 2.0 Non-volatile Storage Commands
//!
//! This module implements the "Non-volatile Storage" commands defined in
//! **Section 31** of the TPM 2.0 Specification.
//!
//! These commands allow defining, undefining, reading from, writing to, and locking
//! NV indices on the TPM.
use super::{Command, Response, UnmarshalCommand, UnmarshalResponse};
use crate::{errors::UnmarshalError, marshal::marshal_helper, *};

/// [TPM2.0 1.83] 31.3 TPM2_NV_DefineSpace (Command)
#[doc(alias = "TPM2_NV_DefineSpace")]
#[doc(alias = "NV_DefineSpace_In")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct NVDefineSpace<'a> {
    pub auth_handle: Handle,
    pub auth: Tpm2bAuth<'a>,
    pub public_info: Tpm2bNvPublic<'a>,
}

impl<'a> Command for NVDefineSpace<'a> {
    const CMD_CODE: TpmCc = TpmCc::NVDefineSpace;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = ();
    fn handles(&self) -> Self::Handles {
        [EntityHandle::Handle(self.auth_handle)]
    }
}
impl Marshal for NVDefineSpace<'_> {
    const MAX_SIZE: usize = Tpm2bAuth::MAX_SIZE + Tpm2bNvPublic::MAX_SIZE;
    type MaxBuffer = [u8; NVDefineSpace::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.auth, dst, 0);
        marshal_helper(&self.public_info, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for NVDefineSpace<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[auth_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            auth_handle: auth_handle.try_into()?,
            auth: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            public_info: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
        })
    }
}

/// [TPM2.0 1.83] 31.4 TPM2_NV_UndefineSpace (Command)
#[doc(alias = "TPM2_NV_UndefineSpace")]
#[doc(alias = "NV_UndefineSpace_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVUndefineSpace<'a> {
    pub auth_handle: Handle,
    pub nv_index: NvHandle<'a>,
}

impl<'a> Command for NVUndefineSpace<'a> {
    const CMD_CODE: TpmCc = TpmCc::NVUndefineSpace;
    type Handles = [EntityHandle<'a>; 2];
    type Response<'r> = ();
    fn handles(&self) -> Self::Handles {
        [EntityHandle::Handle(self.auth_handle), self.nv_index.into()]
    }
}
impl Marshal for NVUndefineSpace<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for NVUndefineSpace<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        _: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[auth_handle, nv_index] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            auth_handle: auth_handle.try_into()?,
            nv_index: nv_index.try_into()?,
        })
    }
}

/// [TPM2.0 1.83] 31.5 TPM2_NV_UndefineSpaceSpecial (Command)
#[doc(alias = "TPM2_NV_UndefineSpaceSpecial")]
#[doc(alias = "NV_UndefineSpaceSpecial_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVUndefineSpaceSpecial<'a> {
    pub nv_index: NvHandle<'a>,
    pub platform: Handle,
}

impl<'a> Command for NVUndefineSpaceSpecial<'a> {
    const CMD_CODE: TpmCc = TpmCc::NVUndefineSpaceSpecial;
    type Handles = [EntityHandle<'a>; 2];
    type Response<'r> = ();
    fn handles(&self) -> Self::Handles {
        [self.nv_index.into(), EntityHandle::Handle(self.platform)]
    }
}
impl Marshal for NVUndefineSpaceSpecial<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for NVUndefineSpaceSpecial<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        _: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[nv_index, platform] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            nv_index: nv_index.try_into()?,
            platform: platform.try_into()?,
        })
    }
}

/// [TPM2.0 1.83] 31.6 TPM2_NV_ReadPublic (Command)
#[doc(alias = "TPM2_NV_ReadPublic")]
#[doc(alias = "NV_ReadPublic_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVReadPublic<'a> {
    /// Only sessions that compute `cpHash` use this Name. Without one, any
    /// Name can be given, e.g. when using this command to learn the Name.
    pub nv_index: NvHandle<'a>,
}
/// [TPM2.0 1.83] 31.6 TPM2_NV_ReadPublic (Response)
#[doc(alias = "NV_ReadPublic_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct NVReadPublicRsp<'a> {
    pub nv_public: Tpm2bNvPublic<'a>,
    pub nv_name: Name<'a>,
}

impl<'a> Command for NVReadPublic<'a> {
    const CMD_CODE: TpmCc = TpmCc::NVReadPublic;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = NVReadPublicRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.nv_index.into()]
    }
}
impl Marshal for NVReadPublic<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for NVReadPublic<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        _: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[nv_index] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            nv_index: nv_index.try_into()?,
        })
    }
}

impl Response for NVReadPublicRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for NVReadPublicRsp<'_> {
    const MAX_SIZE: usize = Tpm2bNvPublic::MAX_SIZE + Name::MAX_SIZE;
    type MaxBuffer = [u8; NVReadPublicRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.nv_public, dst, 0);
        marshal_helper(&self.nv_name, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for NVReadPublicRsp<'a> {
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            nv_public: Unmarshal::unmarshal(src)?,
            nv_name: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 31.7 TPM2_NV_Write (Command)
#[doc(alias = "TPM2_NV_Write")]
#[doc(alias = "NV_Write_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVWrite<'a> {
    pub auth_handle: EntityHandle<'a>,
    pub nv_index: NvHandle<'a>,
    pub data: Tpm2bMaxNvBuffer<'a>,
    pub offset: u16,
}

impl<'a> Command for NVWrite<'a> {
    const CMD_CODE: TpmCc = TpmCc::NVWrite;
    type Handles = [EntityHandle<'a>; 2];
    type Response<'r> = ();
    fn handles(&self) -> Self::Handles {
        [self.auth_handle, self.nv_index.into()]
    }
}
impl Marshal for NVWrite<'_> {
    const MAX_SIZE: usize = Tpm2bMaxNvBuffer::MAX_SIZE + u16::MAX_SIZE;
    type MaxBuffer = [u8; NVWrite::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.data, dst, 0);
        marshal_helper(&self.offset, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for NVWrite<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[auth_handle, nv_index] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            auth_handle,
            nv_index: nv_index.try_into()?,
            data: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            offset: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
        })
    }
}

/// [TPM2.0 1.83] 31.8 TPM2_NV_Increment (Command)
#[doc(alias = "TPM2_NV_Increment")]
#[doc(alias = "NV_Increment_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVIncrement<'a> {
    pub auth_handle: EntityHandle<'a>,
    pub nv_index: NvHandle<'a>,
}

impl<'a> Command for NVIncrement<'a> {
    const CMD_CODE: TpmCc = TpmCc::NVIncrement;
    type Handles = [EntityHandle<'a>; 2];
    type Response<'r> = ();
    fn handles(&self) -> Self::Handles {
        [self.auth_handle, self.nv_index.into()]
    }
}
impl Marshal for NVIncrement<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for NVIncrement<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        _: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[auth_handle, nv_index] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            auth_handle,
            nv_index: nv_index.try_into()?,
        })
    }
}

/// [TPM2.0 1.83] 31.9 TPM2_NV_Extend (Command)
#[doc(alias = "TPM2_NV_Extend")]
#[doc(alias = "NV_Extend_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVExtend<'a> {
    pub auth_handle: EntityHandle<'a>,
    pub nv_index: NvHandle<'a>,
    pub data: Tpm2bMaxNvBuffer<'a>,
}

impl<'a> Command for NVExtend<'a> {
    const CMD_CODE: TpmCc = TpmCc::NVExtend;
    type Handles = [EntityHandle<'a>; 2];
    type Response<'r> = ();
    fn handles(&self) -> Self::Handles {
        [self.auth_handle, self.nv_index.into()]
    }
}
impl Marshal for NVExtend<'_> {
    const MAX_SIZE: usize = Tpm2bMaxNvBuffer::MAX_SIZE;
    type MaxBuffer = [u8; NVExtend::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.data.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for NVExtend<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[auth_handle, nv_index] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            auth_handle,
            nv_index: nv_index.try_into()?,
            data: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
        })
    }
}

/// [TPM2.0 1.83] 31.10 TPM2_NV_SetBits (Command)
#[doc(alias = "TPM2_NV_SetBits")]
#[doc(alias = "NV_SetBits_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVSetBits<'a> {
    pub auth_handle: EntityHandle<'a>,
    pub nv_index: NvHandle<'a>,
    pub bits: u64,
}

impl<'a> Command for NVSetBits<'a> {
    const CMD_CODE: TpmCc = TpmCc::NVSetBits;
    type Handles = [EntityHandle<'a>; 2];
    type Response<'r> = ();
    fn handles(&self) -> Self::Handles {
        [self.auth_handle, self.nv_index.into()]
    }
}
impl Marshal for NVSetBits<'_> {
    const MAX_SIZE: usize = u64::MAX_SIZE;
    type MaxBuffer = [u8; NVSetBits::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.bits.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for NVSetBits<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[auth_handle, nv_index] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            auth_handle,
            nv_index: nv_index.try_into()?,
            bits: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
        })
    }
}

/// [TPM2.0 1.83] 31.11 TPM2_NV_WriteLock (Command)
#[doc(alias = "TPM2_NV_WriteLock")]
#[doc(alias = "NV_WriteLock_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVWriteLock<'a> {
    pub auth_handle: EntityHandle<'a>,
    pub nv_index: NvHandle<'a>,
}

impl<'a> Command for NVWriteLock<'a> {
    const CMD_CODE: TpmCc = TpmCc::NVWriteLock;
    type Handles = [EntityHandle<'a>; 2];
    type Response<'r> = ();
    fn handles(&self) -> Self::Handles {
        [self.auth_handle, self.nv_index.into()]
    }
}
impl Marshal for NVWriteLock<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for NVWriteLock<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        _: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[auth_handle, nv_index] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            auth_handle,
            nv_index: nv_index.try_into()?,
        })
    }
}

/// [TPM2.0 1.83] 31.12 TPM2_NV_GlobalWriteLock (Command)
#[doc(alias = "TPM2_NV_GlobalWriteLock")]
#[doc(alias = "NV_GlobalWriteLock_In")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct NVGlobalWriteLock {
    pub auth_handle: Handle,
}

impl Command for NVGlobalWriteLock {
    const CMD_CODE: TpmCc = TpmCc::NVGlobalWriteLock;
    type Handles = [EntityHandle<'static>; 1];
    type Response<'a> = ();
    fn handles(&self) -> Self::Handles {
        [EntityHandle::Handle(self.auth_handle)]
    }
}
impl Marshal for NVGlobalWriteLock {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for NVGlobalWriteLock {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        _: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[auth_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            auth_handle: auth_handle.try_into()?,
        })
    }
}

/// [TPM2.0 1.83] 31.13 TPM2_NV_Read (Command)
#[doc(alias = "TPM2_NV_Read")]
#[doc(alias = "NV_Read_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVRead<'a> {
    pub auth_handle: EntityHandle<'a>,
    pub nv_index: NvHandle<'a>,
    pub size: u16,
    pub offset: u16,
}
/// [TPM2.0 1.83] 31.13 TPM2_NV_Read (Response)
#[doc(alias = "NV_Read_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVReadRsp<'a> {
    pub data: Tpm2bMaxNvBuffer<'a>,
}

impl<'a> Command for NVRead<'a> {
    const CMD_CODE: TpmCc = TpmCc::NVRead;
    type Handles = [EntityHandle<'a>; 2];
    type Response<'r> = NVReadRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.auth_handle, self.nv_index.into()]
    }
}
impl Marshal for NVRead<'_> {
    const MAX_SIZE: usize = u16::MAX_SIZE + u16::MAX_SIZE;
    type MaxBuffer = [u8; NVRead::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.size, dst, 0);
        marshal_helper(&self.offset, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for NVRead<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[auth_handle, nv_index] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            auth_handle,
            nv_index: nv_index.try_into()?,
            size: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            offset: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
        })
    }
}

impl Response for NVReadRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for NVReadRsp<'_> {
    const MAX_SIZE: usize = Tpm2bMaxNvBuffer::MAX_SIZE;
    type MaxBuffer = [u8; NVReadRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.data.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for NVReadRsp<'a> {
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            data: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 31.14 TPM2_NV_ReadLock (Command)
#[doc(alias = "TPM2_NV_ReadLock")]
#[doc(alias = "NV_ReadLock_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVReadLock<'a> {
    pub auth_handle: EntityHandle<'a>,
    pub nv_index: NvHandle<'a>,
}

impl<'a> Command for NVReadLock<'a> {
    const CMD_CODE: TpmCc = TpmCc::NVReadLock;
    type Handles = [EntityHandle<'a>; 2];
    type Response<'r> = ();
    fn handles(&self) -> Self::Handles {
        [self.auth_handle, self.nv_index.into()]
    }
}
impl Marshal for NVReadLock<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for NVReadLock<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        _: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[auth_handle, nv_index] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            auth_handle,
            nv_index: nv_index.try_into()?,
        })
    }
}

/// [TPM2.0 1.83] 31.15 TPM2_NV_ChangeAuth (Command)
#[doc(alias = "TPM2_NV_ChangeAuth")]
#[doc(alias = "NV_ChangeAuth_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVChangeAuth<'a> {
    pub nv_index: NvHandle<'a>,
    pub new_auth: Tpm2bAuth<'a>,
}

impl<'a> Command for NVChangeAuth<'a> {
    const CMD_CODE: TpmCc = TpmCc::NVChangeAuth;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = ();
    fn handles(&self) -> Self::Handles {
        [self.nv_index.into()]
    }
}
impl Marshal for NVChangeAuth<'_> {
    const MAX_SIZE: usize = Tpm2bAuth::MAX_SIZE;
    type MaxBuffer = [u8; NVChangeAuth::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.new_auth.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for NVChangeAuth<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[nv_index] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            nv_index: nv_index.try_into()?,
            new_auth: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
        })
    }
}

/// [TPM2.0 1.83] 31.16 TPM2_NV_Certify (Command)
#[doc(alias = "TPM2_NV_Certify")]
#[doc(alias = "NV_Certify_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVCertify<'a> {
    pub sign_handle: Option<ObjectHandle<'a>>,
    pub auth_handle: EntityHandle<'a>,
    pub nv_index: NvHandle<'a>,
    pub qualifying_data: Tpm2bData<'a>,
    pub in_scheme: Option<TpmtSigScheme>,
    pub size: u16,
    pub offset: u16,
}
/// [TPM2.0 1.83] 31.16 TPM2_NV_Certify (Response)
#[doc(alias = "NV_Certify_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct NVCertifyRsp<'a> {
    pub certify_info: Tpm2bAttest<'a>,
    pub signature: Option<TpmtSignature<'a>>,
}

impl<'a> Command for NVCertify<'a> {
    const CMD_CODE: TpmCc = TpmCc::NVCertify;
    type Handles = [EntityHandle<'a>; 3];
    type Response<'r> = NVCertifyRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [
            self.sign_handle.into(),
            self.auth_handle,
            self.nv_index.into(),
        ]
    }
}
impl Marshal for NVCertify<'_> {
    const MAX_SIZE: usize =
        Tpm2bData::MAX_SIZE + <Option<TpmtSigScheme>>::MAX_SIZE + u16::MAX_SIZE + u16::MAX_SIZE;
    type MaxBuffer = [u8; NVCertify::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.qualifying_data, dst, 0);
        let count = marshal_helper(&self.in_scheme, dst, count);
        let count = marshal_helper(&self.size, dst, count);
        marshal_helper(&self.offset, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for NVCertify<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[sign_handle, auth_handle, nv_index] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            sign_handle: sign_handle.try_into()?,
            auth_handle,
            nv_index: nv_index.try_into()?,
            qualifying_data: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            in_scheme: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
            size: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(3))?,
            offset: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(4))?,
        })
    }
}

impl Response for NVCertifyRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for NVCertifyRsp<'_> {
    const MAX_SIZE: usize = Tpm2bAttest::MAX_SIZE + <Option<TpmtSignature>>::MAX_SIZE;
    type MaxBuffer = [u8; NVCertifyRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.certify_info, dst, 0);
        marshal_helper(&self.signature, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for NVCertifyRsp<'a> {
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            certify_info: Unmarshal::unmarshal(src)?,
            signature: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 31.17 TPM2_NV_DefineSpace2 (Command)
///
/// Like [`NVDefineSpace`], but takes a `TPM2B_NV_PUBLIC_2`
/// ([`Tpm2bNvPublic2`]), which supports NV Indices with expanded
/// attributes.
#[doc(alias = "TPM2_NV_DefineSpace2")]
#[doc(alias = "NV_DefineSpace2_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVDefineSpace2<'a> {
    pub auth_handle: Handle,
    pub auth: Tpm2bAuth<'a>,
    pub public_info: Tpm2bNvPublic2<'a>,
}

impl<'a> Command for NVDefineSpace2<'a> {
    const CMD_CODE: TpmCc = TpmCc::NVDefineSpace2;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = ();
    fn handles(&self) -> Self::Handles {
        [EntityHandle::Handle(self.auth_handle)]
    }
}
impl Marshal for NVDefineSpace2<'_> {
    const MAX_SIZE: usize = Tpm2bAuth::MAX_SIZE + Tpm2bNvPublic2::MAX_SIZE;
    type MaxBuffer = [u8; NVDefineSpace2::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.auth, dst, 0);
        marshal_helper(&self.public_info, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for NVDefineSpace2<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[auth_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            auth_handle: auth_handle.try_into()?,
            auth: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            public_info: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
        })
    }
}

/// [TPM2.0 1.83] 31.18 TPM2_NV_ReadPublic2 (Command)
///
/// Like [`NVReadPublic`], but returns the public area as a
/// `TPM2B_NV_PUBLIC_2` ([`Tpm2bNvPublic2`]), which supports NV Indices with
/// expanded attributes.
#[doc(alias = "TPM2_NV_ReadPublic2")]
#[doc(alias = "NV_ReadPublic2_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVReadPublic2<'a> {
    /// Only sessions that compute `cpHash` use this Name. Without one, any
    /// Name can be given, e.g. when using this command to learn the Name.
    pub nv_index: NvHandle<'a>,
}
/// [TPM2.0 1.83] 31.18 TPM2_NV_ReadPublic2 (Response)
#[doc(alias = "NV_ReadPublic2_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVReadPublic2Rsp<'a> {
    pub nv_public: Tpm2bNvPublic2<'a>,
    pub nv_name: Name<'a>,
}

impl<'a> Command for NVReadPublic2<'a> {
    const CMD_CODE: TpmCc = TpmCc::NVReadPublic2;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = NVReadPublic2Rsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.nv_index.into()]
    }
}
impl Marshal for NVReadPublic2<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for NVReadPublic2<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        _: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[nv_index] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            nv_index: nv_index.try_into()?,
        })
    }
}

impl Response for NVReadPublic2Rsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for NVReadPublic2Rsp<'_> {
    const MAX_SIZE: usize = Tpm2bNvPublic2::MAX_SIZE + Name::MAX_SIZE;
    type MaxBuffer = [u8; NVReadPublic2Rsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.nv_public, dst, 0);
        marshal_helper(&self.nv_name, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for NVReadPublic2Rsp<'a> {
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            nv_public: Unmarshal::unmarshal(src)?,
            nv_name: Unmarshal::unmarshal(src)?,
        })
    }
}
