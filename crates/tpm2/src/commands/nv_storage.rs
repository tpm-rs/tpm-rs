//! TPM 2.0 Non-volatile Storage Commands
//!
//! This module implements the "Non-volatile Storage" commands defined in
//! **Section 31** of the TPM 2.0 Specification.
use super::{
    Command, Response, UnmarshalCommand, UnmarshalResponse, try_from_entity_handle,
    unmarshal_handle, unmarshal_parameter,
};
use crate::{
    errors::{TpmRc, UnmarshalError},
    marshal::marshal_helper,
    *,
};

/// TPM2_NV_DefineSpace (Command)
#[doc(alias = "TPM2_NV_DefineSpace")]
#[doc(alias = "NV_DefineSpace_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVDefineSpace<'a> {
    pub auth_handle: Handle,
    pub auth: Tpm2bAuth<'a>,
    pub public_info: Tpm2bNvPublic<'a>,
}

impl Command for NVDefineSpace<'_> {
    const CMD_CODE: TpmCc = TpmCc::NVDefineSpace;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth_handle)]
    }
    type Response<'a> = ();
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
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(
            src,
            Some(Handle::validate_provision),
        )?])
    }
    fn unmarshal(
        &[auth_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle: try_from_entity_handle::<1, _>(auth_handle)?,
            auth: unmarshal_parameter::<1, _>(src, None)?,
            public_info: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

/// TPM2_NV_UndefineSpace (Command)
#[doc(alias = "TPM2_NV_UndefineSpace")]
#[doc(alias = "NV_UndefineSpace_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVUndefineSpace<'a> {
    pub auth_handle: Handle,
    pub nv_index: NvHandle<'a>,
}

impl Command for NVUndefineSpace<'_> {
    const CMD_CODE: TpmCc = TpmCc::NVUndefineSpace;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [EntityHandle::Handle(self.auth_handle), self.nv_index.into()]
    }
    type Response<'a> = ();
}
impl Marshal for NVUndefineSpace<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for NVUndefineSpace<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_provision))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_nv_index))?,
        ])
    }
    fn unmarshal(
        &[auth_handle, nv_index]: &[EntityHandle<'a>; 2],
        _: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle: try_from_entity_handle::<1, _>(auth_handle)?,
            nv_index: try_from_entity_handle::<2, _>(nv_index)?,
        })
    }
}

/// TPM2_NV_UndefineSpaceSpecial (Command)
#[doc(alias = "TPM2_NV_UndefineSpaceSpecial")]
#[doc(alias = "NV_UndefineSpaceSpecial_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVUndefineSpaceSpecial<'a> {
    pub nv_index: NvHandle<'a>,
    pub platform: Handle,
}

impl Command for NVUndefineSpaceSpecial<'_> {
    const CMD_CODE: TpmCc = TpmCc::NVUndefineSpaceSpecial;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.nv_index.into(), EntityHandle::Handle(self.platform)]
    }
    type Response<'a> = ();
}
impl Marshal for NVUndefineSpaceSpecial<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for NVUndefineSpaceSpecial<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_nv_index))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_platform))?,
        ])
    }
    fn unmarshal(
        &[nv_index, platform]: &[EntityHandle<'a>; 2],
        _: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            nv_index: try_from_entity_handle::<1, _>(nv_index)?,
            platform: try_from_entity_handle::<2, _>(platform)?,
        })
    }
}

/// TPM2_NV_ReadPublic (Command)
#[doc(alias = "TPM2_NV_ReadPublic")]
#[doc(alias = "NV_ReadPublic_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVReadPublic<'a> {
    /// Only sessions that compute `cpHash` use this Name. Without one, any
    /// Name can be given, e.g. when using this command to learn the Name.
    pub nv_index: NvHandle<'a>,
}
/// TPM2_NV_ReadPublic (Response)
#[doc(alias = "NV_ReadPublic_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVReadPublicRsp<'a> {
    pub nv_public: Tpm2bNvPublic<'a>,
    pub nv_name: Name<'a>,
}

impl Command for NVReadPublic<'_> {
    const CMD_CODE: TpmCc = TpmCc::NVReadPublic;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.nv_index.into()]
    }
    type Response<'a> = NVReadPublicRsp<'a>;
}
impl Marshal for NVReadPublic<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for NVReadPublic<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_nv_index))?])
    }
    fn unmarshal(&[nv_index]: &[EntityHandle<'a>; 1], _: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            nv_index: try_from_entity_handle::<1, _>(nv_index)?,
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
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            nv_public: Unmarshal::unmarshal(src)?,
            nv_name: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_NV_Write (Command)
#[doc(alias = "TPM2_NV_Write")]
#[doc(alias = "NV_Write_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVWrite<'a> {
    pub auth_handle: EntityHandle<'a>,
    pub nv_index: NvHandle<'a>,
    pub data: Tpm2bMaxNvBuffer<'a>,
    pub offset: u16,
}

impl Command for NVWrite<'_> {
    const CMD_CODE: TpmCc = TpmCc::NVWrite;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.auth_handle, self.nv_index.into()]
    }
    type Response<'a> = ();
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
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_nv_auth))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_nv_index))?,
        ])
    }
    fn unmarshal(
        &[auth_handle, nv_index]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle,
            nv_index: try_from_entity_handle::<2, _>(nv_index)?,
            data: unmarshal_parameter::<1, _>(src, None)?,
            offset: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

/// TPM2_NV_Increment (Command)
#[doc(alias = "TPM2_NV_Increment")]
#[doc(alias = "NV_Increment_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVIncrement<'a> {
    pub auth_handle: EntityHandle<'a>,
    pub nv_index: NvHandle<'a>,
}

impl Command for NVIncrement<'_> {
    const CMD_CODE: TpmCc = TpmCc::NVIncrement;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.auth_handle, self.nv_index.into()]
    }
    type Response<'a> = ();
}
impl Marshal for NVIncrement<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for NVIncrement<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_nv_auth))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_nv_index))?,
        ])
    }
    fn unmarshal(
        &[auth_handle, nv_index]: &[EntityHandle<'a>; 2],
        _: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle,
            nv_index: try_from_entity_handle::<2, _>(nv_index)?,
        })
    }
}

/// TPM2_NV_Extend (Command)
#[doc(alias = "TPM2_NV_Extend")]
#[doc(alias = "NV_Extend_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVExtend<'a> {
    pub auth_handle: EntityHandle<'a>,
    pub nv_index: NvHandle<'a>,
    pub data: Tpm2bMaxNvBuffer<'a>,
}

impl Command for NVExtend<'_> {
    const CMD_CODE: TpmCc = TpmCc::NVExtend;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.auth_handle, self.nv_index.into()]
    }
    type Response<'a> = ();
}
impl Marshal for NVExtend<'_> {
    const MAX_SIZE: usize = Tpm2bMaxNvBuffer::MAX_SIZE;
    type MaxBuffer = [u8; NVExtend::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.data.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for NVExtend<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_nv_auth))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_nv_index))?,
        ])
    }
    fn unmarshal(
        &[auth_handle, nv_index]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle,
            nv_index: try_from_entity_handle::<2, _>(nv_index)?,
            data: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

/// TPM2_NV_SetBits (Command)
#[doc(alias = "TPM2_NV_SetBits")]
#[doc(alias = "NV_SetBits_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVSetBits<'a> {
    pub auth_handle: EntityHandle<'a>,
    pub nv_index: NvHandle<'a>,
    pub bits: u64,
}

impl Command for NVSetBits<'_> {
    const CMD_CODE: TpmCc = TpmCc::NVSetBits;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.auth_handle, self.nv_index.into()]
    }
    type Response<'a> = ();
}
impl Marshal for NVSetBits<'_> {
    const MAX_SIZE: usize = u64::MAX_SIZE;
    type MaxBuffer = [u8; NVSetBits::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.bits.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for NVSetBits<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_nv_auth))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_nv_index))?,
        ])
    }
    fn unmarshal(
        &[auth_handle, nv_index]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle,
            nv_index: try_from_entity_handle::<2, _>(nv_index)?,
            bits: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

/// TPM2_NV_WriteLock (Command)
#[doc(alias = "TPM2_NV_WriteLock")]
#[doc(alias = "NV_WriteLock_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVWriteLock<'a> {
    pub auth_handle: EntityHandle<'a>,
    pub nv_index: NvHandle<'a>,
}

impl Command for NVWriteLock<'_> {
    const CMD_CODE: TpmCc = TpmCc::NVWriteLock;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.auth_handle, self.nv_index.into()]
    }
    type Response<'a> = ();
}
impl Marshal for NVWriteLock<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for NVWriteLock<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_nv_auth))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_nv_index))?,
        ])
    }
    fn unmarshal(
        &[auth_handle, nv_index]: &[EntityHandle<'a>; 2],
        _: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle,
            nv_index: try_from_entity_handle::<2, _>(nv_index)?,
        })
    }
}

/// TPM2_NV_GlobalWriteLock (Command)
#[doc(alias = "TPM2_NV_GlobalWriteLock")]
#[doc(alias = "NV_GlobalWriteLock_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVGlobalWriteLock {
    pub auth_handle: Handle,
}

impl Command for NVGlobalWriteLock {
    const CMD_CODE: TpmCc = TpmCc::NVGlobalWriteLock;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth_handle)]
    }
    type Response<'a> = ();
}
impl Marshal for NVGlobalWriteLock {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for NVGlobalWriteLock {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(
            src,
            Some(Handle::validate_provision),
        )?])
    }
    fn unmarshal(&[auth_handle]: &[EntityHandle<'a>; 1], _: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle: try_from_entity_handle::<1, _>(auth_handle)?,
        })
    }
}

/// TPM2_NV_Read (Command)
#[doc(alias = "TPM2_NV_Read")]
#[doc(alias = "NV_Read_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVRead<'a> {
    pub auth_handle: EntityHandle<'a>,
    pub nv_index: NvHandle<'a>,
    pub size: u16,
    pub offset: u16,
}
/// TPM2_NV_Read (Response)
#[doc(alias = "NV_Read_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVReadRsp<'a> {
    pub data: Tpm2bMaxNvBuffer<'a>,
}

impl Command for NVRead<'_> {
    const CMD_CODE: TpmCc = TpmCc::NVRead;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.auth_handle, self.nv_index.into()]
    }
    type Response<'a> = NVReadRsp<'a>;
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
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_nv_auth))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_nv_index))?,
        ])
    }
    fn unmarshal(
        &[auth_handle, nv_index]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle,
            nv_index: try_from_entity_handle::<2, _>(nv_index)?,
            size: unmarshal_parameter::<1, _>(src, None)?,
            offset: unmarshal_parameter::<2, _>(src, None)?,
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
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            data: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_NV_ReadLock (Command)
#[doc(alias = "TPM2_NV_ReadLock")]
#[doc(alias = "NV_ReadLock_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVReadLock<'a> {
    pub auth_handle: EntityHandle<'a>,
    pub nv_index: NvHandle<'a>,
}

impl Command for NVReadLock<'_> {
    const CMD_CODE: TpmCc = TpmCc::NVReadLock;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.auth_handle, self.nv_index.into()]
    }
    type Response<'a> = ();
}
impl Marshal for NVReadLock<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for NVReadLock<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_nv_auth))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_nv_index))?,
        ])
    }
    fn unmarshal(
        &[auth_handle, nv_index]: &[EntityHandle<'a>; 2],
        _: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle,
            nv_index: try_from_entity_handle::<2, _>(nv_index)?,
        })
    }
}

/// TPM2_NV_ChangeAuth (Command)
#[doc(alias = "TPM2_NV_ChangeAuth")]
#[doc(alias = "NV_ChangeAuth_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVChangeAuth<'a> {
    pub nv_index: NvHandle<'a>,
    pub new_auth: Tpm2bAuth<'a>,
}

impl Command for NVChangeAuth<'_> {
    const CMD_CODE: TpmCc = TpmCc::NVChangeAuth;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.nv_index.into()]
    }
    type Response<'a> = ();
}
impl Marshal for NVChangeAuth<'_> {
    const MAX_SIZE: usize = Tpm2bAuth::MAX_SIZE;
    type MaxBuffer = [u8; NVChangeAuth::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.new_auth.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for NVChangeAuth<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_nv_index))?])
    }
    fn unmarshal(&[nv_index]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            nv_index: try_from_entity_handle::<1, _>(nv_index)?,
            new_auth: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

/// TPM2_NV_Certify (Command)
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
/// TPM2_NV_Certify (Response)
#[doc(alias = "NV_Certify_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVCertifyRsp<'a> {
    pub certify_info: Tpm2bAttest<'a>,
    pub signature: Option<TpmtSignature<'a>>,
}

impl Command for NVCertify<'_> {
    const CMD_CODE: TpmCc = TpmCc::NVCertify;
    const NUM_HANDLES: usize = 3;
    type HandleArray<T> = [T; 3];
    fn handles(&self) -> [EntityHandle<'_>; 3] {
        [
            self.sign_handle.into(),
            self.auth_handle,
            self.nv_index.into(),
        ]
    }
    type Response<'a> = NVCertifyRsp<'a>;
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
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 3], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_object_or_null))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_nv_auth))?,
            unmarshal_handle::<3>(src, Some(Handle::validate_nv_index))?,
        ])
    }
    fn unmarshal(
        &[sign_handle, auth_handle, nv_index]: &[EntityHandle<'a>; 3],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            sign_handle: try_from_entity_handle::<1, _>(sign_handle)?,
            auth_handle,
            nv_index: try_from_entity_handle::<3, _>(nv_index)?,
            qualifying_data: unmarshal_parameter::<1, _>(src, None)?,
            in_scheme: unmarshal_parameter::<2, _>(src, None)?,
            size: unmarshal_parameter::<3, _>(src, None)?,
            offset: unmarshal_parameter::<4, _>(src, None)?,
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
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            certify_info: Unmarshal::unmarshal(src)?,
            signature: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_NV_DefineSpace2 (Command)
#[doc(alias = "TPM2_NV_DefineSpace2")]
#[doc(alias = "NV_DefineSpace2_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVDefineSpace2<'a> {
    pub auth_handle: Handle,
    pub auth: Tpm2bAuth<'a>,
    pub public_info: Tpm2bNvPublic2<'a>,
}

impl Command for NVDefineSpace2<'_> {
    const CMD_CODE: TpmCc = TpmCc::NVDefineSpace2;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth_handle)]
    }
    type Response<'a> = ();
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
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(
            src,
            Some(Handle::validate_provision),
        )?])
    }
    fn unmarshal(
        &[auth_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle: try_from_entity_handle::<1, _>(auth_handle)?,
            auth: unmarshal_parameter::<1, _>(src, None)?,
            public_info: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

/// TPM2_NV_ReadPublic2 (Command)
#[doc(alias = "TPM2_NV_ReadPublic2")]
#[doc(alias = "NV_ReadPublic2_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVReadPublic2<'a> {
    /// Only sessions that compute `cpHash` use this Name. Without one, any
    /// Name can be given, e.g. when using this command to learn the Name.
    pub nv_index: NvHandle<'a>,
}
/// TPM2_NV_ReadPublic2 (Response)
#[doc(alias = "NV_ReadPublic2_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct NVReadPublic2Rsp<'a> {
    pub nv_public: Tpm2bNvPublic2<'a>,
    pub nv_name: Name<'a>,
}

impl Command for NVReadPublic2<'_> {
    const CMD_CODE: TpmCc = TpmCc::NVReadPublic2;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.nv_index.into()]
    }
    type Response<'a> = NVReadPublic2Rsp<'a>;
}
impl Marshal for NVReadPublic2<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for NVReadPublic2<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(
            src,
            Some(Handle::validate_nv_exp_index),
        )?])
    }
    fn unmarshal(&[nv_index]: &[EntityHandle<'a>; 1], _: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            nv_index: try_from_entity_handle::<1, _>(nv_index)?,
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
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            nv_public: Unmarshal::unmarshal(src)?,
            nv_name: Unmarshal::unmarshal(src)?,
        })
    }
}
