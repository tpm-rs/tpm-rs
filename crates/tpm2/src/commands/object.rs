//! TPM 2.0 Object Commands
//!
//! This module implements the "Object Commands" commands defined in
//! **Section 12** of the TPM 2.0 Specification.
use super::{
    Command, Response, UnmarshalCommand, UnmarshalResponse, try_from_entity_handle,
    unmarshal_handle, unmarshal_parameter,
};
use crate::{
    errors::{TpmRc, UnmarshalError},
    marshal::marshal_helper,
    *,
};

/// TPM2_Create (Command)
#[doc(alias = "TPM2_Create")]
#[doc(alias = "Create_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Create<'a> {
    pub parent_handle: ObjectHandle<'a>,
    pub in_sensitive: Tpm2bSensitiveCreate<'a>,
    pub in_public: Tpm2bPublic<'a>,
    pub outside_info: Tpm2bData<'a>,
    pub creation_pcr: TpmlPcrSelection,
}
/// TPM2_Create (Response)
#[doc(alias = "Create_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct CreateRsp<'a> {
    pub out_private: Tpm2bPrivate<'a>,
    pub out_public: Tpm2bPublic<'a>,
    pub creation_data: Tpm2bCreationData<'a>,
    pub creation_hash: Tpm2bDigest<'a>,
    pub creation_ticket: TpmtTkCreation<'a>,
}

impl Command for Create<'_> {
    const CMD_CODE: TpmCc = TpmCc::Create;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.parent_handle.into()]
    }
    type Response<'a> = CreateRsp<'a>;
}
impl Marshal for Create<'_> {
    const MAX_SIZE: usize = Tpm2bSensitiveCreate::MAX_SIZE
        + Tpm2bPublic::MAX_SIZE
        + Tpm2bData::MAX_SIZE
        + TpmlPcrSelection::MAX_SIZE;
    type MaxBuffer = [u8; Create::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.in_sensitive, dst, 0);
        let count = marshal_helper(&self.in_public, dst, count);
        let count = marshal_helper(&self.outside_info, dst, count);
        marshal_helper(&self.creation_pcr, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for Create<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(
        &[parent_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            parent_handle: try_from_entity_handle::<1, _>(parent_handle)?,
            in_sensitive: unmarshal_parameter::<1, _>(src, None)?,
            in_public: unmarshal_parameter::<2, _>(src, Some(Tpm2bPublic::validate_name_alg))?,
            outside_info: unmarshal_parameter::<3, _>(src, None)?,
            creation_pcr: unmarshal_parameter::<4, _>(src, None)?,
        })
    }
}

impl Response for CreateRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for CreateRsp<'_> {
    const MAX_SIZE: usize = Tpm2bPrivate::MAX_SIZE
        + Tpm2bPublic::MAX_SIZE
        + Tpm2bCreationData::MAX_SIZE
        + Tpm2bDigest::MAX_SIZE
        + TpmtTkCreation::MAX_SIZE;
    type MaxBuffer = [u8; CreateRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.out_private, dst, 0);
        let count = marshal_helper(&self.out_public, dst, count);
        let count = marshal_helper(&self.creation_data, dst, count);
        let count = marshal_helper(&self.creation_hash, dst, count);
        marshal_helper(&self.creation_ticket, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for CreateRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_private: Unmarshal::unmarshal(src)?,
            out_public: Unmarshal::unmarshal(src)?,
            creation_data: Unmarshal::unmarshal(src)?,
            creation_hash: Unmarshal::unmarshal(src)?,
            creation_ticket: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_Load (Command)
#[doc(alias = "TPM2_Load")]
#[doc(alias = "Load_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Load<'a> {
    pub parent_handle: ObjectHandle<'a>,
    pub in_private: Tpm2bPrivate<'a>,
    pub in_public: Tpm2bPublic<'a>,
}
/// TPM2_Load (Response)
#[doc(alias = "Load_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct LoadRsp<'a> {
    pub object_handle: Handle,
    pub name: Name<'a>,
}

impl Command for Load<'_> {
    const CMD_CODE: TpmCc = TpmCc::Load;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.parent_handle.into()]
    }
    type Response<'a> = LoadRsp<'a>;
}
impl Marshal for Load<'_> {
    const MAX_SIZE: usize = Tpm2bPrivate::MAX_SIZE + Tpm2bPublic::MAX_SIZE;
    type MaxBuffer = [u8; Load::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.in_private, dst, 0);
        marshal_helper(&self.in_public, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for Load<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(
        &[parent_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            parent_handle: try_from_entity_handle::<1, _>(parent_handle)?,
            in_private: unmarshal_parameter::<1, _>(src, None)?,
            in_public: unmarshal_parameter::<2, _>(src, Some(Tpm2bPublic::validate_name_alg))?,
        })
    }
}

impl Response for LoadRsp<'_> {
    type Handle = Handle;
    fn handle(&self) -> Handle {
        self.object_handle
    }
}
impl Marshal for LoadRsp<'_> {
    const MAX_SIZE: usize = Name::MAX_SIZE;
    type MaxBuffer = [u8; LoadRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.name.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for LoadRsp<'a> {
    fn unmarshal(object_handle: Handle, src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            object_handle,
            name: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_ReadPublic (Command)
#[doc(alias = "TPM2_ReadPublic")]
#[doc(alias = "ReadPublic_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ReadPublic<'a> {
    /// Only sessions that compute `cpHash` use this Name. Without one, any
    /// Name can be given, e.g. when using this command to learn the Name.
    pub object_handle: ObjectHandle<'a>,
}
/// TPM2_ReadPublic (Response)
#[doc(alias = "ReadPublic_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ReadPublicRsp<'a> {
    pub out_public: Tpm2bPublic<'a>,
    pub name: Name<'a>,
    pub qualified_name: Name<'a>,
}

impl Command for ReadPublic<'_> {
    const CMD_CODE: TpmCc = TpmCc::ReadPublic;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.object_handle.into()]
    }
    type Response<'a> = ReadPublicRsp<'a>;
}
impl Marshal for ReadPublic<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for ReadPublic<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(
        &[object_handle]: &[EntityHandle<'a>; 1],
        _: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            object_handle: try_from_entity_handle::<1, _>(object_handle)?,
        })
    }
}

impl Response for ReadPublicRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for ReadPublicRsp<'_> {
    const MAX_SIZE: usize = Tpm2bPublic::MAX_SIZE + Name::MAX_SIZE + Name::MAX_SIZE;
    type MaxBuffer = [u8; ReadPublicRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.out_public, dst, 0);
        let count = marshal_helper(&self.name, dst, count);
        marshal_helper(&self.qualified_name, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for ReadPublicRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            // The public area may have a `TPM_ALG_NULL` name algorithm.
            out_public: Unmarshal::unmarshal(src)?,
            name: Unmarshal::unmarshal(src)?,
            qualified_name: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_ActivateCredential (Command)
#[doc(alias = "TPM2_ActivateCredential")]
#[doc(alias = "ActivateCredential_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ActivateCredential<'a> {
    pub activate_handle: ObjectHandle<'a>,
    pub key_handle: ObjectHandle<'a>,
    pub credential_blob: Tpm2bIdObject<'a>,
    pub secret: Tpm2bEncryptedSecret<'a>,
}
/// TPM2_ActivateCredential (Response)
#[doc(alias = "ActivateCredential_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ActivateCredentialRsp<'a> {
    pub cert_info: Tpm2bDigest<'a>,
}

impl Command for ActivateCredential<'_> {
    const CMD_CODE: TpmCc = TpmCc::ActivateCredential;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.activate_handle.into(), self.key_handle.into()]
    }
    type Response<'a> = ActivateCredentialRsp<'a>;
}
impl Marshal for ActivateCredential<'_> {
    const MAX_SIZE: usize = Tpm2bIdObject::MAX_SIZE + Tpm2bEncryptedSecret::MAX_SIZE;
    type MaxBuffer = [u8; ActivateCredential::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.credential_blob, dst, 0);
        marshal_helper(&self.secret, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for ActivateCredential<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Handle::validate_object)?,
            unmarshal_handle::<2>(src, Handle::validate_object)?,
        ])
    }
    fn unmarshal(
        &[activate_handle, key_handle]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            activate_handle: try_from_entity_handle::<1, _>(activate_handle)?,
            key_handle: try_from_entity_handle::<2, _>(key_handle)?,
            credential_blob: unmarshal_parameter::<1, _>(src, None)?,
            secret: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

impl Response for ActivateCredentialRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for ActivateCredentialRsp<'_> {
    const MAX_SIZE: usize = Tpm2bDigest::MAX_SIZE;
    type MaxBuffer = [u8; ActivateCredentialRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.cert_info.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for ActivateCredentialRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            cert_info: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_MakeCredential (Command)
#[doc(alias = "TPM2_MakeCredential")]
#[doc(alias = "MakeCredential_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct MakeCredential<'a> {
    pub handle: ObjectHandle<'a>,
    pub credential: Tpm2bDigest<'a>,
    pub object_name: Name<'a>,
}
/// TPM2_MakeCredential (Response)
#[doc(alias = "MakeCredential_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct MakeCredentialRsp<'a> {
    pub credential_blob: Tpm2bIdObject<'a>,
    pub secret: Tpm2bEncryptedSecret<'a>,
}

impl Command for MakeCredential<'_> {
    const CMD_CODE: TpmCc = TpmCc::MakeCredential;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.handle.into()]
    }
    type Response<'a> = MakeCredentialRsp<'a>;
}
impl Marshal for MakeCredential<'_> {
    const MAX_SIZE: usize = Tpm2bDigest::MAX_SIZE + Name::MAX_SIZE;
    type MaxBuffer = [u8; MakeCredential::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.credential, dst, 0);
        marshal_helper(&self.object_name, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for MakeCredential<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(&[handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            handle: try_from_entity_handle::<1, _>(handle)?,
            credential: unmarshal_parameter::<1, _>(src, None)?,
            object_name: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

impl Response for MakeCredentialRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for MakeCredentialRsp<'_> {
    const MAX_SIZE: usize = Tpm2bIdObject::MAX_SIZE + Tpm2bEncryptedSecret::MAX_SIZE;
    type MaxBuffer = [u8; MakeCredentialRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.credential_blob, dst, 0);
        marshal_helper(&self.secret, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for MakeCredentialRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            credential_blob: Unmarshal::unmarshal(src)?,
            secret: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_Unseal (Command)
#[doc(alias = "TPM2_Unseal")]
#[doc(alias = "Unseal_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Unseal<'a> {
    pub item_handle: ObjectHandle<'a>,
}
/// TPM2_Unseal (Response)
#[doc(alias = "Unseal_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct UnsealRsp<'a> {
    pub out_data: Tpm2bSensitiveData<'a>,
}

impl Command for Unseal<'_> {
    const CMD_CODE: TpmCc = TpmCc::Unseal;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.item_handle.into()]
    }
    type Response<'a> = UnsealRsp<'a>;
}
impl Marshal for Unseal<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for Unseal<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(&[item_handle]: &[EntityHandle<'a>; 1], _: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            item_handle: try_from_entity_handle::<1, _>(item_handle)?,
        })
    }
}

impl Response for UnsealRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for UnsealRsp<'_> {
    const MAX_SIZE: usize = Tpm2bSensitiveData::MAX_SIZE;
    type MaxBuffer = [u8; UnsealRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.out_data.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for UnsealRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_data: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_ObjectChangeAuth (Command)
#[doc(alias = "TPM2_ObjectChangeAuth")]
#[doc(alias = "ObjectChangeAuth_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ObjectChangeAuth<'a> {
    pub object_handle: ObjectHandle<'a>,
    pub parent_handle: ObjectHandle<'a>,
    pub new_auth: Tpm2bAuth<'a>,
}
/// TPM2_ObjectChangeAuth (Response)
#[doc(alias = "ObjectChangeAuth_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ObjectChangeAuthRsp<'a> {
    pub out_private: Tpm2bPrivate<'a>,
}

impl Command for ObjectChangeAuth<'_> {
    const CMD_CODE: TpmCc = TpmCc::ObjectChangeAuth;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [self.object_handle.into(), self.parent_handle.into()]
    }
    type Response<'a> = ObjectChangeAuthRsp<'a>;
}
impl Marshal for ObjectChangeAuth<'_> {
    const MAX_SIZE: usize = Tpm2bAuth::MAX_SIZE;
    type MaxBuffer = [u8; ObjectChangeAuth::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.new_auth.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for ObjectChangeAuth<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Handle::validate_object)?,
            unmarshal_handle::<2>(src, Handle::validate_object)?,
        ])
    }
    fn unmarshal(
        &[object_handle, parent_handle]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            object_handle: try_from_entity_handle::<1, _>(object_handle)?,
            parent_handle: try_from_entity_handle::<2, _>(parent_handle)?,
            new_auth: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

impl Response for ObjectChangeAuthRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for ObjectChangeAuthRsp<'_> {
    const MAX_SIZE: usize = Tpm2bPrivate::MAX_SIZE;
    type MaxBuffer = [u8; ObjectChangeAuthRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.out_private.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for ObjectChangeAuthRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_private: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_LoadExternal (Command)
#[doc(alias = "TPM2_LoadExternal")]
#[doc(alias = "LoadExternal_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct LoadExternal<'a> {
    pub in_private: Option<Tpm2bSensitive<'a>>,
    pub in_public: Tpm2bPublic<'a>,
    pub hierarchy: Handle,
}
/// TPM2_LoadExternal (Response)
#[doc(alias = "LoadExternal_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct LoadExternalRsp<'a> {
    pub object_handle: Handle,
    pub name: Name<'a>,
}

impl Command for LoadExternal<'_> {
    const CMD_CODE: TpmCc = TpmCc::LoadExternal;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = LoadExternalRsp<'a>;
}
impl Marshal for LoadExternal<'_> {
    const MAX_SIZE: usize =
        <Option<Tpm2bSensitive>>::MAX_SIZE + Tpm2bPublic::MAX_SIZE + Handle::MAX_SIZE;
    type MaxBuffer = [u8; LoadExternal::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.in_private, dst, 0);
        let count = marshal_helper(&self.in_public, dst, count);
        marshal_helper(&self.hierarchy, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for LoadExternal<'a> {
    fn unmarshal_handles(_: &mut &[u8]) -> Result<[Handle; 0], TpmRc> {
        Ok([])
    }
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            in_private: unmarshal_parameter::<1, _>(src, None)?,
            // The public area may have a `TPM_ALG_NULL` name algorithm.
            in_public: unmarshal_parameter::<2, _>(src, None)?,
            // `hierarchy` is a `TPMI_RH_HIERARCHY+` command parameter.
            hierarchy: unmarshal_parameter::<3, _>(src, Some(Handle::validate_hierarchy))?,
        })
    }
}

impl Response for LoadExternalRsp<'_> {
    type Handle = Handle;
    fn handle(&self) -> Handle {
        self.object_handle
    }
}
impl Marshal for LoadExternalRsp<'_> {
    const MAX_SIZE: usize = Name::MAX_SIZE;
    type MaxBuffer = [u8; LoadExternalRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.name.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for LoadExternalRsp<'a> {
    fn unmarshal(object_handle: Handle, src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            object_handle,
            name: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 12.9 TPM2_CreateLoaded (Command)
///
/// Deprecated in v184 (to avoid issues with "Derived Objects" and "Derivation
/// Parents"; [`Create`]/[`CreatePrimary`](super::CreatePrimary) and [`Load`]
/// can be used instead), but still defined because the TPM implementation
/// supports it.
#[doc(alias = "TPM2_CreateLoaded")]
#[doc(alias = "CreateLoaded_In")]
#[deprecated]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct CreateLoaded<'a> {
    pub parent_handle: EntityHandle<'a>,
    pub in_sensitive: Tpm2bSensitiveCreate<'a>,
    pub in_public: Tpm2bTemplate<'a>,
}
/// [TPM2.0 1.83] 12.9 TPM2_CreateLoaded (Response)
#[doc(alias = "CreateLoaded_Out")]
#[deprecated]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct CreateLoadedRsp<'a> {
    pub object_handle: Handle,
    pub out_private: Tpm2bPrivate<'a>,
    pub out_public: Tpm2bPublic<'a>,
    pub name: Name<'a>,
}

impl Command for CreateLoaded<'_> {
    const CMD_CODE: TpmCc = TpmCc::CreateLoaded;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.parent_handle]
    }
    type Response<'a> = CreateLoadedRsp<'a>;
}
impl Marshal for CreateLoaded<'_> {
    const MAX_SIZE: usize = Tpm2bSensitiveCreate::MAX_SIZE + Tpm2bTemplate::MAX_SIZE;
    type MaxBuffer = [u8; CreateLoaded::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.in_sensitive, dst, 0);
        marshal_helper(&self.in_public, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for CreateLoaded<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_parent)?])
    }
    fn unmarshal(
        &[parent_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            parent_handle,
            in_sensitive: unmarshal_parameter::<1, _>(src, None)?,
            in_public: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

impl Response for CreateLoadedRsp<'_> {
    type Handle = Handle;
    fn handle(&self) -> Self::Handle {
        self.object_handle
    }
}
impl Marshal for CreateLoadedRsp<'_> {
    const MAX_SIZE: usize = Tpm2bPrivate::MAX_SIZE + Tpm2bPublic::MAX_SIZE + Name::MAX_SIZE;
    type MaxBuffer = [u8; CreateLoadedRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.out_private, dst, 0);
        let count = marshal_helper(&self.out_public, dst, count);
        marshal_helper(&self.name, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for CreateLoadedRsp<'a> {
    fn unmarshal(object_handle: Self::Handle, src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            object_handle,
            out_private: Unmarshal::unmarshal(src)?,
            out_public: Unmarshal::unmarshal(src)?,
            name: Unmarshal::unmarshal(src)?,
        })
    }
}
