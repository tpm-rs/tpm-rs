//! TPM 2.0 Object Commands
//!
//! This module implements the "Object Commands" commands defined in
//! **Section 12** of the TPM 2.0 Specification.
//!
//! These commands support creating, loading, clearing, and describing
//! TPM cryptographic keys and objects.
#![allow(deprecated)] // So we can define the now-deprecated `CreateLoaded`.
use super::{Command, Response, UnmarshalCommand, UnmarshalResponse};
use crate::{errors::UnmarshalError, marshal::marshal_helper, *};

/// [TPM2.0 1.83] 12.1 TPM2_Create (Command)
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
/// [TPM2.0 1.83] 12.1 TPM2_Create (Response)
#[doc(alias = "Create_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct CreateRsp<'a> {
    pub out_private: Tpm2bPrivate<'a>,
    pub out_public: Tpm2bPublic<'a>,
    pub creation_data: Tpm2bCreationData<'a>,
    pub creation_hash: Tpm2bDigest<'a>,
    pub creation_ticket: TpmtTkCreation<'a>,
}

impl<'a> Command for Create<'a> {
    const CMD_CODE: TpmCc = TpmCc::Create;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = CreateRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.parent_handle.into()]
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[parent_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            parent_handle: parent_handle.try_into()?,
            in_sensitive: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            in_public: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
            outside_info: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(3))?,
            creation_pcr: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(4))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_private: Unmarshal::unmarshal(src)?,
            out_public: Unmarshal::unmarshal(src)?,
            creation_data: Unmarshal::unmarshal(src)?,
            creation_hash: Unmarshal::unmarshal(src)?,
            creation_ticket: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 12.2 TPM2_Load (Command)
#[doc(alias = "TPM2_Load")]
#[doc(alias = "Load_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Load<'a> {
    pub parent_handle: ObjectHandle<'a>,
    pub in_private: Tpm2bPrivate<'a>,
    pub in_public: Tpm2bPublic<'a>,
}
/// [TPM2.0 1.83] 12.2 TPM2_Load (Response)
#[doc(alias = "Load_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct LoadRsp<'a> {
    pub object_handle: Handle,
    pub name: Name<'a>,
}

impl<'a> Command for Load<'a> {
    const CMD_CODE: TpmCc = TpmCc::Load;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = LoadRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.parent_handle.into()]
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[parent_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            parent_handle: parent_handle.try_into()?,
            in_private: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            in_public: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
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
    fn unmarshal_response(
        object_handle: Handle,
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        Ok(Self {
            object_handle,
            name: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 12.4 TPM2_ReadPublic (Command)
#[doc(alias = "TPM2_ReadPublic")]
#[doc(alias = "ReadPublic_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ReadPublic<'a> {
    /// Only sessions that compute `cpHash` use this Name. Without one, any
    /// Name can be given, e.g. when using this command to learn the Name.
    pub object_handle: ObjectHandle<'a>,
}
/// [TPM2.0 1.83] 12.4 TPM2_ReadPublic (Response)
#[doc(alias = "ReadPublic_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ReadPublicRsp<'a> {
    pub out_public: Tpm2bPublic<'a>,
    pub name: Name<'a>,
    pub qualified_name: Name<'a>,
}

impl<'a> Command for ReadPublic<'a> {
    const CMD_CODE: TpmCc = TpmCc::ReadPublic;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = ReadPublicRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.object_handle.into()]
    }
}
impl Marshal for ReadPublic<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for ReadPublic<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        _: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[object_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            object_handle: object_handle.try_into()?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            // The public area may have a `TPM_ALG_NULL` name algorithm.
            out_public: Tpm2bPublic::unmarshal_nullable(src)?,
            name: Unmarshal::unmarshal(src)?,
            qualified_name: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 12.5 TPM2_ActivateCredential (Command)
#[doc(alias = "TPM2_ActivateCredential")]
#[doc(alias = "ActivateCredential_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ActivateCredential<'a> {
    pub activate_handle: ObjectHandle<'a>,
    pub key_handle: ObjectHandle<'a>,
    pub credential_blob: Tpm2bIdObject<'a>,
    /// The encrypted secret used to decrypt the credential blob.
    pub secret: Tpm2bEncryptedSecret<'a>,
}
/// [TPM2.0 1.83] 12.5 TPM2_ActivateCredential (Response)
#[doc(alias = "ActivateCredential_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct ActivateCredentialRsp<'a> {
    /// The decrypted credential data (typically a symmetric key or a direct challenge/response).
    pub cert_info: Tpm2bDigest<'a>,
}

impl<'a> Command for ActivateCredential<'a> {
    const CMD_CODE: TpmCc = TpmCc::ActivateCredential;
    type Handles = [EntityHandle<'a>; 2];
    type Response<'r> = ActivateCredentialRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.activate_handle.into(), self.key_handle.into()]
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[activate_handle, key_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            activate_handle: activate_handle.try_into()?,
            key_handle: key_handle.try_into()?,
            credential_blob: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            secret: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            cert_info: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 12.6 TPM2_MakeCredential (Command)
#[doc(alias = "TPM2_MakeCredential")]
#[doc(alias = "MakeCredential_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct MakeCredential<'a> {
    pub handle: ObjectHandle<'a>,
    pub credential: Tpm2bDigest<'a>,
    pub object_name: Name<'a>,
}
/// [TPM2.0 1.83] 12.6 TPM2_MakeCredential (Response)
#[doc(alias = "MakeCredential_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct MakeCredentialRsp<'a> {
    /// The encrypted credential block (contains the encrypted credential).
    pub credential_blob: Tpm2bIdObject<'a>,
    /// The encrypted secret key (seed) that is used to derive the credential decryption key.
    pub secret: Tpm2bEncryptedSecret<'a>,
}

impl<'a> Command for MakeCredential<'a> {
    const CMD_CODE: TpmCc = TpmCc::MakeCredential;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = MakeCredentialRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.handle.into()]
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            handle: handle.try_into()?,
            credential: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            object_name: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            credential_blob: Unmarshal::unmarshal(src)?,
            secret: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 12.7 TPM2_Unseal (Command)
#[doc(alias = "TPM2_Unseal")]
#[doc(alias = "Unseal_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Unseal<'a> {
    pub item_handle: ObjectHandle<'a>,
}
/// [TPM2.0 1.83] 12.7 TPM2_Unseal (Response)
#[doc(alias = "Unseal_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct UnsealRsp<'a> {
    pub out_data: Tpm2bSensitiveData<'a>,
}

impl<'a> Command for Unseal<'a> {
    const CMD_CODE: TpmCc = TpmCc::Unseal;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = UnsealRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.item_handle.into()]
    }
}
impl Marshal for Unseal<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for Unseal<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        _: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[item_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            item_handle: item_handle.try_into()?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_data: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 12.8 TPM2_ObjectChangeAuth (Command)
#[doc(alias = "TPM2_ObjectChangeAuth")]
#[doc(alias = "ObjectChangeAuth_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ObjectChangeAuth<'a> {
    pub object_handle: ObjectHandle<'a>,
    pub parent_handle: ObjectHandle<'a>,
    pub new_auth: Tpm2bAuth<'a>,
}
/// [TPM2.0 1.83] 12.8 TPM2_ObjectChangeAuth (Response)
#[doc(alias = "ObjectChangeAuth_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct ObjectChangeAuthRsp<'a> {
    pub out_private: Tpm2bPrivate<'a>,
}

impl<'a> Command for ObjectChangeAuth<'a> {
    const CMD_CODE: TpmCc = TpmCc::ObjectChangeAuth;
    type Handles = [EntityHandle<'a>; 2];
    type Response<'r> = ObjectChangeAuthRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.object_handle.into(), self.parent_handle.into()]
    }
}
impl Marshal for ObjectChangeAuth<'_> {
    const MAX_SIZE: usize = Tpm2bAuth::MAX_SIZE;
    type MaxBuffer = [u8; ObjectChangeAuth::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.new_auth.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for ObjectChangeAuth<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[object_handle, parent_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            object_handle: object_handle.try_into()?,
            parent_handle: parent_handle.try_into()?,
            new_auth: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_private: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 12.3 TPM2_LoadExternal (Command)
#[doc(alias = "TPM2_LoadExternal")]
#[doc(alias = "LoadExternal_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct LoadExternal<'a> {
    pub in_private: Option<Tpm2bSensitive<'a>>,
    pub in_public: Tpm2bPublic<'a>,
    pub hierarchy: Handle,
}
/// [TPM2.0 1.83] 12.3 TPM2_LoadExternal (Response)
#[doc(alias = "LoadExternal_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct LoadExternalRsp<'a> {
    pub object_handle: Handle,
    pub name: Name<'a>,
}

impl<'a> Command for LoadExternal<'a> {
    const CMD_CODE: TpmCc = TpmCc::LoadExternal;
    type Handles = [EntityHandle<'a>; 0];
    type Response<'r> = LoadExternalRsp<'r>;
    fn handles(&self) -> Self::Handles {
        []
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            in_private: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            // `TPM2B_PUBLIC+`: the name algorithm may be `TPM_ALG_NULL`.
            in_public: Tpm2bPublic::unmarshal_nullable(src).map_err(|e| e.in_parameter(2))?,
            // `TPMI_RH_HIERARCHY+`: must be a hierarchy handle (or `TPM_RH_NULL`).
            hierarchy: TpmiRhHierarchy::unmarshal(src)
                .map_err(|e| e.in_parameter(3))?
                .0,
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
    fn unmarshal_response(
        object_handle: Handle,
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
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

impl<'a> Command for CreateLoaded<'a> {
    const CMD_CODE: TpmCc = TpmCc::CreateLoaded;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = CreateLoadedRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.parent_handle]
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[parent_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            parent_handle,
            in_sensitive: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            in_public: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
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
    fn unmarshal_response(
        object_handle: Self::Handle,
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        Ok(Self {
            object_handle,
            out_private: Unmarshal::unmarshal(src)?,
            out_public: Unmarshal::unmarshal(src)?,
            name: Unmarshal::unmarshal(src)?,
        })
    }
}
