//! TPM 2.0 Symmetric Primitives Commands
//!
//! This module implements the "Symmetric Primitives" commands defined in
//! **Section 15** of the TPM 2.0 Specification.
use super::{
    Command, Response, UnmarshalCommand, UnmarshalResponse, try_from_entity_handle,
    unmarshal_handle, unmarshal_parameter,
};
use crate::{
    errors::{TpmRc, UnmarshalError},
    marshal::marshal_helper,
    *,
};

/// TPM2_EncryptDecrypt (Command)
#[doc(alias = "TPM2_EncryptDecrypt")]
#[doc(alias = "EncryptDecrypt_In")]
#[deprecated]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct EncryptDecrypt<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub decrypt: bool,
    pub mode: Option<TpmiAlgCipherMode>,
    pub iv_in: Tpm2bIv<'a>,
    pub in_data: Tpm2bMaxBuffer<'a>,
}
/// TPM2_EncryptDecrypt (Response)
#[doc(alias = "EncryptDecrypt_Out")]
#[deprecated]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct EncryptDecryptRsp<'a> {
    pub out_data: Tpm2bMaxBuffer<'a>,
    pub iv_out: Tpm2bIv<'a>,
}

impl Command for EncryptDecrypt<'_> {
    const CMD_CODE: TpmCc = TpmCc::EncryptDecrypt;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.key_handle.into()]
    }
    type Response<'a> = EncryptDecryptRsp<'a>;
}
impl Marshal for EncryptDecrypt<'_> {
    const MAX_SIZE: usize = bool::MAX_SIZE
        + <Option<TpmiAlgCipherMode>>::MAX_SIZE
        + Tpm2bIv::MAX_SIZE
        + Tpm2bMaxBuffer::MAX_SIZE;
    type MaxBuffer = [u8; EncryptDecrypt::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.decrypt, dst, 0);
        let count = marshal_helper(&self.mode, dst, count);
        let count = marshal_helper(&self.iv_in, dst, count);
        marshal_helper(&self.in_data, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for EncryptDecrypt<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(&[key_handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            key_handle: try_from_entity_handle::<1, _>(key_handle)?,
            decrypt: unmarshal_parameter::<1, _>(src, None)?,
            mode: unmarshal_parameter::<2, _>(src, None)?,
            iv_in: unmarshal_parameter::<3, _>(src, None)?,
            in_data: unmarshal_parameter::<4, _>(src, None)?,
        })
    }
}

impl Response for EncryptDecryptRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for EncryptDecryptRsp<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE + Tpm2bIv::MAX_SIZE;
    type MaxBuffer = [u8; EncryptDecryptRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.out_data, dst, 0);
        marshal_helper(&self.iv_out, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for EncryptDecryptRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_data: Unmarshal::unmarshal(src)?,
            iv_out: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_EncryptDecrypt2 (Command)
#[doc(alias = "TPM2_EncryptDecrypt2")]
#[doc(alias = "EncryptDecrypt2_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct EncryptDecrypt2<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub in_data: Tpm2bMaxBuffer<'a>,
    pub decrypt: bool,
    pub mode: Option<TpmiAlgCipherMode>,
    pub iv_in: Tpm2bIv<'a>,
}
/// TPM2_EncryptDecrypt2 (Response)
#[doc(alias = "EncryptDecrypt2_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct EncryptDecrypt2Rsp<'a> {
    pub out_data: Tpm2bMaxBuffer<'a>,
    pub iv_out: Tpm2bIv<'a>,
}

impl Command for EncryptDecrypt2<'_> {
    const CMD_CODE: TpmCc = TpmCc::EncryptDecrypt2;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.key_handle.into()]
    }
    type Response<'a> = EncryptDecrypt2Rsp<'a>;
}
impl Marshal for EncryptDecrypt2<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE
        + bool::MAX_SIZE
        + <Option<TpmiAlgCipherMode>>::MAX_SIZE
        + Tpm2bIv::MAX_SIZE;
    type MaxBuffer = [u8; EncryptDecrypt2::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.in_data, dst, 0);
        let count = marshal_helper(&self.decrypt, dst, count);
        let count = marshal_helper(&self.mode, dst, count);
        marshal_helper(&self.iv_in, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for EncryptDecrypt2<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(&[key_handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            key_handle: try_from_entity_handle::<1, _>(key_handle)?,
            in_data: unmarshal_parameter::<1, _>(src, None)?,
            decrypt: unmarshal_parameter::<2, _>(src, None)?,
            mode: unmarshal_parameter::<3, _>(src, None)?,
            iv_in: unmarshal_parameter::<4, _>(src, None)?,
        })
    }
}

impl Response for EncryptDecrypt2Rsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for EncryptDecrypt2Rsp<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE + Tpm2bIv::MAX_SIZE;
    type MaxBuffer = [u8; EncryptDecrypt2Rsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.out_data, dst, 0);
        marshal_helper(&self.iv_out, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for EncryptDecrypt2Rsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_data: Unmarshal::unmarshal(src)?,
            iv_out: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_Hash (Command)
#[doc(alias = "TPM2_Hash")]
#[doc(alias = "Hash_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Hash<'a> {
    pub data: Tpm2bMaxBuffer<'a>,
    pub hash_alg: TpmiAlgHash,
    pub hierarchy: Handle,
}
/// TPM2_Hash (Response)
#[doc(alias = "Hash_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct HashRsp<'a> {
    pub out_hash: Tpm2bDigest<'a>,
    pub validation: TpmtTkHashcheck<'a>,
}

impl Command for Hash<'_> {
    const CMD_CODE: TpmCc = TpmCc::Hash;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = HashRsp<'a>;
}
impl Marshal for Hash<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE + TpmiAlgHash::MAX_SIZE + Handle::MAX_SIZE;
    type MaxBuffer = [u8; Hash::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.data, dst, 0);
        let count = marshal_helper(&self.hash_alg, dst, count);
        marshal_helper(&self.hierarchy, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for Hash<'a> {
    fn unmarshal_handles(_: &mut &[u8]) -> Result<[Handle; 0], TpmRc> {
        Ok([])
    }
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            data: unmarshal_parameter::<1, _>(src, None)?,
            hash_alg: unmarshal_parameter::<2, _>(src, None)?,
            // `hierarchy` is a `TPMI_RH_HIERARCHY+` command parameter (not a
            // handle), so its range is validated here.
            hierarchy: unmarshal_parameter::<3, _>(src, Some(Handle::validate_hierarchy))?,
        })
    }
}

impl Response for HashRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for HashRsp<'_> {
    const MAX_SIZE: usize = Tpm2bDigest::MAX_SIZE + TpmtTkHashcheck::MAX_SIZE;
    type MaxBuffer = [u8; HashRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.out_hash, dst, 0);
        marshal_helper(&self.validation, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for HashRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_hash: Unmarshal::unmarshal(src)?,
            validation: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_HMAC (Command)
#[doc(alias = "TPM2_HMAC")]
#[doc(alias = "HMAC_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct HMAC<'a> {
    pub handle: ObjectHandle<'a>,
    pub buffer: Tpm2bMaxBuffer<'a>,
    pub hash_alg: Option<TpmiAlgHash>,
}
/// TPM2_HMAC (Response)
#[doc(alias = "HMAC_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct HMACRsp<'a> {
    pub out_hmac: Tpm2bDigest<'a>,
}

impl Command for HMAC<'_> {
    const CMD_CODE: TpmCc = TpmCc::HMAC;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.handle.into()]
    }
    type Response<'a> = HMACRsp<'a>;
}
impl Marshal for HMAC<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE + <Option<TpmiAlgHash>>::MAX_SIZE;
    type MaxBuffer = [u8; HMAC::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.buffer, dst, 0);
        marshal_helper(&self.hash_alg, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for HMAC<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(&[handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            handle: try_from_entity_handle::<1, _>(handle)?,
            buffer: unmarshal_parameter::<1, _>(src, None)?,
            hash_alg: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

impl Response for HMACRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for HMACRsp<'_> {
    const MAX_SIZE: usize = Tpm2bDigest::MAX_SIZE;
    type MaxBuffer = [u8; HMACRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.out_hmac.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for HMACRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_hmac: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 15.6 TPM2_MAC (Command)
///
/// `TPM2_MAC` shares its command code with `TPM2_HMAC` ([`HMAC`]); a TPM implements one of them
/// (a TPM with `TPM_ALG_CMAC` implements `TPM2_MAC`). The only difference on the wire is the type
/// of the last parameter: `inScheme` is a `TPMI_ALG_MAC_SCHEME+` (a hash for an HMAC, or a block
/// cipher MAC such as `TPM_ALG_CMAC`) rather than the `TPMI_ALG_HASH+` `hashAlg`. The response
/// (`outMAC`, a `TPM2B_DIGEST`) has the layout of [`HMACRsp`].
#[doc(alias = "TPM2_MAC")]
#[doc(alias = "MAC_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct MAC<'a> {
    pub handle: ObjectHandle<'a>,
    pub buffer: Tpm2bMaxBuffer<'a>,
    pub in_scheme: Option<TpmiAlgMacScheme>,
}

impl Command for MAC<'_> {
    const CMD_CODE: TpmCc = TpmCc::MAC;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.handle.into()]
    }
    type Response<'a> = HMACRsp<'a>;
}
impl Marshal for MAC<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE + <Option<TpmiAlgMacScheme>>::MAX_SIZE;
    type MaxBuffer = [u8; MAC::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.buffer, dst, 0);
        marshal_helper(&self.in_scheme, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for MAC<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(&[handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            handle: try_from_entity_handle::<1, _>(handle)?,
            buffer: unmarshal_parameter::<1, _>(src, None)?,
            in_scheme: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}
