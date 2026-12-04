//! TPM 2.0 Symmetric Primitives Commands
//!
//! This module implements the "Symmetric Primitives" commands defined in
//! **Section 15** of the TPM 2.0 Specification.
//!
//! These commands perform symmetric block cipher encryption, decryption,
//! and MAC computations.
//!
//! Each command includes its corresponding request parameters, handle list,
//! response parameters, and [`Command`] trait implementation.
#![allow(deprecated)] // So we can define the now-deprecated `EncryptDecrypt` command / impls.
use super::{Command, Response, UnmarshalCommand, UnmarshalResponse};
use crate::{errors::UnmarshalError, marshal::marshal_helper, *};

/// [TPM2.0 1.83] 15.2 TPM2_EncryptDecrypt (Command)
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
/// [TPM2.0 1.83] 15.2 TPM2_EncryptDecrypt (Response)
#[doc(alias = "EncryptDecrypt_Out")]
#[deprecated]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct EncryptDecryptRsp<'a> {
    pub out_data: Tpm2bMaxBuffer<'a>,
    pub iv_out: Tpm2bIv<'a>,
}

impl<'a> Command for EncryptDecrypt<'a> {
    const CMD_CODE: TpmCc = TpmCc::EncryptDecrypt;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = EncryptDecryptRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.key_handle.into()]
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[key_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            key_handle: key_handle.try_into()?,
            decrypt: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            mode: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
            iv_in: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(3))?,
            in_data: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(4))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_data: Unmarshal::unmarshal(src)?,
            iv_out: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 15.3 TPM2_EncryptDecrypt2 (Command)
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
/// [TPM2.0 1.83] 15.3 TPM2_EncryptDecrypt2 (Response)
#[doc(alias = "EncryptDecrypt2_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct EncryptDecrypt2Rsp<'a> {
    pub out_data: Tpm2bMaxBuffer<'a>,
    pub iv_out: Tpm2bIv<'a>,
}

impl<'a> Command for EncryptDecrypt2<'a> {
    const CMD_CODE: TpmCc = TpmCc::EncryptDecrypt2;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = EncryptDecrypt2Rsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.key_handle.into()]
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[key_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            key_handle: key_handle.try_into()?,
            in_data: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            decrypt: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
            mode: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(3))?,
            iv_in: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(4))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_data: Unmarshal::unmarshal(src)?,
            iv_out: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 15.4 TPM2_Hash (Command)
#[doc(alias = "TPM2_Hash")]
#[doc(alias = "Hash_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Hash<'a> {
    pub data: Tpm2bMaxBuffer<'a>,
    pub hash_alg: TpmiAlgHash,
    pub hierarchy: Handle,
}
/// [TPM2.0 1.83] 15.4 TPM2_Hash (Response)
#[doc(alias = "Hash_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct HashRsp<'a> {
    pub out_hash: Tpm2bDigest<'a>,
    pub validation: TpmtTkHashcheck<'a>,
}

impl<'a> Command for Hash<'a> {
    const CMD_CODE: TpmCc = TpmCc::Hash;
    type Handles = [EntityHandle<'a>; 0];
    type Response<'r> = HashRsp<'r>;
    fn handles(&self) -> Self::Handles {
        []
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            data: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            hash_alg: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
            // `hierarchy` is a `TPMI_RH_HIERARCHY+` command parameter (not a
            // handle), so its range is validated here.
            hierarchy: TpmiRhHierarchy::unmarshal(src)
                .map_err(|e| e.in_parameter(3))?
                .0,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_hash: Unmarshal::unmarshal(src)?,
            validation: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 15.5 TPM2_HMAC (Command)
///
/// This also covers `TPM2_MAC` (15.6), which shares the same command code
/// (see "Shared `HMAC` / `MAC` Command Codes" in the [`commands`](crate::commands)
/// module docs).
#[doc(alias = "TPM2_HMAC")]
#[doc(alias = "HMAC_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct HMAC<'a> {
    pub handle: ObjectHandle<'a>,
    pub buffer: Tpm2bMaxBuffer<'a>,
    pub hash_alg: Option<TpmiAlgHash>,
}
/// [TPM2.0 1.83] 15.5 TPM2_HMAC (Response)
#[doc(alias = "HMAC_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct HMACRsp<'a> {
    pub out_hmac: Tpm2bDigest<'a>,
}

impl<'a> Command for HMAC<'a> {
    const CMD_CODE: TpmCc = TpmCc::HMAC;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = HMACRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.handle.into()]
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            handle: handle.try_into()?,
            buffer: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            hash_alg: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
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

impl<'a> Command for MAC<'a> {
    const CMD_CODE: TpmCc = TpmCc::MAC;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = HMACRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.handle.into()]
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            handle: handle.try_into()?,
            buffer: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            in_scheme: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
        })
    }
}
