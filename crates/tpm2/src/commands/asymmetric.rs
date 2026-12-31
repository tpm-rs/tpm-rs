//! TPM 2.0 Asymmetric Primitives Commands
//!
//! This module implements the "Asymmetric Primitives" commands defined in
//! **Section 14** of the TPM 2.0 Specification.
use super::{
    Command, Response, UnmarshalCommand, UnmarshalResponse, try_from_entity_handle,
    unmarshal_handle, unmarshal_parameter,
};
use crate::{
    errors::{TpmRc, UnmarshalError},
    marshal::marshal_helper,
    *,
};

/// TPM2_RSA_Encrypt (Command)
#[doc(alias = "TPM2_RSA_Encrypt")]
#[doc(alias = "RSA_Encrypt_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct RSAEncrypt<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub message: Tpm2bPublicKeyRsa<'a>,
    pub in_scheme: Option<TpmtRsaDecrypt>,
    pub label: Tpm2bData<'a>,
}
/// TPM2_RSA_Encrypt (Response)
#[doc(alias = "RSA_Encrypt_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct RSAEncryptRsp<'a> {
    pub out_data: Tpm2bPublicKeyRsa<'a>,
}

impl Command for RSAEncrypt<'_> {
    const CMD_CODE: TpmCc = TpmCc::RSAEncrypt;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.key_handle.into()]
    }
    type Response<'a> = RSAEncryptRsp<'a>;
}
impl Marshal for RSAEncrypt<'_> {
    const MAX_SIZE: usize =
        Tpm2bPublicKeyRsa::MAX_SIZE + <Option<TpmtRsaDecrypt>>::MAX_SIZE + Tpm2bData::MAX_SIZE;
    type MaxBuffer = [u8; RSAEncrypt::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.message, dst, 0);
        let count = marshal_helper(&self.in_scheme, dst, count);
        marshal_helper(&self.label, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for RSAEncrypt<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(&[key_handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            key_handle: try_from_entity_handle::<1, _>(key_handle)?,
            message: unmarshal_parameter::<1, _>(src, None)?,
            in_scheme: unmarshal_parameter::<2, _>(src, None)?,
            label: unmarshal_parameter::<3, _>(src, None)?,
        })
    }
}

impl Response for RSAEncryptRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for RSAEncryptRsp<'_> {
    const MAX_SIZE: usize = Tpm2bPublicKeyRsa::MAX_SIZE;
    type MaxBuffer = [u8; RSAEncryptRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.out_data.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for RSAEncryptRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_data: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_RSA_Decrypt (Command)
#[doc(alias = "TPM2_RSA_Decrypt")]
#[doc(alias = "RSA_Decrypt_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct RSADecrypt<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub cipher_text: Tpm2bPublicKeyRsa<'a>,
    pub in_scheme: Option<TpmtRsaDecrypt>,
    pub label: Tpm2bData<'a>,
}
/// TPM2_RSA_Decrypt (Response)
#[doc(alias = "RSA_Decrypt_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct RSADecryptRsp<'a> {
    pub message: Tpm2bPublicKeyRsa<'a>,
}

impl Command for RSADecrypt<'_> {
    const CMD_CODE: TpmCc = TpmCc::RSADecrypt;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.key_handle.into()]
    }
    type Response<'a> = RSADecryptRsp<'a>;
}
impl Marshal for RSADecrypt<'_> {
    const MAX_SIZE: usize =
        Tpm2bPublicKeyRsa::MAX_SIZE + <Option<TpmtRsaDecrypt>>::MAX_SIZE + Tpm2bData::MAX_SIZE;
    type MaxBuffer = [u8; RSADecrypt::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.cipher_text, dst, 0);
        let count = marshal_helper(&self.in_scheme, dst, count);
        marshal_helper(&self.label, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for RSADecrypt<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(&[key_handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            key_handle: try_from_entity_handle::<1, _>(key_handle)?,
            cipher_text: unmarshal_parameter::<1, _>(src, None)?,
            in_scheme: unmarshal_parameter::<2, _>(src, None)?,
            label: unmarshal_parameter::<3, _>(src, None)?,
        })
    }
}

impl Response for RSADecryptRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for RSADecryptRsp<'_> {
    const MAX_SIZE: usize = Tpm2bPublicKeyRsa::MAX_SIZE;
    type MaxBuffer = [u8; RSADecryptRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.message.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for RSADecryptRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            message: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_ECDH_KeyGen (Command)
#[doc(alias = "TPM2_ECDH_KeyGen")]
#[doc(alias = "ECDH_KeyGen_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ECDHKeyGen<'a> {
    pub key_handle: ObjectHandle<'a>,
}
/// TPM2_ECDH_KeyGen (Response)
#[doc(alias = "ECDH_KeyGen_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ECDHKeyGenRsp<'a> {
    pub z_point: Tpm2bEccPoint<'a>,
    pub pub_point: Tpm2bEccPoint<'a>,
}

impl Command for ECDHKeyGen<'_> {
    const CMD_CODE: TpmCc = TpmCc::ECDHKeyGen;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.key_handle.into()]
    }
    type Response<'a> = ECDHKeyGenRsp<'a>;
}
impl Marshal for ECDHKeyGen<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for ECDHKeyGen<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(&[key_handle]: &[EntityHandle<'a>; 1], _: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            key_handle: try_from_entity_handle::<1, _>(key_handle)?,
        })
    }
}

impl Response for ECDHKeyGenRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for ECDHKeyGenRsp<'_> {
    const MAX_SIZE: usize = Tpm2bEccPoint::MAX_SIZE + Tpm2bEccPoint::MAX_SIZE;
    type MaxBuffer = [u8; ECDHKeyGenRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.z_point, dst, 0);
        marshal_helper(&self.pub_point, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for ECDHKeyGenRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            z_point: Unmarshal::unmarshal(src)?,
            pub_point: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_ECDH_ZGen (Command)
#[doc(alias = "TPM2_ECDH_ZGen")]
#[doc(alias = "ECDH_ZGen_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ECDHZGen<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub in_point: Tpm2bEccPoint<'a>,
}
/// TPM2_ECDH_ZGen (Response)
#[doc(alias = "ECDH_ZGen_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ECDHZGenRsp<'a> {
    pub out_point: Tpm2bEccPoint<'a>,
}

impl Command for ECDHZGen<'_> {
    const CMD_CODE: TpmCc = TpmCc::ECDHZGen;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.key_handle.into()]
    }
    type Response<'a> = ECDHZGenRsp<'a>;
}
impl Marshal for ECDHZGen<'_> {
    const MAX_SIZE: usize = Tpm2bEccPoint::MAX_SIZE;
    type MaxBuffer = [u8; ECDHZGen::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.in_point.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for ECDHZGen<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(&[key_handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            key_handle: try_from_entity_handle::<1, _>(key_handle)?,
            in_point: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

impl Response for ECDHZGenRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for ECDHZGenRsp<'_> {
    const MAX_SIZE: usize = Tpm2bEccPoint::MAX_SIZE;
    type MaxBuffer = [u8; ECDHZGenRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.out_point.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for ECDHZGenRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_point: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_ECC_Parameters (Command)
#[doc(alias = "TPM2_ECC_Parameters")]
#[doc(alias = "ECC_Parameters_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ECCParameters {
    pub curve_id: TpmEccCurve,
}
/// TPM2_ECC_Parameters (Response)
#[doc(alias = "ECC_Parameters_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ECCParametersRsp<'a> {
    pub parameters: TpmsAlgorithmDetailEcc<'a>,
}

impl Command for ECCParameters {
    const CMD_CODE: TpmCc = TpmCc::ECCParameters;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = ECCParametersRsp<'a>;
}
impl Marshal for ECCParameters {
    const MAX_SIZE: usize = TpmEccCurve::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.curve_id.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for ECCParameters {
    fn unmarshal_handles(_: &mut &[u8]) -> Result<[Handle; 0], TpmRc> {
        Ok([])
    }
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            curve_id: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

impl Response for ECCParametersRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for ECCParametersRsp<'_> {
    const MAX_SIZE: usize = TpmsAlgorithmDetailEcc::MAX_SIZE;
    type MaxBuffer = [u8; ECCParametersRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.parameters.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for ECCParametersRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            parameters: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_Encapsulate (Command)
#[doc(alias = "TPM2_Encapsulate")]
#[doc(alias = "Encapsulate_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Encapsulate<'a> {
    pub key_handle: ObjectHandle<'a>,
}
/// TPM2_Encapsulate (Response)
#[doc(alias = "Encapsulate_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct EncapsulateRsp<'a> {
    pub shared_secret: Tpm2bSharedSecret<'a>,
    pub ciphertext: Tpm2bKemCiphertext<'a>,
}

impl Command for Encapsulate<'_> {
    const CMD_CODE: TpmCc = TpmCc::Encapsulate;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.key_handle.into()]
    }
    type Response<'a> = EncapsulateRsp<'a>;
}
impl Marshal for Encapsulate<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for Encapsulate<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(&[key_handle]: &[EntityHandle<'a>; 1], _: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            key_handle: try_from_entity_handle::<1, _>(key_handle)?,
        })
    }
}

impl Response for EncapsulateRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for EncapsulateRsp<'_> {
    const MAX_SIZE: usize = Tpm2bSharedSecret::MAX_SIZE + Tpm2bKemCiphertext::MAX_SIZE;
    type MaxBuffer = [u8; EncapsulateRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.shared_secret, dst, 0);
        marshal_helper(&self.ciphertext, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for EncapsulateRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            shared_secret: Unmarshal::unmarshal(src)?,
            ciphertext: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_Decapsulate (Command)
#[doc(alias = "TPM2_Decapsulate")]
#[doc(alias = "Decapsulate_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Decapsulate<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub ciphertext: Tpm2bKemCiphertext<'a>,
}
/// TPM2_Decapsulate (Response)
#[doc(alias = "Decapsulate_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct DecapsulateRsp<'a> {
    pub shared_secret: Tpm2bSharedSecret<'a>,
}

impl Command for Decapsulate<'_> {
    const CMD_CODE: TpmCc = TpmCc::Decapsulate;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [self.key_handle.into()]
    }
    type Response<'a> = DecapsulateRsp<'a>;
}
impl Marshal for Decapsulate<'_> {
    const MAX_SIZE: usize = Tpm2bKemCiphertext::MAX_SIZE;
    type MaxBuffer = [u8; Decapsulate::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.ciphertext.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for Decapsulate<'a> {
    fn unmarshal_handles(src: &mut &[u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Handle::validate_object)?])
    }
    fn unmarshal(&[key_handle]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            key_handle: try_from_entity_handle::<1, _>(key_handle)?,
            ciphertext: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

impl Response for DecapsulateRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for DecapsulateRsp<'_> {
    const MAX_SIZE: usize = Tpm2bSharedSecret::MAX_SIZE;
    type MaxBuffer = [u8; DecapsulateRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.shared_secret.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for DecapsulateRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            shared_secret: Unmarshal::unmarshal(src)?,
        })
    }
}
