//! TPM 2.0 Asymmetric Primitives Commands
//!
//! This module implements the "Asymmetric Primitives" commands defined in
//! **Section 14** of the TPM 2.0 Specification.
//!
//! These commands provide:
//! - RSA encryption and decryption
//! - ECC key generation and ECDH key agreement
//! - ECC parameter queries
//! - ECC encryption and decryption, and KEM encapsulation and decapsulation
//!
//! Each command includes its request (handles first, then parameters), its
//! response, and the [`Command`] / [`Response`] / [`UnmarshalCommand`] / [`UnmarshalResponse`] trait
//! implementations.
use super::{Command, Response, UnmarshalCommand, UnmarshalResponse};
use crate::{errors::UnmarshalError, marshal::marshal_helper, *};

/// [TPM2.0 1.83] 14.2 TPM2_RSA_Encrypt (Command)
#[doc(alias = "TPM2_RSA_Encrypt")]
#[doc(alias = "RSA_Encrypt_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct RSAEncrypt<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub message: Tpm2bPublicKeyRsa<'a>,
    pub in_scheme: Option<TpmtRsaDecrypt>,
    pub label: Tpm2bData<'a>,
}
/// [TPM2.0 1.83] 14.2 TPM2_RSA_Encrypt (Response)
#[doc(alias = "RSA_Encrypt_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct RSAEncryptRsp<'a> {
    pub out_data: Tpm2bPublicKeyRsa<'a>,
}

impl<'a> Command for RSAEncrypt<'a> {
    const CMD_CODE: TpmCc = TpmCc::RSAEncrypt;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = RSAEncryptRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.key_handle.into()]
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[key_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            key_handle: key_handle.try_into()?,
            message: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            in_scheme: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
            label: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(3))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_data: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 14.3 TPM2_RSA_Decrypt (Command)
#[doc(alias = "TPM2_RSA_Decrypt")]
#[doc(alias = "RSA_Decrypt_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct RSADecrypt<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub cipher_text: Tpm2bPublicKeyRsa<'a>,
    pub in_scheme: Option<TpmtRsaDecrypt>,
    pub label: Tpm2bData<'a>,
}
/// [TPM2.0 1.83] 14.3 TPM2_RSA_Decrypt (Response)
#[doc(alias = "RSA_Decrypt_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct RSADecryptRsp<'a> {
    pub message: Tpm2bPublicKeyRsa<'a>,
}

impl<'a> Command for RSADecrypt<'a> {
    const CMD_CODE: TpmCc = TpmCc::RSADecrypt;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = RSADecryptRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.key_handle.into()]
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[key_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            key_handle: key_handle.try_into()?,
            cipher_text: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            in_scheme: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
            label: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(3))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            message: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 14.4 TPM2_ECDH_KeyGen (Command)
#[doc(alias = "TPM2_ECDH_KeyGen")]
#[doc(alias = "ECDH_KeyGen_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ECDHKeyGen<'a> {
    pub key_handle: ObjectHandle<'a>,
}
/// [TPM2.0 1.83] 14.4 TPM2_ECDH_KeyGen (Response)
#[doc(alias = "ECDH_KeyGen_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct ECDHKeyGenRsp<'a> {
    pub z_point: Tpm2bEccPoint<'a>,
    pub pub_point: Tpm2bEccPoint<'a>,
}

impl<'a> Command for ECDHKeyGen<'a> {
    const CMD_CODE: TpmCc = TpmCc::ECDHKeyGen;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = ECDHKeyGenRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.key_handle.into()]
    }
}
impl Marshal for ECDHKeyGen<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for ECDHKeyGen<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        _: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[key_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            key_handle: key_handle.try_into()?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            z_point: Unmarshal::unmarshal(src)?,
            pub_point: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 14.5 TPM2_ECDH_ZGen (Command)
#[doc(alias = "TPM2_ECDH_ZGen")]
#[doc(alias = "ECDH_ZGen_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ECDHZGen<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub in_point: Tpm2bEccPoint<'a>,
}
/// [TPM2.0 1.83] 14.5 TPM2_ECDH_ZGen (Response)
#[doc(alias = "ECDH_ZGen_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct ECDHZGenRsp<'a> {
    pub out_point: Tpm2bEccPoint<'a>,
}

impl<'a> Command for ECDHZGen<'a> {
    const CMD_CODE: TpmCc = TpmCc::ECDHZGen;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = ECDHZGenRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.key_handle.into()]
    }
}
impl Marshal for ECDHZGen<'_> {
    const MAX_SIZE: usize = Tpm2bEccPoint::MAX_SIZE;
    type MaxBuffer = [u8; ECDHZGen::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.in_point.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for ECDHZGen<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[key_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            key_handle: key_handle.try_into()?,
            in_point: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_point: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 14.6 TPM2_ECC_Parameters (Command)
#[doc(alias = "TPM2_ECC_Parameters")]
#[doc(alias = "ECC_Parameters_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ECCParameters {
    pub curve_id: TpmEccCurve,
}
/// [TPM2.0 1.83] 14.6 TPM2_ECC_Parameters (Response)
#[doc(alias = "ECC_Parameters_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ECCParametersRsp<'a> {
    pub parameters: TpmsAlgorithmDetailEcc<'a>,
}

impl Command for ECCParameters {
    const CMD_CODE: TpmCc = TpmCc::ECCParameters;
    type Handles = [EntityHandle<'static>; 0];
    type Response<'a> = ECCParametersRsp<'a>;
    fn handles(&self) -> Self::Handles {
        []
    }
}
impl Marshal for ECCParameters {
    const MAX_SIZE: usize = TpmEccCurve::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.curve_id.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for ECCParameters {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            curve_id: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            parameters: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 14.7 TPM2_ZGen_2Phase (Command)
#[doc(alias = "TPM2_ZGen_2Phase")]
#[doc(alias = "ZGen_2Phase_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ZGen2Phase<'a> {
    pub key_a: ObjectHandle<'a>,
    pub in_qs_b: Tpm2bEccPoint<'a>,
    pub in_qe_b: Tpm2bEccPoint<'a>,
    pub in_scheme: TpmiEccKeyExchange,
    pub counter: u16,
}
/// [TPM2.0 1.83] 14.7 TPM2_ZGen_2Phase (Response)
#[doc(alias = "ZGen_2Phase_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ZGen2PhaseRsp<'a> {
    pub out_z1: Tpm2bEccPoint<'a>,
    pub out_z2: Tpm2bEccPoint<'a>,
}

impl<'a> Command for ZGen2Phase<'a> {
    const CMD_CODE: TpmCc = TpmCc::ZGen2Phase;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = ZGen2PhaseRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.key_a.into()]
    }
}
impl Marshal for ZGen2Phase<'_> {
    const MAX_SIZE: usize = Tpm2bEccPoint::MAX_SIZE
        + Tpm2bEccPoint::MAX_SIZE
        + TpmiEccKeyExchange::MAX_SIZE
        + u16::MAX_SIZE;
    type MaxBuffer = [u8; ZGen2Phase::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.in_qs_b, dst, 0);
        let count = marshal_helper(&self.in_qe_b, dst, count);
        let count = marshal_helper(&self.in_scheme, dst, count);
        marshal_helper(&self.counter, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for ZGen2Phase<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[key_a] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            key_a: key_a.try_into()?,
            in_qs_b: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            in_qe_b: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
            in_scheme: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(3))?,
            counter: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(4))?,
        })
    }
}

impl Response for ZGen2PhaseRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for ZGen2PhaseRsp<'_> {
    const MAX_SIZE: usize = Tpm2bEccPoint::MAX_SIZE + Tpm2bEccPoint::MAX_SIZE;
    type MaxBuffer = [u8; ZGen2PhaseRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.out_z1, dst, 0);
        marshal_helper(&self.out_z2, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for ZGen2PhaseRsp<'a> {
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            out_z1: Unmarshal::unmarshal(src)?,
            out_z2: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 14.8 TPM2_ECC_Encrypt (Command)
#[doc(alias = "TPM2_ECC_Encrypt")]
#[doc(alias = "ECC_Encrypt_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ECCEncrypt<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub plain_text: Tpm2bMaxBuffer<'a>,
    pub in_scheme: Option<TpmtKdfScheme>,
}
/// [TPM2.0 1.83] 14.8 TPM2_ECC_Encrypt (Response)
#[doc(alias = "ECC_Encrypt_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct ECCEncryptRsp<'a> {
    pub c1: Tpm2bEccPoint<'a>,
    pub c2: Tpm2bMaxBuffer<'a>,
    pub c3: Tpm2bDigest<'a>,
}

impl<'a> Command for ECCEncrypt<'a> {
    const CMD_CODE: TpmCc = TpmCc::ECCEncrypt;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = ECCEncryptRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.key_handle.into()]
    }
}
impl Marshal for ECCEncrypt<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE + <Option<TpmtKdfScheme>>::MAX_SIZE;
    type MaxBuffer = [u8; ECCEncrypt::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.plain_text, dst, 0);
        marshal_helper(&self.in_scheme, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for ECCEncrypt<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[key_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            key_handle: key_handle.try_into()?,
            plain_text: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            in_scheme: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
        })
    }
}

impl Response for ECCEncryptRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for ECCEncryptRsp<'_> {
    const MAX_SIZE: usize =
        Tpm2bEccPoint::MAX_SIZE + Tpm2bMaxBuffer::MAX_SIZE + Tpm2bDigest::MAX_SIZE;
    type MaxBuffer = [u8; ECCEncryptRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.c1, dst, 0);
        let count = marshal_helper(&self.c2, dst, count);
        marshal_helper(&self.c3, dst, count)
    }
}
impl<'a> UnmarshalResponse<'a> for ECCEncryptRsp<'a> {
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            c1: Unmarshal::unmarshal(src)?,
            c2: Unmarshal::unmarshal(src)?,
            c3: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 14.9 TPM2_ECC_Decrypt (Command)
#[doc(alias = "TPM2_ECC_Decrypt")]
#[doc(alias = "ECC_Decrypt_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ECCDecrypt<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub c1: Tpm2bEccPoint<'a>,
    pub c2: Tpm2bMaxBuffer<'a>,
    pub c3: Tpm2bDigest<'a>,
    pub in_scheme: Option<TpmtKdfScheme>,
}
/// [TPM2.0 1.83] 14.9 TPM2_ECC_Decrypt (Response)
#[doc(alias = "ECC_Decrypt_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct ECCDecryptRsp<'a> {
    pub plain_text: Tpm2bMaxBuffer<'a>,
}

impl<'a> Command for ECCDecrypt<'a> {
    const CMD_CODE: TpmCc = TpmCc::ECCDecrypt;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = ECCDecryptRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.key_handle.into()]
    }
}
impl Marshal for ECCDecrypt<'_> {
    const MAX_SIZE: usize = Tpm2bEccPoint::MAX_SIZE
        + Tpm2bMaxBuffer::MAX_SIZE
        + Tpm2bDigest::MAX_SIZE
        + <Option<TpmtKdfScheme>>::MAX_SIZE;
    type MaxBuffer = [u8; ECCDecrypt::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.c1, dst, 0);
        let count = marshal_helper(&self.c2, dst, count);
        let count = marshal_helper(&self.c3, dst, count);
        marshal_helper(&self.in_scheme, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for ECCDecrypt<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[key_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            key_handle: key_handle.try_into()?,
            c1: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            c2: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
            c3: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(3))?,
            in_scheme: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(4))?,
        })
    }
}

impl Response for ECCDecryptRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for ECCDecryptRsp<'_> {
    const MAX_SIZE: usize = Tpm2bMaxBuffer::MAX_SIZE;
    type MaxBuffer = [u8; ECCDecryptRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.plain_text.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for ECCDecryptRsp<'a> {
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            plain_text: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 14.10 TPM2_Encapsulate (Command)
#[doc(alias = "TPM2_Encapsulate")]
#[doc(alias = "Encapsulate_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Encapsulate<'a> {
    pub key_handle: ObjectHandle<'a>,
}
/// [TPM2.0 1.83] 14.10 TPM2_Encapsulate (Response)
#[doc(alias = "Encapsulate_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct EncapsulateRsp<'a> {
    pub shared_secret: Tpm2bSharedSecret<'a>,
    pub ciphertext: Tpm2bKemCiphertext<'a>,
}

impl<'a> Command for Encapsulate<'a> {
    const CMD_CODE: TpmCc = TpmCc::Encapsulate;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = EncapsulateRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.key_handle.into()]
    }
}
impl Marshal for Encapsulate<'_> {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for Encapsulate<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        _: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[key_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            key_handle: key_handle.try_into()?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            shared_secret: Unmarshal::unmarshal(src)?,
            ciphertext: Unmarshal::unmarshal(src)?,
        })
    }
}

/// [TPM2.0 1.83] 14.11 TPM2_Decapsulate (Command)
#[doc(alias = "TPM2_Decapsulate")]
#[doc(alias = "Decapsulate_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Decapsulate<'a> {
    pub key_handle: ObjectHandle<'a>,
    pub ciphertext: Tpm2bKemCiphertext<'a>,
}
/// [TPM2.0 1.83] 14.11 TPM2_Decapsulate (Response)
#[doc(alias = "Decapsulate_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct DecapsulateRsp<'a> {
    pub shared_secret: Tpm2bSharedSecret<'a>,
}

impl<'a> Command for Decapsulate<'a> {
    const CMD_CODE: TpmCc = TpmCc::Decapsulate;
    type Handles = [EntityHandle<'a>; 1];
    type Response<'r> = DecapsulateRsp<'r>;
    fn handles(&self) -> Self::Handles {
        [self.key_handle.into()]
    }
}
impl Marshal for Decapsulate<'_> {
    const MAX_SIZE: usize = Tpm2bKemCiphertext::MAX_SIZE;
    type MaxBuffer = [u8; Decapsulate::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.ciphertext.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for Decapsulate<'a> {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[key_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            key_handle: key_handle.try_into()?,
            ciphertext: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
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
    fn unmarshal_response((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            shared_secret: Unmarshal::unmarshal(src)?,
        })
    }
}
