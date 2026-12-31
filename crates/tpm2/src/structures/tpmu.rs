use crate::{errors::UnmarshalError, marshal::marshal_helper, *};

/// `TPMU_ATTEST` union structure defined in TPM 2.0 Part 2: Structures, Section 10.4.23 (Table 142).
///
/// Union of attestation structures, selected by a `TPMI_ST_ATTEST` structure
/// tag inside [`TpmsAttest`].
#[doc(alias = "TPMU_ATTEST")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TpmuAttest<'a> {
    Certify(TpmsCertifyInfo<'a>),
    Creation(TpmsCreationInfo<'a>),
    Quote(TpmsQuoteInfo<'a>),
    CommandAudit(TpmsCommandAuditInfo<'a>),
    SessionAudit(TpmsSessionAuditInfo<'a>),
    Time(TpmsTimeAttestInfo),
    Nv(TpmsNvCertifyInfo<'a>),
    NvDigest(TpmsNvDigestCertifyInfo<'a>),
}

impl TpmuAttest<'_> {
    #[doc(alias = "TPMI_ST_ATTEST")]
    pub fn attested_type(&self) -> TpmSt {
        match self {
            Self::Certify(_) => TpmSt::ATTEST_CERTIFY,
            Self::Creation(_) => TpmSt::ATTEST_CREATION,
            Self::Quote(_) => TpmSt::ATTEST_QUOTE,
            Self::CommandAudit(_) => TpmSt::ATTEST_COMMAND_AUDIT,
            Self::SessionAudit(_) => TpmSt::ATTEST_SESSION_AUDIT,
            Self::Time(_) => TpmSt::ATTEST_TIME,
            Self::Nv(_) => TpmSt::ATTEST_NV,
            Self::NvDigest(_) => TpmSt::ATTEST_NV_DIGEST,
        }
    }
}
impl<'a> TpmuAttest<'a> {
    pub fn unmarshal_variant(selector: TpmSt, src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(match selector {
            TpmSt::ATTEST_CERTIFY => Self::Certify(Unmarshal::unmarshal(src)?),
            TpmSt::ATTEST_CREATION => Self::Creation(Unmarshal::unmarshal(src)?),
            TpmSt::ATTEST_QUOTE => Self::Quote(Unmarshal::unmarshal(src)?),
            TpmSt::ATTEST_COMMAND_AUDIT => Self::CommandAudit(Unmarshal::unmarshal(src)?),
            TpmSt::ATTEST_SESSION_AUDIT => Self::SessionAudit(Unmarshal::unmarshal(src)?),
            TpmSt::ATTEST_TIME => Self::Time(Unmarshal::unmarshal(src)?),
            TpmSt::ATTEST_NV => Self::Nv(Unmarshal::unmarshal(src)?),
            TpmSt::ATTEST_NV_DIGEST => Self::NvDigest(Unmarshal::unmarshal(src)?),
            _ => return Err(UnmarshalError::Selector),
        })
    }
}

impl Marshal for TpmuAttest<'_> {
    const MAX_SIZE: usize = max!(
        TpmsCertifyInfo::MAX_SIZE,
        TpmsCreationInfo::MAX_SIZE,
        TpmsQuoteInfo::MAX_SIZE,
        TpmsCommandAuditInfo::MAX_SIZE,
        TpmsSessionAuditInfo::MAX_SIZE,
        TpmsTimeAttestInfo::MAX_SIZE,
        TpmsNvCertifyInfo::MAX_SIZE,
        TpmsNvDigestCertifyInfo::MAX_SIZE,
    );
    type MaxBuffer = [u8; TpmuAttest::MAX_SIZE];

    fn marshal(&self, dst: &mut [u8; TpmuAttest::MAX_SIZE]) -> usize {
        match self {
            Self::Certify(x) => marshal_helper(x, dst, 0),
            Self::Creation(x) => marshal_helper(x, dst, 0),
            Self::Quote(x) => marshal_helper(x, dst, 0),
            Self::CommandAudit(x) => marshal_helper(x, dst, 0),
            Self::SessionAudit(x) => marshal_helper(x, dst, 0),
            Self::Time(x) => marshal_helper(x, dst, 0),
            Self::Nv(x) => marshal_helper(x, dst, 0),
            Self::NvDigest(x) => marshal_helper(x, dst, 0),
        }
    }
}

/// `TPMU_SENSITIVE_COMPOSITE` union structure defined in TPM 2.0 Part 2: Structures, Section 12.2.5 (Table 215).
///
/// Union of sensitive private key or data components inside [`TpmtSensitive`],
/// selected by object type.
#[doc(alias = "TPMU_SENSITIVE_COMPOSITE")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TpmuSensitiveComposite<'a> {
    KeyedHash(Tpm2bSensitiveData<'a>),
    #[cfg(feature = "symcipher")]
    Sym(Tpm2bSymKey<'a>),
    #[cfg(feature = "rsa")]
    Rsa(Tpm2bPrivateKeyRsa<'a>),
    #[cfg(feature = "ecc")]
    Ecc(Tpm2bEccParameter<'a>),
    #[cfg(feature = "mldsa")]
    Mldsa(Tpm2bPrivateKeyMldsa<'a>),
    #[cfg(feature = "hash_mldsa")]
    HashMldsa(Tpm2bPrivateKeyMldsa<'a>),
    #[cfg(feature = "mlkem")]
    Mlkem(Tpm2bPrivateKeyMlkem<'a>),
}

impl TpmuSensitiveComposite<'_> {
    #[doc(alias = "TPMI_ALG_PUBLIC")]
    pub const fn sensitive_type(self) -> Alg {
        match self {
            Self::KeyedHash(_) => Alg::KEYEDHASH,
            #[cfg(feature = "symcipher")]
            Self::Sym(_) => Alg::SYMCIPHER,
            #[cfg(feature = "rsa")]
            Self::Rsa(_) => Alg::RSA,
            #[cfg(feature = "ecc")]
            Self::Ecc(_) => Alg::ECC,
            #[cfg(feature = "mldsa")]
            Self::Mldsa(_) => Alg::MLDSA,
            #[cfg(feature = "hash_mldsa")]
            Self::HashMldsa(_) => Alg::HASH_MLDSA,
            #[cfg(feature = "mlkem")]
            Self::Mlkem(_) => Alg::MLKEM,
        }
    }
}
impl<'a> TpmuSensitiveComposite<'a> {
    pub fn unmarshal_variant(selector: Alg, src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(match selector {
            Alg::KEYEDHASH => Self::KeyedHash(Unmarshal::unmarshal(src)?),
            #[cfg(feature = "symcipher")]
            Alg::SYMCIPHER => Self::Sym(Unmarshal::unmarshal(src)?),
            #[cfg(feature = "rsa")]
            Alg::RSA => Self::Rsa(Unmarshal::unmarshal(src)?),
            #[cfg(feature = "ecc")]
            Alg::ECC => Self::Ecc(Unmarshal::unmarshal(src)?),
            #[cfg(feature = "mldsa")]
            Alg::MLDSA => Self::Mldsa(Unmarshal::unmarshal(src)?),
            #[cfg(feature = "hash_mldsa")]
            Alg::HASH_MLDSA => Self::HashMldsa(Unmarshal::unmarshal(src)?),
            #[cfg(feature = "mlkem")]
            Alg::MLKEM => Self::Mlkem(Unmarshal::unmarshal(src)?),
            _ => return Err(UnmarshalError::Selector),
        })
    }
}

impl Marshal for TpmuSensitiveComposite<'_> {
    const MAX_SIZE: usize = max!(
        Tpm2bSensitiveData::MAX_SIZE,
        #[cfg(feature = "symcipher")]
        Tpm2bSymKey::MAX_SIZE,
        #[cfg(feature = "rsa")]
        Tpm2bPrivateKeyRsa::MAX_SIZE,
        #[cfg(feature = "ecc")]
        Tpm2bEccParameter::MAX_SIZE,
        #[cfg(feature = "mldsa")]
        Tpm2bPrivateKeyMldsa::MAX_SIZE,
        #[cfg(feature = "mlkem")]
        Tpm2bPrivateKeyMlkem::MAX_SIZE,
    );
    type MaxBuffer = [u8; TpmuSensitiveComposite::MAX_SIZE];

    fn marshal(&self, dst: &mut [u8; TpmuSensitiveComposite::MAX_SIZE]) -> usize {
        match self {
            Self::KeyedHash(x) => marshal_helper(x, dst, 0),
            #[cfg(feature = "symcipher")]
            Self::Sym(x) => marshal_helper(x, dst, 0),
            #[cfg(feature = "rsa")]
            Self::Rsa(x) => marshal_helper(x, dst, 0),
            #[cfg(feature = "ecc")]
            Self::Ecc(x) => marshal_helper(x, dst, 0),
            #[cfg(feature = "mldsa")]
            Self::Mldsa(x) => marshal_helper(x, dst, 0),
            #[cfg(feature = "hash_mldsa")]
            Self::HashMldsa(x) => marshal_helper(x, dst, 0),
            #[cfg(feature = "mlkem")]
            Self::Mlkem(x) => marshal_helper(x, dst, 0),
        }
    }
}
