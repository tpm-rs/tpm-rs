//! TPM 2.0 handle types for command/response handle areas and `cpHash` calculation.
use crate::{Marshal, Name, TpmHc, TpmsPcrSelect, TpmtHa, Unmarshal, errors::UnmarshalError};

/// `TPM_HT` (Handle Types) defined in TPM 2.0 Part 2: Structures, Section 7.2 (Table 13).
///
/// Represents the handle type encoded in the most significant byte (bits 31..24) of a 32-bit TPM handle ([`Handle`]).
/// Used to classify handles (PCRs, NV Indices, HMAC/Policy sessions, Permanent handles, Transient/Persistent objects).
#[doc(alias = "TPM_HT")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TpmHt {
    #[doc(alias = "TPM_HT_PCR")]
    PCR = 0x00,
    #[doc(alias = "TPM_HT_NV_INDEX")]
    NVIndex = 0x01,
    #[doc(alias = "TPM_HT_HMAC_SESSION")]
    #[doc(alias = "TPM_HT_LOADED_SESSION")]
    HMACSession = 0x02,
    #[doc(alias = "TPM_HT_POLICY_SESSION")]
    #[doc(alias = "TPM_HT_SAVED_SESSION")]
    PolicySession = 0x03,
    #[doc(alias = "TPM_HT_EXTERNAL_NV")]
    ExternalNV = 0x11,
    #[doc(alias = "TPM_HT_PERMANENT_NV")]
    PermanentNV = 0x12,
    #[doc(alias = "TPM_HT_PERMANENT")]
    Permanent = 0x40,
    #[doc(alias = "TPM_HT_TRANSIENT")]
    Transient = 0x80,
    #[doc(alias = "TPM_HT_PERSISTENT")]
    Persistent = 0x81,
    #[doc(alias = "TPM_HT_AC")]
    AC = 0x90,
}

impl TpmHt {
    #[doc(alias = "TPM_HT_LOADED_SESSION")]
    pub const LOADED_SESSION: Self = Self::HMACSession;
    #[allow(non_upper_case_globals)]
    #[doc(alias = "TPM_HT_LOADED_SESSION")]
    pub const LoadedSession: Self = Self::HMACSession;
    #[doc(alias = "TPM_HT_SAVED_SESSION")]
    pub const SAVED_SESSION: Self = Self::PolicySession;
    #[allow(non_upper_case_globals)]
    #[doc(alias = "TPM_HT_SAVED_SESSION")]
    pub const SavedSession: Self = Self::PolicySession;
    #[doc(alias = "TPM_HT_HMAC_SESSION")]
    pub const HMAC_SESSION: Self = Self::HMACSession;
    #[doc(alias = "TPM_HT_POLICY_SESSION")]
    pub const POLICY_SESSION: Self = Self::PolicySession;
    #[doc(alias = "TPM_HT_NV_INDEX")]
    pub const NV_INDEX: Self = Self::NVIndex;
    #[doc(alias = "TPM_HT_EXTERNAL_NV")]
    pub const EXTERNAL_NV: Self = Self::ExternalNV;
    #[allow(non_upper_case_globals)]
    #[doc(alias = "TPM_HT_EXTERNAL_NV")]
    pub const ExternalNv: Self = Self::ExternalNV;
    #[doc(alias = "TPM_HT_PERMANENT_NV")]
    pub const PERMANENT_NV: Self = Self::PermanentNV;
    #[allow(non_upper_case_globals)]
    #[doc(alias = "TPM_HT_PERMANENT_NV")]
    pub const PermanentNv: Self = Self::PermanentNV;
    #[doc(alias = "TPM_HT_PERMANENT")]
    pub const PERMANENT: Self = Self::Permanent;
    #[doc(alias = "TPM_HT_TRANSIENT")]
    pub const TRANSIENT: Self = Self::Transient;
    #[doc(alias = "TPM_HT_PERSISTENT")]
    pub const PERSISTENT: Self = Self::Persistent;

    pub const fn raw(self) -> u8 {
        self as u8
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl From<TpmHt> for u8 {
    fn from(val: TpmHt) -> Self {
        val as u8
    }
}

impl Marshal for TpmHt {
    const MAX_SIZE: usize = u8::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        u8::from(*self).marshal(dst)
    }
}

impl TryFrom<u8> for TpmHt {
    type Error = UnmarshalError;
    fn try_from(val: u8) -> Result<Self, Self::Error> {
        match val {
            0x00 => Ok(Self::PCR),
            0x01 => Ok(Self::NVIndex),
            0x02 => Ok(Self::HMACSession),
            0x03 => Ok(Self::PolicySession),
            0x11 => Ok(Self::ExternalNV),
            0x12 => Ok(Self::PermanentNV),
            0x40 => Ok(Self::Permanent),
            0x80 => Ok(Self::Transient),
            0x81 => Ok(Self::Persistent),
            0x90 => Ok(Self::AC),
            _ => Err(UnmarshalError::Value),
        }
    }
}

impl<'a> Unmarshal<'a> for TpmHt {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        u8::unmarshal(src)?.try_into()
    }
}

/// `TPM_HANDLE`, `TPM_RH`, and `TPM_HC` defined in TPM 2.0 Part 2: Structures, Section 7 (Tables 28–30) and Section 9 (Tables 40–50).
///
/// Represents 32-bit numeric handles used to reference TPM resources (transient/persistent objects,
/// NV indices, PCRs, authorization sessions, and permanent reserved handles such as `RH_OWNER`, `RH_PLATFORM`, `RH_NULL`).
/// The top 8 bits determine the handle type ([`TpmHt`]).
#[doc(alias = "TPM_HANDLE")]
#[doc(alias = "TPM_RH")]
#[doc(alias = "TPM_HC")]
#[doc(alias = "TPMI_DH_PERSISTENT")]
#[doc(alias = "TPMI_DH_PCR")]
#[doc(alias = "TPMI_SH_AUTH_SESSION")]
#[doc(alias = "TPMI_DH_CONTEXT")]
#[doc(alias = "TPMI_RH_HIERARCHY")]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub struct Handle(pub u32);

impl Handle {
    /// Returns the [`TpmHt`] encoded in the most significant byte of this handle,
    /// or `None` if that byte does not match a defined handle type.
    pub fn handle_type(self) -> Option<TpmHt> {
        self.0.to_be_bytes()[0].try_into().ok()
    }

    /// Whether this handle is a value of `TPMI_RH_HIERARCHY`, defined in TPM 2.0 Part 2:
    /// Structures (v185), Section 9.13 (Table 59): a hierarchy, a firmware-limited hierarchy
    /// or an SVN-limited hierarchy, each including its NULL hierarchy.
    pub const fn is_hierarchy(self) -> bool {
        matches!(
            self,
            Self::RH_OWNER
                | Self::RH_ENDORSEMENT
                | Self::RH_PLATFORM
                | Self::RH_NULL
                | Self::RH_FW_OWNER
                | Self::RH_FW_ENDORSEMENT
                | Self::RH_FW_PLATFORM
                | Self::RH_FW_NULL
        ) || (self.0 >= Self::SVN_OWNER_FIRST.0 && self.0 <= Self::SVN_NULL_LAST.0)
    }

    /// Normalizes a firmware-limited or SVN-limited hierarchy handle to its base
    /// hierarchy handle (`RH_OWNER`, `RH_ENDORSEMENT`, `RH_PLATFORM`, or
    /// `RH_NULL`).
    ///
    /// Returns `self` unchanged for all other handles.
    pub const fn normalize_hierarchy(self) -> Self {
        match self {
            Self::RH_FW_OWNER => Self::RH_OWNER,
            Self::RH_FW_ENDORSEMENT => Self::RH_ENDORSEMENT,
            Self::RH_FW_PLATFORM => Self::RH_PLATFORM,
            Self::RH_FW_NULL => Self::RH_NULL,
            _ if self.0 >= Self::RH_SVN_OWNER_BASE.0
                && self.0 <= Self::RH_SVN_OWNER_BASE.0 + Self::SVN_MAX =>
            {
                Self::RH_OWNER
            }
            _ if self.0 >= Self::RH_SVN_ENDORSEMENT_BASE.0
                && self.0 <= Self::RH_SVN_ENDORSEMENT_BASE.0 + Self::SVN_MAX =>
            {
                Self::RH_ENDORSEMENT
            }
            _ if self.0 >= Self::RH_SVN_PLATFORM_BASE.0
                && self.0 <= Self::RH_SVN_PLATFORM_BASE.0 + Self::SVN_MAX =>
            {
                Self::RH_PLATFORM
            }
            _ if self.0 >= Self::RH_SVN_NULL_BASE.0
                && self.0 <= Self::RH_SVN_NULL_BASE.0 + Self::SVN_MAX =>
            {
                Self::RH_NULL
            }
            _ => self,
        }
    }

    /// Validates `TPMI_RH_HIERARCHY`, defined in TPM 2.0 Part 2: Structures (v185), Section 9.13
    /// (Table 59): a hierarchy, firmware-limited hierarchy, or SVN-limited hierarchy (including
    /// `TPM_RH_NULL`, `TPM_RH_FW_NULL`, and SVN-limited NULL hierarchies).
    pub(crate) fn validate_hierarchy(&self) -> Result<(), UnmarshalError> {
        self.is_hierarchy()
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_RH_BASE_HIERARCHY`, defined in TPM 2.0 Part 2: Structures (v185),
    /// Section 9.17 (Table 63): `TPM_RH_OWNER`, `TPM_RH_ENDORSEMENT`, or `TPM_RH_PLATFORM`.
    pub(crate) fn validate_base_hierarchy(&self) -> Result<(), UnmarshalError> {
        matches!(
            *self,
            Self::RH_OWNER | Self::RH_ENDORSEMENT | Self::RH_PLATFORM
        )
        .then_some(())
        .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_RH_HIERARCHY_AUTH` (without `TPM_RH_NULL`), defined in TPM 2.0 Part 2:
    /// Structures (v185), Section 9.15 (Table 61).
    pub(crate) fn validate_hierarchy_auth(&self) -> Result<(), UnmarshalError> {
        matches!(
            *self,
            Self::RH_OWNER | Self::RH_ENDORSEMENT | Self::RH_PLATFORM | Self::RH_LOCKOUT
        )
        .then_some(())
        .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_RH_HIERARCHY_POLICY`, defined in TPM 2.0 Part 2: Structures (v185),
    /// Section 9.16 (Table 62): `TPM_RH_OWNER`, `TPM_RH_ENDORSEMENT`, `TPM_RH_PLATFORM`,
    /// `TPM_RH_LOCKOUT`, or `TPM_RH_ACT_0` through `TPM_RH_ACT_F`.
    pub(crate) fn validate_hierarchy_policy(&self) -> Result<(), UnmarshalError> {
        (self.validate_hierarchy_auth().is_ok() || self.validate_act().is_ok())
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_DH_OBJECT`, defined in TPM 2.0 Part 2: Structures (v185), Section 9.3
    /// (Table 49): a transient or persistent object handle.
    pub(crate) fn validate_object(&self) -> Result<(), UnmarshalError> {
        matches!(
            self.handle_type(),
            Some(TpmHt::Transient | TpmHt::Persistent)
        )
        .then_some(())
        .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_DH_OBJECT+`, defined in TPM 2.0 Part 2: Structures (v185), Section 9.3
    /// (Table 49): a transient or persistent object handle, or `TPM_RH_NULL`.
    pub(crate) fn validate_object_or_null(&self) -> Result<(), UnmarshalError> {
        (*self == Self::RH_NULL
            || matches!(
                self.handle_type(),
                Some(TpmHt::Transient | TpmHt::Persistent)
            ))
        .then_some(())
        .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_RH_ENDORSEMENT` (without `TPM_RH_NULL`), defined in TPM 2.0 Part 2:
    /// Structures (v185), Section 9.20 (Table 66): `TPM_RH_ENDORSEMENT` only.
    pub(crate) fn validate_endorsement(&self) -> Result<(), UnmarshalError> {
        (*self == Self::RH_ENDORSEMENT)
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_RH_PLATFORM`, defined in TPM 2.0 Part 2: Structures (v185), Section 9.18
    /// (Table 64): `TPM_RH_PLATFORM` only.
    pub(crate) fn validate_platform(&self) -> Result<(), UnmarshalError> {
        (*self == Self::RH_PLATFORM)
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_RH_PROVISION`, defined in TPM 2.0 Part 2: Structures (v185), Section 9.21
    /// (Table 67): `TPM_RH_OWNER` or `TPM_RH_PLATFORM`.
    pub(crate) fn validate_provision(&self) -> Result<(), UnmarshalError> {
        matches!(*self, Self::RH_OWNER | Self::RH_PLATFORM)
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_RH_CLEAR`, defined in TPM 2.0 Part 2: Structures (v185), Section 9.22
    /// (Table 68): `TPM_RH_LOCKOUT` or `TPM_RH_PLATFORM`.
    pub(crate) fn validate_clear(&self) -> Result<(), UnmarshalError> {
        matches!(*self, Self::RH_LOCKOUT | Self::RH_PLATFORM)
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_RH_LOCKOUT`, defined in TPM 2.0 Part 2: Structures (v185), Section 9.24
    /// (Table 70): `TPM_RH_LOCKOUT` only.
    pub(crate) fn validate_lockout(&self) -> Result<(), UnmarshalError> {
        (*self == Self::RH_LOCKOUT)
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_SH_HMAC`, defined in TPM 2.0 Part 2: Structures (v185), Section 9.9
    /// (Table 55): an HMAC session handle.
    pub(crate) fn validate_hmac_session(&self) -> Result<(), UnmarshalError> {
        (self.handle_type() == Some(TpmHt::HMACSession))
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_SH_POLICY`, defined in TPM 2.0 Part 2: Structures (v185), Section 9.10
    /// (Table 56): a policy session handle.
    pub(crate) fn validate_policy_session(&self) -> Result<(), UnmarshalError> {
        (self.handle_type() == Some(TpmHt::PolicySession))
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_RH_NV_INDEX`, defined in TPM 2.0 Part 2: Structures (v185), Section 9.25
    /// (Table 71): an NV index, external NV index, or permanent NV index handle.
    pub(crate) fn validate_nv_index(&self) -> Result<(), UnmarshalError> {
        matches!(
            self.handle_type(),
            Some(TpmHt::NVIndex | TpmHt::ExternalNV | TpmHt::PermanentNV)
        )
        .then_some(())
        .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_RH_NV_DEFINED_INDEX`, defined in TPM 2.0 Part 2: Structures (v185),
    /// Section 9.26 (Table 72): an NV index or external NV index handle.
    pub(crate) fn validate_defined_nv_index(&self) -> Result<(), UnmarshalError> {
        matches!(self.handle_type(), Some(TpmHt::NVIndex | TpmHt::ExternalNV))
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_RH_NV_AUTH`, defined in TPM 2.0 Part 2: Structures (v185), Section 9.23
    /// (Table 69): `TPM_RH_OWNER`, `TPM_RH_PLATFORM`, or an NV index handle.
    pub(crate) fn validate_nv_auth(&self) -> Result<(), UnmarshalError> {
        (matches!(*self, Self::RH_OWNER | Self::RH_PLATFORM)
            || self.handle_type() == Some(TpmHt::NVIndex))
        .then_some(())
        .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_DH_ENTITY` (without `TPM_RH_NULL`), defined in TPM 2.0 Part 2:
    /// Structures (v185), Section 9.6 (Table 52).
    pub(crate) fn validate_entity(&self) -> Result<(), UnmarshalError> {
        (matches!(
            self.handle_type(),
            Some(TpmHt::Transient | TpmHt::Persistent | TpmHt::NVIndex)
        ) || self.validate_pcr().is_ok()
            || self.validate_base_hierarchy().is_ok()
            || *self == Self::RH_LOCKOUT
            || (Self::RH_AUTH_00.0..=Self::RH_AUTH_FF.0).contains(&self.0))
        .then_some(())
        .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_DH_ENTITY+`, defined in TPM 2.0 Part 2: Structures (v185), Section 9.6
    /// (Table 52): any entity or `TPM_RH_NULL`.
    pub(crate) fn validate_entity_or_null(&self) -> Result<(), UnmarshalError> {
        (self.validate_entity().is_ok() || *self == Self::RH_NULL)
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_RH_ACT`, defined in TPM 2.0 Part 2: Structures (v185), Section 9.30
    /// (Table 76): `TPM_RH_ACT_0` through `TPM_RH_ACT_F`.
    pub(crate) fn validate_act(&self) -> Result<(), UnmarshalError> {
        (Self::RH_ACT_0.0..=Self::RH_ACT_F.0)
            .contains(&self.0)
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_DH_CONTEXT`, defined in TPM 2.0 Part 2: Structures (v185), Section 9.11
    /// (Table 57): an HMAC session, policy session, or transient object handle.
    pub(crate) fn validate_context(&self) -> Result<(), UnmarshalError> {
        matches!(
            self.handle_type(),
            Some(TpmHt::HMACSession | TpmHt::PolicySession | TpmHt::Transient)
        )
        .then_some(())
        .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_DH_PERSISTENT`, defined in TPM 2.0 Part 2: Structures (v185), Section 9.5
    /// (Table 51): a persistent object handle.
    pub(crate) fn validate_persistent(&self) -> Result<(), UnmarshalError> {
        (self.handle_type() == Some(TpmHt::Persistent))
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_DH_PCR` (without `TPM_RH_NULL`), defined in TPM 2.0 Part 2: Structures
    /// (v185), Section 9.7 (Table 53).
    pub(crate) fn validate_pcr(&self) -> Result<(), UnmarshalError> {
        (self.0 < TpmsPcrSelect::MAX_PCRS as u32)
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_DH_PCR+`, defined in TPM 2.0 Part 2: Structures (v185), Section 9.7
    /// (Table 53): a PCR handle or `TPM_RH_NULL`.
    pub(crate) fn validate_pcr_or_null(&self) -> Result<(), UnmarshalError> {
        (*self == Self::RH_NULL || self.0 < TpmsPcrSelect::MAX_PCRS as u32)
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_RH_ENABLES` (without `TPM_RH_NULL`), defined in TPM 2.0 Part 2: Structures
    /// (v185), Section 9.14 (Table 60).
    pub(crate) fn validate_enable(&self) -> Result<(), UnmarshalError> {
        matches!(
            *self,
            Self::RH_OWNER | Self::RH_PLATFORM | Self::RH_ENDORSEMENT | Self::RH_PLATFORM_NV
        )
        .then_some(())
        .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_DH_PARENT` (transient/persistent object or hierarchy, including `TPM_RH_NULL`).
    pub(crate) fn validate_parent(&self) -> Result<(), UnmarshalError> {
        (self.validate_object().is_ok() || self.validate_hierarchy().is_ok())
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_RH_HIERARCHY_AUTH+` (hierarchy auth handle or `TPM_RH_NULL`).
    pub(crate) fn validate_hierarchy_auth_or_null(&self) -> Result<(), UnmarshalError> {
        (self.validate_hierarchy_auth().is_ok() || *self == Self::RH_NULL)
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Validates `TPMI_RH_AC` (attached component handle `AC_FIRST..=AC_LAST`).
    pub(crate) fn validate_ac(&self) -> Result<(), UnmarshalError> {
        (Self::AC_FIRST.0..=Self::AC_LAST.0)
            .contains(&self.0)
            .then_some(())
            .ok_or(UnmarshalError::Value)
    }

    /// Maximum 16-bit Security Version Number (SVN) offset for SVN-limited
    /// hierarchy handles (`0xFFFF`).
    pub const SVN_MAX: u32 = 0xFFFF;

    pub const HR_HANDLE_MASK: u32 = TpmHc::HR_HANDLE_MASK.0;
    pub const HR_RANGE_MASK: u32 = TpmHc::HR_RANGE_MASK.0;
    pub const HR_SHIFT: u32 = TpmHc::HR_SHIFT.0;
    pub const HR_PCR: Handle = Handle(TpmHc::HR_PCR.0);
    pub const HR_HMAC_SESSION: Handle = Handle(TpmHc::HR_HMAC_SESSION.0);
    pub const HR_LOADED_SESSION: Handle = Handle(TpmHc::HR_LOADED_SESSION.0);
    pub const HR_POLICY_SESSION: Handle = Handle(TpmHc::HR_POLICY_SESSION.0);
    pub const HR_SAVED_SESSION: Handle = Handle(TpmHc::HR_SAVED_SESSION.0);
    pub const HR_TRANSIENT: Handle = Handle(TpmHc::HR_TRANSIENT.0);
    pub const HR_PERSISTENT: Handle = Handle(TpmHc::HR_PERSISTENT.0);
    pub const HR_NV_INDEX: Handle = Handle(TpmHc::HR_NV_INDEX.0);
    pub const HR_EXTERNAL_NV: Handle = Handle(TpmHc::HR_EXTERNAL_NV.0);
    pub const HR_PERMANENT_NV: Handle = Handle(TpmHc::HR_PERMANENT_NV.0);
    pub const HR_PERMANENT: Handle = Handle(TpmHc::HR_PERMANENT.0);
    pub const PCR_FIRST: Handle = Handle(TpmHc::PCR_FIRST.0);
    pub const PCR_LAST: Handle = Handle(TpmHc::PCR_LAST.0);
    pub const HMAC_SESSION_FIRST: Handle = Handle(TpmHc::HMAC_SESSION_FIRST.0);
    pub const HMAC_SESSION_LAST: Handle = Handle(TpmHc::HMAC_SESSION_LAST.0);
    pub const LOADED_SESSION_FIRST: Handle = Handle(TpmHc::LOADED_SESSION_FIRST.0);
    pub const LOADED_SESSION_LAST: Handle = Handle(TpmHc::LOADED_SESSION_LAST.0);
    pub const POLICY_SESSION_FIRST: Handle = Handle(TpmHc::POLICY_SESSION_FIRST.0);
    pub const POLICY_SESSION_LAST: Handle = Handle(TpmHc::POLICY_SESSION_LAST.0);
    pub const SAVED_SESSION_FIRST: Handle = Handle(TpmHc::SAVED_SESSION_FIRST.0);
    pub const SAVED_SESSION_LAST: Handle = Handle(TpmHc::SAVED_SESSION_LAST.0);
    pub const TRANSIENT_FIRST: Handle = Handle(TpmHc::TRANSIENT_FIRST.0);
    pub const ACTIVE_SESSION_FIRST: Handle = Handle(TpmHc::ACTIVE_SESSION_FIRST.0);
    pub const ACTIVE_SESSION_LAST: Handle = Handle(TpmHc::ACTIVE_SESSION_LAST.0);
    pub const TRANSIENT_LAST: Handle = Handle(TpmHc::TRANSIENT_LAST.0);
    pub const PERSISTENT_FIRST: Handle = Handle(TpmHc::PERSISTENT_FIRST.0);
    pub const PERSISTENT_LAST: Handle = Handle(TpmHc::PERSISTENT_LAST.0);
    pub const PLATFORM_PERSISTENT: Handle = Handle(TpmHc::PLATFORM_PERSISTENT.0);
    pub const NV_INDEX_FIRST: Handle = Handle(TpmHc::NV_INDEX_FIRST.0);
    pub const NV_INDEX_LAST: Handle = Handle(TpmHc::NV_INDEX_LAST.0);
    pub const EXTERNAL_NV_FIRST: Handle = Handle(TpmHc::EXTERNAL_NV_FIRST.0);
    pub const EXTERNAL_NV_LAST: Handle = Handle(TpmHc::EXTERNAL_NV_LAST.0);
    pub const PERMANENT_NV_FIRST: Handle = Handle(TpmHc::PERMANENT_NV_FIRST.0);
    pub const PERMANENT_NV_LAST: Handle = Handle(TpmHc::PERMANENT_NV_LAST.0);
    pub const PERMANENT_FIRST: Handle = Handle(TpmHc::PERMANENT_FIRST.0);
    pub const PERMANENT_LAST: Handle = Handle(TpmHc::PERMANENT_LAST.0);
    pub const SVN_OWNER_FIRST: Handle = Handle(TpmHc::SVN_OWNER_FIRST.0);
    pub const SVN_OWNER_LAST: Handle = Handle(TpmHc::SVN_OWNER_LAST.0);
    pub const SVN_ENDORSEMENT_FIRST: Handle = Handle(TpmHc::SVN_ENDORSEMENT_FIRST.0);
    pub const SVN_ENDORSEMENT_LAST: Handle = Handle(TpmHc::SVN_ENDORSEMENT_LAST.0);
    pub const SVN_PLATFORM_FIRST: Handle = Handle(TpmHc::SVN_PLATFORM_FIRST.0);
    pub const SVN_PLATFORM_LAST: Handle = Handle(TpmHc::SVN_PLATFORM_LAST.0);
    pub const SVN_NULL_FIRST: Handle = Handle(TpmHc::SVN_NULL_FIRST.0);
    pub const SVN_NULL_LAST: Handle = Handle(TpmHc::SVN_NULL_LAST.0);
    pub const HR_NV_AC: Handle = Handle(TpmHc::HR_NV_AC.0);
    pub const NV_AC_FIRST: Handle = Handle(TpmHc::NV_AC_FIRST.0);
    pub const NV_AC_LAST: Handle = Handle(TpmHc::NV_AC_LAST.0);
    pub const HR_AC: Handle = Handle(TpmHc::HR_AC.0);
    pub const AC_FIRST: Handle = Handle(TpmHc::AC_FIRST.0);
    pub const AC_LAST: Handle = Handle(TpmHc::AC_LAST.0);
    pub const RH_FIRST: Handle = Handle(0x40000000);
    pub const RH_SRK: Handle = Handle(0x40000000);
    pub const RH_OWNER: Handle = Handle(0x40000001);
    pub const RH_REVOKE: Handle = Handle(0x40000002);
    pub const RH_TRANSPORT: Handle = Handle(0x40000003);
    pub const RH_OPERATOR: Handle = Handle(0x40000004);
    pub const RH_ADMIN: Handle = Handle(0x40000005);
    pub const RH_EK: Handle = Handle(0x40000006);
    pub const RH_NULL: Handle = Handle(0x40000007);
    pub const RH_UNASSIGNED: Handle = Handle(0x40000008);
    pub const RS_PW: Handle = Handle(0x40000009);
    pub const RH_LOCKOUT: Handle = Handle(0x4000000A);
    pub const RH_ENDORSEMENT: Handle = Handle(0x4000000B);
    pub const RH_PLATFORM: Handle = Handle(0x4000000C);
    pub const RH_PLATFORM_NV: Handle = Handle(0x4000000D);
    pub const RH_AUTH_00: Handle = Handle(0x40000010);
    pub const RH_AUTH_FF: Handle = Handle(0x4000010F);
    pub const RH_ACT_0: Handle = Handle(0x40000110);
    pub const RH_ACT_1: Handle = Handle(0x40000111);
    pub const RH_ACT_2: Handle = Handle(0x40000112);
    pub const RH_ACT_3: Handle = Handle(0x40000113);
    pub const RH_ACT_4: Handle = Handle(0x40000114);
    pub const RH_ACT_5: Handle = Handle(0x40000115);
    pub const RH_ACT_6: Handle = Handle(0x40000116);
    pub const RH_ACT_7: Handle = Handle(0x40000117);
    pub const RH_ACT_8: Handle = Handle(0x40000118);
    pub const RH_ACT_9: Handle = Handle(0x40000119);
    pub const RH_ACT_A: Handle = Handle(0x4000011A);
    pub const RH_ACT_B: Handle = Handle(0x4000011B);
    pub const RH_ACT_C: Handle = Handle(0x4000011C);
    pub const RH_ACT_D: Handle = Handle(0x4000011D);
    pub const RH_ACT_E: Handle = Handle(0x4000011E);
    pub const RH_ACT_F: Handle = Handle(0x4000011F);
    pub const RH_FW_OWNER: Handle = Handle(0x40000140);
    pub const RH_FW_ENDORSEMENT: Handle = Handle(0x40000141);
    pub const RH_FW_PLATFORM: Handle = Handle(0x40000142);
    pub const RH_FW_NULL: Handle = Handle(0x40000143);
    pub const RH_SVN_OWNER_BASE: Handle = Handle(0x40010000);
    pub const RH_SVN_ENDORSEMENT_BASE: Handle = Handle(0x40020000);
    pub const RH_SVN_PLATFORM_BASE: Handle = Handle(0x40030000);
    pub const RH_SVN_NULL_BASE: Handle = Handle(0x40040000);
    pub const RH_LAST: Handle = Handle(0x4004FFFF);
}

impl Marshal for Handle {
    const MAX_SIZE: usize = u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.0.marshal(dst)
    }
}

/// Returns [`UnmarshalError::Handle`] unless `h` is [`EntityHandle::Handle`].
impl TryFrom<EntityHandle<'_>> for Handle {
    type Error = UnmarshalError;
    fn try_from(h: EntityHandle<'_>) -> Result<Self, UnmarshalError> {
        match h {
            EntityHandle::Handle(h) => Ok(h),
            _ => Err(UnmarshalError::Handle),
        }
    }
}

impl<'a> Unmarshal<'a> for Handle {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Unmarshal::unmarshal(src).map(Self)
    }
}

/// A sequence object handle (from `TPM2_HashSequenceStart` and similar
/// commands). Its Name is always [`Name::Empty`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SequenceHandle(pub Handle);

/// Returns [`UnmarshalError::Handle`] unless `h` is [`EntityHandle::Empty`].
impl TryFrom<EntityHandle<'_>> for SequenceHandle {
    type Error = UnmarshalError;
    fn try_from(h: EntityHandle<'_>) -> Result<Self, UnmarshalError> {
        match h {
            EntityHandle::Empty(h) => Ok(Self(h)),
            _ => Err(UnmarshalError::Handle),
        }
    }
}

/// An NV index handle and its Name.
///
/// The Name changes when the index is written or locked, so it may need to be
/// recomputed or read again with `TPM2_NV_ReadPublic`.
#[doc(alias = "TPMI_RH_NV_INDEX")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NvHandle<'a> {
    pub handle: Handle,
    pub digest: TpmtHa<'a>,
}

impl<'a> NvHandle<'a> {
    /// Constructs an [`NvHandle`] from `handle` and a digest [`Name`].
    ///
    /// Returns `None` if `name` is not [`Name::Digest`].
    pub const fn from_name(handle: Handle, name: Name<'a>) -> Option<Self> {
        match name {
            Name::Digest(digest) => Some(Self { handle, digest }),
            _ => None,
        }
    }

    /// Returns this NV index's [`Name`].
    pub const fn name(self) -> Name<'a> {
        Name::Digest(self.digest)
    }
}

/// Returns [`UnmarshalError::Handle`] unless `h` is [`EntityHandle::Digest`].
impl<'a> TryFrom<EntityHandle<'a>> for NvHandle<'a> {
    type Error = UnmarshalError;
    fn try_from(h: EntityHandle<'a>) -> Result<Self, UnmarshalError> {
        match h {
            EntityHandle::Digest(handle, digest) => Ok(Self { handle, digest }),
            _ => Err(UnmarshalError::Handle),
        }
    }
}

/// A transient or persistent object handle and its Name.
///
/// `digest` is `None` when the object's Name is empty, as for an object loaded
/// with `TPM2_LoadExternal` whose `nameAlg` is `TPM_ALG_NULL`.
///
/// For `TPMI_DH_OBJECT+` command slots typed as `Option<ObjectHandle>`, use
/// `None` for `TPM_RH_NULL` rather than `Some(ObjectHandle { handle: Handle::RH_NULL, digest: None })`
/// (whose Name would be empty rather than [`Name::Handle`]`(`[`Handle::RH_NULL`]`)`).
#[doc(alias = "TPMI_DH_OBJECT")]
#[doc(alias = "TPMI_DH_PARENT")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ObjectHandle<'a> {
    pub handle: Handle,
    pub digest: Option<TpmtHa<'a>>,
}

impl<'a> ObjectHandle<'a> {
    /// Constructs an [`ObjectHandle`] from `handle` and an object [`Name`].
    ///
    /// Returns `None` if `name` is [`Name::Handle`].
    pub const fn from_name(handle: Handle, name: Name<'a>) -> Option<Self> {
        match name {
            Name::Empty => Some(Self {
                handle,
                digest: None,
            }),
            Name::Digest(digest) => Some(Self {
                handle,
                digest: Some(digest),
            }),
            Name::Handle(_) => None,
        }
    }

    /// Returns this object's [`Name`].
    pub const fn name(self) -> Name<'a> {
        match self.digest {
            Some(d) => Name::Digest(d),
            None => Name::Empty,
        }
    }
}

/// Returns [`UnmarshalError::Handle`] if `h` is [`EntityHandle::Handle`].
impl<'a> TryFrom<EntityHandle<'a>> for ObjectHandle<'a> {
    type Error = UnmarshalError;
    fn try_from(h: EntityHandle<'a>) -> Result<Self, UnmarshalError> {
        match h {
            EntityHandle::Empty(handle) => Ok(Self {
                handle,
                digest: None,
            }),
            EntityHandle::Digest(handle, d) => Ok(Self {
                handle,
                digest: Some(d),
            }),
            EntityHandle::Handle(_) => Err(UnmarshalError::Handle),
        }
    }
}

/// Maps [`EntityHandle::NULL`] to `Ok(None)`, object handles to `Ok(Some(_))`,
/// and any other [`EntityHandle::Handle`] to [`UnmarshalError::Handle`].
impl<'a> TryFrom<EntityHandle<'a>> for Option<ObjectHandle<'a>> {
    type Error = UnmarshalError;
    fn try_from(h: EntityHandle<'a>) -> Result<Self, UnmarshalError> {
        match h {
            EntityHandle::NULL => Ok(None),
            other => ObjectHandle::try_from(other).map(Some),
        }
    }
}

/// A handle together with the form of its Name.
///
/// Used as the uniform element type of [`Command::handles`](crate::Command::handles),
/// and directly for command handle slots that accept multiple kinds of entity:
/// - `TPMI_RH_NV_AUTH` (hierarchy or NV index): `NVWrite`, `NVIncrement`, `NVExtend`,
///   `NVSetBits`, `NVWriteLock`, `NVRead`, `NVReadLock`, `NVCertify`, `PolicyNV`,
///   and `PolicyAuthorizeNV`.
/// - `TPMI_DH_ENTITY` (any entity or `TPM_RH_NULL`): `PolicySecret::auth_handle` and
///   `StartAuthSession::bind`.
#[doc(alias = "TPMI_DH_ENTITY")]
#[doc(alias = "TPMI_RH_NV_AUTH")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EntityHandle<'a> {
    /// The Name is [`Name::Empty`].
    Empty(Handle),
    /// The Name is [`Name::Handle`].
    Handle(Handle),
    /// The Name is [`Name::Digest`].
    Digest(Handle, TpmtHa<'a>),
}

impl<'a> EntityHandle<'a> {
    pub const NULL: Self = Self::Handle(Handle::RH_NULL);
    pub const OWNER: Self = Self::Handle(Handle::RH_OWNER);
    pub const LOCKOUT: Self = Self::Handle(Handle::RH_LOCKOUT);
    pub const ENDORSEMENT: Self = Self::Handle(Handle::RH_ENDORSEMENT);
    pub const PLATFORM: Self = Self::Handle(Handle::RH_PLATFORM);

    /// Combines `handle` with `name`.
    ///
    /// Returns `None` if `name` is [`Name::Handle`] for a different handle.
    pub const fn from_name(handle: Handle, name: Name<'a>) -> Option<Self> {
        match name {
            Name::Empty => Some(Self::Empty(handle)),
            Name::Handle(h) if h.0 == handle.0 => Some(Self::Handle(handle)),
            Name::Handle(_) => None,
            Name::Digest(d) => Some(Self::Digest(handle, d)),
        }
    }

    /// Returns the numeric [`Handle`].
    pub const fn handle(self) -> Handle {
        match self {
            Self::Empty(h) | Self::Handle(h) | Self::Digest(h, _) => h,
        }
    }

    /// Returns the entity's [`Name`].
    pub const fn name(self) -> Name<'a> {
        match self {
            Self::Empty(_) => Name::Empty,
            Self::Handle(h) => Name::Handle(h),
            Self::Digest(_, d) => Name::Digest(d),
        }
    }
}

impl<'a> From<NvHandle<'a>> for EntityHandle<'a> {
    fn from(h: NvHandle<'a>) -> Self {
        Self::Digest(h.handle, h.digest)
    }
}

impl<'a> From<ObjectHandle<'a>> for EntityHandle<'a> {
    fn from(h: ObjectHandle<'a>) -> Self {
        match h.digest {
            Some(d) => Self::Digest(h.handle, d),
            None => Self::Empty(h.handle),
        }
    }
}

impl<'a> From<Option<ObjectHandle<'a>>> for EntityHandle<'a> {
    fn from(h: Option<ObjectHandle<'a>>) -> Self {
        match h {
            Some(obj) => obj.into(),
            None => Self::NULL,
        }
    }
}

impl From<SequenceHandle> for EntityHandle<'_> {
    fn from(h: SequenceHandle) -> Self {
        Self::Empty(h.0)
    }
}
