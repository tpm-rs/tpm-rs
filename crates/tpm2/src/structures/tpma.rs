use crate::{errors::UnmarshalError, *};
use bitflags::bitflags;
use core::ops::{BitAnd, BitOr, Not};

/// Returns an attribute field built by applying the mask/shift to the value.
pub(crate) const fn new_attribute_field(value: u32, mask: u32, shift: u32) -> u32 {
    (value << shift) & mask
}
/// Returns the attribute field retrieved from the value with the mask/shift.
pub(crate) const fn get_attribute_field(value: u32, mask: u32, shift: u32) -> u32 {
    (value & mask) >> shift
}
/// Sets the attribute field defined by mask/shift in the value to the field value, and returns the result.
pub(crate) const fn set_attribute_field(
    value: u32,
    field_value: u32,
    mask: u32,
    shift: u32,
) -> u32 {
    (value & !mask) | new_attribute_field(field_value, mask, shift)
}

// Private helpers for accessing the index type (`TPM_NT`) field of `TPMA_NV` and `TPMA_NV_EXP`.
impl TpmNt {
    /// TPM 2.0 Part 2: Structures, Section 13.2, Table 204 (TPMA_NV) - Bits 4..7 (0xF0) specify TPM_NT (Index Type).
    const FIELD_MASK: u8 = 0xF0;
    /// Shift of the index type field.
    const FIELD_SHIFT: u8 = 4;

    /// Returns the index type stored in `attributes`.
    fn get_field(attributes: impl Into<u64>) -> Option<Self> {
        let [low_byte, ..] = attributes.into().to_le_bytes();
        Self::try_from((low_byte & Self::FIELD_MASK) >> Self::FIELD_SHIFT).ok()
    }

    /// Returns `attributes` with the index type field set to `self`.
    fn set_field<T>(self, attributes: T) -> T
    where
        T: From<u8> + BitAnd<Output = T> + BitOr<Output = T> + Not<Output = T>,
    {
        (attributes & !T::from(Self::FIELD_MASK)) | T::from(u8::from(self) << Self::FIELD_SHIFT)
    }
}

/// Defines the flags shared by [`TpmaNv`] and [`TpmaNvExp`], followed by any type-specific flags.
macro_rules! tpma_nv_flags {
    ($name:ident : $repr:ty { $($extra:tt)* }) => {
        bitflags! {
            impl $name : $repr {
                /// Whether the index data can be written if platform authorization is provided.
                const PPWRITE = 1 << 0;
                /// Whether the index data can be written if owner authorization is provided.
                const OWNERWRITE = 1 << 1;
                /// Whether authorizations to change the index contents that require USER role may be provided with an HMAC session or password.
                const AUTHWRITE = 1 << 2;
                /// Whether authorizations to change the index contents that require USER role may be provided with a policy session.
                const POLICYWRITE = 1 << 3;
                /// If set, the index may not be deleted unless the auth_policy is satisfied using nv_undefine_space_special.
                /// If clear, the index may be deleted with proper platform/owner authorization using nv_undefine_space.
                const POLICY_DELETE = 1 << 10;
                /// Whether the index can NOT be written.
                const WRITELOCKED = 1 << 11;
                /// Whether a partial write of the index data is NOT allowed.
                const WRITEALL = 1 << 12;
                /// Whether nv_write_lock may be used to prevent further writes to this location.
                const WRITEDEFINE = 1 << 13;
                /// Whether nv_write_lock may be used to prevent further writes to this location until the next TPM reset/restart.
                const WRITE_STCLEAR = 1 << 14;
                /// Whether WRITELOCKED is set if nv_global_write_lock is successful.
                const GLOBALLOCK = 1 << 15;
                /// Whether the index data can be read if platform authorization is provided.
                const PPREAD = 1 << 16;
                /// Whether the index data can be read if owner authorization is provided.
                const OWNERREAD = 1 << 17;
                /// Whether the index data can be read if auth_value is provided.
                const AUTHREAD = 1 << 18;
                /// Whether the index data can be read if the auth_policy is satisfied.
                const POLICYREAD = 1 << 19;
                /// If set, authorization failures of the index do not affect the DA logic and authorization of the index is not blocked when the TPM is in Lockout mode.
                /// If clear, authorization failures of the index will increment the authorization failure counter and authorizations of this index are not allowed when the TPM is in Lockout mode.
                const NO_DA = 1 << 25;
                /// Whether NV index state is required to be saved only when the TPM performs an orderly shutdown.
                const ORDERLY = 1 << 26;
                /// Whether WRITTEN is cleared by TPM reset/restart.
                const CLEAR_STCLEAR = 1 << 27;
                /// Whether reads of the index are blocked until the next TPM reset/restart.
                const READLOCKED = 1 << 28;
                /// Whether the index has been written.
                const WRITTEN = 1 << 29;
                /// If set, the index may be undefined with platform authorization but not owner authorization.
                /// If clear, the index may be undefined with owner authorization but not platform authorization.
                const PLATFORMCREATE = 1 << 30;
                /// Whether nv_read_lock may be used to set READLOCKED for this index.
                const READ_STCLEAR = 1 << 31;
                $($extra)*
                // Mark the multi-bit TPM_NT field as known to bitflags without including reserved bits.
                const _ = TpmNt::FIELD_MASK as $repr;
            }
        }
    };
}

/// `TPMA_NV` attribute structure defined in TPM 2.0 Part 2: Structures, Section 13.2 (Table 204).
///
/// This bitfield defines the access controls, write/read locking rules, authorization requirements,
/// and index type (TPM_NT) for an NV Index in Non-Volatile storage.
#[doc(alias = "TPMA_NV")]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(transparent)]
pub struct TpmaNv(pub u32);
tpma_nv_flags! { TpmaNv : u32 {} }

impl TpmaNv {
    /// Returns the type of the index.
    pub fn get_index_type(self) -> Option<TpmNt> {
        TpmNt::get_field(self.0)
    }
    /// Sets the type of the index.
    pub fn set_type(&mut self, index_type: TpmNt) {
        self.0 = index_type.set_field(self.0);
    }
}

impl From<TpmNt> for TpmaNv {
    fn from(value: TpmNt) -> Self {
        Self(value.set_field(0))
    }
}

impl Marshal for TpmaNv {
    const MAX_SIZE: usize = u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.0.marshal(dst)
    }
}

impl<'a> Unmarshal<'a> for TpmaNv {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Self::from_bits(Unmarshal::unmarshal(src)?).ok_or(UnmarshalError::ReservedBits)
    }
}

/// `TPMA_NV_EXP` attribute structure defined in TPM 2.0 Part 2: Structures
///
/// Expanded 64-bit NV attribute bitfield containing all [`TpmaNv`] bits in the lower 32 bits and
/// external NV protection attributes in the upper 32 bits.
#[doc(alias = "TPMA_NV_EXP")]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(transparent)]
pub struct TpmaNvExp(pub u64);
tpma_nv_flags! {
    TpmaNvExp : u64 {
        /// Indicates that the NV Index data is to be encrypted when stored in external NV memory.
        const EXTERNAL_NV_ENCRYPTION = 1 << 32;
        /// Indicates that the NV Index data is to be integrity-protected when stored in external NV memory.
        const EXTERNAL_NV_INTEGRITY = 1 << 33;
        /// Indicates that the NV Index data is to be protected against rollback when stored in external NV memory.
        const EXTERNAL_NV_ANTIROLLBACK = 1 << 34;
    }
}

impl TpmaNvExp {
    /// Returns the type of the index.
    pub fn get_index_type(self) -> Option<TpmNt> {
        TpmNt::get_field(self.0)
    }
    /// Sets the type of the index.
    pub fn set_type(&mut self, index_type: TpmNt) {
        self.0 = index_type.set_field(self.0);
    }
}

impl From<TpmNt> for TpmaNvExp {
    fn from(value: TpmNt) -> Self {
        Self(value.set_field(0))
    }
}

impl From<TpmaNv> for TpmaNvExp {
    fn from(value: TpmaNv) -> Self {
        Self(u64::from(value.0))
    }
}

impl TryFrom<TpmaNvExp> for TpmaNv {
    type Error = core::num::TryFromIntError;

    fn try_from(value: TpmaNvExp) -> Result<Self, Self::Error> {
        u32::try_from(value.0).map(Self)
    }
}

impl Marshal for TpmaNvExp {
    const MAX_SIZE: usize = u64::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.0.marshal(dst)
    }
}

impl<'a> Unmarshal<'a> for TpmaNvExp {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Self::from_bits(Unmarshal::unmarshal(src)?).ok_or(UnmarshalError::ReservedBits)
    }
}

/// `TPMA_ALGORITHM` attribute structure defined in TPM 2.0 Part 2: Structures, Section 8.2 (Table 9).
///
/// This bitfield defines the properties and capabilities of an algorithm implemented on the TPM
/// (such as whether it is asymmetric, symmetric, a hash algorithm, an object type, a signing scheme, an encryption scheme, or a KDF method).
/// It is reported in response to `TPM2_GetCapability`.
#[doc(alias = "TPMA_ALGORITHM")]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(transparent)]
pub struct TpmaAlgorithm(pub u32);
bitflags! {
    impl TpmaAlgorithm : u32 {
        /// Indicates an asymmetric algorithm with public and private portions.
        const ASYMMETRIC = 1 << 0;
        /// Indicates a symmetric block cipher.
        const SYMMETRIC = 1 << 1;
        /// Indicates a hash algorithm.
        const HASH = 1 << 2;
        /// Indicates an algorithm that may be used as an object type.
        const OBJECT = 1 << 3;
        /// Indicates a signing algorithm.
        const SIGNING = 1 << 8;
        /// Indicates an encryption/decryption algorithm.
        const ENCRYPTING = 1 << 9;
        /// Indicates a method such as a key derivative function.
        const METHOD = 1 << 10;
    }
}

impl Marshal for TpmaAlgorithm {
    const MAX_SIZE: usize = u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.0.marshal(dst)
    }
}

impl<'a> Unmarshal<'a> for TpmaAlgorithm {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Unmarshal::unmarshal(src).map(Self)
    }
}

/// `TPMA_SESSION` attribute structure defined in TPM 2.0 Part 2: Structures, Section 8.5 (Table 12).
///
/// This bitfield defines the operational attributes for an authorization session in command and response headers.
/// It controls session persistence (`continueSession`), auditing (`auditExclusive`, `auditReset`, `audit`),
/// and parameter encryption (`decrypt`, `encrypt`).
#[doc(alias = "TPMA_SESSION")]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(transparent)]
pub struct TpmaSession(pub u8);
bitflags! {
    impl TpmaSession : u8 {
        /// Indicates if the session is to remain active (in commands) or does remain active (in reponses) after successful completion of the command.
        const CONTINUE_SESSION = 1 << 0;
        /// Indicates if the command should only be executed if the session is exclusive at the start of the command (in commands) or is exclusive (in responses).
        const AUDIT_EXCLUSIVE = 1 << 1;
        /// Indicates if the audit digest of the session should be initialized and exclusive status set in commands.
        const AUDIT_RESET = 1 << 2;
        /// Indicates if the first parameter in the command is symmetrically encrpyted.
        const DECRYPT = 1 << 5;
        /// Indicates if the session should (in commands) or did (in responses) encrypt the first parameter in the response.
        const ENCRYPT = 1 << 6;
        /// Indicates that the session is for audit, and that AUDIT_EXLCUSIVE/AUDIT_RESET have meaning.
        const AUDIT = 1 << 7;
    }
}

impl Marshal for TpmaSession {
    const MAX_SIZE: usize = u8::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.0.marshal(dst)
    }
}

impl<'a> Unmarshal<'a> for TpmaSession {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Unmarshal::unmarshal(src).map(Self)
    }
}

/// `TPMA_CC` attribute structure defined in TPM 2.0 Part 2: Structures, Section 8.9 (Table 16).
///
/// This bitfield describes the attributes of a TPM command code, including the command index,
/// number of input handles, whether it writes to NV, whether context flushing occurs, and if it is vendor-specific.
/// It is returned in response to `TPM2_GetCapability(TPM_CAP_COMMANDS)`.
#[doc(alias = "TPMA_CC")]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(transparent)]
pub struct TpmaCc(pub u32);
bitflags! {
    impl TpmaCc : u32 {
        /// Whether the command may write to NV.
        const NV  = 1 << 22;
        /// Whether the command could flush any number of loaded contexts.
        const EXTENSIVE = 1 << 23;
        /// Whether the conext associated with any transient handle in the command will be flushed when this command completes.
        const FLUSHED = 1 << 24;
        /// Wether there is a handle area in the response.
        const R_HANDLE = 1 << 28;
        /// Whether the command is vendor-specific.
        const V = 1 << 29;
        // Mark the multi-bit commandIndex and cHandles fields as known to bitflags without including reserved bits.
        const _ = Self::COMMAND_INDEX_MASK | Self::C_HANDLES_MASK;
    }
}

impl TpmaCc {
    /// Shift for the command index field.
    const COMMAND_INDEX_SHIFT: u32 = 0;
    /// TPM 2.0 Part 2: Structures, Section 13.5, Table 207 (TPMA_CC) - Bits 0..15 (0xFFFF) specify commandIndex.
    const COMMAND_INDEX_MASK: u32 = 0xFFFF;
    /// Shift for the command handles field.
    const C_HANDLES_SHIFT: u32 = 25;
    /// TPM 2.0 Part 2: Structures, Section 13.5, Table 207 (TPMA_CC) - Bits 25..27 (0x7 shifted) specify cHandles (number of command handles).
    const C_HANDLES_MASK: u32 = 0x7 << TpmaCc::C_HANDLES_SHIFT;

    /// Creates a TpmaCc with the command index field set to the provided value.
    pub const fn command_index(index: u16) -> TpmaCc {
        TpmaCc(new_attribute_field(
            index as u32,
            Self::COMMAND_INDEX_MASK,
            Self::COMMAND_INDEX_SHIFT,
        ))
    }
    /// Creates a TpmaCc with the command handles field set to the provided value.
    pub const fn c_handles(count: u8) -> TpmaCc {
        TpmaCc(new_attribute_field(
            count as u32,
            Self::C_HANDLES_MASK,
            Self::C_HANDLES_SHIFT,
        ))
    }

    /// Returns the command being selected.
    pub fn get_command_index(self) -> u16 {
        get_attribute_field(self.0, Self::COMMAND_INDEX_MASK, Self::COMMAND_INDEX_SHIFT) as u16
    }
    /// Returns the number of handles in the handle area for this command.
    pub fn get_c_handles(self) -> u8 {
        get_attribute_field(self.0, Self::C_HANDLES_MASK, Self::C_HANDLES_SHIFT) as u8
    }

    /// Sets the command being selected.
    pub fn set_command_index(&mut self, index: u16) {
        self.0 = set_attribute_field(
            self.0,
            u32::from(index),
            Self::COMMAND_INDEX_MASK,
            Self::COMMAND_INDEX_SHIFT,
        );
    }
    /// Sets the number of handles in the handle area for this command.
    pub fn set_c_handles(&mut self, count: u8) {
        self.0 = set_attribute_field(
            self.0,
            u32::from(count),
            Self::C_HANDLES_MASK,
            Self::C_HANDLES_SHIFT,
        );
    }
}

impl Marshal for TpmaCc {
    const MAX_SIZE: usize = u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.0.marshal(dst)
    }
}

impl<'a> Unmarshal<'a> for TpmaCc {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Unmarshal::unmarshal(src).map(Self)
    }
}

/// `TPMA_OBJECT` attribute structure defined in TPM 2.0 Part 2: Structures
///
/// This bitfield indicates an object's use, its authorization types, and its relationship to other objects.
/// It controls duplication (`fixedTPM`, `fixedParent`, `encryptedDuplication`), hierarchy restrictions
/// (`firmwareLimited`, `svnLimited`), authorization (`userWithAuth`, `adminWithPolicy`, `noDA`), and key usage
/// (`restricted`, `decrypt`, `sign`, `x509sign`).
/// It is set in the `objectAttributes` field of [`TpmtPublic`] when the object is created and is never changed by the TPM.
#[doc(alias = "TPMA_OBJECT")]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(transparent)]
pub struct TpmaObject(pub u32);
bitflags! {
    impl TpmaObject : u32 {
        /// Whether the hierarchy of the object may NOT change.
        const FIXED_TPM = 1 << 1;
        /// Whether saved contexts of this object may NOT be loaded after startup(CLEAR).
        const ST_CLEAR = 1 << 2;
        /// Whether the parent of the object may NOT change.
        const FIXED_PARENT = 1 << 4;
        /// Whether the TPM generated all of the sensitive data, other than auth_value, when the object was created.
        const SENSITIVE_DATA_ORIGIN = 1 << 5;
        /// Whether approval of USER role actions with the object may be with an HMAC session or password using the auth_value of the object or a policy session.
        const USER_WITH_AUTH = 1 << 6;
        /// Whether approval of ADMIN role actions with the object may ONLY be done with a policy session.
        const ADMIN_WITH_POLICY = 1 << 7;
        /// Whether the object exists only within a firmware-limited hierarchy.
        const FIRMWARE_LIMITED = 1 << 8;
        /// Whether the object exists only within an SVN-limited hierarchy.
        const SVN_LIMITED = 1 << 9;
        /// Whether the object is NOT subject to dictionary attack protections.
        const NO_DA = 1 << 10;
        /// Whether, if the object is duplicated, symmetric_alg and new_parent_handle shall not be null.
        const ENCRYPTED_DUPLICATION = 1 << 11;
        /// Whether key usage is restricted to manipulate structures of known format.
        const RESTRICTED = 1 << 16;
        /// Whether the private portion of the key may be used to decrypt.
        const DECRYPT = 1 << 17;
        /// Whether the private portion of the key may be used to encrypt (for symmetric cipher objects) or sign.
        const SIGN_ENCRYPT = 1 << 18;
        /// Whether this is an asymmetric key that may not be used to sign with `TPM2_Sign`,
        /// `TPM2_SignDigest`, or `TPM2_SignSequenceComplete`.
        ///
        /// Note: This attribute is useless without the deprecated `TPM2_CertifyX509` command and
        /// should not be set.
        const X509_SIGN = 1 << 19;
    }
}
impl Marshal for TpmaObject {
    const MAX_SIZE: usize = u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.0.marshal(dst)
    }
}

impl<'a> Unmarshal<'a> for TpmaObject {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Self::from_bits(Unmarshal::unmarshal(src)?).ok_or(UnmarshalError::ReservedBits)
    }
}

/// `TPMA_ACT` attribute structure defined in TPM 2.0 Part 2: Structures
///
/// Reports the state of an Authenticated Countdown Timer (ACT) in `TPM2_GetCapability(TPM_CAP_ACT)`.
#[doc(alias = "TPMA_ACT")]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(transparent)]
pub struct TpmaAct(pub u32);
bitflags! {
    impl TpmaAct : u32 {
        /// Indicates whether the ACT has signaled.
        const SIGNALED = 1 << 0;
        /// Preserves the state of `SIGNALED` across power cycles (TPM Resume).
        const PRESERVE_SIGNALED = 1 << 1;
    }
}

impl Marshal for TpmaAct {
    const MAX_SIZE: usize = u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.0.marshal(dst)
    }
}

impl<'a> Unmarshal<'a> for TpmaAct {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Unmarshal::unmarshal(src).map(Self)
    }
}

/// `TPMA_ML_PARAMETER_SET` attribute structure defined in TPM 2.0 Part 2: Structures
///
/// Reports the supported ML-KEM and ML-DSA parameter sets, and support for `allowExternalMu`, in
/// `TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)` for [`TpmPt::MLParameterSets`].
#[doc(alias = "TPMA_ML_PARAMETER_SET")]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(transparent)]
pub struct TpmaMlParameterSet(pub u32);
bitflags! {
    impl TpmaMlParameterSet : u32 {
        /// Indicates support for [`TpmiMlkemParms::Mlkem512`].
        const ML_KEM_512 = 1 << 0;
        /// Indicates support for [`TpmiMlkemParms::Mlkem768`].
        const ML_KEM_768 = 1 << 1;
        /// Indicates support for [`TpmiMlkemParms::Mlkem1024`].
        const ML_KEM_1024 = 1 << 2;
        /// Indicates support for [`TpmiMldsaParms::Mldsa44`].
        const ML_DSA_44 = 1 << 3;
        /// Indicates support for [`TpmiMldsaParms::Mldsa65`].
        const ML_DSA_65 = 1 << 4;
        /// Indicates support for [`TpmiMldsaParms::Mldsa87`].
        const ML_DSA_87 = 1 << 5;
        /// Indicates support for `allowExternalMu` for ML-DSA.
        const EXT_MU = 1 << 6;
    }
}

impl Marshal for TpmaMlParameterSet {
    const MAX_SIZE: usize = u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.0.marshal(dst)
    }
}

impl<'a> Unmarshal<'a> for TpmaMlParameterSet {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Unmarshal::unmarshal(src).map(Self)
    }
}

/// `TPMA_PERMANENT` attribute structure defined in TPM 2.0 Part 2: Structures, Section 8.6.
///
/// Returned by `TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)` for [`TpmPt::Permanent`].
#[doc(alias = "TPMA_PERMANENT")]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(transparent)]
pub struct TpmaPermanent(pub u32);
bitflags! {
    impl TpmaPermanent : u32 {
        /// `TPM2_HierarchyChangeAuth()` with `ownerAuth` has been executed since the last `TPM2_Clear()`.
        const OWNER_AUTH_SET = 1 << 0;
        /// `TPM2_HierarchyChangeAuth()` with `endorsementAuth` has been executed since the last `TPM2_Clear()`.
        const ENDORSEMENT_AUTH_SET = 1 << 1;
        /// `TPM2_HierarchyChangeAuth()` with `lockoutAuth` has been executed since the last `TPM2_Clear()`.
        const LOCKOUT_AUTH_SET = 1 << 2;
        /// `TPM2_Clear()` is disabled.
        const DISABLE_CLEAR = 1 << 8;
        /// The TPM is in lockout and commands that require authorization with other than Platform Authorization or Lockout Authorization will not succeed.
        const IN_LOCKOUT = 1 << 9;
        /// The EPS was created by the TPM.
        const TPM_GENERATED_EPS = 1 << 10;
    }
}

impl Marshal for TpmaPermanent {
    const MAX_SIZE: usize = u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.0.marshal(dst)
    }
}

impl<'a> Unmarshal<'a> for TpmaPermanent {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Unmarshal::unmarshal(src).map(Self)
    }
}

/// `TPMA_STARTUP_CLEAR` attribute structure defined in TPM 2.0 Part 2: Structures, Section 8.7.
///
/// Returned by `TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)` for [`TpmPt::StartupClear`].
#[doc(alias = "TPMA_STARTUP_CLEAR")]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(transparent)]
pub struct TpmaStartupClear(pub u32);
bitflags! {
    impl TpmaStartupClear : u32 {
        /// The platform hierarchy is enabled (`phEnable`).
        const PH_ENABLE = 1 << 0;
        /// The storage hierarchy is enabled (`shEnable`).
        const SH_ENABLE = 1 << 1;
        /// The endorsement hierarchy is enabled (`ehEnable`).
        const EH_ENABLE = 1 << 2;
        /// NV indices that have `TPMA_NV_PLATFORMCREATE` SET may be read or written (`phEnableNV`).
        const PH_ENABLE_NV = 1 << 3;
        /// All enabled hierarchies, including the NULL hierarchy, are read-only (`readOnly`).
        const READ_ONLY = 1 << 4;
        /// The TPM received a `TPM2_Shutdown()` and a matching `TPM2_Startup()`.
        const ORDERLY = 1 << 31;
    }
}

impl Marshal for TpmaStartupClear {
    const MAX_SIZE: usize = u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.0.marshal(dst)
    }
}

impl<'a> Unmarshal<'a> for TpmaStartupClear {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Unmarshal::unmarshal(src).map(Self)
    }
}

/// `TPMA_MEMORY` attribute structure defined in TPM 2.0 Part 2: Structures, Section 8.8.
///
/// Returned by `TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)` for [`TpmPt::Memory`].
#[doc(alias = "TPMA_MEMORY")]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(transparent)]
pub struct TpmaMemory(pub u32);
bitflags! {
    impl TpmaMemory : u32 {
        /// RAM memory used for keeping track of the object contexts is shared with the RAM used for session contexts.
        const SHARED_RAM = 1 << 0;
        /// NV memory used for persistent objects is shared with the NV memory used for NV Index values.
        const SHARED_NV = 1 << 1;
        /// Indicates that the TPM copies persistent objects to a transient-object slot in RAM when the persistent object is referenced in a command.
        const OBJECT_COPIED_TO_RAM = 1 << 2;
    }
}

impl Marshal for TpmaMemory {
    const MAX_SIZE: usize = u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.0.marshal(dst)
    }
}

impl<'a> Unmarshal<'a> for TpmaMemory {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Unmarshal::unmarshal(src).map(Self)
    }
}

/// `TPMA_MODES` attribute structure defined in TPM 2.0 Part 2: Structures, Section 8.10.
///
/// Returned by `TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)` for [`TpmPt::Modes`].
#[doc(alias = "TPMA_MODES")]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(transparent)]
pub struct TpmaModes(pub u32);
bitflags! {
    impl TpmaModes : u32 {
        /// Indicates that the TPM is designed to comply with all of the FIPS 140-2 requirements at Level 1 or higher.
        const FIPS_140_2 = 1 << 0;
        /// Indicates that the TPM is designed to comply with all of the FIPS 140-3 requirements at Level 1 or higher.
        const FIPS_140_3 = 1 << 1;
        // Mark the 2-bit `FIPS_140_3_INDICATOR` field (bits 3:2) as known to bitflags without including reserved bits.
        const _ = Self::FIPS_140_3_INDICATOR_MASK;
    }
}

impl TpmaModes {
    /// Mask for `FIPS_140_3_INDICATOR` (bits 3:2).
    const FIPS_140_3_INDICATOR_MASK: u32 = 0b11 << 2;
    /// Shift for `FIPS_140_3_INDICATOR`.
    const FIPS_140_3_INDICATOR_SHIFT: u32 = 2;

    /// Returns the 2-bit `FIPS_140_3_INDICATOR` value (bits 3:2), indicating the
    /// FIPS 140-3 service category of the last command successfully executed
    /// before `TPM2_GetCapability`.
    pub const fn get_fips_140_3_indicator(self) -> u8 {
        get_attribute_field(
            self.0,
            Self::FIPS_140_3_INDICATOR_MASK,
            Self::FIPS_140_3_INDICATOR_SHIFT,
        ) as u8
    }

    /// Sets the 2-bit `FIPS_140_3_INDICATOR` value (bits 3:2).
    pub fn set_fips_140_3_indicator(&mut self, indicator: u8) {
        self.0 = set_attribute_field(
            self.0,
            u32::from(indicator),
            Self::FIPS_140_3_INDICATOR_MASK,
            Self::FIPS_140_3_INDICATOR_SHIFT,
        );
    }
}

impl Marshal for TpmaModes {
    const MAX_SIZE: usize = u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.0.marshal(dst)
    }
}

impl<'a> Unmarshal<'a> for TpmaModes {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Unmarshal::unmarshal(src).map(Self)
    }
}
