//! TPM 2.0 Commands and Request/Response Protocol Layout
//!
//! This module defines the request and response structures, handle lists,
//! and [`Command`] / [`Response`] trait implementations for TPM 2.0 commands.
//!
//! The commands are divided into submodules corresponding to their sections in
//! **Part 3: Commands** of the TPM 2.0 Specification:
//!
//! - `startup` (e.g., [`Startup`], [`Shutdown`])
//! - `testing` (e.g., [`SelfTest`])
//! - `session` (e.g., [`StartAuthSession`])
//! - `object` (e.g., [`Create`], [`Load`])
//! - `duplication` (e.g., [`Duplicate`], [`Import`])
//! - `asymmetric` (e.g., [`RSAEncrypt`], [`RSADecrypt`])
//! - `symmetric` (e.g., [`EncryptDecrypt`])
//! - `random` (e.g., [`GetRandom`])
//! - `hash_hmac_event` (e.g., [`HashSequenceStart`])
//! - `attestation` (e.g., [`Certify`])
//! - `ephemeral` (e.g., [`Commit`])
//! - `signature` (e.g., [`VerifySignature`])
//! - `command_audit` (e.g., [`SetCommandCodeAuditStatus`])
//! - `pcr` (e.g., [`PCRRead`], [`PCRExtend`])
//! - `enhanced_auth` (e.g., [`PolicyPCR`], [`PolicySigned`])
//! - `hierarchy` (e.g., [`CreatePrimary`])
//! - `dictionary_attack` (e.g., [`DictionaryAttackLockReset`])
//! - `miscellaneous` (e.g., [`PPCommands`])
//! - `field_upgrade` (e.g., [`FieldUpgradeStart`])
//! - `context` (e.g., [`ContextSave`], [`ContextLoad`])
//! - `clock_timer` (e.g., [`ReadClock`])
//! - `capability` (e.g., [`GetCapability`])
//! - `nv_storage` (e.g., [`NVDefineSpace`], [`NVRead`])
//! - `attached_components` (e.g., [`ACGetCapability`])
//! - `vendor` (Vendor-specific commands: [`VendorTcgTest`] and the Nuvoton
//!   `NTC2_*` commands emulated by `ibmswtpm2`, e.g., [`Ntc2GetConfig`])
//!
//! The response type of each command is available in the [`responses`] module
//! under the command's name (e.g., [`responses::GetRandom`] for [`GetRandom`]).
//!
//! ## Differences from the TPM 2.0 Specification
//!
//! While most command and response types map directly to the tables in
//! **Part 3: Commands** of the TPM 2.0 Specification, several intentional
//! design differences exist:
//!
//! ### [`Handle`] types
//!
//! Command handles carry their [`Name`](crate::Name), as sessions hash it into
//! `cpHash`. Each handle-area slot uses the type matching the Names it can
//! have:
//! - [`ObjectHandle`](crate::ObjectHandle) for objects (and
//!   `Option<ObjectHandle>` for `TPMI_DH_OBJECT+` slots where `None` encodes
//!   `TPM_RH_NULL`).
//! - [`NvHandle`](crate::NvHandle) for NV indices.
//! - [`SequenceHandle`](crate::SequenceHandle) for sequence objects.
//! - [`EntityHandle`] for slots accepting several kinds of entity
//!   (`TPMI_RH_NV_AUTH` and `TPMI_DH_ENTITY`).
//! - [`Handle`] for PCRs, sessions, permanent handles, and `ContextSave`.
//!
//! Response handles and handles in the parameter area do not have their Names
//! hashed (parameter-area handles are hashed directly as 4-byte values), so
//! they are plain [`Handle`]s (or [`SequenceHandle`](crate::SequenceHandle)s).
//!
//! We do not yet validate handle numeric ranges per spec interface type
//! (`TPMI_DH_OBJECT`, `TPMI_DH_PCR`, `TPMI_RH_NV_INDEX`, etc.). In the future,
//! [`UnmarshalCommand::unmarshal_command`] and
//! [`UnmarshalResponse::unmarshal_response`] will check that handles are in
//! the correct range.
//!
//! ### `TPM2B_NAME` ([`Name`](crate::Name))
//!
//! The TPM 2.0 specification treats `TPM2B_NAME` as a size-prefixed byte
//! buffer (checking only length during unmarshaling). [`Name::unmarshal`](crate::Name)
//! parses the inner `TPMT_HA` strictly against compiled-in hash algorithms.
//! Commands carrying Names from another TPM that uses a disabled hash
//! algorithm (such as [`MakeCredential`], [`PolicyDuplicationSelect`], and
//! [`PolicyTransportSPDM`]) will therefore fail to unmarshal.
//!
//! Until then, a TPM implementation has to validate the handle area itself:
//! the `tpm2-engine` engine checks every handle against its `TPMI_*` interface
//! type (in handle order, reporting the failing handle's position in the
//! response code) before it unmarshals the parameter area.
//!
//! ### Deprecated commands omitted upstream
//!
//! Upstream `tpm-rs` intentionally omits the following commands, which are
//! deprecated in v184. They are defined here because the `tpm2-engine` TPM
//! implementation needs them, and are annotated with Rust's `#[deprecated]`
//! attribute. The reasons upstream gives for omitting them still apply:
//! - [`CreateLoaded`]: deprecated in v184
//!   - Avoids issues with "Derived Objects" and "Derivation Parents".
//!   - Users can just use [`Create`]/[`CreatePrimary`] and [`Load`].
//! - [`CertifyX509`]: deprecated in v184
//!   - Very difficult to implement correctly.
//! - "Attached Components": deprecated in v184
//!   - [`ACGetCapability`]
//!   - [`ACSend`]
//!   - [`PolicyACSendSelect`]
//!
//! Any other deprecated commands are defined, but are annotated with
//! Rust's `#[deprecated]` attribute.
//!
//! ### [`SetCapability`]
//!
//! [`SetCapability`] was added in v1.83. Upstream `tpm-rs` omits it, as
//! `TPMU_SET_CAPABILITIES` is not defined anywhere in the specification. Here
//! the `setCapabilityData` parameter is kept as an opaque
//! `TPM2B_SET_CAPABILITY_DATA` buffer
//! ([`Tpm2bSetCapabilityData`](crate::Tpm2bSetCapabilityData)).
//!
//! ### Empty Responses
//!
//! Commands whose responses contain neither handles nor parameters (e.g.
//! [`Startup`]) use `type Response<'a> = ()` rather than empty unit structs.
//!
//! ### [`LoadExternal`]
//!
//! The [`in_public` command parameter](LoadExternal::in_public) has type
//! `TPM2B_PUBLIC+` in the specification. We map it to
//! [`Tpm2bPublic`](crate::Tpm2bPublic), but unmarshal it with
//! [`Tpm2bPublic::unmarshal_nullable`](crate::Tpm2bPublic::unmarshal_nullable),
//! so its `nameAlg` may be `TPM_ALG_NULL`. The `outPublic` response parameter
//! of [`ReadPublic`] is unmarshalled the same way.
//!
//! The [`in_private` command parameter](LoadExternal::in_private) allows for
//! an empty buffer to be provided (for a "public-only load"). We represent this
//! using [`Option<Tpm2bSensitive<'a>>`](crate::Tpm2bSensitive).
//!
//! ### Shared `HMAC` / `MAC` Command Codes
//!
//! In the specification:
//! - [`TpmCc::HMAC`] and [`TpmCc::MAC`] are the same (`0x00000155`).
//! - [`TpmCc::HMACStart`] and [`TpmCc::MACStart`] are the same (`0x0000015B`).
//!
//! [`HMAC`] and [`HMACStart`] use [`Option<TpmiAlgHash>`](crate::TpmiAlgHash)
//! (`TPMI_ALG_HASH+`), [`MAC`] and [`MACStart`] use
//! [`Option<TpmiAlgMacScheme>`](crate::TpmiAlgMacScheme) (`TPMI_ALG_MAC_SCHEME+`, which
//! includes `TPM_ALG_CMAC` with the `cmac` feature). A TPM implements either the
//! `HMAC` or the `MAC` form; their responses have the same layout.
//!
//! ## [`Command`] / [`Response`] implementations
//!
//! Currently, these traits are implemented manually (and repetitively) for all
//! the commands and responses. However these implementations are very simple
//! and just call [`Marshal`] / `Unmarshal` on each parameter, and do no
//! additional command validation, with the following exceptions:
//!
//! - [`PolicyOR::p_hash_list`] is checked to ensure it has at least 2 digests.
//!   A smaller count fails with `TPM_RC_SIZE` as soon as the count is read.
//! - Parameters whose `TPMI_*` interface type is narrower than their Rust type
//!   are checked against that interface type, failing with the same response
//!   code as the type's own `Unmarshal` implementation:
//!   - [`FlushContext::flush_handle`] (`TPMI_DH_CONTEXT`)
//!   - [`EvictControl::persistent_handle`] (`TPMI_DH_PERSISTENT`)
//!   - [`HierarchyControl::enable`] (`TPMI_RH_ENABLES`)
//!   - [`PCRSetAuthPolicy::pcr_num`] (`TPMI_DH_PCR`)
//!   - [`LoadExternal::hierarchy`], [`Hash::hierarchy`] and
//!     [`SequenceComplete::hierarchy`] (`TPMI_RH_HIERARCHY+`)
//! - [`LoadExternal::in_public`] (and the `outPublic` parameter of the
//!   [`ReadPublic`] response) is unmarshalled as `TPM2B_PUBLIC+`, see above.
//!
//! When the `n`-th parameter of a command (1-based, counting only the
//! parameter area) fails to unmarshal,
//! [`UnmarshalMessage::unmarshal_with_handles`] attaches that position to the
//! [`UnmarshalError`] ([`UnmarshalError::in_parameter`]), so that
//! [`UnmarshalError::to_rc`] yields the same Format-One response code (with
//! parameter position) that a TPM returns for that command. Responses are
//! unmarshalled without attaching parameter positions.
//!
#![allow(deprecated)] // So we can define now-deprecated Commands / impls.
use crate::{EntityHandle, Handle, Marshal, TpmCc, Unmarshal, errors::UnmarshalError};

mod private {
    pub trait Sealed {}
}

/// Sealed trait for fixed-length [`Command`] handle arrays (`[EntityHandle; 0..=3]`).
pub trait CommandHandles: Copy + private::Sealed {
    /// Number of handles in the command's handle area.
    const NUM_HANDLES: usize;
    /// Returns the handles as a slice.
    fn as_slice(&self) -> &[EntityHandle<'_>];
}

macro_rules! impl_command_handles {
    ($($n:literal),+) => {$(
        impl private::Sealed for [EntityHandle<'_>; $n] {}
        impl CommandHandles for [EntityHandle<'_>; $n] {
            const NUM_HANDLES: usize = $n;
            fn as_slice(&self) -> &[EntityHandle<'_>] {
                self
            }
        }
    )+};
}
impl_command_handles!(0, 1, 2, 3);

/// Sealed trait for [`Response`] handle areas (`()` for 0 handles, [`Handle`] for 1).
///
/// The [`Default`] supertrait allows generic callers (such as `tpm2-size-harness`)
/// to construct a placeholder handle when calling [`UnmarshalResponse::unmarshal_response`].
pub trait ResponseHandle:
    Copy + Default + Marshal + for<'a> Unmarshal<'a> + private::Sealed
{
}

impl private::Sealed for () {}
impl ResponseHandle for () {}

impl private::Sealed for Handle {}
impl ResponseHandle for Handle {}

/// A TPM 2.0 command.
///
/// The [`Marshal`] supertrait marshals only the parameter area; the handle
/// area is accessed via [`Command::handles`].
pub trait Command: Marshal {
    /// The [command code](TpmCc) for this command.
    const CMD_CODE: TpmCc;
    /// The handles in the handle area, with their Names (`[EntityHandle; N]`).
    type Handles: CommandHandles;
    /// The corresponding [`Response`] for this command.
    type Response<'a>: UnmarshalResponse<'a>;
    /// Returns the handles in the handle area.
    fn handles(&self) -> Self::Handles;
}

/// Trait for unmarshaling a [`Command`] from its handles and parameter bytes.
pub trait UnmarshalCommand<'a>: Command + 'a {
    /// Unmarshals the parameters from `src` and combines them with `handles`.
    ///
    /// Returns [`UnmarshalError`] if `handles.len() != Self::Handles::NUM_HANDLES`
    /// or if any handle's Name form does not match the command's slot type
    /// (except [`ContextSave`], which forbids sessions and discards the Name).
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError>;
}

/// The response to a [`Command`].
///
/// The [`Marshal`] supertrait marshals only the parameter area; the handle
/// area is accessed via [`Response::handle`]. Response handles never have their
/// Names hashed, so they are either `()` or a plain [`Handle`].
pub trait Response: Marshal {
    /// The handle in the handle area (`()` or [`Handle`]).
    type Handle: ResponseHandle;
    /// Returns the handle in the handle area.
    fn handle(&self) -> Self::Handle;
}

/// Trait for unmarshaling a [`Response`] from its handle and parameter bytes.
pub trait UnmarshalResponse<'a>: Response + 'a {
    /// Unmarshals the parameters from `src` and combines them with `handle`.
    fn unmarshal_response(handle: Self::Handle, src: &mut &'a [u8])
    -> Result<Self, UnmarshalError>;
}

impl Response for () {
    type Handle = ();
    fn handle(&self) {}
}
impl UnmarshalResponse<'_> for () {
    fn unmarshal_response((): (), _: &mut &[u8]) -> Result<Self, UnmarshalError> {
        Ok(())
    }
}

mod asymmetric;
mod attached_components;
mod attestation;
mod capability;
mod clock_timer;
mod command_audit;
mod context;
mod dictionary_attack;
mod duplication;
mod enhanced_auth;
mod ephemeral;
mod field_upgrade;
mod hash_hmac_event;
mod hierarchy;
mod miscellaneous;
mod nv_storage;
mod object;
mod pcr;
mod random;
mod session;
mod signature;
mod startup;
mod symmetric;
mod testing;
mod vendor;

pub use {
    asymmetric::{
        Decapsulate, ECCDecrypt, ECCEncrypt, ECCParameters, ECDHKeyGen, ECDHZGen, Encapsulate,
        RSADecrypt, RSAEncrypt, ZGen2Phase,
    },
    attached_components::{ACGetCapability, ACSend, PolicyACSendSelect},
    attestation::{
        Certify, CertifyCreation, CertifyX509, GetCommandAuditDigest, GetSessionAuditDigest,
        GetTime, Quote,
    },
    capability::{GetCapability, SetCapability, TestParms},
    clock_timer::{ACTSetTimeout, ClockRateAdjust, ClockSet, ReadClock},
    command_audit::SetCommandCodeAuditStatus,
    context::{ContextLoad, ContextSave, EvictControl, FlushContext},
    dictionary_attack::{DictionaryAttackLockReset, DictionaryAttackParameters},
    duplication::{Duplicate, Import, Rewrap},
    enhanced_auth::{
        PolicyAuthValue, PolicyAuthorize, PolicyAuthorizeNV, PolicyCapability, PolicyCommandCode,
        PolicyCounterTimer, PolicyCpHash, PolicyDuplicationSelect, PolicyGetDigest, PolicyLocality,
        PolicyNV, PolicyNameHash, PolicyNvWritten, PolicyOR, PolicyPCR, PolicyParameters,
        PolicyPassword, PolicyPhysicalPresence, PolicySecret, PolicySigned, PolicyTemplate,
        PolicyTicket, PolicyTransportSPDM,
    },
    ephemeral::{Commit, ECEphemeral},
    field_upgrade::{FieldUpgradeData, FieldUpgradeStart, FirmwareRead},
    hash_hmac_event::{
        EventSequenceComplete, HMACStart, HashSequenceStart, MACStart, SequenceComplete,
        SequenceUpdate, SignSequenceStart, VerifySequenceStart,
    },
    hierarchy::{
        ChangeEPS, ChangePPS, Clear, ClearControl, CreatePrimary, HierarchyChangeAuth,
        HierarchyControl, ReadOnlyControl, SetPrimaryPolicy,
    },
    miscellaneous::{PPCommands, SetAlgorithmSet},
    nv_storage::{
        NVCertify, NVChangeAuth, NVDefineSpace, NVDefineSpace2, NVExtend, NVGlobalWriteLock,
        NVIncrement, NVRead, NVReadLock, NVReadPublic, NVReadPublic2, NVSetBits, NVUndefineSpace,
        NVUndefineSpaceSpecial, NVWrite, NVWriteLock,
    },
    object::{
        ActivateCredential, Create, CreateLoaded, Load, LoadExternal, MakeCredential,
        ObjectChangeAuth, ReadPublic, Unseal,
    },
    pcr::{
        HashData, HashEnd, HashStart, PCRAllocate, PCREvent, PCRExtend, PCRRead, PCRReset,
        PCRSetAuthPolicy, PCRSetAuthValue,
    },
    random::{GetRandom, StirRandom},
    session::{PolicyRestart, StartAuthSession},
    signature::{
        Sign, SignDigest, SignSequenceComplete, VerifyDigestSignature, VerifySequenceComplete,
        VerifySignature,
    },
    startup::{Init, Shutdown, Startup},
    symmetric::{EncryptDecrypt, EncryptDecrypt2, HMAC, Hash, MAC},
    testing::{GetTestResult, IncrementalSelfTest, SelfTest},
    vendor::{Ntc2CfgStruct, Ntc2GetConfig, Ntc2LockPreConfig, Ntc2PreConfig, VendorTcgTest},
};

/// [`Response`] types corresponding to commands in [`crate::commands`].
pub mod responses {
    pub use super::asymmetric::DecapsulateRsp as Decapsulate;
    pub use super::asymmetric::ECCDecryptRsp as ECCDecrypt;
    pub use super::asymmetric::ECCEncryptRsp as ECCEncrypt;
    pub use super::asymmetric::ECCParametersRsp as ECCParameters;
    pub use super::asymmetric::ECDHKeyGenRsp as ECDHKeyGen;
    pub use super::asymmetric::ECDHZGenRsp as ECDHZGen;
    pub use super::asymmetric::EncapsulateRsp as Encapsulate;
    pub use super::asymmetric::RSADecryptRsp as RSADecrypt;
    pub use super::asymmetric::RSAEncryptRsp as RSAEncrypt;
    pub use super::asymmetric::ZGen2PhaseRsp as ZGen2Phase;
    pub use super::attached_components::ACGetCapabilityRsp as ACGetCapability;
    pub use super::attached_components::ACSendRsp as ACSend;
    pub use super::attestation::CertifyCreationRsp as CertifyCreation;
    pub use super::attestation::CertifyRsp as Certify;
    pub use super::attestation::CertifyX509Rsp as CertifyX509;
    pub use super::attestation::GetCommandAuditDigestRsp as GetCommandAuditDigest;
    pub use super::attestation::GetSessionAuditDigestRsp as GetSessionAuditDigest;
    pub use super::attestation::GetTimeRsp as GetTime;
    pub use super::attestation::QuoteRsp as Quote;
    pub use super::capability::GetCapabilityRsp as GetCapability;
    pub use super::clock_timer::ReadClockRsp as ReadClock;
    pub use super::context::ContextLoadRsp as ContextLoad;
    pub use super::context::ContextSaveRsp as ContextSave;
    pub use super::duplication::DuplicateRsp as Duplicate;
    pub use super::duplication::ImportRsp as Import;
    pub use super::duplication::RewrapRsp as Rewrap;
    pub use super::enhanced_auth::PolicyGetDigestRsp as PolicyGetDigest;
    pub use super::enhanced_auth::PolicySecretRsp as PolicySecret;
    pub use super::enhanced_auth::PolicySignedRsp as PolicySigned;
    pub use super::ephemeral::CommitRsp as Commit;
    pub use super::ephemeral::ECEphemeralRsp as ECEphemeral;
    pub use super::field_upgrade::FieldUpgradeDataRsp as FieldUpgradeData;
    pub use super::field_upgrade::FirmwareReadRsp as FirmwareRead;
    pub use super::hash_hmac_event::EventSequenceCompleteRsp as EventSequenceComplete;
    pub use super::hash_hmac_event::HMACStartRsp as HMACStart;
    pub use super::hash_hmac_event::HMACStartRsp as MACStart;
    pub use super::hash_hmac_event::HashSequenceStartRsp as HashSequenceStart;
    pub use super::hash_hmac_event::SequenceCompleteRsp as SequenceComplete;
    pub use super::hash_hmac_event::SignSequenceStartRsp as SignSequenceStart;
    pub use super::hash_hmac_event::VerifySequenceStartRsp as VerifySequenceStart;
    pub use super::hierarchy::CreatePrimaryRsp as CreatePrimary;
    pub use super::nv_storage::NVCertifyRsp as NVCertify;
    pub use super::nv_storage::NVReadPublic2Rsp as NVReadPublic2;
    pub use super::nv_storage::NVReadPublicRsp as NVReadPublic;
    pub use super::nv_storage::NVReadRsp as NVRead;
    pub use super::object::ActivateCredentialRsp as ActivateCredential;
    pub use super::object::CreateLoadedRsp as CreateLoaded;
    pub use super::object::CreateRsp as Create;
    pub use super::object::LoadExternalRsp as LoadExternal;
    pub use super::object::LoadRsp as Load;
    pub use super::object::MakeCredentialRsp as MakeCredential;
    pub use super::object::ObjectChangeAuthRsp as ObjectChangeAuth;
    pub use super::object::ReadPublicRsp as ReadPublic;
    pub use super::object::UnsealRsp as Unseal;
    pub use super::pcr::PCRAllocateRsp as PCRAllocate;
    pub use super::pcr::PCREventRsp as PCREvent;
    pub use super::pcr::PCRReadRsp as PCRRead;
    pub use super::random::GetRandomRsp as GetRandom;
    pub use super::session::StartAuthSessionRsp as StartAuthSession;
    pub use super::signature::SignDigestRsp as SignDigest;
    pub use super::signature::SignRsp as Sign;
    pub use super::signature::SignSequenceCompleteRsp as SignSequenceComplete;
    pub use super::signature::VerifyDigestSignatureRsp as VerifyDigestSignature;
    pub use super::signature::VerifySequenceCompleteRsp as VerifySequenceComplete;
    pub use super::signature::VerifySignatureRsp as VerifySignature;
    pub use super::symmetric::EncryptDecrypt2Rsp as EncryptDecrypt2;
    pub use super::symmetric::EncryptDecryptRsp as EncryptDecrypt;
    pub use super::symmetric::HMACRsp as HMAC;
    pub use super::symmetric::HMACRsp as MAC;
    pub use super::symmetric::HashRsp as Hash;
    pub use super::testing::GetTestResultRsp as GetTestResult;
    pub use super::testing::IncrementalSelfTestRsp as IncrementalSelfTest;
    pub use super::vendor::Ntc2GetConfigRsp as Ntc2GetConfig;
    pub use super::vendor::VendorTcgTestRsp as VendorTcgTest;
}
