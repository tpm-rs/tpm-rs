//! Command dispatch and maximum wire-buffer sizes.
//!
//! Buffer sizes are computed from the headers, handle areas, session areas, and
//! parameter areas of the implemented commands.

use tpm2::commands::{
    ActivateCredential, Certify, CertifyCreation, Clear, ContextLoad, ContextSave, Create,
    CreatePrimary, Decapsulate, DictionaryAttackLockReset, DictionaryAttackParameters, Encapsulate,
    EvictControl, FlushContext, GetCapability, GetRandom, GetSessionAuditDigest, GetTestResult,
    HMAC, HierarchyChangeAuth, Import, Load, LoadExternal, MakeCredential, NVCertify,
    NVDefineSpace, NVExtend, NVIncrement, NVRead, NVReadLock, NVReadPublic, NVSetBits,
    NVUndefineSpace, NVWrite, NVWriteLock, PCREvent, PCRExtend, PCRRead, PolicyAuthValue,
    PolicyAuthorize, PolicyCommandCode, PolicyGetDigest, PolicyNV, PolicyOR, PolicyPCR,
    PolicyPassword, PolicyRestart, PolicySecret, PolicySigned, Quote, ReadClock, ReadPublic,
    SelfTest, SetPrimaryPolicy, Shutdown, SignDigest, StartAuthSession, Startup, StirRandom,
    TestParms, Unseal, VerifyDigestSignature,
};
use tpm2::errors::TpmRc;
use tpm2::{
    Command, CommandHeader, Handle, Locality, Marshal, Response, ResponseHeader, TpmCc, TpmaCc,
    TpmiStCommandTag, TpmsAuthCommand, TpmsAuthResponse,
};

use crate::session::MAX_SESSIONS;
use crate::{Engine, handler, platform::Platform};

/// `values.iter().max()`, but works in a `const fn`.
const fn max(values: &[usize]) -> usize {
    let mut best = 0;
    let mut i = 0;
    while i < values.len() {
        if values[i] > best {
            best = values[i];
        }
        i += 1;
    }
    best
}

const fn cmd_max_size<C: Command>() -> usize {
    CommandHeader::MAX_SIZE
        + C::NUM_HANDLES * Handle::MAX_SIZE
        + u32::MAX_SIZE
        + MAX_SESSIONS * TpmsAuthCommand::MAX_SIZE
        + C::MAX_SIZE
}

/// Maximum byte length of any command supported by [`Engine`].
pub const MAX_COMMAND_SIZE: usize = max(&[
    cmd_max_size::<Startup>(),
    cmd_max_size::<Shutdown>(),
    cmd_max_size::<SelfTest>(),
    cmd_max_size::<GetTestResult>(),
    cmd_max_size::<GetCapability>(),
    cmd_max_size::<TestParms>(),
    cmd_max_size::<GetRandom>(),
    cmd_max_size::<StirRandom<'_>>(),
    cmd_max_size::<ActivateCredential<'_>>(),
    cmd_max_size::<Certify<'_>>(),
    cmd_max_size::<CertifyCreation<'_>>(),
    cmd_max_size::<Clear>(),
    cmd_max_size::<ContextLoad<'_>>(),
    cmd_max_size::<ContextSave>(),
    cmd_max_size::<Create<'_>>(),
    cmd_max_size::<CreatePrimary<'_>>(),
    cmd_max_size::<Decapsulate<'_>>(),
    cmd_max_size::<DictionaryAttackLockReset>(),
    cmd_max_size::<DictionaryAttackParameters>(),
    cmd_max_size::<Encapsulate<'_>>(),
    cmd_max_size::<EvictControl<'_>>(),
    cmd_max_size::<FlushContext>(),
    cmd_max_size::<GetSessionAuditDigest<'_>>(),
    cmd_max_size::<HMAC<'_>>(),
    cmd_max_size::<HierarchyChangeAuth<'_>>(),
    cmd_max_size::<Import<'_>>(),
    cmd_max_size::<Load<'_>>(),
    cmd_max_size::<LoadExternal<'_>>(),
    cmd_max_size::<Quote<'_>>(),
    cmd_max_size::<MakeCredential<'_>>(),
    cmd_max_size::<NVCertify<'_>>(),
    cmd_max_size::<NVUndefineSpace<'_>>(),
    cmd_max_size::<NVDefineSpace<'_>>(),
    cmd_max_size::<NVIncrement<'_>>(),
    cmd_max_size::<NVSetBits<'_>>(),
    cmd_max_size::<NVExtend<'_>>(),
    cmd_max_size::<NVWrite<'_>>(),
    cmd_max_size::<NVWriteLock<'_>>(),
    cmd_max_size::<NVRead<'_>>(),
    cmd_max_size::<NVReadLock<'_>>(),
    cmd_max_size::<NVReadPublic<'_>>(),
    cmd_max_size::<PCREvent<'_>>(),
    cmd_max_size::<PCRRead>(),
    cmd_max_size::<PCRExtend<'_>>(),
    cmd_max_size::<PolicyAuthValue>(),
    cmd_max_size::<PolicyAuthorize<'_>>(),
    cmd_max_size::<PolicyCommandCode>(),
    cmd_max_size::<PolicyGetDigest>(),
    cmd_max_size::<PolicyNV<'_>>(),
    cmd_max_size::<PolicyOR<'_>>(),
    cmd_max_size::<PolicyPCR<'_>>(),
    cmd_max_size::<PolicyPassword>(),
    cmd_max_size::<PolicyRestart>(),
    cmd_max_size::<PolicySecret<'_>>(),
    cmd_max_size::<PolicySigned<'_>>(),
    cmd_max_size::<ReadClock>(),
    cmd_max_size::<ReadPublic<'_>>(),
    cmd_max_size::<SetPrimaryPolicy<'_>>(),
    cmd_max_size::<SignDigest<'_>>(),
    cmd_max_size::<StartAuthSession<'_>>(),
    cmd_max_size::<Unseal<'_>>(),
    cmd_max_size::<VerifyDigestSignature<'_>>(),
]);

const fn rsp_max_size<C: Command>() -> usize {
    ResponseHeader::MAX_SIZE
        + <C::Response<'static> as Response>::Handle::MAX_SIZE
        + u32::MAX_SIZE
        + MAX_SESSIONS * TpmsAuthResponse::MAX_SIZE
        + C::Response::MAX_SIZE
}

/// Maximum byte length of any response produced by [`Engine`].
pub const MAX_RESPONSE_SIZE: usize = max(&[
    rsp_max_size::<Startup>(),
    rsp_max_size::<Shutdown>(),
    rsp_max_size::<SelfTest>(),
    rsp_max_size::<GetTestResult>(),
    rsp_max_size::<GetCapability>(),
    rsp_max_size::<TestParms>(),
    rsp_max_size::<GetRandom>(),
    rsp_max_size::<StirRandom<'_>>(),
    rsp_max_size::<ActivateCredential<'_>>(),
    rsp_max_size::<Certify<'_>>(),
    rsp_max_size::<CertifyCreation<'_>>(),
    rsp_max_size::<Clear>(),
    rsp_max_size::<ContextLoad<'_>>(),
    rsp_max_size::<ContextSave>(),
    rsp_max_size::<Create<'_>>(),
    rsp_max_size::<CreatePrimary<'_>>(),
    rsp_max_size::<Decapsulate<'_>>(),
    rsp_max_size::<DictionaryAttackLockReset>(),
    rsp_max_size::<DictionaryAttackParameters>(),
    rsp_max_size::<Encapsulate<'_>>(),
    rsp_max_size::<EvictControl<'_>>(),
    rsp_max_size::<FlushContext>(),
    rsp_max_size::<GetSessionAuditDigest<'_>>(),
    rsp_max_size::<HMAC<'_>>(),
    rsp_max_size::<HierarchyChangeAuth<'_>>(),
    rsp_max_size::<Import<'_>>(),
    rsp_max_size::<Load<'_>>(),
    rsp_max_size::<LoadExternal<'_>>(),
    rsp_max_size::<Quote<'_>>(),
    rsp_max_size::<MakeCredential<'_>>(),
    rsp_max_size::<NVCertify<'_>>(),
    rsp_max_size::<NVUndefineSpace<'_>>(),
    rsp_max_size::<NVDefineSpace<'_>>(),
    rsp_max_size::<NVIncrement<'_>>(),
    rsp_max_size::<NVSetBits<'_>>(),
    rsp_max_size::<NVExtend<'_>>(),
    rsp_max_size::<NVWrite<'_>>(),
    rsp_max_size::<NVWriteLock<'_>>(),
    rsp_max_size::<NVRead<'_>>(),
    rsp_max_size::<NVReadLock<'_>>(),
    rsp_max_size::<NVReadPublic<'_>>(),
    rsp_max_size::<PCREvent<'_>>(),
    rsp_max_size::<PCRRead>(),
    rsp_max_size::<PCRExtend<'_>>(),
    rsp_max_size::<PolicyAuthValue>(),
    rsp_max_size::<PolicyAuthorize<'_>>(),
    rsp_max_size::<PolicyCommandCode>(),
    rsp_max_size::<PolicyGetDigest>(),
    rsp_max_size::<PolicyNV<'_>>(),
    rsp_max_size::<PolicyOR<'_>>(),
    rsp_max_size::<PolicyPCR<'_>>(),
    rsp_max_size::<PolicyPassword>(),
    rsp_max_size::<PolicyRestart>(),
    rsp_max_size::<PolicySecret<'_>>(),
    rsp_max_size::<PolicySigned<'_>>(),
    rsp_max_size::<ReadClock>(),
    rsp_max_size::<ReadPublic<'_>>(),
    rsp_max_size::<SetPrimaryPolicy<'_>>(),
    rsp_max_size::<SignDigest<'_>>(),
    rsp_max_size::<StartAuthSession<'_>>(),
    rsp_max_size::<Unseal<'_>>(),
    rsp_max_size::<VerifyDigestSignature<'_>>(),
]);

/// Maximum response payload size following [`ResponseHeader`].
pub(crate) const MAX_RESPONSE_BODY: usize = MAX_RESPONSE_SIZE - ResponseHeader::MAX_SIZE;

const fn cca<C: Command>(nv: bool, extensive: bool, r_handle: bool) -> (TpmCc, TpmaCc) {
    let mut bits = TpmaCc::command_index(C::CMD_CODE.code() as u16).0
        | TpmaCc::c_handles(C::NUM_HANDLES as u8).0;
    if nv {
        bits |= TpmaCc::NV.bits();
    }
    if extensive {
        bits |= TpmaCc::EXTENSIVE.bits();
    }
    if r_handle {
        bits |= TpmaCc::R_HANDLE.bits();
    }
    (C::CMD_CODE, TpmaCc(bits))
}

const fn sort_commands<const N: usize>(mut cmds: [(TpmCc, TpmaCc); N]) -> [(TpmCc, TpmaCc); N] {
    let mut i = 1;
    while i < N {
        let mut j = i;
        while j > 0 && cmds[j - 1].0.code() > cmds[j].0.code() {
            cmds.swap(j - 1, j);
            j -= 1;
        }
        i += 1;
    }
    cmds
}

/// Implemented library commands and their [`TpmaCc`] attributes, sorted in
/// ascending `TPM_CC` order for `TPM2_GetCapability(TPM_CAP_COMMANDS)`.
pub(crate) const IMPLEMENTED_COMMANDS: &[(TpmCc, TpmaCc)] = &sort_commands([
    cca::<Startup>(true, false, false),
    cca::<Shutdown>(true, false, false),
    cca::<SelfTest>(true, false, false),
    cca::<GetTestResult>(false, false, false),
    cca::<GetCapability>(false, false, false),
    cca::<TestParms>(false, false, false),
    cca::<GetRandom>(false, false, false),
    cca::<StirRandom<'_>>(true, false, false),
    cca::<ActivateCredential<'_>>(false, false, false),
    cca::<Certify<'_>>(false, false, false),
    cca::<CertifyCreation<'_>>(false, false, false),
    cca::<Clear>(true, true, false),
    cca::<ContextLoad<'_>>(false, false, true),
    cca::<ContextSave>(false, false, false),
    cca::<Create<'_>>(false, false, false),
    cca::<CreatePrimary<'_>>(false, false, true),
    cca::<Decapsulate<'_>>(false, false, false),
    cca::<DictionaryAttackLockReset>(true, false, false),
    cca::<DictionaryAttackParameters>(true, false, false),
    cca::<Encapsulate<'_>>(false, false, false),
    cca::<EvictControl<'_>>(true, false, false),
    cca::<FlushContext>(false, false, false),
    cca::<GetSessionAuditDigest<'_>>(false, false, false),
    cca::<HMAC<'_>>(false, false, false),
    cca::<HierarchyChangeAuth<'_>>(true, false, false),
    cca::<Import<'_>>(false, false, false),
    cca::<Load<'_>>(false, false, true),
    cca::<LoadExternal<'_>>(false, false, true),
    cca::<Quote<'_>>(false, false, false),
    cca::<MakeCredential<'_>>(false, false, false),
    cca::<NVCertify<'_>>(false, false, false),
    cca::<NVUndefineSpace<'_>>(true, false, false),
    cca::<NVDefineSpace<'_>>(true, false, false),
    cca::<NVIncrement<'_>>(true, false, false),
    cca::<NVSetBits<'_>>(true, false, false),
    cca::<NVExtend<'_>>(true, false, false),
    cca::<NVWrite<'_>>(true, false, false),
    cca::<NVWriteLock<'_>>(true, false, false),
    cca::<NVRead<'_>>(false, false, false),
    cca::<NVReadLock<'_>>(true, false, false),
    cca::<NVReadPublic<'_>>(false, false, false),
    cca::<PCREvent<'_>>(true, false, false),
    cca::<PCRRead>(false, false, false),
    cca::<PCRExtend<'_>>(true, false, false),
    cca::<PolicyAuthValue>(false, false, false),
    cca::<PolicyAuthorize<'_>>(false, false, false),
    cca::<PolicyCommandCode>(false, false, false),
    cca::<PolicyGetDigest>(false, false, false),
    cca::<PolicyNV<'_>>(false, false, false),
    cca::<PolicyOR<'_>>(false, false, false),
    cca::<PolicyPCR<'_>>(false, false, false),
    cca::<PolicyPassword>(false, false, false),
    cca::<PolicyRestart>(false, false, false),
    cca::<PolicySecret<'_>>(false, false, false),
    cca::<PolicySigned<'_>>(false, false, false),
    cca::<ReadClock>(false, false, false),
    cca::<ReadPublic<'_>>(false, false, false),
    cca::<SetPrimaryPolicy<'_>>(true, false, false),
    cca::<SignDigest<'_>>(false, false, false),
    cca::<StartAuthSession<'_>>(false, false, true),
    cca::<Unseal<'_>>(false, false, false),
    cca::<VerifyDigestSignature<'_>>(false, false, false),
]);

const _: () = {
    let mut i = 1;
    while i < IMPLEMENTED_COMMANDS.len() {
        assert!(
            IMPLEMENTED_COMMANDS[i - 1].0.code() < IMPLEMENTED_COMMANDS[i].0.code(),
            "duplicate or unsorted command code in IMPLEMENTED_COMMANDS"
        );
        i += 1;
    }
};

type Handler<P> = fn(
    engine: &mut Engine<'_, P>,
    locality: Locality,
    tag: TpmiStCommandTag,
    cmd: &[u8],
    rsp: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc>;

/// Resolves a command code to its handler, or `None` if unimplemented.
pub(crate) fn handler<P: Platform>(code: TpmCc) -> Option<Handler<P>> {
    Some(match code {
        TpmCc::Startup => handler::startup::startup,
        TpmCc::Shutdown => handler::startup::shutdown,
        TpmCc::SelfTest => handler::self_test::self_test,
        TpmCc::GetTestResult => handler::get_test_result::get_test_result,
        TpmCc::GetCapability => handler::get_capability::get_capability,
        TpmCc::TestParms => handler::test_parms::test_parms,
        TpmCc::GetRandom => handler::random::get_random,
        TpmCc::StirRandom => handler::random::stir_random,
        TpmCc::ActivateCredential => handler::activate_credential::activate_credential,
        TpmCc::Certify => handler::certify::certify,
        TpmCc::CertifyCreation => handler::certify_creation::certify_creation,
        TpmCc::Clear => handler::hierarchy::clear,
        TpmCc::ContextLoad => handler::context_load::context_load,
        TpmCc::ContextSave => handler::context_save::context_save,
        TpmCc::Create => handler::create::create,
        TpmCc::CreatePrimary => handler::create_primary::create_primary,
        TpmCc::Decapsulate => handler::crypto_ops::decapsulate,
        TpmCc::DictionaryAttackLockReset => handler::da::dictionary_attack_lock_reset,
        TpmCc::DictionaryAttackParameters => handler::da::dictionary_attack_parameters,
        TpmCc::Encapsulate => handler::crypto_ops::encapsulate,
        TpmCc::EvictControl => handler::evict_control::evict_control,
        TpmCc::FlushContext => handler::flush_context::flush_context,
        TpmCc::GetSessionAuditDigest => handler::get_session_audit_digest::get_session_audit_digest,
        TpmCc::HMAC => handler::crypto_ops::hmac_cmd,
        TpmCc::HierarchyChangeAuth => handler::hierarchy::hierarchy_change_auth,
        TpmCc::Import => handler::import::import,
        TpmCc::Load => handler::load::load,
        TpmCc::LoadExternal => handler::load_external::load_external,
        TpmCc::Quote => handler::quote::quote,
        TpmCc::MakeCredential => handler::make_credential::make_credential,
        TpmCc::NVCertify => handler::nv_certify::nv_certify,
        TpmCc::NVUndefineSpace => handler::nv::nv_undefine_space,
        TpmCc::NVDefineSpace => handler::nv::nv_define_space,
        TpmCc::NVIncrement => handler::nv::nv_increment,
        TpmCc::NVSetBits => handler::nv::nv_set_bits,
        TpmCc::NVExtend => handler::nv::nv_extend,
        TpmCc::NVWrite => handler::nv::nv_write,
        TpmCc::NVWriteLock => handler::nv::nv_write_lock,
        TpmCc::NVRead => handler::nv::nv_read,
        TpmCc::NVReadLock => handler::nv::nv_read_lock,
        TpmCc::NVReadPublic => handler::nv::nv_read_public,
        TpmCc::PCREvent => handler::pcr::pcr_event,
        TpmCc::PCRRead => handler::pcr::pcr_read,
        TpmCc::PCRExtend => handler::pcr::pcr_extend,
        TpmCc::PolicyAuthValue => handler::policy_auth_value::policy_auth_value,
        TpmCc::PolicyAuthorize => handler::policy_authorize::policy_authorize,
        TpmCc::PolicyCommandCode => handler::policy_command_code::policy_command_code,
        TpmCc::PolicyGetDigest => handler::policy_get_digest::policy_get_digest,
        TpmCc::PolicyNV => handler::policy_nv::policy_nv,
        TpmCc::PolicyOR => handler::policy_or::policy_or,
        TpmCc::PolicyPCR => handler::policy_pcr::policy_pcr,
        TpmCc::PolicyPassword => handler::policy_password::policy_password,
        TpmCc::PolicyRestart => handler::policy_restart::policy_restart,
        TpmCc::PolicySecret => handler::policy_secret::policy_secret,
        TpmCc::PolicySigned => handler::policy_signed::policy_signed,
        TpmCc::ReadClock => handler::clock::read_clock,
        TpmCc::ReadPublic => handler::read_public::read_public,
        TpmCc::SetPrimaryPolicy => handler::hierarchy::set_primary_policy,
        TpmCc::SignDigest => handler::sign_digest::sign_digest,
        TpmCc::StartAuthSession => handler::start_auth_session::start_auth_session,
        TpmCc::Unseal => handler::crypto_ops::unseal,
        TpmCc::VerifyDigestSignature => handler::sign_digest::verify_digest_signature,
        _ => return None,
    })
}
