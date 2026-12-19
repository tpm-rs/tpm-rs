//! Command dispatch and maximum wire-buffer sizes.
//!
//! Buffer sizes are computed from the headers, handle areas, session areas, and
//! parameter areas of the implemented commands.

use tpm2::commands::{
    ActivateCredential, Certify, CertifyCreation, Clear, Decapsulate, Encapsulate, GetRandom,
    GetSessionAuditDigest, HMAC, HierarchyChangeAuth, MakeCredential, NVDefineSpace, NVExtend,
    NVIncrement, NVRead, NVReadLock, NVReadPublic, NVSetBits, NVUndefineSpace, NVWrite,
    NVWriteLock, PCREvent, PCRExtend, PCRRead, PolicyAuthValue, PolicyAuthorize, PolicyCommandCode,
    PolicyGetDigest, PolicyNV, PolicyOR, PolicyPCR, PolicyPassword, PolicyRestart, PolicySecret,
    PolicySigned, Quote, ReadClock, SetPrimaryPolicy, Shutdown, SignDigest, StartAuthSession,
    Startup, StirRandom, Unseal, VerifyDigestSignature,
};
use tpm2::errors::TpmRc;
use tpm2::{
    Command, CommandHeader, Handle, Locality, Marshal, Response, ResponseHeader, TpmCc,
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
    cmd_max_size::<GetRandom>(),
    cmd_max_size::<StirRandom<'_>>(),
    cmd_max_size::<ActivateCredential<'_>>(),
    cmd_max_size::<Certify<'_>>(),
    cmd_max_size::<CertifyCreation<'_>>(),
    cmd_max_size::<Clear>(),
    cmd_max_size::<Decapsulate<'_>>(),
    cmd_max_size::<Encapsulate<'_>>(),
    cmd_max_size::<GetSessionAuditDigest<'_>>(),
    cmd_max_size::<HMAC<'_>>(),
    cmd_max_size::<HierarchyChangeAuth<'_>>(),
    cmd_max_size::<Quote<'_>>(),
    cmd_max_size::<MakeCredential<'_>>(),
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
    rsp_max_size::<GetRandom>(),
    rsp_max_size::<StirRandom<'_>>(),
    rsp_max_size::<ActivateCredential<'_>>(),
    rsp_max_size::<Certify<'_>>(),
    rsp_max_size::<CertifyCreation<'_>>(),
    rsp_max_size::<Clear>(),
    rsp_max_size::<Decapsulate<'_>>(),
    rsp_max_size::<Encapsulate<'_>>(),
    rsp_max_size::<GetSessionAuditDigest<'_>>(),
    rsp_max_size::<HMAC<'_>>(),
    rsp_max_size::<HierarchyChangeAuth<'_>>(),
    rsp_max_size::<Quote<'_>>(),
    rsp_max_size::<MakeCredential<'_>>(),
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
    rsp_max_size::<SetPrimaryPolicy<'_>>(),
    rsp_max_size::<SignDigest<'_>>(),
    rsp_max_size::<StartAuthSession<'_>>(),
    rsp_max_size::<Unseal<'_>>(),
    rsp_max_size::<VerifyDigestSignature<'_>>(),
]);

/// Maximum response payload size following [`ResponseHeader`].
pub(crate) const MAX_RESPONSE_BODY: usize = MAX_RESPONSE_SIZE - ResponseHeader::MAX_SIZE;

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
        TpmCc::GetRandom => handler::random::get_random,
        TpmCc::StirRandom => handler::random::stir_random,
        TpmCc::ActivateCredential => handler::activate_credential::activate_credential,
        TpmCc::Certify => handler::certify::certify,
        TpmCc::CertifyCreation => handler::certify_creation::certify_creation,
        TpmCc::Clear => handler::hierarchy::clear,
        TpmCc::Decapsulate => handler::crypto_ops::decapsulate,
        TpmCc::Encapsulate => handler::crypto_ops::encapsulate,
        TpmCc::GetSessionAuditDigest => handler::get_session_audit_digest::get_session_audit_digest,
        TpmCc::HMAC => handler::crypto_ops::hmac_cmd,
        TpmCc::HierarchyChangeAuth => handler::hierarchy::hierarchy_change_auth,
        TpmCc::Quote => handler::quote::quote,
        TpmCc::MakeCredential => handler::make_credential::make_credential,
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
        TpmCc::SetPrimaryPolicy => handler::hierarchy::set_primary_policy,
        TpmCc::SignDigest => handler::sign_digest::sign_digest,
        TpmCc::StartAuthSession => handler::start_auth_session::start_auth_session,
        TpmCc::Unseal => handler::crypto_ops::unseal,
        TpmCc::VerifyDigestSignature => handler::sign_digest::verify_digest_signature,
        _ => return None,
    })
}
