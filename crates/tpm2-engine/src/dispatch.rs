//! Command dispatch and maximum wire-buffer sizes.
//!
//! Buffer sizes are computed from the headers, handle areas, session areas, and
//! parameter areas of the implemented commands.

use tpm2::commands::{
    ActivateCredential, Certify, CertifyCreation, GetRandom, GetSessionAuditDigest, MakeCredential,
    PCREvent, PCRExtend, PCRRead, Quote, Shutdown, Startup, StirRandom,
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
    cmd_max_size::<GetSessionAuditDigest<'_>>(),
    cmd_max_size::<Quote<'_>>(),
    cmd_max_size::<MakeCredential<'_>>(),
    cmd_max_size::<PCREvent<'_>>(),
    cmd_max_size::<PCRRead>(),
    cmd_max_size::<PCRExtend<'_>>(),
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
    rsp_max_size::<GetSessionAuditDigest<'_>>(),
    rsp_max_size::<Quote<'_>>(),
    rsp_max_size::<MakeCredential<'_>>(),
    rsp_max_size::<PCREvent<'_>>(),
    rsp_max_size::<PCRRead>(),
    rsp_max_size::<PCRExtend<'_>>(),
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
        TpmCc::GetSessionAuditDigest => handler::get_session_audit_digest::get_session_audit_digest,
        TpmCc::Quote => handler::quote::quote,
        TpmCc::MakeCredential => handler::make_credential::make_credential,
        TpmCc::PCREvent => handler::pcr::pcr_event,
        TpmCc::PCRRead => handler::pcr::pcr_read,
        TpmCc::PCRExtend => handler::pcr::pcr_extend,
        _ => return None,
    })
}
