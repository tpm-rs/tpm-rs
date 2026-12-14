//! Command dispatch and maximum wire-buffer sizes.
//!
//! Buffer sizes are computed from the headers, handle and authorization areas,
//! plus the parameter areas of the implemented commands.

use tpm2::commands::{
    FlushContext, GetRandom, PolicyAuthValue, PolicyAuthorize, PolicyAuthorizeNV, PolicyCapability,
    PolicyCommandCode, PolicyCounterTimer, PolicyCpHash, PolicyDuplicationSelect, PolicyGetDigest,
    PolicyLocality, PolicyNV, PolicyNameHash, PolicyNvWritten, PolicyOR, PolicyPCR,
    PolicyParameters, PolicyPassword, PolicyRestart, PolicySecret, PolicySigned, PolicyTemplate,
    PolicyTicket, PolicyTransportSPDM, SetPrimaryPolicy, Shutdown, StartAuthSession, Startup,
    StirRandom,
};
use tpm2::errors::TpmRc;
use tpm2::{Command, CommandHeader, Handle, Locality, Marshal, Response, ResponseHeader, TpmCc};

use crate::{Engine, hack, handler, platform::Platform};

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
    CommandHeader::MAX_SIZE + C::NUM_HANDLES * Handle::MAX_SIZE + C::MAX_SIZE
}

/// Maximum byte length of any command supported by [`Engine`].
pub const MAX_COMMAND_SIZE: usize = hack::MAX_COMMAND_AUTH_SIZE
    + max(&[
        cmd_max_size::<Startup>(),
        cmd_max_size::<Shutdown>(),
        cmd_max_size::<GetRandom>(),
        cmd_max_size::<StirRandom<'_>>(),
        cmd_max_size::<StartAuthSession<'_>>(),
        cmd_max_size::<FlushContext>(),
        cmd_max_size::<SetPrimaryPolicy<'_>>(),
        cmd_max_size::<PolicyNV<'_>>(),
        cmd_max_size::<PolicySecret<'_>>(),
        cmd_max_size::<PolicySigned<'_>>(),
        cmd_max_size::<PolicyAuthorize<'_>>(),
        cmd_max_size::<PolicyAuthValue>(),
        cmd_max_size::<PolicyCommandCode>(),
        cmd_max_size::<PolicyOR<'_>>(),
        cmd_max_size::<PolicyPCR<'_>>(),
        cmd_max_size::<PolicyRestart>(),
        cmd_max_size::<PolicyGetDigest>(),
        cmd_max_size::<PolicyPassword>(),
        cmd_max_size::<PolicyCounterTimer<'_>>(),
        cmd_max_size::<PolicyCpHash<'_>>(),
        cmd_max_size::<PolicyLocality>(),
        cmd_max_size::<PolicyNameHash<'_>>(),
        cmd_max_size::<PolicyTicket<'_>>(),
        cmd_max_size::<PolicyDuplicationSelect<'_>>(),
        cmd_max_size::<PolicyNvWritten>(),
        cmd_max_size::<PolicyTemplate<'_>>(),
        cmd_max_size::<PolicyAuthorizeNV<'_>>(),
        cmd_max_size::<PolicyCapability<'_>>(),
        cmd_max_size::<PolicyParameters<'_>>(),
        cmd_max_size::<PolicyTransportSPDM<'_>>(),
    ]);

const fn rsp_max_size<C: Command>() -> usize {
    ResponseHeader::MAX_SIZE
        + <C::Response<'static> as Response>::Handle::MAX_SIZE
        + C::Response::MAX_SIZE
}

/// Maximum byte length of any response produced by [`Engine`].
pub const MAX_RESPONSE_SIZE: usize = hack::MAX_RESPONSE_AUTH_SIZE
    + max(&[
        rsp_max_size::<Startup>(),
        rsp_max_size::<Shutdown>(),
        rsp_max_size::<GetRandom>(),
        rsp_max_size::<StirRandom<'_>>(),
        rsp_max_size::<StartAuthSession<'_>>(),
        rsp_max_size::<PolicySecret<'_>>(),
        rsp_max_size::<PolicySigned<'_>>(),
        rsp_max_size::<PolicyGetDigest>(),
    ]);

/// Maximum response payload size following [`ResponseHeader`].
pub(crate) const MAX_RESPONSE_BODY: usize = MAX_RESPONSE_SIZE - ResponseHeader::MAX_SIZE;

type Handler<P> = fn(
    engine: &mut Engine<'_, P>,
    locality: Locality,
    cmd: &[u8],
    rsp: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc>;

/// Whether the TPM implements `code` (`TPM2_PolicyCommandCode` checks this).
pub(crate) fn is_implemented<P: Platform>(code: TpmCc) -> bool {
    handler::<P>(code).is_some()
}

/// Resolves a command code to its handler, or `None` if unimplemented.
pub(crate) fn handler<P: Platform>(code: TpmCc) -> Option<Handler<P>> {
    Some(match code {
        TpmCc::Startup => handler::startup::startup,
        TpmCc::Shutdown => handler::startup::shutdown,
        TpmCc::GetRandom => handler::random::get_random,
        TpmCc::StirRandom => handler::random::stir_random,

        // FIXME: These only do policy session support for a single active session.
        // Upstream may be implementing the rest of session support, including multiples.
        TpmCc::StartAuthSession => handler::session_stub::start_auth_session,
        TpmCc::FlushContext => handler::session_stub::flush_context,
        // ATTN/HACK: A fake that only sets the owner hierarchy's authPolicy,
        // so that policy sessions can authorize something.
        TpmCc::SetPrimaryPolicy => crate::hack::set_primary_policy,

        // Policy assertions.
        // ATTN: Needs upstream's NV support, so only a trial session can
        // assert it.
        TpmCc::PolicyNV => handler::policy::policy_nv,
        // ATTN: `authHandle` is always the owner hierarchy, and its tickets
        // need upstream's hierarchy proofs, so they can be forged.
        TpmCc::PolicySecret => handler::policy::policy_secret,
        // ATTN: Needs upstream's objects, so only a trial session can assert it.
        TpmCc::PolicySigned => handler::policy::policy_signed,
        // ATTN: Tickets need upstream's hierarchy proofs, so they can be forged.
        TpmCc::PolicyAuthorize => handler::policy::policy_authorize,
        TpmCc::PolicyAuthValue => handler::policy::policy_auth_value,
        TpmCc::PolicyCommandCode => handler::policy::policy_command_code,
        TpmCc::PolicyOR => handler::policy::policy_or,
        // ATTN: Needs upstream's PCRs: every PCR is all zeros, and never
        // changes.
        TpmCc::PolicyPCR => handler::policy::policy_pcr,
        TpmCc::PolicyRestart => handler::policy::policy_restart,
        TpmCc::PolicyGetDigest => handler::policy::policy_get_digest,
        TpmCc::PolicyPassword => handler::policy::policy_password,
        // ATTN: Needs a clock, which never advances.
        TpmCc::PolicyCounterTimer => handler::policy::policy_counter_timer,
        TpmCc::PolicyCpHash => handler::policy::policy_cp_hash,
        TpmCc::PolicyLocality => handler::policy::policy_locality,
        TpmCc::PolicyNameHash => handler::policy::policy_name_hash,
        // ATTN: Tickets need upstream's hierarchy proofs, so they can be forged.
        TpmCc::PolicyTicket => handler::policy::policy_ticket,
        TpmCc::PolicyDuplicationSelect => handler::policy::policy_duplication_select,
        // ATTN: The commands these bind a session to are upstream's, so the
        // check when the session authorizes always fails: NV indices for
        // TPM2_PolicyNvWritten, TPM2_Create* for TPM2_PolicyTemplate.
        TpmCc::PolicyNvWritten => handler::policy::policy_nv_written,
        TpmCc::PolicyTemplate => handler::policy::policy_template,
        // ATTN: Needs upstream's NV support, so only a trial session can
        // assert it.
        TpmCc::PolicyAuthorizeNV => handler::policy::policy_authorize_nv,
        // ATTN: Needs upstream's TPM2_GetCapability, so only sessions,
        // objects and hierarchy policies can be compared.
        TpmCc::PolicyCapability => handler::policy::policy_capability,
        TpmCc::PolicyParameters => handler::policy::policy_parameters,
        // ATTN: Needs an SPDM transport, so a session with this assertion
        // can't authorize anything.
        TpmCc::PolicyTransportSPDM => handler::policy::policy_transport_spdm,

        _ => return None,
    })
}
