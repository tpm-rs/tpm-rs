//! Handlers for the `TPM2_Policy*` commands (TPM 2.0 Part 3, Section 23,
//! and `TPM2_PolicyRestart` from Section 11).
//!
//! Each one unmarshals the command, looks up its `policySession` through the
//! common session code, and hands over to [`crate::policy`]. None of them
//! roll `nonceTPM`: `policySession` is a handle, not an authorization.

use tpm2::commands::{
    PolicyAuthValue, PolicyAuthorize, PolicyAuthorizeNV, PolicyCapability, PolicyCommandCode,
    PolicyCounterTimer, PolicyCpHash, PolicyDuplicationSelect, PolicyGetDigest, PolicyLocality,
    PolicyNV, PolicyNameHash, PolicyNvWritten, PolicyOR, PolicyPCR, PolicyParameters,
    PolicyPassword, PolicyRestart, PolicySecret, PolicySigned, PolicyTemplate, PolicyTicket,
    PolicyTransportSPDM, responses,
};
use tpm2::crypto::Crypto;
use tpm2::errors::TpmRc;
use tpm2::{
    EntityHandle, Handle, Locality, Name, Ticket, Tpm2bDigest, Tpm2bNonce, Tpm2bTimeout, TpmSt,
    TpmiAlgHash, TpmtTkAuth,
};

use crate::Engine;
use crate::dispatch::{self, MAX_RESPONSE_BODY};
use crate::hack;
use crate::handler::{marshal_response, unmarshal_command};
use crate::platform::Platform;
use crate::policy::{EXPIRATION_BIT, crypto_rc};
use crate::session_shim::policy_session;
use crate::state::State;

/// Handles `TPM2_PolicyNV`. `authHandle` (which authorizes reading
/// `nvIndex`) is authorized by the authorization area, like any other
/// command's.
///
/// ATTN: `authHandle` and `nvIndex` are hard-coded ([`hack::AUTH_HANDLE`],
/// [`hack::NV_INDEX`]), whatever the command says.
pub(crate) fn policy_nv<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyNV<'_> = unmarshal_command(
        &[hack::AUTH_HANDLE, hack::NV_INDEX, hack::POLICY_SESSION],
        params,
    )?;
    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;
    policy_session(engine.state, 2)?.policy.policy_nv(
        cmd.operand_b,
        cmd.offset,
        cmd.operation,
        cmd.nv_index.name(),
        // ATTN: Needs upstream's NV support.
        || hack::nv_policy_read_checks(auth_handle, nv_index),
        |offset, out| hack::nv_read(nv_index, offset, out),
    )?;
    Ok(0)
}

/// The `timeout` and `policyTicket` of `TPM2_PolicySecret` and
/// `TPM2_PolicySigned`.
struct AuthTicket {
    timeout: [u8; 8],
    timeout_len: usize,
    hierarchy: Handle,
    digest: [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    digest_len: usize,
}

impl AuthTicket {
    /// No ticket (`TPM_RH_NULL` and an empty digest), and no timeout.
    const NULL: Self = Self {
        timeout: [0; 8],
        timeout_len: 0,
        hierarchy: Handle::RH_NULL,
        digest: [0; TpmiAlgHash::MAX_DIGEST_BYTES],
        digest_len: 0,
    };

    /// A ticket for an authorization with a negative `expiration`, so that
    /// `TPM2_PolicyTicket` can repeat it until `auth_timeout`. If it isn't
    /// bound to the session by `nonceTPM`, it also expires on TPM Reset.
    #[allow(clippy::too_many_arguments)]
    fn new<P: Platform>(
        state: &State<P>,
        tag: TpmSt,
        hierarchy: Handle,
        auth_timeout: u64,
        nonce_tpm: Tpm2bNonce<'_>,
        cp_hash_a: Tpm2bDigest<'_>,
        policy_ref: Tpm2bNonce<'_>,
        auth_name: Name<'_>,
    ) -> Result<Self, TpmRc> {
        let expires_on_reset = nonce_tpm.as_slice().is_empty();
        let timeout = auth_timeout & !EXPIRATION_BIT;
        let mut ticket = Self::NULL;
        // ATTN: Tickets need upstream's hierarchy proofs.
        ticket.digest_len = hack::ticket_compute_auth::<P::Crypto>(
            state.nv.persistent.total_reset_count,
            tag,
            hierarchy,
            timeout,
            expires_on_reset,
            cp_hash_a.as_slice(),
            policy_ref.as_slice(),
            auth_name,
            &mut ticket.digest,
        )
        .map_err(crypto_rc)?;
        ticket.hierarchy = hierarchy;
        let timeout = if expires_on_reset {
            timeout | EXPIRATION_BIT
        } else {
            timeout
        };
        ticket.timeout = timeout.to_be_bytes();
        ticket.timeout_len = ticket.timeout.len();
        Ok(ticket)
    }

    fn timeout(&self) -> Result<Tpm2bTimeout<'_>, TpmRc> {
        Tpm2bTimeout::new(&self.timeout[..self.timeout_len]).ok_or(TpmRc::FAILURE)
    }

    fn digest(&self) -> Result<Tpm2bDigest<'_>, TpmRc> {
        Tpm2bDigest::new(&self.digest[..self.digest_len]).ok_or(TpmRc::FAILURE)
    }
}

/// Handles `TPM2_PolicySecret`. `authHandle` is authorized by the
/// authorization area, like any other command's: that is the assertion.
///
/// ATTN: `authHandle` is hard-coded ([`hack::AUTH_HANDLE`]), whatever the
/// command says, so this can only assert knowledge of the owner hierarchy's
/// authValue (empty, see [`hack::entity_auth_value`]) or authPolicy.
pub(crate) fn policy_secret<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicySecret<'_> =
        unmarshal_command(&[hack::AUTH_HANDLE, hack::POLICY_SESSION], params)?;
    let auth_name = cmd.auth_handle.name();
    let session = policy_session(engine.state, 1)?;
    let auth_timeout = session.policy.check_auth_parameters(
        session.nonce_tpm.as_slice(),
        cmd.nonce_tpm,
        cmd.expiration,
        cmd.cp_hash_a,
        hack::time(),
        hack::time_epoch(),
    )?;
    session.policy.policy_secret_or_signed(
        false,
        auth_name,
        cmd.policy_ref,
        cmd.cp_hash_a,
        auth_timeout,
    )?;
    // ATTN: No ticket for a PIN Pass index either, once upstream has NV.
    let ticket = if cmd.expiration < 0 && !session.policy.is_trial() {
        AuthTicket::new(
            engine.state,
            TpmSt::AUTH_SECRET,
            hack::entity_hierarchy(cmd.auth_handle),
            auth_timeout,
            cmd.nonce_tpm,
            cmd.cp_hash_a,
            cmd.policy_ref,
            auth_name,
        )?
    } else {
        AuthTicket::NULL
    };
    Ok(marshal_response(
        &responses::PolicySecret {
            timeout: ticket.timeout()?,
            policy_ticket: TpmtTkAuth::Secret(ticket.hierarchy, ticket.digest()?),
        },
        rsp_body,
    ))
}

/// Handles `TPM2_PolicySigned`.
pub(crate) fn policy_signed<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicySigned<'_> =
        unmarshal_command(&[hack::AUTH_OBJECT, hack::POLICY_SESSION], params)?;
    let auth_name = cmd.auth_object.name();
    let session = policy_session(engine.state, 1)?;
    let auth_timeout = session.policy.check_auth_parameters(
        session.nonce_tpm.as_slice(),
        cmd.nonce_tpm,
        cmd.expiration,
        cmd.cp_hash_a,
        hack::time(),
        hack::time_epoch(),
    )?;
    if !session.policy.is_trial() {
        // The signature is over aHash := H(nonceTPM || expiration ||
        // cpHashA || policyRef), using the signature scheme's hash.
        let expiration = cmd.expiration.to_be_bytes();
        // ATTN: Needs upstream's object support.
        hack::validate_policy_signed(
            cmd.auth_object.handle,
            &[
                cmd.nonce_tpm.as_slice(),
                &expiration,
                cmd.cp_hash_a.as_slice(),
                cmd.policy_ref.as_slice(),
            ],
            &cmd.auth,
        )?;
    }
    session.policy.policy_secret_or_signed(
        true,
        auth_name,
        cmd.policy_ref,
        cmd.cp_hash_a,
        auth_timeout,
    )?;
    let ticket = if cmd.expiration < 0 && !session.policy.is_trial() {
        AuthTicket::new(
            engine.state,
            TpmSt::AUTH_SIGNED,
            // ATTN: The object's hierarchy, once upstream has objects.
            hack::entity_hierarchy(EntityHandle::Handle(cmd.auth_object.handle)),
            auth_timeout,
            cmd.nonce_tpm,
            cmd.cp_hash_a,
            cmd.policy_ref,
            auth_name,
        )?
    } else {
        AuthTicket::NULL
    };
    Ok(marshal_response(
        &responses::PolicySigned {
            timeout: ticket.timeout()?,
            policy_ticket: TpmtTkAuth::Signed(ticket.hierarchy, ticket.digest()?),
        },
        rsp_body,
    ))
}

/// Handles `TPM2_PolicyAuthorize`.
pub(crate) fn policy_authorize<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyAuthorize<'_> = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    let check_ticket = cmd.check_ticket;
    policy_session(engine.state, 0)?.policy.policy_authorize(
        cmd.approved_policy,
        cmd.policy_ref,
        cmd.key_sign,
        |a_hash| {
            // checkTicket must be the TPM's own ticket for aHash, signed
            // by keySign (from `TPM2_VerifySignature`).
            let mut expected = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
            // ATTN: Tickets need upstream's hierarchy proofs.
            let len = hack::ticket_compute_verified::<P::Crypto>(
                check_ticket.hierarchy(),
                a_hash,
                cmd.key_sign,
                &mut expected,
            )
            .map_err(crypto_rc)?;
            let given = check_ticket.digest().as_slice();
            Ok(given.len() == len && P::Crypto::ct_eq(given, &expected[..len]))
        },
    )?;
    Ok(0)
}

/// Handles `TPM2_PolicyAuthValue`.
pub(crate) fn policy_auth_value<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let _: PolicyAuthValue = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    policy_session(engine.state, 0)?
        .policy
        .policy_auth_value()?;
    Ok(0)
}

/// Handles `TPM2_PolicyCommandCode`.
pub(crate) fn policy_command_code<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyCommandCode = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    let implemented = dispatch::is_implemented::<P>(cmd.code);
    policy_session(engine.state, 0)?
        .policy
        .policy_command_code(cmd.code, implemented)?;
    Ok(0)
}

/// Handles `TPM2_PolicyOR`.
pub(crate) fn policy_or<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyOR<'_> = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    policy_session(engine.state, 0)?
        .policy
        .policy_or(cmd.p_hash_list.as_slice())?;
    Ok(0)
}

/// Handles `TPM2_PolicyPCR`.
pub(crate) fn policy_pcr<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyPCR<'_> = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    let session = policy_session(engine.state, 0)?;
    // ATTN: Needs upstream's PCR support.
    let current =
        hack::pcr_digest::<P::Crypto>(session.policy.alg(), &cmd.pcrs).map_err(crypto_rc)?;
    session
        .policy
        .policy_pcr(cmd.pcr_digest, &cmd.pcrs, &current, hack::pcr_counter())?;
    Ok(0)
}

/// Handles `TPM2_PolicyRestart`.
pub(crate) fn policy_restart<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let _: PolicyRestart = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    policy_session(engine.state, 0)?.policy.policy_restart();
    Ok(0)
}

/// Handles `TPM2_PolicyGetDigest`.
pub(crate) fn policy_get_digest<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let _: PolicyGetDigest = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    let session = policy_session(engine.state, 0)?;
    let policy_digest = session.policy.policy_get_digest();
    Ok(marshal_response(
        &responses::PolicyGetDigest { policy_digest },
        rsp_body,
    ))
}

/// Handles `TPM2_PolicyPassword`.
pub(crate) fn policy_password<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let _: PolicyPassword = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    policy_session(engine.state, 0)?.policy.policy_password()?;
    Ok(0)
}

/// Handles `TPM2_PolicyCounterTimer`.
pub(crate) fn policy_counter_timer<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyCounterTimer<'_> = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    // ATTN: Needs a clock (Time and Clock never advance) and upstream's NV
    // support (NV is always available).
    let time_info = hack::time_info(engine.state);
    policy_session(engine.state, 0)?
        .policy
        .policy_counter_timer(
            cmd.operand_b,
            cmd.offset,
            cmd.operation,
            &time_info,
            hack::nv_is_available,
        )?;
    Ok(0)
}

/// Handles `TPM2_PolicyCpHash`.
pub(crate) fn policy_cp_hash<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyCpHash<'_> = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    policy_session(engine.state, 0)?
        .policy
        .policy_cp_hash(cmd.cp_hash_a)?;
    Ok(0)
}

/// Handles `TPM2_PolicyLocality`.
pub(crate) fn policy_locality<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyLocality = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    policy_session(engine.state, 0)?
        .policy
        .policy_locality(cmd.locality)?;
    Ok(0)
}

/// Handles `TPM2_PolicyNameHash`.
pub(crate) fn policy_name_hash<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyNameHash<'_> = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    policy_session(engine.state, 0)?
        .policy
        .policy_name_hash(cmd.name_hash)?;
    Ok(0)
}

/// Handles `TPM2_PolicyTicket`, which repeats the `TPM2_PolicySecret` or
/// `TPM2_PolicySigned` that produced `ticket`.
pub(crate) fn policy_ticket<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyTicket<'_> = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    let total_reset_count = engine.state.nv.persistent.total_reset_count;
    let ticket = cmd.ticket;
    policy_session(engine.state, 0)?.policy.policy_ticket(
        cmd.timeout,
        cmd.cp_hash_a,
        cmd.policy_ref,
        cmd.auth_name,
        matches!(ticket, TpmtTkAuth::Signed(..)),
        hack::time(),
        hack::time_epoch(),
        |timeout, expires_on_reset| {
            let mut expected = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
            // ATTN: Tickets need upstream's hierarchy proofs (and the
            // checks of `HierarchyGetProof()` on `ticket.hierarchy`).
            let len = hack::ticket_compute_auth::<P::Crypto>(
                total_reset_count,
                ticket.tag(),
                ticket.hierarchy(),
                timeout,
                expires_on_reset,
                cmd.cp_hash_a.as_slice(),
                cmd.policy_ref.as_slice(),
                cmd.auth_name,
                &mut expected,
            )
            .map_err(crypto_rc)?;
            let given = ticket.digest();
            let given = given.as_slice();
            Ok(given.len() == len && P::Crypto::ct_eq(given, &expected[..len]))
        },
    )?;
    Ok(0)
}

/// Handles `TPM2_PolicyDuplicationSelect`.
pub(crate) fn policy_duplication_select<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyDuplicationSelect<'_> = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    policy_session(engine.state, 0)?
        .policy
        .policy_duplication_select(cmd.object_name, cmd.new_parent_name, cmd.include_object)?;
    Ok(0)
}

/// Handles `TPM2_PolicyNvWritten`.
pub(crate) fn policy_nv_written<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyNvWritten = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    policy_session(engine.state, 0)?
        .policy
        .policy_nv_written(cmd.written_set)?;
    Ok(0)
}

/// Handles `TPM2_PolicyTemplate`.
pub(crate) fn policy_template<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyTemplate<'_> = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    policy_session(engine.state, 0)?
        .policy
        .policy_template(cmd.template_hash)?;
    Ok(0)
}

/// Handles `TPM2_PolicyAuthorizeNV`. `authHandle` (which authorizes reading
/// `nvIndex`) is authorized by the authorization area, like any other
/// command's.
///
/// ATTN: `authHandle` and `nvIndex` are hard-coded ([`hack::AUTH_HANDLE`],
/// [`hack::NV_INDEX`]), whatever the command says.
pub(crate) fn policy_authorize_nv<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyAuthorizeNV<'_> = unmarshal_command(
        &[hack::AUTH_HANDLE, hack::NV_INDEX, hack::POLICY_SESSION],
        params,
    )?;
    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;
    policy_session(engine.state, 2)?
        .policy
        .policy_authorize_nv(cmd.nv_index.name(), |out| {
            // ATTN: Needs upstream's NV support.
            let data_size = hack::nv_policy_read_checks(auth_handle, nv_index)?;
            let len = usize::from(data_size).min(out.len());
            hack::nv_read(nv_index, 0, &mut out[..len])?;
            Ok(len)
        })?;
    Ok(0)
}

/// Handles `TPM2_PolicyCapability`.
pub(crate) fn policy_capability<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyCapability<'_> = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    // A trial session doesn't look the property up (nor fail to).
    let trial = policy_session(engine.state, 0)?.policy.is_trial();
    let mut buf = [0u8; hack::MAX_CAPABILITY_PROPERTY];
    let value = if trial {
        None
    } else {
        // ATTN: Needs upstream's TPM2_GetCapability, which knows every
        // capability.
        hack::get_one_capability(engine.state, cmd.capability, cmd.property, &mut buf)?
            .map(|len| &buf[..len])
    };
    policy_session(engine.state, 0)?.policy.policy_capability(
        cmd.operand_b,
        cmd.offset,
        cmd.operation,
        cmd.capability,
        cmd.property,
        value,
    )?;
    Ok(0)
}

/// Handles `TPM2_PolicyParameters`.
pub(crate) fn policy_parameters<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyParameters<'_> = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    policy_session(engine.state, 0)?
        .policy
        .policy_parameters(cmd.p_hash)?;
    Ok(0)
}

/// Handles `TPM2_PolicyTransportSPDM`.
///
/// ATTN: Without an SPDM transport, no command comes over a secure channel,
/// so a session with this assertion can't authorize anything
/// (`TPM_RC_CHANNEL`).
pub(crate) fn policy_transport_spdm<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: PolicyTransportSPDM<'_> = unmarshal_command(&[hack::POLICY_SESSION], params)?;
    policy_session(engine.state, 0)?
        .policy
        .policy_transport_spdm(cmd.req_key_name, cmd.tpm_key_name)?;
    Ok(0)
}
