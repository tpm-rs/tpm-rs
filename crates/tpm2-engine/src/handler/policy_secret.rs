//! Handler for `TPM2_PolicySecret` (`0x00000151`).

use tpm2::commands::{PolicySecret, responses};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Locality, Name, Tpm2bDigest, Tpm2bTimeout, TpmCc, TpmNt, TpmSt, TpmiAlgHash,
    TpmiStCommandTag, TpmtHaBuf, TpmtTkAuth, UnmarshalCommand,
};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::crypto_ops::authorize_object_user;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::platform::Platform;
use crate::policy::{
    AUTH_TIMEOUT_SIZE, ResolvedEntity, compute_auth_timeout, encode_auth_timeout,
    extend_policy_digest_two_step,
};
use crate::session::{
    marshal_response_with_sessions, parse_sessions, require_single_auth, verify_password_auth,
};

/// Handles `TPM2_PolicySecret` (Part 3, Section 23.4).
pub(crate) fn policy_secret<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = PolicySecret::unmarshal_handles(&mut body)?;
    let [auth_handle, policy_session] = raw_handles;

    // Handle load-status checks in wire order (Part 3 §5.4).
    let resolved_entity = engine.resolve_entity(auth_handle, Position::handle(1))?;
    let session = engine.resolve_policy_session(policy_session, Position::handle(2))?;
    let auth_hash = session.auth_hash();
    let is_trial = session.is_trial();

    // Session parsing and USER-role authorization on `authHandle` (Part 3 §5.5–§5.6).
    let sessions = parse_sessions(tag, &mut body, 1, &engine.state.sessions)?;
    let auth = require_single_auth(&sessions)?;
    match &resolved_entity {
        ResolvedEntity::Object(h) => {
            let obj = engine.state.objects.get(*h).ok_or(TpmRc::FAILURE)?;
            authorize_object_user::<P>(obj, auth)?;
        }
        ResolvedEntity::NvIndex(hdr) => {
            engine.authorize_nv_handle(
                &sessions,
                0,
                auth_handle,
                Position::handle(1),
                Some(hdr),
                false,
            )?;
        }
        ResolvedEntity::Pcr(_) => {
            if !verify_password_auth::<P::Crypto>(auth, &[]) {
                return Err(TpmRc::BAD_AUTH.with(Position::session(1)));
            }
        }
        ResolvedEntity::Permanent(h) => {
            let (expected, err_rc) = match *h {
                Handle::RH_OWNER => (
                    engine.state.nv.persistent.owner_auth(),
                    TpmRc::BAD_AUTH.with(Position::session(1)),
                ),
                Handle::RH_ENDORSEMENT => (
                    engine.state.nv.persistent.endorsement_auth(),
                    TpmRc::BAD_AUTH.with(Position::session(1)),
                ),
                Handle::RH_PLATFORM => (
                    engine.state.nv.clear.platform_auth(),
                    TpmRc::BAD_AUTH.with(Position::session(1)),
                ),
                Handle::RH_LOCKOUT => (
                    engine.state.nv.persistent.lockout_auth(),
                    TpmRc::AUTH_FAIL.with(Position::session(1)),
                ),
                _ => return Err(TpmRc::HANDLE.with(Position::handle(1))),
            };
            if !verify_password_auth::<P::Crypto>(auth, expected) {
                return Err(err_rc);
            }
        }
    }

    let handles = to_entity_handles(raw_handles);
    let cmd: PolicySecret<'_> = unmarshal_command(&handles, body)?;

    let mut auth_timeout = 0u64;
    if !is_trial {
        let session = engine.resolve_policy_session(policy_session, Position::handle(2))?;
        let policy = session.policy().ok_or(TpmRc::FAILURE)?;
        auth_timeout = compute_auth_timeout(
            engine.state.time_ms,
            policy.start_time,
            cmd.expiration,
            cmd.nonce_tpm.as_slice(),
        );
        engine.policy_parameter_checks(
            session,
            auth_timeout,
            cmd.cp_hash_a.as_slice(),
            cmd.nonce_tpm.as_slice(),
            (
                Position::parameter(1),
                Position::parameter(2),
                Position::parameter(4),
            ),
        )?;
    }

    let (auth_name, entity_hierarchy) = engine.entity_name_and_hierarchy(&resolved_entity)?;
    let mut name_buf = [0u8; Name::MAX_BYTES];
    let auth_name_bytes = auth_name.as_name().to_bytes(&mut name_buf);

    let is_pin_pass = matches!(
        &resolved_entity,
        ResolvedEntity::NvIndex(hdr) if hdr.attributes.get_index_type() == Some(TpmNt::PinPass)
    );

    // Precompute ticket (if requested) before mutating policy state so an
    // unsupported hierarchy proof (e.g. FW/SVN-limited) fails cleanly without
    // partial state mutation.
    let mut ticket_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let timeout_bytes: [u8; AUTH_TIMEOUT_SIZE];
    let (timeout, policy_ticket) = if cmd.expiration < 0 && !is_trial && !is_pin_pass {
        let expires_on_reset = cmd.nonce_tpm.as_slice().is_empty();
        let ticket_digest = engine.compute_auth_ticket(
            TpmSt::AUTH_SECRET,
            entity_hierarchy,
            Position::handle(1),
            cmd.cp_hash_a.as_slice(),
            cmd.policy_ref.as_slice(),
            auth_name_bytes,
            auth_timeout,
            expires_on_reset,
            &mut ticket_buf,
        )?;
        timeout_bytes = encode_auth_timeout(auth_timeout, expires_on_reset);
        (
            Tpm2bTimeout::new(&timeout_bytes).ok_or(TpmRc::FAILURE)?,
            TpmtTkAuth::Secret(entity_hierarchy, ticket_digest),
        )
    } else {
        (
            Tpm2bTimeout::default(),
            TpmtTkAuth::Secret(Handle::RH_NULL, Tpm2bDigest::default()),
        )
    };

    // Two-step extend: H(H(old || CC_PolicySecret || authName) || policyRef).
    let session = engine.resolve_policy_session_mut(policy_session, Position::handle(2))?;
    let policy = session.policy_mut().ok_or(TpmRc::FAILURE)?;
    let new_digest = extend_policy_digest_two_step::<P::Crypto>(
        policy.digest.digest(),
        auth_hash,
        TpmCc::PolicySecret,
        auth_name_bytes,
        cmd.policy_ref.as_slice(),
    )?;
    policy.digest = new_digest;
    if !is_trial {
        if !cmd.cp_hash_a.as_slice().is_empty() {
            policy.cp_hash =
                Some(TpmtHaBuf::new(auth_hash, cmd.cp_hash_a.as_slice()).ok_or(TpmRc::FAILURE)?);
        }
        if auth_timeout != 0 && (policy.timeout == 0 || policy.timeout > auth_timeout) {
            policy.timeout = auth_timeout;
        }
    }

    marshal_response_with_sessions(
        &responses::PolicySecret {
            timeout,
            policy_ticket,
        },
        &sessions,
        rsp_body,
    )
}
