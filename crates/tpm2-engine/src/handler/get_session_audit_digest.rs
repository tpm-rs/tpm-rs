//! Handler for `TPM2_GetSessionAuditDigest` (`0x0000014D`).

use tpm2::commands::{GetSessionAuditDigest, responses};
use tpm2::crypto::{MAX_SIGNATURE_BYTES, SignatureBuffer};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Locality, Marshal, Tpm2b, Tpm2bData, Tpm2bDigest, TpmHt, TpmiStCommandTag, TpmsAttest,
    TpmsSessionAuditInfo, TpmuAttest, Unmarshal, UnmarshalCommand,
};

use crate::Engine;
use crate::attest::{resolve_attest_scheme, unmarshal_and_validate_in_scheme};
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::marshal_response;
use crate::platform::Platform;
use crate::state::{MAX_ACTIVE_SESSIONS, SESSION_INDEX_MASK, SessionKind};

/// Handles `TPM2_GetSessionAuditDigest` (Part 3, Section 18.5).
pub(crate) fn get_session_audit_digest<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    _tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = GetSessionAuditDigest::unmarshal_handles(&mut body)?;
    let [privacy_admin_handle, raw_sign_handle, session_handle] = raw_handles;
    let sign_handle = (raw_sign_handle != Handle::RH_NULL).then_some(raw_sign_handle);

    // Handle area validation in wire order (Part 3 §5.4) before authorization
    // checks and parameter unmarshaling.
    if privacy_admin_handle != Handle::RH_ENDORSEMENT {
        return Err(TpmRc::VALUE.with(Position::handle(1)));
    }
    if !engine.state.is_hierarchy_enabled(privacy_admin_handle) {
        return Err(TpmRc::HIERARCHY.with(Position::handle(1)));
    }
    if let Some(h) = sign_handle {
        engine.ensure_object_loaded(h, Position::handle(2), false)?;
    }
    let signer = match sign_handle {
        None => None,
        Some(h) => Some(engine.resolve_object(h, Position::handle(2))?),
    };
    if session_handle.handle_type() != Some(TpmHt::HMACSession)
        || (session_handle.0 & SESSION_INDEX_MASK) as usize >= MAX_ACTIVE_SESSIONS
    {
        return Err(TpmRc::VALUE.with(Position::handle(3)));
    }
    let session = engine
        .state
        .sessions
        .get(session_handle)
        .ok_or(TpmRc::REFERENCE_H2)?;
    if session.handle != session_handle {
        return Err(TpmRc::HANDLE.with(Position::handle(3)));
    }

    // Authorization check (Part 3 §5.6) for `@signHandle`.
    if signer.is_some_and(|s| !s.has_auth_available()) {
        return Err(TpmRc::AUTH_UNAVAILABLE);
    }

    // Unmarshal and validate command parameters in strict wire order
    // (P1: `qualifyingData`, P2: `inScheme`, Part 2 §9.37 & Part 3 §5.8.2).
    let qualifying_data =
        Tpm2bData::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(1)))?;
    let in_scheme =
        unmarshal_and_validate_in_scheme::<P::Crypto>(&mut body, Position::parameter(2))?;
    if !body.is_empty() {
        return Err(TpmRc::SIZE.to_rc());
    }

    // 1. Validate signer key and scheme before checking the session's audit attribute.
    let actual_scheme = resolve_attest_scheme(
        signer,
        in_scheme,
        Position::handle(2),
        Position::parameter(2),
    )?;

    // 2. Session must be an audit session (`TPM_RC_TYPE + handle 3`).
    let digest = match &session.kind {
        SessionKind::Audit { digest, .. } => digest.as_tpmt_ha(),
        _ => return Err(TpmRc::TYPE.with(Position::handle(3))),
    };
    let exclusive_session = engine.state.sessions.exclusive_audit() == Some(session_handle);

    // 3. Build and marshal `TPMS_ATTEST`.
    let session_digest = Tpm2bDigest::new(digest.digest()).ok_or(TpmRc::FAILURE)?;
    let mut attest = TpmsAttest::new(TpmuAttest::SessionAudit(TpmsSessionAuditInfo {
        exclusive_session,
        session_digest,
    }));
    engine.fill_in_attest_info(&mut attest, signer, actual_scheme, qualifying_data)?;

    let mut attest_buf = [0u8; TpmsAttest::MAX_SIZE];
    let attest_len = attest.marshal(&mut attest_buf);

    // 4. Sign the attestation payload.
    let mut sig_buf: SignatureBuffer = [0u8; MAX_SIGNATURE_BYTES];
    let signature = engine.sign_attestation_block(
        sign_handle,
        actual_scheme,
        Position::parameter(2),
        &attest_buf[..attest_len],
        &mut sig_buf,
    )?;

    let attest =
        TpmsAttest::unmarshal(&mut &attest_buf[..attest_len]).map_err(|_| TpmRc::FAILURE)?;
    Ok(marshal_response(
        &responses::GetSessionAuditDigest {
            audit_info: Tpm2b(attest),
            signature,
        },
        rsp_body,
    ))
}
