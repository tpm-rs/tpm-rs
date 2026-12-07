//! Handler for `TPM2_GetSessionAuditDigest` (`0x0000014D`).

use tpm2::commands::{GetSessionAuditDigest, responses};
use tpm2::crypto::{MAX_SIGNATURE_BYTES, SignatureBuffer};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Locality, Marshal, Tpm2b, Tpm2bDigest, TpmsAttest, TpmsSessionAuditInfo, TpmuAttest, Unmarshal,
};

use crate::Engine;
use crate::attest::resolve_attest_scheme;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{
    HandleKind, check_handle, marshal_response, unmarshal_command, unmarshal_handles,
};
use crate::platform::Platform;
use crate::state::SessionKind;

/// Handles `TPM2_GetSessionAuditDigest` (Part 3, Section 18.5).
pub(crate) fn get_session_audit_digest<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = unmarshal_handles::<3>(&mut body)?;
    check_handle(
        handles[0].handle(),
        HandleKind::RhEndorsement,
        Position::handle(1),
    )?;
    check_handle(
        handles[1].handle(),
        HandleKind::DhObjectOrNull,
        Position::handle(2),
    )?;
    check_handle(handles[2].handle(), HandleKind::ShHmac, Position::handle(3))?;
    let cmd: GetSessionAuditDigest<'_> = unmarshal_command(&handles, body)?;

    let sign_handle = cmd.sign_handle.map(|h| h.handle);
    let session_handle = cmd.session_handle;

    // 1. Resolve signer key.
    let signer = match sign_handle {
        None => None,
        Some(h) => Some(engine.resolve_object(h, Position::handle(2))?),
    };

    // 2. Look up target session (`TPM_RC_HANDLE + handle 3` if absent).
    let session = engine
        .state
        .sessions
        .get(session_handle)
        .ok_or(TpmRc::HANDLE.with(Position::handle(3)))?;

    // 3. Validate signer key and scheme before checking the session's audit attribute.
    let actual_scheme = resolve_attest_scheme(
        signer,
        cmd.in_scheme,
        Position::handle(2),
        Position::parameter(2),
    )?;

    // 4. Session must be an audit session (`TPM_RC_TYPE + handle 3`).
    let (digest, exclusive_session) = match &session.kind {
        SessionKind::Audit { digest, exclusive } => (digest.as_tpmt_ha(), *exclusive),
        _ => return Err(TpmRc::TYPE.with(Position::handle(3))),
    };

    // 5. Build and marshal `TPMS_ATTEST`.
    let session_digest = Tpm2bDigest::new(digest.digest()).ok_or(TpmRc::FAILURE)?;
    let mut attest = TpmsAttest::new(TpmuAttest::SessionAudit(TpmsSessionAuditInfo {
        exclusive_session,
        session_digest,
    }));
    engine.fill_in_attest_info(&mut attest, signer, actual_scheme, cmd.qualifying_data)?;

    let mut attest_buf = [0u8; TpmsAttest::MAX_SIZE];
    let attest_len = attest.marshal(&mut attest_buf);

    // 6. Sign the attestation payload.
    let mut sig_buf: SignatureBuffer = [0u8; MAX_SIGNATURE_BYTES];
    let signature = engine.sign_attestation_block(
        sign_handle,
        actual_scheme,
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
