//! Handler for `TPM2_Certify` (`0x00000148`).

use tpm2::commands::{Certify, responses};
use tpm2::crypto::{MAX_SIGNATURE_BYTES, SignatureBuffer};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Locality, Marshal, Name, Tpm2b, TpmiStCommandTag, TpmsAttest, TpmsCertifyInfo,
    TpmtSigScheme, TpmuAttest, UnmarshalCommand,
};

use crate::Engine;
use crate::attest::{resolve_attest_scheme, validate_in_scheme};
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::platform::Platform;
use crate::session::{
    authorize_object_admin_at, authorize_optional_signer_at, marshal_response_with_sessions,
    parse_sessions, require_two_auths,
};

/// Handles `TPM2_Certify` (Part 3, Section 18.2).
pub(crate) fn certify<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = Certify::unmarshal_handles(&mut body)?;
    let [object_handle, raw_sign_handle] = raw_handles;
    let sign_handle = (raw_sign_handle != Handle::RH_NULL).then_some(raw_sign_handle);

    // Handle area load-status checks in wire order (Part 3 §5.4) before
    // authorization checks and parameter unmarshaling.
    engine.ensure_object_loaded(object_handle, Position::handle(1), false)?;
    let _ = engine.resolve_object(object_handle, Position::handle(1))?;
    if let Some(h) = sign_handle {
        engine.ensure_object_loaded(h, Position::handle(2), false)?;
    }
    let certified = engine.resolve_object(object_handle, Position::handle(1))?;
    let signer = match sign_handle {
        None => None,
        Some(h) => Some(engine.resolve_object(h, Position::handle(2))?),
    };

    // Authorization checks (Part 3 §5.5 & §5.6): `@objectHandle` requires
    // ADMIN role (session 1) and `@signHandle` requires USER role (session 2).
    let sessions = parse_sessions(tag, &mut body, 2, &engine.state.sessions)?;
    let (obj_auth, sign_auth) = require_two_auths(&sessions)?;
    authorize_object_admin_at::<P::Crypto>(certified, obj_auth, 1)?;
    authorize_optional_signer_at::<P::Crypto>(signer, sign_auth, 2)?;

    let handles = to_entity_handles(raw_handles);
    let cmd: Certify<'_> = unmarshal_command(&handles, body)?;
    validate_in_scheme::<P::Crypto>(cmd.in_scheme, Position::parameter(2))?;

    // 1. Validate signer key and scheme first (matching TCG reference order).
    let actual_scheme = resolve_attest_scheme(
        signer,
        cmd.in_scheme,
        Position::handle(2),
        Position::parameter(2),
    )?;

    // 2. Validate certified object (cannot be a sequence object).
    if certified.sequence.is_some() {
        return Err(TpmRc::TYPE.with(Position::handle(1)));
    }

    // 3. Build and marshal `TPMS_ATTEST`.
    let qualified_name = if matches!(actual_scheme, Some(TpmtSigScheme::Ecdaa(_))) {
        Name::Empty
    } else {
        certified.qualified_name.as_name()
    };
    let mut attest = TpmsAttest::new(TpmuAttest::Certify(TpmsCertifyInfo {
        name: certified.name.as_name(),
        qualified_name,
    }));
    engine.fill_in_attest_info(&mut attest, signer, actual_scheme, cmd.qualifying_data)?;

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

    // Re-borrow `attest` components cleanly for response marshaling.
    let attest =
        tpm2::Unmarshal::unmarshal(&mut &attest_buf[..attest_len]).map_err(|_| TpmRc::FAILURE)?;
    marshal_response_with_sessions(
        &responses::Certify {
            certify_info: Tpm2b(attest),
            signature,
        },
        &sessions,
        rsp_body,
    )
}
