//! Handler for `TPM2_Certify` (`0x00000148`).

use tpm2::commands::{Certify, responses};
use tpm2::crypto::{MAX_SIGNATURE_BYTES, SignatureBuffer};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Locality, Marshal, Tpm2b, Tpm2bData, TpmiStCommandTag, TpmsAttest, TpmsCertifyInfo,
    TpmuAttest, Unmarshal, UnmarshalCommand,
};

use crate::Engine;
use crate::attest::{resolve_attest_scheme, unmarshal_and_validate_in_scheme};
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::marshal_response;
use crate::platform::Platform;

/// Handles `TPM2_Certify` (Part 3, Section 18.2).
pub(crate) fn certify<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    _tag: TpmiStCommandTag,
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

    // Authorization checks (Part 3 §5.6): sequence objects have `authValue`
    // available even without private key material (`SequenceType::Verify`).
    if !certified.has_auth_available() || signer.is_some_and(|s| !s.has_auth_available()) {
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

    // 1. Validate signer key and scheme first (matching TCG reference order).
    let actual_scheme = resolve_attest_scheme(
        signer,
        in_scheme,
        Position::handle(2),
        Position::parameter(2),
    )?;

    // 2. Validate certified object (cannot be a sequence object).
    if certified.sequence.is_some() {
        return Err(TpmRc::TYPE.with(Position::handle(1)));
    }

    // 3. Build and marshal `TPMS_ATTEST`.
    let mut attest = TpmsAttest::new(TpmuAttest::Certify(TpmsCertifyInfo {
        name: certified.name.as_name(),
        qualified_name: certified.qualified_name.as_name(),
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

    // Re-borrow `attest` components cleanly for response marshaling.
    let attest =
        tpm2::Unmarshal::unmarshal(&mut &attest_buf[..attest_len]).map_err(|_| TpmRc::FAILURE)?;
    Ok(marshal_response(
        &responses::Certify {
            certify_info: Tpm2b(attest),
            signature,
        },
        rsp_body,
    ))
}
