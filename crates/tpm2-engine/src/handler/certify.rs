//! Handlers for `TPM2_Certify` (`0x00000148`) and `TPM2_CertifyCreation` (`0x0000014A`).

use tpm2::commands::{Certify, CertifyCreation, responses};
use tpm2::crypto::{Crypto, MAX_SIGNATURE_BYTES, SignatureBuffer};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Locality, Marshal, Name, Ticket, Tpm2b, TpmsAttest, TpmsCertifyInfo, TpmsCreationInfo,
    TpmtSigScheme, TpmuAttest,
};

use crate::Engine;
use crate::attest::resolve_attest_scheme;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{
    HandleKind, check_handle, marshal_response, unmarshal_command, unmarshal_handles,
};
use crate::platform::Platform;

/// Handles `TPM2_Certify` (Part 3, Section 18.1).
pub(crate) fn certify<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = unmarshal_handles::<2>(&mut body)?;
    check_handle(
        handles[0].handle(),
        HandleKind::DhObject,
        Position::handle(1),
    )?;
    check_handle(
        handles[1].handle(),
        HandleKind::DhObjectOrNull,
        Position::handle(2),
    )?;
    let cmd: Certify<'_> = unmarshal_command(&handles, body)?;

    let object_handle = cmd.object_handle.handle;
    let sign_handle = cmd.sign_handle.map(|h| h.handle);

    // 1. Validate signer key and scheme first (matching TCG reference order).
    let signer = match sign_handle {
        None => None,
        Some(h) => Some(engine.resolve_object(h, Position::handle(2))?),
    };
    let actual_scheme = resolve_attest_scheme(
        signer,
        cmd.in_scheme,
        Position::handle(2),
        Position::parameter(2),
    )?;

    // 2. Validate certified object (cannot be a sequence object).
    let certified = engine.resolve_object(object_handle, Position::handle(1))?;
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

/// Handles `TPM2_CertifyCreation` (Part 3, Section 18.2).
pub(crate) fn certify_creation<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = unmarshal_handles::<2>(&mut body)?;
    check_handle(
        handles[0].handle(),
        HandleKind::DhObjectOrNull,
        Position::handle(1),
    )?;
    check_handle(
        handles[1].handle(),
        HandleKind::DhObject,
        Position::handle(2),
    )?;
    let cmd: CertifyCreation<'_> = unmarshal_command(&handles, body)?;

    let sign_handle = cmd.sign_handle.map(|h| h.handle);
    let object_handle = cmd.object_handle.handle;

    // 1. Resolve signer and certified objects, rejecting a sequence object as `objectHandle`.
    let signer = match sign_handle {
        None => None,
        Some(h) => Some(engine.resolve_object(h, Position::handle(1))?),
    };
    let certified = engine.resolve_object(object_handle, Position::handle(2))?;
    if certified.sequence.is_some() {
        return Err(TpmRc::TYPE.with(Position::handle(2)));
    }

    // 2. Validate signer key and scheme before checking the creation ticket.
    let actual_scheme = resolve_attest_scheme(
        signer,
        cmd.in_scheme,
        Position::handle(1),
        Position::parameter(3),
    )?;

    // 3. Verify the creation ticket.
    let mut obj_name_buf = [0u8; Name::MAX_BYTES];
    let obj_name_bytes = certified.name.as_name().to_bytes(&mut obj_name_buf);
    let (expected_digest, expected_len) = engine.compute_creation_ticket(
        cmd.creation_ticket.hierarchy(),
        obj_name_bytes,
        cmd.creation_hash.as_slice(),
    )?;
    if !P::Crypto::ct_eq(
        cmd.creation_ticket.digest().as_slice(),
        &expected_digest[..expected_len],
    ) {
        return Err(TpmRc::TICKET.with(Position::parameter(4)));
    }

    // 4. Build and marshal `TPMS_ATTEST`.
    let mut attest = TpmsAttest::new(TpmuAttest::Creation(TpmsCreationInfo {
        object_name: certified.name.as_name(),
        creation_hash: cmd.creation_hash,
    }));
    engine.fill_in_attest_info(&mut attest, signer, actual_scheme, cmd.qualifying_data)?;

    let mut attest_buf = [0u8; TpmsAttest::MAX_SIZE];
    let attest_len = attest.marshal(&mut attest_buf);

    // 5. Sign the attestation payload.
    let mut sig_buf: SignatureBuffer = [0u8; MAX_SIGNATURE_BYTES];
    let signature = engine.sign_attestation_block(
        sign_handle,
        actual_scheme,
        &attest_buf[..attest_len],
        &mut sig_buf,
    )?;

    let attest =
        tpm2::Unmarshal::unmarshal(&mut &attest_buf[..attest_len]).map_err(|_| TpmRc::FAILURE)?;
    Ok(marshal_response(
        &responses::CertifyCreation {
            certify_info: Tpm2b(attest),
            signature,
        },
        rsp_body,
    ))
}
