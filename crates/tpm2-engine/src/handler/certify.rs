//! Handlers for `TPM2_Certify` (`0x00000148`) and `TPM2_CertifyCreation` (`0x0000014A`).

use tpm2::commands::{Certify, CertifyCreation, responses};
use tpm2::crypto::{Crypto, MAX_SIGNATURE_BYTES, SignatureBuffer};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Marshal, Name, Ticket, Tpm2b, TpmGenerated, TpmsAttest, TpmsCertifyInfo, TpmsCreationInfo,
    TpmtSigScheme, TpmuAttest,
};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::attest::resolve_attest_scheme;
use crate::handler::{
    HandleKind, check_handle, marshal_response, unmarshal_command, unmarshal_handles,
};
use crate::platform::Platform;

/// Handles `TPM2_Certify` (Part 3, Section 18.1).
pub(crate) fn certify<P: Platform>(
    engine: &mut Engine<'_, P>,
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
    if certified.is_sequence {
        return Err(TpmRc::TYPE.with(Position::handle(1)));
    }

    // 3. Build and marshal `TPMS_ATTEST`.
    let header = engine.compute_attest_fields(signer, actual_scheme, cmd.qualifying_data)?;
    let qualified_name = if matches!(actual_scheme, Some(TpmtSigScheme::Ecdaa(_))) {
        Name::Empty
    } else {
        certified.qualified_name.as_name()
    };
    let attest = TpmsAttest {
        magic: TpmGenerated,
        qualified_signer: header.qualified_signer,
        extra_data: header.extra_data,
        clock_info: header.clock_info,
        firmware_version: header.firmware_version,
        attested: TpmuAttest::Certify(TpmsCertifyInfo {
            name: certified.name.as_name(),
            qualified_name,
        }),
    };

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

    // Reject a sequence object as `objectHandle`.
    if let Some(obj) = engine.state.objects.get(object_handle)
        && obj.is_sequence
    {
        return Err(TpmRc::TYPE.with(Position::handle(2)));
    }

    // 1. Validate signer key and scheme before checking the creation ticket.
    let signer = match sign_handle {
        None => None,
        Some(h) => Some(engine.resolve_object(h, Position::handle(1))?),
    };
    let actual_scheme = resolve_attest_scheme(
        signer,
        cmd.in_scheme,
        Position::handle(1),
        Position::parameter(3),
    )?;

    // 2. Resolve certified object and verify the creation ticket.
    let certified = engine.resolve_object(object_handle, Position::handle(2))?;
    let (expected_digest, expected_len) = engine.compute_creation_ticket(
        cmd.creation_ticket.hierarchy(),
        certified.name.as_bytes(),
        cmd.creation_hash.as_slice(),
    )?;
    if !P::Crypto::ct_eq(
        cmd.creation_ticket.digest().as_slice(),
        &expected_digest[..expected_len],
    ) {
        return Err(TpmRc::TICKET.with(Position::parameter(4)));
    }

    // 3. Build and marshal `TPMS_ATTEST`.
    let header = engine.compute_attest_fields(signer, actual_scheme, cmd.qualifying_data)?;
    let attest = TpmsAttest {
        magic: TpmGenerated,
        qualified_signer: header.qualified_signer,
        extra_data: header.extra_data,
        clock_info: header.clock_info,
        firmware_version: header.firmware_version,
        attested: TpmuAttest::Creation(TpmsCreationInfo {
            object_name: certified.name.as_name(),
            creation_hash: cmd.creation_hash,
        }),
    };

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
