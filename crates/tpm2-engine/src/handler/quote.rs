//! Handler for `TPM2_Quote` (`0x00000158`).

use tpm2::commands::{Quote, responses};
use tpm2::crypto::{MAX_SIGNATURE_BYTES, SignatureBuffer};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Marshal, Tpm2b, Tpm2bDigest, TpmGenerated, TpmsAttest, TpmsQuoteInfo, TpmuAttest, Unmarshal,
};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::attest::{
    attest_hash_alg, check_hash_supported, resolve_attest_scheme, sig_scheme_hash,
};
use crate::handler::{
    HandleKind, check_handle, marshal_response, unmarshal_command, unmarshal_handles,
};
use crate::platform::Platform;

/// Handles `TPM2_Quote` (Part 3, Section 18.4).
pub(crate) fn quote<P: Platform>(
    engine: &mut Engine<'_, P>,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = unmarshal_handles::<1>(&mut body)?;
    check_handle(
        handles[0].handle(),
        HandleKind::DhObjectOrNull,
        Position::handle(1),
    )?;
    let cmd: Quote<'_> = unmarshal_command(&handles, body)?;

    let sign_handle = cmd.sign_handle.map(|h| h.handle);

    // 1. Resolve signer key and validate signing scheme.
    let signer = match sign_handle {
        None => None,
        Some(h) => Some(engine.resolve_object(h, Position::handle(1))?),
    };
    let actual_scheme = resolve_attest_scheme(
        signer,
        cmd.in_scheme,
        Position::handle(1),
        Position::parameter(2),
    )?;

    for in_sel in cmd.pcr_select.as_slice() {
        check_hash_supported::<P::Crypto>(in_sel.hash, Position::parameter(3))?;
    }

    // 2. Construct attestation header (`FillInAttestInfo`).
    let header = engine.compute_attest_fields(signer, actual_scheme, cmd.qualifying_data)?;

    // 3. Determine hash algorithm for the PCR composite digest (`AttestHashAlg`).
    // Part 3 §18.4 (v185): when `signHandle` is `TPM_RH_NULL`, use `inScheme`'s
    // hash algorithm to compute `pcrDigest` and return a NULL signature; reject
    // with `TPM_RC_SCHEME + P2` only if no hash algorithm is available.
    let hash_alg = match signer {
        Some(_) => attest_hash_alg(signer, actual_scheme),
        None => cmd.in_scheme.and_then(sig_scheme_hash),
    }
    .ok_or_else(|| TpmRc::SCHEME.with(Position::parameter(2)))?;
    let (pcr_digest_buf, pcr_digest_len) = engine.compute_pcr_digest(&cmd.pcr_select, hash_alg)?;
    let pcr_digest = Tpm2bDigest::new(&pcr_digest_buf[..pcr_digest_len]).ok_or(TpmRc::FAILURE)?;
    let pcr_select = engine.filter_pcr_selection(&cmd.pcr_select);

    // 4. Build and marshal `TPMS_ATTEST`.
    let attest = TpmsAttest {
        magic: TpmGenerated,
        qualified_signer: header.qualified_signer,
        extra_data: header.extra_data,
        clock_info: header.clock_info,
        firmware_version: header.firmware_version,
        attested: TpmuAttest::Quote(TpmsQuoteInfo {
            pcr_select,
            pcr_digest,
        }),
    };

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
        TpmsAttest::unmarshal(&mut &attest_buf[..attest_len]).map_err(|_| TpmRc::FAILURE)?;
    Ok(marshal_response(
        &responses::Quote {
            quoted: Tpm2b(attest),
            signature,
        },
        rsp_body,
    ))
}
