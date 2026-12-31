//! Handler for `TPM2_Quote` (`0x00000158`).

use tpm2::commands::{Quote, responses};
use tpm2::crypto::{MAX_SIGNATURE_BYTES, SignatureBuffer, check_hash_supported};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Locality, Marshal, Tpm2b, Tpm2bData, Tpm2bDigest, TpmiStCommandTag, TpmsAttest,
    TpmsQuoteInfo, TpmtSigScheme, TpmuAttest, Unmarshal, UnmarshalCommand,
};

use crate::Engine;
use crate::attest::{attest_hash_alg, resolve_attest_scheme, unmarshal_and_validate_in_scheme};
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::marshal_response;
use crate::object_validation::unmarshal_and_validate_pcr_selection;
use crate::platform::Platform;

/// Handles `TPM2_Quote` (Part 3, Section 18.4).
pub(crate) fn quote<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    _tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = Quote::unmarshal_handles(&mut body)?;
    let [raw_sign_handle] = raw_handles;
    let sign_handle = (raw_sign_handle != Handle::RH_NULL).then_some(raw_sign_handle);

    // Handle area load-status check (Part 3 §5.4) before authorization checks
    // and parameter unmarshaling.
    if let Some(h) = sign_handle {
        engine.ensure_object_loaded(h, Position::handle(1), false)?;
    }
    let signer = match sign_handle {
        None => None,
        Some(h) => Some(engine.resolve_object(h, Position::handle(1))?),
    };

    // Authorization check (Part 3 §5.6) for `@signHandle`.
    if signer.is_some_and(|s| !s.has_auth_available()) {
        return Err(TpmRc::AUTH_UNAVAILABLE);
    }

    // Unmarshal and validate command parameters in strict wire order
    // (P1: `qualifyingData`, P2: `inScheme`, P3: `PCRselect`,
    // Part 2 §9.31 & §9.37, Part 3 §5.8.2).
    let qualifying_data =
        Tpm2bData::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(1)))?;
    let in_scheme =
        unmarshal_and_validate_in_scheme::<P::Crypto>(&mut body, Position::parameter(2))?;
    let pcr_select =
        unmarshal_and_validate_pcr_selection::<P::Crypto>(&mut body, Position::parameter(3))?;
    if !body.is_empty() {
        return Err(TpmRc::SIZE.to_rc());
    }

    // 1. Validate signing scheme and key.
    let actual_scheme = resolve_attest_scheme(
        signer,
        in_scheme,
        Position::handle(1),
        Position::parameter(2),
    )?;

    // 2. Determine hash algorithm for the PCR composite digest (`AttestHashAlg`).
    // Part 3 §18.4 (v185): when `signHandle` is `TPM_RH_NULL`, use `inScheme`'s
    // hash algorithm to compute `pcrDigest` and return a NULL signature; reject
    // with `TPM_RC_SCHEME + P2` only if no hash algorithm is available.
    let hash_alg = match signer {
        Some(_) => attest_hash_alg(signer, actual_scheme),
        None => in_scheme.and_then(TpmtSigScheme::hash_alg),
    }
    .ok_or_else(|| TpmRc::SCHEME.with(Position::parameter(2)))?;
    check_hash_supported::<P::Crypto>(hash_alg)
        .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(2))))?;
    let (pcr_digest_buf, pcr_digest_len) = engine.compute_pcr_digest(&pcr_select, hash_alg)?;
    let pcr_digest = Tpm2bDigest::new(&pcr_digest_buf[..pcr_digest_len]).ok_or(TpmRc::FAILURE)?;
    let pcr_select = engine.filter_pcr_selection(&pcr_select);

    // 3. Build and marshal `TPMS_ATTEST`.
    let mut attest = TpmsAttest::new(TpmuAttest::Quote(TpmsQuoteInfo {
        pcr_select,
        pcr_digest,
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
        &responses::Quote {
            quoted: Tpm2b(attest),
            signature,
        },
        rsp_body,
    ))
}
