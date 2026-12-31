//! Handler for `TPM2_Quote` (`0x00000158`).

use tpm2::commands::{Quote, responses};
use tpm2::crypto::{MAX_SIGNATURE_BYTES, SignatureBuffer, check_hash_supported};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Locality, Marshal, Tpm2b, Tpm2bDigest, TpmiStCommandTag, TpmsAttest, TpmsQuoteInfo,
    TpmtSigScheme, TpmuAttest, Unmarshal, UnmarshalCommand,
};

use crate::Engine;
use crate::attest::{attest_hash_alg, resolve_attest_scheme, validate_in_scheme};
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::platform::Platform;
use crate::session::{
    authorize_optional_signer_at, marshal_response_with_sessions, parse_sessions,
    require_single_auth,
};

/// Handles `TPM2_Quote` (Part 3, Section 18.4).
pub(crate) fn quote<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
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

    // Authorization check (Part 3 §5.5 & §5.6) for `@signHandle` (USER role).
    let sessions = parse_sessions(tag, &mut body, 1, &engine.state.sessions)?;
    let sign_auth = require_single_auth(&sessions)?;
    authorize_optional_signer_at::<P::Crypto>(signer, sign_auth, 1)?;

    let handles = to_entity_handles(raw_handles);
    let cmd: Quote<'_> = unmarshal_command(&handles, body)?;

    // Parameter validation: check `inScheme` and `PCRselect` hashes before command checks.
    validate_in_scheme::<P::Crypto>(cmd.in_scheme, Position::parameter(2))?;
    for in_sel in cmd.pcr_select.as_slice() {
        check_hash_supported::<P::Crypto>(in_sel.hash)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(3))))?;
    }

    // 1. Validate signing scheme and key.
    let actual_scheme = resolve_attest_scheme(
        signer,
        cmd.in_scheme,
        Position::handle(1),
        Position::parameter(2),
    )?;

    // 2. Determine hash algorithm for the PCR composite digest (`AttestHashAlg`).
    // Part 3 §18.4 (v185): when `signHandle` is `TPM_RH_NULL`, use `inScheme`'s
    // hash algorithm to compute `pcrDigest` and return a NULL signature; reject
    // with `TPM_RC_SCHEME + P2` only if no hash algorithm is available.
    let hash_alg = match signer {
        Some(_) => attest_hash_alg(signer, actual_scheme),
        None => cmd.in_scheme.and_then(TpmtSigScheme::hash_alg),
    }
    .ok_or_else(|| TpmRc::SCHEME.with(Position::parameter(2)))?;
    check_hash_supported::<P::Crypto>(hash_alg)
        .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(2))))?;
    let (pcr_digest_buf, pcr_digest_len) = engine.compute_pcr_digest(&cmd.pcr_select, hash_alg)?;
    let pcr_digest = Tpm2bDigest::new(&pcr_digest_buf[..pcr_digest_len]).ok_or(TpmRc::FAILURE)?;
    let pcr_select = engine.filter_pcr_selection(&cmd.pcr_select);

    // 3. Build and marshal `TPMS_ATTEST`.
    let mut attest = TpmsAttest::new(TpmuAttest::Quote(TpmsQuoteInfo {
        pcr_select,
        pcr_digest,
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

    let attest =
        TpmsAttest::unmarshal(&mut &attest_buf[..attest_len]).map_err(|_| TpmRc::FAILURE)?;
    marshal_response_with_sessions(
        &responses::Quote {
            quoted: Tpm2b(attest),
            signature,
        },
        &sessions,
        rsp_body,
    )
}
