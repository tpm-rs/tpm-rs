//! Handler for `TPM2_NV_Certify` (`0x00000184`).

use tpm2::commands::{NVCertify, responses};
use tpm2::crypto::{HashContext, MAX_SIGNATURE_BYTES, SignatureBuffer};
use tpm2::errors::{Position, TpmRc};
use tpm2::limits::MAX_NV_BUFFER_SIZE;
use tpm2::{
    Handle, Locality, Marshal, Tpm2b, Tpm2bData, Tpm2bDigest, Tpm2bMaxNvBuffer, TpmCc, TpmHt,
    TpmNt, TpmaNv, TpmiAlgHash, TpmiStCommandTag, TpmsAttest, TpmsNvCertifyInfo,
    TpmsNvDigestCertifyInfo, TpmtSigScheme, TpmuAttest, Unmarshal, UnmarshalCommand,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::attest::{attest_hash_alg, resolve_attest_scheme, unmarshal_and_validate_in_scheme};
use crate::dispatch::{MAX_COMMAND_SIZE, MAX_RESPONSE_BODY};
use crate::handler::crypto_ops::authorize_object_user;
use crate::nv::index::nv_read_access_checks;
use crate::nv::{IndexState, map_nv_storage_err};
use crate::platform::Platform;
use crate::session::{marshal_response_with_sessions, parse_sessions};

/// Handles `TPM2_NV_Certify` (Part 3, Section 31.16).
pub(crate) fn nv_certify<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = NVCertify::unmarshal_handles(&mut body)?;
    let [raw_sign_handle, auth_handle, nv_index] = raw_handles;
    let sign_handle = (raw_sign_handle != Handle::RH_NULL).then_some(raw_sign_handle);

    // Handle area load-status and hierarchy-enable checks in wire order
    // (H1: `signHandle`, H2: `authHandle`, H3: `nvIndex`, Part 3 §5.4).
    if let Some(h) = sign_handle {
        engine.ensure_object_loaded(h, Position::handle(1), false)?;
    }
    let signer = match sign_handle {
        None => None,
        Some(h) => Some(engine.resolve_object(h, Position::handle(1))?),
    };
    engine.check_nv_hierarchy_enabled(auth_handle, Position::handle(2))?;
    let (auth_header, header) =
        if auth_handle == nv_index && auth_handle.handle_type() == Some(TpmHt::NVIndex) {
            (
                None,
                engine.nv_accessible_index_header(auth_handle, Position::handle(2))?,
            )
        } else {
            let auth_header = (auth_handle.handle_type() == Some(TpmHt::NVIndex))
                .then(|| engine.nv_accessible_index_header(auth_handle, Position::handle(2)))
                .transpose()?;
            let header = engine.nv_accessible_index_header(nv_index, Position::handle(3))?;
            (auth_header, header)
        };

    // Session area validation and USER-role authorizations for `@signHandle`
    // (Auth Index 1) and `@authHandle` (Auth Index 2) (Part 3 §5.5–§5.6).
    let mut sessions = parse_sessions(
        TpmCc::NVCertify,
        tag,
        &mut body,
        &raw_handles,
        2,
        &engine.state.sessions,
    )?;
    match signer {
        Some(s) => authorize_object_user(engine, &mut sessions, 0, s)?,
        None => engine.verify_auth_session(&mut sessions, 0, &[], true)?,
    }

    // Part 3 §31.1: checking `TPMA_NV_WRITTEN` on self-authorized `NV_Certify`
    // precedes verifying the NV Index `authValue` (returning `NV_UNINITIALIZED`
    // without triggering DA), while preserving `AUTH_UNAVAILABLE` when
    // `AUTHREAD` is clear or for unwritten PIN indices.
    if auth_handle == nv_index
        && header.attributes.contains(TpmaNv::AUTHREAD)
        && !matches!(
            header.attributes.get_index_type(),
            Some(TpmNt::PinFail | TpmNt::PinPass)
        )
        && !header.attributes.contains(TpmaNv::WRITTEN)
    {
        return Err(TpmRc::NV_UNINITIALIZED);
    }
    engine.authorize_nv_handle(
        &mut sessions,
        1,
        auth_handle,
        Position::handle(2),
        Some(auth_header.as_ref().unwrap_or(&header)),
        false,
    )?;
    let mut decrypt_buf = Zeroizing::new([0u8; MAX_COMMAND_SIZE]);
    let mut body = engine.finish_command_sessions(&mut sessions, body, &mut decrypt_buf)?;
    let signer = match sign_handle {
        None => None,
        Some(h) => Some(engine.resolve_object(h, Position::handle(1))?),
    };

    // Unmarshal and validate command parameters in strict wire order
    // (P1: `qualifyingData`, P2: `inScheme`, P3: `size`, P4: `offset`,
    // Part 2 §9.37 & Part 3 §5.8.2).
    let qualifying_data =
        Tpm2bData::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(1)))?;
    let in_scheme =
        unmarshal_and_validate_in_scheme::<P::Crypto>(&mut body, Position::parameter(2))?;
    let size = u16::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(3)))?;
    let offset = u16::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(4)))?;
    if !body.is_empty() {
        return Err(TpmRc::SIZE.to_rc());
    }

    // 1. Validate signing key and scheme (`IsSigningObject` / `SelectAttestSignScheme`).
    let actual_scheme = resolve_attest_scheme(
        signer,
        in_scheme,
        Position::handle(1),
        Position::parameter(2),
    )?;

    // 2. Common NV read access checks (`NvReadAccessChecks`).
    nv_read_access_checks(auth_handle, nv_index, header.attributes)?;

    // 3. Range and buffer size checks.
    if u32::from(size) + u32::from(offset) > u32::from(header.data_size) {
        return Err(TpmRc::NV_RANGE);
    }
    if usize::from(size) > MAX_NV_BUFFER_SIZE {
        return Err(TpmRc::VALUE.with(Position::parameter(3)));
    }

    // 4. Construct `TPMS_ATTEST` with `TPMS_NV_CERTIFY_INFO` or
    // `TPMS_NV_DIGEST_CERTIFY_INFO`.
    let nv_name = header.compute_name::<P::Crypto>()?;
    let mut nv_data = Zeroizing::new([0u8; MAX_NV_BUFFER_SIZE]);
    let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let attested = if size != 0 || offset != 0 {
        let len = usize::from(size);
        if len > 0 {
            let read_off = header
                .metadata_size
                .checked_add(offset)
                .ok_or(TpmRc::FAILURE)?;
            engine
                .state
                .nv
                .index
                .read_item(nv_index.0, read_off, &mut nv_data[..len])
                .map_err(map_nv_storage_err)?;
        }
        TpmuAttest::Nv(TpmsNvCertifyInfo {
            index_name: nv_name.as_name(),
            offset,
            nv_contents: Tpm2bMaxNvBuffer::new(&nv_data[..len]).ok_or(TpmRc::FAILURE)?,
        })
    } else {
        // Part 3 §31.16 (v185) + Errata v1: when `size == 0 && offset == 0`,
        // digest the entire NV index with the selected scheme's hash algorithm
        // (or for schemes with no scheme hash, the pre-hash / signing key's
        // `nameAlg`). When `signHandle` is `TPM_RH_NULL`, use `inScheme`'s hash
        // algorithm and return `TPM_RC_SCHEME + P2` if none is available.
        let hash_alg = match signer {
            Some(_) => attest_hash_alg(signer, actual_scheme),
            None => in_scheme.and_then(TpmtSigScheme::hash_alg),
        }
        .ok_or_else(|| TpmRc::SCHEME.with(Position::parameter(2)))?;

        let mut ctx = HashContext::<P::Crypto>::new(hash_alg)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(2))))?;
        let total = usize::from(header.data_size);
        let mut pos = 0usize;
        while pos < total {
            let chunk_len = (total - pos).min(MAX_NV_BUFFER_SIZE);
            let read_off = header
                .metadata_size
                .checked_add(pos as u16)
                .ok_or(TpmRc::FAILURE)?;
            engine
                .state
                .nv
                .index
                .read_item(nv_index.0, read_off, &mut nv_data[..chunk_len])
                .map_err(map_nv_storage_err)?;
            ctx.update(&nv_data[..chunk_len])
                .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(2))))?;
            pos += chunk_len;
        }
        let digest = ctx
            .finalize(&mut digest_buf)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(Position::parameter(2))))?;
        let nv_digest = Tpm2bDigest::new(digest.digest()).ok_or(TpmRc::FAILURE)?;
        TpmuAttest::NvDigest(TpmsNvDigestCertifyInfo {
            index_name: nv_name.as_name(),
            nv_digest,
        })
    };

    let mut attest = TpmsAttest::new(attested);
    engine.fill_in_attest_info(&mut attest, signer, actual_scheme, qualifying_data)?;

    let mut attest_buf = [0u8; TpmsAttest::MAX_SIZE];
    let attest_len = attest.marshal(&mut attest_buf);

    // 5. Sign the attestation payload (or return a NULL signature when
    // `signHandle` is `TPM_RH_NULL`).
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
        engine,
        &responses::NVCertify {
            certify_info: Tpm2b(attest),
            signature,
        },
        &sessions,
        rsp_body,
    )
}
