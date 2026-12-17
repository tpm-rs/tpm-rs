//! Handlers for the 11 Standard-tier Non-Volatile (NV) Storage commands
//! (TPM 2.0 Part 3, Section 31):
//!
//! - `TPM2_NV_UndefineSpace` (`0x00000122`)
//! - `TPM2_NV_DefineSpace` (`0x0000012A`)
//! - `TPM2_NV_Increment` (`0x00000134`)
//! - `TPM2_NV_SetBits` (`0x00000135`)
//! - `TPM2_NV_Extend` (`0x00000136`)
//! - `TPM2_NV_Write` (`0x00000137`)
//! - `TPM2_NV_WriteLock` (`0x00000138`)
//! - `TPM2_NV_Read` (`0x0000014E`)
//! - `TPM2_NV_ReadLock` (`0x0000014F`)
//! - `TPM2_NV_ReadPublic` (`0x00000169`)
//! - `TPM2_NV_Certify` (`0x00000184`)

use tpm2::commands::{
    NVCertify, NVDefineSpace, NVExtend, NVIncrement, NVRead, NVReadLock, NVReadPublic, NVSetBits,
    NVUndefineSpace, NVWrite, NVWriteLock, responses,
};
use tpm2::crypto::{MAX_SIGNATURE_BYTES, SignatureBuffer, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::limits::MAX_NV_BUFFER_SIZE;
use tpm2::{
    Handle, Locality, Marshal, Name, Tpm2b, Tpm2bAuth, Tpm2bDigest, Tpm2bMaxNvBuffer, TpmHt, TpmNt,
    TpmaNv, TpmiAlgHash, TpmiStCommandTag, TpmsAttest, TpmsNvCertifyInfo, TpmsNvDigestCertifyInfo,
    TpmtSigScheme, TpmuAttest, Unmarshal, UnmarshalCommand,
};

use crate::Engine;
use crate::attest::{attest_hash_alg, resolve_attest_scheme};
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::nv::index::{
    MAX_NV_INDEX_SIZE, MAX_ORDERLY_COUNT, NvIndexHeader, index_type, nv_read_access_checks,
    nv_write_access_checks, validate_nv_public_attributes,
};
use crate::nv::record::{NV_INDEX_HEADER_BUF_SIZE, NvIndexRecord, encode_nv_index_header};
use crate::nv::{IndexState, StorageError, nv_capacity, orderly_ram};
use crate::platform::Platform;
use crate::session::{
    ParsedSessions, authorize_object_user, marshal_empty_response_with_sessions,
    marshal_response_with_sessions, parse_sessions, strip_trailing_zeros, verify_password_auth,
};

/// Resolves `auth_handle` (H1) and `nv_index` (H2) in handle order and
/// verifies `auth_handle`'s authorization session (S1).
fn resolve_and_authorize_nv<P: Platform>(
    engine: &Engine<'_, P>,
    sessions: &ParsedSessions<'_>,
    auth_handle: Handle,
    nv_index: Handle,
    write: bool,
) -> Result<NvIndexHeader, TpmRc> {
    engine.check_nv_hierarchy_enabled(auth_handle, Position::handle(1))?;
    let auth_header = (auth_handle != nv_index
        && auth_handle.handle_type() == Some(TpmHt::NVIndex))
    .then(|| engine.nv_accessible_index_header(auth_handle, Position::handle(1)))
    .transpose()?;
    let header = engine.nv_accessible_index_header(nv_index, Position::handle(2))?;
    engine.authorize_nv_handle(
        sessions,
        0,
        auth_handle,
        Position::handle(1),
        Some(auth_header.as_ref().unwrap_or(&header)),
        write,
    )?;
    Ok(header)
}

/// Handles `TPM2_NV_DefineSpace` (Part 3, Section 31.2).
pub(crate) fn nv_define_space<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = to_entity_handles(NVDefineSpace::unmarshal_handles(&mut body)?);
    let sessions = parse_sessions(tag, &mut body, 1)?;
    let cmd: NVDefineSpace<'_> = unmarshal_command(&handles, body)?;
    engine.check_nv_hierarchy_enabled(cmd.auth_handle, Position::handle(1))?;
    engine.authorize_nv_handle(
        &sessions,
        0,
        cmd.auth_handle,
        Position::handle(1),
        None,
        true,
    )?;

    let nv_public = &cmd.public_info.0;
    validate_nv_public_attributes::<P>(nv_public, cmd.auth_handle, cmd.auth.as_slice())?;

    let nv_index = nv_public.nv_index;
    {
        let storage = &engine.state.nv.index;
        if storage.get_metadata(nv_index.0).is_ok() {
            return Err(TpmRc::NV_DEFINED);
        }
        let usage = nv_capacity::scan(storage).map_err(|_| TpmRc::FAILURE)?;
        if !usage.can_define_index(nv_public.attributes.bits(), nv_public.data_size) {
            return Err(TpmRc::NV_SPACE);
        }
    }

    let stripped_auth = Tpm2bAuth::new(strip_trailing_zeros(cmd.auth.as_slice()))
        .ok_or_else(|| TpmRc::SIZE.with(Position::parameter(1)))?;
    let mut header_buf = [0u8; NV_INDEX_HEADER_BUF_SIZE];
    let header_len = encode_nv_index_header(&stripped_auth, &cmd.public_info, &mut header_buf)?;
    let total_size = u16::try_from(header_len + usize::from(nv_public.data_size))
        .map_err(|_| TpmRc::SIZE.to_rc())?;

    let storage = &mut engine.state.nv.index;
    if let Err(err) = storage.define_space(nv_index.0, total_size, nv_public.attributes.bits()) {
        return Err(match err {
            StorageError::OutOfBounds => TpmRc::NV_SPACE,
            StorageError::AccessDenied => TpmRc::NV_DEFINED,
            StorageError::HardwareError => TpmRc::FAILURE,
        });
    }
    if storage
        .write_item(nv_index.0, 0, &header_buf[..header_len])
        .is_err()
    {
        let _ = storage.undefine_space(nv_index.0);
        return Err(TpmRc::FAILURE);
    }
    if nv_public.data_size > 0 {
        let fill = if nv_public.attributes.contains(TpmaNv::ORDERLY) {
            0x00u8
        } else {
            0xFFu8
        };
        let init = [fill; MAX_NV_INDEX_SIZE as usize];
        let len = usize::from(nv_public.data_size).min(init.len());
        if storage
            .write_item(nv_index.0, header_len as u16, &init[..len])
            .is_err()
        {
            let _ = storage.undefine_space(nv_index.0);
            return Err(TpmRc::FAILURE);
        }
    }

    if nv_public.attributes.contains(TpmaNv::ORDERLY)
        && let Err(err) = orderly_ram::save(&mut engine.state.nv.index)
    {
        let _ = engine.state.nv.index.undefine_space(nv_index.0);
        return Err(match err {
            StorageError::OutOfBounds => TpmRc::NV_SPACE,
            StorageError::AccessDenied | StorageError::HardwareError => TpmRc::FAILURE,
        });
    }

    marshal_empty_response_with_sessions(&sessions, rsp_body)
}

/// Handles `TPM2_NV_UndefineSpace` (Part 3, Section 31.3).
pub(crate) fn nv_undefine_space<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = to_entity_handles(NVUndefineSpace::unmarshal_handles(&mut body)?);
    let sessions = parse_sessions(tag, &mut body, 1)?;
    let cmd: NVUndefineSpace<'_> = unmarshal_command(&handles, body)?;

    let nv_index = cmd.nv_index.handle;
    engine.check_nv_hierarchy_enabled(cmd.auth_handle, Position::handle(1))?;
    let header = engine.nv_accessible_index_header(nv_index, Position::handle(2))?;
    engine.authorize_nv_handle(
        &sessions,
        0,
        cmd.auth_handle,
        Position::handle(1),
        None,
        true,
    )?;

    if header.attributes.contains(TpmaNv::POLICY_DELETE) {
        return Err(TpmRc::ATTRIBUTES.with(Position::handle(2)));
    }
    if cmd.auth_handle == Handle::RH_OWNER && header.attributes.contains(TpmaNv::PLATFORMCREATE) {
        return Err(TpmRc::NV_AUTHORIZATION);
    }

    engine.nv_delete_index(nv_index, &header)?;
    marshal_empty_response_with_sessions(&sessions, rsp_body)
}

/// Handles `TPM2_NV_ReadPublic` (Part 3, Section 31.5).
pub(crate) fn nv_read_public<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = to_entity_handles(NVReadPublic::unmarshal_handles(&mut body)?);
    let sessions = parse_sessions(tag, &mut body, 0)?;
    let cmd: NVReadPublic<'_> = unmarshal_command(&handles, body)?;

    let nv_index = cmd.nv_index.handle;
    engine.nv_accessible_index_header(nv_index, Position::handle(1))?;

    let storage = &engine.state.nv.index;
    let meta = storage
        .get_metadata(nv_index.0)
        .map_err(|_| TpmRc::HANDLE.with(Position::handle(1)))?;
    let read_len = usize::from(meta.data_size).min(NV_INDEX_HEADER_BUF_SIZE);
    let mut read_buf = [0u8; NV_INDEX_HEADER_BUF_SIZE];
    storage
        .read_item(nv_index.0, 0, &mut read_buf[..read_len])
        .map_err(|_| TpmRc::FAILURE)?;
    let record = NvIndexRecord::decode(&read_buf[..read_len])?;

    let mut name_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let digest = hash::<P::Crypto>(
        record.public.name_alg,
        &[record.public_bytes],
        &mut name_buf,
    )
    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    let nv_name = Name::Digest(digest);

    marshal_response_with_sessions(
        &responses::NVReadPublic {
            nv_public: record.public_info,
            nv_name,
        },
        &sessions,
        rsp_body,
    )
}

/// Handles `TPM2_NV_Write` (Part 3, Section 31.6).
pub(crate) fn nv_write<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = to_entity_handles(NVWrite::unmarshal_handles(&mut body)?);
    let sessions = parse_sessions(tag, &mut body, 1)?;
    let cmd: NVWrite<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;
    let header = resolve_and_authorize_nv(engine, &sessions, auth_handle, nv_index, true)?;

    nv_write_access_checks(auth_handle, nv_index, header.attributes)?;
    if matches!(
        index_type(header.attributes, None)?,
        TpmNt::Counter | TpmNt::Bits | TpmNt::Extend
    ) {
        return Err(TpmRc::ATTRIBUTES.to_rc());
    }
    let data_size = header.data_size;
    if cmd.offset > data_size {
        return Err(TpmRc::VALUE.with(Position::parameter(2)));
    }
    let write_size = cmd.data.as_slice().len() as u16;
    if write_size > data_size - cmd.offset {
        return Err(TpmRc::NV_RANGE);
    }
    if header.attributes.contains(TpmaNv::WRITEALL) && write_size < data_size {
        return Err(TpmRc::NV_RANGE);
    }

    engine.nv_write_index_data(nv_index, &header, cmd.offset, cmd.data.as_slice())?;
    marshal_empty_response_with_sessions(&sessions, rsp_body)
}

/// Handles `TPM2_NV_Increment` (Part 3, Section 31.7).
pub(crate) fn nv_increment<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = to_entity_handles(NVIncrement::unmarshal_handles(&mut body)?);
    let sessions = parse_sessions(tag, &mut body, 1)?;
    let cmd: NVIncrement<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;
    let header = resolve_and_authorize_nv(engine, &sessions, auth_handle, nv_index, true)?;

    nv_write_access_checks(auth_handle, nv_index, header.attributes)?;
    if index_type(header.attributes, Some(Position::handle(2)))? != TpmNt::Counter {
        return Err(TpmRc::ATTRIBUTES.with(Position::handle(2)));
    }

    let counter_val = if header.attributes.contains(TpmaNv::WRITTEN) {
        engine.nv_read_u64_data(nv_index, &header)?
    } else {
        engine.state.nv.persistent.max_counter
    };
    let counter_val = counter_val.checked_add(1).ok_or(TpmRc::FAILURE)?;
    engine.nv_write_index_data(nv_index, &header, 0, &counter_val.to_be_bytes())?;

    // Spec Bug 7 / Part 1 §34.2.6.3: persist orderly RAM when low bits roll over to 0.
    if header.attributes.contains(TpmaNv::ORDERLY) && (counter_val & MAX_ORDERLY_COUNT) == 0 {
        orderly_ram::save(&mut engine.state.nv.index).map_err(|_| TpmRc::FAILURE)?;
    }

    marshal_empty_response_with_sessions(&sessions, rsp_body)
}

/// Handles `TPM2_NV_Extend` (Part 3, Section 31.8).
pub(crate) fn nv_extend<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = to_entity_handles(NVExtend::unmarshal_handles(&mut body)?);
    let sessions = parse_sessions(tag, &mut body, 1)?;
    let cmd: NVExtend<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;
    let header = resolve_and_authorize_nv(engine, &sessions, auth_handle, nv_index, true)?;

    nv_write_access_checks(auth_handle, nv_index, header.attributes)?;
    if index_type(header.attributes, Some(Position::handle(2)))? != TpmNt::Extend {
        return Err(TpmRc::ATTRIBUTES.with(Position::handle(2)));
    }

    let data_size = usize::from(header.data_size);
    let mut old_bytes = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    if data_size > old_bytes.len() {
        return Err(TpmRc::FAILURE);
    }
    if header.attributes.contains(TpmaNv::WRITTEN) {
        engine
            .state
            .nv
            .index
            .read_item(
                nv_index.0,
                header.metadata_size,
                &mut old_bytes[..data_size],
            )
            .map_err(|_| TpmRc::FAILURE)?;
    }

    let mut new_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let new_digest = hash::<P::Crypto>(
        header.name_alg,
        &[&old_bytes[..data_size], cmd.data.as_slice()],
        &mut new_buf,
    )
    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    if new_digest.digest().len() != data_size {
        return Err(TpmRc::FAILURE);
    }

    engine.nv_write_index_data(nv_index, &header, 0, new_digest.digest())?;
    marshal_empty_response_with_sessions(&sessions, rsp_body)
}

/// Handles `TPM2_NV_SetBits` (Part 3, Section 31.9).
pub(crate) fn nv_set_bits<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = to_entity_handles(NVSetBits::unmarshal_handles(&mut body)?);
    let sessions = parse_sessions(tag, &mut body, 1)?;
    let cmd: NVSetBits<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;
    let header = resolve_and_authorize_nv(engine, &sessions, auth_handle, nv_index, true)?;

    nv_write_access_checks(auth_handle, nv_index, header.attributes)?;
    if index_type(header.attributes, Some(Position::handle(2)))? != TpmNt::Bits {
        return Err(TpmRc::ATTRIBUTES.with(Position::handle(2)));
    }

    let old_val = if header.attributes.contains(TpmaNv::WRITTEN) {
        engine.nv_read_u64_data(nv_index, &header)?
    } else {
        0
    };
    let new_val = old_val | cmd.bits;
    engine.nv_write_index_data(nv_index, &header, 0, &new_val.to_be_bytes())?;
    marshal_empty_response_with_sessions(&sessions, rsp_body)
}

/// Handles `TPM2_NV_WriteLock` (Part 3, Section 31.10).
pub(crate) fn nv_write_lock<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = to_entity_handles(NVWriteLock::unmarshal_handles(&mut body)?);
    let sessions = parse_sessions(tag, &mut body, 1)?;
    let cmd: NVWriteLock<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;
    let header = resolve_and_authorize_nv(engine, &sessions, auth_handle, nv_index, true)?;

    let attributes = header.attributes;
    match nv_write_access_checks(auth_handle, nv_index, attributes) {
        Ok(()) => {
            if !attributes.intersects(TpmaNv::WRITEDEFINE | TpmaNv::WRITE_STCLEAR) {
                return Err(TpmRc::ATTRIBUTES.with(Position::handle(2)));
            }
            engine.nv_prepare_index_update(attributes);
            let mut locked = attributes;
            locked.insert(TpmaNv::WRITELOCKED);
            engine.nv_write_index_attributes(nv_index, &header, locked)?;
        }
        Err(TpmRc::NV_AUTHORIZATION) => return Err(TpmRc::NV_AUTHORIZATION),
        Err(_) => {}
    }

    marshal_empty_response_with_sessions(&sessions, rsp_body)
}

/// Handles `TPM2_NV_Read` (Part 3, Section 31.12).
pub(crate) fn nv_read<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = to_entity_handles(NVRead::unmarshal_handles(&mut body)?);
    let sessions = parse_sessions(tag, &mut body, 1)?;
    let cmd: NVRead<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;
    let header = resolve_and_authorize_nv(engine, &sessions, auth_handle, nv_index, false)?;

    nv_read_access_checks(auth_handle, nv_index, header.attributes)?;
    if usize::from(cmd.size) > MAX_NV_BUFFER_SIZE {
        return Err(TpmRc::VALUE.with(Position::parameter(1)));
    }
    let data_size = header.data_size;
    if cmd.offset > data_size {
        return Err(TpmRc::VALUE.with(Position::parameter(2)));
    }
    if cmd.size > data_size - cmd.offset {
        return Err(TpmRc::NV_RANGE);
    }

    let mut read_data = [0u8; MAX_NV_BUFFER_SIZE];
    let len = usize::from(cmd.size);
    engine
        .state
        .nv
        .index
        .read_item(
            nv_index.0,
            header.metadata_size + cmd.offset,
            &mut read_data[..len],
        )
        .map_err(|_| TpmRc::FAILURE)?;

    let data = Tpm2bMaxNvBuffer::new(&read_data[..len]).ok_or(TpmRc::FAILURE)?;
    marshal_response_with_sessions(&responses::NVRead { data }, &sessions, rsp_body)
}

/// Handles `TPM2_NV_ReadLock` (Part 3, Section 31.13).
pub(crate) fn nv_read_lock<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = to_entity_handles(NVReadLock::unmarshal_handles(&mut body)?);
    let sessions = parse_sessions(tag, &mut body, 1)?;
    let cmd: NVReadLock<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;
    let header = resolve_and_authorize_nv(engine, &sessions, auth_handle, nv_index, false)?;

    let attributes = header.attributes;
    match nv_read_access_checks(auth_handle, nv_index, attributes) {
        Err(TpmRc::NV_AUTHORIZATION) => return Err(TpmRc::NV_AUTHORIZATION),
        Err(TpmRc::NV_LOCKED) => {}
        _ => {
            if !attributes.contains(TpmaNv::READ_STCLEAR) {
                return Err(TpmRc::ATTRIBUTES.with(Position::handle(2)));
            }
            engine.nv_prepare_index_update(attributes);
            let mut locked = attributes;
            locked.insert(TpmaNv::READLOCKED);
            engine.nv_write_index_attributes(nv_index, &header, locked)?;
        }
    }

    marshal_empty_response_with_sessions(&sessions, rsp_body)
}

/// Handles `TPM2_NV_Certify` (Part 3, Section 31.15).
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

    // 1. Resolve signer, NV auth handle, and target NV Index in handle order
    //    (Part 3 §5.4) before session parsing and parameter unmarshaling.
    let signer = match sign_handle {
        None => None,
        Some(h) => Some(engine.resolve_object(h, Position::handle(1))?),
    };
    engine.check_nv_hierarchy_enabled(auth_handle, Position::handle(2))?;
    let auth_header = (auth_handle != nv_index
        && auth_handle.handle_type() == Some(TpmHt::NVIndex))
    .then(|| engine.nv_accessible_index_header(auth_handle, Position::handle(2)))
    .transpose()?;
    let header = engine.nv_accessible_index_header(nv_index, Position::handle(3))?;

    let sessions = parse_sessions(tag, &mut body, 2)?;

    // 2. Authorize `signHandle` (session 1) and `authHandle` (session 2).
    //    Per Part 1 §18.2 / Part 3 §18.4, both `@signHandle` (even when
    //    `TPM_RH_NULL`) and `@authHandle` require an authorization session.
    let Some(sign_auth) = sessions.as_slice().first() else {
        return Err(TpmRc::AUTH_MISSING);
    };
    if let Some(signer) = signer {
        authorize_object_user::<P::Crypto>(signer, sign_auth, Position::session(1))?;
    } else if !verify_password_auth::<P::Crypto>(sign_auth, &[]) {
        return Err(TpmRc::BAD_AUTH.with(Position::session(1)));
    }
    engine.authorize_nv_handle(
        &sessions,
        1,
        auth_handle,
        Position::handle(2),
        Some(auth_header.as_ref().unwrap_or(&header)),
        false,
    )?;

    let handles = to_entity_handles(raw_handles);
    let cmd: NVCertify<'_> = unmarshal_command(&handles, body)?;

    // 3. Validate signing key and scheme before NV access checks.
    let actual_scheme = resolve_attest_scheme(
        signer,
        cmd.in_scheme,
        Position::handle(1),
        Position::parameter(2),
    )?;

    // 4. NV read access and range checks.
    nv_read_access_checks(auth_handle, nv_index, header.attributes)?;
    if u32::from(cmd.size) + u32::from(cmd.offset) > u32::from(header.data_size) {
        return Err(TpmRc::NV_RANGE);
    }
    if usize::from(cmd.size) > MAX_NV_BUFFER_SIZE {
        return Err(TpmRc::VALUE.with(Position::parameter(3)));
    }

    // 5. Compute NV Index Name from its stored `TPMS_NV_PUBLIC`.
    let mut hdr_buf = [0u8; NV_INDEX_HEADER_BUF_SIZE];
    let hdr_len = usize::from(header.metadata_size).min(NV_INDEX_HEADER_BUF_SIZE);
    engine
        .state
        .nv
        .index
        .read_item(nv_index.0, 0, &mut hdr_buf[..hdr_len])
        .map_err(|_| TpmRc::FAILURE)?;
    let record = NvIndexRecord::decode(&hdr_buf[..hdr_len])?;
    let mut name_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let name_ha = hash::<P::Crypto>(header.name_alg, &[record.public_bytes], &mut name_buf)
        .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    let index_name = Name::Digest(name_ha);

    // 6. Build and populate `TPMS_ATTEST` in place (`TPM_ST_ATTEST_NV` or `TPM_ST_ATTEST_NV_DIGEST`).
    let mut nv_data = [0u8; MAX_NV_INDEX_SIZE as usize];
    let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];

    let attested = if cmd.size != 0 || cmd.offset != 0 {
        let len = usize::from(cmd.size);
        engine
            .state
            .nv
            .index
            .read_item(
                nv_index.0,
                header.metadata_size + cmd.offset,
                &mut nv_data[..len],
            )
            .map_err(|_| TpmRc::FAILURE)?;
        let nv_contents = Tpm2bMaxNvBuffer::new(&nv_data[..len]).ok_or(TpmRc::FAILURE)?;
        TpmuAttest::Nv(TpmsNvCertifyInfo {
            index_name,
            offset: cmd.offset,
            nv_contents,
        })
    } else {
        let digest_hash = match signer {
            Some(_) => attest_hash_alg(signer, actual_scheme),
            None => cmd.in_scheme.and_then(TpmtSigScheme::hash_alg),
        }
        .ok_or_else(|| TpmRc::SCHEME.with(Position::parameter(2)))?;

        let data_len = usize::from(header.data_size);
        engine
            .state
            .nv
            .index
            .read_item(nv_index.0, header.metadata_size, &mut nv_data[..data_len])
            .map_err(|_| TpmRc::FAILURE)?;
        let digest_ha = hash::<P::Crypto>(digest_hash, &[&nv_data[..data_len]], &mut digest_buf)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
        let nv_digest = Tpm2bDigest::new(digest_ha.digest()).ok_or(TpmRc::FAILURE)?;
        TpmuAttest::NvDigest(TpmsNvDigestCertifyInfo {
            index_name,
            nv_digest,
        })
    };

    let mut attest = TpmsAttest::new(attested);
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
    marshal_response_with_sessions(
        &responses::NVCertify {
            certify_info: Tpm2b(attest),
            signature,
        },
        &sessions,
        rsp_body,
    )
}

#[cfg(test)]
mod tests {
    use tpm2::commands::{NVCertify, NVDefineSpace, NVWrite, Startup};
    use tpm2::crypto::{
        CryptoError, EccCoordBuffer, EccPrivateKey, EccPublicKey, MAX_ECC_COORD_BYTES,
        MldsaPrivateKey, MldsaPublicKey, backend::Random, hash,
    };
    use tpm2::errors::{Position, TpmRc};
    use tpm2::{
        EntityHandle, Handle, Marshal, Name, NameBuf, NvHandle, ObjectHandle, Tpm2b, Tpm2bAuth,
        Tpm2bData, Tpm2bDigest, Tpm2bMaxNvBuffer, TpmEccCurve, TpmNt, TpmSu, TpmaNv, TpmaObject,
        TpmiAlgHash, TpmiMldsaParms, TpmsAttest, TpmsEccParms, TpmsNvPublic, TpmtEccScheme, TpmtHa,
        TpmuAttest,
    };
    use tpm2_client::sessions::PasswordSession;
    use tpm2_client::{ClientError, run_command, run_command_with_sessions};
    use tpm2_rustcrypto::RustCrypto;

    use crate::nv::ram_storage_mock::RamStorageMock;
    use crate::object::{LoadedObject, ObjectKey};
    use crate::platform::{EvictData, FixedSlots, Platform};
    use crate::state::{AuthBuf, State};
    use crate::{Engine, MAX_RESPONSE_SIZE};

    #[derive(Default)]
    struct DummyEvictData;
    impl EvictData for DummyEvictData {}

    #[derive(Default)]
    struct CryptoPlatform;

    impl Platform for CryptoPlatform {
        type Crypto = RustCrypto;
        type IndexData = RamStorageMock<{ crate::nv::nv_capacity::NV_MEMORY_SIZE as usize }>;
        type EvictData = DummyEvictData;
        type PcrState = ();
        type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;

        fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
            Ok(())
        }
    }

    fn sha256_name(data: &[u8]) -> NameBuf {
        let mut buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let ha = hash::<RustCrypto>(TpmiAlgHash::Sha256, &[data], &mut buf).unwrap();
        NameBuf::from(Name::Digest(ha))
    }

    #[test]
    fn nv_certify_signed_ecc_and_mldsa() {
        let mut platform = CryptoPlatform;
        let mut state = State::default();
        let mut engine = Engine::init(&mut platform, &mut state);
        let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
        run_command(
            &Startup {
                startup_type: TpmSu::Clear,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        let idx = Handle(0x0100_0030);
        static ZERO: [u8; 32] = [0u8; 32];
        let nv_h = NvHandle {
            handle: idx,
            digest: TpmtHa::Sha256(&ZERO),
        };
        run_command_with_sessions(
            &NVDefineSpace {
                auth_handle: Handle::RH_OWNER,
                auth: Tpm2bAuth::new(b"").unwrap(),
                public_info: Tpm2b(TpmsNvPublic {
                    nv_index: idx,
                    name_alg: TpmiAlgHash::Sha256,
                    attributes: TpmaNv::from(TpmNt::Ordinary)
                        | TpmaNv::OWNERWRITE
                        | TpmaNv::OWNERREAD,
                    auth_policy: Tpm2bDigest::new(b"").unwrap(),
                    data_size: 16,
                }),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        let payload = b"0123456789ABCDEF";
        run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_h,
                data: Tpm2bMaxNvBuffer::new(payload).unwrap(),
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        // Load ECC P-256 ECDSA signer and ML-DSA-44 signer directly into volatile state.
        let mut rng = <RustCrypto as Random>::Rng::default();
        let ecc_handle = Handle(0x8000_0001);
        let ecc_scheme = Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256));
        let ecc_priv =
            EccPrivateKey::<RustCrypto>::generate(&mut rng, TpmEccCurve::NistP256, ecc_scheme)
                .unwrap();
        let mut x_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
        let mut y_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
        let pt = ecc_priv.point(&mut x_buf, &mut y_buf).unwrap();
        let ecc_pub = EccPublicKey::<RustCrypto>::load(TpmEccCurve::NistP256, ecc_scheme, pt)
            .unwrap()
            .unwrap();
        let ecc_verify = EccPublicKey::<RustCrypto>::load(TpmEccCurve::NistP256, ecc_scheme, pt)
            .unwrap()
            .unwrap();
        engine
            .state
            .objects
            .insert(LoadedObject {
                handle: ecc_handle,
                hierarchy: Handle::RH_ENDORSEMENT,
                object_attributes: TpmaObject::SIGN_ENCRYPT
                    | TpmaObject::RESTRICTED
                    | TpmaObject::USER_WITH_AUTH,
                name_alg: Some(TpmiAlgHash::Sha256),
                name: sha256_name(b"ecc-ak"),
                qualified_name: sha256_name(b"ecc-ak-q"),
                auth_value: AuthBuf::from_slice(b"ecc-ak-pass\0").unwrap(),
                sequence: None,
                key: ObjectKey::Ecc {
                    parms: TpmsEccParms {
                        symmetric: None,
                        scheme: ecc_scheme,
                        curve_id: TpmEccCurve::NistP256,
                        kdf: None,
                    },
                    public: ecc_pub,
                    private: Some(ecc_priv),
                },
            })
            .unwrap();

        let mldsa_handle = Handle(0x8000_0002);
        let mldsa_priv =
            MldsaPrivateKey::<RustCrypto>::generate(&mut rng, TpmiMldsaParms::Mldsa44).unwrap();
        let mut mldsa_pk_buf = [0u8; TpmiMldsaParms::MAX_PUB_KEY_BYTES];
        let mldsa_pk = mldsa_priv.public(&mut mldsa_pk_buf).unwrap();
        let mldsa_pub = MldsaPublicKey::<RustCrypto>::load(TpmiMldsaParms::Mldsa44, mldsa_pk)
            .unwrap()
            .unwrap();
        let mldsa_verify = MldsaPublicKey::<RustCrypto>::load(TpmiMldsaParms::Mldsa44, mldsa_pk)
            .unwrap()
            .unwrap();
        engine
            .state
            .objects
            .insert(LoadedObject {
                handle: mldsa_handle,
                hierarchy: Handle::RH_ENDORSEMENT,
                object_attributes: TpmaObject::SIGN_ENCRYPT
                    | TpmaObject::RESTRICTED
                    | TpmaObject::USER_WITH_AUTH,
                name_alg: Some(TpmiAlgHash::Sha256),
                name: sha256_name(b"mldsa-ak"),
                qualified_name: sha256_name(b"mldsa-ak-q"),
                auth_value: AuthBuf::from_slice(b"mldsa-ak-pass").unwrap(),
                sequence: None,
                key: ObjectKey::Mldsa {
                    parms: TpmiMldsaParms::Mldsa44,
                    public: mldsa_pub,
                    private: Some(mldsa_priv),
                },
            })
            .unwrap();

        let wrong_pw = (PasswordSession::default(), PasswordSession::default());
        let err = run_command_with_sessions(
            &NVCertify {
                sign_handle: Some(ObjectHandle {
                    handle: ecc_handle,
                    digest: None,
                }),
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_h,
                qualifying_data: Tpm2bData::new(b"nonce1").unwrap(),
                in_scheme: None,
                size: 6,
                offset: 4,
            },
            wrong_pw,
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::AUTH_FAIL.with(Position::session(1)))
        );

        // 1. TPM_ST_ATTEST_NV (offset=4, size=6) signed by ECC P-256.
        let rsp = run_command_with_sessions(
            &NVCertify {
                sign_handle: Some(ObjectHandle {
                    handle: ecc_handle,
                    digest: None,
                }),
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_h,
                qualifying_data: Tpm2bData::new(b"nonce1").unwrap(),
                in_scheme: None,
                size: 6,
                offset: 4,
            },
            (
                PasswordSession::new(b"ecc-ak-pass").unwrap(),
                PasswordSession::default(),
            ),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        let attest = rsp.certify_info.0;
        match attest.attested {
            TpmuAttest::Nv(info) => {
                assert_eq!(info.offset, 4);
                assert_eq!(info.nv_contents.as_slice(), b"456789");
            }
            other => panic!("unexpected attested variant: {other:?}"),
        }
        let mut wire = [0u8; TpmsAttest::MAX_SIZE];
        let len = attest.marshal(&mut wire);
        let mut dig = [0u8; 32];
        let ha = hash::<RustCrypto>(TpmiAlgHash::Sha256, &[&wire[..len]], &mut dig).unwrap();
        assert!(
            ecc_verify
                .verify(ha.digest(), rsp.signature.unwrap())
                .unwrap()
        );

        // 2. TPM_ST_ATTEST_NV_DIGEST (size=0, offset=0) signed by pure ML-DSA-44
        //    (uses signer's nameAlg = SHA-256 per v185 errata §2.7).
        let mut expected_nv_digest = [0u8; 32];
        hash::<RustCrypto>(TpmiAlgHash::Sha256, &[payload], &mut expected_nv_digest).unwrap();
        let rsp = run_command_with_sessions(
            &NVCertify {
                sign_handle: Some(ObjectHandle {
                    handle: mldsa_handle,
                    digest: None,
                }),
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_h,
                qualifying_data: Tpm2bData::new(b"nonce2").unwrap(),
                in_scheme: None,
                size: 0,
                offset: 0,
            },
            (
                PasswordSession::new(b"mldsa-ak-pass\0").unwrap(),
                PasswordSession::default(),
            ),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        let attest = rsp.certify_info.0;
        match attest.attested {
            TpmuAttest::NvDigest(info) => {
                assert_eq!(info.nv_digest.as_slice(), &expected_nv_digest);
            }
            other => panic!("unexpected attested variant: {other:?}"),
        }
        let len = attest.marshal(&mut wire);
        assert!(
            mldsa_verify
                .verify_message(&[], &[&wire[..len]], rsp.signature.unwrap())
                .unwrap()
        );
    }

    #[test]
    fn nv_certify_signer_auth_enforcement() {
        let mut platform = CryptoPlatform;
        let mut state = State::default();
        let mut engine = Engine::init(&mut platform, &mut state);
        let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
        run_command(
            &Startup {
                startup_type: TpmSu::Clear,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        let idx = Handle(0x0100_0031);
        static ZERO: [u8; 32] = [0u8; 32];
        let nv_h = NvHandle {
            handle: idx,
            digest: TpmtHa::Sha256(&ZERO),
        };
        run_command_with_sessions(
            &NVDefineSpace {
                auth_handle: Handle::RH_OWNER,
                auth: Tpm2bAuth::new(b"").unwrap(),
                public_info: Tpm2b(TpmsNvPublic {
                    nv_index: idx,
                    name_alg: TpmiAlgHash::Sha256,
                    attributes: TpmaNv::from(TpmNt::Ordinary)
                        | TpmaNv::OWNERWRITE
                        | TpmaNv::OWNERREAD,
                    auth_policy: Tpm2bDigest::new(b"").unwrap(),
                    data_size: 8,
                }),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_h,
                data: Tpm2bMaxNvBuffer::new(b"12345678").unwrap(),
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        let mut rng = <RustCrypto as Random>::Rng::default();
        let ecc_scheme = Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256));
        let ecc_priv =
            EccPrivateKey::<RustCrypto>::generate(&mut rng, TpmEccCurve::NistP256, ecc_scheme)
                .unwrap();
        let mut x_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
        let mut y_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
        let pt = ecc_priv.point(&mut x_buf, &mut y_buf).unwrap();
        let ecc_pub_only = EccPublicKey::<RustCrypto>::load(TpmEccCurve::NistP256, ecc_scheme, pt)
            .unwrap()
            .unwrap();
        let ecc_pub_no_user =
            EccPublicKey::<RustCrypto>::load(TpmEccCurve::NistP256, ecc_scheme, pt)
                .unwrap()
                .unwrap();
        let ecc_pub_noda = EccPublicKey::<RustCrypto>::load(TpmEccCurve::NistP256, ecc_scheme, pt)
            .unwrap()
            .unwrap();

        // 1. Signer missing USER_WITH_AUTH returns AUTH_UNAVAILABLE even with matching empty auth.
        let no_user_handle = Handle(0x8000_0010);
        engine
            .state
            .objects
            .insert(LoadedObject {
                handle: no_user_handle,
                hierarchy: Handle::RH_ENDORSEMENT,
                object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::RESTRICTED,
                name_alg: Some(TpmiAlgHash::Sha256),
                name: sha256_name(b"no-user"),
                qualified_name: sha256_name(b"no-user-q"),
                auth_value: AuthBuf::default(),
                sequence: None,
                key: ObjectKey::Ecc {
                    parms: TpmsEccParms {
                        symmetric: None,
                        scheme: ecc_scheme,
                        curve_id: TpmEccCurve::NistP256,
                        kdf: None,
                    },
                    public: ecc_pub_no_user,
                    private: Some(ecc_priv),
                },
            })
            .unwrap();
        let err = run_command_with_sessions(
            &NVCertify {
                sign_handle: Some(ObjectHandle {
                    handle: no_user_handle,
                    digest: None,
                }),
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_h,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
                size: 4,
                offset: 0,
            },
            (PasswordSession::default(), PasswordSession::default()),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE));

        // 2. Public-only signer (private: None) returns AUTH_UNAVAILABLE even with USER_WITH_AUTH.
        let pub_only_handle = Handle(0x8000_0011);
        engine
            .state
            .objects
            .insert(LoadedObject {
                handle: pub_only_handle,
                hierarchy: Handle::RH_ENDORSEMENT,
                object_attributes: TpmaObject::SIGN_ENCRYPT
                    | TpmaObject::RESTRICTED
                    | TpmaObject::USER_WITH_AUTH,
                name_alg: Some(TpmiAlgHash::Sha256),
                name: sha256_name(b"pub-only"),
                qualified_name: sha256_name(b"pub-only-q"),
                auth_value: AuthBuf::default(),
                sequence: None,
                key: ObjectKey::Ecc {
                    parms: TpmsEccParms {
                        symmetric: None,
                        scheme: ecc_scheme,
                        curve_id: TpmEccCurve::NistP256,
                        kdf: None,
                    },
                    public: ecc_pub_only,
                    private: None,
                },
            })
            .unwrap();
        let err = run_command_with_sessions(
            &NVCertify {
                sign_handle: Some(ObjectHandle {
                    handle: pub_only_handle,
                    digest: None,
                }),
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_h,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
                size: 4,
                offset: 0,
            },
            (PasswordSession::default(), PasswordSession::default()),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::AUTH_UNAVAILABLE));

        // 3. NO_DA signer with non-empty auth_value returns BAD_AUTH + S1 on mismatch.
        let noda_handle = Handle(0x8000_0012);
        let noda_priv =
            EccPrivateKey::<RustCrypto>::generate(&mut rng, TpmEccCurve::NistP256, ecc_scheme)
                .unwrap();
        engine
            .state
            .objects
            .insert(LoadedObject {
                handle: noda_handle,
                hierarchy: Handle::RH_ENDORSEMENT,
                object_attributes: TpmaObject::SIGN_ENCRYPT
                    | TpmaObject::RESTRICTED
                    | TpmaObject::USER_WITH_AUTH
                    | TpmaObject::NO_DA,
                name_alg: Some(TpmiAlgHash::Sha256),
                name: sha256_name(b"noda"),
                qualified_name: sha256_name(b"noda-q"),
                auth_value: AuthBuf::from_slice(b"noda-secret").unwrap(),
                sequence: None,
                key: ObjectKey::Ecc {
                    parms: TpmsEccParms {
                        symmetric: None,
                        scheme: ecc_scheme,
                        curve_id: TpmEccCurve::NistP256,
                        kdf: None,
                    },
                    public: ecc_pub_noda,
                    private: Some(noda_priv),
                },
            })
            .unwrap();
        let err = run_command_with_sessions(
            &NVCertify {
                sign_handle: Some(ObjectHandle {
                    handle: noda_handle,
                    digest: None,
                }),
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_h,
                qualifying_data: Tpm2bData::new(b"").unwrap(),
                in_scheme: None,
                size: 4,
                offset: 0,
            },
            (
                PasswordSession::new(b"wrong").unwrap(),
                PasswordSession::default(),
            ),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1)))
        );
    }

    #[test]
    fn authorize_nv_handle_rejects_unexpected_handle_without_failure() {
        let mut platform = CryptoPlatform;
        let mut state = State::default();
        let mut engine = Engine::init(&mut platform, &mut state);
        let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
        run_command(
            &Startup {
                startup_type: TpmSu::Clear,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        let idx = Handle(0x0100_0031);
        run_command_with_sessions(
            &NVDefineSpace {
                auth_handle: Handle::RH_OWNER,
                auth: Tpm2bAuth::new(b"").unwrap(),
                public_info: Tpm2b(TpmsNvPublic {
                    nv_index: idx,
                    name_alg: TpmiAlgHash::Sha256,
                    attributes: TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
                    auth_policy: Tpm2bDigest::new(b"").unwrap(),
                    data_size: 4,
                }),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        let header = engine
            .nv_accessible_index_header(idx, Position::handle(2))
            .unwrap();
        let empty_auth = tpm2::TpmsAuthCommand {
            session_handle: Handle::RS_PW,
            nonce: tpm2::Tpm2bNonce::default(),
            session_attributes: tpm2::TpmaSession(0),
            hmac: Tpm2bAuth::default(),
        };
        let sessions = crate::session::ParsedSessions {
            tag: tpm2::TpmiStCommandTag::Sessions,
            auths: [empty_auth; crate::session::MAX_SESSIONS],
            count: 1,
        };
        assert_eq!(
            engine.authorize_nv_handle(
                &sessions,
                0,
                Handle(0x1100_0000),
                Position::handle(1),
                Some(&header),
                false,
            ),
            Err(TpmRc::VALUE.with(Position::handle(1)))
        );
        assert_eq!(
            engine.authorize_nv_handle(
                &sessions,
                0,
                Handle(0x1100_0000),
                Position::handle(2),
                None,
                true,
            ),
            Err(TpmRc::VALUE.with(Position::handle(2)))
        );
    }

    #[test]
    fn nv_certify_signed_curve25519_eddsa_and_hasheddsa() {
        let mut platform = CryptoPlatform;
        let mut state = State::default();
        let mut engine = Engine::init(&mut platform, &mut state);
        let mut rsp_buf = [0u8; MAX_RESPONSE_SIZE];
        run_command(
            &Startup {
                startup_type: TpmSu::Clear,
            },
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        let idx = Handle(0x0100_0031);
        static ZERO: [u8; 32] = [0u8; 32];
        let nv_h = NvHandle {
            handle: idx,
            digest: TpmtHa::Sha256(&ZERO),
        };
        run_command_with_sessions(
            &NVDefineSpace {
                auth_handle: Handle::RH_OWNER,
                auth: Tpm2bAuth::new(b"").unwrap(),
                public_info: Tpm2b(TpmsNvPublic {
                    nv_index: idx,
                    name_alg: TpmiAlgHash::Sha256,
                    attributes: TpmaNv::from(TpmNt::Ordinary)
                        | TpmaNv::OWNERWRITE
                        | TpmaNv::OWNERREAD,
                    auth_policy: Tpm2bDigest::new(b"").unwrap(),
                    data_size: 16,
                }),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        let payload = b"0123456789ABCDEF";
        run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_h,
                data: Tpm2bMaxNvBuffer::new(payload).unwrap(),
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();

        let mut rng = <RustCrypto as Random>::Rng::default();
        let mut x_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
        let mut y_buf: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];

        // Load Curve25519 HashEdDSA signer with SHA-256 nameAlg.
        let hasheddsa_handle = Handle(0x8000_0003);
        let hasheddsa_scheme = Some(TpmtEccScheme::HashEddsa);
        let hasheddsa_priv = EccPrivateKey::<RustCrypto>::generate(
            &mut rng,
            TpmEccCurve::Curve25519,
            hasheddsa_scheme,
        )
        .unwrap();
        let pt = hasheddsa_priv.point(&mut x_buf, &mut y_buf).unwrap();
        let hasheddsa_pub =
            EccPublicKey::<RustCrypto>::load(TpmEccCurve::Curve25519, hasheddsa_scheme, pt)
                .unwrap()
                .unwrap();
        let hasheddsa_verify =
            EccPublicKey::<RustCrypto>::load(TpmEccCurve::Curve25519, hasheddsa_scheme, pt)
                .unwrap()
                .unwrap();
        engine
            .state
            .objects
            .insert(LoadedObject {
                handle: hasheddsa_handle,
                hierarchy: Handle::RH_ENDORSEMENT,
                object_attributes: TpmaObject::SIGN_ENCRYPT
                    | TpmaObject::RESTRICTED
                    | TpmaObject::USER_WITH_AUTH,
                name_alg: Some(TpmiAlgHash::Sha256),
                name: sha256_name(b"hasheddsa-ak"),
                qualified_name: sha256_name(b"hasheddsa-ak-q"),
                auth_value: AuthBuf::default(),
                sequence: None,
                key: ObjectKey::Ecc {
                    parms: TpmsEccParms {
                        symmetric: None,
                        scheme: hasheddsa_scheme,
                        curve_id: TpmEccCurve::Curve25519,
                        kdf: None,
                    },
                    public: hasheddsa_pub,
                    private: Some(hasheddsa_priv),
                },
            })
            .unwrap();

        // Load Curve25519 pure EdDSA signer with SHA-256 nameAlg.
        let eddsa_handle = Handle(0x8000_0004);
        let eddsa_scheme = Some(TpmtEccScheme::Eddsa);
        let eddsa_priv =
            EccPrivateKey::<RustCrypto>::generate(&mut rng, TpmEccCurve::Curve25519, eddsa_scheme)
                .unwrap();
        let pt = eddsa_priv.point(&mut x_buf, &mut y_buf).unwrap();
        let eddsa_pub = EccPublicKey::<RustCrypto>::load(TpmEccCurve::Curve25519, eddsa_scheme, pt)
            .unwrap()
            .unwrap();
        let eddsa_verify =
            EccPublicKey::<RustCrypto>::load(TpmEccCurve::Curve25519, eddsa_scheme, pt)
                .unwrap()
                .unwrap();
        engine
            .state
            .objects
            .insert(LoadedObject {
                handle: eddsa_handle,
                hierarchy: Handle::RH_ENDORSEMENT,
                object_attributes: TpmaObject::SIGN_ENCRYPT
                    | TpmaObject::RESTRICTED
                    | TpmaObject::USER_WITH_AUTH,
                name_alg: Some(TpmiAlgHash::Sha256),
                name: sha256_name(b"eddsa-ak"),
                qualified_name: sha256_name(b"eddsa-ak-q"),
                auth_value: AuthBuf::default(),
                sequence: None,
                key: ObjectKey::Ecc {
                    parms: TpmsEccParms {
                        symmetric: None,
                        scheme: eddsa_scheme,
                        curve_id: TpmEccCurve::Curve25519,
                        kdf: None,
                    },
                    public: eddsa_pub,
                    private: Some(eddsa_priv),
                },
            })
            .unwrap();

        let two_pw = (PasswordSession::default(), PasswordSession::default());
        let mut wire = [0u8; TpmsAttest::MAX_SIZE];

        // 1. Curve25519 HashEdDSA digest-mode NV_Certify uses SHA-512 (64B) rather than nameAlg.
        let mut expected_sha512_digest = [0u8; 64];
        hash::<RustCrypto>(TpmiAlgHash::Sha512, &[payload], &mut expected_sha512_digest).unwrap();
        let rsp = run_command_with_sessions(
            &NVCertify {
                sign_handle: Some(ObjectHandle {
                    handle: hasheddsa_handle,
                    digest: None,
                }),
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_h,
                qualifying_data: Tpm2bData::new(b"nonce-hasheddsa").unwrap(),
                in_scheme: None,
                size: 0,
                offset: 0,
            },
            two_pw,
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        let attest = rsp.certify_info.0;
        match attest.attested {
            TpmuAttest::NvDigest(info) => {
                assert_eq!(info.nv_digest.as_slice().len(), 64);
                assert_eq!(info.nv_digest.as_slice(), &expected_sha512_digest);
            }
            other => panic!("unexpected attested variant: {other:?}"),
        }
        let len = attest.marshal(&mut wire);
        let mut attest_dig = [0u8; 64];
        let ha = hash::<RustCrypto>(TpmiAlgHash::Sha512, &[&wire[..len]], &mut attest_dig).unwrap();
        assert!(
            hasheddsa_verify
                .verify(ha.digest(), rsp.signature.unwrap())
                .unwrap()
        );

        // 2. Curve25519 pure EdDSA digest-mode NV_Certify keeps using signer's nameAlg (SHA-256).
        let mut expected_sha256_digest = [0u8; 32];
        hash::<RustCrypto>(TpmiAlgHash::Sha256, &[payload], &mut expected_sha256_digest).unwrap();
        let rsp = run_command_with_sessions(
            &NVCertify {
                sign_handle: Some(ObjectHandle {
                    handle: eddsa_handle,
                    digest: None,
                }),
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_h,
                qualifying_data: Tpm2bData::new(b"nonce-eddsa").unwrap(),
                in_scheme: None,
                size: 0,
                offset: 0,
            },
            two_pw,
            &mut engine,
            &mut rsp_buf,
        )
        .unwrap();
        let attest = rsp.certify_info.0;
        match attest.attested {
            TpmuAttest::NvDigest(info) => {
                assert_eq!(info.nv_digest.as_slice().len(), 32);
                assert_eq!(info.nv_digest.as_slice(), &expected_sha256_digest);
            }
            other => panic!("unexpected attested variant: {other:?}"),
        }
        let len = attest.marshal(&mut wire);
        assert!(
            eddsa_verify
                .verify_message(&[&wire[..len]], rsp.signature.unwrap())
                .unwrap()
        );
    }
}
