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
    Handle, Locality, Marshal, Name, Tpm2b, Tpm2bAuth, Tpm2bDigest, Tpm2bMaxNvBuffer, TpmGenerated,
    TpmNt, TpmaNv, TpmiAlgHash, TpmiStCommandTag, TpmsAttest, TpmsNvCertifyInfo,
    TpmsNvDigestCertifyInfo, TpmuAttest, Unmarshal,
};

use crate::Engine;
use crate::attest::{attest_hash_alg, map_crypto_err, resolve_attest_scheme, sig_scheme_hash};
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{HandleKind, check_handle, unmarshal_command, unmarshal_handles};
use crate::nv::index::{
    MAX_NV_INDEX_SIZE, MAX_ORDERLY_COUNT, index_type, nv_read_access_checks,
    nv_write_access_checks, validate_nv_public_attributes,
};
use crate::nv::record::{NV_INDEX_HEADER_BUF_SIZE, NvIndexRecord, encode_nv_index_header};
use crate::nv::{IndexState, StorageError, nv_capacity, orderly_ram};
use crate::platform::Platform;
use crate::session::{
    marshal_empty_response_with_sessions, marshal_response_with_sessions, parse_sessions,
    strip_trailing_zeros, verify_password_auth,
};

/// Handles `TPM2_NV_DefineSpace` (Part 3, Section 31.2).
pub(crate) fn nv_define_space<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handles = unmarshal_handles::<1>(&mut body)?;
    check_handle(
        handles[0].handle(),
        HandleKind::RhProvision,
        Position::handle(1),
    )?;
    let sessions = parse_sessions(tag, &mut body)?;
    let cmd: NVDefineSpace<'_> = unmarshal_command(&handles, body)?;
    engine.authorize_nv_handle(&sessions, 0, cmd.auth_handle, None, true)?;

    let nv_public = &cmd.public_info.0;
    validate_nv_public_attributes::<P>(
        nv_public,
        cmd.auth_handle,
        cmd.auth.as_slice(),
        engine.state.nv.clear.ph_enable_nv,
    )?;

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
    if !nv_public.attributes.contains(TpmaNv::ORDERLY) && nv_public.data_size > 0 {
        let erased = [0xFFu8; MAX_NV_INDEX_SIZE as usize];
        let len = usize::from(nv_public.data_size).min(erased.len());
        if storage
            .write_item(nv_index.0, header_len as u16, &erased[..len])
            .is_err()
        {
            let _ = storage.undefine_space(nv_index.0);
            return Err(TpmRc::FAILURE);
        }
    }

    if nv_public.attributes.contains(TpmaNv::ORDERLY) {
        orderly_ram::save(&mut engine.state.nv.index).map_err(|_| TpmRc::FAILURE)?;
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
    let handles = unmarshal_handles::<2>(&mut body)?;
    check_handle(
        handles[0].handle(),
        HandleKind::RhProvision,
        Position::handle(1),
    )?;
    check_handle(
        handles[1].handle(),
        HandleKind::RhNvIndex,
        Position::handle(2),
    )?;
    let sessions = parse_sessions(tag, &mut body)?;
    let cmd: NVUndefineSpace<'_> = unmarshal_command(&handles, body)?;

    let nv_index = cmd.nv_index.handle;
    let header = engine.nv_accessible_index_header(nv_index, Position::handle(2))?;
    engine.authorize_nv_handle(&sessions, 0, cmd.auth_handle, None, true)?;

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
    let handles = unmarshal_handles::<1>(&mut body)?;
    check_handle(
        handles[0].handle(),
        HandleKind::RhNvIndex,
        Position::handle(1),
    )?;
    let sessions = parse_sessions(tag, &mut body)?;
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
    .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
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
    let handles = unmarshal_handles::<2>(&mut body)?;
    check_handle(
        handles[0].handle(),
        HandleKind::RhNvAuth,
        Position::handle(1),
    )?;
    check_handle(
        handles[1].handle(),
        HandleKind::RhNvIndex,
        Position::handle(2),
    )?;
    let sessions = parse_sessions(tag, &mut body)?;
    let cmd: NVWrite<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;
    let header = engine.nv_accessible_index_header(nv_index, Position::handle(2))?;
    engine.authorize_nv_handle(&sessions, 0, auth_handle, Some(&header), true)?;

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
    let handles = unmarshal_handles::<2>(&mut body)?;
    check_handle(
        handles[0].handle(),
        HandleKind::RhNvAuth,
        Position::handle(1),
    )?;
    check_handle(
        handles[1].handle(),
        HandleKind::RhNvIndex,
        Position::handle(2),
    )?;
    let sessions = parse_sessions(tag, &mut body)?;
    let cmd: NVIncrement<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;
    let header = engine.nv_accessible_index_header(nv_index, Position::handle(2))?;
    engine.authorize_nv_handle(&sessions, 0, auth_handle, Some(&header), true)?;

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
    let handles = unmarshal_handles::<2>(&mut body)?;
    check_handle(
        handles[0].handle(),
        HandleKind::RhNvAuth,
        Position::handle(1),
    )?;
    check_handle(
        handles[1].handle(),
        HandleKind::RhNvIndex,
        Position::handle(2),
    )?;
    let sessions = parse_sessions(tag, &mut body)?;
    let cmd: NVExtend<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;
    let header = engine.nv_accessible_index_header(nv_index, Position::handle(2))?;
    engine.authorize_nv_handle(&sessions, 0, auth_handle, Some(&header), true)?;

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
    .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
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
    let handles = unmarshal_handles::<2>(&mut body)?;
    check_handle(
        handles[0].handle(),
        HandleKind::RhNvAuth,
        Position::handle(1),
    )?;
    check_handle(
        handles[1].handle(),
        HandleKind::RhNvIndex,
        Position::handle(2),
    )?;
    let sessions = parse_sessions(tag, &mut body)?;
    let cmd: NVSetBits<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;
    let header = engine.nv_accessible_index_header(nv_index, Position::handle(2))?;
    engine.authorize_nv_handle(&sessions, 0, auth_handle, Some(&header), true)?;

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
    let handles = unmarshal_handles::<2>(&mut body)?;
    check_handle(
        handles[0].handle(),
        HandleKind::RhNvAuth,
        Position::handle(1),
    )?;
    check_handle(
        handles[1].handle(),
        HandleKind::RhNvIndex,
        Position::handle(2),
    )?;
    let sessions = parse_sessions(tag, &mut body)?;
    let cmd: NVWriteLock<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;
    let header = engine.nv_accessible_index_header(nv_index, Position::handle(2))?;
    engine.authorize_nv_handle(&sessions, 0, auth_handle, Some(&header), true)?;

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
    let handles = unmarshal_handles::<2>(&mut body)?;
    check_handle(
        handles[0].handle(),
        HandleKind::RhNvAuth,
        Position::handle(1),
    )?;
    check_handle(
        handles[1].handle(),
        HandleKind::RhNvIndex,
        Position::handle(2),
    )?;
    let sessions = parse_sessions(tag, &mut body)?;
    let cmd: NVRead<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;
    let header = engine.nv_accessible_index_header(nv_index, Position::handle(2))?;
    engine.authorize_nv_handle(&sessions, 0, auth_handle, Some(&header), false)?;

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
    let handles = unmarshal_handles::<2>(&mut body)?;
    check_handle(
        handles[0].handle(),
        HandleKind::RhNvAuth,
        Position::handle(1),
    )?;
    check_handle(
        handles[1].handle(),
        HandleKind::RhNvIndex,
        Position::handle(2),
    )?;
    let sessions = parse_sessions(tag, &mut body)?;
    let cmd: NVReadLock<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;
    let header = engine.nv_accessible_index_header(nv_index, Position::handle(2))?;
    engine.authorize_nv_handle(&sessions, 0, auth_handle, Some(&header), false)?;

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
    let handles = unmarshal_handles::<3>(&mut body)?;
    check_handle(
        handles[0].handle(),
        HandleKind::DhObjectOrNull,
        Position::handle(1),
    )?;
    check_handle(
        handles[1].handle(),
        HandleKind::RhNvAuth,
        Position::handle(2),
    )?;
    check_handle(
        handles[2].handle(),
        HandleKind::RhNvIndex,
        Position::handle(3),
    )?;
    let sessions = parse_sessions(tag, &mut body)?;
    let cmd: NVCertify<'_> = unmarshal_command(&handles, body)?;

    let sign_handle = cmd.sign_handle.map(|h| h.handle);
    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;

    // 1. Resolve signer and accessible NV Index in handle order.
    let signer = match sign_handle {
        None => None,
        Some(h) => Some(engine.resolve_object(h, Position::handle(1))?),
    };
    let header = engine.nv_accessible_index_header(nv_index, Position::handle(3))?;

    // 2. Authorize `signHandle` (session 1) and `authHandle` (session 2).
    //    Per Part 1 §18.2 / Part 3 §18.4, both `@signHandle` (even when
    //    `TPM_RH_NULL`) and `@authHandle` require an authorization session.
    let Some(sign_auth) = sessions.as_slice().first() else {
        return Err(TpmRc::AUTH_MISSING);
    };
    if !verify_password_auth(sign_auth, &[]) {
        return Err(TpmRc::AUTH_FAIL.with(Position::session(1)));
    }
    engine.authorize_nv_handle(&sessions, 1, auth_handle, Some(&header), false)?;

    // 2. Validate signing key and scheme before NV access checks.
    let actual_scheme = resolve_attest_scheme(
        signer,
        cmd.in_scheme,
        Position::handle(1),
        Position::parameter(2),
    )?;

    // 3. NV read access and range checks.
    nv_read_access_checks(auth_handle, nv_index, header.attributes)?;
    if u32::from(cmd.size) + u32::from(cmd.offset) > u32::from(header.data_size) {
        return Err(TpmRc::NV_RANGE);
    }
    if usize::from(cmd.size) > MAX_NV_BUFFER_SIZE {
        return Err(TpmRc::VALUE.with(Position::parameter(3)));
    }

    // 4. Compute NV Index Name from its stored `TPMS_NV_PUBLIC`.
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
        .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
    let index_name = Name::Digest(name_ha);

    // 5. Build attestation header and body (`TPM_ST_ATTEST_NV` or `TPM_ST_ATTEST_NV_DIGEST`).
    let attest_header = engine.compute_attest_fields(signer, actual_scheme, cmd.qualifying_data)?;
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
            None => cmd.in_scheme.and_then(sig_scheme_hash),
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
            .map_err(|e| map_crypto_err(e, TpmRc::HASH.to_rc()))?;
        let nv_digest = Tpm2bDigest::new(digest_ha.digest()).ok_or(TpmRc::FAILURE)?;
        TpmuAttest::NvDigest(TpmsNvDigestCertifyInfo {
            index_name,
            nv_digest,
        })
    };

    let attest = TpmsAttest {
        magic: TpmGenerated,
        qualified_signer: attest_header.qualified_signer,
        extra_data: attest_header.extra_data,
        clock_info: attest_header.clock_info,
        firmware_version: attest_header.firmware_version,
        attested,
    };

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
    use tpm2::{
        EntityHandle, Handle, Marshal, Name, NvHandle, ObjectHandle, Tpm2b, Tpm2bAuth, Tpm2bData,
        Tpm2bDigest, Tpm2bMaxNvBuffer, TpmEccCurve, TpmNt, TpmSu, TpmaNv, TpmaObject, TpmiAlgHash,
        TpmiMldsaParms, TpmsAttest, TpmsEccParms, TpmsNvPublic, TpmtEccScheme, TpmtHa, TpmuAttest,
    };
    use tpm2_client::sessions::PasswordSession;
    use tpm2_client::{run_command, run_command_with_sessions};
    use tpm2_rustcrypto::RustCrypto;

    use crate::nv::ram_storage_mock::RamStorageMock;
    use crate::object::{LoadedObject, NameBuf, ObjectKey};
    use crate::platform::{EvictData, Platform};
    use crate::state::State;
    use crate::{Engine, MAX_RESPONSE_SIZE};

    #[derive(Default)]
    struct DummyEvictData;
    impl EvictData for DummyEvictData {}

    #[derive(Default)]
    struct CryptoPlatform;

    impl Platform for CryptoPlatform {
        type Crypto = RustCrypto;
        type IndexData = RamStorageMock<16384>;
        type EvictData = DummyEvictData;

        fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
            Ok(())
        }
    }

    fn sha256_name(data: &[u8]) -> NameBuf {
        let mut buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let ha = hash::<RustCrypto>(TpmiAlgHash::Sha256, &[data], &mut buf).unwrap();
        NameBuf::from_name(Name::Digest(ha))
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
                object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::RESTRICTED,
                name_alg: Some(TpmiAlgHash::Sha256),
                name: sha256_name(b"ecc-ak"),
                qualified_name: sha256_name(b"ecc-ak-q"),
                is_sequence: false,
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
                object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::RESTRICTED,
                name_alg: Some(TpmiAlgHash::Sha256),
                name: sha256_name(b"mldsa-ak"),
                qualified_name: sha256_name(b"mldsa-ak-q"),
                is_sequence: false,
                key: ObjectKey::Mldsa {
                    parms: TpmiMldsaParms::Mldsa44,
                    public: mldsa_pub,
                    private: Some(mldsa_priv),
                },
            })
            .unwrap();

        let two_pw = (PasswordSession::default(), PasswordSession::default());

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
            two_pw,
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
            two_pw,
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
}
