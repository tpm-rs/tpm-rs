//! Handlers for the 10 Standard-tier Non-Volatile (NV) Storage commands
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

use tpm2::commands::{
    NVDefineSpace, NVExtend, NVIncrement, NVRead, NVReadLock, NVReadPublic, NVSetBits,
    NVUndefineSpace, NVWrite, NVWriteLock, responses,
};
use tpm2::crypto::{Crypto, check_hash_supported, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::limits::MAX_NV_BUFFER_SIZE;
use tpm2::{
    Handle, Locality, Name, Tpm2bAuth, Tpm2bDigest, Tpm2bMaxNvBuffer, Tpm2bNvPublic, TpmHt, TpmNt,
    TpmaNv, TpmiAlgHash, TpmiStCommandTag, TpmsNvPublic, Unmarshal, UnmarshalCommand,
};

use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::nv::index::{
    MAX_ORDERLY_COUNT, NvIndexHeader, index_type, nv_read_access_checks, nv_write_access_checks,
    validate_nv_public_attributes,
};
use crate::nv::record::{NV_INDEX_HEADER_BUF_SIZE, NvIndexRecord, encode_nv_index_header};
use crate::nv::{IndexState, StorageError, nv_capacity, orderly_ram};
use crate::object_validation::unmarshal_tpm2b;
use crate::platform::Platform;
use crate::session::{
    ParsedSessions, marshal_empty_response_with_sessions, marshal_response_with_sessions,
    parse_sessions, strip_trailing_zeros,
};

/// Resolves `auth_handle` (H1) and `nv_index` (H2) in handle order and parses
/// and validates the single authorization session before command parameters are
/// unmarshaled (Part 3 §5.4–§5.5).
fn resolve_nv_handles_and_sessions<'a, P: Platform>(
    engine: &Engine<'_, P>,
    tag: TpmiStCommandTag,
    body: &mut &'a [u8],
    raw_handles: [Handle; 2],
) -> Result<(ParsedSessions<'a>, Option<NvIndexHeader>, NvIndexHeader), TpmRc> {
    let [auth_handle, nv_index] = raw_handles;
    engine.check_nv_hierarchy_enabled(auth_handle, Position::handle(1))?;
    let (auth_header, header) =
        if auth_handle == nv_index && auth_handle.handle_type() == Some(TpmHt::NVIndex) {
            (
                None,
                engine.nv_accessible_index_header(auth_handle, Position::handle(1))?,
            )
        } else {
            let auth_header = (auth_handle.handle_type() == Some(TpmHt::NVIndex))
                .then(|| engine.nv_accessible_index_header(auth_handle, Position::handle(1)))
                .transpose()?;
            let header = engine.nv_accessible_index_header(nv_index, Position::handle(2))?;
            (auth_header, header)
        };
    let sessions = parse_sessions(tag, body, 1, &engine.state.sessions)?;
    Ok((sessions, auth_header, header))
}

/// Resolves `auth_handle` (H1) and `nv_index` (H2) in handle order, parses
/// and validates the single authorization session, and verifies `auth_handle`'s
/// authorization before command parameters are unmarshaled (Part 3 §5.4–§5.6).
fn resolve_and_authorize_nv<'a, P: Platform>(
    engine: &Engine<'_, P>,
    tag: TpmiStCommandTag,
    body: &mut &'a [u8],
    raw_handles: [Handle; 2],
    write: bool,
) -> Result<(ParsedSessions<'a>, NvIndexHeader), TpmRc> {
    let [auth_handle, _] = raw_handles;
    let (sessions, auth_header, header) =
        resolve_nv_handles_and_sessions(engine, tag, body, raw_handles)?;
    engine.authorize_nv_handle(
        &sessions,
        0,
        auth_handle,
        Position::handle(1),
        Some(auth_header.as_ref().unwrap_or(&header)),
        write,
    )?;
    Ok((sessions, header))
}

/// Unmarshals and validates `TPM2B_NV_PUBLIC` in strict wire order
/// (Part 2 §9.27, §9.31, §13.6; Part 3 §5.8.2): checks `nvIndex` handle type,
/// then `nameAlg` backend support (`TPM_RC_HASH + pos`) before reading
/// `attributes`, `authPolicy`, and `dataSize`.
fn unmarshal_and_validate_nv_public<'a, C: Crypto>(
    src: &mut &'a [u8],
    pos: Position,
) -> Result<Tpm2bNvPublic<'a>, TpmRc> {
    unmarshal_tpm2b(src, pos, |buf| {
        let nv_index = Handle::unmarshal(buf).map_err(|e| e.with(pos))?;
        if nv_index.handle_type() != Some(TpmHt::NVIndex) {
            return Err(TpmRc::VALUE.with(pos));
        }
        let name_alg = TpmiAlgHash::unmarshal(buf).map_err(|e| e.with(pos))?;
        check_hash_supported::<C>(name_alg)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.with(pos)))?;
        let attributes = TpmaNv::unmarshal(buf).map_err(|e| e.with(pos))?;
        let auth_policy = Tpm2bDigest::unmarshal(buf).map_err(|e| e.with(pos))?;
        let data_size = u16::unmarshal(buf).map_err(|e| e.with(pos))?;
        Ok(TpmsNvPublic {
            nv_index,
            name_alg,
            attributes,
            auth_policy,
            data_size,
        })
    })
}

/// Handles `TPM2_NV_DefineSpace` (Part 3, Section 31.3).
pub(crate) fn nv_define_space<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = NVDefineSpace::unmarshal_handles(&mut body)?;
    let auth_handle = raw_handles[0];
    engine.check_nv_hierarchy_enabled(auth_handle, Position::handle(1))?;
    let sessions = parse_sessions(tag, &mut body, 1, &engine.state.sessions)?;
    engine.authorize_nv_handle(&sessions, 0, auth_handle, Position::handle(1), None, true)?;

    // Unmarshal and validate command parameters in strict wire order
    // (P1: `auth`, P2: `publicInfo`, Part 3 §5.8.2).
    let auth = Tpm2bAuth::unmarshal(&mut body).map_err(|e| e.with(Position::parameter(1)))?;
    let public_info =
        unmarshal_and_validate_nv_public::<P::Crypto>(&mut body, Position::parameter(2))?;
    if !body.is_empty() {
        return Err(TpmRc::SIZE.to_rc());
    }

    let nv_public = &public_info.0;
    validate_nv_public_attributes::<P>(
        nv_public,
        auth_handle,
        auth.as_slice(),
        engine.state.nv.clear.ph_enable_nv,
    )?;

    let nv_index = nv_public.nv_index;
    {
        let storage = &engine.state.nv.index;
        match storage.get_metadata(nv_index.0) {
            Ok(_) => return Err(TpmRc::NV_DEFINED),
            Err(StorageError::AccessDenied) => {}
            Err(StorageError::Unavailable) => return Err(TpmRc::NV_UNAVAILABLE),
            Err(StorageError::RateLimited) => return Err(TpmRc::NV_RATE),
            Err(StorageError::HardwareError | StorageError::OutOfBounds) => {
                return Err(TpmRc::FAILURE);
            }
        }
        let usage = nv_capacity::scan(storage).map_err(|_| TpmRc::FAILURE)?;
        if !usage.can_define_index(nv_public.attributes.bits(), nv_public.data_size) {
            return Err(TpmRc::NV_SPACE);
        }
    }

    let stripped_auth = Tpm2bAuth::new(strip_trailing_zeros(auth.as_slice()))
        .ok_or_else(|| TpmRc::SIZE.with(Position::parameter(1)))?;
    let mut header_buf = Zeroizing::new([0u8; NV_INDEX_HEADER_BUF_SIZE]);
    let header_len = encode_nv_index_header(&stripped_auth, &public_info, &mut *header_buf)?;
    let total_size = u16::try_from(header_len + usize::from(nv_public.data_size))
        .map_err(|_| TpmRc::SIZE.to_rc())?;

    let storage = &mut engine.state.nv.index;
    if let Err(err) = storage.define_space(nv_index.0, total_size, nv_public.attributes.bits()) {
        return Err(match err {
            StorageError::OutOfBounds => TpmRc::NV_SPACE,
            StorageError::AccessDenied => TpmRc::NV_DEFINED,
            StorageError::Unavailable => TpmRc::NV_UNAVAILABLE,
            StorageError::RateLimited => TpmRc::NV_RATE,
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
    // `define_space` already zeroes the payload; only non-orderly indices need
    // their initial payload set to `0xFF`.
    if nv_public.data_size > 0 && !nv_public.attributes.contains(TpmaNv::ORDERLY) {
        const CHUNK_SIZE: usize = 64;
        let init = [0xFFu8; CHUNK_SIZE];
        let total_data = usize::from(nv_public.data_size);
        let mut pos = 0usize;
        while pos < total_data {
            let chunk_len = (total_data - pos).min(CHUNK_SIZE);
            let write_off = (header_len as u16)
                .checked_add(pos as u16)
                .ok_or(TpmRc::FAILURE)?;
            if storage
                .write_item(nv_index.0, write_off, &init[..chunk_len])
                .is_err()
            {
                let _ = storage.undefine_space(nv_index.0);
                return Err(TpmRc::FAILURE);
            }
            pos += chunk_len;
        }
    }

    if nv_public.attributes.contains(TpmaNv::ORDERLY)
        && let Err(err) = orderly_ram::save(&mut engine.state.nv.index)
    {
        if engine.state.nv.index.undefine_space(nv_index.0).is_err() {
            return Err(TpmRc::FAILURE);
        }
        return Err(match err {
            StorageError::OutOfBounds => TpmRc::NV_SPACE,
            StorageError::Unavailable => TpmRc::NV_UNAVAILABLE,
            StorageError::RateLimited => TpmRc::NV_RATE,
            StorageError::AccessDenied | StorageError::HardwareError => TpmRc::FAILURE,
        });
    }

    marshal_empty_response_with_sessions(&sessions, rsp_body)
}

/// Handles `TPM2_NV_UndefineSpace` (Part 3, Section 31.4).
pub(crate) fn nv_undefine_space<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = NVUndefineSpace::unmarshal_handles(&mut body)?;
    let [auth_handle, nv_index] = raw_handles;
    engine.check_nv_hierarchy_enabled(auth_handle, Position::handle(1))?;
    let header = engine.nv_accessible_index_header(nv_index, Position::handle(2))?;
    let sessions = parse_sessions(tag, &mut body, 1, &engine.state.sessions)?;
    engine.authorize_nv_handle(&sessions, 0, auth_handle, Position::handle(1), None, true)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: NVUndefineSpace<'_> = unmarshal_command(&handles, body)?;

    if cmd.auth_handle == Handle::RH_OWNER && header.attributes.contains(TpmaNv::PLATFORMCREATE) {
        return Err(TpmRc::NV_AUTHORIZATION);
    }
    if header.attributes.contains(TpmaNv::POLICY_DELETE) {
        return Err(TpmRc::ATTRIBUTES.with(Position::handle(2)));
    }

    engine.nv_delete_index(cmd.nv_index.handle, &header)?;
    marshal_empty_response_with_sessions(&sessions, rsp_body)
}

/// Handles `TPM2_NV_ReadPublic` (Part 3, Section 31.6).
pub(crate) fn nv_read_public<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = NVReadPublic::unmarshal_handles(&mut body)?;
    let nv_index = raw_handles[0];

    let storage = &engine.state.nv.index;
    let meta = storage.get_metadata(nv_index.0).map_err(|err| match err {
        StorageError::AccessDenied => TpmRc::HANDLE.with(Position::handle(1)),
        StorageError::Unavailable => TpmRc::NV_UNAVAILABLE,
        StorageError::RateLimited => TpmRc::NV_RATE,
        StorageError::HardwareError | StorageError::OutOfBounds => TpmRc::FAILURE,
    })?;
    let read_len = usize::from(meta.data_size).min(NV_INDEX_HEADER_BUF_SIZE);
    let mut read_buf = Zeroizing::new([0u8; NV_INDEX_HEADER_BUF_SIZE]);
    storage
        .read_item(nv_index.0, 0, &mut read_buf[..read_len])
        .map_err(|_| TpmRc::FAILURE)?;
    let record = NvIndexRecord::decode(&read_buf[..read_len])?;
    let enabled = if record.public.attributes.contains(TpmaNv::PLATFORMCREATE) {
        engine.state.nv.clear.ph_enable_nv
    } else {
        engine.state.nv.clear.sh_enable
    };
    if !enabled {
        return Err(TpmRc::HANDLE.with(Position::handle(1)));
    }

    let sessions = parse_sessions(tag, &mut body, 0, &engine.state.sessions)?;
    let handles = to_entity_handles(raw_handles);
    let _cmd: NVReadPublic<'_> = unmarshal_command(&handles, body)?;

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

/// Handles `TPM2_NV_Write` (Part 3, Section 31.7).
pub(crate) fn nv_write<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = NVWrite::unmarshal_handles(&mut body)?;
    let (sessions, header) = resolve_and_authorize_nv(engine, tag, &mut body, raw_handles, true)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: NVWrite<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;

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

/// Handles `TPM2_NV_Increment` (Part 3, Section 31.8).
pub(crate) fn nv_increment<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = NVIncrement::unmarshal_handles(&mut body)?;
    let (sessions, header) = resolve_and_authorize_nv(engine, tag, &mut body, raw_handles, true)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: NVIncrement<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;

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

    // Spec Bug 7 / Part 1 §34.2.6.3: persist orderly RAM when low bits roll over to 0
    // (initial writes on `!WRITTEN` are already saved by `nv_write_index_data`).
    if header.attributes.contains(TpmaNv::WRITTEN)
        && header.attributes.contains(TpmaNv::ORDERLY)
        && (counter_val & MAX_ORDERLY_COUNT) == 0
    {
        orderly_ram::save(&mut engine.state.nv.index).map_err(|_| TpmRc::FAILURE)?;
    }

    marshal_empty_response_with_sessions(&sessions, rsp_body)
}

/// Handles `TPM2_NV_Extend` (Part 3, Section 31.9).
pub(crate) fn nv_extend<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = NVExtend::unmarshal_handles(&mut body)?;
    let (sessions, header) = resolve_and_authorize_nv(engine, tag, &mut body, raw_handles, true)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: NVExtend<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;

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

/// Handles `TPM2_NV_SetBits` (Part 3, Section 31.10).
pub(crate) fn nv_set_bits<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = NVSetBits::unmarshal_handles(&mut body)?;
    let (sessions, header) = resolve_and_authorize_nv(engine, tag, &mut body, raw_handles, true)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: NVSetBits<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;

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

/// Handles `TPM2_NV_WriteLock` (Part 3, Section 31.11).
pub(crate) fn nv_write_lock<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = NVWriteLock::unmarshal_handles(&mut body)?;
    let (sessions, header) = resolve_and_authorize_nv(engine, tag, &mut body, raw_handles, true)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: NVWriteLock<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;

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
        Err(TpmRc::NV_LOCKED) => {}
        Err(rc) => return Err(rc),
    }

    marshal_empty_response_with_sessions(&sessions, rsp_body)
}

/// Handles `TPM2_NV_Read` (Part 3, Section 31.13).
pub(crate) fn nv_read<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = NVRead::unmarshal_handles(&mut body)?;
    let (sessions, auth_header, header) =
        resolve_nv_handles_and_sessions(engine, tag, &mut body, raw_handles)?;
    let [auth_handle, nv_index] = raw_handles;
    // Part 3 §31.1: checking `TPMA_NV_WRITTEN` on self-authorized `NV_Read`
    // precedes verifying the NV Index `authValue` (returning `NV_UNINITIALIZED`
    // without triggering DA), while preserving `AUTH_UNAVAILABLE` when `AUTHREAD`
    // is clear or for unsupported PIN indices.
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
        &sessions,
        0,
        auth_handle,
        Position::handle(1),
        Some(auth_header.as_ref().unwrap_or(&header)),
        false,
    )?;
    let handles = to_entity_handles(raw_handles);
    let cmd: NVRead<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;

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
    let read_off = header
        .metadata_size
        .checked_add(cmd.offset)
        .ok_or(TpmRc::FAILURE)?;
    engine
        .state
        .nv
        .index
        .read_item(nv_index.0, read_off, &mut read_data[..len])
        .map_err(|_| TpmRc::FAILURE)?;

    let data = Tpm2bMaxNvBuffer::new(&read_data[..len]).ok_or(TpmRc::FAILURE)?;
    marshal_response_with_sessions(&responses::NVRead { data }, &sessions, rsp_body)
}

/// Handles `TPM2_NV_ReadLock` (Part 3, Section 31.14).
pub(crate) fn nv_read_lock<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = NVReadLock::unmarshal_handles(&mut body)?;
    let (sessions, header) = resolve_and_authorize_nv(engine, tag, &mut body, raw_handles, false)?;
    let handles = to_entity_handles(raw_handles);
    let cmd: NVReadLock<'_> = unmarshal_command(&handles, body)?;

    let auth_handle = cmd.auth_handle.handle();
    let nv_index = cmd.nv_index.handle;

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

#[cfg(test)]
mod tests {
    use tpm2::commands::{NVDefineSpace, Startup};
    use tpm2::crypto::{CryptoError, backend::Random};
    use tpm2::errors::{Position, TpmRc};
    use tpm2::{Handle, Tpm2b, Tpm2bAuth, Tpm2bDigest, TpmSu, TpmaNv, TpmiAlgHash, TpmsNvPublic};
    use tpm2_boringssl::BoringSsl as CryptoBackend;
    use tpm2_client::run_command;
    use tpm2_client::run_command_with_sessions;
    use tpm2_client::sessions::PasswordSession;

    use crate::nv::ram_storage_mock::RamStorageMock;
    use crate::object::LoadedObject;
    use crate::platform::{FixedSlots, Platform};
    use crate::state::{Session, State};
    use crate::{Engine, MAX_RESPONSE_SIZE};

    #[derive(Default)]
    struct CryptoPlatform;

    impl Platform for CryptoPlatform {
        type Crypto = CryptoBackend;
        type IndexData = RamStorageMock<{ crate::nv::nv_capacity::NV_MEMORY_SIZE as usize }>;
        type PcrState = ();
        type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 0>;
        type SessionSlots = FixedSlots<Session, 0>;

        fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
            Ok(())
        }

        fn time_ms(&self) -> u64 {
            0
        }

        fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
            Ok(())
        }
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
}
