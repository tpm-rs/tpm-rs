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
    Handle, Locality, Marshal, Name, Tpm2b, Tpm2bAuth, Tpm2bDigest, Tpm2bMaxNvBuffer,
    Tpm2bNvPublic, TpmGenerated, TpmHt, TpmNt, TpmaNv, TpmiAlgHash, TpmiStCommandTag, TpmsAttest,
    TpmsNvCertifyInfo, TpmsNvDigestCertifyInfo, TpmsNvPublic, TpmuAttest, Unmarshal,
};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::attest::{
    attest_hash_alg, check_hash_supported, map_crypto_err, resolve_attest_scheme, sig_scheme_hash,
};
use crate::handler::session::{
    ParsedSessions, marshal_empty_response_with_sessions, marshal_response_with_sessions,
    parse_sessions, strip_trailing_zeros, verify_password_auth,
};
use crate::handler::{HandleKind, check_handle, unmarshal_command, unmarshal_handles};
use crate::nv::record::{NV_INDEX_HEADER_BUF_SIZE, NvIndexRecord, encode_nv_index_header};
use crate::nv::{IndexState, StorageError, nv_capacity, orderly_ram};
use crate::platform::Platform;

/// Maximum data size of a single NV Index (`MAX_NV_INDEX_SIZE`, matching `tcgtpm`).
pub(crate) const MAX_NV_INDEX_SIZE: u16 = 2048;

/// Mask of the low-order counter bits (`ORDERLY_BITS = 8`) that may advance
/// without forcing an NV copy of an orderly counter (Part 1 §34.2.6.3, Spec Bug 7).
pub(crate) const MAX_ORDERLY_COUNT: u64 = (1 << 8) - 1;

/// Owned copy of a decoded NV Index header (`TPM2B_AUTH || TPM2B_NV_PUBLIC`).
#[derive(Clone, Copy)]
struct NvIndexHeader {
    metadata_size: u16,
    nv_index: Handle,
    name_alg: TpmiAlgHash,
    attributes: TpmaNv,
    auth_policy: [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    auth_policy_len: usize,
    data_size: u16,
    auth: [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    auth_len: usize,
}

impl NvIndexHeader {
    fn from_record(record: &NvIndexRecord<'_>) -> Result<Self, TpmRc> {
        let policy_slice = record.public.auth_policy.as_slice();
        let auth_slice = record.auth.as_slice();
        if policy_slice.len() > TpmiAlgHash::MAX_DIGEST_BYTES
            || auth_slice.len() > TpmiAlgHash::MAX_DIGEST_BYTES
        {
            return Err(TpmRc::FAILURE);
        }
        let mut auth_policy = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        auth_policy[..policy_slice.len()].copy_from_slice(policy_slice);
        let mut auth = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        auth[..auth_slice.len()].copy_from_slice(auth_slice);
        Ok(Self {
            metadata_size: record.metadata_size as u16,
            nv_index: record.public.nv_index,
            name_alg: record.public.name_alg,
            attributes: record.public.attributes,
            auth_policy,
            auth_policy_len: policy_slice.len(),
            data_size: record.public.data_size,
            auth,
            auth_len: auth_slice.len(),
        })
    }

    fn as_auth(&self) -> Result<Tpm2bAuth<'_>, TpmRc> {
        Tpm2bAuth::new(&self.auth[..self.auth_len]).ok_or(TpmRc::FAILURE)
    }

    fn as_public_with_attrs(&self, attributes: TpmaNv) -> Result<Tpm2bNvPublic<'_>, TpmRc> {
        let auth_policy =
            Tpm2bDigest::new(&self.auth_policy[..self.auth_policy_len]).ok_or(TpmRc::FAILURE)?;
        Ok(Tpm2b(TpmsNvPublic {
            nv_index: self.nv_index,
            name_alg: self.name_alg,
            attributes,
            auth_policy,
            data_size: self.data_size,
        }))
    }
}

/// Extracts the `TPM_NT` index type from `attributes`, returning `TPM_RC_ATTRIBUTES`
/// if the 4-bit type field is not a valid [`TpmNt`].
fn index_type(attributes: TpmaNv, pos: Option<Position>) -> Result<TpmNt, TpmRc> {
    attributes.get_index_type().ok_or_else(|| match pos {
        Some(p) => TpmRc::ATTRIBUTES.with(p),
        None => TpmRc::ATTRIBUTES.to_rc(),
    })
}

/// Common write access checks (`NvWriteAccessChecks`).
fn nv_write_access_checks(
    auth_handle: Handle,
    nv_index: Handle,
    attributes: TpmaNv,
) -> Result<(), TpmRc> {
    if attributes.contains(TpmaNv::WRITELOCKED) {
        return Err(TpmRc::NV_LOCKED);
    }
    let allowed = if auth_handle == Handle::RH_OWNER {
        attributes.contains(TpmaNv::OWNERWRITE)
    } else if auth_handle == Handle::RH_PLATFORM {
        attributes.contains(TpmaNv::PPWRITE)
    } else {
        auth_handle == nv_index
    };
    if !allowed {
        return Err(TpmRc::NV_AUTHORIZATION);
    }
    Ok(())
}

/// Common read access checks (`NvReadAccessChecks`).
fn nv_read_access_checks(
    auth_handle: Handle,
    nv_index: Handle,
    attributes: TpmaNv,
) -> Result<(), TpmRc> {
    if attributes.contains(TpmaNv::READLOCKED) {
        return Err(TpmRc::NV_LOCKED);
    }
    let allowed = if auth_handle == Handle::RH_OWNER {
        attributes.contains(TpmaNv::OWNERREAD)
    } else if auth_handle == Handle::RH_PLATFORM {
        attributes.contains(TpmaNv::PPREAD)
    } else {
        auth_handle == nv_index
    };
    if !allowed {
        return Err(TpmRc::NV_AUTHORIZATION);
    }
    if !attributes.contains(TpmaNv::WRITTEN) {
        return Err(TpmRc::NV_UNINITIALIZED);
    }
    Ok(())
}

impl<P: Platform> Engine<'_, P> {
    /// Verifies authorization for an NV command handle (`RH_OWNER`, `RH_PLATFORM`,
    /// or an NV Index authorizing itself) using session `session_idx` (0-based).
    fn authorize_nv_handle(
        &self,
        sessions: &ParsedSessions<'_>,
        session_idx: usize,
        auth_handle: Handle,
        header: Option<&NvIndexHeader>,
        write: bool,
    ) -> Result<(), TpmRc> {
        let Some(auth_cmd) = sessions.as_slice().get(session_idx) else {
            return Err(TpmRc::AUTH_MISSING);
        };
        let session_pos = Position::session((session_idx + 1) as u8);
        let expected: &[u8] = if auth_handle == Handle::RH_OWNER {
            self.state.nv.persistent.owner_auth()
        } else if auth_handle == Handle::RH_PLATFORM {
            self.state.nv.clear.platform_auth()
        } else if let Some(hdr) = header
            && auth_handle == hdr.nv_index
        {
            let attr_needed = if write {
                TpmaNv::AUTHWRITE
            } else {
                TpmaNv::AUTHREAD
            };
            let is_pin = matches!(
                hdr.attributes.get_index_type(),
                Some(TpmNt::PinFail | TpmNt::PinPass)
            );
            if !hdr.attributes.contains(attr_needed) && (write || !is_pin) {
                return Err(TpmRc::AUTH_UNAVAILABLE);
            }
            &hdr.auth[..hdr.auth_len]
        } else {
            // Mismatched NV handle will be rejected by `nv_{read,write}_access_checks`.
            return Ok(());
        };
        if !verify_password_auth(auth_cmd, expected) {
            return Err(TpmRc::AUTH_FAIL.with(session_pos));
        }
        Ok(())
    }

    fn nv_read_index_header(
        &self,
        nv_index: Handle,
        missing: TpmRc,
    ) -> Result<NvIndexHeader, TpmRc> {
        let storage = &self.state.nv.index;
        let meta = storage.get_metadata(nv_index.0).map_err(|_| missing)?;
        let read_len = usize::from(meta.data_size).min(NV_INDEX_HEADER_BUF_SIZE);
        let mut read_buf = [0u8; NV_INDEX_HEADER_BUF_SIZE];
        storage
            .read_item(nv_index.0, 0, &mut read_buf[..read_len])
            .map_err(|_| TpmRc::FAILURE)?;
        let record = NvIndexRecord::decode(&read_buf[..read_len])?;
        NvIndexHeader::from_record(&record)
    }

    fn nv_accessible_index_header(
        &self,
        nv_index: Handle,
        pos: Position,
    ) -> Result<NvIndexHeader, TpmRc> {
        let header = self.nv_read_index_header(nv_index, TpmRc::HANDLE.with(pos))?;
        let enabled = if header.attributes.contains(TpmaNv::PLATFORMCREATE) {
            self.state.nv.clear.ph_enable_nv
        } else {
            self.state.nv.clear.sh_enable
        };
        if !enabled {
            return Err(TpmRc::HANDLE.with(pos));
        }
        Ok(header)
    }

    fn nv_write_index_attributes(
        &mut self,
        nv_index: Handle,
        header: &NvIndexHeader,
        attributes: TpmaNv,
    ) -> Result<(), TpmRc> {
        let auth = header.as_auth()?;
        let updated_public = header.as_public_with_attrs(attributes)?;
        let mut write_buf = [0u8; NV_INDEX_HEADER_BUF_SIZE];
        let len = encode_nv_index_header(&auth, &updated_public, &mut write_buf)?;
        self.state
            .nv
            .index
            .write_item(nv_index.0, 0, &write_buf[..len])
            .map_err(|_| TpmRc::FAILURE)
    }

    fn nv_prepare_index_update(&mut self, attributes: TpmaNv) {
        if attributes.contains(TpmaNv::ORDERLY) {
            self.state.nv.persistent.orderly_state = None;
        }
    }

    fn nv_write_index_data(
        &mut self,
        nv_index: Handle,
        header: &NvIndexHeader,
        offset: u16,
        data: &[u8],
    ) -> Result<(), TpmRc> {
        let attributes = header.attributes;
        // C `NvConditionallyWrite`: skip redundant non-orderly writes when bytes match.
        if attributes.contains(TpmaNv::WRITTEN) && !attributes.contains(TpmaNv::ORDERLY) {
            let mut current = [0u8; MAX_NV_INDEX_SIZE as usize];
            let current = &mut current[..data.len()];
            if self
                .state
                .nv
                .index
                .read_item(nv_index.0, header.metadata_size + offset, current)
                .is_ok()
                && current == data
            {
                return Ok(());
            }
        }
        self.nv_prepare_index_update(attributes);
        let mut save_orderly = false;
        if !attributes.contains(TpmaNv::WRITTEN) {
            let mut written = attributes;
            written.insert(TpmaNv::WRITTEN);
            self.nv_write_index_attributes(nv_index, header, written)?;
            if attributes.get_index_type() == Some(TpmNt::Ordinary)
                && usize::from(header.data_size) > data.len()
            {
                let erased = if attributes.contains(TpmaNv::ORDERLY) {
                    0x00
                } else {
                    0xFF
                };
                let cleared = [erased; MAX_NV_INDEX_SIZE as usize];
                self.state
                    .nv
                    .index
                    .write_item(
                        nv_index.0,
                        header.metadata_size,
                        &cleared[..usize::from(header.data_size)],
                    )
                    .map_err(|_| TpmRc::FAILURE)?;
            }
            if attributes.contains(TpmaNv::ORDERLY)
                && attributes.get_index_type() == Some(TpmNt::Counter)
            {
                save_orderly = true;
            }
        }
        self.state
            .nv
            .index
            .write_item(nv_index.0, header.metadata_size + offset, data)
            .map_err(|_| TpmRc::FAILURE)?;
        if save_orderly {
            orderly_ram::save(&mut self.state.nv.index).map_err(|_| TpmRc::FAILURE)?;
        }
        Ok(())
    }

    fn nv_read_u64_data(&self, nv_index: Handle, header: &NvIndexHeader) -> Result<u64, TpmRc> {
        let mut val_bytes = [0u8; 8];
        self.state
            .nv
            .index
            .read_item(nv_index.0, header.metadata_size, &mut val_bytes)
            .map_err(|_| TpmRc::FAILURE)?;
        Ok(u64::from_be_bytes(val_bytes))
    }

    fn nv_delete_index(&mut self, nv_index: Handle, header: &NvIndexHeader) -> Result<(), TpmRc> {
        let attributes = header.attributes;
        let counter_val = if attributes.get_index_type() == Some(TpmNt::Counter)
            && attributes.contains(TpmaNv::WRITTEN)
        {
            Some(self.nv_read_u64_data(nv_index, header)?)
        } else {
            None
        };
        self.state
            .nv
            .index
            .undefine_space(nv_index.0)
            .map_err(|_| TpmRc::FAILURE)?;
        if attributes.contains(TpmaNv::ORDERLY) {
            orderly_ram::save(&mut self.state.nv.index).map_err(|_| TpmRc::FAILURE)?;
        }
        if let Some(val) = counter_val
            && val > self.state.nv.persistent.max_counter
        {
            self.state.nv.persistent.max_counter = val;
        }
        Ok(())
    }

    /// Applies per-boot NV Index attribute and orderly-counter recovery rules on
    /// TPM Reset and TPM Restart (`NvEntityStartup` / `NvSetStartupAttributes`).
    pub(crate) fn nv_entity_startup(
        &mut self,
        is_reset: bool,
        unorderly: bool,
    ) -> Result<(), TpmRc> {
        let toc = self.state.nv.index.items().map_err(|_| TpmRc::FAILURE)?;
        for item in toc.iter().filter(|item| item.in_use != 0) {
            if Handle(item.handle).handle_type() != Some(TpmHt::NVIndex) {
                continue;
            }
            let Ok(header) = self.nv_read_index_header(Handle(item.handle), TpmRc::FAILURE) else {
                continue;
            };
            let original = header.attributes;
            let mut attributes = original;
            attributes.remove(TpmaNv::READLOCKED);
            let is_counter = attributes.get_index_type() == Some(TpmNt::Counter);
            if !is_counter
                && (attributes.contains(TpmaNv::CLEAR_STCLEAR)
                    || (attributes.contains(TpmaNv::ORDERLY) && is_reset))
            {
                attributes.remove(TpmaNv::WRITTEN);
            }
            if !attributes.contains(TpmaNv::WRITTEN) || !attributes.contains(TpmaNv::WRITEDEFINE) {
                attributes.remove(TpmaNv::WRITELOCKED);
            }
            if unorderly && is_counter && attributes.contains(TpmaNv::ORDERLY) {
                let value =
                    self.nv_read_u64_data(Handle(item.handle), &header)? | MAX_ORDERLY_COUNT;
                self.state
                    .nv
                    .index
                    .write_item(item.handle, header.metadata_size, &value.to_be_bytes())
                    .map_err(|_| TpmRc::FAILURE)?;
            }
            if attributes != original {
                self.nv_write_index_attributes(Handle(item.handle), &header, attributes)?;
            }
        }
        Ok(())
    }
}

/// Validates `public_info` and `auth` for `TPM2_NV_DefineSpace` (`NvDefineSpace`).
fn validate_nv_public_attributes<P: Platform>(
    nv_public: &TpmsNvPublic<'_>,
    auth_handle: Handle,
    auth: &[u8],
    ph_enable_nv: bool,
) -> Result<(), TpmRc> {
    let blame_public = Position::parameter(2);
    let blame_auth = Position::parameter(1);
    let blame_auth_handle = Position::handle(1);

    // Reject unsupported `nameAlg` before inspecting sizes derived from it.
    check_hash_supported::<P::Crypto>(nv_public.name_alg, blame_public)?;

    // Only `TPM_HT_NV_INDEX` handles are supported by `TPM2_NV_DefineSpace`.
    match nv_public.nv_index.handle_type() {
        Some(TpmHt::NVIndex) => {}
        _ => return Err(TpmRc::HANDLE.with(blame_public)),
    }

    let attributes = nv_public.attributes;
    let name_size = nv_public.name_alg.digest_size() as u16;

    // `authPolicy` must be empty or equal to `nameAlg`'s digest size.
    let policy_len = nv_public.auth_policy.as_slice().len() as u16;
    if policy_len != 0 && policy_len != name_size {
        return Err(TpmRc::SIZE.with(blame_public));
    }

    // `auth` (without trailing zeros) must not exceed `nameAlg`'s digest size.
    if strip_trailing_zeros(auth).len() > usize::from(name_size) {
        return Err(TpmRc::SIZE.with(blame_auth));
    }

    if auth_handle == Handle::RH_PLATFORM && !ph_enable_nv {
        return Err(TpmRc::HIERARCHY.with(blame_auth_handle));
    }

    let nv_type = index_type(attributes, Some(blame_public))?;

    let size_ok = match nv_type {
        TpmNt::Ordinary => nv_public.data_size <= MAX_NV_INDEX_SIZE,
        TpmNt::Extend => nv_public.data_size == name_size,
        TpmNt::Counter | TpmNt::Bits | TpmNt::PinFail | TpmNt::PinPass => nv_public.data_size == 8,
    };
    if !size_ok {
        return Err(TpmRc::SIZE.with(blame_public));
    }

    match nv_type {
        TpmNt::Counter if attributes.contains(TpmaNv::CLEAR_STCLEAR) => {
            return Err(TpmRc::ATTRIBUTES.with(blame_public));
        }
        TpmNt::PinFail | TpmNt::PinPass => {
            if nv_type == TpmNt::PinFail && !attributes.contains(TpmaNv::NO_DA) {
                return Err(TpmRc::ATTRIBUTES.with(blame_public));
            }
            if attributes.intersects(TpmaNv::AUTHWRITE | TpmaNv::GLOBALLOCK | TpmaNv::WRITEDEFINE) {
                return Err(TpmRc::ATTRIBUTES.with(blame_public));
            }
        }
        _ => {}
    }

    if attributes.intersects(TpmaNv::WRITTEN | TpmaNv::WRITELOCKED | TpmaNv::READLOCKED) {
        return Err(TpmRc::ATTRIBUTES.with(blame_public));
    }

    if !attributes
        .intersects(TpmaNv::OWNERREAD | TpmaNv::PPREAD | TpmaNv::AUTHREAD | TpmaNv::POLICYREAD)
    {
        return Err(TpmRc::ATTRIBUTES.with(blame_public));
    }
    if !attributes
        .intersects(TpmaNv::OWNERWRITE | TpmaNv::PPWRITE | TpmaNv::AUTHWRITE | TpmaNv::POLICYWRITE)
    {
        return Err(TpmRc::ATTRIBUTES.with(blame_public));
    }

    if attributes.contains(TpmaNv::CLEAR_STCLEAR) && attributes.contains(TpmaNv::WRITEDEFINE) {
        return Err(TpmRc::ATTRIBUTES.with(blame_public));
    }

    let platform_create = attributes.contains(TpmaNv::PLATFORMCREATE);
    if (platform_create && auth_handle == Handle::RH_OWNER)
        || (!platform_create && auth_handle == Handle::RH_PLATFORM)
    {
        return Err(TpmRc::ATTRIBUTES.with(blame_auth_handle));
    }

    if attributes.contains(TpmaNv::POLICY_DELETE) && auth_handle != Handle::RH_PLATFORM {
        return Err(TpmRc::ATTRIBUTES.with(blame_public));
    }

    if usize::from(nv_public.data_size) > MAX_NV_BUFFER_SIZE
        && attributes.contains(TpmaNv::WRITEALL)
    {
        return Err(TpmRc::SIZE.with(blame_public));
    }

    Ok(())
}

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
