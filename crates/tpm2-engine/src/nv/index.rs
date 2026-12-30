//! NV Index header decoding, access/attribute validation, and per-boot
//! lifecycle operations for [`Engine`].

use tpm2::crypto::{Crypto, check_hash_supported, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::limits::MAX_NV_BUFFER_SIZE;
use tpm2::{
    Handle, Marshal, NameBuf, Tpm2b, Tpm2bAuth, Tpm2bDigest, Tpm2bNvPublic, TpmHt, TpmNt, TpmaNv,
    TpmiAlgHash, TpmsNvPublic,
};
use zeroize::{Zeroize, Zeroizing};

use crate::Engine;
use crate::nv::record::{NV_INDEX_HEADER_BUF_SIZE, NvIndexRecord, encode_nv_index_header};
use crate::nv::{IndexState, StorageError, map_nv_storage_err, orderly_ram};
use crate::platform::Platform;
use crate::session::{ParsedSessions, strip_trailing_zeros, verify_password_auth};
use crate::state::OrderlyState;

/// Maximum data size of a single NV Index (`MAX_NV_INDEX_SIZE`, matching `tcgtpm`).
pub(crate) use super::nv_capacity::MAX_NV_INDEX_SIZE;

/// Mask of the low-order counter bits (`ORDERLY_BITS = 8`) that may advance
/// without forcing an NV copy of an orderly counter (Part 1 §34.2.6.3, Spec Bug 7).
pub(crate) const MAX_ORDERLY_COUNT: u64 = (1 << 8) - 1;

/// Owned copy of a decoded NV Index header (`TPM2B_AUTH || TPM2B_NV_PUBLIC`).
#[derive(Clone)]
pub(crate) struct NvIndexHeader {
    pub(crate) metadata_size: u16,
    pub(crate) nv_index: Handle,
    pub(crate) name_alg: TpmiAlgHash,
    pub(crate) attributes: TpmaNv,
    auth_policy: [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    auth_policy_len: usize,
    pub(crate) data_size: u16,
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

    /// Returns the stored NV Index authorization value bytes.
    pub(crate) fn auth_slice(&self) -> &[u8] {
        &self.auth[..self.auth_len]
    }

    /// Computes the NV Index `Name` (`nameAlg || H_nameAlg(TPMS_NV_PUBLIC)`).
    pub(crate) fn compute_name<C: Crypto>(&self) -> Result<NameBuf, TpmRc> {
        let public = self.as_public_with_attrs(self.attributes)?.0;
        let mut pub_buf = [0u8; TpmsNvPublic::MAX_SIZE];
        let pub_len = public.marshal(&mut pub_buf);
        let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let digest = hash::<C>(self.name_alg, &[&pub_buf[..pub_len]], &mut digest_buf)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
        Ok(NameBuf::Digest(digest.to_buf()))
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

impl Drop for NvIndexHeader {
    fn drop(&mut self) {
        self.auth.zeroize();
        self.auth_len = 0;
    }
}

/// Extracts the `TPM_NT` index type from `attributes`, returning `TPM_RC_ATTRIBUTES`
/// if the 4-bit type field is not a valid [`TpmNt`].
pub(crate) fn index_type(attributes: TpmaNv, pos: Option<Position>) -> Result<TpmNt, TpmRc> {
    attributes.get_index_type().ok_or_else(|| match pos {
        Some(p) => TpmRc::ATTRIBUTES.with(p),
        None => TpmRc::ATTRIBUTES.to_rc(),
    })
}

/// Common write access checks (`NvWriteAccessChecks`).
pub(crate) fn nv_write_access_checks(
    auth_handle: Handle,
    nv_index: Handle,
    attributes: TpmaNv,
) -> Result<(), TpmRc> {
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
    if attributes.contains(TpmaNv::WRITELOCKED) {
        return Err(TpmRc::NV_LOCKED);
    }
    Ok(())
}

/// Validates that `auth_handle` is permitted to read `nv_index` (`OWNERREAD`,
/// `PPREAD`, or self-authorization `auth_handle == nv_index`, Part 3 §31.1).
pub(crate) fn nv_read_auth_check(
    auth_handle: Handle,
    nv_index: Handle,
    attributes: TpmaNv,
) -> Result<(), TpmRc> {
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
    Ok(())
}

/// Common read access checks (`NvReadAccessChecks`).
pub(crate) fn nv_read_access_checks(
    auth_handle: Handle,
    nv_index: Handle,
    attributes: TpmaNv,
) -> Result<(), TpmRc> {
    nv_read_auth_check(auth_handle, nv_index, attributes)?;
    if attributes.contains(TpmaNv::READLOCKED) {
        return Err(TpmRc::NV_LOCKED);
    }
    if !attributes.contains(TpmaNv::WRITTEN) {
        return Err(TpmRc::NV_UNINITIALIZED);
    }
    Ok(())
}

impl<P: Platform> Engine<'_, P> {
    /// Checks whether `auth_handle`'s hierarchy is enabled (`shEnable` for
    /// `RH_OWNER`, `phEnable` for `RH_PLATFORM`).
    ///
    /// Per Part 2 `TPMA_STARTUP_CLEAR`, `phEnableNV` is independent of
    /// `phEnable` and is enforced per-index in [`Self::nv_accessible_index_header`]
    /// (`TPM_RC_HANDLE`) and in `NV_DefineSpace` (`TPM_RC_HIERARCHY`).
    pub(crate) fn check_nv_hierarchy_enabled(
        &self,
        auth_handle: Handle,
        pos: Position,
    ) -> Result<(), TpmRc> {
        let enabled = match auth_handle {
            Handle::RH_OWNER | Handle::RH_PLATFORM => self.state.is_hierarchy_enabled(auth_handle),
            _ => true,
        };
        if !enabled {
            return Err(TpmRc::HIERARCHY.with(pos));
        }
        Ok(())
    }

    /// Verifies **USER-role** read/write authorization for an NV command handle
    /// (`RH_OWNER`, `RH_PLATFORM`, or an NV Index authorizing itself) using
    /// session `session_idx` (0-based).
    ///
    /// ADMIN-role NV commands (such as `TPM2_NV_ChangeAuth`) require a policy
    /// session and must return `TPM_RC_AUTH_TYPE` for `TPM_RS_PW` rather than
    /// calling this helper (Part 3 §5.6 item 5.2).
    ///
    /// When `auth_handle` is an NV Index, `auth_header` must be that index's
    /// accessible header.
    pub(crate) fn authorize_nv_handle(
        &mut self,
        sessions: &ParsedSessions<'_>,
        session_idx: usize,
        auth_handle: Handle,
        auth_pos: Position,
        auth_header: Option<&NvIndexHeader>,
        write: bool,
    ) -> Result<(), TpmRc> {
        let Some(auth_cmd) = sessions.as_slice().get(session_idx) else {
            return Err(TpmRc::AUTH_MISSING);
        };
        let session_pos = Position::session((session_idx + 1) as u8);
        let mut pin_state: Option<(TpmNt, &NvIndexHeader, u32, u32)> = None;
        let (expected, da_exempt): (&[u8], bool) = if auth_handle == Handle::RH_OWNER {
            (self.state.nv.persistent.owner_auth(), true)
        } else if auth_handle == Handle::RH_PLATFORM {
            // TODO(Part 3 §5.6 item 2): verify physical presence (`TPM_RC_PP`)
            // for `TPM_RH_PLATFORM+{PP}` commands (e.g. `TPM2_NV_DefineSpace`)
            // once physical presence is modeled on `Platform`.
            (self.state.nv.clear.platform_auth(), true)
        } else if let Some(hdr) = auth_header
            && auth_handle == hdr.nv_index
        {
            match hdr.attributes.get_index_type() {
                Some(pin_type @ (TpmNt::PinFail | TpmNt::PinPass)) => {
                    // Per Part 1 §31.3.2 & `SessionProcess.c:361-386`:
                    // `AUTHWRITE` cannot be set on PIN indices, and read/secret
                    // `authValue` is available only when `WRITTEN` is set and
                    // `pinCount < pinLimit`.
                    if write || !hdr.attributes.contains(TpmaNv::WRITTEN) {
                        return Err(TpmRc::AUTH_UNAVAILABLE);
                    }
                    let raw = self.nv_read_u64_data(hdr.nv_index, hdr)?;
                    let pin_count = (raw >> 32) as u32;
                    let pin_limit = raw as u32;
                    if pin_count >= pin_limit {
                        return Err(TpmRc::AUTH_UNAVAILABLE);
                    }
                    pin_state = Some((pin_type, hdr, pin_count, pin_limit));
                }
                _ => {
                    let attr_needed = if write {
                        TpmaNv::AUTHWRITE
                    } else {
                        TpmaNv::AUTHREAD
                    };
                    if !hdr.attributes.contains(attr_needed) {
                        return Err(TpmRc::AUTH_UNAVAILABLE);
                    }
                }
            }
            (
                &hdr.auth[..hdr.auth_len],
                hdr.attributes.contains(TpmaNv::NO_DA),
            )
        } else {
            return Err(TpmRc::VALUE.with(auth_pos));
        };

        let auth_ok = verify_password_auth::<P::Crypto>(auth_cmd, expected);

        if let Some((pin_type, hdr, pin_count, pin_limit)) = pin_state {
            // Per Part 1 §31.3.2 & `SessionProcess.c:1556-1584`:
            // - `PinFail`: reset `pinCount` to 0 on success; increment on failure.
            // - `PinPass`: increment `pinCount` on success; unchanged on failure.
            let new_pin_count = match (pin_type, auth_ok) {
                (TpmNt::PinFail, true) => 0,
                (TpmNt::PinFail, false) => pin_count.saturating_add(1),
                (TpmNt::PinPass, true) => pin_count.saturating_add(1),
                (TpmNt::PinPass, false) => pin_count,
                _ => unreachable!(),
            };
            if new_pin_count != pin_count {
                let updated = (u64::from(new_pin_count) << 32) | u64::from(pin_limit);
                self.nv_write_index_data(hdr.nv_index, hdr, 0, &updated.to_be_bytes())?;
            } else if pin_type == TpmNt::PinFail
                && pin_count == 0
                && !hdr.attributes.contains(TpmaNv::ORDERLY)
            {
                // Non-orderly `PinFail` relies solely on `pinCount` for brute-force
                // limiting (`NO_DA` is required). Verify NV write availability even
                // when `pinCount == 0` stays 0 on a matching guess so write-unavailable
                // or rate-limited flash cannot be abused as an unlimited PIN oracle.
                let unchanged = (u64::from(pin_count) << 32) | u64::from(pin_limit);
                self.state
                    .nv
                    .index
                    .write_item(hdr.nv_index.0, hdr.metadata_size, &unchanged.to_be_bytes())
                    .map_err(map_nv_storage_err)?;
            }
        }

        if !auth_ok {
            let rc = if da_exempt {
                TpmRc::BAD_AUTH
            } else {
                // TODO(Part 3 §5.6 item 3; Part 1 "Dictionary Attack Protection"):
                // pre-check `TPM_RC_LOCKOUT` before verifying passwords and
                // increment/persist `failedTries` here once DA lockout lands.
                TpmRc::AUTH_FAIL
            };
            return Err(rc.with(session_pos));
        }
        Ok(())
    }

    pub(crate) fn nv_read_index_header(
        &self,
        nv_index: Handle,
        missing: TpmRc,
    ) -> Result<NvIndexHeader, TpmRc> {
        let storage = &self.state.nv.index;
        let meta = storage.get_metadata(nv_index.0).map_err(|err| match err {
            StorageError::AccessDenied => missing,
            other => map_nv_storage_err(other),
        })?;
        let read_len = usize::from(meta.data_size).min(NV_INDEX_HEADER_BUF_SIZE);
        let mut read_buf = Zeroizing::new([0u8; NV_INDEX_HEADER_BUF_SIZE]);
        storage
            .read_item(nv_index.0, 0, &mut read_buf[..read_len])
            .map_err(map_nv_storage_err)?;
        let record = NvIndexRecord::decode(&read_buf[..read_len])?;
        if record
            .metadata_size
            .checked_add(usize::from(record.public.data_size))
            != Some(usize::from(meta.data_size))
        {
            return Err(TpmRc::FAILURE);
        }
        NvIndexHeader::from_record(&record)
    }

    pub(crate) fn nv_accessible_index_header(
        &self,
        nv_index: Handle,
        pos: Position,
    ) -> Result<NvIndexHeader, TpmRc> {
        if matches!(
            nv_index.handle_type(),
            Some(TpmHt::ExternalNV | TpmHt::PermanentNV)
        ) {
            return Err(TpmRc::VALUE.with(pos));
        }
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

    pub(crate) fn nv_write_index_attributes(
        &mut self,
        nv_index: Handle,
        header: &NvIndexHeader,
        attributes: TpmaNv,
    ) -> Result<(), TpmRc> {
        let auth = header.as_auth()?;
        let updated_public = header.as_public_with_attrs(attributes)?;
        let mut write_buf = Zeroizing::new([0u8; NV_INDEX_HEADER_BUF_SIZE]);
        let len = encode_nv_index_header(&auth, &updated_public, &mut *write_buf)?;
        self.state
            .nv
            .index
            .write_item(nv_index.0, 0, &write_buf[..len])
            .map_err(map_nv_storage_err)?;
        let changed = header.attributes ^ attributes;
        // Part 3 §9.3–§9.4: `TPM2_Shutdown(STATE)` saves STCLEAR state, which
        // `nv_entity_startup` clears on TPM Restart (`Startup(CLEAR)`) but
        // preserves on TPM Resume (`Startup(STATE)`). Mutating any attribute
        // reset on Restart must invalidate a pending `Shutdown(STATE)`:
        // - `WRITE_STCLEAR` `WRITELOCKED`
        // - `READ_STCLEAR` `READLOCKED`
        // - `CLEAR_STCLEAR` `WRITTEN` (non-counter indices)
        // - `WRITEDEFINE` `WRITELOCKED` when `WRITTEN` is clear OR `CLEAR_STCLEAR`
        //   is set (since `nv_entity_startup` clears `WRITTEN` on `CLEAR_STCLEAR`
        //   and clears `WRITELOCKED` whenever `!WRITTEN` on TPM Restart)
        let stclear_state_changed = (attributes.contains(TpmaNv::WRITE_STCLEAR)
            && changed.contains(TpmaNv::WRITELOCKED))
            || (attributes.contains(TpmaNv::READ_STCLEAR) && changed.contains(TpmaNv::READLOCKED))
            || (attributes.contains(TpmaNv::CLEAR_STCLEAR)
                && attributes.get_index_type() != Some(TpmNt::Counter)
                && changed.contains(TpmaNv::WRITTEN))
            || ((!attributes.contains(TpmaNv::WRITTEN)
                || attributes.contains(TpmaNv::CLEAR_STCLEAR))
                && attributes.contains(TpmaNv::WRITEDEFINE)
                && changed.contains(TpmaNv::WRITELOCKED));
        if attributes.contains(TpmaNv::ORDERLY)
            || (matches!(
                self.state.nv.persistent.orderly_state,
                Some(OrderlyState::State { .. })
            ) && stclear_state_changed)
        {
            self.state.nv.persistent.orderly_state = None;
        }
        Ok(())
    }

    pub(crate) fn nv_write_index_data(
        &mut self,
        nv_index: Handle,
        header: &NvIndexHeader,
        offset: u16,
        data: &[u8],
    ) -> Result<(), TpmRc> {
        const CHUNK_SIZE: usize = 64;
        let data_size = usize::from(header.data_size);
        let end = usize::from(offset)
            .checked_add(data.len())
            .ok_or(TpmRc::FAILURE)?;
        if end > data_size.min(MAX_NV_INDEX_SIZE as usize) {
            return Err(TpmRc::FAILURE);
        }
        let data_offset = header
            .metadata_size
            .checked_add(offset)
            .ok_or(TpmRc::FAILURE)?;

        let attributes = header.attributes;
        // C `NvConditionallyWrite`: skip redundant non-orderly writes when bytes match.
        if attributes.contains(TpmaNv::WRITTEN) && !attributes.contains(TpmaNv::ORDERLY) {
            let mut chunk = [0u8; CHUNK_SIZE];
            let mut matches = true;
            for (chunk_idx, expected) in data.chunks(CHUNK_SIZE).enumerate() {
                let rel_off = u16::try_from(chunk_idx * CHUNK_SIZE)
                    .ok()
                    .and_then(|o| data_offset.checked_add(o))
                    .ok_or(TpmRc::FAILURE)?;
                self.state
                    .nv
                    .index
                    .read_item(nv_index.0, rel_off, &mut chunk[..expected.len()])
                    .map_err(map_nv_storage_err)?;
                if &chunk[..expected.len()] != expected {
                    matches = false;
                    break;
                }
            }
            if matches {
                return Ok(());
            }
        }

        // Track whether any NV write has already committed during a multi-step
        // `first_write`: a failure before the first write leaves NV and
        // `orderly_state` untouched and can return `NV_UNAVAILABLE` / `NV_RATE`,
        // whereas any later failure must latch `TPM_RC_FAILURE` for atomicity.
        let mut mutated = false;
        let first_write = !attributes.contains(TpmaNv::WRITTEN);
        if first_write
            && attributes.get_index_type() == Some(TpmNt::Ordinary)
            && data_size > data.len()
        {
            let erased = if attributes.contains(TpmaNv::ORDERLY) {
                0x00
            } else {
                0xFF
            };
            let cleared = [erased; CHUNK_SIZE];
            let mut pos = 0usize;
            while pos < data_size {
                let chunk_len = (data_size - pos).min(CHUNK_SIZE);
                let write_off = header
                    .metadata_size
                    .checked_add(pos as u16)
                    .ok_or(TpmRc::FAILURE)?;
                self.state
                    .nv
                    .index
                    .write_item(nv_index.0, write_off, &cleared[..chunk_len])
                    .map_err(|err| {
                        if mutated {
                            TpmRc::FAILURE
                        } else {
                            map_nv_storage_err(err)
                        }
                    })?;
                mutated = true;
                pos += chunk_len;
            }
        }
        self.state
            .nv
            .index
            .write_item(nv_index.0, data_offset, data)
            .map_err(|err| {
                if mutated {
                    TpmRc::FAILURE
                } else {
                    map_nv_storage_err(err)
                }
            })?;
        if !data.is_empty() {
            mutated = true;
        }
        if first_write {
            let mut written = attributes;
            written.insert(TpmaNv::WRITTEN);
            self.nv_write_index_attributes(nv_index, header, written)
                .map_err(|err| if mutated { TpmRc::FAILURE } else { err })?;
            if attributes.contains(TpmaNv::ORDERLY)
                && attributes.get_index_type() == Some(TpmNt::Counter)
            {
                // Post-mutation: counter data and `TPMA_NV_WRITTEN` are already
                // committed in NV, so failing to persist orderly RAM must latch
                // Failure Mode rather than reporting a recoverable error.
                orderly_ram::save(&mut self.state.nv.index).map_err(|_| TpmRc::FAILURE)?;
            }
        } else if attributes.contains(TpmaNv::ORDERLY) {
            self.state.nv.persistent.orderly_state = None;
        }
        Ok(())
    }

    pub(crate) fn nv_read_u64_data(
        &self,
        nv_index: Handle,
        header: &NvIndexHeader,
    ) -> Result<u64, TpmRc> {
        let mut val_bytes = [0u8; 8];
        self.state
            .nv
            .index
            .read_item(nv_index.0, header.metadata_size, &mut val_bytes)
            .map_err(map_nv_storage_err)?;
        Ok(u64::from_be_bytes(val_bytes))
    }

    pub(crate) fn nv_delete_index(
        &mut self,
        nv_index: Handle,
        header: &NvIndexHeader,
    ) -> Result<(), TpmRc> {
        let attributes = header.attributes;
        let prev_max_counter = self.state.nv.persistent.max_counter;
        let mut bumped_max_counter = false;
        if attributes.get_index_type() == Some(TpmNt::Counter)
            && attributes.contains(TpmaNv::WRITTEN)
        {
            let val = self.nv_read_u64_data(nv_index, header)?;
            if val > prev_max_counter {
                // Persist `max_counter` before removing the counter index from
                // NV storage so power loss or a subsequent `orderly_ram::save`
                // failure can never roll monotonic counters backward
                // (Part 1 §34.2.5; `tcgtpm` `NvDynamic.c:1259-1269`).
                self.state.nv.persistent.max_counter = val;
                self.platform
                    .store_nv(&self.state.nv)
                    .map_err(|_| TpmRc::FAILURE)?;
                bumped_max_counter = true;
            }
        }
        if let Err(err) = self.state.nv.index.undefine_space(nv_index.0) {
            if bumped_max_counter
                && matches!(err, StorageError::Unavailable | StorageError::RateLimited)
            {
                // `undefine_space` failed recoverably without removing the counter
                // index, so roll back the pre-persisted `max_counter` bump.
                self.state.nv.persistent.max_counter = prev_max_counter;
                self.platform
                    .store_nv(&self.state.nv)
                    .map_err(|_| TpmRc::FAILURE)?;
            }
            return Err(map_nv_storage_err(err));
        }
        if attributes.contains(TpmaNv::ORDERLY) {
            // Post-mutation: the index has already been undefined in NV, so
            // failing to update orderly RAM must latch Failure Mode.
            orderly_ram::save(&mut self.state.nv.index).map_err(|_| TpmRc::FAILURE)?;
        }
        Ok(())
    }

    /// Pre-validates every NV Index header before `TPM2_Clear` begins mutating
    /// NV so `NV_UNAVAILABLE` / `NV_RATE` / corrupt-header errors leave storage
    /// completely untouched.
    pub(crate) fn nv_precheck_owner_indices(&self) -> Result<(), TpmRc> {
        let toc = self.state.nv.index.items().map_err(map_nv_storage_err)?;
        for item in toc.iter().filter(|item| item.in_use != 0) {
            let handle = Handle(item.handle);
            if handle.handle_type() != Some(TpmHt::NVIndex) {
                continue;
            }
            let _ = self.nv_read_index_header(handle, TpmRc::FAILURE)?;
        }
        Ok(())
    }

    /// Deletes every NV Index with `TPMA_NV_PLATFORMCREATE` clear
    /// (`NvFlushHierarchy(TPM_RH_OWNER)`), updating `max_counter` for deleted
    /// written counters and saving orderly RAM.
    ///
    /// Call [`Self::nv_precheck_owner_indices`] (and
    /// [`Self::nv_precheck_owner_persistent_objects`]) first; any failure once
    /// deletion starts latches Failure Mode (`TpmRc::FAILURE`).
    pub(crate) fn nv_delete_owner_indices(&mut self) -> Result<(), TpmRc> {
        let toc = self.state.nv.index.items().map_err(|_| TpmRc::FAILURE)?;
        for item in toc.iter().filter(|item| item.in_use != 0) {
            let handle = Handle(item.handle);
            if handle.handle_type() != Some(TpmHt::NVIndex) {
                continue;
            }
            let header = self
                .nv_read_index_header(handle, TpmRc::FAILURE)
                .map_err(|_| TpmRc::FAILURE)?;
            if !header.attributes.contains(TpmaNv::PLATFORMCREATE) {
                self.nv_delete_index(handle, &header)
                    .map_err(|_| TpmRc::FAILURE)?;
            }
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
            let header = self
                .nv_read_index_header(Handle(item.handle), TpmRc::FAILURE)
                .map_err(|_| TpmRc::FAILURE)?;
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
            if unorderly
                && is_counter
                && attributes.contains(TpmaNv::ORDERLY)
                && attributes.contains(TpmaNv::WRITTEN)
            {
                let value = self
                    .nv_read_u64_data(Handle(item.handle), &header)
                    .map_err(|_| TpmRc::FAILURE)?
                    | MAX_ORDERLY_COUNT;
                self.state
                    .nv
                    .index
                    .write_item(item.handle, header.metadata_size, &value.to_be_bytes())
                    .map_err(|_| TpmRc::FAILURE)?;
            }
            if attributes != original {
                self.nv_write_index_attributes(Handle(item.handle), &header, attributes)
                    .map_err(|_| TpmRc::FAILURE)?;
            }
        }
        Ok(())
    }
}

/// Validates `public_info` and `auth` for `TPM2_NV_DefineSpace` (`NvDefineSpace`).
pub(crate) fn validate_nv_public_attributes<P: Platform>(
    nv_public: &TpmsNvPublic<'_>,
    auth_handle: Handle,
    auth: &[u8],
    ph_enable_nv: bool,
) -> Result<(), TpmRc> {
    let blame_public = Position::parameter(2);
    let blame_auth = Position::parameter(1);
    let blame_auth_handle = Position::handle(1);

    // Validate `publicInfo.nvIndex` (`TPMI_RH_NV_LEGACY_INDEX`, Part 2 §9.27, Table 73)
    // in wire order before `nameAlg`.
    if nv_public.nv_index.handle_type() != Some(TpmHt::NVIndex) {
        return Err(TpmRc::VALUE.with(blame_public));
    }

    // Reject unsupported `nameAlg` before inspecting sizes derived from it.
    check_hash_supported::<P::Crypto>(nv_public.name_alg)
        .map_err(|e| e.map_unsupported(TpmRc::HASH.with(blame_public)))?;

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

    // `phEnableNV` is checked after session/auth and `authPolicy`/`auth` length
    // checks, before attribute/type/size validation (`NvDefineSpace`).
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

    // Per TCG TPM 2.0 v185 `NV_spt.c:420-454`:
    // - `Counter` forbids `CLEAR_STCLEAR`.
    // - `PinFail` requires `NO_DA`.
    // - `PinFail` and `PinPass` forbid `AUTHWRITE`, `GLOBALLOCK`, and `WRITEDEFINE`.
    if nv_type == TpmNt::Counter && attributes.contains(TpmaNv::CLEAR_STCLEAR) {
        return Err(TpmRc::ATTRIBUTES.with(blame_public));
    }
    if nv_type == TpmNt::PinFail && !attributes.contains(TpmaNv::NO_DA) {
        return Err(TpmRc::ATTRIBUTES.with(blame_public));
    }
    if matches!(nv_type, TpmNt::PinFail | TpmNt::PinPass)
        && attributes.intersects(TpmaNv::AUTHWRITE | TpmaNv::GLOBALLOCK | TpmaNv::WRITEDEFINE)
    {
        return Err(TpmRc::ATTRIBUTES.with(blame_public));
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

    let platform_create = attributes.contains(TpmaNv::PLATFORMCREATE);
    if (platform_create && auth_handle == Handle::RH_OWNER)
        || (!platform_create && auth_handle == Handle::RH_PLATFORM)
    {
        return Err(TpmRc::ATTRIBUTES.with(blame_auth_handle));
    }

    // Part 3 `TPM2_NV_DefineSpace`: when `TPM2_NV_UndefineSpaceSpecial` is not
    // supported, `TPMA_NV_POLICY_DELETE` must be rejected unconditionally.
    if attributes.contains(TpmaNv::POLICY_DELETE) {
        return Err(TpmRc::ATTRIBUTES.with(blame_public));
    }

    if usize::from(nv_public.data_size) > MAX_NV_BUFFER_SIZE
        && attributes.contains(TpmaNv::WRITEALL)
    {
        return Err(TpmRc::SIZE.with(blame_public));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use tpm2::crypto::CryptoError;
    use tpm2::crypto::backend::Random;
    use tpm2::errors::Position;
    use tpm2::{Handle, Tpm2b, Tpm2bAuth, Tpm2bDigest, TpmaNv, TpmiAlgHash, TpmsNvPublic};
    use tpm2_boringssl::BoringSsl as CryptoBackend;

    use super::super::manager::MAX_ITEMS;
    use super::super::types::ItemMetadata;
    use super::super::{IndexState, StorageError};
    use super::{MAX_ORDERLY_COUNT, NvIndexHeader, validate_nv_public_attributes};
    use crate::nv::nv_capacity::NV_MEMORY_SIZE;
    use crate::nv::ram_storage_mock::RamStorageMock;
    use crate::nv::record::{NV_INDEX_HEADER_BUF_SIZE, encode_nv_index_header};
    use crate::platform::{FixedSlots, Platform};
    use crate::state::{OrderlyState, State};
    use crate::{Engine, Locality, MAX_RESPONSE_SIZE};

    #[derive(Default)]
    struct FaultyStorage {
        inner: RamStorageMock<{ NV_MEMORY_SIZE as usize }>,
        items_err: Option<StorageError>,
        meta_err: Option<StorageError>,
    }

    impl IndexState for FaultyStorage {
        fn nv_capacity(&self) -> usize {
            self.inner.nv_capacity()
        }
        fn read_reserved(&self, offset: usize, buf: &mut [u8]) -> Result<(), StorageError> {
            self.inner.read_reserved(offset, buf)
        }
        fn write_reserved(&mut self, offset: usize, data: &[u8]) -> Result<(), StorageError> {
            self.inner.write_reserved(offset, data)
        }
        fn items(&self) -> Result<[ItemMetadata; MAX_ITEMS], StorageError> {
            if let Some(err) = self.items_err {
                return Err(err);
            }
            self.inner.items()
        }
        fn define_space(
            &mut self,
            handle: super::super::types::Handle,
            size: u16,
            attributes: u32,
        ) -> Result<(), StorageError> {
            self.inner.define_space(handle, size, attributes)
        }
        fn undefine_space(
            &mut self,
            handle: super::super::types::Handle,
        ) -> Result<(), StorageError> {
            self.inner.undefine_space(handle)
        }
        fn resize_item(
            &mut self,
            handle: super::super::types::Handle,
            new_size: u16,
        ) -> Result<(), StorageError> {
            self.inner.resize_item(handle, new_size)
        }
        fn write_item(
            &mut self,
            handle: super::super::types::Handle,
            offset: u16,
            data: &[u8],
        ) -> Result<(), StorageError> {
            self.inner.write_item(handle, offset, data)
        }
        fn read_item(
            &self,
            handle: super::super::types::Handle,
            offset: u16,
            buf: &mut [u8],
        ) -> Result<(), StorageError> {
            self.inner.read_item(handle, offset, buf)
        }
        fn get_metadata(
            &self,
            handle: super::super::types::Handle,
        ) -> Result<ItemMetadata, StorageError> {
            if let Some(err) = self.meta_err {
                return Err(err);
            }
            self.inner.get_metadata(handle)
        }
    }

    #[derive(Default)]
    struct TestPlatform {
        store_calls: Cell<usize>,
    }

    impl Platform for TestPlatform {
        type Crypto = CryptoBackend;
        type IndexData = FaultyStorage;
        type PcrState = ();
        type ObjectSlots = FixedSlots<crate::object::LoadedObject<Self::Crypto>, 0>;
        type SessionSlots = FixedSlots<crate::state::Session, 0>;

        fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
            Ok(())
        }

        fn time_ms(&self) -> u64 {
            0
        }

        fn store_nv(&mut self, _nv: &crate::state::Nv<Self>) -> Result<(), StorageError> {
            self.store_calls.set(self.store_calls.get() + 1);
            Ok(())
        }

        fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
            Ok(())
        }
    }

    fn define_test_index(
        state: &mut State<TestPlatform>,
        handle: Handle,
        attributes: TpmaNv,
        data_size: u16,
    ) -> NvIndexHeader {
        let auth = Tpm2bAuth::new(b"pw").unwrap();
        let public = Tpm2b(TpmsNvPublic {
            nv_index: handle,
            name_alg: TpmiAlgHash::Sha256,
            attributes,
            auth_policy: Tpm2bDigest::default(),
            data_size,
        });
        let mut hdr_buf = [0u8; NV_INDEX_HEADER_BUF_SIZE];
        let hdr_len = encode_nv_index_header(&auth, &public, &mut hdr_buf).unwrap();
        let total = hdr_len + usize::from(data_size);
        state
            .nv
            .index
            .define_space(handle.0, total as u16, attributes.bits())
            .unwrap();
        state
            .nv
            .index
            .write_item(handle.0, 0, &hdr_buf[..hdr_len])
            .unwrap();
        let mut platform = TestPlatform::default();
        let engine = Engine::init(&mut platform, state);
        engine
            .nv_read_index_header(handle, super::TpmRc::HANDLE.with(Position::handle(1)))
            .unwrap()
    }

    #[test]
    fn validate_nv_public_allows_clear_stclear_with_writedefine() {
        let nv_public = TpmsNvPublic {
            nv_index: Handle(0x0100_0001),
            name_alg: TpmiAlgHash::Sha256,
            attributes: TpmaNv::OWNERWRITE
                | TpmaNv::OWNERREAD
                | TpmaNv::CLEAR_STCLEAR
                | TpmaNv::WRITEDEFINE,
            auth_policy: Tpm2bDigest::new(b"").unwrap(),
            data_size: 8,
        };
        assert_eq!(
            validate_nv_public_attributes::<TestPlatform>(&nv_public, Handle::RH_OWNER, b"", true),
            Ok(())
        );
    }

    #[test]
    fn nv_read_index_header_maps_access_denied_vs_hardware_error() {
        let mut state = State::<TestPlatform>::default();
        let mut platform = TestPlatform::default();
        let engine = Engine::init(&mut platform, &mut state);
        let missing = super::TpmRc::HANDLE.with(Position::handle(1));
        assert!(matches!(
            engine.nv_read_index_header(Handle(0x0100_0001), missing),
            Err(rc) if rc == missing
        ));

        state.nv.index.meta_err = Some(StorageError::HardwareError);
        let engine = Engine::init(&mut platform, &mut state);
        assert!(matches!(
            engine.nv_read_index_header(Handle(0x0100_0001), missing),
            Err(rc) if rc == super::TpmRc::FAILURE
        ));
    }

    #[test]
    fn nv_write_index_attributes_clears_orderly_state_on_stclear_lock() {
        let mut state = State::<TestPlatform>::default();
        let handle = Handle(0x0100_0002);
        let attrs = TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::WRITE_STCLEAR;
        let header = define_test_index(&mut state, handle, attrs, 8);
        state.nv.persistent.orderly_state = Some(OrderlyState::State {
            startup_locality: Locality::ZERO,
        });
        let mut platform = TestPlatform::default();
        let mut engine = Engine::init(&mut platform, &mut state);
        engine
            .nv_write_index_attributes(handle, &header, attrs | TpmaNv::WRITELOCKED)
            .unwrap();
        assert_eq!(state.nv.persistent.orderly_state, None);
    }

    #[test]
    fn nv_write_index_data_checks_bounds_and_chunks_partial_writes() {
        let mut state = State::<TestPlatform>::default();
        let handle = Handle(0x0100_0003);
        let attrs = TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD;
        let header = define_test_index(&mut state, handle, attrs, 100);
        let mut platform = TestPlatform::default();
        {
            let mut engine = Engine::init(&mut platform, &mut state);
            assert!(matches!(
                engine.nv_write_index_data(handle, &header, 95, &[1u8; 6]),
                Err(rc) if rc == super::TpmRc::FAILURE
            ));
            let payload = [0xABu8; 70];
            engine
                .nv_write_index_data(handle, &header, 10, &payload)
                .unwrap();
            let updated = engine
                .nv_read_index_header(handle, super::TpmRc::FAILURE)
                .unwrap();
            assert!(updated.attributes.contains(TpmaNv::WRITTEN));
            // Redundant identical write (> 64-byte chunk) hits conditional skip cleanly.
            engine
                .nv_write_index_data(handle, &updated, 10, &payload)
                .unwrap();
        }
        let mut stored = [0u8; 100];
        state
            .nv
            .index
            .read_item(handle.0, header.metadata_size, &mut stored)
            .unwrap();
        assert_eq!(&stored[..10], &[0xFF; 10]);
        assert_eq!(&stored[10..80], &[0xAB; 70]);
        assert_eq!(&stored[80..100], &[0xFF; 20]);
    }

    #[test]
    fn nv_entity_startup_advances_orderly_counter_only_when_written() {
        let mut state = State::<TestPlatform>::default();
        let unwritten = Handle(0x0100_0010);
        let written = Handle(0x0100_0011);
        let mut base = TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::ORDERLY;
        base.set_type(super::TpmNt::Counter);

        let h_unwritten = define_test_index(&mut state, unwritten, base, 8);
        let h_written = define_test_index(&mut state, written, base | TpmaNv::WRITTEN, 8);
        state
            .nv
            .index
            .write_item(written.0, h_written.metadata_size, &5u64.to_be_bytes())
            .unwrap();

        let mut platform = TestPlatform::default();
        let mut engine = Engine::init(&mut platform, &mut state);
        engine.nv_entity_startup(true, true).unwrap();

        assert_eq!(engine.nv_read_u64_data(unwritten, &h_unwritten), Ok(0));
        assert_eq!(
            engine.nv_read_u64_data(written, &h_written),
            Ok(5 | MAX_ORDERLY_COUNT)
        );
    }

    #[test]
    fn execute_command_persists_nv_on_non_failure_error() {
        let mut state = State::<TestPlatform>::default();
        let mut platform = TestPlatform::default();
        {
            let mut engine = Engine::init(&mut platform, &mut state);
            let mut rsp = [0u8; MAX_RESPONSE_SIZE];
            // Truncated command returns COMMAND_SIZE (!= FAILURE) -> still calls store_nv.
            engine.execute_command(Locality::ZERO, &[0x80, 0x01], &mut rsp);
        }
        assert_eq!(platform.store_calls.get(), 1);
    }

    #[test]
    fn auth_setters_reject_oversized_and_clamp() {
        let mut state = State::<TestPlatform>::default();
        assert!(state.nv.clear.set_platform_auth(b"secret").is_some());
        assert_eq!(state.nv.clear.platform_auth(), b"secret");
        assert!(
            state
                .nv
                .clear
                .set_platform_auth(&[0xAA; TpmiAlgHash::MAX_DIGEST_BYTES + 1])
                .is_none()
        );
        assert_eq!(state.nv.clear.platform_auth(), b"secret");

        assert!(state.nv.persistent.set_owner_auth(b"owner").is_some());
        assert_eq!(state.nv.persistent.owner_auth(), b"owner");
        assert!(
            state
                .nv
                .persistent
                .set_owner_auth(&[0xBB; TpmiAlgHash::MAX_DIGEST_BYTES + 1])
                .is_none()
        );
        assert_eq!(state.nv.persistent.owner_auth(), b"owner");
    }

    #[test]
    fn clear_nv_flush_unavailable_and_rate_limited_are_atomic() {
        use tpm2::commands::{Clear, Startup};
        use tpm2::{TpmSu, errors::TpmRc};
        use tpm2_client::sessions::PasswordSession;
        use tpm2_client::{ClientError, run_command, run_command_with_sessions};

        let mut state = State::<TestPlatform>::default();
        let owner_idx = Handle(0x0100_0050);
        let plat_idx = Handle(0x0100_0051);
        define_test_index(
            &mut state,
            owner_idx,
            TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
            8,
        );
        define_test_index(
            &mut state,
            plat_idx,
            TpmaNv::PLATFORMCREATE | TpmaNv::PPWRITE | TpmaNv::PPREAD,
            8,
        );
        state.nv.persistent.set_owner_auth(b"keep").unwrap();
        let orig_seed = [0x5Au8; crate::state::PRIMARY_SEED_SIZE];
        state.nv.persistent.sp_seed = orig_seed;

        let mut platform = TestPlatform::default();
        let mut engine = Engine::init(&mut platform, &mut state);
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        run_command(
            &Startup {
                startup_type: TpmSu::Clear,
            },
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        // `items()` returning `Unavailable` leaves state and NV indices untouched
        // without latching Failure Mode.
        engine.state_mut().nv.index.items_err = Some(StorageError::Unavailable);
        assert_eq!(
            run_command_with_sessions(
                &Clear {
                    auth_handle: Handle::RH_LOCKOUT,
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp,
            ),
            Err(ClientError::Tpm(TpmRc::NV_UNAVAILABLE))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.persistent.owner_auth(), b"keep");
        assert_eq!(engine.state().nv.persistent.sp_seed, orig_seed);
        engine.state_mut().nv.index.items_err = None;
        assert!(engine.state().nv.index.get_metadata(owner_idx.0).is_ok());

        // `get_metadata()` returning `RateLimited` during the pre-scan leaves
        // state and NV indices untouched without latching Failure Mode.
        engine.state_mut().nv.index.meta_err = Some(StorageError::RateLimited);
        assert_eq!(
            run_command_with_sessions(
                &Clear {
                    auth_handle: Handle::RH_LOCKOUT,
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp,
            ),
            Err(ClientError::Tpm(TpmRc::NV_RATE))
        );
        assert!(engine.state().failure.is_none());
        assert_eq!(engine.state().nv.persistent.owner_auth(), b"keep");
        assert_eq!(engine.state().nv.persistent.sp_seed, orig_seed);
        engine.state_mut().nv.index.meta_err = None;
        assert!(engine.state().nv.index.get_metadata(owner_idx.0).is_ok());

        // Once NV is healthy again, `Clear` deletes the Owner index and keeps the Platform index.
        run_command_with_sessions(
            &Clear {
                auth_handle: Handle::RH_LOCKOUT,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert_eq!(
            engine.state().nv.index.get_metadata(owner_idx.0),
            Err(StorageError::AccessDenied)
        );
        assert!(engine.state().nv.index.get_metadata(plat_idx.0).is_ok());
    }
}
