//! NV Index header decoding, access/attribute validation, and per-boot
//! lifecycle operations for [`Engine`].
#![allow(dead_code)] // Used by `handler::nv` in follow-up PR 3/3.

use tpm2::crypto::check_hash_supported;
use tpm2::errors::{Position, TpmRc};
use tpm2::limits::MAX_NV_BUFFER_SIZE;
use tpm2::{
    Handle, Tpm2b, Tpm2bAuth, Tpm2bDigest, Tpm2bNvPublic, TpmHt, TpmNt, TpmaNv, TpmiAlgHash,
    TpmsNvPublic,
};
use zeroize::Zeroize;

use crate::Engine;
use crate::nv::record::{NV_INDEX_HEADER_BUF_SIZE, NvIndexRecord, encode_nv_index_header};
use crate::nv::{IndexState, orderly_ram};
use crate::platform::Platform;
use crate::session::{ParsedSessions, strip_trailing_zeros, verify_password_auth};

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

/// Common read access checks (`NvReadAccessChecks`).
pub(crate) fn nv_read_access_checks(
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
    /// `RH_OWNER`, and `phEnable` once `HierarchyControl` is implemented).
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
            Handle::RH_OWNER => self.state.nv.clear.sh_enable,
            _ => true,
        };
        if !enabled {
            return Err(TpmRc::HIERARCHY.with(pos));
        }
        Ok(())
    }

    /// Verifies authorization for an NV command handle (`RH_OWNER`, `RH_PLATFORM`,
    /// or an NV Index authorizing itself) using session `session_idx` (0-based).
    ///
    /// When `auth_handle` is an NV Index, `auth_header` must be that index's
    /// accessible header.
    pub(crate) fn authorize_nv_handle(
        &self,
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
        let (expected, da_exempt): (&[u8], bool) = if auth_handle == Handle::RH_OWNER {
            (self.state.nv.persistent.owner_auth(), true)
        } else if auth_handle == Handle::RH_PLATFORM {
            (self.state.nv.clear.platform_auth(), true)
        } else if let Some(hdr) = auth_header
            && auth_handle == hdr.nv_index
        {
            // PIN indices require `pinCount < pinLimit` validation and counter
            // updates during session processing, which are not yet implemented.
            if matches!(
                hdr.attributes.get_index_type(),
                Some(TpmNt::PinFail | TpmNt::PinPass)
            ) {
                return Err(TpmRc::AUTH_UNAVAILABLE);
            }
            let attr_needed = if write {
                TpmaNv::AUTHWRITE
            } else {
                TpmaNv::AUTHREAD
            };
            if !hdr.attributes.contains(attr_needed) {
                return Err(TpmRc::AUTH_UNAVAILABLE);
            }
            (
                &hdr.auth[..hdr.auth_len],
                hdr.attributes.contains(TpmaNv::NO_DA),
            )
        } else {
            return Err(TpmRc::VALUE.with(auth_pos));
        };
        if !verify_password_auth::<P::Crypto>(auth_cmd, expected) {
            let rc = if da_exempt {
                TpmRc::BAD_AUTH
            } else {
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
        let meta = storage.get_metadata(nv_index.0).map_err(|_| missing)?;
        let read_len = usize::from(meta.data_size).min(NV_INDEX_HEADER_BUF_SIZE);
        let mut read_buf = [0u8; NV_INDEX_HEADER_BUF_SIZE];
        storage
            .read_item(nv_index.0, 0, &mut read_buf[..read_len])
            .map_err(|_| TpmRc::FAILURE)?;
        let record = NvIndexRecord::decode(&read_buf[..read_len])?;
        NvIndexHeader::from_record(&record)
    }

    pub(crate) fn nv_accessible_index_header(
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

    pub(crate) fn nv_write_index_attributes(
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

    pub(crate) fn nv_prepare_index_update(&mut self, attributes: TpmaNv) {
        if attributes.contains(TpmaNv::ORDERLY) {
            self.state.nv.persistent.orderly_state = None;
        }
    }

    pub(crate) fn nv_write_index_data(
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
            .map_err(|_| TpmRc::FAILURE)?;
        Ok(u64::from_be_bytes(val_bytes))
    }

    pub(crate) fn nv_delete_index(
        &mut self,
        nv_index: Handle,
        header: &NvIndexHeader,
    ) -> Result<(), TpmRc> {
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
            let header = self.nv_read_index_header(Handle(item.handle), TpmRc::FAILURE)?;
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
pub(crate) fn validate_nv_public_attributes<P: Platform>(
    nv_public: &TpmsNvPublic<'_>,
    auth_handle: Handle,
    auth: &[u8],
) -> Result<(), TpmRc> {
    let blame_public = Position::parameter(2);
    let blame_auth = Position::parameter(1);
    let blame_auth_handle = Position::handle(1);

    // Validate `publicInfo.nvIndex` (`TPMI_RH_NV_LEGACY_INDEX`, Part 2 Table 68)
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

    let nv_type = index_type(attributes, Some(blame_public))?;

    // Per TCG TPM 2.0 v185 `NV_spt.c`, `TPM_NT_PIN_FAIL` and `TPM_NT_PIN_PASS`
    // are gated on `CC_PolicySecret` and session PIN counter handling, which
    // are not yet implemented.
    let size_ok = match nv_type {
        TpmNt::Ordinary => nv_public.data_size <= MAX_NV_INDEX_SIZE,
        TpmNt::Extend => nv_public.data_size == name_size,
        TpmNt::Counter | TpmNt::Bits => nv_public.data_size == 8,
        TpmNt::PinFail | TpmNt::PinPass => {
            return Err(TpmRc::ATTRIBUTES.with(blame_public));
        }
    };
    if !size_ok {
        return Err(TpmRc::SIZE.with(blame_public));
    }

    if nv_type == TpmNt::Counter && attributes.contains(TpmaNv::CLEAR_STCLEAR) {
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
    use tpm2::crypto::CryptoError;
    use tpm2::crypto::backend::Random;
    use tpm2::{Handle, Tpm2bDigest, TpmaNv, TpmiAlgHash, TpmsNvPublic};
    use tpm2_rustcrypto::RustCrypto;

    use super::validate_nv_public_attributes;
    use crate::nv::nv_capacity::NV_MEMORY_SIZE;
    use crate::nv::ram_storage_mock::RamStorageMock;
    use crate::platform::{EvictData, FixedSlots, Platform};

    #[derive(Default)]
    struct DummyEvictData;
    impl EvictData for DummyEvictData {}

    #[derive(Default)]
    struct TestPlatform;
    impl Platform for TestPlatform {
        type Crypto = RustCrypto;
        type IndexData = RamStorageMock<{ NV_MEMORY_SIZE as usize }>;
        type EvictData = DummyEvictData;
        type PcrState = ();
        type ObjectSlots = FixedSlots<crate::object::LoadedObject<Self::Crypto>, 0>;
        type SessionSlots = FixedSlots<crate::state::Session, 0>;

        fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
            Ok(())
        }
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
            validate_nv_public_attributes::<TestPlatform>(&nv_public, Handle::RH_OWNER, b""),
            Ok(())
        );
    }
}
