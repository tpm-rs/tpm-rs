//! Persistent object (`0x81xx_xxxx`) serialization and NV storage helpers.
//!
//! Persistent objects are stored in [`IndexState`](super::IndexState)
//! (`state.nv.index`) alongside NV Indices so they share the single NV dynamic
//! pool and [`nv_capacity`](super::nv_capacity) space accounting. On command
//! execution, persistent handles are loaded on demand into a transient
//! [`ObjectStore`](crate::object::ObjectStore) slot with `is_evict_copy = true`
//! (`ObjectLoadEvict`, Part 1 §27.6–§27.7) and purged automatically at command exit.

use tpm2::crypto::Crypto;
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Marshal, Name, NameBuf, Tpm2b, Tpm2bAuth, Tpm2bPublic, TpmHt, TpmtSensitive, Unmarshal,
};
use zeroize::Zeroizing;

use super::{IndexState, StorageError, nv_capacity};
use crate::Engine;
use crate::object::{
    AuthBuf, DigestBuf, LoadedObject, PublicKeyExportBuf, SeedBuf, SensitiveKeyExportBuf,
};
use crate::object_protection::compute_public_name;
use crate::object_validation::load_object_key;
use crate::platform::Platform;

/// Magic and format version prefix (`'P'`, version 1) for persistent object
/// NV records.
const PERSISTENT_RECORD_MAGIC: [u8; 2] = [0x50, 0x01];

const FLAG_IS_EXTERNAL: u8 = 0x01;
const FLAG_ST_CLEAR: u8 = 0x02;
const FLAG_HAS_SENSITIVE: u8 = 0x04;
const VALID_FLAGS_MASK: u8 = FLAG_IS_EXTERNAL | FLAG_ST_CLEAR | FLAG_HAS_SENSITIVE;

/// Fixed header length: `magic(2) || hierarchy(4) || flags(1)`.
const HEADER_LEN: usize = 7;

/// Upper bound on the canonical byte size of a stored persistent object record:
/// `header(7) || TPM2B_NAME(qualified_name) || TPM2B_AUTH || TPM2B_PUBLIC || [TPM2B_SENSITIVE]`.
pub(crate) const PERSISTENT_RECORD_MAX_SIZE: usize = HEADER_LEN
    + (2 + Name::MAX_BYTES)
    + Tpm2bAuth::MAX_SIZE
    + Tpm2bPublic::MAX_SIZE
    + (2 + TpmtSensitive::MAX_SIZE);

/// Encodes `obj` into canonical persistent NV record bytes in `out`, returning
/// the encoded byte length.
#[inline(never)]
pub(crate) fn encode_persistent_object<C: Crypto>(
    obj: &LoadedObject<C>,
    out: &mut [u8; PERSISTENT_RECORD_MAX_SIZE],
) -> Result<usize, TpmRc> {
    if obj.sequence.is_some() {
        return Err(TpmRc::FAILURE);
    }

    let mut pub_buf = PublicKeyExportBuf::default();
    let public = obj.export_public(&mut pub_buf)?;
    let mut sens_buf = SensitiveKeyExportBuf::default();
    let sensitive = obj.export_sensitive(&mut sens_buf)?;

    let mut flags = 0u8;
    if obj.is_external {
        flags |= FLAG_IS_EXTERNAL;
    }
    if obj.st_clear {
        flags |= FLAG_ST_CLEAR;
    }
    if sensitive.is_some() {
        flags |= FLAG_HAS_SENSITIVE;
    }

    let mut pos = 0usize;
    out[pos..pos + 2].copy_from_slice(&PERSISTENT_RECORD_MAGIC);
    pos += 2;
    out[pos..pos + 4].copy_from_slice(&obj.hierarchy.0.to_be_bytes());
    pos += 4;
    out[pos] = flags;
    pos += 1;

    // QualifiedName (`TPM2B_NAME`, which includes its 2-byte length prefix).
    let mut qn_wire = [0u8; Name::MAX_SIZE];
    let qn_len = obj.qualified_name.as_name().marshal(&mut qn_wire);
    out[pos..pos + qn_len].copy_from_slice(&qn_wire[..qn_len]);
    pos += qn_len;

    // `TPM2B_AUTH`.
    let auth = Tpm2bAuth::new(obj.auth_value.as_slice()).ok_or(TpmRc::FAILURE)?;
    let mut auth_buf = Zeroizing::new([0u8; Tpm2bAuth::MAX_SIZE]);
    let auth_len = auth.marshal(&mut auth_buf);
    out[pos..pos + auth_len].copy_from_slice(&auth_buf[..auth_len]);
    pos += auth_len;

    // `TPM2B_PUBLIC`.
    let pub_2b = Tpm2b(public);
    let mut pub_wire = [0u8; Tpm2bPublic::MAX_SIZE];
    let pub_len = pub_2b.marshal(&mut pub_wire);
    out[pos..pos + pub_len].copy_from_slice(&pub_wire[..pub_len]);
    pos += pub_len;

    // Optional `TPM2B_SENSITIVE` (`u16 len || TPMT_SENSITIVE`).
    if let Some(sens) = sensitive {
        let mut sens_wire = Zeroizing::new([0u8; TpmtSensitive::MAX_SIZE]);
        let sens_len = sens.marshal(&mut sens_wire);
        out[pos..pos + 2].copy_from_slice(&(sens_len as u16).to_be_bytes());
        pos += 2;
        out[pos..pos + sens_len].copy_from_slice(&sens_wire[..sens_len]);
        pos += sens_len;
    }

    Ok(pos)
}

/// Parses the `hierarchy` handle from the fixed prefix of a persistent object
/// NV record (`header_bytes.len() >= HEADER_LEN`).
pub(crate) fn read_persistent_hierarchy(header_bytes: &[u8]) -> Result<Handle, TpmRc> {
    if header_bytes.len() < HEADER_LEN || header_bytes[0..2] != PERSISTENT_RECORD_MAGIC {
        return Err(TpmRc::FAILURE);
    }
    if header_bytes[6] & !VALID_FLAGS_MASK != 0 {
        return Err(TpmRc::FAILURE);
    }
    let raw = u32::from_be_bytes([
        header_bytes[2],
        header_bytes[3],
        header_bytes[4],
        header_bytes[5],
    ]);
    Ok(Handle(raw))
}

/// Decodes a persistent object NV record back into an in-RAM [`LoadedObject`]
/// marked with `is_evict_copy = true`.
///
/// Any structural corruption, truncation, trailing bytes, or cryptographic
/// reload failure returns [`TpmRc::FAILURE`].
#[inline(never)]
pub(crate) fn decode_persistent_object<C: Crypto>(
    handle: Handle,
    data: &[u8],
) -> Result<LoadedObject<C>, TpmRc> {
    decode_object_record(handle, true, data)
}

/// Decodes a canonical object record (written by [`encode_persistent_object`])
/// into a [`LoadedObject`] with the given `handle` and `is_evict_copy` flag.
///
/// Used by both persistent object loading (`is_evict_copy = true`) and
/// `TPM2_ContextLoad` (`is_evict_copy = false`). Any structural corruption,
/// truncation, trailing bytes, or cryptographic reload failure returns
/// [`TpmRc::FAILURE`].
#[inline(never)]
pub(crate) fn decode_object_record<C: Crypto>(
    handle: Handle,
    is_evict_copy: bool,
    data: &[u8],
) -> Result<LoadedObject<C>, TpmRc> {
    let hierarchy = read_persistent_hierarchy(data)?;
    let flags = data[6];
    let is_external = (flags & FLAG_IS_EXTERNAL) != 0;
    let st_clear = (flags & FLAG_ST_CLEAR) != 0;
    let has_sensitive = (flags & FLAG_HAS_SENSITIVE) != 0;

    let mut cursor = &data[HEADER_LEN..];

    // QualifiedName (`TPM2B_NAME`).
    let qn_name = Name::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?;
    let qualified_name = NameBuf::from(qn_name);

    // `TPM2B_AUTH`.
    let auth = Tpm2bAuth::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?;
    let auth_value = AuthBuf::from_slice(auth.as_slice()).ok_or(TpmRc::FAILURE)?;

    // `TPM2B_PUBLIC`.
    let pub_2b = Tpm2bPublic::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?;
    let public = &pub_2b.0;
    let name_alg = public.name_alg.ok_or(TpmRc::FAILURE)?;

    // Optional `TPM2B_SENSITIVE`.
    let sensitive = if has_sensitive {
        let sens_len = usize::from(u16::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?);
        let sens_raw = cursor.get(..sens_len).ok_or(TpmRc::FAILURE)?;
        cursor = &cursor[sens_len..];
        let mut sens_cursor = sens_raw;
        let sens = TpmtSensitive::unmarshal(&mut sens_cursor).map_err(|_| TpmRc::FAILURE)?;
        if !sens_cursor.is_empty() {
            return Err(TpmRc::FAILURE);
        }
        Some(sens)
    } else {
        None
    };

    if !cursor.is_empty() {
        return Err(TpmRc::FAILURE);
    }

    let key = load_object_key::<C>(
        public,
        name_alg,
        sensitive.as_ref(),
        Position::parameter(1),
        Position::parameter(1),
    )
    .map_err(|_| TpmRc::FAILURE)?;

    let name = compute_public_name::<C>(public, name_alg).map_err(|_| TpmRc::FAILURE)?;
    let auth_policy = DigestBuf::from_slice(public.auth_policy.as_slice()).ok_or(TpmRc::FAILURE)?;
    let seed_value = match &sensitive {
        Some(s) => SeedBuf::from_slice(s.seed_value.as_slice()).ok_or(TpmRc::FAILURE)?,
        None => SeedBuf::default(),
    };

    Ok(LoadedObject {
        handle,
        hierarchy,
        object_attributes: public.object_attributes,
        name_alg,
        name,
        qualified_name,
        auth_value,
        auth_policy,
        seed_value,
        st_clear,
        is_external,
        is_evict_copy,
        sequence: None,
        key,
    })
}

/// Maps an NV storage error on a non-allocating read, write, metadata, or
/// delete path where `StorageError::OutOfBounds` indicates corrupt or truncated
/// NV state and must latch Failure Mode (`TPM_RC_FAILURE`, Part 1 §9.2.3.2,
/// §9.4).
fn map_nv_access_err(err: StorageError) -> TpmRc {
    match err {
        StorageError::Unavailable => TpmRc::NV_UNAVAILABLE,
        StorageError::RateLimited => TpmRc::NV_RATE,
        StorageError::OutOfBounds | StorageError::AccessDenied | StorageError::HardwareError => {
            TpmRc::FAILURE
        }
    }
}

impl<P: Platform> Engine<'_, P> {
    /// Persists the transient object at `obj_handle` to NV under
    /// `persistent_handle` (`NvAddEvictObject`).
    pub(crate) fn nv_persist_object(
        &mut self,
        persistent_handle: Handle,
        obj_handle: Handle,
    ) -> Result<(), TpmRc> {
        match self.state.nv.index.get_metadata(persistent_handle.0) {
            Ok(_) => return Err(TpmRc::NV_DEFINED),
            Err(StorageError::AccessDenied) => {}
            Err(err) => return Err(map_nv_access_err(err)),
        }

        if self.state.nv.index.nv_capacity() < nv_capacity::NV_MEMORY_SIZE as usize {
            return Err(TpmRc::NV_SPACE);
        }
        let usage = nv_capacity::scan(&self.state.nv.index).map_err(map_nv_access_err)?;
        if !usage.can_add_evict_object() {
            return Err(TpmRc::NV_SPACE);
        }

        let mut encoded = Zeroizing::new([0u8; PERSISTENT_RECORD_MAX_SIZE]);
        let encoded_len = {
            let obj = self.state.objects.get(obj_handle).ok_or(TpmRc::FAILURE)?;
            encode_persistent_object(obj, &mut encoded)?
        };
        let encoded_u16 = u16::try_from(encoded_len).map_err(|_| TpmRc::NV_SPACE)?;

        self.state
            .nv
            .index
            .define_space(persistent_handle.0, encoded_u16, 0)
            .map_err(|err| match err {
                StorageError::AccessDenied => TpmRc::NV_DEFINED,
                StorageError::OutOfBounds => TpmRc::NV_SPACE,
                other => map_nv_access_err(other),
            })?;

        if let Err(err) =
            self.state
                .nv
                .index
                .write_item(persistent_handle.0, 0, &encoded[..encoded_len])
        {
            // Roll back the empty space definition so NV never retains a
            // partially written record; if rollback itself fails, latch FAILURE.
            if self
                .state
                .nv
                .index
                .undefine_space(persistent_handle.0)
                .is_err()
            {
                return Err(TpmRc::FAILURE);
            }
            return Err(map_nv_access_err(err));
        }

        self.state.nv.persistent.orderly_state = None;
        Ok(())
    }

    /// Evicts (deletes) the persistent object at `persistent_handle` from NV
    /// (`NvDeleteEvict`).
    pub(crate) fn nv_evict_object(
        &mut self,
        persistent_handle: Handle,
        blame: Position,
    ) -> Result<(), TpmRc> {
        self.state
            .nv
            .index
            .undefine_space(persistent_handle.0)
            .map_err(|err| match err {
                StorageError::AccessDenied => TpmRc::HANDLE.with(blame),
                other => map_nv_access_err(other),
            })?;
        self.state.nv.persistent.orderly_state = None;
        Ok(())
    }

    /// Pre-validates every persistent object header before `TPM2_Clear` begins
    /// mutating NV so `NV_UNAVAILABLE` / `NV_RATE` / corrupt-header errors
    /// leave both NV indices and persistent objects completely untouched.
    pub(crate) fn nv_precheck_owner_persistent_objects(&self) -> Result<(), TpmRc> {
        let toc = self.state.nv.index.items().map_err(map_nv_access_err)?;
        for item in toc.iter().filter(|item| item.in_use != 0) {
            let handle = Handle(item.handle);
            if handle.handle_type() != Some(TpmHt::Persistent) {
                continue;
            }
            let mut hdr = [0u8; HEADER_LEN];
            self.state
                .nv
                .index
                .read_item(handle.0, 0, &mut hdr)
                .map_err(map_nv_access_err)?;
            let _ = read_persistent_hierarchy(&hdr)?;
        }
        Ok(())
    }

    /// Deletes all Owner and Endorsement persistent objects from NV
    /// (`NvFlushHierarchy` for `TPM2_Clear`), preserving Platform persistent
    /// objects.
    ///
    /// Call [`Self::nv_precheck_owner_persistent_objects`] (and
    /// [`Self::nv_precheck_owner_indices`]) first; any failure once deletion
    /// starts latches Failure Mode (`TpmRc::FAILURE`).
    pub(crate) fn nv_delete_owner_persistent_objects(&mut self) -> Result<(), TpmRc> {
        let toc = self.state.nv.index.items().map_err(|_| TpmRc::FAILURE)?;
        for item in toc.iter().filter(|item| item.in_use != 0) {
            let handle = Handle(item.handle);
            if handle.handle_type() != Some(TpmHt::Persistent) {
                continue;
            }
            let mut hdr = [0u8; HEADER_LEN];
            self.state
                .nv
                .index
                .read_item(handle.0, 0, &mut hdr)
                .map_err(|_| TpmRc::FAILURE)?;
            let hierarchy = read_persistent_hierarchy(&hdr)?;
            if matches!(
                hierarchy.normalize_hierarchy(),
                Handle::RH_OWNER | Handle::RH_ENDORSEMENT
            ) {
                self.state
                    .nv
                    .index
                    .undefine_space(handle.0)
                    .map_err(|_| TpmRc::FAILURE)?;
            }
        }
        Ok(())
    }

    /// Ensures a persistent handle (`0x81xx_xxxx`) is loaded from NV into a
    /// temporary `ObjectStore` slot (`is_evict_copy = true`) for the duration
    /// of the current command (`ObjectLoadEvict`, Part 1 §27.6–§27.7).
    ///
    /// Non-persistent handles are a no-op and left to [`Engine::resolve_object`].
    /// When `allow_disabled_eh` is `true` (used solely by `TPM2_EvictControl`),
    /// persistent Endorsement objects remain loadable even when `ehEnable` is
    /// clear (matching `Object.c::ObjectLoadEvict`).
    pub(crate) fn ensure_object_loaded(
        &mut self,
        handle: Handle,
        pos: Position,
        allow_disabled_eh: bool,
    ) -> Result<(), TpmRc> {
        if handle.handle_type() != Some(TpmHt::Persistent) {
            return Ok(());
        }

        // Check handle-range hierarchy enablement (`Object.c:878-886`).
        if handle.0 >= 0x8180_0000 {
            if !self.state.ph_enable {
                return Err(TpmRc::HANDLE.with(pos));
            }
        } else if !self.state.nv.clear.sh_enable {
            return Err(TpmRc::HANDLE.with(pos));
        }

        // Reuse if already resident (e.g. same persistent handle passed in two
        // handle slots such as `Certify(p, p)`).
        if let Some(existing) = self.state.objects.get(handle) {
            let disabled = !self.state.is_hierarchy_enabled(existing.hierarchy)
                && !(allow_disabled_eh
                    && existing.hierarchy.normalize_hierarchy() == Handle::RH_ENDORSEMENT);
            if disabled {
                return Err(TpmRc::HANDLE.with(pos));
            }
            return Ok(());
        }

        let meta = match self.state.nv.index.get_metadata(handle.0) {
            Ok(m) => m,
            Err(StorageError::AccessDenied) => return Err(TpmRc::HANDLE.with(pos)),
            Err(StorageError::Unavailable) => return Err(TpmRc::NV_UNAVAILABLE),
            Err(StorageError::RateLimited) => return Err(TpmRc::NV_RATE),
            Err(_) => return Err(TpmRc::FAILURE),
        };

        if !self.state.objects.has_free_slot() {
            return Err(TpmRc::OBJECT_MEMORY);
        }

        let data_len = usize::from(meta.data_size);
        if !(HEADER_LEN..=PERSISTENT_RECORD_MAX_SIZE).contains(&data_len) {
            return Err(TpmRc::FAILURE);
        }

        let mut buf = Zeroizing::new([0u8; PERSISTENT_RECORD_MAX_SIZE]);
        self.state
            .nv
            .index
            .read_item(handle.0, 0, &mut buf[..data_len])
            .map_err(|err| match err {
                StorageError::Unavailable => TpmRc::NV_UNAVAILABLE,
                StorageError::RateLimited => TpmRc::NV_RATE,
                _ => TpmRc::FAILURE,
            })?;

        let obj = decode_persistent_object::<P::Crypto>(handle, &buf[..data_len])?;
        let disabled = !self.state.is_hierarchy_enabled(obj.hierarchy)
            && !(allow_disabled_eh
                && obj.hierarchy.normalize_hierarchy() == Handle::RH_ENDORSEMENT);
        if disabled {
            return Err(TpmRc::HANDLE.with(pos));
        }

        self.state.objects.insert(obj)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tpm2::crypto::{
        EccCoordBuffer, EccPrivateKey, EccPublicKey, MAX_ECC_COORD_BYTES, MldsaPrivateKey,
        MldsaPubKeyBuffer, MldsaPublicKey, MlkemPrivateKey, MlkemPubKeyBuffer, MlkemPublicKey,
        backend::Random,
    };
    use tpm2::{
        AlgSym, Handle, NameBuf, TpmEccCurve, TpmaObject, TpmiAlgCipherMode, TpmiAlgHash,
        TpmiAlgSymMode, TpmiMldsaParms, TpmiMlkemParms, TpmsEccParms, TpmsHashMldsaParms,
        TpmsMldsaParms, TpmsMlkemParms, TpmtEccScheme, TpmtKeyedHashScheme, TpmtSymDefObject,
    };
    use tpm2_boringssl::BoringSsl as CryptoBackend;

    use super::*;
    use crate::object::{KeyedHashSecret, ObjectKey, PublicKeyExportBuf, SymKeySecret};
    use crate::object_validation::compute_symmetric_unique;

    fn roundtrip_and_assert(obj: &LoadedObject<CryptoBackend>, handle: Handle) {
        let mut buf = Zeroizing::new([0u8; PERSISTENT_RECORD_MAX_SIZE]);
        let len = encode_persistent_object(obj, &mut buf).unwrap();
        assert_eq!(
            read_persistent_hierarchy(&buf[..len]).unwrap(),
            obj.hierarchy
        );

        let decoded = decode_persistent_object::<CryptoBackend>(handle, &buf[..len]).unwrap();
        assert_eq!(decoded.handle, handle);
        assert!(decoded.is_evict_copy);
        assert_eq!(decoded.hierarchy, obj.hierarchy);
        assert_eq!(decoded.object_attributes, obj.object_attributes);
        assert_eq!(decoded.name_alg, obj.name_alg);
        assert_eq!(decoded.name, obj.name);
        assert_eq!(decoded.qualified_name, obj.qualified_name);
        assert_eq!(decoded.auth_value.as_slice(), obj.auth_value.as_slice());
        assert_eq!(decoded.auth_policy.as_slice(), obj.auth_policy.as_slice());
        assert_eq!(decoded.seed_value.as_slice(), obj.seed_value.as_slice());
        assert_eq!(decoded.st_clear, obj.st_clear);
        assert_eq!(decoded.is_external, obj.is_external);
        assert_eq!(decoded.key.has_private(), obj.key.has_private());

        // Truncated or trailing bytes must fail with `TPM_RC_FAILURE`.
        assert_eq!(
            decode_persistent_object::<CryptoBackend>(handle, &buf[..len - 1]).err(),
            Some(TpmRc::FAILURE)
        );
        let mut with_extra = Zeroizing::new([0u8; PERSISTENT_RECORD_MAX_SIZE]);
        with_extra[..len].copy_from_slice(&buf[..len]);
        with_extra[len] = 0xFF;
        assert_eq!(
            decode_persistent_object::<CryptoBackend>(handle, &with_extra[..len + 1]).err(),
            Some(TpmRc::FAILURE)
        );
        // Bad magic or unknown flag bit -> `TPM_RC_FAILURE`.
        let mut bad_magic = Zeroizing::new([0u8; PERSISTENT_RECORD_MAX_SIZE]);
        bad_magic[..len].copy_from_slice(&buf[..len]);
        bad_magic[0] ^= 0xFF;
        assert_eq!(
            decode_persistent_object::<CryptoBackend>(handle, &bad_magic[..len]).err(),
            Some(TpmRc::FAILURE)
        );
        let mut bad_flag = Zeroizing::new([0u8; PERSISTENT_RECORD_MAX_SIZE]);
        bad_flag[..len].copy_from_slice(&buf[..len]);
        bad_flag[6] |= 0x80;
        assert_eq!(
            decode_persistent_object::<CryptoBackend>(handle, &bad_flag[..len]).err(),
            Some(TpmRc::FAILURE)
        );
    }

    fn finalize_names(obj: &mut LoadedObject<CryptoBackend>, qn_tag: u8) {
        let mut pb = PublicKeyExportBuf::default();
        let pub_area = obj.export_public(&mut pb).unwrap();
        obj.name = compute_public_name::<CryptoBackend>(&pub_area, obj.name_alg).unwrap();
        let mut qd = [qn_tag; 32];
        qd[0] = 0xAA;
        obj.qualified_name = NameBuf::Digest(tpm2::TpmtHaBuf::Sha256(qd));
    }

    #[test]
    fn persistent_codec_roundtrip_all_key_types_and_public_only() {
        let mut rng = <CryptoBackend as Random>::Rng::default();
        let persist_h = Handle(0x8100_0001);

        // 1. ECC P-256 private + public.
        let ecc_priv = EccPrivateKey::<CryptoBackend>::generate(
            &mut rng,
            TpmEccCurve::NistP256,
            Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
        )
        .unwrap();
        let mut ex: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
        let mut ey: EccCoordBuffer = [0u8; MAX_ECC_COORD_BYTES];
        let ecc_pt = ecc_priv.point(&mut ex, &mut ey).unwrap();
        let ecc_pub = EccPublicKey::<CryptoBackend>::load(
            TpmEccCurve::NistP256,
            Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
            ecc_pt,
        )
        .unwrap()
        .unwrap();
        let mut obj_ecc = LoadedObject {
            handle: Handle(0x8000_0000),
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::Empty,
            qualified_name: NameBuf::Empty,
            auth_value: AuthBuf::from_slice(b"pw").unwrap(),
            auth_policy: DigestBuf::from_slice(&[0x44; 32]).unwrap(),
            seed_value: SeedBuf::from_slice(&[0x55; 32]).unwrap(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Ecc {
                parms: TpmsEccParms {
                    symmetric: None,
                    scheme: Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
                    curve_id: TpmEccCurve::NistP256,
                    kdf: None,
                },
                public: ecc_pub,
                private: Some(ecc_priv),
            },
        };
        finalize_names(&mut obj_ecc, 1);
        roundtrip_and_assert(&obj_ecc, persist_h);

        // 2. ML-DSA-87 public-only (largest public key) in Endorsement hierarchy.
        let mldsa_priv =
            MldsaPrivateKey::<CryptoBackend>::generate(&mut rng, TpmiMldsaParms::Mldsa87).unwrap();
        let mut mldsa_pk_buf: MldsaPubKeyBuffer = [0u8; TpmiMldsaParms::MAX_PUB_KEY_BYTES];
        let mldsa_pk = mldsa_priv.public(&mut mldsa_pk_buf).unwrap();
        let mldsa_pub = MldsaPublicKey::<CryptoBackend>::load(TpmiMldsaParms::Mldsa87, mldsa_pk)
            .unwrap()
            .unwrap();
        let mut obj_mldsa_pub = LoadedObject {
            handle: Handle(0x8000_0001),
            hierarchy: Handle::RH_ENDORSEMENT,
            object_attributes: TpmaObject::SIGN_ENCRYPT,
            name_alg: TpmiAlgHash::Sha384,
            name: NameBuf::Empty,
            qualified_name: NameBuf::Empty,
            auth_value: AuthBuf::default(),
            auth_policy: DigestBuf::default(),
            seed_value: SeedBuf::default(),
            st_clear: false,
            is_external: true,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Mldsa {
                parms: TpmsMldsaParms {
                    parameter_set: TpmiMldsaParms::Mldsa87,
                    allow_external_mu: false,
                },
                public: mldsa_pub,
                private: None,
            },
        };
        finalize_names(&mut obj_mldsa_pub, 2);
        roundtrip_and_assert(&obj_mldsa_pub, Handle(0x8100_0002));

        // 3. HashML-DSA-44 private+public.
        let hmldsa_priv =
            MldsaPrivateKey::<CryptoBackend>::generate(&mut rng, TpmiMldsaParms::Mldsa44).unwrap();
        let mut hmldsa_pk_buf: MldsaPubKeyBuffer = [0u8; TpmiMldsaParms::MAX_PUB_KEY_BYTES];
        let hmldsa_pk = hmldsa_priv.public(&mut hmldsa_pk_buf).unwrap();
        let hmldsa_pub = MldsaPublicKey::<CryptoBackend>::load(TpmiMldsaParms::Mldsa44, hmldsa_pk)
            .unwrap()
            .unwrap();
        let mut obj_hmldsa = LoadedObject {
            handle: Handle(0x8000_0002),
            hierarchy: Handle::RH_PLATFORM,
            object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::Empty,
            qualified_name: NameBuf::Empty,
            auth_value: AuthBuf::from_slice(b"plat").unwrap(),
            auth_policy: DigestBuf::default(),
            seed_value: SeedBuf::from_slice(&[0x12; 32]).unwrap(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::HashMldsa {
                parms: TpmsHashMldsaParms {
                    parameter_set: TpmiMldsaParms::Mldsa44,
                    hash_alg: TpmiAlgHash::Sha256,
                },
                public: hmldsa_pub,
                private: Some(hmldsa_priv),
            },
        };
        finalize_names(&mut obj_hmldsa, 3);
        roundtrip_and_assert(&obj_hmldsa, Handle(0x8180_0001));

        // 4. ML-KEM-768 storage key.
        let mlkem_priv =
            MlkemPrivateKey::<CryptoBackend>::generate(&mut rng, TpmiMlkemParms::Mlkem768).unwrap();
        let mut mlkem_pk_buf: MlkemPubKeyBuffer = [0u8; TpmiMlkemParms::MAX_PUB_KEY_BYTES];
        let mlkem_pk = mlkem_priv.public(&mut mlkem_pk_buf).unwrap();
        let mlkem_pub = MlkemPublicKey::<CryptoBackend>::load(TpmiMlkemParms::Mlkem768, mlkem_pk)
            .unwrap()
            .unwrap();
        let mut obj_mlkem = LoadedObject {
            handle: Handle(0x8000_0003),
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::DECRYPT | TpmaObject::RESTRICTED | TpmaObject::FIXED_TPM,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::Empty,
            qualified_name: NameBuf::Empty,
            auth_value: AuthBuf::default(),
            auth_policy: DigestBuf::default(),
            seed_value: SeedBuf::from_slice(&[0x34; 32]).unwrap(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Mlkem {
                parms: TpmsMlkemParms {
                    symmetric: Some(TpmtSymDefObject {
                        alg: AlgSym::Aes128,
                        mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                    }),
                    parameter_set: TpmiMlkemParms::Mlkem768,
                },
                public: mlkem_pub,
                private: Some(mlkem_priv),
            },
        };
        finalize_names(&mut obj_mlkem, 4);
        roundtrip_and_assert(&obj_mlkem, Handle(0x8100_0003));

        // 5. KeyedHash + SymCipher.
        let seed = [0x66u8; 32];
        let secret = b"my-hmac-key";
        let kh_attrs = TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH;
        let kh_unique =
            compute_symmetric_unique::<CryptoBackend>(TpmiAlgHash::Sha256, kh_attrs, &seed, secret)
                .unwrap();
        let mut obj_kh = LoadedObject {
            handle: Handle(0x8000_0004),
            hierarchy: Handle::RH_OWNER,
            object_attributes: kh_attrs,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::Empty,
            qualified_name: NameBuf::Empty,
            auth_value: AuthBuf::from_slice(b"kh").unwrap(),
            auth_policy: DigestBuf::default(),
            seed_value: SeedBuf::from_slice(&seed).unwrap(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::KeyedHash {
                scheme: Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
                unique: kh_unique,
                secret: Some(KeyedHashSecret::new(secret).unwrap()),
            },
        };
        finalize_names(&mut obj_kh, 5);
        roundtrip_and_assert(&obj_kh, Handle(0x8100_0004));

        let sym_key = [0x99u8; 16];
        let sym_attrs = TpmaObject::DECRYPT | TpmaObject::USER_WITH_AUTH;
        let sym_unique = compute_symmetric_unique::<CryptoBackend>(
            TpmiAlgHash::Sha256,
            sym_attrs,
            &seed,
            &sym_key,
        )
        .unwrap();
        let mut obj_sym = LoadedObject {
            handle: Handle(0x8000_0005),
            hierarchy: Handle::RH_OWNER,
            object_attributes: sym_attrs,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::Empty,
            qualified_name: NameBuf::Empty,
            auth_value: AuthBuf::default(),
            auth_policy: DigestBuf::default(),
            seed_value: SeedBuf::from_slice(&seed).unwrap(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                },
                unique: sym_unique,
                key: Some(SymKeySecret::new(&sym_key).unwrap()),
            },
        };
        finalize_names(&mut obj_sym, 6);
        roundtrip_and_assert(&obj_sym, Handle(0x8100_0005));
    }
}
