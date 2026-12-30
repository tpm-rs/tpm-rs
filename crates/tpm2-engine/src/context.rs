//! Saved context protection and canonical `#![no_std]` serialization
//! (`TPM2_ContextSave` / `TPM2_ContextLoad`, TPM 2.0 Part 1 §27.3).

use tpm2::crypto::{Block, CipherInput, Crypto, Direction, SymmetricKey, hmac, kdfa};
use tpm2::errors::{Position, TpmRc};
use tpm2::limits::{self, Tag};
use tpm2::{
    AlgSym, Handle, Marshal, Name, NameBuf, PublicParmsAndId, Tpm2b, Tpm2bAuth, Tpm2bDigest,
    Tpm2bNonce, Tpm2bPublic, TpmCc, TpmiAlgHash, TpmtHa, TpmtSensitive, TpmtSymDef,
    TpmuSensitiveComposite, Unmarshal,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::nv::persistent::{
    PERSISTENT_RECORD_MAX_SIZE, decode_object_record, encode_persistent_object,
};
use crate::object::{
    AuthBuf, DigestBuf, KeyedHashSecret, LoadedObject, ObjectKey, PublicKeyExportBuf, SeedBuf,
    SensitiveKeyExportBuf, SequenceType, SymKeySecret,
};
use crate::object_validation::load_object_key;
use crate::platform::Platform;
use crate::state::{PolicyState, Session, SessionKind};

/// Reserved `savedHandle` for a regular transient object (`!st_clear`).
pub(crate) const SAVED_HANDLE_OBJECT: Handle = Handle(0x8000_0000);
/// Reserved `savedHandle` for a sequence object.
pub(crate) const SAVED_HANDLE_SEQUENCE: Handle = Handle(0x8000_0001);
/// Reserved `savedHandle` for a transient object with `stClear` set (directly
/// or inherited from an ancestor).
pub(crate) const SAVED_HANDLE_ST_CLEAR: Handle = Handle(0x8000_0002);

/// Context plaintext payload tag for a regular transient object.
pub(crate) const PAYLOAD_TAG_OBJECT: u8 = 0x01;
/// Context plaintext payload tag for a sequence object.
pub(crate) const PAYLOAD_TAG_SEQUENCE: u8 = 0x02;
/// Context plaintext payload tag for an authorization session.
pub(crate) const PAYLOAD_TAG_SESSION: u8 = 0x03;

const SEQ_FLAG_ST_CLEAR: u8 = 0x01;
const SEQ_FLAG_IS_EXTERNAL: u8 = 0x02;
const SEQ_FLAG_HAS_SENSITIVE: u8 = 0x04;
const SEQ_VALID_FLAGS_MASK: u8 = SEQ_FLAG_ST_CLEAR | SEQ_FLAG_IS_EXTERNAL | SEQ_FLAG_HAS_SENSITIVE;

const SESSION_KIND_HMAC: u8 = 0;
const SESSION_KIND_AUDIT: u8 = 1;
const SESSION_KIND_POLICY: u8 = 2;
const SESSION_KIND_TRIAL: u8 = 3;

const POLICY_FLAG_AUTH_VALUE: u8 = 0x01;
const POLICY_FLAG_PASSWORD: u8 = 0x02;
const POLICY_VALID_FLAGS_MASK: u8 = POLICY_FLAG_AUTH_VALUE | POLICY_FLAG_PASSWORD;

const SESSION_FLAG_DA_BOUND: u8 = 0x01;
const SESSION_FLAG_LOCKOUT_BOUND: u8 = 0x02;
const SESSION_VALID_FLAGS_MASK: u8 = SESSION_FLAG_DA_BOUND | SESSION_FLAG_LOCKOUT_BOUND;

/// Size in bytes of the encrypted sequence fingerprint (Part 1 §27.3.1).
const FINGERPRINT_LEN: usize = core::mem::size_of::<u64>();

/// Upper bound on an encoded sequence payload (excluding the 1-byte payload tag):
/// `seq_type(1) || flags(1) || name || qn || auth || TPM2B_PUBLIC || [2B || TPMT_SENSITIVE]`.
const SEQUENCE_PAYLOAD_MAX_SIZE: usize = 2
    + Name::MAX_SIZE * 2
    + Tpm2bAuth::MAX_SIZE
    + Tpm2bPublic::MAX_SIZE
    + (2 + TpmtSensitive::MAX_SIZE);

/// Upper bound on an encoded `PolicyState`:
/// `digest || opt_cc(1+4) || opt_cp_hash(1+TpmtHa) || start(8) || timeout(8) || epoch(4) || flags(1) || opt_pcr(1+4)`.
const POLICY_STATE_MAX_SIZE: usize =
    TpmtHa::MAX_SIZE + (1 + 4) + (1 + TpmtHa::MAX_SIZE) + 8 + 8 + 4 + 1 + (1 + 4);

/// Upper bound on an encoded `Session` payload (excluding the 1-byte payload tag):
/// `handle(4) || kind_tag(1) || policy || nonce || key || sym || opt_bind(1+Name::MAX_BYTES) || flags(1)`.
const SESSION_PAYLOAD_MAX_SIZE: usize = 4
    + 1
    + POLICY_STATE_MAX_SIZE
    + Tpm2bNonce::MAX_SIZE
    + Tpm2bAuth::MAX_SIZE
    + <Option<TpmtSymDef>>::MAX_SIZE
    + (1 + Name::MAX_BYTES)
    + 1;

const fn max_usize(a: usize, b: usize) -> usize {
    if a >= b { a } else { b }
}

/// Maximum byte length of the plaintext payload (`payload_tag || body`) before
/// prepending the 8-byte fingerprint and encrypting.
pub(crate) const MAX_CONTEXT_PAYLOAD_SIZE: usize = 1 + max_usize(
    max_usize(PERSISTENT_RECORD_MAX_SIZE, SEQUENCE_PAYLOAD_MAX_SIZE),
    SESSION_PAYLOAD_MAX_SIZE,
);

/// Maximum byte length of a protected context blob (`TPM2B_DIGEST(integrity) || encContext`).
pub(crate) const MAX_CONTEXT_BLOB_SIZE: usize =
    Tpm2bDigest::MAX_SIZE + FINGERPRINT_LEN + MAX_CONTEXT_PAYLOAD_SIZE;

// Compile-time proof that every canonical context blob fits inside `TPM2B_CONTEXT_DATA`.
const _: () = assert!(MAX_CONTEXT_BLOB_SIZE <= limits::Context::CAP);

/// Wire header size of `TPMS_CONTEXT` preceding `contextBlob` contents:
/// `sequence(8) + savedHandle(4) + hierarchy(4) + contextBlob.size(2)`.
const TPMS_CONTEXT_HEADER_SIZE: usize =
    core::mem::size_of::<u64>() + Handle::MAX_SIZE * 2 + core::mem::size_of::<u16>();

/// Maximum serialized byte size of an object `TPMS_CONTEXT` returned by
/// `TPM2_ContextSave` (`TPM_PT_MAX_OBJECT_CONTEXT`, Part 2 §6.13).
pub(crate) fn max_object_context_size<P: Platform>() -> u32 {
    let overhead = TPMS_CONTEXT_HEADER_SIZE
        + core::mem::size_of::<u16>()
        + P::CONTEXT_INTEGRITY_HASH_ALG.digest_size()
        + FINGERPRINT_LEN
        + 1;
    (overhead + max_usize(PERSISTENT_RECORD_MAX_SIZE, SEQUENCE_PAYLOAD_MAX_SIZE)) as u32
}

/// Maximum serialized byte size of a session `TPMS_CONTEXT` returned by
/// `TPM2_ContextSave` (`TPM_PT_MAX_SESSION_CONTEXT`, Part 2 §6.13).
pub(crate) fn max_session_context_size<P: Platform>() -> u32 {
    let overhead = TPMS_CONTEXT_HEADER_SIZE
        + core::mem::size_of::<u16>()
        + P::CONTEXT_INTEGRITY_HASH_ALG.digest_size()
        + FINGERPRINT_LEN
        + 1;
    (overhead + SESSION_PAYLOAD_MAX_SIZE) as u32
}

/// Attaches `pos` to unpositioned `FW_LIMITED` / `SVN_LIMITED` errors returned
/// by [`Engine::resolve_hierarchy_proof`].
fn position_limited_hierarchy(rc: TpmRc, pos: Position) -> TpmRc {
    if rc == TpmRc::FW_LIMITED.to_rc() {
        TpmRc::FW_LIMITED.with(pos)
    } else if rc == TpmRc::SVN_LIMITED.to_rc() {
        TpmRc::SVN_LIMITED.with(pos)
    } else {
        rc
    }
}

/// Derives the context symmetric key and IV via `KDFa` (Part 1 §27.3.1,
/// hardened per `docs/specs/SpecBugs.md` Spec Bug 9):
///
/// `(symKey, symIv) = KDFa(CONTEXT_INTEGRITY_HASH_ALG, hProof, "CONTEXT_ENCRYPT",
///                         totalResetCount_be8 || sequence_be8, savedHandle_be4,
///                         (key_bytes + 16) * 8)`.
///
/// Binding `total_reset_count` into `contextU` prevents AES-CFB key+IV reuse
/// across `TPM2_Startup(TPM_SU_CLEAR)` resets where `object_context_id`
/// restarts at 0 while persistent hierarchy proofs (`shProof`, `ehProof`,
/// `phProof`) remain unchanged.
fn derive_context_key_and_iv<P: Platform>(
    proof: &[u8],
    total_reset_count: u64,
    sequence: u64,
    saved_handle: Handle,
) -> Result<(Zeroizing<[u8; AlgSym::MAX_KEY_BYTES]>, Zeroizing<Block>), TpmRc> {
    let key_bytes = P::CONTEXT_ENCRYPT_ALG.key_bytes();
    let total_bytes = key_bytes + AlgSym::BLOCK_SIZE;
    let mut kdf_out = Zeroizing::new([0u8; AlgSym::MAX_KEY_BYTES + AlgSym::BLOCK_SIZE]);
    let mut context_u = [0u8; 16];
    context_u[..8].copy_from_slice(&total_reset_count.to_be_bytes());
    context_u[8..].copy_from_slice(&sequence.to_be_bytes());
    let handle_bytes = saved_handle.0.to_be_bytes();
    kdfa::<P::Crypto>(
        P::CONTEXT_INTEGRITY_HASH_ALG,
        proof,
        c"CONTEXT_ENCRYPT",
        (&context_u[..], &handle_bytes[..]),
        &mut kdf_out[..total_bytes],
    )
    .map_err(|_| TpmRc::FAILURE)?;

    let mut sym_key = Zeroizing::new([0u8; AlgSym::MAX_KEY_BYTES]);
    sym_key[..key_bytes].copy_from_slice(&kdf_out[..key_bytes]);
    let mut iv = Zeroizing::new([0u8; AlgSym::BLOCK_SIZE]);
    iv.copy_from_slice(&kdf_out[key_bytes..total_bytes]);
    Ok((sym_key, iv))
}

/// Computes the context integrity HMAC (Part 1 §27.3.2):
///
/// `HMAC(CONTEXT_INTEGRITY_HASH_ALG, hProof, totalResetCount_be8
///       {|| clearCount_be4 if savedHandle == 0x8000_0002}
///       || sequence_be8 || savedHandle_be4 || encContext)`.
fn compute_context_integrity<P: Platform>(
    proof: &[u8],
    total_reset_count: u64,
    clear_count: u32,
    sequence: u64,
    saved_handle: Handle,
    enc_context: &[u8],
    out: &mut [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
) -> Result<usize, TpmRc> {
    let reset_bytes = total_reset_count.to_be_bytes();
    let clear_bytes = clear_count.to_be_bytes();
    let seq_bytes = sequence.to_be_bytes();
    let handle_bytes = saved_handle.0.to_be_bytes();

    let digest = if saved_handle == SAVED_HANDLE_ST_CLEAR {
        hmac::<P::Crypto>(
            P::CONTEXT_INTEGRITY_HASH_ALG,
            proof,
            &[
                &reset_bytes[..],
                &clear_bytes[..],
                &seq_bytes[..],
                &handle_bytes[..],
                enc_context,
            ],
            out,
        )
    } else {
        hmac::<P::Crypto>(
            P::CONTEXT_INTEGRITY_HASH_ALG,
            proof,
            &[
                &reset_bytes[..],
                &seq_bytes[..],
                &handle_bytes[..],
                enc_context,
            ],
            out,
        )
    }
    .map_err(|_| TpmRc::FAILURE)?;

    Ok(digest.digest().len())
}

impl<P: Platform> Engine<'_, P> {
    /// Protects `payload` (`payload_tag || canonical_body`) into `out_blob`,
    /// returning the total byte length of the `TPM2B_CONTEXT_DATA` content
    /// (`TPM2B_DIGEST(integrity) || CFB_encrypt(sequence_be8 || payload)`).
    #[inline(never)]
    pub(crate) fn wrap_context_blob(
        &self,
        hierarchy: Handle,
        hierarchy_pos: Position,
        sequence: u64,
        saved_handle: Handle,
        payload: &[u8],
        out_blob: &mut [u8; MAX_CONTEXT_BLOB_SIZE],
    ) -> Result<usize, TpmRc> {
        let proof = self
            .resolve_hierarchy_proof(hierarchy)
            .map_err(|rc| position_limited_hierarchy(rc, hierarchy_pos))?;

        let digest_size = P::CONTEXT_INTEGRITY_HASH_ALG.digest_size();
        let integrity_2b_len = 2 + digest_size;
        let enc_len = FINGERPRINT_LEN + payload.len();
        let total_len = integrity_2b_len + enc_len;
        if total_len > out_blob.len() || total_len > limits::Context::CAP {
            return Err(TpmRc::FAILURE);
        }

        // Write `sequence_be8 || payload` into the encrypted region, then encrypt in place.
        out_blob[integrity_2b_len..integrity_2b_len + FINGERPRINT_LEN]
            .copy_from_slice(&sequence.to_be_bytes());
        out_blob[integrity_2b_len + FINGERPRINT_LEN..total_len].copy_from_slice(payload);

        let (sym_key_bytes, mut iv) = derive_context_key_and_iv::<P>(
            proof,
            self.state.nv.persistent.total_reset_count,
            sequence,
            saved_handle,
        )?;
        let key_len = P::CONTEXT_ENCRYPT_ALG.key_bytes();
        let sym_key = SymmetricKey::new(P::CONTEXT_ENCRYPT_ALG, &sym_key_bytes[..key_len])
            .ok_or(TpmRc::FAILURE)?;
        sym_key
            .crypt::<P::Crypto>(
                Direction::Encrypt,
                CipherInput::Cfb(&mut iv, &mut out_blob[integrity_2b_len..total_len]),
            )
            .map_err(|_| TpmRc::FAILURE)?;

        // Compute integrity HMAC over the encrypted region.
        let mut mac_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let mac_len = compute_context_integrity::<P>(
            proof,
            self.state.nv.persistent.total_reset_count,
            self.state.nv.reset.clear_count,
            sequence,
            saved_handle,
            &out_blob[integrity_2b_len..total_len],
            &mut mac_buf,
        )?;
        if mac_len != digest_size {
            return Err(TpmRc::FAILURE);
        }
        out_blob[..2].copy_from_slice(&(mac_len as u16).to_be_bytes());
        out_blob[2..integrity_2b_len].copy_from_slice(&mac_buf[..mac_len]);

        Ok(total_len)
    }

    /// Verifies and decrypts `context_blob` into `plain_payload`, returning the
    /// payload byte length (excluding the leading 8-byte sequence fingerprint).
    ///
    /// Strictly follows Part 1 §27.3.1 & Part 3 §28.3:
    /// 1. Unmarshals leading `TPM2B_DIGEST(integrity)` (`INSUFFICIENT`/`SIZE + P1`).
    /// 2. Checks `integrity.len() == CONTEXT_INTEGRITY_HASH_ALG.digest_size()` (`SIZE + P1`)
    ///    and remaining bytes `>= 8` (`SIZE + P1`).
    /// 3. Computes and compares HMAC in constant time BEFORE deriving encryption keys
    ///    (`INTEGRITY + P1`).
    /// 4. Derives `(symKey, symIv)` and CFB-decrypts into a zeroized buffer.
    /// 5. Compares the decrypted leading 8-byte fingerprint against `sequence` in
    ///    constant time — any mismatch returns [`TpmRc::FAILURE`] (sticky failure mode).
    #[inline(never)]
    pub(crate) fn unwrap_context_blob(
        &self,
        hierarchy: Handle,
        sequence: u64,
        saved_handle: Handle,
        context_blob: &[u8],
        plain_payload: &mut Zeroizing<[u8; MAX_CONTEXT_PAYLOAD_SIZE]>,
    ) -> Result<usize, TpmRc> {
        let p1 = Position::parameter(1);
        let mut cursor = context_blob;
        let integrity = Tpm2bDigest::unmarshal(&mut cursor).map_err(|e| e.with(p1))?;
        if integrity.as_slice().len() != P::CONTEXT_INTEGRITY_HASH_ALG.digest_size() {
            return Err(TpmRc::SIZE.with(p1));
        }
        if cursor.len() < FINGERPRINT_LEN {
            return Err(TpmRc::SIZE.with(p1));
        }

        let proof = self
            .resolve_hierarchy_proof(hierarchy)
            .map_err(|rc| position_limited_hierarchy(rc, p1))?;

        let mut expected_mac = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let expected_len = compute_context_integrity::<P>(
            proof,
            self.state.nv.persistent.total_reset_count,
            self.state.nv.reset.clear_count,
            sequence,
            saved_handle,
            cursor,
            &mut expected_mac,
        )?;
        if !P::Crypto::ct_eq(integrity.as_slice(), &expected_mac[..expected_len]) {
            return Err(TpmRc::INTEGRITY.with(p1));
        }

        // Integrity verified; any structural anomaly from here on indicates
        // internal corruption or a fault attack and must latch `TPM_RC_FAILURE`.
        let payload_len = cursor.len() - FINGERPRINT_LEN;
        if payload_len == 0 || payload_len > MAX_CONTEXT_PAYLOAD_SIZE {
            return Err(TpmRc::FAILURE);
        }

        let mut decrypted = Zeroizing::new([0u8; FINGERPRINT_LEN + MAX_CONTEXT_PAYLOAD_SIZE]);
        let enc_len = cursor.len();
        decrypted[..enc_len].copy_from_slice(cursor);

        let (sym_key_bytes, mut iv) = derive_context_key_and_iv::<P>(
            proof,
            self.state.nv.persistent.total_reset_count,
            sequence,
            saved_handle,
        )?;
        let key_len = P::CONTEXT_ENCRYPT_ALG.key_bytes();
        let sym_key = SymmetricKey::new(P::CONTEXT_ENCRYPT_ALG, &sym_key_bytes[..key_len])
            .ok_or(TpmRc::FAILURE)?;
        sym_key
            .crypt::<P::Crypto>(
                Direction::Decrypt,
                CipherInput::Cfb(&mut iv, &mut decrypted[..enc_len]),
            )
            .map_err(|_| TpmRc::FAILURE)?;

        // Part 1 §27.3.1 / Part 3 §28.3: fingerprint mismatch latches failure mode.
        let expected_fp = sequence.to_be_bytes();
        if !P::Crypto::ct_eq(&decrypted[..FINGERPRINT_LEN], &expected_fp) {
            return Err(TpmRc::FAILURE);
        }

        plain_payload[..payload_len]
            .copy_from_slice(&decrypted[FINGERPRINT_LEN..FINGERPRINT_LEN + payload_len]);
        Ok(payload_len)
    }
}

/// Encodes a regular (non-sequence) transient [`LoadedObject`] into a tagged
/// context payload (`PAYLOAD_TAG_OBJECT || persistent_record`).
#[inline(never)]
pub(crate) fn encode_context_object<C: Crypto>(
    obj: &LoadedObject<C>,
    out: &mut Zeroizing<[u8; MAX_CONTEXT_PAYLOAD_SIZE]>,
) -> Result<usize, TpmRc> {
    let mut rec = Zeroizing::new([0u8; PERSISTENT_RECORD_MAX_SIZE]);
    let len = encode_persistent_object(obj, &mut rec)?;
    out[0] = PAYLOAD_TAG_OBJECT;
    out[1..1 + len].copy_from_slice(&rec[..len]);
    Ok(1 + len)
}

/// Decodes a regular (non-sequence) transient [`LoadedObject`] from a tagged
/// context payload, assigning `handle` with `is_evict_copy = false`.
#[inline(never)]
pub(crate) fn decode_context_object<C: Crypto>(
    handle: Handle,
    payload: &[u8],
) -> Result<LoadedObject<C>, TpmRc> {
    let (&tag, body) = payload.split_first().ok_or(TpmRc::FAILURE)?;
    if tag != PAYLOAD_TAG_OBJECT {
        return Err(TpmRc::FAILURE);
    }
    decode_object_record(handle, false, body)
}

const fn sequence_type_to_u8(seq: SequenceType) -> u8 {
    match seq {
        SequenceType::Hash => 0,
        SequenceType::Hmac => 1,
        SequenceType::Event => 2,
        SequenceType::Sign => 3,
        SequenceType::Verify => 4,
    }
}

const fn sequence_type_from_u8(tag: u8) -> Option<SequenceType> {
    match tag {
        0 => Some(SequenceType::Hash),
        1 => Some(SequenceType::Hmac),
        2 => Some(SequenceType::Event),
        3 => Some(SequenceType::Sign),
        4 => Some(SequenceType::Verify),
        _ => None,
    }
}

/// Encodes a sequence [`LoadedObject`] into a tagged context payload.
#[inline(never)]
pub(crate) fn encode_context_sequence<C: Crypto>(
    obj: &LoadedObject<C>,
    out: &mut Zeroizing<[u8; MAX_CONTEXT_PAYLOAD_SIZE]>,
) -> Result<usize, TpmRc> {
    let seq = obj.sequence.ok_or(TpmRc::FAILURE)?;
    let mut pub_buf = PublicKeyExportBuf::default();
    let public = obj.export_public(&mut pub_buf)?;
    let mut sens_buf = SensitiveKeyExportBuf::default();
    let sensitive = obj.export_sensitive(&mut sens_buf)?;

    let mut flags = 0u8;
    if obj.st_clear {
        flags |= SEQ_FLAG_ST_CLEAR;
    }
    if obj.is_external {
        flags |= SEQ_FLAG_IS_EXTERNAL;
    }
    if sensitive.is_some() {
        flags |= SEQ_FLAG_HAS_SENSITIVE;
    }

    let mut pos = 0usize;
    out[pos] = PAYLOAD_TAG_SEQUENCE;
    pos += 1;
    out[pos] = sequence_type_to_u8(seq);
    pos += 1;
    out[pos] = flags;
    pos += 1;

    let mut name_wire = [0u8; Name::MAX_SIZE];
    let name_len = obj.name.as_name().marshal(&mut name_wire);
    out[pos..pos + name_len].copy_from_slice(&name_wire[..name_len]);
    pos += name_len;

    let mut qn_wire = [0u8; Name::MAX_SIZE];
    let qn_len = obj.qualified_name.as_name().marshal(&mut qn_wire);
    out[pos..pos + qn_len].copy_from_slice(&qn_wire[..qn_len]);
    pos += qn_len;

    let auth = Tpm2bAuth::new(obj.auth_value.as_slice()).ok_or(TpmRc::FAILURE)?;
    let mut auth_buf = Zeroizing::new([0u8; Tpm2bAuth::MAX_SIZE]);
    let auth_len = auth.marshal(&mut auth_buf);
    out[pos..pos + auth_len].copy_from_slice(&auth_buf[..auth_len]);
    pos += auth_len;

    let pub_2b = Tpm2b(public);
    let mut pub_wire = [0u8; Tpm2bPublic::MAX_SIZE];
    let pub_len = pub_2b.marshal(&mut pub_wire);
    out[pos..pos + pub_len].copy_from_slice(&pub_wire[..pub_len]);
    pos += pub_len;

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

/// Decodes a sequence [`LoadedObject`] from a tagged context payload.
#[inline(never)]
pub(crate) fn decode_context_sequence<C: Crypto>(
    handle: Handle,
    payload: &[u8],
) -> Result<LoadedObject<C>, TpmRc> {
    let (&tag, mut cursor) = payload.split_first().ok_or(TpmRc::FAILURE)?;
    if tag != PAYLOAD_TAG_SEQUENCE {
        return Err(TpmRc::FAILURE);
    }
    let seq_tag = u8::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?;
    let seq = sequence_type_from_u8(seq_tag).ok_or(TpmRc::FAILURE)?;
    let flags = u8::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?;
    if (flags & !SEQ_VALID_FLAGS_MASK) != 0 {
        return Err(TpmRc::FAILURE);
    }
    let st_clear = (flags & SEQ_FLAG_ST_CLEAR) != 0;
    let is_external = (flags & SEQ_FLAG_IS_EXTERNAL) != 0;
    let has_sensitive = (flags & SEQ_FLAG_HAS_SENSITIVE) != 0;

    let name = NameBuf::from(Name::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?);
    let qualified_name = NameBuf::from(Name::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?);
    let auth = Tpm2bAuth::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?;
    let auth_value = AuthBuf::from_slice(auth.as_slice()).ok_or(TpmRc::FAILURE)?;
    let pub_2b = Tpm2bPublic::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?;
    let public = &pub_2b.0;
    let name_alg = public.name_alg.ok_or(TpmRc::FAILURE)?;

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

    // Sequence objects may carry empty `unique` for `Sym`/`KeyedHash` placeholders
    // (hash/event/HMAC sequences), while asymmetric signing/verify sequences use
    // standard `load_object_key` reconstruction.
    let key = match public.parms_and_id {
        PublicParmsAndId::Sym(parms, unique) => {
            let unique = DigestBuf::from_slice(unique.as_slice()).ok_or(TpmRc::FAILURE)?;
            let key = match &sensitive {
                Some(s) => match s.sensitive {
                    TpmuSensitiveComposite::Sym(k) => {
                        Some(SymKeySecret::new(k.as_slice()).ok_or(TpmRc::FAILURE)?)
                    }
                    _ => return Err(TpmRc::FAILURE),
                },
                None => None,
            };
            ObjectKey::Sym { parms, unique, key }
        }
        PublicParmsAndId::KeyedHash(scheme, unique) => {
            let unique = DigestBuf::from_slice(unique.as_slice()).ok_or(TpmRc::FAILURE)?;
            let secret = match &sensitive {
                Some(s) => match s.sensitive {
                    TpmuSensitiveComposite::KeyedHash(b) => {
                        Some(KeyedHashSecret::new(b.as_slice()).ok_or(TpmRc::FAILURE)?)
                    }
                    _ => return Err(TpmRc::FAILURE),
                },
                None => None,
            };
            ObjectKey::KeyedHash {
                scheme,
                unique,
                secret,
            }
        }
        _ => load_object_key::<C>(
            public,
            name_alg,
            sensitive.as_ref(),
            Position::parameter(1),
            Position::parameter(1),
        )
        .map_err(|_| TpmRc::FAILURE)?,
    };

    let auth_policy = DigestBuf::from_slice(public.auth_policy.as_slice()).ok_or(TpmRc::FAILURE)?;
    let seed_value = match &sensitive {
        Some(s) => SeedBuf::from_slice(s.seed_value.as_slice()).ok_or(TpmRc::FAILURE)?,
        None => SeedBuf::default(),
    };

    Ok(LoadedObject {
        handle,
        hierarchy: Handle::RH_NULL,
        object_attributes: public.object_attributes,
        name_alg,
        name,
        qualified_name,
        auth_value,
        auth_policy,
        seed_value,
        st_clear,
        is_external,
        is_evict_copy: false,
        sequence: Some(seq),
        key,
    })
}

fn write_slice(dst: &mut [u8], pos: &mut usize, src: &[u8]) -> Result<(), TpmRc> {
    let end = pos.checked_add(src.len()).ok_or(TpmRc::FAILURE)?;
    if end > dst.len() {
        return Err(TpmRc::FAILURE);
    }
    dst[*pos..end].copy_from_slice(src);
    *pos = end;
    Ok(())
}

fn encode_policy_state(policy: &PolicyState, dst: &mut [u8], pos: &mut usize) -> Result<(), TpmRc> {
    let mut ha_buf = [0u8; TpmtHa::MAX_SIZE];
    let ha_len = policy.digest.as_tpmt_ha().marshal(&mut ha_buf);
    write_slice(dst, pos, &ha_buf[..ha_len])?;

    match policy.command_code {
        Some(cc) => {
            write_slice(dst, pos, &[1])?;
            let mut cc_buf = [0u8; TpmCc::MAX_SIZE];
            let cc_len = cc.marshal(&mut cc_buf);
            write_slice(dst, pos, &cc_buf[..cc_len])?;
        }
        None => write_slice(dst, pos, &[0])?,
    }

    match &policy.cp_hash {
        Some(cp) => {
            write_slice(dst, pos, &[1])?;
            let mut cp_buf = [0u8; TpmtHa::MAX_SIZE];
            let cp_len = cp.as_tpmt_ha().marshal(&mut cp_buf);
            write_slice(dst, pos, &cp_buf[..cp_len])?;
        }
        None => write_slice(dst, pos, &[0])?,
    }

    write_slice(dst, pos, &policy.start_time.to_be_bytes())?;
    write_slice(dst, pos, &policy.timeout.to_be_bytes())?;
    write_slice(dst, pos, &policy.epoch.to_be_bytes())?;

    let mut flags = 0u8;
    if policy.is_auth_value_needed {
        flags |= POLICY_FLAG_AUTH_VALUE;
    }
    if policy.is_password_needed {
        flags |= POLICY_FLAG_PASSWORD;
    }
    write_slice(dst, pos, &[flags])?;

    match policy.pcr_counter {
        Some(ctr) => {
            write_slice(dst, pos, &[1])?;
            write_slice(dst, pos, &ctr.to_be_bytes())?;
        }
        None => write_slice(dst, pos, &[0])?,
    }
    Ok(())
}

fn decode_policy_state(cursor: &mut &[u8]) -> Result<PolicyState, TpmRc> {
    let digest = TpmtHa::unmarshal(cursor)
        .map_err(|_| TpmRc::FAILURE)?
        .to_buf();

    let has_cc = u8::unmarshal(cursor).map_err(|_| TpmRc::FAILURE)?;
    let command_code = match has_cc {
        0 => None,
        1 => Some(TpmCc::unmarshal(cursor).map_err(|_| TpmRc::FAILURE)?),
        _ => return Err(TpmRc::FAILURE),
    };

    let has_cp = u8::unmarshal(cursor).map_err(|_| TpmRc::FAILURE)?;
    let cp_hash = match has_cp {
        0 => None,
        1 => Some(
            TpmtHa::unmarshal(cursor)
                .map_err(|_| TpmRc::FAILURE)?
                .to_buf(),
        ),
        _ => return Err(TpmRc::FAILURE),
    };

    let start_time = u64::unmarshal(cursor).map_err(|_| TpmRc::FAILURE)?;
    let timeout = u64::unmarshal(cursor).map_err(|_| TpmRc::FAILURE)?;
    let epoch = u32::unmarshal(cursor).map_err(|_| TpmRc::FAILURE)?;

    let flags = u8::unmarshal(cursor).map_err(|_| TpmRc::FAILURE)?;
    if (flags & !POLICY_VALID_FLAGS_MASK) != 0 {
        return Err(TpmRc::FAILURE);
    }
    let is_auth_value_needed = (flags & POLICY_FLAG_AUTH_VALUE) != 0;
    let is_password_needed = (flags & POLICY_FLAG_PASSWORD) != 0;

    let has_pcr = u8::unmarshal(cursor).map_err(|_| TpmRc::FAILURE)?;
    let pcr_counter = match has_pcr {
        0 => None,
        1 => Some(u32::unmarshal(cursor).map_err(|_| TpmRc::FAILURE)?),
        _ => return Err(TpmRc::FAILURE),
    };

    Ok(PolicyState {
        digest,
        command_code,
        cp_hash,
        start_time,
        timeout,
        epoch,
        is_auth_value_needed,
        is_password_needed,
        pcr_counter,
    })
}

/// Encodes a [`Session`] into a tagged context payload.
///
/// Audit exclusivity is tracked as volatile TPM-level state on
/// [`SessionStore`](crate::state::SessionStore) (`g_exclusiveAuditSession`,
/// Part 1 §17.2) rather than serialized inside the context payload; on reload,
/// [`SessionStore::load_saved_session`](crate::state::SessionStore::load_saved_session)
/// derives `exclusive` from that TPM-level handle.
#[inline(never)]
pub(crate) fn encode_context_session(
    session: &Session,
    out: &mut Zeroizing<[u8; MAX_CONTEXT_PAYLOAD_SIZE]>,
) -> Result<usize, TpmRc> {
    let mut pos = 0usize;
    write_slice(&mut **out, &mut pos, &[PAYLOAD_TAG_SESSION])?;
    write_slice(&mut **out, &mut pos, &session.handle.0.to_be_bytes())?;

    match &session.kind {
        SessionKind::Hmac { auth_hash } => {
            write_slice(&mut **out, &mut pos, &[SESSION_KIND_HMAC])?;
            let mut alg_buf = [0u8; TpmiAlgHash::MAX_SIZE];
            let alg_len = auth_hash.marshal(&mut alg_buf);
            write_slice(&mut **out, &mut pos, &alg_buf[..alg_len])?;
        }
        SessionKind::Audit { digest, .. } => {
            write_slice(&mut **out, &mut pos, &[SESSION_KIND_AUDIT])?;
            let mut ha_buf = [0u8; TpmtHa::MAX_SIZE];
            let ha_len = digest.as_tpmt_ha().marshal(&mut ha_buf);
            write_slice(&mut **out, &mut pos, &ha_buf[..ha_len])?;
        }
        SessionKind::Policy(policy) => {
            write_slice(&mut **out, &mut pos, &[SESSION_KIND_POLICY])?;
            encode_policy_state(policy, &mut **out, &mut pos)?;
        }
        SessionKind::Trial(policy) => {
            write_slice(&mut **out, &mut pos, &[SESSION_KIND_TRIAL])?;
            encode_policy_state(policy, &mut **out, &mut pos)?;
        }
    }

    let nonce = Tpm2bNonce::new(session.nonce_tpm.as_slice()).ok_or(TpmRc::FAILURE)?;
    let mut nonce_buf = Zeroizing::new([0u8; Tpm2bNonce::MAX_SIZE]);
    let nonce_len = nonce.marshal(&mut nonce_buf);
    write_slice(&mut **out, &mut pos, &nonce_buf[..nonce_len])?;

    let skey = Tpm2bAuth::new(session.session_key.as_slice()).ok_or(TpmRc::FAILURE)?;
    let mut skey_buf = Zeroizing::new([0u8; Tpm2bAuth::MAX_SIZE]);
    let skey_len = skey.marshal(&mut skey_buf);
    write_slice(&mut **out, &mut pos, &skey_buf[..skey_len])?;

    let mut sym_buf = [0u8; <Option<TpmtSymDef>>::MAX_SIZE];
    let sym_len = session.symmetric.marshal(&mut sym_buf);
    write_slice(&mut **out, &mut pos, &sym_buf[..sym_len])?;

    match &session.bound_entity {
        Some(bind) => {
            write_slice(&mut **out, &mut pos, &[1])?;
            write_slice(&mut **out, &mut pos, bind)?;
        }
        None => write_slice(&mut **out, &mut pos, &[0])?,
    }

    let mut flags = 0u8;
    if session.is_da_bound {
        flags |= SESSION_FLAG_DA_BOUND;
    }
    if session.is_lockout_bound {
        flags |= SESSION_FLAG_LOCKOUT_BOUND;
    }
    write_slice(&mut **out, &mut pos, &[flags])?;

    Ok(pos)
}

/// Decodes a [`Session`] from a tagged context payload.
#[inline(never)]
pub(crate) fn decode_context_session(payload: &[u8]) -> Result<Session, TpmRc> {
    let (&tag, mut cursor) = payload.split_first().ok_or(TpmRc::FAILURE)?;
    if tag != PAYLOAD_TAG_SESSION {
        return Err(TpmRc::FAILURE);
    }

    let handle = Handle::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?;
    let kind_tag = u8::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?;
    let kind = match kind_tag {
        SESSION_KIND_HMAC => {
            let auth_hash = TpmiAlgHash::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?;
            SessionKind::Hmac { auth_hash }
        }
        SESSION_KIND_AUDIT => {
            let digest = TpmtHa::unmarshal(&mut cursor)
                .map_err(|_| TpmRc::FAILURE)?
                .to_buf();
            SessionKind::Audit {
                digest,
                exclusive: false,
            }
        }
        SESSION_KIND_POLICY => SessionKind::Policy(decode_policy_state(&mut cursor)?),
        SESSION_KIND_TRIAL => SessionKind::Trial(decode_policy_state(&mut cursor)?),
        _ => return Err(TpmRc::FAILURE),
    };

    let nonce = Tpm2bNonce::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?;
    let nonce_tpm = AuthBuf::from_slice(nonce.as_slice()).ok_or(TpmRc::FAILURE)?;

    let skey = Tpm2bAuth::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?;
    let session_key = AuthBuf::from_slice(skey.as_slice()).ok_or(TpmRc::FAILURE)?;

    let symmetric = <Option<TpmtSymDef>>::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?;

    let has_bind = u8::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?;
    let bound_entity = match has_bind {
        0 => None,
        1 => {
            let raw = cursor.get(..Name::MAX_BYTES).ok_or(TpmRc::FAILURE)?;
            cursor = &cursor[Name::MAX_BYTES..];
            let mut arr = [0u8; Name::MAX_BYTES];
            arr.copy_from_slice(raw);
            Some(arr)
        }
        _ => return Err(TpmRc::FAILURE),
    };

    let flags = u8::unmarshal(&mut cursor).map_err(|_| TpmRc::FAILURE)?;
    if (flags & !SESSION_VALID_FLAGS_MASK) != 0 {
        return Err(TpmRc::FAILURE);
    }
    let is_da_bound = (flags & SESSION_FLAG_DA_BOUND) != 0;
    let is_lockout_bound = (flags & SESSION_FLAG_LOCKOUT_BOUND) != 0;

    if !cursor.is_empty() {
        return Err(TpmRc::FAILURE);
    }

    Ok(Session {
        handle,
        kind,
        nonce_tpm,
        session_key,
        symmetric,
        bound_entity,
        is_da_bound,
        is_lockout_bound,
    })
}

#[cfg(test)]
mod tests {
    use tpm2::crypto::{CryptoError, hmac, kdfa};
    use tpm2::{
        AlgSym, Handle, NameBuf, TpmCc, TpmSe, TpmaObject, TpmiAlgCipherMode, TpmiAlgHash,
        TpmiAlgSymMode, TpmtHaBuf, TpmtSymDef, TpmtSymDefObject,
    };
    use tpm2_boringssl::BoringSsl as CryptoBackend;

    use super::*;
    use crate::nv::ram_storage_mock::RamStorageMock;
    use crate::pcr::PcClientSha256Pcrs;
    use crate::platform::{FixedSlots, Platform};
    use crate::state::{MAX_ACTIVE_SESSIONS, Nv, PersistentData, ResetData, SessionStore, State};

    #[derive(Default)]
    struct TestPlatform;

    impl Platform for TestPlatform {
        type Crypto = CryptoBackend;
        type IndexData = RamStorageMock<4096>;
        type ObjectSlots = FixedSlots<LoadedObject<CryptoBackend>, 4>;
        type SessionSlots = FixedSlots<Session, 4>;
        type PcrState = PcClientSha256Pcrs;

        fn reseed(
            &mut self,
            _rng: &mut <Self::Crypto as tpm2::crypto::backend::Random>::Rng,
        ) -> Result<(), CryptoError> {
            Ok(())
        }

        fn time_ms(&self) -> u64 {
            0
        }

        fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
            Ok(())
        }
    }

    fn make_provisioned_state() -> State<TestPlatform> {
        let mut rng = <CryptoBackend as tpm2::crypto::backend::Random>::Rng::default();
        let mut persistent = PersistentData::provision(&mut rng).unwrap();
        persistent.total_reset_count = 7;
        let mut reset = ResetData {
            clear_count: 3,
            ..ResetData::default()
        };
        reset.null_proof.fill(0xA5);
        State::new(Nv {
            persistent,
            reset,
            ..Nv::default()
        })
    }

    #[test]
    fn context_blob_hmac_matches_part1_29_3_and_tampered_fingerprint_latches_failure() {
        let mut platform = TestPlatform;
        let mut state = make_provisioned_state();
        let engine = Engine::init(&mut platform, &mut state);

        let payload = [PAYLOAD_TAG_OBJECT, 1, 2, 3, 4, 5, 6, 7];

        for (hierarchy, saved_handle, seq, include_clear) in [
            (Handle::RH_OWNER, SAVED_HANDLE_OBJECT, 42u64, false),
            (Handle::RH_OWNER, SAVED_HANDLE_ST_CLEAR, 43u64, true),
            (Handle::RH_NULL, Handle(0x0200_0000), 99u64, false),
        ] {
            let mut blob = Zeroizing::new([0u8; MAX_CONTEXT_BLOB_SIZE]);
            let blob_len = engine
                .wrap_context_blob(
                    hierarchy,
                    Position::handle(1),
                    seq,
                    saved_handle,
                    &payload,
                    &mut blob,
                )
                .unwrap();

            // Independently verify Part 1 §27.3.2 HMAC formula over the wire blob.
            let proof = if hierarchy == Handle::RH_OWNER {
                &engine.state.nv.persistent.sh_proof[..]
            } else {
                &engine.state.nv.reset.null_proof[..]
            };
            let digest_len = TestPlatform::CONTEXT_INTEGRITY_HASH_ALG.digest_size();
            assert_eq!(u16::from_be_bytes([blob[0], blob[1]]) as usize, digest_len);
            let stored_mac = &blob[2..2 + digest_len];
            let enc = &blob[2 + digest_len..blob_len];
            assert_eq!(enc.len(), FINGERPRINT_LEN + payload.len());

            let reset_b = engine.state.nv.persistent.total_reset_count.to_be_bytes();
            let clear_b = engine.state.nv.reset.clear_count.to_be_bytes();
            let seq_b = seq.to_be_bytes();
            let h_b = saved_handle.0.to_be_bytes();
            let mut mac_out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
            let expected = if include_clear {
                hmac::<CryptoBackend>(
                    TestPlatform::CONTEXT_INTEGRITY_HASH_ALG,
                    proof,
                    &[&reset_b, &clear_b, &seq_b, &h_b, enc],
                    &mut mac_out,
                )
                .unwrap()
            } else {
                hmac::<CryptoBackend>(
                    TestPlatform::CONTEXT_INTEGRITY_HASH_ALG,
                    proof,
                    &[&reset_b, &seq_b, &h_b, enc],
                    &mut mac_out,
                )
                .unwrap()
            };
            assert_eq!(stored_mac, expected.digest());

            // Round-trip unwrap succeeds.
            let mut out_plain = Zeroizing::new([0u8; MAX_CONTEXT_PAYLOAD_SIZE]);
            let plain_len = engine
                .unwrap_context_blob(
                    hierarchy,
                    seq,
                    saved_handle,
                    &blob[..blob_len],
                    &mut out_plain,
                )
                .unwrap();
            assert_eq!(&out_plain[..plain_len], &payload);

            // Forging a blob with VALID HMAC but corrupted decrypted sequence
            // fingerprint MUST return `TPM_RC_FAILURE` (Part 1 §27.3.1 / Part 3 §28.3).
            let mut forged = Zeroizing::new([0u8; MAX_CONTEXT_BLOB_SIZE]);
            let key_bytes = TestPlatform::CONTEXT_ENCRYPT_ALG.key_bytes();
            let mut kdf_out = [0u8; AlgSym::MAX_KEY_BYTES + AlgSym::BLOCK_SIZE];
            let mut context_u = [0u8; 16];
            context_u[..8].copy_from_slice(&reset_b);
            context_u[8..].copy_from_slice(&seq_b);
            kdfa::<CryptoBackend>(
                TestPlatform::CONTEXT_INTEGRITY_HASH_ALG,
                proof,
                c"CONTEXT_ENCRYPT",
                (&context_u[..], &h_b[..]),
                &mut kdf_out[..key_bytes + AlgSym::BLOCK_SIZE],
            )
            .unwrap();
            let mut iv: Block = kdf_out[key_bytes..key_bytes + AlgSym::BLOCK_SIZE]
                .try_into()
                .unwrap();
            let bad_seq_fp = (seq ^ 0x01).to_be_bytes();
            forged[2 + digest_len..2 + digest_len + FINGERPRINT_LEN].copy_from_slice(&bad_seq_fp);
            forged[2 + digest_len + FINGERPRINT_LEN..blob_len].copy_from_slice(&payload);
            let sym_key =
                SymmetricKey::new(TestPlatform::CONTEXT_ENCRYPT_ALG, &kdf_out[..key_bytes])
                    .unwrap();
            sym_key
                .crypt::<CryptoBackend>(
                    Direction::Encrypt,
                    CipherInput::Cfb(&mut iv, &mut forged[2 + digest_len..blob_len]),
                )
                .unwrap();
            let forged_enc = &forged[2 + digest_len..blob_len];
            let forged_mac = if include_clear {
                hmac::<CryptoBackend>(
                    TestPlatform::CONTEXT_INTEGRITY_HASH_ALG,
                    proof,
                    &[&reset_b, &clear_b, &seq_b, &h_b, forged_enc],
                    &mut mac_out,
                )
                .unwrap()
            } else {
                hmac::<CryptoBackend>(
                    TestPlatform::CONTEXT_INTEGRITY_HASH_ALG,
                    proof,
                    &[&reset_b, &seq_b, &h_b, forged_enc],
                    &mut mac_out,
                )
                .unwrap()
            };
            forged[..2].copy_from_slice(&(digest_len as u16).to_be_bytes());
            forged[2..2 + digest_len].copy_from_slice(forged_mac.digest());

            assert_eq!(
                engine.unwrap_context_blob(
                    hierarchy,
                    seq,
                    saved_handle,
                    &forged[..blob_len],
                    &mut out_plain
                ),
                Err(TpmRc::FAILURE)
            );
        }
    }

    #[test]
    fn context_encryption_key_and_iv_bind_total_reset_count() {
        let mut platform = TestPlatform;
        let mut state = make_provisioned_state();
        let digest_len = TestPlatform::CONTEXT_INTEGRITY_HASH_ALG.digest_size();
        let key_bytes = TestPlatform::CONTEXT_ENCRYPT_ALG.key_bytes();
        let enc_offset = 2 + digest_len;

        let seq = 1u64;
        let saved_handle = SAVED_HANDLE_OBJECT;
        let payload_a = [
            PAYLOAD_TAG_OBJECT,
            0x11,
            0x22,
            0x33,
            0x44,
            0x55,
            0x66,
            0x77,
            0x88,
            0x99,
            0xAA,
            0xBB,
            0xCC,
            0xDD,
            0xEE,
            0xFF,
            0x01,
            0x02,
            0x03,
            0x04,
            0x05,
            0x06,
            0x07,
            0x08,
        ];
        let payload_b = [
            PAYLOAD_TAG_OBJECT,
            0xF0,
            0xE1,
            0xD2,
            0xC3,
            0xB4,
            0xA5,
            0x96,
            0x87,
            0x78,
            0x69,
            0x5A,
            0x4B,
            0x3C,
            0x2D,
            0x1E,
            0x0F,
            0x10,
            0x20,
            0x30,
            0x40,
            0x50,
            0x60,
            0x70,
        ];

        for hierarchy in [
            Handle::RH_OWNER,
            Handle::RH_ENDORSEMENT,
            Handle::RH_PLATFORM,
        ] {
            let mut blob_reset_n = Zeroizing::new([0u8; MAX_CONTEXT_BLOB_SIZE]);
            let mut blob_reset_n1_same = Zeroizing::new([0u8; MAX_CONTEXT_BLOB_SIZE]);
            let mut blob_reset_n1_diff = Zeroizing::new([0u8; MAX_CONTEXT_BLOB_SIZE]);
            let mut out_plain = Zeroizing::new([0u8; MAX_CONTEXT_PAYLOAD_SIZE]);

            let reset_n = state.nv.persistent.total_reset_count;
            let len_n = {
                let engine = Engine::init(&mut platform, &mut state);
                let len = engine
                    .wrap_context_blob(
                        hierarchy,
                        Position::handle(1),
                        seq,
                        saved_handle,
                        &payload_a,
                        &mut blob_reset_n,
                    )
                    .unwrap();
                let plain_len = engine
                    .unwrap_context_blob(
                        hierarchy,
                        seq,
                        saved_handle,
                        &blob_reset_n[..len],
                        &mut out_plain,
                    )
                    .unwrap();
                assert_eq!(&out_plain[..plain_len], &payload_a);
                len
            };

            // Simulate a `Startup(CLEAR)` reset: `total_reset_count` advances
            // while persistent hierarchy proofs remain unchanged and
            // `object_context_id` restarts at 0 (reusing `seq == 1`).
            state.nv.persistent.total_reset_count = reset_n + 1;
            let engine = Engine::init(&mut platform, &mut state);

            // Derived key and IV must both differ across reset counts.
            let proof = engine.resolve_hierarchy_proof(hierarchy).unwrap();
            let (key_n, iv_n) =
                derive_context_key_and_iv::<TestPlatform>(proof, reset_n, seq, saved_handle)
                    .unwrap();
            let (key_n1, iv_n1) =
                derive_context_key_and_iv::<TestPlatform>(proof, reset_n + 1, seq, saved_handle)
                    .unwrap();
            assert_ne!(&key_n[..key_bytes], &key_n1[..key_bytes]);
            assert_ne!(&iv_n[..], &iv_n1[..]);

            let len_n1_same = engine
                .wrap_context_blob(
                    hierarchy,
                    Position::handle(1),
                    seq,
                    saved_handle,
                    &payload_a,
                    &mut blob_reset_n1_same,
                )
                .unwrap();
            let len_n1_diff = engine
                .wrap_context_blob(
                    hierarchy,
                    Position::handle(1),
                    seq,
                    saved_handle,
                    &payload_b,
                    &mut blob_reset_n1_diff,
                )
                .unwrap();
            assert_eq!(len_n, len_n1_same);
            assert_eq!(len_n, len_n1_diff);

            let enc_n = &blob_reset_n[enc_offset..len_n];
            let enc_n1_same = &blob_reset_n1_same[enc_offset..len_n1_same];
            let enc_n1_diff = &blob_reset_n1_diff[enc_offset..len_n1_diff];
            assert!(enc_n.len() >= AlgSym::BLOCK_SIZE);

            // Identical `(hierarchy, sequence, saved_handle, payload)` across
            // different reset counts must produce distinct ciphertexts even on
            // the leading 16-byte AES-CFB block (no keystream reuse).
            assert_ne!(
                &enc_n[..AlgSym::BLOCK_SIZE],
                &enc_n1_same[..AlgSym::BLOCK_SIZE]
            );

            // Distinct payloads across different reset counts must not leak
            // plaintext XOR on the leading 16-byte CFB block.
            assert_ne!(
                &enc_n[..AlgSym::BLOCK_SIZE],
                &enc_n1_diff[..AlgSym::BLOCK_SIZE]
            );
            let mut plain_a_block0 = [0u8; AlgSym::BLOCK_SIZE];
            plain_a_block0[..FINGERPRINT_LEN].copy_from_slice(&seq.to_be_bytes());
            plain_a_block0[FINGERPRINT_LEN..]
                .copy_from_slice(&payload_a[..AlgSym::BLOCK_SIZE - FINGERPRINT_LEN]);
            let mut plain_b_block0 = [0u8; AlgSym::BLOCK_SIZE];
            plain_b_block0[..FINGERPRINT_LEN].copy_from_slice(&seq.to_be_bytes());
            plain_b_block0[FINGERPRINT_LEN..]
                .copy_from_slice(&payload_b[..AlgSym::BLOCK_SIZE - FINGERPRINT_LEN]);
            let ct_xor: [u8; AlgSym::BLOCK_SIZE] =
                core::array::from_fn(|i| enc_n[i] ^ enc_n1_diff[i]);
            let pt_xor: [u8; AlgSym::BLOCK_SIZE] =
                core::array::from_fn(|i| plain_a_block0[i] ^ plain_b_block0[i]);
            assert_ne!(ct_xor, pt_xor);

            // A blob wrapped under reset count N must fail to unwrap under N+1.
            assert_eq!(
                engine.unwrap_context_blob(
                    hierarchy,
                    seq,
                    saved_handle,
                    &blob_reset_n[..len_n],
                    &mut out_plain,
                ),
                Err(TpmRc::INTEGRITY.with(Position::parameter(1)))
            );

            // Even with a recomputed HMAC for reset count N+1 around reset N's
            // ciphertext, decryption derives the reset-(N+1) key/IV and fails
            // the sequence fingerprint check with `TPM_RC_FAILURE`.
            let mut retagged = Zeroizing::new([0u8; MAX_CONTEXT_BLOB_SIZE]);
            retagged[enc_offset..len_n].copy_from_slice(enc_n);
            let mut mac_out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
            let mac_len = compute_context_integrity::<TestPlatform>(
                proof,
                reset_n + 1,
                engine.state.nv.reset.clear_count,
                seq,
                saved_handle,
                enc_n,
                &mut mac_out,
            )
            .unwrap();
            assert_eq!(mac_len, digest_len);
            retagged[..2].copy_from_slice(&(mac_len as u16).to_be_bytes());
            retagged[2..2 + mac_len].copy_from_slice(&mac_out[..mac_len]);
            assert_eq!(
                engine.unwrap_context_blob(
                    hierarchy,
                    seq,
                    saved_handle,
                    &retagged[..len_n],
                    &mut out_plain,
                ),
                Err(TpmRc::FAILURE)
            );
        }
    }

    #[test]
    fn session_and_sequence_codecs_roundtrip_all_variants() {
        let mut policy = PolicyState::new(TpmiAlgHash::Sha384, 12345, 9);
        policy.digest = TpmtHaBuf::new(TpmiAlgHash::Sha384, &[0x11; 48]).unwrap();
        policy.command_code = Some(TpmCc::SignDigest);
        policy.cp_hash = Some(TpmtHaBuf::new(TpmiAlgHash::Sha384, &[0x22; 48]).unwrap());
        policy.timeout = 99999;
        policy.is_auth_value_needed = true;
        policy.pcr_counter = Some(42);

        let mut trial = PolicyState::new(TpmiAlgHash::Sha256, 77, 2);
        trial.is_password_needed = true;

        let sessions = [
            Session {
                handle: Handle(0x0200_0000),
                kind: SessionKind::Hmac {
                    auth_hash: TpmiAlgHash::Sha256,
                },
                nonce_tpm: AuthBuf::from_slice(&[0xAA; 16]).unwrap(),
                session_key: AuthBuf::from_slice(&[0xBB; 32]).unwrap(),
                symmetric: Some(TpmtSymDef::Obj(TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                })),
                bound_entity: Some([0xCC; Name::MAX_BYTES]),
                is_da_bound: true,
                is_lockout_bound: true,
            },
            Session {
                handle: Handle(0x0200_0001),
                kind: SessionKind::Audit {
                    digest: TpmtHaBuf::new(TpmiAlgHash::Sha256, &[0x33; 32]).unwrap(),
                    exclusive: true, // Derived from `SessionStore` on reload, not serialized.
                },
                nonce_tpm: AuthBuf::from_slice(&[0x44; 20]).unwrap(),
                session_key: AuthBuf::default(),
                symmetric: Some(TpmtSymDef::Xor(TpmiAlgHash::Sha256)),
                bound_entity: None,
                is_da_bound: false,
                is_lockout_bound: false,
            },
            Session {
                handle: Handle(0x0300_0002),
                kind: SessionKind::Policy(policy),
                nonce_tpm: AuthBuf::from_slice(&[0x55; 32]).unwrap(),
                session_key: AuthBuf::from_slice(&[0x66; 48]).unwrap(),
                symmetric: None,
                bound_entity: None,
                is_da_bound: true,
                is_lockout_bound: false,
            },
            Session {
                handle: Handle(0x0300_0003),
                kind: SessionKind::Trial(trial),
                nonce_tpm: AuthBuf::from_slice(&[0x77; 16]).unwrap(),
                session_key: AuthBuf::default(),
                symmetric: None,
                bound_entity: None,
                is_da_bound: false,
                is_lockout_bound: false,
            },
        ];

        for s in &sessions {
            let mut buf = Zeroizing::new([0u8; MAX_CONTEXT_PAYLOAD_SIZE]);
            let len = encode_context_session(s, &mut buf).unwrap();
            let decoded = decode_context_session(&buf[..len]).unwrap();
            assert_eq!(decoded.handle, s.handle);
            assert_eq!(decoded.nonce_tpm.as_slice(), s.nonce_tpm.as_slice());
            assert_eq!(decoded.session_key.as_slice(), s.session_key.as_slice());
            assert_eq!(decoded.symmetric, s.symmetric);
            assert_eq!(decoded.bound_entity, s.bound_entity);
            assert_eq!(decoded.is_da_bound, s.is_da_bound);
            assert_eq!(decoded.is_lockout_bound, s.is_lockout_bound);
            match (&s.kind, &decoded.kind) {
                (
                    SessionKind::Audit { digest: d1, .. },
                    SessionKind::Audit {
                        digest: d2,
                        exclusive,
                    },
                ) => {
                    assert_eq!(d1, d2);
                    assert!(
                        !exclusive,
                        "raw context decoder initializes exclusive to false; SessionStore restores it on load"
                    );
                }
                (k1, k2) => assert_eq!(k1, k2),
            }
            // Truncated or extra byte fails with `TPM_RC_FAILURE`.
            assert_eq!(
                decode_context_session(&buf[..len - 1]).err(),
                Some(TpmRc::FAILURE)
            );
            buf[len] = 0;
            assert_eq!(
                decode_context_session(&buf[..len + 1]).err(),
                Some(TpmRc::FAILURE)
            );
        }

        // Sequence object round-trip (with empty `unique` placeholder).
        let seq_obj = LoadedObject::<CryptoBackend> {
            handle: Handle(0x8000_0000),
            hierarchy: Handle::RH_NULL,
            object_attributes: TpmaObject::USER_WITH_AUTH,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::Empty,
            qualified_name: NameBuf::Empty,
            auth_value: AuthBuf::from_slice(b"seqpw").unwrap(),
            auth_policy: DigestBuf::default(),
            seed_value: SeedBuf::default(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: Some(SequenceType::Hash),
            key: ObjectKey::Sym {
                parms: TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                },
                unique: DigestBuf::default(),
                key: None,
            },
        };
        let mut buf = Zeroizing::new([0u8; MAX_CONTEXT_PAYLOAD_SIZE]);
        let len = encode_context_sequence(&seq_obj, &mut buf).unwrap();
        let decoded =
            decode_context_sequence::<CryptoBackend>(Handle(0x8000_0002), &buf[..len]).unwrap();
        assert_eq!(decoded.handle, Handle(0x8000_0002));
        assert_eq!(decoded.sequence, Some(SequenceType::Hash));
        assert_eq!(decoded.hierarchy, Handle::RH_NULL);
        assert_eq!(decoded.auth_value.as_slice(), b"seqpw");
        assert!(!decoded.is_evict_copy);
    }

    #[test]
    fn session_gap_wraparound_and_counter_limits() {
        let mut store = SessionStore::<FixedSlots<Session, 2>>::default();
        let mut reset = ResetData::default();
        store.startup_reset(&mut reset);
        assert_eq!(reset.context_counter, 1);

        // Save session A at seq = 1, session B at seq = 2.
        let h_a = store.allocate_active_handle(TpmSe::HMAC, &reset).unwrap();
        store
            .insert(Session::new(
                h_a,
                SessionKind::Hmac {
                    auth_hash: TpmiAlgHash::Sha256,
                },
            ))
            .unwrap();
        let (seq_a, next_a) = store.prepare_save_session(h_a, &reset).unwrap();
        assert_eq!(seq_a, 1);
        store
            .commit_save_session(h_a, seq_a, next_a, &mut reset)
            .unwrap();
        assert_eq!(store.oldest_saved_index(), Some(0));

        let h_b = store.allocate_active_handle(TpmSe::HMAC, &reset).unwrap();
        assert_eq!(h_b, Handle(0x0200_0001));
        store
            .insert(Session::new(
                h_b,
                SessionKind::Hmac {
                    auth_hash: TpmiAlgHash::Sha256,
                },
            ))
            .unwrap();
        let (seq_b, next_b) = store.prepare_save_session(h_b, &reset).unwrap();
        assert_eq!(seq_b, 2);
        store
            .commit_save_session(h_b, seq_b, next_b, &mut reset)
            .unwrap();
        assert_eq!(store.oldest_saved_index(), Some(0));

        // Fast-forward counter right before 16-bit wraparound: `0xFFFF` -> skips `0x1_0000` -> `0x1_0001`.
        reset.context_counter = 0xFFFF;
        let h_c = store.allocate_active_handle(TpmSe::HMAC, &reset).unwrap();
        store
            .insert(Session::new(
                h_c,
                SessionKind::Hmac {
                    auth_hash: TpmiAlgHash::Sha256,
                },
            ))
            .unwrap();
        let (seq_c, next_c) = store.prepare_save_session(h_c, &reset).unwrap();
        assert_eq!(seq_c, 0xFFFF);
        assert_eq!(
            next_c, 0x1_0001,
            "low-16-bit 0 must be skipped on wraparound"
        );
        store
            .commit_save_session(h_c, seq_c, next_c, &mut reset)
            .unwrap();

        // Now `context_counter == 0x1_0001` collides with `context_array[0] == 1` -> GAP MAXED!
        assert!(store.is_gap_maxed(&reset));
        assert!(store.is_saved_sequence_valid(h_a, seq_a, &reset));

        // Fill 1 of 2 RAM slots so `free_slots == 1`:
        let h_d = store.allocate_active_handle(TpmSe::HMAC, &reset).unwrap();
        store
            .insert(Session::new(
                h_d,
                SessionKind::Hmac {
                    auth_hash: TpmiAlgHash::Sha256,
                },
            ))
            .unwrap();
        assert_eq!(store.free_slots(), 1);

        // Creating another session with 1 free slot and gap maxed -> CONTEXT_GAP.
        assert_eq!(
            store.allocate_active_handle(TpmSe::HMAC, &reset),
            Err(TpmRc::CONTEXT_GAP)
        );
        // Saving h_d while gap is maxed -> CONTEXT_GAP.
        assert_eq!(
            store.prepare_save_session(h_d, &reset),
            Err(TpmRc::CONTEXT_GAP)
        );
        // Loading non-oldest session B while 1 slot left and gap maxed -> CONTEXT_GAP.
        assert_eq!(
            store.load_saved_session(
                Session::new(
                    h_b,
                    SessionKind::Hmac {
                        auth_hash: TpmiAlgHash::Sha256,
                    },
                ),
                &mut reset
            ),
            Err(TpmRc::CONTEXT_GAP)
        );
        // Loading OLDEST session A succeeds and advances oldest to B (index 1)!
        store
            .load_saved_session(
                Session::new(
                    h_a,
                    SessionKind::Hmac {
                        auth_hash: TpmiAlgHash::Sha256,
                    },
                ),
                &mut reset,
            )
            .unwrap();
        assert_eq!(store.oldest_saved_index(), Some(1));
        assert!(!store.is_gap_maxed(&reset));

        // Re-saving A assigns `0x1_0001` and advances `context_counter` to `0x1_0002` (gap now hits B!).
        let (seq_a2, next_a2) = store.prepare_save_session(h_a, &reset).unwrap();
        assert_eq!(seq_a2, 0x1_0001);
        assert_eq!(next_a2, 0x1_0002);
        store
            .commit_save_session(h_a, seq_a2, next_a2, &mut reset)
            .unwrap();
        assert!(store.is_gap_maxed(&reset));

        // Flushing B clears gap and promotes C (index 2, seq = 0xFFFF) as oldest over A (0x1_0001)!
        assert_eq!(
            store.flush_session(h_b, &mut reset),
            Some(crate::state::FlushedSession::Saved)
        );
        assert_eq!(store.oldest_saved_index(), Some(2));
        assert!(!store.is_gap_maxed(&reset));

        // Restart preserves saved sessions and recomputes oldest == C (index 2).
        store.startup_preserve_saved(&reset);
        assert_eq!(store.free_slots(), 2);
        assert_eq!(store.oldest_saved_index(), Some(2));
        assert!(store.is_saved_sequence_valid(h_c, seq_c, &reset));
        assert!(store.is_saved_sequence_valid(h_a, seq_a2, &reset));
        assert!(!store.is_saved_sequence_valid(h_a, seq_a, &reset));

        // Counter overflow (`u64::MAX`) returns `TOO_MANY_CONTEXTS` atomically
        // (flush C first so its `0xFFFF` entry doesn't trigger `CONTEXT_GAP`).
        assert_eq!(
            store.flush_session(h_c, &mut reset),
            Some(crate::state::FlushedSession::Saved)
        );
        let h_e = store.allocate_active_handle(TpmSe::HMAC, &reset).unwrap();
        store
            .insert(Session::new(
                h_e,
                SessionKind::Hmac {
                    auth_hash: TpmiAlgHash::Sha256,
                },
            ))
            .unwrap();
        reset.context_counter = u64::MAX;
        assert_eq!(
            store.prepare_save_session(h_e, &reset),
            Err(TpmRc::TOO_MANY_CONTEXTS)
        );
        // Session `h_e` must still be loaded and untouched.
        assert!(store.get(h_e).is_some());
        assert_eq!(reset.context_array[(h_e.0 & 0x00FF_FFFF) as usize], 0);
        assert_eq!(MAX_ACTIVE_SESSIONS, 64);
    }
}
