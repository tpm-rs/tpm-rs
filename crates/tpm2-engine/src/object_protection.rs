//! Object Name / Qualified Name computation, `TPMS_CREATION_DATA` construction,
//! and parent-protected `TPM2B_PRIVATE` wrapping/unwrapping (TPM 2.0 Part 1 §19,
//! Part 2 §12 & §15, Part 3 §12 & §24).

use tpm2::crypto::{Block, CipherInput, Crypto, Direction, Rng, SymmetricKey, hash, hmac, kdfa};
use tpm2::errors::TpmRc;
use tpm2::{
    AlgSym, Handle, Locality, Marshal, Name, NameBuf, Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bIv,
    Tpm2bPrivate, TpmHt, TpmaLocality, TpmiAlgHash, TpmlPcrSelection, TpmsCreationData, TpmtPublic,
    TpmtSensitive, TpmtSymDefObject, Unmarshal,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::object::LoadedObject;
use crate::platform::Platform;

/// Computes an object's `Name` (`nameAlg || H_nameAlg(marshal(public))`).
#[inline(never)]
pub(crate) fn compute_public_name<C: Crypto>(
    public: &TpmtPublic<'_>,
    name_alg: TpmiAlgHash,
) -> Result<NameBuf, TpmRc> {
    let mut pub_buf = [0u8; TpmtPublic::MAX_SIZE];
    let pub_len = public.marshal(&mut pub_buf);
    let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let digest = hash::<C>(name_alg, &[&pub_buf[..pub_len]], &mut digest_buf)
        .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    Ok(NameBuf::Digest(digest.to_buf()))
}

/// Computes an object's `QualifiedName` (`nameAlg || H_nameAlg(parent_qn || name)`).
#[inline(never)]
pub(crate) fn compute_qualified_name<C: Crypto>(
    parent_qn: Name<'_>,
    name_alg: TpmiAlgHash,
    object_name: Name<'_>,
) -> Result<NameBuf, TpmRc> {
    let mut parent_buf = [0u8; Name::MAX_BYTES];
    let parent_bytes = parent_qn.to_bytes(&mut parent_buf);
    let mut obj_buf = [0u8; Name::MAX_BYTES];
    let obj_bytes = object_name.to_bytes(&mut obj_buf);
    let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let digest = hash::<C>(name_alg, &[parent_bytes, obj_bytes], &mut digest_buf)
        .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    Ok(NameBuf::Digest(digest.to_buf()))
}

/// Inputs used to construct `TPMS_CREATION_DATA` and `creationHash`.
pub(crate) struct CreationDataInput<'a> {
    pub(crate) parent_handle: Handle,
    pub(crate) name_alg: TpmiAlgHash,
    pub(crate) locality: Locality,
    pub(crate) creation_pcr: &'a TpmlPcrSelection,
    pub(crate) outside_info: Tpm2bData<'a>,
}

/// Cryptographic protection parameters of the storage parent.
#[derive(Clone, Copy)]
pub(crate) struct ParentProtection<'a> {
    pub(crate) name_alg: TpmiAlgHash,
    pub(crate) sym: TpmtSymDefObject,
    pub(crate) seed: &'a [u8],
}

/// Marshals `TPMS_CREATION_DATA` and computes `creationHash`
/// (`FillInCreationData`, Part 2 §15.1 / Table 238, Part 3 §12.1 / §24.1).
///
/// Per Part 2 Table 238, `pcrDigest` is empty when no PCR bits remain selected
/// after filtering `creation_pcr`.
///
/// Writes the marshaled `TPMS_CREATION_DATA` bytes into `creation_data_buf` and
/// the `creationHash` bytes into `creation_hash_buf`, returning
/// `(creation_data_len, creation_hash_len)`.
#[inline(never)]
pub(crate) fn fill_in_creation_data<P: Platform>(
    engine: &Engine<'_, P>,
    input: &CreationDataInput<'_>,
    creation_data_buf: &mut [u8; TpmsCreationData::MAX_SIZE],
    creation_hash_buf: &mut [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
) -> Result<(usize, usize), TpmRc> {
    let filtered_pcr = engine.filter_pcr_selection(input.creation_pcr);
    let any_pcr_selected = filtered_pcr
        .as_slice()
        .iter()
        .any(|sel| sel.selection.pcrs().iter().any(|&b| b != 0));
    let (pcr_digest_buf, pcr_digest_len) = if any_pcr_selected {
        engine.compute_pcr_digest(&filtered_pcr, input.name_alg)?
    } else {
        ([0u8; TpmiAlgHash::MAX_DIGEST_BYTES], 0)
    };
    let pcr_digest = Tpm2bDigest::new(&pcr_digest_buf[..pcr_digest_len]).ok_or(TpmRc::FAILURE)?;

    let (parent_name_alg, parent_name, parent_qualified_name) =
        if input.parent_handle.handle_type() == Some(TpmHt::Permanent) {
            (
                None,
                Name::Handle(input.parent_handle),
                Name::Handle(input.parent_handle),
            )
        } else {
            let parent = engine
                .state
                .objects
                .get(input.parent_handle)
                .ok_or(TpmRc::FAILURE)?;
            (
                Some(parent.name_alg),
                parent.name.as_name(),
                parent.qualified_name.as_name(),
            )
        };

    let creation_data = TpmsCreationData {
        pcr_select: filtered_pcr,
        pcr_digest,
        locality: TpmaLocality::from(input.locality),
        parent_name_alg,
        parent_name,
        parent_qualified_name,
        outside_info: input.outside_info,
    };
    let cd_len = creation_data.marshal(creation_data_buf);
    let digest = hash::<P::Crypto>(
        input.name_alg,
        &[&creation_data_buf[..cd_len]],
        creation_hash_buf,
    )
    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    let hash_len = digest.digest().len();
    Ok((cd_len, hash_len))
}

/// Derives `sym_key` for outer wrapping/unwrapping under `hash_alg`, `seed`,
/// `sym_alg`, and `object_name` (Part 1 §19.4).
fn derive_outer_sym_key<C: Crypto>(
    hash_alg: TpmiAlgHash,
    seed: &[u8],
    sym_alg: AlgSym,
    object_name: &[u8],
    out_key: &mut [u8; AlgSym::MAX_KEY_BYTES],
) -> Result<usize, TpmRc> {
    let key_len = sym_alg.key_bytes();
    kdfa::<C>(
        hash_alg,
        seed,
        c"STORAGE",
        (object_name, &[]),
        &mut out_key[..key_len],
    )
    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    Ok(key_len)
}

fn compute_outer_integrity<C: Crypto>(
    hash_alg: TpmiAlgHash,
    seed: &[u8],
    enc_payload: &[u8],
    object_name: &[u8],
    out_mac: &mut [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
) -> Result<usize, TpmRc> {
    let digest_size = hash_alg.digest_size();
    let mut hmac_key = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
    kdfa::<C>(
        hash_alg,
        seed,
        c"INTEGRITY",
        (&[], &[]),
        &mut hmac_key[..digest_size],
    )
    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    let mac = hmac::<C>(
        hash_alg,
        &hmac_key[..digest_size],
        &[enc_payload, object_name],
        out_mac,
    )
    .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    Ok(mac.digest().len())
}

/// Wraps `sensitive` into a parent-protected `TPM2B_PRIVATE` payload
/// (`SensitiveToPrivate`, Part 1 §19.2–§19.5 / `Object_spt.c`):
/// `TPM2B_DIGEST(integrityOuter) || TPM2B_IV(iv) || CFB_encrypt(TPM2B_SENSITIVE)`.
///
/// Pads `sensitive.auth_value` with trailing zeros to `object_name_alg`'s digest
/// size before marshaling, matching `MarshalSensitive`.
#[inline(never)]
pub(crate) fn sensitive_to_private<C: Crypto>(
    sensitive: &TpmtSensitive<'_>,
    object_name_alg: TpmiAlgHash,
    object_name: &[u8],
    parent: ParentProtection<'_>,
    rng: &mut impl Rng,
    out_buf: &mut [u8; Tpm2bPrivate::CAP],
) -> Result<usize, TpmRc> {
    let parent_name_alg = parent.name_alg;
    let parent_sym = parent.sym;
    let parent_seed = parent.seed;
    // Pad `authValue` with trailing zeros to `object_name_alg.digest_size()`.
    let obj_digest_size = object_name_alg.digest_size();
    let mut padded_auth = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
    let raw_auth = sensitive.auth_value.as_slice();
    if raw_auth.len() > obj_digest_size {
        return Err(TpmRc::FAILURE);
    }
    padded_auth[..raw_auth.len()].copy_from_slice(raw_auth);
    let padded_sens = TpmtSensitive {
        auth_value: Tpm2bAuth::new(&padded_auth[..obj_digest_size]).ok_or(TpmRc::FAILURE)?,
        seed_value: sensitive.seed_value,
        sensitive: sensitive.sensitive,
    };

    let parent_digest_size = parent_name_alg.digest_size();
    let integrity_2b_size = 2 + parent_digest_size;
    let iv_2b_size = 2 + AlgSym::BLOCK_SIZE;

    // Marshal `TPM2B_SENSITIVE` directly into `out_buf` past integrity + IV.
    let mut sens_tmp = Zeroizing::new([0u8; TpmtSensitive::MAX_SIZE]);
    let sens_len = padded_sens.marshal(&mut sens_tmp);
    let sens_2b_len = 2 + sens_len;
    let total_len = integrity_2b_size + iv_2b_size + sens_2b_len;
    if total_len > out_buf.len() {
        return Err(TpmRc::FAILURE);
    }

    // Generate random 16-byte IV and write `TPM2B_IV`.
    let mut iv: Block = [0u8; AlgSym::BLOCK_SIZE];
    rng.fill_bytes(&mut iv).map_err(|_| TpmRc::FAILURE)?;
    let iv_offset = integrity_2b_size;
    out_buf[iv_offset..iv_offset + 2].copy_from_slice(&(AlgSym::BLOCK_SIZE as u16).to_be_bytes());
    out_buf[iv_offset + 2..iv_offset + iv_2b_size].copy_from_slice(&iv);

    // Copy `TPM2B_SENSITIVE` (2-byte BE length || marshaled `TPMT_SENSITIVE`).
    let sens_offset = iv_offset + iv_2b_size;
    out_buf[sens_offset..sens_offset + 2].copy_from_slice(&(sens_len as u16).to_be_bytes());
    out_buf[sens_offset + 2..sens_offset + sens_2b_len].copy_from_slice(&sens_tmp[..sens_len]);

    // Derive protection key and CFB-encrypt `TPM2B_SENSITIVE` in place
    // (always using CFB mode per Part 3 §12.1).
    let mut sym_key_bytes = Zeroizing::new([0u8; AlgSym::MAX_KEY_BYTES]);
    let key_len = derive_outer_sym_key::<C>(
        parent_name_alg,
        parent_seed,
        parent_sym.alg,
        object_name,
        &mut sym_key_bytes,
    )?;
    let sym_key =
        SymmetricKey::new(parent_sym.alg, &sym_key_bytes[..key_len]).ok_or(TpmRc::FAILURE)?;
    let mut cfb_iv = iv;
    sym_key
        .crypt::<C>(
            Direction::Encrypt,
            CipherInput::Cfb(&mut cfb_iv, &mut out_buf[sens_offset..total_len]),
        )
        .map_err(|e| e.map_unsupported(TpmRc::SYMMETRIC.to_rc()))?;

    // Compute `integrityOuter` over `TPM2B_IV || encSensitive || objectName`.
    let mut mac_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let mac_len = compute_outer_integrity::<C>(
        parent_name_alg,
        parent_seed,
        &out_buf[iv_offset..total_len],
        object_name,
        &mut mac_buf,
    )?;
    if mac_len != parent_digest_size {
        return Err(TpmRc::FAILURE);
    }
    out_buf[..2].copy_from_slice(&(mac_len as u16).to_be_bytes());
    out_buf[2..integrity_2b_size].copy_from_slice(&mac_buf[..mac_len]);

    Ok(total_len)
}

/// Unwraps a parent-protected `TPM2B_PRIVATE` payload (`PrivateToSensitive`,
/// Part 1 §19.2–§19.5 / Part 3 §12.2 / `Object_spt.c`) into `plain_buf`, returning
/// the byte length of the decrypted marshaled `TPMT_SENSITIVE` inside
/// `plain_buf[..len]`.
///
/// Strictly verifies `integrityOuter` in constant time *before* deriving the
/// symmetric decryption key, parsing `TPM2B_IV`, or decrypting/unmarshaling
/// `TPM2B_SENSITIVE`.
///
/// Returned errors carry no position except `TPM_RC_SENSITIVE` (which is always
/// unpositioned per Part 3 §12.2); callers attach `Position::parameter(...)` to
/// format-1 errors (`INSUFFICIENT`, `SIZE`, `INTEGRITY`, `VALUE`).
#[inline(never)]
pub(crate) fn private_to_sensitive_bytes<C: Crypto>(
    in_private: &[u8],
    object_name: &[u8],
    parent: &LoadedObject<C>,
    plain_buf: &mut Zeroizing<[u8; TpmtSensitive::MAX_SIZE]>,
) -> Result<usize, TpmRc> {
    let parent_sym = parent.key.symmetric_params().ok_or(TpmRc::FAILURE)?;
    let parent_name_alg = parent.name_alg;
    let parent_seed = parent.seed_value.as_slice();

    // 1. Parse leading `TPM2B_DIGEST` integrity value.
    let mut cursor = in_private;
    let integrity = Tpm2bDigest::unmarshal(&mut cursor).map_err(|e| e.to_rc())?;

    // 2. Verify `integrityOuter` in constant time BEFORE deriving symKey or
    //    parsing `TPM2B_IV` / decrypting.
    let mut expected_mac = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let expected_len = compute_outer_integrity::<C>(
        parent_name_alg,
        parent_seed,
        cursor,
        object_name,
        &mut expected_mac,
    )?;
    if !C::ct_eq(integrity.as_slice(), &expected_mac[..expected_len]) {
        return Err(TpmRc::INTEGRITY.to_rc());
    }

    // 3. Parse `TPM2B_IV` and verify exact block size (16 bytes).
    let iv_2b = Tpm2bIv::unmarshal(&mut cursor).map_err(|e| e.to_rc())?;
    let iv: Block = iv_2b
        .as_slice()
        .try_into()
        .map_err(|_| TpmRc::VALUE.to_rc())?;

    // 4. Derive protection key and CFB-decrypt `TPM2B_SENSITIVE`.
    if cursor.len() < 2 || cursor.len() > 2 + TpmtSensitive::MAX_SIZE {
        return Err(TpmRc::SENSITIVE);
    }
    let mut decrypted = Zeroizing::new([0u8; 2 + TpmtSensitive::MAX_SIZE]);
    let enc_len = cursor.len();
    decrypted[..enc_len].copy_from_slice(cursor);

    let mut sym_key_bytes = Zeroizing::new([0u8; AlgSym::MAX_KEY_BYTES]);
    let key_len = derive_outer_sym_key::<C>(
        parent_name_alg,
        parent_seed,
        parent_sym.alg,
        object_name,
        &mut sym_key_bytes,
    )?;
    let sym_key =
        SymmetricKey::new(parent_sym.alg, &sym_key_bytes[..key_len]).ok_or(TpmRc::FAILURE)?;
    let mut cfb_iv = iv;
    sym_key
        .crypt::<C>(
            Direction::Decrypt,
            CipherInput::Cfb(&mut cfb_iv, &mut decrypted[..enc_len]),
        )
        .map_err(|e| e.map_unsupported(TpmRc::SYMMETRIC.to_rc()))?;

    // 5. Verify outer `TPM2B_SENSITIVE` length prefix matches decrypted length
    //    exactly, then validate that `TPMT_SENSITIVE` unmarshals with no
    //    trailing bytes. Any failure after valid outer HMAC returns bare
    //    `TPM_RC_SENSITIVE`.
    let inner_len = usize::from(u16::from_be_bytes([decrypted[0], decrypted[1]]));
    if inner_len + 2 != enc_len || inner_len > TpmtSensitive::MAX_SIZE {
        return Err(TpmRc::SENSITIVE);
    }
    let inner_slice = &decrypted[2..enc_len];
    let mut check = inner_slice;
    let _parsed = TpmtSensitive::unmarshal(&mut check).map_err(|_| TpmRc::SENSITIVE)?;
    if !check.is_empty() {
        return Err(TpmRc::SENSITIVE);
    }

    plain_buf[..inner_len].copy_from_slice(inner_slice);
    Ok(inner_len)
}

/// Unwraps a duplication blob (`DuplicateToSensitive`, Part 1 §20.3.2 /
/// Part 3 §13.3 / `Object_spt.c`) into `plain_buf`, returning the byte length
/// of the decrypted marshaled `TPMT_SENSITIVE` inside `plain_buf[..len]`.
///
/// Supports all four combinations of optional outer wrapper (`parent_outer`)
/// and optional inner symmetric wrapper (`inner_sym` + `inner_key`):
/// 1. Outer wrapper (if `parent_outer` is `Some`): verifies `integrityOuter`
///    in constant time BEFORE deriving the storage key or decrypting, then
///    CFB-decrypts with a zero IV (`useIV = false`).
/// 2. Inner wrapper (if `inner_sym` is `Some`): CFB-decrypts with `inner_key`
///    and a zero IV, then verifies leading `TPM2B_DIGEST` `innerIntegrity`
///    against `H_object_name_alg(remaining || object_name)` in constant time
///    (returning `TPM_RC_INTEGRITY` on any framing or digest mismatch so
///    decryption failures cannot be distinguished via error-code oracle).
/// 3. Framing: checks leading 2-byte big-endian `TPM2B_SENSITIVE` size matches
///    the exact remaining byte count (`INSUFFICIENT` / `SIZE`).
///
/// Returned errors carry no position; callers attach `Position::parameter(3)`
/// (`duplicate`).
#[inline(never)]
pub(crate) fn duplicate_to_sensitive_bytes<C: Crypto>(
    duplicate: &[u8],
    object_name_alg: TpmiAlgHash,
    object_name: &[u8],
    parent_outer: Option<ParentProtection<'_>>,
    inner_sym: Option<(TpmtSymDefObject, &[u8])>,
    plain_buf: &mut Zeroizing<[u8; TpmtSensitive::MAX_SIZE]>,
) -> Result<usize, TpmRc> {
    let mut work = Zeroizing::new([0u8; Tpm2bPrivate::CAP]);
    let work_len: usize;

    // 1. Optional outer wrapper (integrity HMAC checked BEFORE decryption).
    if let Some(parent) = parent_outer {
        let mut cursor = duplicate;
        let integrity = Tpm2bDigest::unmarshal(&mut cursor).map_err(|e| e.to_rc())?;

        let mut expected_mac = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let expected_len = compute_outer_integrity::<C>(
            parent.name_alg,
            parent.seed,
            cursor,
            object_name,
            &mut expected_mac,
        )?;
        if !C::ct_eq(integrity.as_slice(), &expected_mac[..expected_len]) {
            return Err(TpmRc::INTEGRITY.to_rc());
        }

        work_len = cursor.len();
        if work_len > work.len() {
            return Err(TpmRc::SIZE.to_rc());
        }
        work[..work_len].copy_from_slice(cursor);

        let mut sym_key_bytes = Zeroizing::new([0u8; AlgSym::MAX_KEY_BYTES]);
        let key_len = derive_outer_sym_key::<C>(
            parent.name_alg,
            parent.seed,
            parent.sym.alg,
            object_name,
            &mut sym_key_bytes,
        )?;
        let sym_key =
            SymmetricKey::new(parent.sym.alg, &sym_key_bytes[..key_len]).ok_or(TpmRc::FAILURE)?;
        let mut iv = Block::default();
        sym_key
            .crypt::<C>(
                Direction::Decrypt,
                CipherInput::Cfb(&mut iv, &mut work[..work_len]),
            )
            .map_err(|e| e.map_unsupported(TpmRc::SYMMETRIC.to_rc()))?;
    } else {
        work_len = duplicate.len();
        if work_len > work.len() {
            return Err(TpmRc::SIZE.to_rc());
        }
        work[..work_len].copy_from_slice(duplicate);
    }

    // 2. Optional inner wrapper (CFB decrypt with zero IV, then verify
    //    `innerIntegrity = H_object_name_alg(marshaled_2b_sensitive || object_name)`).
    let payload: &[u8] = if let Some((sym_def, inner_key_bytes)) = inner_sym {
        let sym_key = SymmetricKey::new(sym_def.alg, inner_key_bytes).ok_or(TpmRc::FAILURE)?;
        let mut iv = Block::default();
        sym_key
            .crypt::<C>(
                Direction::Decrypt,
                CipherInput::Cfb(&mut iv, &mut work[..work_len]),
            )
            .map_err(|e| e.map_unsupported(TpmRc::SYMMETRIC.to_rc()))?;

        let mut cursor = &work[..work_len];
        let inner_integrity =
            Tpm2bDigest::unmarshal(&mut cursor).map_err(|_| TpmRc::INTEGRITY.to_rc())?;
        let mut expected_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let expected = hash::<C>(object_name_alg, &[cursor, object_name], &mut expected_buf)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
        if !C::ct_eq(inner_integrity.as_slice(), expected.digest()) {
            return Err(TpmRc::INTEGRITY.to_rc());
        }
        cursor
    } else {
        &work[..work_len]
    };

    // 3. Verify `TPM2B_SENSITIVE` framing (2-byte BE length == remaining bytes).
    if payload.len() < 2 {
        return Err(TpmRc::INSUFFICIENT.to_rc());
    }
    let inner_len = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
    if 2 + inner_len != payload.len() || inner_len > TpmtSensitive::MAX_SIZE {
        return Err(TpmRc::SIZE.to_rc());
    }
    plain_buf[..inner_len].copy_from_slice(&payload[2..2 + inner_len]);
    Ok(inner_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tpm2::crypto::backend::{
        Cmac, Ecc, Hash, HashState, Hmac, HmacState, Mldsa, Mlkem, Random, Rsa, Symmetric,
        SymmetricState,
    };
    use tpm2::crypto::{CryptoError, Drbg};
    use tpm2::{
        Tpm2bSensitiveData, TpmaObject, TpmiAlgCipherMode, TpmiAlgSymMode, TpmtKeyedHashScheme,
        TpmuSensitiveComposite,
    };

    use crate::object::{AuthBuf, DigestBuf, ObjectKey, SeedBuf, SymKeySecret};

    /// Deterministic toy crypto backend (XOR stream CFB + keyed FNV-like hash/HMAC)
    /// for pure `#![no_std]` unit testing of wrapping, MAC-before-decrypt, and
    /// framing logic without FFI.
    #[derive(Default)]
    struct TestRng(u8);
    impl Rng for TestRng {
        fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
            for b in out {
                self.0 = self.0.wrapping_add(0x37);
                *b = self.0;
            }
            Ok(())
        }
        fn stir_bytes(&mut self, _: &[u8]) -> Result<(), CryptoError> {
            Ok(())
        }
    }
    impl Drbg for TestRng {
        fn from_seed(_: &[u8]) -> Result<Self, CryptoError> {
            Ok(Self(1))
        }
    }

    struct ToyHash([u8; 32]);
    impl HashState<32> for ToyHash {
        fn init() -> Result<Self, CryptoError> {
            Ok(Self([0xA5; 32]))
        }
        fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
            for (i, &b) in data.iter().enumerate() {
                let idx = i % 32;
                self.0[idx] = self.0[idx].rotate_left(3) ^ b ^ (i as u8);
            }
            Ok(())
        }
        fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
            *out = self.0;
            Ok(())
        }
    }

    struct ToyHmac([u8; 32]);
    impl HmacState<32> for ToyHmac {
        fn init(key: &[u8]) -> Result<Self, CryptoError> {
            let mut st = [0x5A; 32];
            for (i, &b) in key.iter().enumerate() {
                st[i % 32] ^= b.rotate_left(1);
            }
            Ok(Self(st))
        }
        fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
            for (i, &b) in data.iter().enumerate() {
                let idx = i % 32;
                self.0[idx] = self.0[idx].wrapping_mul(33).wrapping_add(b);
            }
            Ok(())
        }
        fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
            *out = self.0;
            Ok(())
        }
    }

    struct ToyAes128([u8; 16]);
    impl SymmetricState<16> for ToyAes128 {
        fn init(key: &[u8; 16]) -> Result<Self, CryptoError> {
            Ok(Self(*key))
        }
        fn ctr(&self, _: &mut Block, _: &mut [u8]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn ofb(&self, _: &mut Block, _: &mut [u8]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn cbc(&self, _: Direction, _: &mut Block, _: &mut [Block]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
        fn cfb(&self, dir: Direction, iv: &mut Block, data: &mut [u8]) -> Result<(), CryptoError> {
            let mut chain = *iv;
            for chunk in data.chunks_mut(16) {
                let mut ks = chain;
                for i in 0..16 {
                    ks[i] ^= self.0[i];
                }
                let mut next = [0u8; 16];
                for (i, b) in chunk.iter_mut().enumerate() {
                    let pt_or_ct = *b;
                    let out = pt_or_ct ^ ks[i];
                    next[i] = match dir {
                        Direction::Encrypt => out,
                        Direction::Decrypt => pt_or_ct,
                    };
                    *b = out;
                }
                chain = next;
            }
            *iv = chain;
            Ok(())
        }
        fn ecb(&self, _: Direction, _: &mut [Block]) -> Result<(), CryptoError> {
            Err(CryptoError::Unsupported)
        }
    }

    struct ToyCrypto;
    impl Random for ToyCrypto {
        type Rng = TestRng;
        type Drbg = TestRng;
    }
    impl Hash for ToyCrypto {
        type Sha1 = !;
        type Sha256 = ToyHash;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Hmac for ToyCrypto {
        type Sha1 = !;
        type Sha256 = ToyHmac;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Cmac for ToyCrypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Symmetric for ToyCrypto {
        type Aes128 = ToyAes128;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Rsa for ToyCrypto {
        type Rsa1024 = !;
        type Rsa2048 = !;
        type Rsa3072 = !;
        type Rsa4096 = !;
    }
    impl Ecc for ToyCrypto {
        type NistP192 = !;
        type NistP224 = !;
        type NistP256 = !;
        type NistP384 = !;
        type NistP521 = !;
        type BNP256 = !;
        type BNP638 = !;
        type SM2P256 = !;
        type BpP256R1 = !;
        type BpP384R1 = !;
        type BpP512R1 = !;
        type Ed25519 = !;
        type Ed448 = !;
        type X25519 = !;
        type X448 = !;
    }
    impl Mldsa for ToyCrypto {
        type Mldsa44 = !;
        type Mldsa65 = !;
        type Mldsa87 = !;
    }
    impl Mlkem for ToyCrypto {
        type Mlkem512 = !;
        type Mlkem768 = !;
        type Mlkem1024 = !;
    }
    impl Crypto for ToyCrypto {
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            a == b
        }
    }

    fn make_sym_parent() -> LoadedObject<ToyCrypto> {
        let sym_def = TpmtSymDefObject {
            alg: AlgSym::Aes128,
            mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
        };
        LoadedObject {
            handle: Handle(0x8000_0000),
            hierarchy: Handle::RH_OWNER,
            object_attributes: TpmaObject::RESTRICTED | TpmaObject::DECRYPT | TpmaObject::FIXED_TPM,
            name_alg: TpmiAlgHash::Sha256,
            name: NameBuf::Handle(Handle(0x8000_0000)),
            qualified_name: NameBuf::Handle(Handle(0x8000_0000)),
            auth_value: AuthBuf::default(),
            auth_policy: DigestBuf::default(),
            seed_value: SeedBuf::from_slice(&[0x42; 32]).unwrap(),
            st_clear: false,
            is_external: false,
            is_evict_copy: false,
            sequence: None,
            key: ObjectKey::Sym {
                parms: sym_def,
                unique: DigestBuf::default(),
                key: Some(SymKeySecret::new(&[0x11; 16]).unwrap()),
            },
        }
    }

    #[test]
    fn sensitive_to_private_roundtrip_and_mac_before_decrypt() {
        let parent = make_sym_parent();
        let sym_def = parent.key.symmetric_params().unwrap();
        let sens = TpmtSensitive {
            auth_value: Tpm2bAuth::new(b"pw").unwrap(),
            seed_value: Tpm2bDigest::new(&[0x99; 32]).unwrap(),
            sensitive: TpmuSensitiveComposite::KeyedHash(
                Tpm2bSensitiveData::new(b"sealed-secret-data").unwrap(),
            ),
        };
        let obj_name = [0x00, 0x0B, 0xDE, 0xAD, 0xBE, 0xEF];
        let mut rng = TestRng(1);
        let mut priv_buf = [0u8; Tpm2bPrivate::CAP];
        let priv_len = sensitive_to_private::<ToyCrypto>(
            &sens,
            TpmiAlgHash::Sha256,
            &obj_name,
            ParentProtection {
                name_alg: parent.name_alg,
                sym: sym_def,
                seed: parent.seed_value.as_slice(),
            },
            &mut rng,
            &mut priv_buf,
        )
        .unwrap();

        // Happy path round-trip: `auth_value` is zero-padded to 32 bytes.
        let mut plain_buf = Zeroizing::new([0u8; TpmtSensitive::MAX_SIZE]);
        let plain_len = private_to_sensitive_bytes::<ToyCrypto>(
            &priv_buf[..priv_len],
            &obj_name,
            &parent,
            &mut plain_buf,
        )
        .unwrap();
        let mut slice = &plain_buf[..plain_len];
        let decoded = TpmtSensitive::unmarshal(&mut slice).unwrap();
        assert!(slice.is_empty());
        assert_eq!(decoded.auth_value.as_slice().len(), 32);
        assert_eq!(&decoded.auth_value.as_slice()[..2], b"pw");
        assert_eq!(decoded.seed_value.as_slice(), &[0x99; 32]);
        assert_eq!(
            decoded.sensitive,
            TpmuSensitiveComposite::KeyedHash(
                Tpm2bSensitiveData::new(b"sealed-secret-data").unwrap()
            )
        );

        // Tamper with IV length bytes: HMAC check MUST fail with `INTEGRITY`
        // BEFORE IV length check (`VALUE`).
        let mut tampered_iv = priv_buf;
        tampered_iv[2 + 32 + 1] = 0x05; // corrupt TPM2B_IV size from 16 to 5
        assert_eq!(
            private_to_sensitive_bytes::<ToyCrypto>(
                &tampered_iv[..priv_len],
                &obj_name,
                &parent,
                &mut plain_buf,
            ),
            Err(TpmRc::INTEGRITY.to_rc())
        );

        // Tamper with ciphertext byte -> `INTEGRITY`.
        let mut tampered_ct = priv_buf;
        tampered_ct[priv_len - 1] ^= 0x01;
        assert_eq!(
            private_to_sensitive_bytes::<ToyCrypto>(
                &tampered_ct[..priv_len],
                &obj_name,
                &parent,
                &mut plain_buf,
            ),
            Err(TpmRc::INTEGRITY.to_rc())
        );

        // Wrong object name -> `INTEGRITY`.
        let bad_name = [0x00, 0x0B, 0xDE, 0xAD, 0xBE, 0xEE];
        assert_eq!(
            private_to_sensitive_bytes::<ToyCrypto>(
                &priv_buf[..priv_len],
                &bad_name,
                &parent,
                &mut plain_buf,
            ),
            Err(TpmRc::INTEGRITY.to_rc())
        );

        // Public name computation sanity check.
        let public = TpmtPublic {
            name_alg: Some(TpmiAlgHash::Sha256),
            object_attributes: TpmaObject::SIGN_ENCRYPT,
            auth_policy: Tpm2bDigest::default(),
            parms_and_id: tpm2::PublicParmsAndId::KeyedHash(
                Some(TpmtKeyedHashScheme::Hmac(TpmiAlgHash::Sha256)),
                Tpm2bDigest::new(&[0x77; 32]).unwrap(),
            ),
        };
        let name = compute_public_name::<ToyCrypto>(&public, TpmiAlgHash::Sha256).unwrap();
        let qn = compute_qualified_name::<ToyCrypto>(
            Name::Handle(Handle::RH_OWNER),
            TpmiAlgHash::Sha256,
            name.as_name(),
        )
        .unwrap();
        assert_ne!(name, qn);
    }

    /// Helper that builds a duplication blob (Part 1 §20.3.2) with optional inner
    /// and outer wrappers using `ToyCrypto`.
    fn build_duplicate_blob(
        sens: &TpmtSensitive<'_>,
        obj_name_alg: TpmiAlgHash,
        obj_name: &[u8],
        inner: Option<(TpmtSymDefObject, &[u8])>,
        outer: Option<ParentProtection<'_>>,
    ) -> ([u8; Tpm2bPrivate::CAP], usize) {
        let mut buf = [0u8; Tpm2bPrivate::CAP];
        let mut sens_buf = [0u8; TpmtSensitive::MAX_SIZE];
        let sens_len = sens.marshal(&mut sens_buf);

        // Start with `TPM2B_SENSITIVE` (`u16 len || TPMT_SENSITIVE`).
        buf[..2].copy_from_slice(&(sens_len as u16).to_be_bytes());
        buf[2..2 + sens_len].copy_from_slice(&sens_buf[..sens_len]);
        let mut cur_len = 2 + sens_len;

        // Apply optional inner wrapper: `TPM2B_DIGEST(H(2b_sens || name)) || 2b_sens`,
        // then CFB-encrypt with zero IV.
        if let Some((sym_def, key_bytes)) = inner {
            let mut hbuf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
            let digest =
                hash::<ToyCrypto>(obj_name_alg, &[&buf[..cur_len], obj_name], &mut hbuf).unwrap();
            let dlen = digest.digest().len();
            let prefix = 2 + dlen;
            buf.copy_within(..cur_len, prefix);
            buf[..2].copy_from_slice(&(dlen as u16).to_be_bytes());
            buf[2..prefix].copy_from_slice(digest.digest());
            cur_len += prefix;

            let sym_key = SymmetricKey::new(sym_def.alg, key_bytes).unwrap();
            let mut iv = Block::default();
            sym_key
                .crypt::<ToyCrypto>(
                    Direction::Encrypt,
                    CipherInput::Cfb(&mut iv, &mut buf[..cur_len]),
                )
                .unwrap();
        }

        // Apply optional outer wrapper: CFB-encrypt with `KDFa("STORAGE")` + zero IV,
        // then prepend `TPM2B_DIGEST(HMAC(KDFa("INTEGRITY"), enc || name))`.
        if let Some(parent) = outer {
            let mut sym_key_bytes = [0u8; AlgSym::MAX_KEY_BYTES];
            let key_len = derive_outer_sym_key::<ToyCrypto>(
                parent.name_alg,
                parent.seed,
                parent.sym.alg,
                obj_name,
                &mut sym_key_bytes,
            )
            .unwrap();
            let sym_key = SymmetricKey::new(parent.sym.alg, &sym_key_bytes[..key_len]).unwrap();
            let mut iv = Block::default();
            sym_key
                .crypt::<ToyCrypto>(
                    Direction::Encrypt,
                    CipherInput::Cfb(&mut iv, &mut buf[..cur_len]),
                )
                .unwrap();

            let mut mac_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
            let mac_len = compute_outer_integrity::<ToyCrypto>(
                parent.name_alg,
                parent.seed,
                &buf[..cur_len],
                obj_name,
                &mut mac_buf,
            )
            .unwrap();
            let prefix = 2 + mac_len;
            buf.copy_within(..cur_len, prefix);
            buf[..2].copy_from_slice(&(mac_len as u16).to_be_bytes());
            buf[2..prefix].copy_from_slice(&mac_buf[..mac_len]);
            cur_len += prefix;
        }

        (buf, cur_len)
    }

    #[test]
    fn duplicate_to_sensitive_all_wrapper_combinations_and_tamper_checks() {
        let parent = make_sym_parent();
        let sym_def = parent.key.symmetric_params().unwrap();
        let sens = TpmtSensitive {
            auth_value: Tpm2bAuth::new(b"duppw").unwrap(),
            seed_value: Tpm2bDigest::new(&[0x77; 32]).unwrap(),
            sensitive: TpmuSensitiveComposite::KeyedHash(
                Tpm2bSensitiveData::new(b"duplicated-secret").unwrap(),
            ),
        };
        let obj_name = [0x00, 0x0B, 0xCA, 0xFE, 0xBA, 0xBE];
        let inner_key = [0x33u8; 16];
        let outer_seed = [0x55u8; 32];
        let parent_prot = ParentProtection {
            name_alg: parent.name_alg,
            sym: sym_def,
            seed: &outer_seed,
        };

        for (use_inner, use_outer) in [(false, false), (true, false), (false, true), (true, true)] {
            let inner = use_inner.then_some((sym_def, inner_key.as_slice()));
            let outer = use_outer.then_some(parent_prot);
            let (blob, len) =
                build_duplicate_blob(&sens, TpmiAlgHash::Sha256, &obj_name, inner, outer);

            let mut plain = Zeroizing::new([0u8; TpmtSensitive::MAX_SIZE]);
            let plen = duplicate_to_sensitive_bytes::<ToyCrypto>(
                &blob[..len],
                TpmiAlgHash::Sha256,
                &obj_name,
                outer,
                inner,
                &mut plain,
            )
            .unwrap();
            let mut slice = &plain[..plen];
            let decoded = TpmtSensitive::unmarshal(&mut slice).unwrap();
            assert!(slice.is_empty());
            assert_eq!(decoded, sens);

            // Tampering any ciphertext/integrity byte fails with `INTEGRITY` whenever wrapped.
            if use_inner || use_outer {
                let mut bad = blob;
                bad[len - 1] ^= 0x80;
                assert_eq!(
                    duplicate_to_sensitive_bytes::<ToyCrypto>(
                        &bad[..len],
                        TpmiAlgHash::Sha256,
                        &obj_name,
                        outer,
                        inner,
                        &mut plain,
                    ),
                    Err(TpmRc::INTEGRITY.to_rc())
                );
            }
        }

        // Plaintext truncation -> `INSUFFICIENT`; trailing byte -> `SIZE`.
        let mut plain = Zeroizing::new([0u8; TpmtSensitive::MAX_SIZE]);
        assert_eq!(
            duplicate_to_sensitive_bytes::<ToyCrypto>(
                &[0x00],
                TpmiAlgHash::Sha256,
                &obj_name,
                None,
                None,
                &mut plain,
            ),
            Err(TpmRc::INSUFFICIENT.to_rc())
        );
        let (mut blob, len) =
            build_duplicate_blob(&sens, TpmiAlgHash::Sha256, &obj_name, None, None);
        blob[len] = 0xAA;
        assert_eq!(
            duplicate_to_sensitive_bytes::<ToyCrypto>(
                &blob[..len + 1],
                TpmiAlgHash::Sha256,
                &obj_name,
                None,
                None,
                &mut plain,
            ),
            Err(TpmRc::SIZE.to_rc())
        );
    }
}
