//! Loaded TPM object representations for command handlers.
//!
//! Provides platform-sized, allocation-free storage for loaded transient and
//! per-command persistent objects, along with zeroized secret buffers and
//! wire-format export helpers.

use tpm2::crypto::{
    Crypto, EccCoordBuffer, EccPrivateKey, EccPublicKey, MAX_ECC_COORD_BYTES, MldsaPrivateKey,
    MldsaPubKeyBuffer, MldsaPublicKey, MldsaSeedBuffer, MlkemPrivateKey, MlkemPubKeyBuffer,
    MlkemPublicKey, MlkemSeedBuffer, RsaModulusBuffer, RsaPrimeBuffer, RsaPrivateKey, RsaPublicKey,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::limits::{SensitiveData, Tag};
use tpm2::{
    AlgSym, Handle, NameBuf, PublicParmsAndId, Tpm2bAuth, Tpm2bDigest, Tpm2bSensitiveData,
    Tpm2bSymKey, TpmHt, TpmaObject, TpmiAlgHash, TpmiMldsaParms, TpmiMlkemParms, TpmiRsaKeyBits,
    TpmsEccParms, TpmsHashMldsaParms, TpmsMldsaParms, TpmsMlkemParms, TpmsRsaParms,
    TpmtKeyedHashScheme, TpmtPublic, TpmtSensitive, TpmtSymDefObject, TpmuSensitiveComposite,
};
use zeroize::{Zeroize, Zeroizing};

use crate::Engine;
use crate::platform::{Platform, SlotStorage};

/// First transient object handle (`TRANSIENT_FIRST`, `0x8000_0000`).
pub(crate) const TRANSIENT_FIRST: u32 = 0x8000_0000;

/// Kind of active sequence object (Part 3, Section 17 and v185
/// signing/verification sequences).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SequenceType {
    /// Plain hash sequence (`TPM2_HashSequenceStart`).
    Hash,
    /// HMAC/MAC sequence (`TPM2_HMAC_Start` / `TPM2_MAC_Start`).
    Hmac,
    /// PCR event sequence (`TPM2_HashSequenceStart` with `TPM_ALG_NULL`).
    Event,
    /// Signing sequence (`TPM2_SignSequenceStart`, v185).
    Sign,
    /// Verification sequence (`TPM2_VerifySequenceStart`, v185).
    Verify,
}

/// Bounded non-secret digest buffer (`TPM2B_DIGEST`) stored on a
/// [`LoadedObject`] (e.g., `authPolicy` or symmetric/keyed-hash `unique`).
#[derive(Clone, PartialEq, Eq)]
pub struct DigestBuf {
    bytes: [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    len: usize,
}

impl core::fmt::Debug for DigestBuf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("DigestBuf").field(&self.as_slice()).finish()
    }
}

impl Default for DigestBuf {
    fn default() -> Self {
        Self {
            bytes: [0u8; TpmiAlgHash::MAX_DIGEST_BYTES],
            len: 0,
        }
    }
}

impl DigestBuf {
    /// Copies `src` into a bounded [`DigestBuf`], returning `None` if `src.len()`
    /// exceeds [`TpmiAlgHash::MAX_DIGEST_BYTES`].
    pub fn from_slice(src: &[u8]) -> Option<Self> {
        if src.len() > TpmiAlgHash::MAX_DIGEST_BYTES {
            return None;
        }
        let mut bytes = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        bytes[..src.len()].copy_from_slice(src);
        Some(Self {
            bytes,
            len: src.len(),
        })
    }

    /// Returns the stored digest bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Returns `true` if the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Bounded authorization-value buffer (`TPM2B_AUTH`) for a [`LoadedObject`],
/// zeroized on drop and clear.
#[derive(Clone)]
pub struct AuthBuf {
    bytes: [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    len: usize,
}

impl core::fmt::Debug for AuthBuf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AuthBuf([REDACTED])")
    }
}

impl Default for AuthBuf {
    fn default() -> Self {
        Self {
            bytes: [0u8; TpmiAlgHash::MAX_DIGEST_BYTES],
            len: 0,
        }
    }
}

impl AuthBuf {
    /// Copies `src` into a bounded [`AuthBuf`], returning `None` if `src.len()`
    /// exceeds [`TpmiAlgHash::MAX_DIGEST_BYTES`].
    pub fn from_slice(src: &[u8]) -> Option<Self> {
        if src.len() > TpmiAlgHash::MAX_DIGEST_BYTES {
            return None;
        }
        let mut bytes = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        bytes[..src.len()].copy_from_slice(src);
        Some(Self {
            bytes,
            len: src.len(),
        })
    }

    /// Returns the stored authorization bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Returns `true` if the authorization value is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Clears and zeroizes the stored authorization value.
    pub fn clear(&mut self) {
        self.bytes.zeroize();
        self.len = 0;
    }
}

impl Drop for AuthBuf {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Bounded sensitive seed buffer (`TPMT_SENSITIVE::seedValue`) for a
/// [`LoadedObject`], zeroized on drop and clear.
#[derive(Clone)]
pub struct SeedBuf {
    bytes: [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    len: usize,
}

impl core::fmt::Debug for SeedBuf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SeedBuf([REDACTED])")
    }
}

impl Default for SeedBuf {
    fn default() -> Self {
        Self {
            bytes: [0u8; TpmiAlgHash::MAX_DIGEST_BYTES],
            len: 0,
        }
    }
}

impl SeedBuf {
    /// Copies `src` into a bounded [`SeedBuf`], returning `None` if `src.len()`
    /// exceeds [`TpmiAlgHash::MAX_DIGEST_BYTES`].
    pub fn from_slice(src: &[u8]) -> Option<Self> {
        if src.len() > TpmiAlgHash::MAX_DIGEST_BYTES {
            return None;
        }
        let mut bytes = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        bytes[..src.len()].copy_from_slice(src);
        Some(Self {
            bytes,
            len: src.len(),
        })
    }

    /// Returns the stored seed bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Returns `true` if the seed is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Clears and zeroizes the stored seed value.
    pub fn clear(&mut self) {
        self.bytes.zeroize();
        self.len = 0;
    }
}

impl Drop for SeedBuf {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Bounded secret buffer for a [`ObjectKey::KeyedHash`] object.
pub struct KeyedHashSecret {
    bytes: [u8; SensitiveData::CAP],
    len: usize,
}

impl core::fmt::Debug for KeyedHashSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyedHashSecret([REDACTED])")
    }
}

impl KeyedHashSecret {
    /// Copies `secret` into a bounded [`KeyedHashSecret`], returning `None` if
    /// `secret.len() > SensitiveData::CAP`.
    pub fn new(secret: &[u8]) -> Option<Self> {
        if secret.len() > SensitiveData::CAP {
            return None;
        }
        let mut bytes = [0u8; SensitiveData::CAP];
        bytes[..secret.len()].copy_from_slice(secret);
        Some(Self {
            bytes,
            len: secret.len(),
        })
    }

    /// Returns the active secret bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Drop for KeyedHashSecret {
    fn drop(&mut self) {
        self.bytes.zeroize();
        self.len = 0;
    }
}

/// Bounded secret key buffer for a [`ObjectKey::Sym`] object, zeroized on drop.
pub struct SymKeySecret {
    bytes: [u8; AlgSym::MAX_KEY_BYTES],
    len: usize,
}

impl core::fmt::Debug for SymKeySecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SymKeySecret([REDACTED])")
    }
}

impl SymKeySecret {
    /// Copies `key` into a bounded [`SymKeySecret`], returning `None` if
    /// `key.len() > AlgSym::MAX_KEY_BYTES`.
    pub fn new(key: &[u8]) -> Option<Self> {
        if key.len() > AlgSym::MAX_KEY_BYTES {
            return None;
        }
        let mut bytes = [0u8; AlgSym::MAX_KEY_BYTES];
        bytes[..key.len()].copy_from_slice(key);
        Some(Self {
            bytes,
            len: key.len(),
        })
    }

    /// Returns the active key bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Drop for SymKeySecret {
    fn drop(&mut self) {
        self.bytes.zeroize();
        self.len = 0;
    }
}

/// Key parameters and backend key handles for a [`LoadedObject`].
pub enum ObjectKey<C: Crypto> {
    /// Keyed-hash object (HMAC signing or sealing), or public-only when `secret` is `None`.
    KeyedHash {
        scheme: Option<TpmtKeyedHashScheme>,
        unique: DigestBuf,
        secret: Option<KeyedHashSecret>,
    },
    /// Symmetric cipher object (or public-only when `key` is `None`).
    Sym {
        parms: TpmtSymDefObject,
        unique: DigestBuf,
        key: Option<SymKeySecret>,
    },
    /// RSA key pair (or public-only key).
    Rsa {
        parms: TpmsRsaParms,
        public: RsaPublicKey<C>,
        private: Option<RsaPrivateKey<C>>,
    },
    /// ECC key pair (or public-only key).
    Ecc {
        parms: TpmsEccParms,
        public: EccPublicKey<C>,
        private: Option<EccPrivateKey<C>>,
    },
    /// Pure ML-DSA key pair (or public-only key).
    Mldsa {
        parms: TpmsMldsaParms,
        public: MldsaPublicKey<C>,
        private: Option<MldsaPrivateKey<C>>,
    },
    /// Pre-hash ML-DSA (HashML-DSA) key pair (or public-only key).
    HashMldsa {
        parms: TpmsHashMldsaParms,
        public: MldsaPublicKey<C>,
        private: Option<MldsaPrivateKey<C>>,
    },
    /// ML-KEM key pair (or public-only key).
    Mlkem {
        parms: TpmsMlkemParms,
        public: MlkemPublicKey<C>,
        private: Option<MlkemPrivateKey<C>>,
    },
}

impl<C: Crypto> ObjectKey<C> {
    /// Returns whether this key is an asymmetric key type.
    pub const fn is_asymmetric(&self) -> bool {
        matches!(
            self,
            Self::Rsa { .. }
                | Self::Ecc { .. }
                | Self::Mldsa { .. }
                | Self::HashMldsa { .. }
                | Self::Mlkem { .. }
        )
    }

    /// Returns whether this object has private/sensitive material loaded.
    pub const fn has_private(&self) -> bool {
        match self {
            Self::KeyedHash { secret, .. } => secret.is_some(),
            Self::Sym { key, .. } => key.is_some(),
            Self::Rsa { private, .. } => private.is_some(),
            Self::Ecc { private, .. } => private.is_some(),
            Self::Mldsa { private, .. } => private.is_some(),
            Self::HashMldsa { private, .. } => private.is_some(),
            Self::Mlkem { private, .. } => private.is_some(),
        }
    }

    /// Returns the symmetric protection parameters of an asymmetric or
    /// symmetric storage/protector key (`CryptoCommon_SelectSymDefObject`).
    pub const fn symmetric_params(&self) -> Option<TpmtSymDefObject> {
        match self {
            Self::Rsa { parms, .. } => parms.symmetric,
            Self::Ecc { parms, .. } => parms.symmetric,
            Self::Mlkem { parms, .. } => parms.symmetric,
            Self::Sym { parms, .. } => Some(*parms),
            _ => None,
        }
    }
}

/// Scratch buffer used to reconstruct a [`TpmtPublic`] from a [`LoadedObject`].
///
/// The enum intentionally holds inline stack buffers rather than heap-allocated
/// boxes because `tpm2-engine` is `#![no_std]` without an allocator.
#[derive(Default)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum PublicKeyExportBuf {
    #[default]
    Empty,
    Rsa(RsaModulusBuffer),
    Ecc {
        x: EccCoordBuffer,
        y: EccCoordBuffer,
    },
    Mldsa(MldsaPubKeyBuffer),
    Mlkem(MlkemPubKeyBuffer),
}

/// Zeroized scratch buffer used to reconstruct a [`TpmtSensitive`] from a
/// [`LoadedObject`].
#[derive(Default)]
pub(crate) enum SensitiveKeyExportBuf {
    #[default]
    Empty,
    Rsa(Zeroizing<RsaPrimeBuffer>),
    Ecc(Zeroizing<EccCoordBuffer>),
    Mldsa(Zeroizing<MldsaSeedBuffer>),
    Mlkem(Zeroizing<MlkemSeedBuffer>),
}

/// A loaded transient or persistent TPM object.
pub struct LoadedObject<C: Crypto> {
    /// Handle assigned to this object.
    pub handle: Handle,
    /// Hierarchy to which this object belongs (`RH_OWNER`, `RH_ENDORSEMENT`,
    /// `RH_PLATFORM`, `RH_NULL`, or a limited hierarchy).
    pub hierarchy: Handle,
    /// Object attributes (`TPMA_OBJECT`).
    pub object_attributes: TpmaObject,
    /// Hash algorithm used to compute this object's Name (non-null per #364).
    pub name_alg: TpmiAlgHash,
    /// Object Name.
    pub name: NameBuf,
    /// Object Qualified Name.
    pub qualified_name: NameBuf,
    /// Object authorization value (`authValue`), zeroized on drop.
    pub auth_value: AuthBuf,
    /// Object authorization policy digest (`authPolicy`, empty when unset).
    pub auth_policy: DigestBuf,
    /// Sensitive seed value (`TPMT_SENSITIVE::seedValue`), zeroized on drop.
    pub seed_value: SeedBuf,
    /// Effective `stClear` flag (set if `ST_CLEAR` is set on this object or
    /// any ancestor).
    pub st_clear: bool,
    /// Set for external objects loaded via `TPM2_LoadExternal`.
    pub is_external: bool,
    /// Set for temporary per-command copies of persistent (`0x81xx_xxxx`)
    /// objects loaded from NV; prevents `0x80xx_xxxx` handle aliasing and
    /// triggers automatic cleanup at command exit.
    pub is_evict_copy: bool,
    /// Active sequence kind if this object is a sequence object, or `None` for
    /// a regular loaded object.
    pub sequence: Option<SequenceType>,
    /// Key parameters and backend key handles.
    pub key: ObjectKey<C>,
}

impl<C: Crypto> LoadedObject<C> {
    /// Returns whether authorization material (`authValue` / `authPolicy`) is
    /// available for this object (Part 3 §5.6, `SessionProcess.c:318-334`).
    ///
    /// Sequence objects always have `authValue` available even when they carry
    /// no private key (e.g., `SequenceType::Verify`).
    pub const fn has_auth_available(&self) -> bool {
        self.sequence.is_some() || self.key.has_private()
    }

    /// Returns whether this object may act as a Storage Parent (`ObjectIsParent`)
    /// for `TPM2_Create`, `TPM2_Load`, and `TPM2_Import`.
    ///
    /// Per `#364`, derivation parents (`KeyedHash`) and dual-use/X509 keys are
    /// excluded, and external objects (`LoadExternal`) are never parents.
    pub const fn is_storage_parent(&self) -> bool {
        !self.is_external
            && self.sequence.is_none()
            && self.key.has_private()
            && self.object_attributes.contains(TpmaObject::RESTRICTED)
            && self.object_attributes.contains(TpmaObject::DECRYPT)
            && !self.object_attributes.contains(TpmaObject::SIGN_ENCRYPT)
            && !self.object_attributes.contains(TpmaObject::X509_SIGN)
            && matches!(
                self.key,
                ObjectKey::Rsa { .. }
                    | ObjectKey::Ecc { .. }
                    | ObjectKey::Mlkem { .. }
                    | ObjectKey::Sym { .. }
            )
    }

    /// Reconstructs the canonical [`TpmtPublic`] for this object using `buf`
    /// as scratch storage for asymmetric public key bytes.
    pub(crate) fn export_public<'a>(
        &'a self,
        buf: &'a mut PublicKeyExportBuf,
    ) -> Result<TpmtPublic<'a>, TpmRc> {
        let auth_policy = Tpm2bDigest::new(self.auth_policy.as_slice()).ok_or(TpmRc::FAILURE)?;
        let parms_and_id = match &self.key {
            ObjectKey::KeyedHash { scheme, unique, .. } => {
                let id = Tpm2bDigest::new(unique.as_slice()).ok_or(TpmRc::FAILURE)?;
                PublicParmsAndId::KeyedHash(*scheme, id)
            }
            ObjectKey::Sym { parms, unique, .. } => {
                let id = Tpm2bDigest::new(unique.as_slice()).ok_or(TpmRc::FAILURE)?;
                PublicParmsAndId::Sym(*parms, id)
            }
            ObjectKey::Rsa { parms, public, .. } => {
                *buf = PublicKeyExportBuf::Rsa([0u8; TpmiRsaKeyBits::MAX_PUB_KEY_BYTES]);
                let PublicKeyExportBuf::Rsa(mod_buf) = buf else {
                    unreachable!();
                };
                let modulus = public.modulus(mod_buf).map_err(|_| TpmRc::FAILURE)?;
                PublicParmsAndId::Rsa(*parms, modulus)
            }
            ObjectKey::Ecc { parms, public, .. } => {
                *buf = PublicKeyExportBuf::Ecc {
                    x: [0u8; MAX_ECC_COORD_BYTES],
                    y: [0u8; MAX_ECC_COORD_BYTES],
                };
                let PublicKeyExportBuf::Ecc { x, y } = buf else {
                    unreachable!();
                };
                let point = public.point(x, y).map_err(|_| TpmRc::FAILURE)?;
                PublicParmsAndId::Ecc(*parms, point)
            }
            ObjectKey::Mldsa { parms, public, .. } => {
                *buf = PublicKeyExportBuf::Mldsa([0u8; TpmiMldsaParms::MAX_PUB_KEY_BYTES]);
                let PublicKeyExportBuf::Mldsa(pk_buf) = buf else {
                    unreachable!();
                };
                let pk = public.public(pk_buf).map_err(|_| TpmRc::FAILURE)?;
                PublicParmsAndId::Mldsa(*parms, pk)
            }
            ObjectKey::HashMldsa { parms, public, .. } => {
                *buf = PublicKeyExportBuf::Mldsa([0u8; TpmiMldsaParms::MAX_PUB_KEY_BYTES]);
                let PublicKeyExportBuf::Mldsa(pk_buf) = buf else {
                    unreachable!();
                };
                let pk = public.public(pk_buf).map_err(|_| TpmRc::FAILURE)?;
                PublicParmsAndId::HashMldsa(*parms, pk)
            }
            ObjectKey::Mlkem { parms, public, .. } => {
                *buf = PublicKeyExportBuf::Mlkem([0u8; TpmiMlkemParms::MAX_PUB_KEY_BYTES]);
                let PublicKeyExportBuf::Mlkem(pk_buf) = buf else {
                    unreachable!();
                };
                let pk = public.public(pk_buf).map_err(|_| TpmRc::FAILURE)?;
                PublicParmsAndId::Mlkem(*parms, pk)
            }
        };
        Ok(TpmtPublic {
            name_alg: Some(self.name_alg),
            object_attributes: self.object_attributes,
            auth_policy,
            parms_and_id,
        })
    }

    /// Reconstructs the canonical [`TpmtSensitive`] for this object using
    /// zeroized `buf` as scratch storage, or returns `Ok(None)` if this object
    /// is public-only.
    pub(crate) fn export_sensitive<'a>(
        &'a self,
        buf: &'a mut SensitiveKeyExportBuf,
    ) -> Result<Option<TpmtSensitive<'a>>, TpmRc> {
        if !self.key.has_private() {
            return Ok(None);
        }
        let auth_value = Tpm2bAuth::new(self.auth_value.as_slice()).ok_or(TpmRc::FAILURE)?;
        let seed_value = Tpm2bDigest::new(self.seed_value.as_slice()).ok_or(TpmRc::FAILURE)?;
        let sensitive = match &self.key {
            ObjectKey::KeyedHash {
                secret: Some(secret),
                ..
            } => TpmuSensitiveComposite::KeyedHash(
                Tpm2bSensitiveData::new(secret.as_slice()).ok_or(TpmRc::FAILURE)?,
            ),
            ObjectKey::Sym { key: Some(key), .. } => {
                TpmuSensitiveComposite::Sym(Tpm2bSymKey::new(key.as_slice()).ok_or(TpmRc::FAILURE)?)
            }
            ObjectKey::Rsa {
                private: Some(priv_key),
                ..
            } => {
                *buf = SensitiveKeyExportBuf::Rsa(Zeroizing::new(
                    [0u8; TpmiRsaKeyBits::MAX_PRIV_KEY_BYTES],
                ));
                let SensitiveKeyExportBuf::Rsa(prime_buf) = buf else {
                    unreachable!();
                };
                let p = priv_key
                    .prime_p(&mut **prime_buf)
                    .map_err(|_| TpmRc::FAILURE)?;
                TpmuSensitiveComposite::Rsa(p)
            }
            ObjectKey::Ecc {
                private: Some(priv_key),
                ..
            } => {
                *buf = SensitiveKeyExportBuf::Ecc(Zeroizing::new([0u8; MAX_ECC_COORD_BYTES]));
                let SensitiveKeyExportBuf::Ecc(scalar_buf) = buf else {
                    unreachable!();
                };
                let s = priv_key
                    .scalar(&mut **scalar_buf)
                    .map_err(|_| TpmRc::FAILURE)?;
                TpmuSensitiveComposite::Ecc(s)
            }
            ObjectKey::Mldsa {
                private: Some(priv_key),
                ..
            } => {
                *buf = SensitiveKeyExportBuf::Mldsa(Zeroizing::new([0u8; 32]));
                let SensitiveKeyExportBuf::Mldsa(seed_buf) = buf else {
                    unreachable!();
                };
                let seed = priv_key.seed(&mut **seed_buf).map_err(|_| TpmRc::FAILURE)?;
                TpmuSensitiveComposite::Mldsa(seed)
            }
            ObjectKey::HashMldsa {
                private: Some(priv_key),
                ..
            } => {
                *buf = SensitiveKeyExportBuf::Mldsa(Zeroizing::new([0u8; 32]));
                let SensitiveKeyExportBuf::Mldsa(seed_buf) = buf else {
                    unreachable!();
                };
                let seed = priv_key.seed(&mut **seed_buf).map_err(|_| TpmRc::FAILURE)?;
                TpmuSensitiveComposite::HashMldsa(seed)
            }
            ObjectKey::Mlkem {
                private: Some(priv_key),
                ..
            } => {
                *buf = SensitiveKeyExportBuf::Mlkem(Zeroizing::new([0u8; 64]));
                let SensitiveKeyExportBuf::Mlkem(seed_buf) = buf else {
                    unreachable!();
                };
                let seed = priv_key.seed(&mut **seed_buf).map_err(|_| TpmRc::FAILURE)?;
                TpmuSensitiveComposite::Mlkem(seed)
            }
            _ => return Ok(None),
        };
        Ok(Some(TpmtSensitive {
            auth_value,
            seed_value,
            sensitive,
        }))
    }
}

/// Platform-sized table of loaded objects in volatile TPM state.
pub struct ObjectStore<S> {
    slots: S,
}

impl<S: SlotStorage> Default for ObjectStore<S> {
    fn default() -> Self {
        Self { slots: S::empty() }
    }
}

impl<C: Crypto, S: SlotStorage<Item = LoadedObject<C>>> ObjectStore<S> {
    /// Returns the maximum number of loaded object slots.
    pub fn capacity(&self) -> usize {
        self.slots.as_slice().len()
    }

    /// Returns the number of currently loaded objects.
    pub fn len(&self) -> usize {
        self.slots.as_slice().iter().flatten().count()
    }

    /// Returns `true` if no objects are currently loaded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Iterates over all currently loaded objects.
    pub fn iter<'a>(&'a self) -> impl Iterator<Item = &'a LoadedObject<C>>
    where
        C: 'a,
    {
        self.slots.as_slice().iter().flatten()
    }

    /// Clears all loaded objects, dropping every slot in place so sensitive
    /// key material is zeroized.
    pub fn clear(&mut self) {
        for slot in self.slots.as_mut_slice() {
            *slot = None;
        }
    }

    /// Retains only loaded objects matching `keep`, dropping all other slots in place.
    pub fn retain(&mut self, mut keep: impl FnMut(&LoadedObject<C>) -> bool) {
        for slot in self.slots.as_mut_slice() {
            if let Some(obj) = slot
                && !keep(obj)
            {
                *slot = None;
            }
        }
    }

    /// Drops any temporary persistent-object copies loaded for the current
    /// command (`is_evict_copy == true`), zeroizing their key material.
    pub(crate) fn cleanup_evict_copies(&mut self) {
        self.retain(|obj| !obj.is_evict_copy);
    }

    /// Allocates a transient object handle (`0x8000_0000 + slot`) for a free
    /// slot, returning [`TpmRc::OBJECT_MEMORY`] if no slot is available.
    pub fn allocate_transient_handle(&self) -> Result<Handle, TpmRc> {
        let slots = self.slots.as_slice();
        if slots.iter().all(Option::is_some) {
            return Err(TpmRc::OBJECT_MEMORY);
        }
        // Prefer the lowest empty slot index whose canonical handle
        // (`0x8000_0000 + i`) is not already in use, matching `FindEmptyObjectSlot`.
        for (i, slot) in slots.iter().enumerate() {
            if slot.is_none() {
                let candidate = Handle(TRANSIENT_FIRST + i as u32);
                if !slots.iter().flatten().any(|o| o.handle == candidate) {
                    return Ok(candidate);
                }
            }
        }
        // Fallback if tests inserted arbitrary transient handles out of slot order.
        for i in 0..=slots.len() {
            let candidate = Handle(TRANSIENT_FIRST + i as u32);
            if !slots.iter().flatten().any(|o| o.handle == candidate) {
                return Ok(candidate);
            }
        }
        Err(TpmRc::OBJECT_MEMORY)
    }

    /// Inserts or replaces the object with `obj.handle`.
    ///
    /// Returns [`TpmRc::OBJECT_MEMORY`] if the table is full and no slot
    /// matches `obj.handle`.
    pub fn insert(&mut self, obj: LoadedObject<C>) -> Result<(), TpmRc> {
        let mut empty = None;
        for slot in self.slots.as_mut_slice() {
            match slot {
                Some(existing) if existing.handle == obj.handle => {
                    *slot = Some(obj);
                    return Ok(());
                }
                None if empty.is_none() => empty = Some(slot),
                _ => {}
            }
        }
        *empty.ok_or(TpmRc::OBJECT_MEMORY)? = Some(obj);
        Ok(())
    }

    /// Removes and returns the transient object with `handle`, ignoring
    /// temporary persistent-object copies (`is_evict_copy == true`).
    pub fn remove_transient(&mut self, handle: Handle) -> Option<LoadedObject<C>> {
        if handle.handle_type() != Some(TpmHt::Transient) {
            return None;
        }
        for slot in self.slots.as_mut_slice() {
            if let Some(existing) = slot
                && existing.handle == handle
                && !existing.is_evict_copy
            {
                return slot.take();
            }
        }
        None
    }

    /// Returns `true` if at least one slot in the store is empty.
    pub(crate) fn has_free_slot(&self) -> bool {
        self.slots.as_slice().iter().any(Option::is_none)
    }

    /// Looks up a loaded object by `handle`.
    pub fn get(&self, handle: Handle) -> Option<&LoadedObject<C>> {
        self.slots
            .as_slice()
            .iter()
            .flatten()
            .find(|o| o.handle == handle)
    }
}

pub(crate) const fn reference_handle_rc(pos: Position) -> TpmRc {
    match pos.handle_num() {
        Some(1) => TpmRc::REFERENCE_H0,
        Some(2) => TpmRc::REFERENCE_H1,
        Some(3) => TpmRc::REFERENCE_H2,
        Some(4) => TpmRc::REFERENCE_H3,
        Some(5) => TpmRc::REFERENCE_H4,
        Some(6) => TpmRc::REFERENCE_H5,
        Some(7) => TpmRc::REFERENCE_H6,
        _ => TpmRc::HANDLE.with(pos),
    }
}

/// Validates that `handle` is a `TPMI_DH_OBJECT` (transient or persistent)
/// and returns the response code to emit if it is not loaded.
fn missing_object_rc(handle: Handle, pos: Position) -> Result<TpmRc, TpmRc> {
    match handle.handle_type() {
        Some(TpmHt::Transient) => Ok(reference_handle_rc(pos)),
        Some(TpmHt::Persistent) => Ok(TpmRc::HANDLE.with(pos)),
        _ => Err(TpmRc::VALUE.with(pos)),
    }
}

impl<P: Platform> Engine<'_, P> {
    /// Looks up a loaded object in `state.objects` after verifying handle syntax
    /// (`TPMI_DH_OBJECT`) and hierarchy enablement (`shEnable` for storage
    /// hierarchy persistent and transient objects, Part 3 §5.4 items 2.1–2.2).
    ///
    /// Matches TPM 2.0 Part 3 §5.4 response codes:
    /// - Non-object handle type -> `TPM_RC_VALUE + pos`.
    /// - Unloaded transient object (or disabled transient hierarchy) -> `TPM_RC_REFERENCE_H0..H6`.
    /// - Unloaded persistent object (or disabled persistent hierarchy) -> `TPM_RC_HANDLE + pos`.
    pub(crate) fn resolve_object(
        &self,
        handle: Handle,
        pos: Position,
    ) -> Result<&LoadedObject<P::Crypto>, TpmRc> {
        resolve_object_with(&self.state.objects, handle, pos, |h| {
            self.state.is_hierarchy_enabled(h)
        })
    }
}

/// Resolves `handle` (`TPMI_DH_OBJECT`) from `objects` using `is_enabled` to
/// verify hierarchy enablement (Part 3 §5.4 items 2.1–2.2), allowing callers
/// to split-borrow `state.objects` alongside other `State` fields.
pub(crate) fn resolve_object_with<C, S>(
    objects: &ObjectStore<S>,
    handle: Handle,
    pos: Position,
    is_enabled: impl Fn(Handle) -> bool,
) -> Result<&LoadedObject<C>, TpmRc>
where
    C: Crypto,
    S: SlotStorage<Item = LoadedObject<C>>,
{
    let missing_rc = missing_object_rc(handle, pos)?;
    if handle.handle_type() == Some(TpmHt::Persistent) {
        let slot_hierarchy = if handle.0 >= 0x8180_0000 {
            Handle::RH_PLATFORM
        } else {
            Handle::RH_OWNER
        };
        if !is_enabled(slot_hierarchy) {
            return Err(missing_rc);
        }
    }
    let obj = objects.get(handle).ok_or(missing_rc)?;
    // Anti-aliasing: a slot temporarily holding a persistent (`0x81xx_xxxx`)
    // copy must never resolve as a transient (`0x80xx_xxxx`) object.
    if handle.handle_type() == Some(TpmHt::Transient) && obj.is_evict_copy {
        return Err(missing_rc);
    }
    if !is_enabled(obj.hierarchy) {
        return Err(missing_rc);
    }
    Ok(obj)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_object_rc_matches_spec() {
        let transient = Handle(0x8000_0001);
        let persistent = Handle(0x8100_0001);
        let expected_refs = [
            TpmRc::REFERENCE_H0,
            TpmRc::REFERENCE_H1,
            TpmRc::REFERENCE_H2,
            TpmRc::REFERENCE_H3,
            TpmRc::REFERENCE_H4,
            TpmRc::REFERENCE_H5,
            TpmRc::REFERENCE_H6,
        ];

        for (idx, expected) in expected_refs.iter().enumerate() {
            let pos = Position::handle((idx + 1) as u8);
            assert_eq!(missing_object_rc(transient, pos), Ok(*expected));
            assert_eq!(
                missing_object_rc(persistent, pos),
                Ok(TpmRc::HANDLE.with(pos))
            );
        }

        for non_object in [
            Handle::RH_NULL,
            Handle::RH_OWNER,
            Handle(0x0000_0000),
            Handle(0x0100_0001),
            Handle(0x0200_0001),
            Handle(0x0300_0001),
        ] {
            let pos = Position::handle(2);
            assert_eq!(
                missing_object_rc(non_object, pos),
                Err(TpmRc::VALUE.with(pos))
            );
        }
    }

    #[test]
    fn secret_bufs_debug_redact_secret_bytes() {
        use core::fmt::Write;

        struct StackBuf {
            buf: [u8; 64],
            len: usize,
        }
        impl Write for StackBuf {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let bytes = s.as_bytes();
                if self.len + bytes.len() > self.buf.len() {
                    return Err(core::fmt::Error);
                }
                self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
                self.len += bytes.len();
                Ok(())
            }
        }

        let auth = AuthBuf::from_slice(b"super-secret-pw").unwrap();
        let mut out = StackBuf {
            buf: [0u8; 64],
            len: 0,
        };
        write!(&mut out, "{auth:?}").unwrap();
        let rendered = core::str::from_utf8(&out.buf[..out.len]).unwrap();
        assert_eq!(rendered, "AuthBuf([REDACTED])");
        assert!(!rendered.contains("super-secret-pw"));

        let seed = SeedBuf::from_slice(b"super-secret-seed").unwrap();
        out.len = 0;
        write!(&mut out, "{seed:?}").unwrap();
        let rendered = core::str::from_utf8(&out.buf[..out.len]).unwrap();
        assert_eq!(rendered, "SeedBuf([REDACTED])");

        let kh = KeyedHashSecret::new(b"hmac-key").unwrap();
        out.len = 0;
        write!(&mut out, "{kh:?}").unwrap();
        let rendered = core::str::from_utf8(&out.buf[..out.len]).unwrap();
        assert_eq!(rendered, "KeyedHashSecret([REDACTED])");

        let sym = SymKeySecret::new(&[0xAB; 16]).unwrap();
        out.len = 0;
        write!(&mut out, "{sym:?}").unwrap();
        let rendered = core::str::from_utf8(&out.buf[..out.len]).unwrap();
        assert_eq!(rendered, "SymKeySecret([REDACTED])");
    }
}
