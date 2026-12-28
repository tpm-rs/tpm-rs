//! Loaded TPM object representations for command handlers.
//!
//! Provides platform-sized, allocation-free storage for loaded objects until
//! the full object/context management subsystem lands.

use tpm2::crypto::{
    Crypto, EccPrivateKey, EccPublicKey, MldsaPrivateKey, MldsaPublicKey, MlkemPrivateKey,
    MlkemPublicKey, RsaPrivateKey, RsaPublicKey,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::limits::{SensitiveData, Tag};
use tpm2::{
    Handle, NameBuf, TpmHt, TpmaObject, TpmiAlgHash, TpmsEccParms, TpmsHashMldsaParms,
    TpmsMldsaParms, TpmsMlkemParms, TpmsRsaParms, TpmtKeyedHashScheme, TpmtSymDefObject,
};
use zeroize::Zeroize;

use crate::Engine;
use crate::platform::{Platform, SlotStorage};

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

/// Bounded secret buffer for a [`ObjectKey::KeyedHash`] object.
pub struct KeyedHashSecret {
    bytes: [u8; SensitiveData::CAP],
    len: usize,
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

/// Key parameters and backend key handles for a [`LoadedObject`].
pub enum ObjectKey<C: Crypto> {
    /// Keyed-hash object (HMAC signing or sealing), or public-only when `secret` is `None`.
    KeyedHash {
        scheme: Option<TpmtKeyedHashScheme>,
        secret: Option<KeyedHashSecret>,
    },
    /// Symmetric cipher object (cannot sign or protect credentials).
    Sym { has_private: bool },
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
            Self::Sym { has_private } => *has_private,
            Self::Rsa { private, .. } => private.is_some(),
            Self::Ecc { private, .. } => private.is_some(),
            Self::Mldsa { private, .. } => private.is_some(),
            Self::HashMldsa { private, .. } => private.is_some(),
            Self::Mlkem { private, .. } => private.is_some(),
        }
    }

    /// Returns the symmetric protection parameters of an asymmetric
    /// storage/protector key.
    pub const fn symmetric_params(&self) -> Option<TpmtSymDefObject> {
        match self {
            Self::Rsa { parms, .. } => parms.symmetric,
            Self::Ecc { parms, .. } => parms.symmetric,
            Self::Mlkem { parms, .. } => parms.symmetric,
            _ => None,
        }
    }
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
    fn auth_buf_debug_redacts_secret_bytes() {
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
    }
}
