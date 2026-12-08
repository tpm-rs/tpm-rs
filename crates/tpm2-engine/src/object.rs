//! Loaded TPM object representations for command handlers.
//!
//! Provides fixed-capacity, allocation-free storage for loaded objects until
//! the full object/context management subsystem lands.

use tpm2::crypto::{
    Crypto, EccPrivateKey, EccPublicKey, MldsaPrivateKey, MldsaPublicKey, MlkemPrivateKey,
    MlkemPublicKey, RsaPrivateKey, RsaPublicKey,
};
use tpm2::errors::TpmRc;
use tpm2::{
    Handle, Name, TpmaObject, TpmiAlgHash, TpmiMldsaParms, TpmsEccParms, TpmsHashMldsaParms,
    TpmsMlkemParms, TpmsRsaParms, TpmtKeyedHashScheme, TpmtSymDefObject, Unmarshal,
};

/// Maximum number of simultaneously loaded objects stored in [`ObjectStore`].
pub const MAX_LOADED_OBJECTS: usize = 4;

/// Maximum byte length of a keyed-hash secret key (matches `TPM2_MAX_SYM_DATA`).
pub const MAX_KEYED_HASH_SECRET: usize = 128;

/// Fixed-capacity buffer holding a marshaled `TPM2B_NAME` payload (excluding
/// the 2-byte length prefix).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NameBuf {
    bytes: [u8; Name::MAX_BYTES],
    len: usize,
}

impl Default for NameBuf {
    fn default() -> Self {
        Self {
            bytes: [0u8; Name::MAX_BYTES],
            len: 0,
        }
    }
}

impl NameBuf {
    /// Creates a [`NameBuf`] from raw name bytes (without the 2-byte size prefix).
    ///
    /// Returns `None` if `src.len() > Name::MAX_BYTES`.
    pub fn from_bytes(src: &[u8]) -> Option<Self> {
        if src.len() > Name::MAX_BYTES {
            return None;
        }
        let mut bytes = [0u8; Name::MAX_BYTES];
        bytes[..src.len()].copy_from_slice(src);
        Some(Self {
            bytes,
            len: src.len(),
        })
    }

    /// Creates a [`NameBuf`] from a [`Name`].
    pub fn from_name(name: Name<'_>) -> Self {
        let mut bytes = [0u8; Name::MAX_BYTES];
        let slice = name.to_bytes(&mut bytes);
        let len = slice.len();
        Self { bytes, len }
    }

    /// Returns the raw name bytes (without the 2-byte size prefix).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Views these bytes as a [`Name`].
    ///
    /// Returns [`Name::Empty`] if empty or if the stored bytes cannot be parsed
    /// as a valid [`Name`].
    pub fn as_name(&self) -> Name<'_> {
        if self.len == 0 {
            return Name::Empty;
        }
        if self.len == 4 {
            let mut s = &self.bytes[..4];
            if let Ok(h) = Handle::unmarshal(&mut s) {
                return Name::Handle(h);
            }
        }
        let mut s = &self.bytes[..self.len];
        if let Ok(ha) = tpm2::TpmtHa::unmarshal(&mut s)
            && s.is_empty()
        {
            return Name::Digest(ha);
        }
        Name::Empty
    }
}

/// Key parameters and validated backend key handles for a [`LoadedObject`].
pub enum ObjectKey<C: Crypto> {
    /// Keyed-hash object (HMAC signing or sealing).
    KeyedHash {
        scheme: Option<TpmtKeyedHashScheme>,
        secret: [u8; MAX_KEYED_HASH_SECRET],
        secret_len: usize,
    },
    /// Symmetric cipher object (cannot sign or protect credentials).
    Sym,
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
        parms: TpmiMldsaParms,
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

    /// Returns the symmetric protection parameters of an asymmetric storage/protector key.
    pub const fn symmetric(&self) -> Option<TpmtSymDefObject> {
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
    /// Hash algorithm used to compute this object's Name (`None` for `TPM_ALG_NULL`).
    pub name_alg: Option<TpmiAlgHash>,
    /// Object Name.
    pub name: NameBuf,
    /// Object Qualified Name.
    pub qualified_name: NameBuf,
    /// Whether this object is an active hash/HMAC/sign sequence object.
    pub is_sequence: bool,
    /// Key parameters and validated backend key handles.
    pub key: ObjectKey<C>,
}

/// Fixed-capacity table of loaded objects in volatile TPM state.
pub struct ObjectStore<C: Crypto> {
    slots: [Option<LoadedObject<C>>; MAX_LOADED_OBJECTS],
}

impl<C: Crypto> Default for ObjectStore<C> {
    fn default() -> Self {
        Self {
            slots: [const { None }; MAX_LOADED_OBJECTS],
        }
    }
}

impl<C: Crypto> ObjectStore<C> {
    /// Clears all loaded objects.
    pub fn clear(&mut self) {
        self.slots = [const { None }; MAX_LOADED_OBJECTS];
    }

    /// Inserts or replaces the object with `obj.handle`.
    ///
    /// Returns [`TpmRc::OBJECT_MEMORY`] if the table is full and no slot
    /// matches `obj.handle`.
    pub fn insert(&mut self, obj: LoadedObject<C>) -> Result<(), TpmRc> {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.as_ref().is_some_and(|o| o.handle == obj.handle))
        {
            *slot = Some(obj);
            return Ok(());
        }
        if let Some(slot) = self.slots.iter_mut().find(|s| s.is_none()) {
            *slot = Some(obj);
            return Ok(());
        }
        Err(TpmRc::OBJECT_MEMORY)
    }

    /// Looks up a loaded object by `handle`.
    pub fn get(&self, handle: Handle) -> Option<&LoadedObject<C>> {
        self.slots.iter().flatten().find(|o| o.handle == handle)
    }
}
