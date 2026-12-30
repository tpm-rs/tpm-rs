//! TPM entity Names (`TPM2B_NAME`).
use crate::{Handle, Marshal, TpmHt, TpmtHa, TpmtHaBuf, Unmarshal, errors::UnmarshalError};

/// The Name of a TPM entity, defined in TPM 2.0 Part 1, Section 13 and
/// Part 2: Structures, Section 10.4.3 (Table 99, `TPM2B_NAME`).
///
/// [`Marshal`] / [`Unmarshal`] use the `TPM2B_NAME` wire format (a `u16` size
/// followed by the Name). Use [`Name::to_bytes`] for the Name without the size,
/// which is what `cpHash` and policy digests hash.
///
/// Use [`NameBuf`] when you need an owned Name.
#[doc(alias = "TPM2B_NAME")]
#[doc(alias = "TPMU_NAME")]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Name<'a> {
    /// No Name: a sequence object, or an object whose `nameAlg` is
    /// `TPM_ALG_NULL`.
    #[default]
    Empty,
    /// The handle itself: PCRs, sessions, and permanent handles.
    Handle(Handle),
    /// `nameAlg || H(public area)`: objects and NV indices.
    Digest(TpmtHa<'a>),
}

// So a handle always fits in the buffer for `Name::to_bytes`.
const _: () = assert!(Handle::MAX_SIZE <= Name::MAX_BYTES);

impl Name<'_> {
    /// Maximum length in bytes of a bare Name (without the `TPM2B_NAME` `u16` size prefix).
    pub const MAX_BYTES: usize = TpmtHa::MAX_SIZE;

    /// Writes the Name into `buf` and returns it, without the `TPM2B_NAME`
    /// size.
    pub fn to_bytes(self, buf: &mut [u8; Name::MAX_BYTES]) -> &[u8] {
        let len = match self {
            Self::Empty => 0,
            Self::Handle(h) => h.marshal(buf.first_chunk_mut().unwrap()),
            Self::Digest(d) => d.marshal(buf),
        };
        &buf[..len]
    }

    /// Copies the Name into an owned [`NameBuf`].
    pub const fn to_buf(self) -> NameBuf {
        match self {
            Self::Empty => NameBuf::Empty,
            Self::Handle(h) => NameBuf::Handle(h),
            Self::Digest(d) => NameBuf::Digest(d.to_buf()),
        }
    }
}

impl<'a> From<&'a NameBuf> for Name<'a> {
    fn from(buf: &'a NameBuf) -> Self {
        buf.as_name()
    }
}

impl Marshal for Name<'_> {
    const MAX_SIZE: usize = u16::MAX_SIZE + Self::MAX_BYTES;
    type MaxBuffer = [u8; Name::MAX_SIZE];

    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let (size, rest) = dst.split_first_chunk_mut().unwrap();
        let len = self.to_bytes(rest.try_into().unwrap()).len();
        (len as u16).marshal(size) + len
    }
}

impl PartialEq<NameBuf> for Name<'_> {
    fn eq(&self, other: &NameBuf) -> bool {
        *self == other.as_name()
    }
}

impl<'a> Unmarshal<'a> for Name<'a> {
    fn unmarshal(src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        let len: usize = u16::unmarshal(src)?.into();
        if len > Self::MAX_BYTES {
            return Err(UnmarshalError::Size);
        }
        let mut buf: &'a [u8];
        (buf, *src) = src
            .split_at_checked(len)
            .ok_or(UnmarshalError::Insufficient)?;
        // A digest Name is always longer than a handle.
        let name = match len {
            0 => Self::Empty,
            Handle::MAX_SIZE => {
                let handle = Handle::unmarshal(&mut buf)?;
                // TPM 2.0 Part 1 §13: only PCRs, sessions, and permanent handles
                // have a 4-byte handle Name; NV indices and objects use a digest Name.
                if !matches!(
                    handle.handle_type(),
                    Some(TpmHt::PCR | TpmHt::HMACSession | TpmHt::PolicySession | TpmHt::Permanent)
                ) {
                    return Err(UnmarshalError::Value);
                }
                Self::Handle(handle)
            }
            _ => Self::Digest(TpmtHa::unmarshal(&mut buf).map_err(|e| match e {
                UnmarshalError::Insufficient => UnmarshalError::Size,
                other => other,
            })?),
        };
        if buf.is_empty() {
            Ok(name)
        } else {
            Err(UnmarshalError::Size)
        }
    }
}

/// Owned counterpart to [`Name`], storing digest Names inline in a [`TpmtHaBuf`].
///
/// Borrow as a [`Name`] with [`as_name`](Self::as_name).
#[doc(alias = "TPM2B_NAME")]
#[doc(alias = "TPMU_NAME")]
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub enum NameBuf {
    /// No Name: a sequence object, or an object whose `nameAlg` is
    /// `TPM_ALG_NULL`.
    #[default]
    Empty,
    /// The handle itself: PCRs, sessions, and permanent handles.
    Handle(Handle),
    /// `nameAlg || H(public area)`: objects and NV indices.
    Digest(TpmtHaBuf),
}

impl NameBuf {
    /// Borrows this buffer as a [`Name`].
    pub const fn as_name(&self) -> Name<'_> {
        match self {
            Self::Empty => Name::Empty,
            Self::Handle(h) => Name::Handle(*h),
            Self::Digest(d) => Name::Digest(d.as_tpmt_ha()),
        }
    }
}

impl From<Name<'_>> for NameBuf {
    fn from(name: Name<'_>) -> Self {
        name.to_buf()
    }
}

impl PartialEq<Name<'_>> for NameBuf {
    fn eq(&self, other: &Name<'_>) -> bool {
        self.as_name() == *other
    }
}
