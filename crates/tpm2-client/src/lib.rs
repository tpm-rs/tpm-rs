//! # Trusted Platform Module 2.0 (TPM2) Client Library
//!
//! <div class="warning">
//! This code is unstable and there are no guarantees of stability at this time.
//! </div>
//!
//! This client crate provides high-level abstractions for building TPM
//! commands and sending them over a [`Connection`].
//!
//! Structs implementing [`Connection`] for specific transports live in their
//! own crates, such as `tpm2-tcp` for the TCP-based TPM simulator.
//!
//! ## Example
//!
//! ```rust,no_run
//! use tpm2_client::{run_command, protocol::RESP_BUFFER_SIZE};
//! use tpm2::commands::GetRandom;
//! use tpm2_tcp::{DEFAULT_PLATFORM_PORT, DEFAULT_TPM_PORT, TcpConnection};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut tpm = TcpConnection::connect(
//!     ("127.0.0.1", DEFAULT_TPM_PORT),
//!     ("127.0.0.1", DEFAULT_PLATFORM_PORT),
//! )?;
//! let cmd = GetRandom { bytes_requested: 16 };
//! let mut resp_buffer = [0u8; RESP_BUFFER_SIZE];
//! let resp = run_command(&cmd, &mut tpm, &mut resp_buffer)?;
//! # Ok(())
//! # }
//! ```
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]

use core::fmt;
use protocol::*;
use sessions::{AuthError, AuthorizationArea};
use tpm2::crypto::{Crypto, CryptoError, hash};
use tpm2::errors::{Fmt1, TpmRc, UnmarshalError};
use tpm2::{Command, Connection, Locality, Marshal, NameBuf, TpmsNvPublic, TpmtHaBuf};

pub mod protocol;
pub mod sessions;

/// The default cryptography backend, used by sessions (and policy digests)
/// when the backend isn't specified, e.g. [`HmacSession`](sessions::HmacSession).
///
/// The `rustcrypto` feature is enabled by default.
#[cfg(feature = "rustcrypto")]
pub type CryptoBackend = tpm2_rustcrypto::RustCrypto;

/// This placeholder doesn't implement [`Crypto`], ensuring compilation errors
/// if all crypto features are disabled (or, callers can specify the backend
/// (e.g. `HmacSession<MyCrypto>`)).
#[cfg(not(feature = "rustcrypto"))]
pub enum CryptoBackend {}

/// Errors that can occur during TPM client operations.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ClientError<ConnErr = !> {
    /// Error returned by the underlying transport connection.
    Connection(ConnErr),
    /// TPM device returned a response code error (`TPM_RC`).
    Tpm(TpmRc),
    /// Failed to unmarshal TPM data structure.
    Unmarshal(UnmarshalError),
    /// Session authorization validation failed.
    Auth(AuthError),
    /// Response header size does not match the received buffer length.
    InvalidResponseSize,
    /// Response header tag does not match whether sessions were used.
    UnexpectedTag,
    /// Unexpected trailing bytes left after unmarshaling the response.
    TrailingBytes,
}

impl<E: fmt::Display> fmt::Display for ClientError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connection(e) => write!(f, "connection error: {e}"),
            Self::Tpm(rc) => write!(f, "TPM error: {rc}"),
            Self::Unmarshal(e) => write!(f, "unmarshal error: {e}"),
            Self::Auth(e) => write!(f, "auth error: {e}"),
            Self::InvalidResponseSize => {
                write!(f, "response header size does not match buffer length")
            }
            Self::UnexpectedTag => write!(f, "unexpected response header tag"),
            Self::TrailingBytes => write!(f, "unexpected trailing bytes in response"),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for ClientError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Connection(e) => Some(e),
            Self::Tpm(rc) => Some(rc),
            Self::Unmarshal(e) => Some(e),
            Self::Auth(e) => Some(e),
            _ => None,
        }
    }
}

impl<E> From<TpmRc> for ClientError<E> {
    fn from(rc: TpmRc) -> Self {
        Self::Tpm(rc)
    }
}

impl<E> From<UnmarshalError> for ClientError<E> {
    fn from(err: UnmarshalError) -> Self {
        Self::Unmarshal(err)
    }
}

impl<E> From<AuthError> for ClientError<E> {
    fn from(err: AuthError) -> Self {
        Self::Auth(err)
    }
}

impl<E> PartialEq<TpmRc> for ClientError<E> {
    fn eq(&self, other: &TpmRc) -> bool {
        match self {
            Self::Tpm(rc) => rc == other,
            _ => false,
        }
    }
}

/// Compares only the base [`Fmt1`] error code, ignoring any [`Position`](tpm2::errors::Position).
impl<E> PartialEq<Fmt1> for ClientError<E> {
    fn eq(&self, other: &Fmt1) -> bool {
        match self {
            Self::Tpm(rc) => rc == other,
            _ => false,
        }
    }
}

impl<E> PartialEq<UnmarshalError> for ClientError<E> {
    fn eq(&self, other: &UnmarshalError) -> bool {
        match self {
            Self::Unmarshal(err) => err == other,
            _ => false,
        }
    }
}

impl<E> PartialEq<AuthError> for ClientError<E> {
    fn eq(&self, other: &AuthError) -> bool {
        match self {
            Self::Auth(err) => err == other,
            _ => false,
        }
    }
}

/// Computes the Name of an NV index from its public area
/// (TPM 2.0 Part 1, Section 16):
///
/// ```text
/// Name := nameAlg || H_nameAlg(TPMS_NV_PUBLIC)
/// ```
///
/// Note that the TPM sets [`TpmaNv::WRITTEN`](tpm2::TpmaNv::WRITTEN) on the
/// first write to an index, and
/// [`TpmaNv::WRITELOCKED`](tpm2::TpmaNv::WRITELOCKED) or
/// [`TpmaNv::READLOCKED`](tpm2::TpmaNv::READLOCKED) when it is locked, each
/// of which changes its Name. Commands after that (e.g. `TPM2_NV_Read`) need
/// the Name computed with those attributes set.
///
/// Use [`NvHandle::from_name`](tpm2::NvHandle::from_name) with
/// [`NameBuf::as_name`] to pair it with the index's handle for a command.
pub fn nv_name<C: Crypto>(public: &TpmsNvPublic) -> Result<NameBuf, CryptoError> {
    let mut public_buf = [0u8; TpmsNvPublic::MAX_SIZE];
    let public_size = public.marshal(&mut public_buf);

    let mut digest = TpmtHaBuf::zeroed(public.name_alg);
    hash::<C>(
        public.name_alg,
        &[&public_buf[..public_size]],
        digest.digest_mut(),
    )?;
    Ok(NameBuf::Digest(digest))
}

/// Runs a TPM command without sessions over the given connection.
///
/// # Errors
/// Returns an error when marshaling, the underlying transaction on the
/// connection, or unmarshaling the response fails.
///
/// Note that a `TPM_RC` error in the response header translates to
/// [`ClientError::Tpm`].
pub fn run_command<'a, C: Command<MaxBuffer = [u8; N]>, T: Connection, const N: usize>(
    cmd: &C,
    tpm: &mut T,
    resp_buffer: &'a mut [u8],
) -> Result<C::Response<'a>, ClientError<T::Error>> {
    run_command_with_sessions(cmd, &mut (), tpm, resp_buffer)
}

/// Runs a TPM command with the provided sessions over the given
/// connection.
///
/// Multiple sessions can be passed as a tuple of `&mut` references,
/// e.g. `&mut (&mut s1, &mut s2)`.
///
/// # Errors
/// Returns an error when marshaling, the underlying transaction on the
/// connection, or unmarshaling the response fails.
///
/// Note that a `TPM_RC` error in the response header translates to
/// [`ClientError::Tpm`].
pub fn run_command_with_sessions<
    'a,
    C: Command<MaxBuffer = [u8; N]>,
    T: Connection,
    const N: usize,
>(
    cmd: &C,
    cmd_sessions: &mut impl AuthorizationArea,
    tpm: &mut T,
    resp_buffer: &'a mut [u8],
) -> Result<C::Response<'a>, ClientError<T::Error>> {
    let mut cmd_buffer = [0u8; CMD_BUFFER_SIZE];
    let written = marshal_command(cmd, cmd_sessions, &mut cmd_buffer)?;

    let resp_buffer = tpm
        .transact(Locality::ZERO, &cmd_buffer[..written], resp_buffer)
        .map_err(ClientError::Connection)?;

    // BUGBUG/FIXME: The TPM computes the response HMAC with the authValue the
    // authorized entity has *after* the command executes (see
    // `ComputeResponseHMAC()` in the reference implementation). Sessions
    // still validate the response with the old authValue, so commands that
    // change or remove it (e.g. `TPM2_HierarchyChangeAuth`,
    // `TPM2_NV_ChangeAuth`, or `TPM2_NV_UndefineSpaceSpecial` after
    // `TPM2_PolicyAuthValue`) fail with `AuthError::InvalidResponse`, even
    // though the TPM executed them and rolled nonceTPM. Sessions need a way to
    // take the new authValue for validating the response only.
    unmarshal_response(C::CMD_CODE, cmd_sessions, resp_buffer)
}

#[cfg(test)]
mod test_crypto;
#[cfg(test)]
mod tests;
