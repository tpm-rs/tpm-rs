//! # TPM 2.0 Command Execution Engine
//!
//! This crate provides [`Engine`], a `no_std`, allocation-free TPM 2.0 command
//! execution engine parameterized over a [`Platform`].
#![no_std]
#![forbid(unsafe_code)]
#![forbid(unreachable_pub)]

mod dispatch;
mod hack;
mod handler;
pub mod platform;
mod policy;
mod session_shim;
pub mod state;

use core::{error::Error, fmt};

use tpm2::errors::{TpmRc, UnmarshalError};
use tpm2::{
    CommandHeader, Connection, Locality, Marshal, ResponseHeader, TpmCc, TpmiStCommandTag,
    Unmarshal,
};

use crate::{dispatch::MAX_RESPONSE_BODY, platform::Platform, state::State};

pub use dispatch::{MAX_COMMAND_SIZE, MAX_RESPONSE_SIZE};

/// TPM 2.0 command execution engine bound to a [`Platform`] and [`State`].
///
/// Construct with [`Engine::init`] on `_TPM_Init`, then run commands via
/// [`Engine::execute_command`] or [`Connection`].
pub struct Engine<'a, P: Platform> {
    pub(crate) platform: &'a mut P,
    pub(crate) state: &'a mut State<P>,
}

impl<'a, P: Platform> Engine<'a, P> {
    /// Initializes an [`Engine`] for a `_TPM_Init` indication.
    ///
    /// Clears failure state and resets volatile state (including the RNG)
    /// while preserving non-volatile state ([`State::nv`]).
    #[doc(alias = "_TPM_Init")]
    pub fn init(platform: &'a mut P, state: &'a mut State<P>) -> Self {
        state.failure = None;
        state.startup_locality = None;
        state.rng = Default::default();
        // HACK(DNM): Loaded sessions don't survive _TPM_Init (upstream's
        // session table will do this).
        state.hack.session = None;
        Self { platform, state }
    }

    /// Returns a shared reference to the engine's [`Platform`].
    pub fn platform(&self) -> &P {
        self.platform
    }

    /// Returns a shared reference to the engine's [`State`].
    pub fn state(&self) -> &State<P> {
        self.state
    }

    /// Executes a marshaled TPM command in `cmd` at `locality`, writes the response
    /// into the start of `rsp`, and returns the populated `&mut rsp[..len]` slice.
    ///
    /// TPM errors are serialized as a 10-byte [`ResponseHeader`]; a result of
    /// [`TpmRc::FAILURE`] latches sticky failure mode.
    #[doc(alias = "ExecuteCommand")]
    pub fn execute_command<'r>(
        &mut self,
        locality: Locality,
        cmd: &[u8],
        rsp: &'r mut [u8; MAX_RESPONSE_SIZE],
    ) -> &'r mut [u8] {
        let (hdr_buf, rsp_body) = rsp
            .split_first_chunk_mut::<{ ResponseHeader::MAX_SIZE }>()
            .unwrap();
        let rsp_body: &mut [u8; MAX_RESPONSE_BODY] = rsp_body.try_into().unwrap();

        let result = self.try_execute(locality, cmd, rsp_body);
        if result == Err(TpmRc::FAILURE) {
            self.state.failure.get_or_insert_default();
        }

        let (tag, body_len) = result.unwrap_or((TpmiStCommandTag::NoSessions, 0));
        let len = ResponseHeader::MAX_SIZE + body_len;
        ResponseHeader {
            tag,
            size: len as u32,
            rc: result.map(|_| ()),
        }
        .marshal(hdr_buf);
        &mut rsp[..len]
    }

    /// Runs the command, writing the response body (everything after the header)
    /// into `rsp_body`. Returns its length and the response's tag.
    fn try_execute(
        &mut self,
        locality: Locality,
        mut cmd: &[u8],
        rsp_body: &mut [u8; MAX_RESPONSE_BODY],
    ) -> Result<(TpmiStCommandTag, usize), TpmRc> {
        if self.state.failure.is_some() {
            // TODO: `TPM2_GetTestResult` and `TPM2_GetCapability` must still
            // execute in failure mode once implemented.
            return Err(TpmRc::FAILURE);
        }

        let cmd_len = cmd.len();
        let hdr = CommandHeader::unmarshal(&mut cmd).map_err(|e| match e {
            UnmarshalError::Tag => TpmRc::BAD_TAG,
            other => other.to_rc(),
        })?;
        if u32::try_from(cmd_len) != Ok(hdr.size) || cmd_len > MAX_COMMAND_SIZE {
            return Err(TpmRc::COMMAND_SIZE);
        }
        let handler = dispatch::handler::<P>(hdr.code).ok_or(TpmRc::COMMAND_CODE)?;

        if self.state.startup_locality.is_some() == (hdr.code == TpmCc::Startup) {
            return Err(TpmRc::INITIALIZE);
        }

        // `TPM2_Startup` and `TPM2_FlushContext` forbid sessions.
        // TODO: Refactor this. It won't just be two, and it's going to depend on attributes.
        let has_sessions = hdr.tag == TpmiStCommandTag::Sessions;
        if has_sessions && matches!(hdr.code, TpmCc::Startup | TpmCc::FlushContext) {
            return Err(TpmRc::AUTH_CONTEXT);
        }

        // HACK(DNM): Upstream's session support will parse the handle area.
        // Until then, handlers use hard-coded handles, as this is entwined elsewhere.
        let (params, auth) = hack::split_command(hdr.code, has_sessions, cmd)?;
        let command = session_shim::CommandView {
            code: hdr.code,
            locality,
            handles: hack::command_handles(hdr.code),
            params,
            // HACK(DNM): Needs an SPDM transport. No command comes over a
            // secure channel yet.
            secure_channel: hack::spdm_session(),
        };
        let auth = session_shim::check_authorization(self.state, &command, auth)?;
        let len = handler(self, locality, params, rsp_body)?;
        if !has_sessions {
            return Ok((TpmiStCommandTag::NoSessions, len));
        }
        // HACK(DNM): See above.
        let len = hack::finish_response(self.state, hdr.code, &auth, len, rsp_body)?;
        Ok((TpmiStCommandTag::Sessions, len))
    }
}

impl<P: Platform> Connection for Engine<'_, P> {
    type Error = ResponseBufferTooSmall;

    fn transact<'r>(
        &mut self,
        locality: Locality,
        cmd: &[u8],
        rsp: &'r mut [u8],
    ) -> Result<&'r mut [u8], Self::Error> {
        let rsp = rsp
            .first_chunk_mut::<MAX_RESPONSE_SIZE>()
            .ok_or(ResponseBufferTooSmall)?;
        Ok(self.execute_command(locality, cmd, rsp))
    }
}

/// Error returned by [`Connection::transact`] when the caller's response buffer
/// is smaller than [`MAX_RESPONSE_SIZE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseBufferTooSmall;

impl fmt::Display for ResponseBufferTooSmall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "response buffer is too small")
    }
}

impl Error for ResponseBufferTooSmall {}
