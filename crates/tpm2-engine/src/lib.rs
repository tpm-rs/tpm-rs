//! # TPM 2.0 Command Execution Engine
//!
//! This crate provides [`Engine`], a `no_std`, allocation-free TPM 2.0 command
//! execution engine parameterized over a [`Platform`].
#![no_std]
#![forbid(unsafe_code)]
#![forbid(unreachable_pub)]

mod attest;
mod context;
mod dispatch;
mod handler;
pub mod nv;
pub mod object;
mod object_protection;
mod object_validation;
pub mod pcr;
pub mod platform;
mod policy;
mod session;
pub mod state;

use core::{error::Error, fmt};

use tpm2::errors::{TpmRc, UnmarshalError};
use tpm2::{
    CommandHeader, Connection, Locality, Marshal, ResponseHeader, TpmCc, TpmiStCommandTag,
    TpmsClockInfo, TpmsTimeInfo, Unmarshal,
};

use crate::dispatch::MAX_RESPONSE_BODY;
use crate::pcr::PcrState;
use crate::platform::Platform;
use crate::state::{NV_CLOCK_UPDATE_INTERVAL, State};

pub use dispatch::{MAX_COMMAND_SIZE, MAX_RESPONSE_SIZE};

/// TPM 2.0 command execution engine bound to a [`Platform`] and [`State`].
///
/// Construct with [`Engine::init`] on `_TPM_Init`, then run commands via
/// [`Engine::execute_command`] or [`Connection`].
pub struct Engine<'a, P: Platform> {
    pub(crate) platform: &'a mut P,
    pub(crate) state: &'a mut State<P>,
    pub(crate) command_had_audit_session: bool,
}

impl<'a, P: Platform> Engine<'a, P> {
    /// Initializes an [`Engine`] for a `_TPM_Init` indication.
    ///
    /// Clears failure state and resets volatile state (including the RNG and
    /// `Time`) while preserving non-volatile state ([`State::nv`]) and
    /// reloading `Clock` from [`OrderlyData::clock`](state::OrderlyData::clock).
    #[doc(alias = "_TPM_Init")]
    pub fn init(platform: &'a mut P, state: &'a mut State<P>) -> Self {
        state.failure = None;
        state.startup_locality = None;
        state.prev_orderly_state = None;
        state.self_test_done = false;
        state.ph_enable = false;
        state.rng = Default::default();
        state.objects.clear();
        state.sessions.clear();
        state.pcrs.reset(Locality::ZERO);
        if platform.load_nv(&mut state.nv).is_err() {
            state.failure.get_or_insert_default();
        }
        state.time_ms = 0;
        state.clock_ms = state.nv.orderly.clock;
        state.last_timer_ms = platform.time_ms();
        state.timer_stopped = true;
        Self {
            platform,
            state,
            command_had_audit_session: false,
        }
    }

    /// Returns a shared reference to the engine's [`Platform`].
    pub fn platform(&self) -> &P {
        self.platform
    }

    /// Returns a shared reference to the engine's [`State`].
    pub fn state(&self) -> &State<P> {
        self.state
    }

    /// Returns a mutable reference to the engine's [`State`].
    pub fn state_mut(&mut self) -> &mut State<P> {
        self.state
    }

    /// Advances volatile `Time` and `Clock` from [`Platform::time_ms`].
    ///
    /// When `Clock` crosses a multiple of [`NV_CLOCK_UPDATE_INTERVAL`],
    /// updates [`OrderlyData::clock`](state::OrderlyData::clock) and sets
    /// [`OrderlyData::clock_safe`](state::OrderlyData::clock_safe).
    pub(crate) fn update_time(&mut self) {
        const CLOCK_UPDATE_MASK: u64 = NV_CLOCK_UPDATE_INTERVAL - 1;

        if self.state.timer_stopped {
            self.state.timer_stopped = false;
            self.state.nv.persistent.time_epoch =
                self.state.nv.persistent.time_epoch.wrapping_add(1);
        }

        let now = self.platform.time_ms();
        let Some(elapsed) = now.checked_sub(self.state.last_timer_ms) else {
            return;
        };
        self.state.last_timer_ms = now;

        let old_clock = self.state.clock_ms;
        self.state.time_ms = self.state.time_ms.saturating_add(elapsed);
        let new_clock = old_clock.saturating_add(elapsed);
        self.state.clock_ms = new_clock;

        if (new_clock | CLOCK_UPDATE_MASK) > (old_clock | CLOCK_UPDATE_MASK) {
            self.state.nv.orderly.clock = new_clock;
            self.state.nv.orderly.clock_safe = true;
        }
    }

    /// Returns the current [`TpmsClockInfo`] snapshot.
    pub(crate) fn clock_info(&self) -> TpmsClockInfo {
        TpmsClockInfo {
            clock: self.state.clock_ms,
            reset_count: self.state.nv.persistent.reset_count,
            restart_count: self.state.nv.reset.restart_count,
            safe: self.state.nv.orderly.clock_safe,
        }
    }

    /// Returns the current [`TpmsTimeInfo`] snapshot (`Time` and `ClockInfo`).
    pub(crate) fn time_info(&self) -> TpmsTimeInfo {
        TpmsTimeInfo {
            time: self.state.time_ms,
            clock_info: self.clock_info(),
        }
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

        let result = if self.state.failure.is_some() {
            self.try_execute_failure_mode(cmd, rsp_body)
        } else {
            let mut res = self.try_execute(locality, cmd, rsp_body);
            self.state.objects.cleanup_evict_copies();
            if res == Err(TpmRc::FAILURE) {
                self.enter_failure_mode();
            } else if self.platform.store_nv(&self.state.nv).is_err() {
                self.enter_failure_mode();
                res = Err(TpmRc::FAILURE);
            }
            res
        };

        let (tag, body_len) = match result {
            Ok((tag, len)) => (tag, Ok(len)),
            Err(rc) => (TpmiStCommandTag::NoSessions, Err(rc)),
        };
        let len = ResponseHeader::MAX_SIZE + body_len.unwrap_or(0);
        ResponseHeader {
            tag,
            size: len as u32,
            rc: body_len.map(|_| ()),
        }
        .marshal(hdr_buf);
        &mut rsp[..len]
    }

    fn enter_failure_mode(&mut self) {
        self.state.failure.get_or_insert_default();
        self.state.objects.clear();
        self.state.sessions.clear();
        self.state.rng = Default::default();
    }

    fn try_execute_failure_mode(
        &mut self,
        mut cmd: &[u8],
        rsp_body: &mut [u8; MAX_RESPONSE_BODY],
    ) -> Result<(TpmiStCommandTag, usize), TpmRc> {
        let cmd_len = cmd.len();
        let tag = TpmiStCommandTag::unmarshal(&mut cmd).map_err(|_| TpmRc::FAILURE)?;
        let size = u32::unmarshal(&mut cmd).map_err(|_| TpmRc::FAILURE)?;
        if u32::try_from(cmd_len) != Ok(size)
            || cmd_len > MAX_COMMAND_SIZE
            || tag != TpmiStCommandTag::NoSessions
        {
            return Err(TpmRc::FAILURE);
        }
        let code = TpmCc::unmarshal(&mut cmd).map_err(|_| TpmRc::FAILURE)?;
        let body_len = match code {
            TpmCc::GetTestResult => {
                handler::get_test_result::get_test_result_failure_mode(self, cmd, rsp_body)?
            }
            TpmCc::GetCapability => {
                handler::get_capability::get_capability_failure_mode(self, cmd, rsp_body)?
            }
            _ => return Err(TpmRc::FAILURE),
        };
        Ok((TpmiStCommandTag::NoSessions, body_len))
    }

    fn try_execute(
        &mut self,
        locality: Locality,
        mut cmd: &[u8],
        rsp_body: &mut [u8; MAX_RESPONSE_BODY],
    ) -> Result<(TpmiStCommandTag, usize), TpmRc> {
        let cmd_len = cmd.len();
        // Part 3 §5.3 (`ExecCommand.c:121-146`): unmarshal `tag`, then
        // `commandSize`, validate `commandSize == cmd_len <= MAX_COMMAND_SIZE`,
        // and only then unmarshal `commandCode`.
        let tag = TpmiStCommandTag::unmarshal(&mut cmd).map_err(|e| match e {
            UnmarshalError::Tag => TpmRc::BAD_TAG,
            other => other.to_rc(),
        })?;
        let size = u32::unmarshal(&mut cmd).map_err(UnmarshalError::to_rc)?;
        if u32::try_from(cmd_len) != Ok(size) || cmd_len > MAX_COMMAND_SIZE {
            return Err(TpmRc::COMMAND_SIZE);
        }
        let code = TpmCc::unmarshal(&mut cmd).map_err(UnmarshalError::to_rc)?;
        let hdr = CommandHeader { tag, size, code };
        let handler = dispatch::handler(hdr.code).ok_or(TpmRc::COMMAND_CODE)?;

        if self.state.startup_locality.is_some() == (hdr.code == TpmCc::Startup) {
            return Err(TpmRc::INITIALIZE);
        }

        // `TPM2_Startup`, `TPM2_ContextLoad`, and `TPM2_FlushContext` have no
        // handle area and permanently forbid sessions (`TPM2_ContextSave` takes
        // `saveHandle` and therefore rejects `TPM_ST_SESSIONS` inside its
        // handler after handle area validation, Part 3 §5.4–§5.5). Other
        // commands without session parsing wired yet reject `TPM_ST_SESSIONS`
        // with `TPM_RC_AUTH_CONTEXT`.
        if hdr.tag == TpmiStCommandTag::Sessions
            && matches!(
                hdr.code,
                TpmCc::Startup
                    | TpmCc::ContextLoad
                    | TpmCc::FlushContext
                    | TpmCc::ActivateCredential
                    | TpmCc::Certify
                    | TpmCc::CertifyCreation
                    | TpmCc::GetSessionAuditDigest
                    | TpmCc::Quote
                    | TpmCc::MakeCredential
            )
        {
            return Err(TpmRc::AUTH_CONTEXT);
        }

        if !self.state.self_test_done
            && !matches!(
                hdr.code,
                TpmCc::Startup
                    | TpmCc::Shutdown
                    | TpmCc::SelfTest
                    | TpmCc::GetTestResult
                    | TpmCc::GetCapability
                    | TpmCc::TestParms
            )
        {
            self.platform.self_test(false).map_err(|_| TpmRc::FAILURE)?;
            self.state.self_test_done = true;
        }

        if self.state.startup_locality.is_some() {
            self.update_time();
        }

        self.command_had_audit_session = false;
        let body_len = handler(self, locality, hdr.tag, cmd, rsp_body)?;
        // Part 1 §17.2 (see also `docs/specs/SpecBugs.md` Spec Bug 8): commands
        // that forbid sessions (`NO_SESSIONS`: Startup, ContextSave,
        // ContextLoad, FlushContext) do not clear the current exclusive audit
        // session (`FlushContext` clears it only when flushing that session).
        // Commands that executed with an audit session updated exclusivity in
        // `write_response_bytes` (`UpdateAuditSessionStatus`), so only clear
        // exclusivity here when a session-allowing command completed without an
        // audit session.
        if !self.command_had_audit_session
            && !matches!(
                hdr.code,
                TpmCc::Startup | TpmCc::ContextSave | TpmCc::ContextLoad | TpmCc::FlushContext
            )
        {
            self.state.sessions.clear_exclusive_audit();
        }
        Ok((hdr.tag, body_len))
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
