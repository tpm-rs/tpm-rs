#![forbid(unsafe_code)]
use std::io::{Read, Write};

use tpm2_engine::storage::ram_storage_mock::RamStorageMock;
pub mod execute;
pub use execute::ExecuteError;

use clap::Parser;

/// Simulator configuration arguments.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// Port to listen on (will try subsequent ports if in use and --pick_ports is used)
    #[arg(short = 'p', long, alias = "pick_ports", default_value_t = false)]
    pub pick_ports: bool,
}

use tpm2::Connection;
use tpm2::commands::Command;
use tpm2::crypto::{Crypto, backend::Random};
use tpm2::platform::SimulatedSecureChannel;
pub use tpm2_engine::{
    DeserializeError, NO_STREAM, PlatformConnection, SerializeError, SimulatorPlatformSignal,
};
use tpm2_engine::{Engine, InternalError, Platform, State};
use tpm2_platform_linux::{
    LinuxPlatform, LinuxTimer, PlatformCryptoProvider, create_linux_platform,
    platform_crypto_provider,
};

/// Commands for the command server.
const TPM_SIGNAL_HASH_START: u32 = 5;
const TPM_SIGNAL_HASH_DATA: u32 = 6;
const TPM_SIGNAL_HASH_END: u32 = 7;
const TPM_SEND_COMMAND: u32 = 8;
const TPM_REMOTE_HANDSHAKE: u32 = 15;
const TPM_SET_ALTERNATIVE_RESULT: u32 = 16;
const TPM_SESSION_END: u32 = 20;
const TPM_STOP: u32 = 21;

pub struct SimCommand<'a> {
    pub command_code: u32,
    pub locality: u8,
    pub payload: &'a [u8],
}

impl<'a> SimCommand<'a> {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.command_code.to_be_bytes());
        buf.push(self.locality);
        buf.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(self.payload);
        buf
    }
}

pub struct SimResponse {
    pub length: u32,
    pub response: Vec<u8>,
    pub success: u32,
}

impl SimResponse {
    pub fn parse(bytes: &[u8]) -> Self {
        let length = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let resp_len = length as usize;
        let response = bytes[4..4 + resp_len].to_vec();
        let success_offset = 4 + resp_len;
        let success = u32::from_be_bytes([
            bytes[success_offset],
            bytes[success_offset + 1],
            bytes[success_offset + 2],
            bytes[success_offset + 3],
        ]);
        Self {
            length,
            response,
            success,
        }
    }
}

/// Environment variable that makes the simulator log every command that
/// fails (`SIMULATOR: CMD .. -> RC ..` on stderr); unset or empty: no logs.
pub const LOG_ERRORS_ENV: &str = "TPM_SIMULATOR_LOG_ERRORS";

/// Whether [`LOG_ERRORS_ENV`] asks for error logs (read once).
fn log_errors() -> bool {
    static LOG: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *LOG.get_or_init(|| std::env::var_os(LOG_ERRORS_ENV).is_some_and(|v| !v.is_empty()))
}

/// Byte size of the simulator's NV backing store ([`RamStorageMock`]).
///
/// Large enough that the backing store never runs out before the reference's NV space
/// accounting (`tpm2_engine::storage::nv_capacity`) does: that ledger admits up to seven persistent
/// objects whatever their type, and an RSA object takes more bytes in this store than an ECC
/// one, so the store needs room for the largest records the ledger admits (a 4 KiB store held
/// only three RSA persistent objects). It is twice the size of the accounted NV memory
/// (`NV_MEMORY_SIZE`, 16384 octets by default).
pub const NV_STORAGE_SIZE: usize = 2 * tpm2_engine::storage::nv_capacity::NV_MEMORY_SIZE as usize;

/// An in-process TPM simulator.
///
/// The engine and its state are private: clients interact with the TPM only
/// through the command interface ([`Simulator::execute`] and
/// [`Connection::transact`]) and platform signals
/// ([`PlatformConnection::signal_platform`]), exactly like a real TPM.
///
/// `C` is the crypto backend of the TPM, by default the platform's
/// ([`PlatformCryptoProvider`]); its RNG (`C::Rng`) is the TPM's RNG, from which every random
/// value of the TPM is drawn (with the `reference-rng` feature, the simulators of
/// [`create_reference_simulator!`] use `ReferenceCryptoProvider`, whose RNG is the C reference
/// TPM's DRBG).
pub struct Simulator<'a, C: Crypto = PlatformCryptoProvider> {
    platform: LinuxPlatform<'a, C, &'a mut RamStorageMock<NV_STORAGE_SIZE>>,
    state: Box<State<LinuxPlatform<'a, C, &'a mut RamStorageMock<NV_STORAGE_SIZE>>>>,
    is_power_on: bool,
    is_nv_on: bool,
}

impl<'a, C: Crypto> Simulator<'a, C> {
    fn engine(
        &mut self,
    ) -> Engine<'_, LinuxPlatform<'a, C, &'a mut RamStorageMock<NV_STORAGE_SIZE>>> {
        Engine::attach(&mut self.platform, &mut self.state)
    }

    /// A simulator on the crypto backend `crypto` (the TPM's RNG is `C::from_entropy()`),
    /// the NV storage `storage` and the timer `timer`.
    pub fn new(
        crypto: &'a mut C,
        storage: &'a mut RamStorageMock<NV_STORAGE_SIZE>,
        timer: &'a mut LinuxTimer,
    ) -> Result<Self, InternalError> {
        Self::with_crypto_rng(crypto, storage, timer, None)
    }

    /// Like [`Simulator::new`], but the TPM's RNG is `crypto_rng` (if given) instead of
    /// `C::from_entropy()` (see `LinuxPlatform::with_crypto_rng`).
    pub fn with_crypto_rng(
        crypto: &'a mut C,
        storage: &'a mut RamStorageMock<NV_STORAGE_SIZE>,
        timer: &'a mut LinuxTimer,
        crypto_rng: Option<<C as Random>::Rng>,
    ) -> Result<Self, InternalError> {
        // Like the TCG reference, the simulator has a dummy secure transport layer that
        // protects every command with an SPDM session (`SimulatedSecureChannel`); the TPM uses
        // it with the `sec-channel` feature of `tpm2-engine`.
        let mut platform =
            create_linux_platform(crypto, timer).with_secure_channel(&SimulatedSecureChannel);
        if let Some(crypto_rng) = crypto_rng {
            platform.set_crypto_rng(crypto_rng);
        }
        let mut state = Box::new(State::new(storage));
        state.rng = platform
            .crypto_rng()
            .map_err(|_| InternalError::HardwareError)?;
        Engine::attach(&mut platform, &mut state).init_storage();
        Ok(Self {
            platform,
            state,
            is_power_on: false,
            is_nv_on: false,
        })
    }

    /// Returns the simulator to the state of a new one built from its own
    /// crypto backend, fresh empty NV storage, `timer` and the TPM's RNG `crypto_rng`, powered on, NV enabled and `TPM2_Startup(TPM_SU_CLEAR)` done, reusing
    /// the simulator's allocations (the components it borrows are
    /// overwritten in place, so nothing is leaked).
    ///
    /// # Panics
    /// If the power-on, NV enable or `TPM2_Startup` fails.
    #[cfg(feature = "reference-rng")]
    fn restart_with(&mut self, timer: LinuxTimer, crypto_rng: <C as Random>::Rng) {
        *self.platform.timer = timer;
        self.platform.set_crypto_rng(crypto_rng);
        *self.state.nv.index = RamStorageMock::new();
        // The firmware of a new simulator.
        self.platform.info.firmware = tpm2_platform_linux::DEFAULT_FIRMWARE;
        self.state.reinitialize();
        self.state.rng = self.platform.crypto_rng().expect("the TPM's RNG was set");
        self.engine().init_storage();
        self.is_power_on = false;
        self.is_nv_on = false;
        power_on_start_up(self);
    }

    /// Handles one command-port transaction (see [`PlatformConnection::transact_platform`]).
    pub(crate) fn handle_regular_command_raw<S: Read + Write>(
        &mut self,
        command: u32,
        stream: &mut S,
    ) -> anyhow::Result<bool> {
        self.regular_command(command, stream)
    }

    /// Implementation of [`Simulator::handle_regular_command_raw`].
    fn regular_command<S: Read + Write>(
        &mut self,
        command: u32,
        stream: &mut S,
    ) -> anyhow::Result<bool> {
        match command {
            TPM_SIGNAL_HASH_START => {
                self.engine().hash_start();
                stream.write_all(&0u32.to_be_bytes())?;
            }
            TPM_SIGNAL_HASH_DATA => {
                // SignalHashData
                let mut len_buf = [0u8; 4];
                stream.read_exact(&mut len_buf)?;
                let length = u32::from_be_bytes(len_buf) as usize;
                if length > 4096 {
                    anyhow::bail!("Hash data length {} exceeds maximum of 4096", length);
                }
                let mut input_buffer = vec![0u8; length];
                stream.read_exact(&mut input_buffer)?;
                self.engine().hash_data(&input_buffer);
                stream.write_all(&0u32.to_be_bytes())?;
            }
            TPM_SIGNAL_HASH_END => {
                self.engine().hash_end();
                stream.write_all(&0u32.to_be_bytes())?;
            }
            TPM_SEND_COMMAND => {
                // 8
                let mut loc_buf = [0u8; 1];
                stream.read_exact(&mut loc_buf)?;

                let mut len_buf = [0u8; 4];
                stream.read_exact(&mut len_buf)?;
                let length = u32::from_be_bytes(len_buf) as usize;
                // Larger than the TPM's `MAX_COMMAND_SIZE`, so that oversized commands reach
                // the TPM (`TPM_RC_COMMAND_SIZE`).
                const MAX_LENGTH: usize = if tpm2_engine::MAX_COMMAND_SIZE + 4096 > 8192 {
                    tpm2_engine::MAX_COMMAND_SIZE + 4096
                } else {
                    8192
                };
                if length > MAX_LENGTH {
                    anyhow::bail!("Command length {length} exceeds maximum of {MAX_LENGTH}");
                }

                let mut input_buffer = vec![0u8; length];
                stream.read_exact(&mut input_buffer)?;

                if !self.is_power_on {
                    stream.write_all(&0u32.to_be_bytes())?; // return 0 response size
                    return Ok(false);
                }

                // Execute command
                let mut output_buffer = [0u8; tpm2_engine::MAX_RESPONSE_SIZE];
                let written = {
                    let mut engine = self.engine();
                    let locality =
                        tpm2::Locality::from_id(loc_buf[0]).unwrap_or(tpm2::Locality::ZERO);
                    engine
                        .execute_command(locality, &input_buffer[..], &mut output_buffer)
                        .len()
                };

                let cmd_code = if input_buffer.len() >= 10 {
                    u32::from_be_bytes(input_buffer[6..10].try_into().unwrap())
                } else {
                    0
                };
                let resp_rc = if written >= 10 {
                    u32::from_be_bytes(output_buffer[6..10].try_into().unwrap())
                } else {
                    0
                };
                if resp_rc != 0 && log_errors() {
                    eprintln!(
                        "SIMULATOR: CMD 0x{:X} -> RC 0x{:X} (cmd_len={}, resp_len={})",
                        cmd_code,
                        resp_rc,
                        input_buffer.len(),
                        written
                    );
                }

                // Write response
                // format: response length (4 bytes), response bytes, success code (4 bytes, 0)
                let resp_len = written as u32;
                stream.write_all(&resp_len.to_be_bytes())?;
                stream.write_all(&output_buffer[..written])?;
                stream.write_all(&0u32.to_be_bytes())?;
            }
            TPM_REMOTE_HANDSHAKE => {
                // RemoteHandshake
                let mut _payload = [0u8; 4];
                stream.read_exact(&mut _payload)?;

                let mut data = vec![];
                data.extend_from_slice(&1u32.to_be_bytes()); // server_version
                // endpoint_info: tpmPlatformAvailable (1) | tpmInRawMode (4) | tpmSupportsPP (8) = 13
                data.extend_from_slice(&13u32.to_be_bytes());

                stream.write_all(&data)?;
                stream.write_all(&0u32.to_be_bytes())?;
            }
            TPM_SET_ALTERNATIVE_RESULT => {
                // SetAlternativeResult
                let mut _payload = [0u8; 4];
                stream.read_exact(&mut _payload)?;
                stream.write_all(&0u32.to_be_bytes())?;
            }
            TPM_SESSION_END => {
                // 20
                let _ = stream.write_all(&0u32.to_be_bytes());
                return Ok(true); // Finish
            }
            TPM_STOP => {
                // Stop
                let _ = stream.write_all(&0u32.to_be_bytes());
                std::process::exit(0);
            }
            _ => {
                // SignalHashStart, SignalHashEnd, etc.
                stream.write_all(&0u32.to_be_bytes())?;
            }
        }
        Ok(false)
    }

    /// Processes the platform signal `code`, reading its payload from and writing its reply
    /// (reply data, then a 4-byte result code) to `stream`. Returns `true` if the platform
    /// session ends.
    fn handle_platform_signal<S: Read + Write>(
        &mut self,
        code: SimulatorPlatformSignal,
        stream: &mut S,
    ) -> anyhow::Result<bool> {
        self.platform_signal(code, stream)
    }

    /// Implementation of [`Simulator::handle_platform_signal`].
    fn platform_signal<S: Read + Write>(
        &mut self,
        code: SimulatorPlatformSignal,
        stream: &mut S,
    ) -> anyhow::Result<bool> {
        match code {
            SimulatorPlatformSignal::SessionEnd => {
                // SessionEnd
                let _ = stream.write_all(&0u32.to_be_bytes());
                return Ok(true);
            }
            SimulatorPlatformSignal::Stop => {
                // Stop
                let _ = stream.write_all(&0u32.to_be_bytes());
                std::process::exit(0);
            }
            SimulatorPlatformSignal::GetCommandResponseSizes => {
                // GetCommandResponseSizes
                let mut data = vec![];
                data.extend_from_slice(&16u32.to_be_bytes()); // length
                data.extend_from_slice(&4096u32.to_be_bytes()); // largest_command_size
                data.extend_from_slice(&0u32.to_be_bytes()); // largest_command
                data.extend_from_slice(&4096u32.to_be_bytes()); // largest_response_size
                data.extend_from_slice(&0u32.to_be_bytes()); // largest_response

                stream.write_all(&data)?;
                stream.write_all(&0u32.to_be_bytes())?;
            }
            SimulatorPlatformSignal::ActGetSignaled => {
                // `_rpc__ACT_GetSignaled(actHandle)`: the `signaled` attribute of the ACT, or
                // false while the power is off or for a handle that is not an implemented ACT.
                let mut payload = [0u8; 4];
                stream.read_exact(&mut payload)?;
                let act_handle = u32::from_be_bytes(payload);
                let signaled = self.is_power_on && self.engine().act_signaled(act_handle);
                stream.write_all(&u32::from(signaled).to_be_bytes())?;
                stream.write_all(&0u32.to_be_bytes())?;
            }
            // The power and reset signals follow the MSSIM platform port of the TCG reference
            // simulator (`_rpc__Signal_PowerOn(isReset)`, `_rpc__Signal_PowerOff()`): power on
            // is ignored while the power is on, and a reset while it is off.
            SimulatorPlatformSignal::PowerOn => {
                if !self.is_power_on {
                    self.is_power_on = true;
                    // `_TPM_Init` after a power loss: `NvPowerOn()` re-enables NV
                    // (`_plat__NVEnable()`), which `Engine::init` does.
                    self.is_nv_on = true;
                    self.state.power_was_lost = true;
                    // `_plat__Signal_PowerOn()` resets the timer (`_plat__TimerReset()`).
                    self.engine().platform_timer_reset();
                    let _ = Engine::init(&mut self.platform, &mut self.state);
                }
                stream.write_all(&0u32.to_be_bytes())?;
            }
            SimulatorPlatformSignal::PowerOff => {
                self.is_power_on = false;
                stream.write_all(&0u32.to_be_bytes())?;
            }
            SimulatorPlatformSignal::Reset => {
                if self.is_power_on {
                    // `_TPM_Init` without a new power loss: NV availability is unchanged,
                    // unless no `TPM2_Startup` has completed since the last power loss
                    // (`g_powerWasLost` is sticky until then, and `NvPowerOn()` re-enables NV).
                    let mut engine = Engine::init(&mut self.platform, &mut self.state);
                    if engine.state().power_was_lost {
                        self.is_nv_on = true;
                    }
                    engine.set_nv_available(self.is_nv_on);
                }
                stream.write_all(&0u32.to_be_bytes())?;
            }
            SimulatorPlatformSignal::NvOn => {
                if self.is_power_on {
                    self.is_nv_on = true;
                    // Matches `_plat__SetNvAvail()`: NV becomes available to the TPM again.
                    self.engine().set_nv_available(true);
                }
                stream.write_all(&0u32.to_be_bytes())?;
            }
            SimulatorPlatformSignal::NvOff => {
                // Matches `_plat__ClearNvAvail()`: subsequent commands that need NV fail with
                // `TPM_RC_NV_UNAVAILABLE` (`NvCheckState` / `RETURN_IF_NV_IS_NOT_AVAILABLE`),
                // ignored while the power is off (`_rpc__Signal_NvOff()`).
                if self.is_power_on {
                    self.is_nv_on = false;
                    self.engine().set_nv_available(false);
                }
                stream.write_all(&0u32.to_be_bytes())?;
            }
            // `_rpc__Signal_PhysicalPresenceOn()`/`Off()`: the physical presence "pin"
            // (`_plat__Signal_PhysicalPresenceOn()`/`Off()`), ignored while the power is off and
            // otherwise kept across power cycles.
            SimulatorPlatformSignal::PhysicalPresenceOn
            | SimulatorPlatformSignal::PhysicalPresenceOff => {
                if self.is_power_on {
                    self.engine()
                        .set_physical_presence(code == SimulatorPlatformSignal::PhysicalPresenceOn);
                }
                stream.write_all(&0u32.to_be_bytes())?;
            }
            SimulatorPlatformSignal::SetFirmwareHash => {
                // `_rpc__SetTpmFirmwareHash(ReadUINT32())`: installs a firmware image with
                // another hash (and so another Firmware Secret), whatever the power state.
                let mut payload = [0u8; 4];
                stream.read_exact(&mut payload)?;
                self.platform.set_firmware_hash(u32::from_be_bytes(payload));
                stream.write_all(&0u32.to_be_bytes())?;
            }
            SimulatorPlatformSignal::SetFirmwareSvn => {
                // `_rpc__SetTpmFirmwareSvn((uint16_t)ReadUINT32())`: installs a firmware image
                // with another SVN (capped at the maximum SVN), whatever the power state.
                let mut payload = [0u8; 4];
                stream.read_exact(&mut payload)?;
                self.platform
                    .set_firmware_svn(u32::from_be_bytes(payload) as u16);
                stream.write_all(&0u32.to_be_bytes())?;
            }
            SimulatorPlatformSignal::TestFailureMode => {
                // All signals (PowerOn, PowerOff, etc.)
                stream.write_all(&0u32.to_be_bytes())?;
            }
            _ => {
                // All signals (PowerOn, PowerOff, etc.)
                stream.write_all(&0u32.to_be_bytes())?;
            }
        }
        Ok(false)
    }

    /// Runs `cmd` and returns its response.
    ///
    /// The command carries its handles and the response carries its response
    /// handles. See [`execute::run_command`] for the sessions that are added
    /// and the errors that can occur.
    pub fn execute<Cmd: Command>(
        &mut self,
        cmd: Cmd,
    ) -> Result<Cmd::Response<'static>, ExecuteError>
    where
        for<'d> &'d mut Cmd::MaxBuffer: TryFrom<&'d mut [u8]>,
    {
        execute::run_command(&cmd, self)
    }

    /// Serializes the runtime state of the TPM (`TpmEngine::serialize_state`, in the
    /// platform's format, `Platform::serialize`) into a buffer of
    /// [`SERIALIZED_STATE_CAPACITY`] bytes, e.g. for a live migration. Call it while the TPM is
    /// idle (between two commands).
    ///
    /// The simulator-level power and NV-availability flags are not part of
    /// the state.
    ///
    /// # Errors
    /// If the platform cannot serialize the state
    /// ([`SerializeError::InvalidState`]) or it does not fit
    /// [`SERIALIZED_STATE_CAPACITY`] bytes ([`SerializeError::BufferTooSmall`]).
    ///
    /// # Panics
    /// If the platform does not implement `Platform::serialize`.
    pub fn serialize_state(&self) -> Result<Vec<u8>, SerializeError> {
        let mut out = vec![0u8; SERIALIZED_STATE_CAPACITY];
        let len = self.platform.serialize(&self.state, &mut out)?;
        out.truncate(len);
        Ok(out)
    }

    /// Restores the runtime state of the TPM from `data`, written by
    /// [`Self::serialize_state`] of this or another simulator, or by another
    /// TPM in the platform's format (`Engine::deserialize_state`, which then
    /// syncs the NV data).
    ///
    /// # Errors
    /// If `data` is not a valid serialized state
    /// ([`DeserializeError::InvalidData`]).
    ///
    /// # Panics
    /// If the platform does not implement `Platform::deserialize`.
    pub fn deserialize_state(&mut self, data: &[u8]) -> Result<(), DeserializeError> {
        self.engine().deserialize_state(data)
    }

    /// Whether the simulated TPM is powered on (the MSSIM `PowerOn`/`PowerOff` signals); a
    /// powered-off TPM executes no command.
    pub fn is_power_on(&self) -> bool {
        self.is_power_on
    }
}

/// Capacity of the buffer of [`Simulator::serialize_state`].
pub const SERIALIZED_STATE_CAPACITY: usize = 128 * 1024;

/// Sends commands through the simulator's MSSIM command path at `locality`: while the simulator
/// is powered off, the response is empty.
impl<C: Crypto> Connection for Simulator<'_, C> {
    type Error = ExecuteError;

    fn transact<'b>(
        &mut self,
        locality: tpm2::Locality,
        cmd: &[u8],
        rsp: &'b mut [u8],
    ) -> Result<&'b mut [u8], Self::Error> {
        let mut input_data = Vec::new();
        input_data.push(locality.id()); // Locality
        input_data.extend_from_slice(&(cmd.len() as u32).to_be_bytes()); // Length
        input_data.extend_from_slice(cmd); // Payload

        let mut stream = std::io::Cursor::new(input_data);

        self.handle_regular_command_raw(TPM_SEND_COMMAND, &mut stream)
            .map_err(|_| ExecuteError::Unexpected)?;

        let output_data = stream.into_inner();
        let resp_start = 1 + 4 + cmd.len();

        let resp_len_bytes: [u8; 4] = output_data[resp_start..resp_start + 4].try_into().unwrap();
        let resp_len = u32::from_be_bytes(resp_len_bytes) as usize;

        let response_bytes = &output_data[resp_start + 4..resp_start + 4 + resp_len];

        rsp[..resp_len].copy_from_slice(response_bytes);
        Ok(&mut rsp[..resp_len])
    }
}

impl<C: Crypto> PlatformConnection for Simulator<'_, C> {
    fn signal_platform<S: Read + Write>(
        &mut self,
        command: SimulatorPlatformSignal,
        stream: Option<&mut S>,
    ) -> anyhow::Result<bool> {
        if let Some(stream) = stream {
            return self.handle_platform_signal(command, stream);
        }
        // No stream: the signal carries no payload, and the reply is checked here. Every reply
        // ends with the 4-byte result code.
        let mut reply = std::io::Cursor::new(Vec::new());
        let session_end = self.handle_platform_signal(command, &mut reply)?;
        if let Some(rc) = reply.get_ref().last_chunk::<4>() {
            let rc = u32::from_be_bytes(*rc);
            if rc != 0 {
                anyhow::bail!("Platform command {} failed with {}", command as u32, rc);
            }
        }
        Ok(session_end)
    }

    fn transact_platform<S: Read + Write>(
        &mut self,
        command: u32,
        stream: &mut S,
    ) -> anyhow::Result<bool> {
        self.handle_regular_command_raw(command, stream)
    }
}

/// Implementation details used by [`create_simulator!`].
///
/// These re-exports let the macro expand in downstream crates without
/// requiring them to depend on (or import anything from) `tpm2-engine` or
/// `tpm2-platform-linux`. Not part of the public API.
#[doc(hidden)]
pub mod __private {
    pub use tpm2::TpmSu;
    pub use tpm2::commands::Startup;
    pub use tpm2_engine::storage::ram_storage_mock::RamStorageMock;
    pub use tpm2_platform_linux::{
        LinuxRng, LinuxTimer, PlatformCryptoProvider, platform_crypto_provider,
    };
}

/// Powers `sim` on, enables NV and sends `TPM2_Startup(TPM_SU_CLEAR)`.
///
/// # Panics
/// If any of these steps fails.
fn power_on_start_up<C: Crypto>(sim: &mut Simulator<'_, C>) {
    sim.signal_platform(SimulatorPlatformSignal::PowerOn, NO_STREAM)
        .expect("failed to power on the TPM simulator");
    sim.signal_platform(SimulatorPlatformSignal::NvOn, NO_STREAM)
        .expect("failed to enable NV of the TPM simulator");
    sim.execute(tpm2::commands::Startup {
        startup_type: tpm2::TpmSu::Clear,
    })
    .expect("TPM2_Startup(TPM_SU_CLEAR) failed");
}

/// Builds a powered-on, NV-enabled, started simulator on the crypto backend `crypto` from
/// leaked components (the TPM's RNG is `crypto_rng`, or `C::from_entropy()`).
fn new_started_simulator<C: Crypto>(
    crypto: C,
    timer: LinuxTimer,
    crypto_rng: Option<<C as Random>::Rng>,
) -> Simulator<'static, C> {
    let crypto: &'static mut C = Box::leak(Box::new(crypto));
    let storage: &'static mut RamStorageMock<NV_STORAGE_SIZE> =
        Box::leak(Box::new(RamStorageMock::new()));
    let timer: &'static mut LinuxTimer = Box::leak(Box::new(timer));
    let mut sim = Simulator::with_crypto_rng(crypto, storage, timer, crypto_rng)
        .expect("failed to create TPM simulator");
    power_on_start_up(&mut sim);
    sim
}

/// Implementation of [`create_simulator!`]. Not part of the public API.
#[doc(hidden)]
pub fn __new_simulator() -> Simulator<'static> {
    new_started_simulator(platform_crypto_provider(), LinuxTimer::new(), None)
}

/// Creates a fresh, self-contained in-process [`Simulator`] that has been
/// powered on, had NV enabled, and received `TPM2_Startup(TPM_SU_CLEAR)`.
///
/// Every invocation allocates its own crypto backend, RAM-backed NV storage
/// and timer (leaked to obtain a `'static` lifetime), so
/// simulators created by different tests — or by repeated calls of the same
/// helper — never share TPM state.
///
/// The expansion only refers to items through `$crate`, so callers need no
/// imports besides the macro itself.
#[macro_export]
macro_rules! create_simulator {
    () => {
        $crate::__new_simulator()
    };
}

/// The crypto backend of the reference simulators: OpenSSL with the C reference TPM's DRBG
/// (`tpm2_platform_linux::reference_rng`).
#[cfg(feature = "reference-rng")]
pub use tpm2_platform_linux::ReferenceCryptoProvider;

/// The virtual clock at `realtime_ms`, a virtual timer on it and the C reference TPM's DRBG
/// on the reference entropy of process `pid` at that clock.
#[cfg(feature = "reference-rng")]
fn reference_components(
    pid: u32,
    realtime_ms: u64,
) -> (
    LinuxTimer,
    <ReferenceCryptoProvider as tpm2::crypto::backend::Random>::Rng,
) {
    use tpm2_platform_linux::{ReferenceEntropy, VirtualClock, reference_rng};
    let clock = VirtualClock::new(realtime_ms);
    (
        LinuxTimer::new_virtual(clock.clone()),
        reference_rng(ReferenceEntropy::new(pid, clock)),
    )
}

#[cfg(feature = "reference-rng")]
impl Simulator<'_, ReferenceCryptoProvider> {
    /// Advances the simulator's virtual clock by `ms` milliseconds.
    ///
    /// Returns `false` (and does nothing) if the simulator runs on the wall
    /// clock, i.e. was not created by [`create_reference_simulator!`].
    pub fn advance_clock(&mut self, ms: u64) -> bool {
        self.platform.timer.advance(ms)
    }

    /// Returns the simulator to exactly the state
    /// [`create_reference_simulator!`]`(pid, realtime_ms)` gives (fresh NV,
    /// virtual clock at `realtime_ms`, the reference DRBG on the reference entropy seeded
    /// from `pid`, powered on, NV enabled and `TPM2_Startup(TPM_SU_CLEAR)` done), but
    /// reuses the simulator's components instead of leaking new ones. Use it
    /// to reset a simulator many times (e.g. once per fuzz input).
    ///
    /// # Panics
    /// If the power-on, NV enable or `TPM2_Startup` fails.
    pub fn reset_reference(&mut self, pid: u32, realtime_ms: u64) {
        let (timer, crypto_rng) = reference_components(pid, realtime_ms);
        self.restart_with(timer, crypto_rng);
    }
}

/// Implementation of [`create_reference_simulator!`]. Not part of the public API.
#[cfg(feature = "reference-rng")]
#[doc(hidden)]
pub fn __new_reference_simulator(
    pid: u32,
    realtime_ms: u64,
) -> Simulator<'static, ReferenceCryptoProvider> {
    let (timer, crypto_rng) = reference_components(pid, realtime_ms);
    new_started_simulator(ReferenceCryptoProvider {}, timer, Some(crypto_rng))
}

/// Like [`create_simulator!`], but the simulator (a `Simulator<'static,
/// ReferenceCryptoProvider>`) reproduces the randomness and
/// clock of a C reference TPM process (`tcgtpm`/`ibmswtpm2` built for
/// differential testing) with process ID `$pid` whose `_plat__RealTime()`
/// started at `$realtime_ms` milliseconds:
///
/// * the timer is a virtual clock starting at 0 ms (real time `$realtime_ms`)
///   that only moves via [`Simulator::advance_clock`];
/// * the TPM's RNG is the C reference TPM's DRBG (`tpm2_platform_linux::ReferenceRng`, which
///   also runs the reference's algorithms that consume its output) on the reference's
///   `_plat__GetEntropy()` (glibc `rand()` seeded from the real time and `$pid`).
///
/// Two simulators created with the same `$pid` and `$realtime_ms` and fed the
/// same inputs (including clock advances) produce byte-identical responses,
/// and so does the C reference process they model.
#[cfg(feature = "reference-rng")]
#[macro_export]
macro_rules! create_reference_simulator {
    ($pid:expr, $realtime_ms:expr) => {
        $crate::__new_reference_simulator($pid, $realtime_ms)
    };
}
