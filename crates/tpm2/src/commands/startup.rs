//! TPM 2.0 Start-up Commands
//!
//! This module implements the "Start-up" commands defined in
//! **Section 9** of the TPM 2.0 Specification.
//!
//! These commands manage the TPM initialization state, startup types (Clear vs State),
//! and ordered shutdown processes.
//!
//! Each command includes its corresponding request parameters, handle list,
//! response parameters, and [`Command`] trait implementation.

use super::{Command, UnmarshalCommand, unmarshal_parameter};
use crate::{errors::TpmRc, *};

/// [TPM2.0 1.83] 9.2 _TPM_Init
///
/// Hardware indication / architectural platform signal sent by the platform
/// to reset the TPM (power-on, reset, or restart). Not transmitted as an over-the-wire command.
pub struct Init {}

/// [TPM2.0 1.83] 9.3 TPM2_Startup (Command)
#[doc(alias = "TPM2_Startup")]
#[doc(alias = "Startup_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Startup {
    pub startup_type: TpmSu,
}
impl Command for Startup {
    const CMD_CODE: TpmCc = TpmCc::Startup;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = ();
}
impl Marshal for Startup {
    const MAX_SIZE: usize = TpmSu::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.startup_type.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for Startup {
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            startup_type: unmarshal_parameter::<1, _>(src)?,
        })
    }
}

/// TPM2_Shutdown (Command)
#[doc(alias = "TPM2_Shutdown")]
#[doc(alias = "Shutdown_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct Shutdown {
    pub shutdown_type: TpmSu,
}

impl Command for Shutdown {
    const CMD_CODE: TpmCc = TpmCc::Shutdown;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = ();
}
impl Marshal for Shutdown {
    const MAX_SIZE: usize = TpmSu::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.shutdown_type.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for Shutdown {
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            shutdown_type: unmarshal_parameter::<1, _>(src)?,
        })
    }
}
