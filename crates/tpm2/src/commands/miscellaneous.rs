//! TPM 2.0 Miscellaneous Management Functions Commands
//!
//! This module implements the "Miscellaneous Management Functions" commands defined in
//! **Section 26** of the TPM 2.0 Specification.
//!
//! These commands provide administrative operations such as controlling physical presence
//! commands and setting algorithm sets.
//!
//! Each command includes its corresponding request parameters, handle list,
//! response parameters, and [`Command`] trait implementation.
use super::{Command, UnmarshalCommand};
use crate::{errors::UnmarshalError, marshal::marshal_helper, *};

/// [TPM2.0 1.83] 26.2 TPM2_PP_Commands (Command)
#[doc(alias = "TPM2_PP_Commands")]
#[doc(alias = "PP_Commands_In")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct PPCommands {
    pub auth: Handle,
    pub set_list: TpmlCc,
    pub clear_list: TpmlCc,
}

impl Command for PPCommands {
    const CMD_CODE: TpmCc = TpmCc::PPCommands;
    type Handles = [EntityHandle<'static>; 1];
    type Response<'a> = ();
    fn handles(&self) -> Self::Handles {
        [EntityHandle::Handle(self.auth)]
    }
}
impl Marshal for PPCommands {
    const MAX_SIZE: usize = TpmlCc::MAX_SIZE + TpmlCc::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.set_list, dst, 0);
        marshal_helper(&self.clear_list, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for PPCommands {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[auth] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            auth: auth.try_into()?,
            set_list: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            clear_list: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
        })
    }
}

/// [TPM2.0 1.83] 26.3 TPM2_SetAlgorithmSet (Command)
#[doc(alias = "TPM2_SetAlgorithmSet")]
#[doc(alias = "SetAlgorithmSet_In")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct SetAlgorithmSet {
    pub auth_handle: Handle,
    pub algorithm_set: u32,
}

impl Command for SetAlgorithmSet {
    const CMD_CODE: TpmCc = TpmCc::SetAlgorithmSet;
    type Handles = [EntityHandle<'static>; 1];
    type Response<'a> = ();
    fn handles(&self) -> Self::Handles {
        [EntityHandle::Handle(self.auth_handle)]
    }
}
impl Marshal for SetAlgorithmSet {
    const MAX_SIZE: usize = u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.algorithm_set.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for SetAlgorithmSet {
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[auth_handle] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            auth_handle: auth_handle.try_into()?,
            algorithm_set: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
        })
    }
}
