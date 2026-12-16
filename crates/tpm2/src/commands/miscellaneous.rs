//! TPM 2.0 Miscellaneous Management Functions Commands
//!
//! This module implements the "Miscellaneous Management Functions" commands defined in
//! **Section 26** of the TPM 2.0 Specification.
use super::{
    Command, UnmarshalCommand, try_from_entity_handle, unmarshal_handle, unmarshal_parameter,
};
use crate::{errors::TpmRc, marshal::marshal_helper, *};

/// TPM2_PP_Commands (Command)
#[doc(alias = "TPM2_PP_Commands")]
#[doc(alias = "PP_Commands_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct PPCommands {
    pub auth: Handle,
    pub set_list: TpmlCc,
    pub clear_list: TpmlCc,
}

impl Command for PPCommands {
    const CMD_CODE: TpmCc = TpmCc::PPCommands;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth)]
    }
    type Response<'a> = ();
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
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_platform))?])
    }
    fn unmarshal(&[auth]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            auth: try_from_entity_handle::<1, _>(auth)?,
            set_list: unmarshal_parameter::<1, _>(src, None)?,
            clear_list: unmarshal_parameter::<2, _>(src, None)?,
        })
    }
}

/// TPM2_SetAlgorithmSet (Command)
#[doc(alias = "TPM2_SetAlgorithmSet")]
#[doc(alias = "SetAlgorithmSet_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SetAlgorithmSet {
    pub auth_handle: Handle,
    pub algorithm_set: u32,
}

impl Command for SetAlgorithmSet {
    const CMD_CODE: TpmCc = TpmCc::SetAlgorithmSet;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth_handle)]
    }
    type Response<'a> = ();
}
impl Marshal for SetAlgorithmSet {
    const MAX_SIZE: usize = u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.algorithm_set.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for SetAlgorithmSet {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_platform))?])
    }
    fn unmarshal(
        &[auth_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth_handle: try_from_entity_handle::<1, _>(auth_handle)?,
            algorithm_set: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}
