//! TPM 2.0 Dictionary Attack Functions Commands
//!
//! This module implements the "Dictionary Attack Functions" commands defined in
//! **Section 25** of the TPM 2.0 Specification.
use super::{
    Command, UnmarshalCommand, try_from_entity_handle, unmarshal_handle, unmarshal_parameter,
};
use crate::{errors::TpmRc, marshal::marshal_helper, *};

/// TPM2_DictionaryAttackLockReset (Command)
#[doc(alias = "TPM2_DictionaryAttackLockReset")]
#[doc(alias = "DictionaryAttackLockReset_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct DictionaryAttackLockReset {
    pub lock_handle: Handle,
}

impl Command for DictionaryAttackLockReset {
    const CMD_CODE: TpmCc = TpmCc::DictionaryAttackLockReset;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.lock_handle)]
    }
    type Response<'a> = ();
}
impl Marshal for DictionaryAttackLockReset {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for DictionaryAttackLockReset {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_lockout))?])
    }
    fn unmarshal(&[lock_handle]: &[EntityHandle<'a>; 1], _: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            lock_handle: try_from_entity_handle::<1, _>(lock_handle)?,
        })
    }
}

/// TPM2_DictionaryAttackParameters (Command)
#[doc(alias = "TPM2_DictionaryAttackParameters")]
#[doc(alias = "DictionaryAttackParameters_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct DictionaryAttackParameters {
    pub lock_handle: Handle,
    pub new_max_tries: u32,
    pub new_recovery_time: u32,
    pub lockout_recovery: u32,
}

impl Command for DictionaryAttackParameters {
    const CMD_CODE: TpmCc = TpmCc::DictionaryAttackParameters;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.lock_handle)]
    }
    type Response<'a> = ();
}
impl Marshal for DictionaryAttackParameters {
    const MAX_SIZE: usize = u32::MAX_SIZE + u32::MAX_SIZE + u32::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.new_max_tries, dst, 0);
        let count = marshal_helper(&self.new_recovery_time, dst, count);
        marshal_helper(&self.lockout_recovery, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for DictionaryAttackParameters {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_lockout))?])
    }
    fn unmarshal(
        &[lock_handle]: &[EntityHandle<'a>; 1],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            lock_handle: try_from_entity_handle::<1, _>(lock_handle)?,
            new_max_tries: unmarshal_parameter::<1, _>(src, None)?,
            new_recovery_time: unmarshal_parameter::<2, _>(src, None)?,
            lockout_recovery: unmarshal_parameter::<3, _>(src, None)?,
        })
    }
}
