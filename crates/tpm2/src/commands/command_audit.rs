//! TPM 2.0 Command Audit Commands
//!
//! This module implements the "Command Audit" commands defined in
//! **Section 21** of the TPM 2.0 Specification.
use super::{
    Command, UnmarshalCommand, try_from_entity_handle, unmarshal_handle, unmarshal_parameter,
};
use crate::{errors::TpmRc, marshal::marshal_helper, *};

/// TPM2_SetCommandCodeAuditStatus (Command)
#[doc(alias = "TPM2_SetCommandCodeAuditStatus")]
#[doc(alias = "SetCommandCodeAuditStatus_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct SetCommandCodeAuditStatus {
    pub auth: Handle,
    pub audit_alg: Option<TpmiAlgHash>,
    pub set_list: TpmlCc,
    pub clear_list: TpmlCc,
}

impl Command for SetCommandCodeAuditStatus {
    const CMD_CODE: TpmCc = TpmCc::SetCommandCodeAuditStatus;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.auth)]
    }
    type Response<'a> = ();
}
impl Marshal for SetCommandCodeAuditStatus {
    const MAX_SIZE: usize = <Option<TpmiAlgHash>>::MAX_SIZE + TpmlCc::MAX_SIZE + TpmlCc::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        let count = marshal_helper(&self.audit_alg, dst, 0);
        let count = marshal_helper(&self.set_list, dst, count);
        marshal_helper(&self.clear_list, dst, count)
    }
}
impl<'a> UnmarshalCommand<'a> for SetCommandCodeAuditStatus {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(
            src,
            Some(Handle::validate_provision),
        )?])
    }
    fn unmarshal(&[auth]: &[EntityHandle<'a>; 1], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            auth: try_from_entity_handle::<1, _>(auth)?,
            audit_alg: unmarshal_parameter::<1, _>(src, None)?,
            set_list: unmarshal_parameter::<2, _>(src, None)?,
            clear_list: unmarshal_parameter::<3, _>(src, None)?,
        })
    }
}
