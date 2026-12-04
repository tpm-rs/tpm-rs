//! TPM 2.0 Command Audit Commands
//!
//! This module implements the "Command Audit" commands defined in
//! **Section 21** of the TPM 2.0 Specification.
//!
//! These commands provide a mechanism for configuring the audit status
//! for individual command codes.
//!
//! Each command includes its corresponding request parameters, handle list,
//! response parameters, and [`Command`] trait implementation.
use super::{Command, UnmarshalCommand};
use crate::{errors::UnmarshalError, marshal::marshal_helper, *};

/// [TPM2.0 1.83] 21.2 TPM2_SetCommandCodeAuditStatus (Command)
#[doc(alias = "TPM2_SetCommandCodeAuditStatus")]
#[doc(alias = "SetCommandCodeAuditStatus_In")]
#[derive(Clone, Copy, PartialEq, Debug, Default, Eq)]
pub struct SetCommandCodeAuditStatus {
    pub auth: Handle,
    pub audit_alg: Option<TpmiAlgHash>,
    pub set_list: TpmlCc,
    pub clear_list: TpmlCc,
}

impl Command for SetCommandCodeAuditStatus {
    const CMD_CODE: TpmCc = TpmCc::SetCommandCodeAuditStatus;
    type Handles = [EntityHandle<'static>; 1];
    type Response<'a> = ();
    fn handles(&self) -> Self::Handles {
        [EntityHandle::Handle(self.auth)]
    }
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
    fn unmarshal_command(
        handles: &[EntityHandle<'a>],
        src: &mut &'a [u8],
    ) -> Result<Self, UnmarshalError> {
        let &[auth] = handles else {
            return Err(UnmarshalError::INSUFFICIENT);
        };
        Ok(Self {
            auth: auth.try_into()?,
            audit_alg: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(1))?,
            set_list: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(2))?,
            clear_list: Unmarshal::unmarshal(src).map_err(|e| e.in_parameter(3))?,
        })
    }
}
