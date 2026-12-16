//! TPM 2.0 Context Management Commands
//!
//! This module implements the "Context Management" commands defined in
//! **Section 28** of the TPM 2.0 Specification.
use super::{
    Command, Response, UnmarshalCommand, UnmarshalResponse, try_from_entity_handle,
    unmarshal_handle, unmarshal_parameter,
};
use crate::{
    errors::{TpmRc, UnmarshalError},
    *,
};

/// TPM2_ContextSave (Command)
#[doc(alias = "TPM2_ContextSave")]
#[doc(alias = "ContextSave_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ContextSave {
    /// Handle of the session, transient object, or sequence to save.
    ///
    /// `TPM2_ContextSave` forbids sessions (`TPM_ST_NO_SESSIONS`), so its Name
    /// is never hashed; [`Command::handles`] always reports
    /// [`EntityHandle::Handle`] and [`UnmarshalCommand::unmarshal`]
    /// discards the Name.
    pub save_handle: Handle,
}
/// TPM2_ContextSave (Response)
#[doc(alias = "ContextSave_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ContextSaveRsp<'a> {
    pub context: TpmsContext<'a>,
}

impl Command for ContextSave {
    const CMD_CODE: TpmCc = TpmCc::ContextSave;
    const NUM_HANDLES: usize = 1;
    type HandleArray<T> = [T; 1];
    fn handles(&self) -> [EntityHandle<'_>; 1] {
        [EntityHandle::Handle(self.save_handle)]
    }
    type Response<'a> = ContextSaveRsp<'a>;
}
impl Marshal for ContextSave {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalCommand<'a> for ContextSave {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 1], TpmRc> {
        Ok([unmarshal_handle::<1>(src, Some(Handle::validate_context))?])
    }
    fn unmarshal(&[save_handle]: &[EntityHandle<'a>; 1], _: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            save_handle: save_handle.handle(),
        })
    }
}

impl Response for ContextSaveRsp<'_> {
    type Handle = ();
    fn handle(&self) {}
}
impl Marshal for ContextSaveRsp<'_> {
    const MAX_SIZE: usize = TpmsContext::MAX_SIZE;
    type MaxBuffer = [u8; ContextSaveRsp::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.context.marshal(dst)
    }
}
impl<'a> UnmarshalResponse<'a> for ContextSaveRsp<'a> {
    fn unmarshal((): (), src: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self {
            context: Unmarshal::unmarshal(src)?,
        })
    }
}

/// TPM2_ContextLoad (Command)
#[doc(alias = "TPM2_ContextLoad")]
#[doc(alias = "ContextLoad_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ContextLoad<'a> {
    pub context: TpmsContext<'a>,
}
/// TPM2_ContextLoad (Response)
#[doc(alias = "ContextLoad_Out")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct ContextLoadRsp {
    pub loaded_handle: Handle,
}

impl Command for ContextLoad<'_> {
    const CMD_CODE: TpmCc = TpmCc::ContextLoad;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = ContextLoadRsp;
}
impl Marshal for ContextLoad<'_> {
    const MAX_SIZE: usize = TpmsContext::MAX_SIZE;
    type MaxBuffer = [u8; ContextLoad::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.context.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for ContextLoad<'a> {
    fn unmarshal_handles(_: &mut &'a [u8]) -> Result<[Handle; 0], TpmRc> {
        Ok([])
    }
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            context: unmarshal_parameter::<1, _>(src, None)?,
        })
    }
}

impl Response for ContextLoadRsp {
    type Handle = Handle;
    fn handle(&self) -> Handle {
        self.loaded_handle
    }
}
impl Marshal for ContextLoadRsp {
    const MAX_SIZE: usize = 0;
    type MaxBuffer = [u8; 0];
    fn marshal(&self, _: &mut Self::MaxBuffer) -> usize {
        0
    }
}
impl<'a> UnmarshalResponse<'a> for ContextLoadRsp {
    fn unmarshal(loaded_handle: Handle, _: &mut &'a [u8]) -> Result<Self, UnmarshalError> {
        Ok(Self { loaded_handle })
    }
}

/// TPM2_FlushContext (Command)
#[doc(alias = "TPM2_FlushContext")]
#[doc(alias = "FlushContext_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct FlushContext {
    pub flush_handle: Handle,
}

impl Command for FlushContext {
    const CMD_CODE: TpmCc = TpmCc::FlushContext;
    const NUM_HANDLES: usize = 0;
    type HandleArray<T> = [T; 0];
    fn handles(&self) -> [EntityHandle<'_>; 0] {
        []
    }
    type Response<'a> = ();
}
impl Marshal for FlushContext {
    const MAX_SIZE: usize = Handle::MAX_SIZE;
    type MaxBuffer = [u8; Self::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.flush_handle.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for FlushContext {
    fn unmarshal_handles(_: &mut &'a [u8]) -> Result<[Handle; 0], TpmRc> {
        Ok([])
    }
    fn unmarshal(&[]: &[EntityHandle<'a>; 0], src: &mut &'a [u8]) -> Result<Self, TpmRc> {
        Ok(Self {
            // `flushHandle` is a `TPMI_DH_CONTEXT` command parameter (not a
            // handle), so its handle type is validated here.
            flush_handle: unmarshal_parameter::<1, _>(src, Some(Handle::validate_context))?,
        })
    }
}

/// TPM2_EvictControl (Command)
#[doc(alias = "TPM2_EvictControl")]
#[doc(alias = "EvictControl_In")]
#[derive(Clone, Copy, PartialEq, Debug, Eq)]
pub struct EvictControl<'a> {
    pub auth: Handle,
    pub object_handle: ObjectHandle<'a>,
    pub persistent_handle: Handle,
}

impl Command for EvictControl<'_> {
    const CMD_CODE: TpmCc = TpmCc::EvictControl;
    const NUM_HANDLES: usize = 2;
    type HandleArray<T> = [T; 2];
    fn handles(&self) -> [EntityHandle<'_>; 2] {
        [EntityHandle::Handle(self.auth), self.object_handle.into()]
    }
    type Response<'a> = ();
}
impl Marshal for EvictControl<'_> {
    const MAX_SIZE: usize = Handle::MAX_SIZE;
    type MaxBuffer = [u8; EvictControl::MAX_SIZE];
    fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
        self.persistent_handle.marshal(dst)
    }
}
impl<'a> UnmarshalCommand<'a> for EvictControl<'a> {
    fn unmarshal_handles(src: &mut &'a [u8]) -> Result<[Handle; 2], TpmRc> {
        Ok([
            unmarshal_handle::<1>(src, Some(Handle::validate_provision))?,
            unmarshal_handle::<2>(src, Some(Handle::validate_object))?,
        ])
    }
    fn unmarshal(
        &[auth, object_handle]: &[EntityHandle<'a>; 2],
        src: &mut &'a [u8],
    ) -> Result<Self, TpmRc> {
        Ok(Self {
            auth: try_from_entity_handle::<1, _>(auth)?,
            object_handle: try_from_entity_handle::<2, _>(object_handle)?,
            // `persistentHandle` is a `TPMI_DH_PERSISTENT` command parameter (not
            // a handle), so its range is validated here.
            persistent_handle: unmarshal_parameter::<1, _>(src, Some(Handle::validate_persistent))?,
        })
    }
}
