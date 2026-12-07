pub(crate) mod attest;
pub(crate) mod nv;
pub(crate) mod random;
pub(crate) mod session;
pub(crate) mod startup;

use tpm2::errors::{Position, TpmRc};
use tpm2::{
    EntityHandle, Handle, Response, TpmHt, TpmlElement, TpmtHa, Unmarshal, UnmarshalCommand,
};

use crate::dispatch::MAX_RESPONSE_BODY;

/// Interface handle kinds validated during command unmarshaling.
#[derive(Clone, Copy)]
pub(crate) enum HandleKind {
    /// `TPMI_DH_OBJECT+`: transient (`0x80`), persistent (`0x81`), or `TPM_RH_NULL`.
    DhObjectOrNull,
    /// `TPMI_RH_PROVISION`: `TPM_RH_OWNER` or `TPM_RH_PLATFORM`.
    RhProvision,
    /// `TPMI_RH_NV_INDEX`: NV Index handle (`0x01`).
    RhNvIndex,
    /// `TPMI_RH_NV_AUTH`: `TPM_RH_OWNER`, `TPM_RH_PLATFORM`, or NV Index (`0x01`).
    RhNvAuth,
}

/// Validates that `handle` matches `kind`, returning `TPM_RC_VALUE + pos` otherwise.
pub(crate) fn check_handle(handle: Handle, kind: HandleKind, pos: Position) -> Result<(), TpmRc> {
    let ok = match kind {
        HandleKind::DhObjectOrNull => {
            handle == Handle::RH_NULL
                || matches!(
                    handle.handle_type(),
                    Some(TpmHt::Transient | TpmHt::Persistent)
                )
        }
        HandleKind::RhProvision => handle == Handle::RH_OWNER || handle == Handle::RH_PLATFORM,
        HandleKind::RhNvIndex => handle.handle_type() == Some(TpmHt::NVIndex),
        HandleKind::RhNvAuth => {
            handle == Handle::RH_OWNER
                || handle == Handle::RH_PLATFORM
                || handle.handle_type() == Some(TpmHt::NVIndex)
        }
    };
    if ok {
        Ok(())
    } else {
        Err(TpmRc::VALUE.with(pos))
    }
}

/// Unmarshals `N` 4-byte handles from the start of a command body (after
/// `CommandHeader`) and classifies each into an [`EntityHandle`].
pub(crate) fn unmarshal_handles<const N: usize>(
    src: &mut &[u8],
) -> Result<[EntityHandle<'static>; N], TpmRc> {
    let mut out = [EntityHandle::NULL; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let h = Handle::unmarshal(src).map_err(|e| e.with(Position::handle((i + 1) as u8)))?;
        *slot = match h.handle_type() {
            Some(TpmHt::Transient | TpmHt::Persistent) => EntityHandle::Empty(h),
            Some(TpmHt::NVIndex) => EntityHandle::Digest(h, TpmtHa::DEFAULT),
            _ => EntityHandle::Handle(h),
        };
    }
    Ok(out)
}

/// Unmarshals a command from its handles and parameter area, rejecting trailing
/// bytes with [`TpmRc::SIZE`].
pub(crate) fn unmarshal_command<'a, C: UnmarshalCommand<'a>>(
    handles: &C::HandleArray<EntityHandle<'a>>,
    mut params: &'a [u8],
) -> Result<C, TpmRc> {
    let cmd = C::unmarshal(handles, &mut params)?;
    if !params.is_empty() {
        return Err(TpmRc::SIZE.to_rc());
    }
    Ok(cmd)
}

/// Marshals a zero-handle response's parameter area into `dst`, returning the
/// number of bytes written.
pub(crate) fn marshal_response<R, const N: usize>(
    rsp: &R,
    dst: &mut [u8; MAX_RESPONSE_BODY],
) -> usize
where
    R: Response<Handle = (), MaxBuffer = [u8; N]>,
{
    const { assert!(N <= MAX_RESPONSE_BODY, "response exceeds MAX_RESPONSE_SIZE") };
    rsp.marshal(dst.first_chunk_mut::<N>().unwrap())
}
