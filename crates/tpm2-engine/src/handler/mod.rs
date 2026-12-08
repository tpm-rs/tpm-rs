pub(crate) mod pcr;
pub(crate) mod random;
pub(crate) mod startup;

use tpm2::errors::{Position, TpmRc};
use tpm2::{EntityHandle, Handle, Response, TpmHt, Unmarshal, UnmarshalCommand};

use crate::dispatch::MAX_RESPONSE_BODY;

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
