pub(crate) mod policy;
pub(crate) mod random;
pub(crate) mod session_stub;
pub(crate) mod startup;

use tpm2::errors::TpmRc;
use tpm2::{EntityHandle, Response, UnmarshalCommand};

use crate::dispatch::MAX_RESPONSE_BODY;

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
