pub(crate) mod random;
pub(crate) mod startup;

use tpm2::errors::TpmRc;
use tpm2::{CommandHandles, Response, UnmarshalCommand};

use crate::dispatch::MAX_RESPONSE_BODY;

/// Unmarshals a zero-handle command's parameter area and rejects trailing bytes.
pub(crate) fn unmarshal_command<'a, C: UnmarshalCommand<'a>>(
    mut params: &'a [u8],
) -> Result<C, TpmRc> {
    const { assert!(C::Handles::NUM_HANDLES == 0, "command expects handles") };
    // TODO(https://github.com/tpm-rs/tpm-rs/issues/337): Distinguish truncated
    // input (`TPM_RC_INSUFFICIENT`), bad selectors (`TPM_RC_VALUE`), and
    // oversized buffers (`TPM_RC_SIZE`) once `tpm2::errors::UnmarshalError`
    // carries more detail.
    let cmd = C::unmarshal_command(&[], &mut params).map_err(|_| TpmRc::INSUFFICIENT.to_rc())?;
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
