use crate::ClientError;
use crate::sessions::{AuthError, AuthorizationArea, CommandData, ResponseData};
use tpm2::errors::UnmarshalError;
use tpm2::*;

//
// Command parameters and responses can include up to ML-DSA-87 signatures
// (4627 bytes), round the buffer size to the next power of two.
//

/// Maximum buffer size for sending TPM commands.
pub const CMD_BUFFER_SIZE: usize = 8192;

/// Maximum buffer size for receiving TPM responses.
pub const RESP_BUFFER_SIZE: usize = 8192;

/// Marshals a full command, returning the number of bytes written to `dst`.
///
/// This includes:
/// - the [`CommandHeader`]
/// - the [`Handle`]s
/// - the [`AuthorizationArea`] (if present)
/// - the [`Command`]'s parameters
///
/// ## Compile-time checks
///
/// This function checks that the destination buffer is large enough to hold
/// the largest possible marshaled command. If too big of a command is used,
/// the function will fail during monomorphization time.
///
/// ```compile_fail,E0080
/// # use tpm2_client::protocol::{CMD_BUFFER_SIZE, marshal_command};
/// # use tpm2::*;
/// struct TooBig([u8; CMD_BUFFER_SIZE]);
///
/// # impl Command for TooBig {
/// #     const CMD_CODE: TpmCc = TpmCc::new(0);
/// #     const NUM_HANDLES: usize = 0;
/// #     type HandleArray<T> = [T; 0];
/// #     fn handles(&self) -> [EntityHandle<'_>; 0] {
/// #         []
/// #     }
/// #     type Response<'a> = ();
/// # }
/// impl Marshal for TooBig {
///     const MAX_SIZE: usize = CMD_BUFFER_SIZE;
///     type MaxBuffer = [u8; CMD_BUFFER_SIZE];
///     fn marshal(&self, dst: &mut Self::MaxBuffer) -> usize {
///         dst.copy_from_slice(&self.0);
///         CMD_BUFFER_SIZE
///     }
/// }
///
/// let mut buf = [0u8; CMD_BUFFER_SIZE];
/// let cmd = TooBig([0; CMD_BUFFER_SIZE]);
/// // Fails to compile, raising "command is too big for buffer".
/// marshal_command(&cmd, &mut (), &mut buf);
/// ```
pub fn marshal_command<C: Command<MaxBuffer = [u8; N]>, const N: usize>(
    cmd: &C,
    cmd_sessions: &mut impl AuthorizationArea,
    dst: &mut [u8; CMD_BUFFER_SIZE],
) -> Result<usize, AuthError> {
    const {
        let max_size = CommandHeader::MAX_SIZE
            + C::NUM_HANDLES * Handle::MAX_SIZE
            + (u32::MAX_SIZE + 3 * TpmsAuthCommand::MAX_SIZE)
            + C::MAX_SIZE;
        assert!(max_size <= CMD_BUFFER_SIZE, "command is too big for buffer");
    };

    // The sessions (via cpHash) depend on the parameters, so marshal the
    // parameters first, into the end of the buffer. The check above ensures
    // that everything before them fits in the rest of the buffer.
    let (remaining_buf, params_buf): (_, &mut [u8; N]) = dst.split_last_chunk_mut().unwrap();
    let params_size = cmd.marshal(params_buf);
    let mut remaining_buf: &mut [u8] = remaining_buf;

    // Don't marshal the header until later, but increment bytes_written.
    let header_buf: &mut [u8; CommandHeader::MAX_SIZE];
    (header_buf, remaining_buf) = remaining_buf.split_first_chunk_mut().unwrap();
    let mut bytes_written = CommandHeader::MAX_SIZE;

    // Marshal Handles
    let handles = cmd.handles();
    for handle in handles.as_ref() {
        let handle_buf: &mut [u8; Handle::MAX_SIZE];
        (handle_buf, remaining_buf) = remaining_buf.split_first_chunk_mut().unwrap();
        bytes_written += handle.handle().marshal(handle_buf);
    }

    // Marshal Sessions
    if cmd_sessions.tag() == TpmiStCommandTag::Sessions {
        // Don't marshal auth_size until later, but increment bytes_written.
        let auth_size_buf: &mut [u8; u32::MAX_SIZE];
        (auth_size_buf, remaining_buf) = remaining_buf.split_first_chunk_mut().unwrap();
        bytes_written += u32::MAX_SIZE;

        let auth_buf: &mut [u8; 3 * TpmsAuthCommand::MAX_SIZE] =
            remaining_buf.first_chunk_mut().unwrap();
        let cmd_data = CommandData {
            code: C::CMD_CODE,
            handles: handles.as_ref(),
            params: &params_buf[..params_size],
        };
        let auth_size = cmd_sessions.marshal_auth_commands(&cmd_data, auth_buf)?;
        bytes_written += auth_size;

        (auth_size as u32).marshal(auth_size_buf);
    }

    // Marshal the header after we've computed the total bytes written.
    let params_offset = bytes_written;
    bytes_written += params_size;
    CommandHeader {
        tag: cmd_sessions.tag(),
        size: bytes_written as u32,
        code: C::CMD_CODE,
    }
    .marshal(header_buf);

    // Move the Parameters down to directly follow the handles and sessions.
    let params_start = CMD_BUFFER_SIZE - N;
    dst.copy_within(params_start..params_start + params_size, params_offset);
    Ok(bytes_written)
}

/// Unmarshals a full response from `src`.
///
/// This includes validating:
/// - the [`ResponseHeader`]
/// - [`TpmRc`](tpm2::errors::TpmRc) status
/// - [`TpmiStCommandTag`] session tag
/// - the response [`Handle`]s
/// - the [`AuthorizationArea`] responses (if present), for the command
///   `cmd_code`
/// - the `parameterSize` and response parameters
pub fn unmarshal_response<'a, R: UnmarshalResponse<'a>, E>(
    cmd_code: TpmCc,
    cmd_sessions: &mut impl AuthorizationArea,
    src: &'a [u8],
) -> Result<R, ClientError<E>> {
    let mut remaining = src;

    let resp_header = ResponseHeader::unmarshal(&mut remaining)?;
    resp_header.rc?;

    if resp_header.size as usize != src.len() {
        return Err(ClientError::InvalidResponseSize);
    }
    if resp_header.tag != cmd_sessions.tag() {
        return Err(ClientError::UnexpectedTag);
    }

    // Unmarshal Handle
    let rsp_handle = R::Handle::unmarshal(&mut remaining)?;

    // If sessions are present, split `remaining` into parameters and sessions.
    let sessions: &[u8];
    if resp_header.tag == TpmiStCommandTag::Sessions {
        let param_size = u32::unmarshal(&mut remaining)? as usize;
        (remaining, sessions) = remaining
            .split_at_checked(param_size)
            .ok_or(UnmarshalError::Insufficient)?;
    } else {
        sessions = &[];
    }

    // Unmarshal and validate Sessions before the parameters, so that only
    // authenticated parameters are unmarshaled, and the sessions take the
    // new nonceTPM even if the parameters then fail to unmarshal.
    let rsp_data = ResponseData {
        code: cmd_code,
        params: remaining,
    };
    cmd_sessions.validate_auth_responses(&rsp_data, sessions)?;

    // Unmarshal Parameters
    let resp = R::unmarshal(rsp_handle, &mut remaining)?;
    if !remaining.is_empty() {
        return Err(ClientError::TrailingBytes);
    }
    Ok(resp)
}
