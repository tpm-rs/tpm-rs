pub(crate) mod activate_credential;
pub(crate) mod certify;
pub(crate) mod certify_creation;
pub(crate) mod clock;
pub(crate) mod context_load;
pub(crate) mod context_save;
pub(crate) mod create;
pub(crate) mod create_primary;
pub(crate) mod crypto_ops;
pub(crate) mod da;
pub(crate) mod evict_control;
pub(crate) mod flush_context;
pub(crate) mod get_capability;
pub(crate) mod get_session_audit_digest;
pub(crate) mod get_test_result;
pub(crate) mod hierarchy;
pub(crate) mod import;
pub(crate) mod load;
pub(crate) mod load_external;
pub(crate) mod make_credential;
pub(crate) mod nv;
pub(crate) mod nv_certify;
pub(crate) mod pcr;
pub(crate) mod policy_auth_value;
pub(crate) mod policy_authorize;
pub(crate) mod policy_command_code;
pub(crate) mod policy_get_digest;
pub(crate) mod policy_nv;
pub(crate) mod policy_or;
pub(crate) mod policy_password;
pub(crate) mod policy_pcr;
pub(crate) mod policy_restart;
pub(crate) mod policy_secret;
pub(crate) mod policy_signed;
pub(crate) mod quote;
pub(crate) mod random;
pub(crate) mod read_public;
pub(crate) mod self_test;
pub(crate) mod sign_digest;
pub(crate) mod start_auth_session;
pub(crate) mod startup;
pub(crate) mod test_parms;

use tpm2::errors::TpmRc;
use tpm2::{EntityHandle, Handle, Response, TpmHt, TpmlElement, TpmtHa, UnmarshalCommand};

use crate::dispatch::MAX_RESPONSE_BODY;

/// Converts unmarshaled [`Handle`]s into [`EntityHandle`]s for command
/// parameter unmarshaling.
pub(crate) fn to_entity_handles<const N: usize>(
    handles: [Handle; N],
) -> [EntityHandle<'static>; N] {
    handles.map(|h| match h.handle_type() {
        Some(TpmHt::Transient | TpmHt::Persistent) => EntityHandle::Empty(h),
        Some(TpmHt::NVIndex) => EntityHandle::Digest(h, TpmtHa::DEFAULT),
        _ => EntityHandle::Handle(h),
    })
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
