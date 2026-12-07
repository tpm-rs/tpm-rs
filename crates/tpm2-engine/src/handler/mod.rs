pub(crate) mod activate_credential;
pub(crate) mod attest;
pub(crate) mod certify;
pub(crate) mod get_session_audit_digest;
pub(crate) mod make_credential;
pub(crate) mod quote;
pub(crate) mod random;
pub(crate) mod startup;

use tpm2::errors::{Position, TpmRc};
use tpm2::{EntityHandle, Handle, Response, TpmHt, Unmarshal, UnmarshalCommand};

use crate::dispatch::MAX_RESPONSE_BODY;

/// Interface handle type constraints checked before command unmarshaling
/// (Part 2, Section 9, Tables 44–61).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HandleKind {
    /// `TPMI_DH_OBJECT`: transient (`0x80xxxxxx`) or persistent (`0x81xxxxxx`).
    DhObject,
    /// `TPMI_DH_OBJECT+`: [`HandleKind::DhObject`] or `TPM_RH_NULL`.
    DhObjectOrNull,
    /// `TPMI_RH_ENDORSEMENT`: `TPM_RH_ENDORSEMENT` only.
    RhEndorsement,
    /// `TPMI_SH_HMAC`: HMAC session (`0x02xxxxxx`).
    ShHmac,
}

/// Validates that `handle` satisfies `kind`, returning `TPM_RC_VALUE + pos`
/// otherwise (matching TCG reference handle unmarshaling).
pub(crate) fn check_handle(handle: Handle, kind: HandleKind, pos: Position) -> Result<(), TpmRc> {
    let valid = match kind {
        HandleKind::DhObject => {
            matches!(
                handle.handle_type(),
                Some(TpmHt::Transient | TpmHt::Persistent)
            )
        }
        HandleKind::DhObjectOrNull => {
            handle == Handle::RH_NULL
                || matches!(
                    handle.handle_type(),
                    Some(TpmHt::Transient | TpmHt::Persistent)
                )
        }
        HandleKind::RhEndorsement => handle == Handle::RH_ENDORSEMENT,
        HandleKind::ShHmac => matches!(handle.handle_type(), Some(TpmHt::HMACSession)),
    };
    if !valid {
        return Err(TpmRc::VALUE.with(pos));
    }
    Ok(())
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
