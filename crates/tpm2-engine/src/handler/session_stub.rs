//! `TPM2_StartAuthSession` (TPM 2.0 Part 3, Section 11.1) and
//! `TPM2_FlushContext` (Section 28.4).
//!
//! TODO: Upstream may be implementing these with the rest of session support
//! (HMAC sessions, salted and bound sessions, parameter encryption). This is
//! only the policy session subset; reconcile the two then.

use tpm2::commands::{FlushContext, StartAuthSession, responses};
use tpm2::crypto::Rng;
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Locality, Marshal, Response, Tpm2bNonce, TpmHt, TpmSe, TpmiAlgCipherMode, TpmiAlgSymMode,
    TpmtSymDef,
};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::hack::{self, DigestBytes, HackSession};
use crate::handler::unmarshal_command;
use crate::platform::Platform;
use crate::policy::PolicyState;
use crate::session_shim::SessionKind;

/// The minimum `nonceCaller` size (TPM 2.0 Part 3, Section 11.1).
const MIN_NONCE_SIZE: usize = 16;

/// Handles `TPM2_StartAuthSession`, for policy and trial policy sessions.
///
/// HACK(DNM): `tpmKey` and `bind` are hard-coded to `TPM_RH_NULL`
/// ([`hack::NO_ENTITY`]), so every session is unsalted and unbound, and has
/// no `sessionKey`. Salted and bound sessions (the salt decryption, the
/// checks of `tpmKey` and `bind`, and `sessionKey := KDFa(authHash,
/// bind.authValue || salt, "ATH", nonceTPM, nonceCaller, digestBits)`) need
/// upstream's objects and entity authValues.
pub(crate) fn start_auth_session<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: StartAuthSession<'_> = unmarshal_command(&[hack::NO_ENTITY, hack::NO_ENTITY], params)?;
    let auth_hash = cmd.auth_hash;
    let nonce_caller = cmd.nonce_caller.as_slice();
    if !(MIN_NONCE_SIZE..=auth_hash.digest_size()).contains(&nonce_caller.len()) {
        return Err(TpmRc::SIZE.with(Position::parameter(1)));
    }

    // A salt needs a `tpmKey` to decrypt it.
    if !cmd.encrypted_salt.as_slice().is_empty() {
        return Err(TpmRc::VALUE.with(Position::parameter(2)));
    }

    // Parameter encryption must use CFB mode (or XOR).
    if let Some(TpmtSymDef::Obj(def)) = cmd.symmetric
        && def.mode != Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb))
    {
        return Err(TpmRc::MODE.with(Position::parameter(4)));
    }
    // ATTN: Parameter encryption is upstream's common session code, so
    // `symmetric` isn't kept yet.

    let trial = match cmd.session_type {
        TpmSe::Policy => false,
        TpmSe::Trial => true,
        // ATTN: HMAC sessions are upstream's common session code, and
        // `SessionKind` doesn't have them yet.
        TpmSe::HMAC => return Err(TpmRc::VALUE.with(Position::parameter(3))),
    };

    // nonceTPM is the size of nonceCaller (`SessionCreate()`).
    let mut nonce_tpm = DigestBytes::zeroed(nonce_caller.len()).ok_or(TpmRc::FAILURE)?;
    engine
        .state
        .rng
        .fill_bytes(nonce_tpm.as_mut_slice())
        .map_err(|_| TpmRc::FAILURE)?;

    let policy = PolicyState::new(auth_hash, trial, hack::time(), hack::time_epoch());
    // ATTN: This overwrites any session already started, instead of failing
    // with `TPM_RC_SESSION_HANDLES` or `TPM_RC_SESSION_MEMORY`.
    let session_handle = hack::add_session(
        engine.state,
        HackSession {
            kind: SessionKind::Policy(policy),
            nonce_tpm: nonce_tpm.clone(),
        },
    );

    let rsp = responses::StartAuthSession {
        session_handle,
        nonce_tpm: Tpm2bNonce::new(nonce_tpm.as_slice()).ok_or(TpmRc::FAILURE)?,
    };
    // `handler::marshal_response` only does responses without a handle.
    let (handle, rest) = rsp_body.split_first_chunk_mut().unwrap();
    let len = rsp.handle().marshal(handle);
    Ok(len + rsp.marshal(rest.first_chunk_mut().unwrap()))
}

/// Handles `TPM2_FlushContext`.
pub(crate) fn flush_context<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: FlushContext = unmarshal_command(&[], params)?;
    let handle = cmd.flush_handle;
    let not_loaded = TpmRc::HANDLE.with(Position::parameter(1));
    match handle.handle_type() {
        // ATTN: Objects are upstream's, so none is ever loaded.
        Some(TpmHt::Transient) => {
            if !hack::object_is_present(handle) {
                return Err(not_loaded);
            }
            // `FlushObject()`, once there are objects.
            Err(TpmRc::FAILURE)
        }
        Some(TpmHt::HMACSession | TpmHt::PolicySession) => {
            // ATTN: Context save is upstream's, so no session is ever saved
            // (`SessionIsSaved()`), and there is no exclusive audit session
            // to forget.
            if !hack::session_is_loaded(engine.state, handle) {
                return Err(not_loaded);
            }
            hack::remove_session(engine.state);
            Ok(0)
        }
        // `TPMI_DH_CONTEXT`: only objects and sessions.
        _ => Err(TpmRc::VALUE.with(Position::parameter(1))),
    }
}
