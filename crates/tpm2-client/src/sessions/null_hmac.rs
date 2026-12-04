use crate::CryptoBackend;
use crate::sessions::hmac::Buf;
use crate::sessions::{AuthError, CommandData, ResponseData, Session};
use core::marker::PhantomData;
use tpm2::crypto::Crypto;
use tpm2::{
    Handle, Tpm2bAuth, Tpm2bNonce, TpmaSession, TpmiAlgHash, TpmsAuthCommand, TpmsAuthResponse,
};

/// A live HMAC session that uses "No HMAC Authorization" (TPM 2.0 Part 1,
/// Section 16.6.16): the session is unbound and unsalted, and the entity's
/// authValue is empty, so the HMAC key is empty and the command and response
/// HMACs are sent empty.
///
/// The session still generates a new `nonceCaller` for each command and
/// takes the new `nonceTPM` from each response, so that it stays in sync
/// with the TPM.
///
/// # Security
///
/// This session provides **no integrity or authentication** for commands or
/// responses: anyone who can see or modify the traffic to the TPM can change
/// the command or response parameters, or forge the response, without this
/// being detected. It only proves that the authValue of the entity being
/// authorized is empty, which anyone can do.
///
/// Only use it where that is acceptable, e.g. for entities with an empty
/// authValue over a trusted channel, or where the TPM requires a session
/// but not authorization. Otherwise, use a bound and/or salted
/// [`HmacSession`](super::HmacSession), which always computes the HMACs.
///
/// The session uses the cryptography backend `C` (for nonces), which defaults
/// to [`CryptoBackend`].
///
/// This is intentionally neither `Clone` nor `Copy`: only the copy used for a
/// command would see the new `nonceTPM`, so the others would desynchronize
/// from the TPM.
pub struct NullHmacSession<C = CryptoBackend> {
    crypto: PhantomData<C>,
    session_handle: Handle,
    auth_hash: TpmiAlgHash,
    nonce_caller: Buf,
    nonce_tpm: Buf,
    session_attributes: TpmaSession,
}

impl<C> NullHmacSession<C> {
    /// Creates a new HMAC session that sends empty HMACs. It must be
    /// unbound and unsalted (i.e. `bind` and `tpmKey` were both
    /// `TPM_RH_NULL` in `TPM2_StartAuthSession`), and may only authorize
    /// entities with an empty authValue; see the [`Security`](Self#security)
    /// section.
    ///
    /// `nonce_caller` is the nonce sent in `TPM2_StartAuthSession`, and
    /// `nonce_tpm` is the nonce returned in its response.
    ///
    /// The `continueSession` attribute is enabled by default; see
    /// [`NullHmacSession::clear_session_attributes`].
    pub fn new(
        session_handle: Handle,
        auth_hash: TpmiAlgHash,
        nonce_caller: Tpm2bNonce<'_>,
        nonce_tpm: Tpm2bNonce<'_>,
    ) -> Self {
        NullHmacSession {
            crypto: PhantomData,
            session_handle,
            auth_hash,
            nonce_caller: Buf::new(nonce_caller.as_slice()),
            nonce_tpm: Buf::new(nonce_tpm.as_slice()),
            session_attributes: TpmaSession::CONTINUE_SESSION,
        }
    }

    /// Returns the session attributes sent with this session; by default,
    /// only `continueSession`.
    pub const fn session_attributes(&self) -> TpmaSession {
        self.session_attributes
    }

    /// Sets the given session attributes, leaving the others unchanged. See
    /// [`HmacSession::set_session_attributes`](super::HmacSession::set_session_attributes).
    //
    // TODO: Validate these, as for `HmacSession::set_session_attributes()`.
    // Without a session key, `decrypt` and `encrypt` can never be supported.
    pub fn set_session_attributes(&mut self, attributes: TpmaSession) {
        self.session_attributes.insert(attributes);
    }

    /// Clears the given session attributes, leaving the others unchanged.
    ///
    /// E.g. clear [`TpmaSession::CONTINUE_SESSION`] to have the next command
    /// terminate the session.
    pub fn clear_session_attributes(&mut self, attributes: TpmaSession) {
        self.session_attributes.remove(attributes);
    }

    /// Returns the session handle this session refers to.
    pub const fn handle(&self) -> Handle {
        self.session_handle
    }

    /// Returns the session's hash algorithm (`authHash`).
    pub const fn auth_hash(&self) -> TpmiAlgHash {
        self.auth_hash
    }

    /// Returns the most recent TPM nonce.
    pub fn nonce_tpm(&self) -> Tpm2bNonce<'_> {
        Tpm2bNonce::new(self.nonce_tpm.as_slice()).unwrap()
    }

    /// Returns the most recent caller nonce.
    pub fn nonce_caller(&self) -> Tpm2bNonce<'_> {
        Tpm2bNonce::new(self.nonce_caller.as_slice()).unwrap()
    }
}

impl<C: Crypto> Session for NullHmacSession<C> {
    fn auth_command(&mut self, _: &CommandData) -> Result<TpmsAuthCommand<'_>, AuthError> {
        // A fresh nonceCaller, the same length as the current one. With an
        // empty HMAC key, no cpHash is needed, so the command isn't used.
        let mut nonce = Buf::EMPTY;
        nonce.len = self.nonce_caller.len;
        C::rand_bytes(&mut nonce.bytes[..nonce.len])?;
        self.nonce_caller = nonce;

        Ok(TpmsAuthCommand {
            session_handle: self.session_handle,
            nonce: self.nonce_caller(),
            session_attributes: self.session_attributes,
            hmac: Tpm2bAuth::default(),
        })
    }

    fn validate_auth_response(
        &mut self,
        _: &ResponseData,
        auth: &TpmsAuthResponse,
    ) -> Result<(), AuthError> {
        // The response HMAC must be empty too, so there is nothing to verify.
        if auth.nonce.as_slice().len() != self.nonce_tpm.len || !auth.hmac.as_slice().is_empty() {
            return Err(AuthError::InvalidResponse);
        }
        self.nonce_tpm = Buf::new(auth.nonce.as_slice());
        Ok(())
    }
}
