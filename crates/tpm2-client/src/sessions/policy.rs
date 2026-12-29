use crate::CryptoBackend;
use crate::sessions::hmac::Buf;
use crate::sessions::{AuthError, CommandData, HmacSession, ResponseData, Session};
use tpm2::crypto::{Crypto, CryptoError};
use tpm2::{
    Handle, Name, Tpm2bAuth, Tpm2bDigest, Tpm2bNonce, Tpm2bOperand, TpmCap, TpmCc, TpmEo,
    TpmaLocality, TpmaSession, TpmiAlgHash, TpmlPcrSelection, TpmsAuthCommand, TpmsAuthResponse,
    TpmtTkAuth,
};

/// Declare a [`tpm2::PolicyDigest`] using the crate's [`CryptoBackend`].
pub type PolicyDigest<C = CryptoBackend> = tpm2::PolicyDigest<C>;

/// How a policy session authorizes, which depends on whether
/// `TPM2_PolicyAuthValue` or `TPM2_PolicyPassword` was executed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyAuth {
    /// Neither: the HMAC key is only the session key, so the policy alone
    /// authorizes.
    Policy,
    /// `TPM2_PolicyAuthValue`: the HMAC key includes the entity's authValue.
    AuthValue,
    /// `TPM2_PolicyPassword`: the authValue is sent in place of the HMAC.
    Password,
}

/// A live policy session, created with `TPM2_StartAuthSession` (with
/// `sessionType` `TPM_SE_POLICY`).
///
/// The `TPM2_Policy*` commands take the session as a handle (and most are sent
/// without sessions), so the session isn't involved in sending them. Instead,
/// after each one succeeds, call the matching `policy_*` method on the
/// session, which tracks the policyDigest the session is expected to have,
/// and how it authorizes. After `TPM2_PolicyAuthValue` or
/// `TPM2_PolicyPassword`, the session also needs the entity's authValue: see
/// [`PolicySession::policy_auth_value`] and
/// [`PolicySession::policy_password`].
///
/// When used to authorize a command, the TPM checks that the session's
/// policyDigest matches the entity's `authPolicy`, and the session computes
/// the command HMAC (TPM 2.0 Part 1, Section 19.6) as follows:
///
/// - By default, like an [`HmacSession`](super::HmacSession) whose HMAC key
///   is only the session key.
/// - After `TPM2_PolicyAuthValue`, like an
///   [`HmacSession`](super::HmacSession), where the HMAC key includes the
///   entity's authValue.
/// - After `TPM2_PolicyPassword`, the authValue is sent in place of the HMAC
///   (like a [`PasswordSession`](super::PasswordSession)), and the response
///   HMAC is empty.
///
/// Like the TPM, the session resets the policy (the policyDigest, and how the
/// session authorizes) after each successful use.
///
/// `nonceDecrypt`/`nonceEncrypt` are not yet included in the HMAC, so this
/// session must not be combined with separate encrypt/decrypt sessions.
///
/// The session uses the cryptography backend `C`, which defaults to
/// [`CryptoBackend`].
///
/// This is intentionally neither `Clone` nor `Copy`: only the copy used for a
/// command would see the new `nonceTPM`, so the others would desynchronize
/// from the TPM.
pub struct PolicySession<C = CryptoBackend> {
    // Tracks the nonces, session key, session attributes, and authValue.
    core: HmacSession<C>,
    policy: PolicyDigest<C>,
    auth: PolicyAuth,
}

/// Forwards each `policy_*` method to the session's [`PolicyDigest`].
macro_rules! forward_to_policy {
    ($($name:ident($($arg:ident: $ty:ty),*);)*) => {
        $(
            pub fn $name(&mut self, $($arg: $ty),*) -> Result<(), CryptoError> {
                self.policy.$name($($arg),*)
            }
        )*
    };
}

impl<C: Crypto> PolicySession<C> {
    /// Creates a new unsalted policy session (i.e. `tpmKey` was
    /// `TPM_RH_NULL` in `TPM2_StartAuthSession`), with an empty session key.
    /// If `bind` was not `TPM_RH_NULL`, use
    /// [`PolicySession::new_bound_or_salted`] instead.
    ///
    /// `nonce_caller` is the nonce sent in `TPM2_StartAuthSession`, and
    /// `nonce_tpm` is the nonce returned in its response.
    ///
    /// The `continueSession` attribute is enabled by default; see
    /// [`PolicySession::clear_session_attributes`].
    pub fn new(
        session_handle: Handle,
        auth_hash: TpmiAlgHash,
        nonce_caller: Tpm2bNonce<'_>,
        nonce_tpm: Tpm2bNonce<'_>,
    ) -> Self {
        PolicySession {
            policy: PolicyDigest::new(auth_hash),
            core: HmacSession::new(session_handle, auth_hash, nonce_caller, nonce_tpm),
            auth: PolicyAuth::Policy,
        }
    }

    /// Creates a new bound and/or salted policy session, deriving the session
    /// key as for an HMAC session (see
    /// [`HmacSession::new_bound_or_salted`](super::HmacSession::new_bound_or_salted)).
    ///
    /// Unlike for an HMAC session, binding only affects the session key: the
    /// authValue of the entity being authorized is only included in the HMAC
    /// key after `TPM2_PolicyAuthValue`, whether or not it is the bound
    /// entity.
    pub fn new_bound_or_salted(
        session_handle: Handle,
        auth_hash: TpmiAlgHash,
        nonce_caller: Tpm2bNonce<'_>,
        nonce_tpm: Tpm2bNonce<'_>,
        bind_auth: Tpm2bAuth<'_>,
        salt: Tpm2bDigest<'_>,
    ) -> Result<Self, CryptoError> {
        Ok(PolicySession {
            policy: PolicyDigest::new(auth_hash),
            core: HmacSession::new_bound_or_salted(
                session_handle,
                auth_hash,
                nonce_caller,
                nonce_tpm,
                bind_auth,
                salt,
            )?,
            auth: PolicyAuth::Policy,
        })
    }

    /// Records that `TPM2_PolicyAuthValue` was executed on this session: the
    /// HMAC key now includes `auth_value`, the authValue of the entity this
    /// session will authorize (see [`PolicySession::set_auth_value`]).
    pub fn policy_auth_value(&mut self, auth_value: Tpm2bAuth<'_>) -> Result<(), CryptoError> {
        self.policy.policy_auth_value()?;
        self.auth = PolicyAuth::AuthValue;
        self.set_auth_value(auth_value);
        Ok(())
    }

    /// Records that `TPM2_PolicyPassword` was executed on this session:
    /// `auth_value`, the authValue of the entity this session will authorize
    /// (see [`PolicySession::set_auth_value`]), is now sent in place of the
    /// HMAC.
    pub fn policy_password(&mut self, auth_value: Tpm2bAuth<'_>) -> Result<(), CryptoError> {
        self.policy.policy_auth_value()?;
        self.auth = PolicyAuth::Password;
        self.set_auth_value(auth_value);
        Ok(())
    }

    forward_to_policy! {
        policy_signed(auth_object_name: Name<'_>, policy_ref: Tpm2bNonce<'_>);
        policy_secret(auth_name: Name<'_>, policy_ref: Tpm2bNonce<'_>);
        policy_ticket(ticket: &TpmtTkAuth<'_>, auth_name: Name<'_>, policy_ref: Tpm2bNonce<'_>);
        policy_or(digests: &[Tpm2bDigest<'_>]);
        policy_pcr(pcr_digest: Tpm2bDigest<'_>, pcrs: &TpmlPcrSelection);
        policy_locality(locality: TpmaLocality);
        policy_nv(operand_b: Tpm2bOperand<'_>, offset: u16, operation: TpmEo, nv_index_name: Name<'_>);
        policy_counter_timer(operand_b: Tpm2bOperand<'_>, offset: u16, operation: TpmEo);
        policy_command_code(code: TpmCc);
        policy_physical_presence();
        policy_cp_hash(cp_hash_a: Tpm2bDigest<'_>);
        policy_name_hash(name_hash: Tpm2bDigest<'_>);
        policy_duplication_select(object_name: Name<'_>, new_parent_name: Name<'_>, include_object: bool);
        policy_authorize(key_sign: Name<'_>, policy_ref: Tpm2bNonce<'_>);
        policy_nv_written(written_set: bool);
        policy_template(template_hash: Tpm2bDigest<'_>);
        policy_authorize_nv(nv_index_name: Name<'_>);
        policy_capability(operand_b: Tpm2bOperand<'_>, offset: u16, operation: TpmEo, capability: TpmCap, property: u32);
        policy_parameters(p_hash: Tpm2bDigest<'_>);
    }
}

impl<C> PolicySession<C> {
    /// Sets the authValue of the entity this session authorizes.
    ///
    /// This is only used after `TPM2_PolicyAuthValue` or
    /// `TPM2_PolicyPassword` (see [`PolicySession::policy_auth_value`] and
    /// [`PolicySession::policy_password`], which set it too). Otherwise, the
    /// TPM ignores the entity's authValue, and so does this session.
    pub fn set_auth_value(&mut self, auth_value: Tpm2bAuth<'_>) {
        self.core.set_auth_value(auth_value);
    }

    /// Records that the TPM reset the session's policy: the policyDigest is
    /// reset, and the session authorizes with the policy alone again.
    ///
    /// Call this after `TPM2_PolicyRestart`. This is called automatically
    /// after the session is successfully used, as the TPM then resets the
    /// policy too.
    pub fn policy_restart(&mut self) {
        self.policy.clear_digest();
        self.auth = PolicyAuth::Policy;
    }

    /// Returns the policyDigest this session is expected to have.
    pub const fn policy(&self) -> &PolicyDigest<C> {
        &self.policy
    }

    /// Returns the session attributes sent with this session; by default,
    /// only `continueSession`.
    pub const fn session_attributes(&self) -> TpmaSession {
        self.core.session_attributes()
    }

    /// Sets the given session attributes, leaving the others unchanged. See
    /// [`HmacSession::set_session_attributes`].
    pub fn set_session_attributes(&mut self, attributes: TpmaSession) {
        self.core.set_session_attributes(attributes);
    }

    /// Clears the given session attributes, leaving the others unchanged.
    /// See [`HmacSession::clear_session_attributes`].
    pub fn clear_session_attributes(&mut self, attributes: TpmaSession) {
        self.core.clear_session_attributes(attributes);
    }

    /// Returns the session handle this session refers to.
    pub const fn handle(&self) -> Handle {
        self.core.handle()
    }

    /// Returns the session's hash algorithm (`authHash`).
    pub const fn auth_hash(&self) -> TpmiAlgHash {
        self.core.auth_hash()
    }

    /// Returns the most recent TPM nonce, which is needed as a parameter of
    /// e.g. `TPM2_PolicySecret` and `TPM2_PolicySigned`.
    pub fn nonce_tpm(&self) -> Tpm2bNonce<'_> {
        self.core.nonce_tpm()
    }

    /// Returns the most recent caller nonce.
    pub fn nonce_caller(&self) -> Tpm2bNonce<'_> {
        self.core.nonce_caller()
    }

    /// Updates the length of nonceCaller.
    // FIXME/ATTN: This is only meant for testing (e.g. that the TPM tolerates
    // nonceCaller changing size, or rejects one longer than nonceTPM), so it
    // should only be compiled with a testing feature. It panics (via a slice
    // bounds check) on the next command if `len` exceeds `MAX_DIGEST`.
    pub fn set_new_nonce_caller_length(&mut self, len: usize) {
        self.core.set_new_nonce_caller_length(len);
    }
}

impl<C: Crypto> Session for PolicySession<C> {
    fn auth_command(&mut self, cmd: &CommandData) -> Result<TpmsAuthCommand<'_>, AuthError> {
        let nonce = self.core.fresh_nonce_caller()?;
        if self.auth == PolicyAuth::Password {
            // The authValue is sent in place of the command HMAC.
            let core = &mut self.core;
            core.nonce_caller = nonce;
            Ok(TpmsAuthCommand {
                session_handle: core.session_handle,
                nonce: core.nonce_caller(),
                session_attributes: core.session_attributes,
                hmac: Tpm2bAuth::new(core.auth_value.as_slice()).unwrap(),
            })
        } else {
            let auth_value: &[u8] = if self.auth == PolicyAuth::AuthValue {
                self.core.auth_value.as_slice()
            } else {
                &[]
            };
            let hmac = self.core.command_hmac(cmd, nonce.as_slice(), auth_value)?;
            Ok(self.core.finish_auth_command(nonce, hmac))
        }
    }

    fn validate_auth_response(
        &mut self,
        rsp: &ResponseData,
        auth: &TpmsAuthResponse,
    ) -> Result<(), AuthError> {
        if self.auth == PolicyAuth::Password {
            // The response HMAC is empty.
            if auth.nonce.as_slice().len() != self.core.nonce_tpm.len
                || !auth.hmac.as_slice().is_empty()
            {
                return Err(AuthError::InvalidResponse);
            }
        } else {
            let auth_value: &[u8] = if self.auth == PolicyAuth::AuthValue {
                self.core.auth_value.as_slice()
            } else {
                &[]
            };
            self.core.check_response_hmac(rsp, auth, auth_value)?;
        }
        self.core.nonce_tpm = Buf::new(auth.nonce.as_slice());
        // After a successful command, the TPM resets the policy (if the
        // session continues; otherwise, the session is gone anyway).
        self.policy_restart();
        Ok(())
    }
}
