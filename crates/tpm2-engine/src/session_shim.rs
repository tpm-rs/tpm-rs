//! Common session code: what the command handlers call to reach a session,
//! whatever its kind, and the authorization area (TPM 2.0 Part 1, Sections
//! 18 and 19).
//!
//! Upstream's session support will own this module (HMAC sessions, the
//! session table, context save/load, and parameter encryption). For now it
//! only knows policy sessions, and shims straight to [`crate::policy`]. A
//! session struct with the state every session has (`nonceTPM`, the session
//! key, ...) will later wrap [`SessionKind`]; until then that state lives in
//! the [`hack::HackSession`] stand-in, in the one slot of
//! [`hack::get_session`].
//!
//! The authorization area is handled as in the reference implementation's
//! `ParseSessionBuffer()` and `BuildResponseSession()`, for password and
//! policy sessions. ATTN: Missing until upstream's support, each marked
//! where it belongs: HMAC sessions, salted and bound sessions (there is no
//! `sessionKey`), parameter encryption, audit, dictionary attack
//! protection, physical presence, and the commands' authorization roles
//! (see [`hack::auth_handles`]).

use tpm2::crypto::{Crypto, CryptoError, HashContext, Rng, hmac};
use tpm2::errors::{Fmt1, Position, TpmRc};
use tpm2::{
    EntityHandle, Handle, Locality, Marshal, Name, PolicyAuth, Tpm2bData, Tpm2bNonce, TpmCc, TpmHt,
    TpmaSession, TpmiAlgHash, TpmsAuthCommand, TpmsAuthResponse, TpmtHaBuf, Unmarshal,
};

use crate::hack::{self, DigestBytes, HackSession};
use crate::platform::Platform;
use crate::policy::{AuthEntity, PolicyState, crypto_rc};
use crate::state::State;

/// The kind of a session, and its kind-specific state.
pub(crate) enum SessionKind<C> {
    /// A policy or trial policy session (`TPM_SE_POLICY` / `TPM_SE_TRIAL`).
    Policy(PolicyState<C>),
}

/// A policy command's view of its `policySession`.
pub(crate) struct PolicySessionRef<'s, C> {
    pub(crate) policy: &'s mut PolicyState<C>,
    /// The session's current `nonceTPM`.
    pub(crate) nonce_tpm: Tpm2bNonce<'s>,
}

/// Looks up `policySession`, which is handle number `index` (0-based) of
/// the command.
///
/// HACK(DNM): The handle itself is ignored: this is the one session (see
/// [`hack::POLICY_SESSION`]).
pub(crate) fn policy_session<P: Platform>(
    state: &mut State<P>,
    index: usize,
) -> Result<PolicySessionRef<'_, P::Crypto>, TpmRc> {
    let HackSession { kind, nonce_tpm } =
        hack::get_session(state).ok_or(hack::REFERENCE_H[index])?;
    match kind {
        SessionKind::Policy(policy) => Ok(PolicySessionRef {
            policy,
            nonce_tpm: Tpm2bNonce::new(nonce_tpm.as_slice()).ok_or(TpmRc::FAILURE)?,
        }),
    }
}

/// An error of a session check. Format-One errors get the number of the
/// session they are about (`RcSafeAddToResult()`); other errors don't.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionRc {
    Fmt1(Fmt1),
    Rc(TpmRc),
}

impl From<Fmt1> for SessionRc {
    fn from(rc: Fmt1) -> Self {
        Self::Fmt1(rc)
    }
}

impl From<TpmRc> for SessionRc {
    fn from(rc: TpmRc) -> Self {
        Self::Rc(rc)
    }
}

impl SessionRc {
    /// The error, about session number `index` (0-based).
    fn at(self, index: usize) -> TpmRc {
        match self {
            Self::Fmt1(rc) => rc.with(session_position(index)),
            Self::Rc(rc) => rc,
        }
    }
}

fn session_position(index: usize) -> Position {
    Position::session(index as u8 + 1)
}

/// The parts of a command that sessions authorize.
pub(crate) struct CommandView<'a> {
    pub(crate) code: TpmCc,
    /// The locality the command was sent at.
    pub(crate) locality: Locality,
    /// The command's handles, with their Names.
    pub(crate) handles: &'a [EntityHandle<'a>],
    /// The command's parameter area.
    pub(crate) params: &'a [u8],
    /// The requester's and the TPM's key Names of the SPDM secure channel
    /// that the command came over (`IsSpdmSessionActive()`), if any.
    pub(crate) secure_channel: Option<(Name<'a>, Name<'a>)>,
}

impl CommandView<'_> {
    /// `cpHash := H(commandCode || Name(handle1) || ... || parameters)`
    /// (`ComputeCpHash()`).
    pub(crate) fn cp_hash<C: Crypto>(&self, alg: TpmiAlgHash) -> Result<TpmtHaBuf, CryptoError> {
        self.hash::<C>(alg, true, true, true)
    }

    /// `nameHash := H(Name(handle1) || ...)` (`CompareNameHash()`).
    pub(crate) fn name_hash<C: Crypto>(&self, alg: TpmiAlgHash) -> Result<TpmtHaBuf, CryptoError> {
        self.hash::<C>(alg, false, true, false)
    }

    /// `pHash := H(commandCode || parameters)` (`CompareParametersHash()`).
    pub(crate) fn parameters_hash<C: Crypto>(
        &self,
        alg: TpmiAlgHash,
    ) -> Result<TpmtHaBuf, CryptoError> {
        self.hash::<C>(alg, true, false, true)
    }

    fn hash<C: Crypto>(
        &self,
        alg: TpmiAlgHash,
        code: bool,
        names: bool,
        params: bool,
    ) -> Result<TpmtHaBuf, CryptoError> {
        let mut stream = HashContext::<C>::new(alg)?;
        if code {
            stream.update(&self.code.code().to_be_bytes())?;
        }
        if names {
            let mut name_buf = [0u8; Name::MAX_BYTES];
            for handle in self.handles {
                stream.update(handle.name().to_bytes(&mut name_buf))?;
            }
        }
        if params {
            stream.update(self.params)?;
        }
        let mut out = TpmtHaBuf::zeroed(alg);
        stream.finalize(out.digest_mut())?;
        Ok(out)
    }

    /// The template of `TPM2_Create`, `TPM2_CreatePrimary` and
    /// `TPM2_CreateLoaded`: the contents of the second parameter, a TPM2B
    /// (`CompareTemplateHash()`). `None` for any other command.
    pub(crate) fn template(&self) -> Option<&[u8]> {
        if !matches!(
            self.code,
            TpmCc::Create | TpmCc::CreatePrimary | TpmCc::CreateLoaded
        ) {
            return None;
        }
        let mut params = self.params;
        let skip = u16::unmarshal(&mut params).ok()?;
        params = params.get(usize::from(skip)..)?;
        let size = u16::unmarshal(&mut params).ok()?;
        params.get(..usize::from(size))
    }
}

/// One session of a command's authorization area.
#[derive(Clone, Copy)]
pub(crate) struct AuthSession<'a> {
    auth: TpmsAuthCommand<'a>,
    /// The entity this session authorizes, if any.
    entity: Option<EntityHandle<'static>>,
    /// Whether the entity's authValue is in the HMAC key (`includeAuth`).
    include_auth: bool,
}

impl AuthSession<'_> {
    fn is_password(&self) -> bool {
        self.auth.session_handle == Handle::RS_PW
    }

    fn continues(&self) -> bool {
        self.auth
            .session_attributes
            .contains(TpmaSession::CONTINUE_SESSION)
    }
}

/// The most sessions a command may carry (TPM 2.0 Part 1, Section 18.4).
pub(crate) const MAX_SESSIONS: usize = 3;

/// A command's authorization area, after its checks.
pub(crate) struct AuthArea<'a> {
    sessions: [Option<AuthSession<'a>>; MAX_SESSIONS],
}

impl<'a> AuthArea<'a> {
    const EMPTY: Self = Self {
        sessions: [None; MAX_SESSIONS],
    };

    fn iter(&self) -> impl Iterator<Item = &AuthSession<'a>> {
        self.sessions.iter().flatten()
    }
}

/// `TPM_RC_REFERENCE_S0..S2`, indexed by session number.
const REFERENCE_S: [TpmRc; MAX_SESSIONS] = [
    TpmRc::REFERENCE_S0,
    TpmRc::REFERENCE_S1,
    TpmRc::REFERENCE_S2,
];

/// Checks the authorization area `auth` (`ParseSessionBuffer()`), or that
/// `cmd` needs none if it has no authorization area
/// (`CheckAuthNoSession()`). Commands with sessions are checked against
/// [`hack::auth_handles`].
pub(crate) fn check_authorization<'a, P: Platform>(
    state: &mut State<P>,
    cmd: &CommandView<'_>,
    auth: Option<&'a [u8]>,
) -> Result<AuthArea<'a>, TpmRc> {
    let auth_handles = hack::auth_handles(cmd.code);
    let Some(auth) = auth else {
        if !auth_handles.is_empty() {
            return Err(TpmRc::AUTH_MISSING);
        }
        return Ok(AuthArea::EMPTY);
    };
    let mut area = retrieve_sessions(state, auth)?;

    // Each handle that needs authorization gets the session in its place.
    for (session, &entity) in area.sessions.iter_mut().zip(auth_handles) {
        session.as_mut().ok_or(TpmRc::AUTH_MISSING)?.entity = Some(entity);
    }
    for (index, session) in area.sessions.iter_mut().flatten().enumerate() {
        check_session(state, cmd, session).map_err(|rc| rc.at(index))?;
    }
    Ok(area)
}

/// Unmarshals the sessions, and does the checks of each that don't depend
/// on what it authorizes (`RetrieveSessionData()`).
fn retrieve_sessions<'a, P: Platform>(
    state: &State<P>,
    mut auth: &'a [u8],
) -> Result<AuthArea<'a>, TpmRc> {
    let mut area = AuthArea::EMPTY;
    let mut index = 0;
    while !auth.is_empty() {
        if index == MAX_SESSIONS {
            return Err(TpmRc::SIZE.with(session_position(MAX_SESSIONS)));
        }
        let pos = session_position(index);
        let session = TpmsAuthCommand::unmarshal(&mut auth).map_err(|e| e.with(pos))?;
        // `TPMI_SH_AUTH_SESSION`.
        let handle = session.session_handle;
        if handle != Handle::RS_PW
            && !matches!(
                handle.handle_type(),
                Some(TpmHt::HMACSession | TpmHt::PolicySession)
            )
        {
            return Err(TpmRc::VALUE.with(pos));
        }

        let attributes = session.session_attributes;
        if handle == Handle::RS_PW {
            if attributes.intersects(
                TpmaSession::ENCRYPT
                    | TpmaSession::DECRYPT
                    | TpmaSession::AUDIT
                    | TpmaSession::AUDIT_EXCLUSIVE
                    | TpmaSession::AUDIT_RESET,
            ) {
                return Err(TpmRc::ATTRIBUTES.with(pos));
            }
            if !session.nonce.as_slice().is_empty() {
                return Err(TpmRc::NONCE.with(pos));
            }
        } else {
            // ATTN: HMAC sessions are upstream's, so none are ever loaded.
            if !hack::session_is_loaded(state, handle) {
                return Err(REFERENCE_S[index]);
            }
            if area.iter().any(|s| s.auth.session_handle == handle) {
                return Err(TpmRc::HANDLE.with(pos));
            }
            // ATTN: Parameter encryption is upstream's. `TPM2_StartAuthSession`
            // doesn't keep `symmetric`, so every session is taken to have
            // `TPM_ALG_NULL` (and `DecryptSize()` / `EncryptSize()` aren't
            // checked first).
            if attributes.intersects(TpmaSession::DECRYPT | TpmaSession::ENCRYPT) {
                return Err(TpmRc::SYMMETRIC.with(pos));
            }
            // A policy session can't be an audit session. (ATTN: Audit
            // sessions are HMAC sessions, which are upstream's.)
            if attributes.contains(TpmaSession::AUDIT) {
                return Err(TpmRc::ATTRIBUTES.with(pos));
            }
        }
        area.sessions[index] = Some(AuthSession {
            auth: session,
            entity: None,
            include_auth: false,
        });
        index += 1;
    }
    Ok(area)
}

/// The checks of one session, depending on what it authorizes (the second
/// half of `ParseSessionBuffer()`).
fn check_session<P: Platform>(
    state: &mut State<P>,
    cmd: &CommandView<'_>,
    session: &mut AuthSession<'_>,
) -> Result<(), SessionRc> {
    let attributes = session.auth.session_attributes;
    if session.is_password() {
        // A password session can only authorize.
        let Some(entity) = session.entity else {
            return Err(TpmRc::HANDLE.into());
        };
        return check_auth_session(state, cmd, session, entity);
    }

    let policy = policy_of(state)?;
    // A trial session can't be used for anything.
    if policy.is_trial() {
        return Err(TpmRc::ATTRIBUTES.into());
    }
    // (A policy session is never bound, so there is no DA check for that.)
    match session.entity {
        Some(entity) => check_auth_session(state, cmd, session, entity),
        // A session that doesn't authorize must be for audit or parameter
        // encryption, which a policy session can't be (see
        // `retrieve_sessions`).
        None if !attributes
            .intersects(TpmaSession::AUDIT | TpmaSession::ENCRYPT | TpmaSession::DECRYPT) =>
        {
            Err(TpmRc::ATTRIBUTES.into())
        }
        // ATTN: HMAC sessions are upstream's.
        None => Err(TpmRc::FAILURE.into()),
    }
}

/// Checks the authorization of `entity` by `session` (`CheckAuthSession()`).
fn check_auth_session<P: Platform>(
    state: &mut State<P>,
    cmd: &CommandView<'_>,
    session: &mut AuthSession<'_>,
    entity: EntityHandle<'static>,
) -> Result<(), SessionRc> {
    // ATTN: Physical presence (`TPM_RC_PP` for `TPM_RH_PLATFORM`, for the
    // commands that need it) isn't implemented.
    //
    // ATTN: Nor is dictionary attack protection (`CheckLockedOut()`) for an
    // authorization that uses the authValue. The only entities yet are
    // hierarchies, which are exempt (other than `TPM_RH_LOCKOUT`).
    let password_needed = if session.is_password() {
        // ATTN: A password session fails with `TPM_RC_AUTH_TYPE` if the
        // entity needs a policy session (`IsPolicySessionRequired()`: no
        // implemented command has an ADMIN or DUP role, and PCRs have no
        // policies yet), and with `TPM_RC_AUTH_UNAVAILABLE` if the entity's
        // authValue can't be used (`IsAuthValueAvailable()`: a hierarchy's
        // always can).
        true
    } else {
        // `IsAuthPolicyAvailable()`.
        let auth_policy = hack::entity_auth_policy(state, entity).ok_or(TpmRc::AUTH_UNAVAILABLE)?;
        let entity_data = AuthEntity {
            auth_policy: &auth_policy,
            nv_written: hack::entity_nv_written(entity),
        };
        let policy = policy_of(state)?;
        session.include_auth = policy.auth() != PolicyAuth::Policy;
        policy.check_authorization(
            cmd,
            &entity_data,
            hack::pcr_counter(),
            hack::time(),
            hack::time_epoch(),
        )?;
        policy.auth() == PolicyAuth::Password
    };

    let auth_value = trim_trailing_zeros(hack::entity_auth_value(entity));
    let authorized = if password_needed {
        // `CheckPWAuthSession()`.
        let password = trim_trailing_zeros(session.auth.hmac.as_slice());
        eq::<P::Crypto>(password, auth_value)
    } else {
        // `CheckSessionHMAC()`.
        let expected = command_hmac(state, cmd, session, auth_value)?;
        eq::<P::Crypto>(session.auth.hmac.as_slice(), expected.as_slice())
    };
    if !authorized {
        // `IncrementLockout()`.
        return Err(hack::auth_failure(entity).into());
    }
    // ATTN: PIN Pass and PIN Fail NV indices count authorizations; NV
    // indices are upstream's.
    Ok(())
}

/// The policy session in the one slot (which `retrieve_sessions` found
/// loaded).
fn policy_of<P: Platform>(state: &mut State<P>) -> Result<&mut PolicyState<P::Crypto>, TpmRc> {
    match hack::get_session(state) {
        Some(HackSession {
            kind: SessionKind::Policy(policy),
            ..
        }) => Ok(policy),
        None => Err(TpmRc::FAILURE),
    }
}

/// The command HMAC of a policy session (`ComputeCommandHMAC()`):
///
/// ```text
/// HMAC(sessionKey || authValue, cpHash || nonceCaller || nonceTPM || sessionAttributes)
/// ```
///
/// where the authValue is only included after `TPM2_PolicyAuthValue`. If
/// the key and the HMAC sent are both empty, so is the HMAC.
fn command_hmac<P: Platform>(
    state: &mut State<P>,
    cmd: &CommandView<'_>,
    session: &AuthSession<'_>,
    auth_value: &[u8],
) -> Result<DigestBytes, TpmRc> {
    let HackSession { kind, nonce_tpm } = hack::get_session(state).ok_or(TpmRc::FAILURE)?;
    let SessionKind::Policy(policy) = kind;
    let alg = policy.alg();
    // ATTN: Salted and bound sessions are upstream's, so `sessionKey` is
    // always empty. And as there are no parameter encryption sessions yet,
    // there is no `nonceTPMdecrypt` or `nonceTPMencrypt` either.
    let key: &[u8] = if session.include_auth {
        auth_value
    } else {
        &[]
    };
    if key.is_empty() && session.auth.hmac.as_slice().is_empty() {
        return DigestBytes::zeroed(0).ok_or(TpmRc::FAILURE);
    }
    let cp_hash = cmd.cp_hash::<P::Crypto>(alg).map_err(crypto_rc)?;
    hmac_digest::<P::Crypto>(
        alg,
        key,
        &[
            cp_hash.digest(),
            session.auth.nonce.as_slice(),
            nonce_tpm.as_slice(),
            &[session.auth.session_attributes.0],
        ],
    )
}

/// Writes the authorization area of a successful response into `out`
/// (`BuildResponseSession()`), for the response parameters `params` of
/// command `code`, and returns its length.
///
/// Rolls `nonceTPM`, resets the policy of a policy session that continues,
/// and flushes one that doesn't.
pub(crate) fn build_response<P: Platform>(
    state: &mut State<P>,
    code: TpmCc,
    area: &AuthArea<'_>,
    params: &[u8],
    out: &mut [u8],
) -> Result<usize, TpmRc> {
    // `UpdateAllNonceTPM()`. Only one session can be loaded, and it can
    // only be in the authorization area once.
    if area.iter().any(|s| !s.is_password()) {
        let State {
            rng,
            hack: hack_state,
            ..
        } = state;
        let session = hack_state.session.as_mut().ok_or(TpmRc::FAILURE)?;
        rng.fill_bytes(session.nonce_tpm.as_mut_slice())
            .map_err(|_| TpmRc::FAILURE)?;
    }

    let mut len = 0;
    for session in area.iter() {
        let mut attributes = session.auth.session_attributes;
        let (nonce, hmac) = if session.is_password() {
            attributes |= TpmaSession::CONTINUE_SESSION;
            (DigestBytes::zeroed(0), DigestBytes::zeroed(0))
        } else {
            let (nonce, hmac) = response_hmac(state, code, session, params)?;
            (Some(nonce), Some(hmac))
        };
        let (nonce, hmac) = (nonce.ok_or(TpmRc::FAILURE)?, hmac.ok_or(TpmRc::FAILURE)?);
        let auth = TpmsAuthResponse {
            nonce: Tpm2bNonce::new(nonce.as_slice()).ok_or(TpmRc::FAILURE)?,
            session_attributes: attributes,
            hmac: Tpm2bData::new(hmac.as_slice()).ok_or(TpmRc::FAILURE)?,
        };
        let dst = out
            .get_mut(len..)
            .and_then(|out| out.first_chunk_mut())
            .ok_or(TpmRc::FAILURE)?;
        len += auth.marshal(dst);

        if !session.is_password() && !session.continues() {
            hack::remove_session(state);
        }
    }
    Ok(len)
}

/// The response nonce and HMAC of a policy session
/// (`BuildSingleResponseAuth()`), and `UpdateInternalSession()`:
///
/// ```text
/// HMAC(sessionKey || authValue, rpHash || nonceTPM || nonceCaller || sessionAttributes)
/// ```
///
/// where the authValue is only included after `TPM2_PolicyAuthValue`. If
/// the key and the command's HMAC were both empty, or after
/// `TPM2_PolicyPassword`, the HMAC is empty.
fn response_hmac<P: Platform>(
    state: &mut State<P>,
    code: TpmCc,
    session: &AuthSession<'_>,
    params: &[u8],
) -> Result<(DigestBytes, DigestBytes), TpmRc> {
    let auth_value = match session.entity {
        Some(entity) if session.include_auth => {
            trim_trailing_zeros(hack::entity_auth_value(entity))
        }
        _ => &[],
    };
    let HackSession { kind, nonce_tpm } = hack::get_session(state).ok_or(TpmRc::FAILURE)?;
    let SessionKind::Policy(policy) = kind;
    let alg = policy.alg();
    // ATTN: `sessionKey` is always empty (see `command_hmac`).
    let key = auth_value;
    let hmac = if policy.auth() == PolicyAuth::Password
        || (key.is_empty() && session.auth.hmac.as_slice().is_empty())
    {
        DigestBytes::zeroed(0).ok_or(TpmRc::FAILURE)?
    } else {
        // rpHash := H(responseCode || commandCode || parameters), and the
        // response code is TPM_RC_SUCCESS.
        let mut rp_hash = TpmtHaBuf::zeroed(alg);
        tpm2::crypto::hash::<P::Crypto>(
            alg,
            &[&0u32.to_be_bytes(), &code.code().to_be_bytes(), params],
            rp_hash.digest_mut(),
        )
        .map_err(crypto_rc)?;
        hmac_digest::<P::Crypto>(
            alg,
            key,
            &[
                rp_hash.digest(),
                nonce_tpm.as_slice(),
                session.auth.nonce.as_slice(),
                &[session.auth.session_attributes.0],
            ],
        )?
    };
    let nonce = nonce_tpm.clone();
    if session.continues() {
        policy.reset_after_use(hack::time(), hack::time_epoch());
    }
    Ok((nonce, hmac))
}

fn hmac_digest<C: Crypto>(
    alg: TpmiAlgHash,
    key: &[u8],
    parts: &[&[u8]],
) -> Result<DigestBytes, TpmRc> {
    let mut out = DigestBytes::zeroed(alg.digest_size()).ok_or(TpmRc::FAILURE)?;
    hmac::<C>(alg, key, parts, out.as_mut_slice()).map_err(crypto_rc)?;
    Ok(out)
}

/// `MemoryRemoveTrailingZeros()`: passwords and authValues are compared
/// without trailing zeros.
fn trim_trailing_zeros(bytes: &[u8]) -> &[u8] {
    let len = bytes.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    &bytes[..len]
}

/// `a == b` (including the size), in time independent of the contents.
fn eq<C: Crypto>(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && C::ct_eq(a, b)
}
