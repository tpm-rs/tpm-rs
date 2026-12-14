//! HACK(DNM): Stand-ins for what upstream will provide. Nothing in this
//! module is meant to be merged.
//!
//! The policy session code ([`crate::policy`], [`crate::session`] and the
//! policy command handlers) depends on handle area parsing, a session table,
//! hierarchies, objects, NV indices, PCRs, a clock, hierarchy proofs,
//! `TPM2_GetCapability` and an SPDM transport, none of which exist yet. This
//! module is the smallest skeleton of those that lets as much of the policy
//! code as possible run, and is to be replaced (not extended) when upstream
//! lands them:
//!
//! - There is one session slot, and every policy command is about the session
//!   in it: the `policySession` handle is ignored.
//! - The handle area isn't parsed: every handle is hard-coded (see
//!   [`POLICY_SESSION`] and friends), whatever the command says.
//! - The only entity that can be authorized is the owner hierarchy, whose
//!   authValue is empty, and whose authPolicy only the fake
//!   [`set_primary_policy`] sets.
//!
//! Each stub names the reference implementation function it stands in for.
//! Its callers outside this module use it through `hack::`, so that prefix
//! marks every place that needs adapting.

use tpm2::commands::SetPrimaryPolicy;
use tpm2::crypto::{Crypto, CryptoError, hmac};
use tpm2::errors::{Fmt1, Position, TpmRc};
use tpm2::{
    EntityHandle, Handle, Locality, Marshal, Name, TpmCap, TpmCc, TpmHt, TpmSt, TpmiAlgHash,
    TpmlPcrSelection, TpmsAuthCommand, TpmsAuthResponse, TpmsClockInfo, TpmsTaggedPolicy,
    TpmsTimeInfo, TpmtHa, TpmtHaBuf, TpmtSignature, Unmarshal,
};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::unmarshal_command;
use crate::platform::Platform;
use crate::session_shim::{self, AuthArea, MAX_SESSIONS};
use crate::state::State;

/// All the state of the stand-ins (in [`State`]).
pub(crate) struct HackState<C> {
    /// The one session slot (upstream's session table).
    pub(crate) session: Option<HackSession<C>>,
    /// The owner hierarchy's authPolicy (`gp.ownerPolicy` and `gp.ownerAlg`),
    /// if set by [`set_primary_policy`].
    owner_policy: Option<TpmtHaBuf>,
}

impl<C> Default for HackState<C> {
    fn default() -> Self {
        Self {
            session: None,
            owner_policy: None,
        }
    }
}

// Handles.

/// The handle of the one session slot (`POLICY_SESSION_FIRST`).
const SESSION_HANDLE: Handle = Handle(0x0300_0000);

/// Every `policySession` (and `TPM2_PolicyRestart`'s `sessionHandle`). The
/// session code ignores it, and uses the one session.
///
/// ATTN: Upstream's handle area parsing should validate it as a
/// `TPMI_SH_POLICY` (the reference implementation's
/// `TPMI_SH_POLICY_Unmarshal()`):
///
/// ```text
/// let handle = tpm2::TpmiShPolicy::try_from(handle)
///     .map_err(|e| e.with(Position::handle(index as u8 + 1)))?;
/// ```
pub(crate) const POLICY_SESSION: EntityHandle<'static> = EntityHandle::Handle(SESSION_HANDLE);

/// Every `authHandle` (`TPM2_PolicySecret`, `TPM2_PolicyNV`,
/// `TPM2_PolicyAuthorizeNV`, `TPM2_SetPrimaryPolicy`): the owner hierarchy,
/// whatever the command says.
pub(crate) const AUTH_HANDLE: EntityHandle<'static> = EntityHandle::OWNER;

/// Every `authObject` (`TPM2_PolicySigned`): an object nobody has loaded
/// (see [`validate_policy_signed`]). Needs upstream's object support.
pub(crate) const AUTH_OBJECT: EntityHandle<'static> =
    EntityHandle::Digest(Handle(0x8000_0000), TpmtHa::Sha256(&[0; 32]));

/// Every `nvIndex` (`TPM2_PolicyNV`, `TPM2_PolicyAuthorizeNV`): an index
/// nobody has defined (see [`nv_policy_read_checks`]). Needs upstream's NV
/// support.
pub(crate) const NV_INDEX: EntityHandle<'static> =
    EntityHandle::Digest(Handle(0x0100_0000), TpmtHa::Sha256(&[0; 32]));

/// Every `tpmKey` and `bind` (`TPM2_StartAuthSession`): `TPM_RH_NULL`, so
/// every session is unsalted and unbound, and has no `sessionKey`. Salted
/// and bound sessions need upstream's objects and entity authValues.
pub(crate) const NO_ENTITY: EntityHandle<'static> = EntityHandle::NULL;

/// `TPM_RC_REFERENCE_H0..H2`, indexed by handle position.
pub(crate) const REFERENCE_H: [TpmRc; 3] = [
    TpmRc::REFERENCE_H0,
    TpmRc::REFERENCE_H1,
    TpmRc::REFERENCE_H2,
];

/// `code`'s handle area, as hard-coded above (for its length, and for the
/// Names in cpHash and nameHash). Upstream's dispatch will know the number
/// of handles, and its handle area parsing their Names.
pub(crate) fn command_handles(code: TpmCc) -> &'static [EntityHandle<'static>] {
    match code {
        TpmCc::StartAuthSession => &[NO_ENTITY, NO_ENTITY],
        TpmCc::PolicySecret => &[AUTH_HANDLE, POLICY_SESSION],
        TpmCc::PolicySigned => &[AUTH_OBJECT, POLICY_SESSION],
        TpmCc::PolicyNV | TpmCc::PolicyAuthorizeNV => &[AUTH_HANDLE, NV_INDEX, POLICY_SESSION],
        TpmCc::SetPrimaryPolicy => &[AUTH_HANDLE],
        TpmCc::PolicyRestart
        | TpmCc::PolicyGetDigest
        | TpmCc::PolicyAuthValue
        | TpmCc::PolicyPassword
        | TpmCc::PolicyCommandCode
        | TpmCc::PolicyOR
        | TpmCc::PolicyLocality
        | TpmCc::PolicyCpHash
        | TpmCc::PolicyNameHash
        | TpmCc::PolicyTemplate
        | TpmCc::PolicyParameters
        | TpmCc::PolicyDuplicationSelect
        | TpmCc::PolicyNvWritten
        | TpmCc::PolicyPCR
        | TpmCc::PolicyAuthorize
        | TpmCc::PolicyCounterTimer
        | TpmCc::PolicyTicket
        | TpmCc::PolicyCapability
        | TpmCc::PolicyTransportSPDM => &[POLICY_SESSION],
        _ => &[],
    }
}

/// The handles of `code` that need authorization (with the USER role), in
/// order: the first ones of its handle area. Upstream's dispatch will know
/// these (`CommandAuthRole()`), including the ADMIN and DUP roles that no
/// implemented command has yet.
pub(crate) fn auth_handles(code: TpmCc) -> &'static [EntityHandle<'static>] {
    match code {
        TpmCc::PolicySecret
        | TpmCc::PolicyNV
        | TpmCc::PolicyAuthorizeNV
        | TpmCc::SetPrimaryPolicy => &[AUTH_HANDLE],
        _ => &[],
    }
}

// Command and response areas (`ExecuteCommand()`).

/// The most a command's authorization area adds: `authorizationSize` and
/// [`MAX_SESSIONS`] sessions.
pub(crate) const MAX_COMMAND_AUTH_SIZE: usize =
    u32::MAX_SIZE + MAX_SESSIONS * TpmsAuthCommand::MAX_SIZE;

/// The most a response's authorization area adds: `parameterSize` and
/// [`MAX_SESSIONS`] sessions.
pub(crate) const MAX_RESPONSE_AUTH_SIZE: usize =
    u32::MAX_SIZE + MAX_SESSIONS * TpmsAuthResponse::MAX_SIZE;

/// Skips the handle area (without looking at it: see [`command_handles`])
/// and, if the command has `sessions`, splits off the authorization area,
/// for [`session_shim::check_authorization`].
///
/// Returns the parameter area and the authorization area.
pub(crate) fn split_command(
    code: TpmCc,
    sessions: bool,
    cmd: &[u8],
) -> Result<(&[u8], Option<&[u8]>), TpmRc> {
    let mut rest = cmd
        .get(command_handles(code).len() * Handle::MAX_SIZE..)
        .ok_or(TpmRc::INSUFFICIENT.to_rc())?;
    if !sessions {
        return Ok((rest, None));
    }
    let auth_size = u32::unmarshal(&mut rest).map_err(|e| e.to_rc())? as usize;
    if auth_size < 9 || auth_size > rest.len() {
        return Err(TpmRc::SIZE.to_rc());
    }
    let (auth, params) = rest.split_at(auth_size);
    Ok((params, Some(auth)))
}

/// `BuildResponseHeader()` for a command with sessions: inserts
/// `parameterSize` after the response's handle area (only
/// `TPM2_StartAuthSession` has one so far), and appends the authorization
/// area ([`session_shim::build_response`]).
///
/// `len` is the length of the response's handle and parameter areas; returns
/// the new length.
pub(crate) fn finish_response<P: Platform>(
    state: &mut State<P>,
    code: TpmCc,
    auth: &AuthArea<'_>,
    len: usize,
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let handle_len = if code == TpmCc::StartAuthSession {
        Handle::MAX_SIZE
    } else {
        0
    };
    let param_len = len - handle_len;
    rsp_body.copy_within(handle_len..len, handle_len + u32::MAX_SIZE);
    rsp_body[handle_len..][..u32::MAX_SIZE].copy_from_slice(&(param_len as u32).to_be_bytes());
    let end = len + u32::MAX_SIZE;
    let (head, tail) = rsp_body.split_at_mut(end);
    let params = &head[handle_len + u32::MAX_SIZE..];
    Ok(end + session_shim::build_response(state, code, auth, params, tail)?)
}

// The session table.

/// Fixed-capacity bytes of at most one digest (`nonceTPM`, HMACs).
#[derive(Clone)]
pub(crate) struct DigestBytes {
    bytes: [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    len: usize,
}

impl DigestBytes {
    /// `len` zero bytes, to fill in place. `None` if `len` is more than a
    /// digest.
    pub(crate) fn zeroed(len: usize) -> Option<Self> {
        (len <= TpmiAlgHash::MAX_DIGEST_BYTES).then_some(Self {
            bytes: [0; TpmiAlgHash::MAX_DIGEST_BYTES],
            len,
        })
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.len]
    }
}

/// Upstream's loaded session: the state every session has (only `nonceTPM`
/// so far: there is no `sessionKey` without salted or bound sessions), plus
/// its [`SessionKind`](crate::session_shim::SessionKind).
pub(crate) struct HackSession<C> {
    pub(crate) kind: session_shim::SessionKind<C>,
    /// `nonceTPM`. Policy commands don't roll it: they don't use their
    /// `policySession` for authorization.
    pub(crate) nonce_tpm: DigestBytes,
}

/// `SessionCreate()`. There is a single session slot, which this overwrites.
///
/// ATTN: So there are no `TPM_RC_SESSION_HANDLES` or `TPM_RC_SESSION_MEMORY`
/// errors either.
pub(crate) fn add_session<P: Platform>(
    state: &mut State<P>,
    session: HackSession<P::Crypto>,
) -> Handle {
    state.hack.session = Some(session);
    SESSION_HANDLE
}

/// `SessionIsLoaded()`: whether `handle` is the one session's.
pub(crate) fn session_is_loaded<P: Platform>(state: &State<P>, handle: Handle) -> bool {
    state.hack.session.is_some() && handle == SESSION_HANDLE
}

/// `SessionGet()`: the one session, if there is one.
pub(crate) fn get_session<P: Platform>(
    state: &mut State<P>,
) -> Option<&mut HackSession<P::Crypto>> {
    state.hack.session.as_mut()
}

/// `SessionFlush()`: empties the one session slot, so that no session is
/// loaded.
pub(crate) fn remove_session<P: Platform>(state: &mut State<P>) {
    state.hack.session = None;
}

// Entities.

/// `IsObjectPresent()`: no object is ever loaded. Needs upstream's object
/// support.
pub(crate) fn object_is_present(_handle: Handle) -> bool {
    false
}

/// `EntityGetAuthValue()`: a hierarchy's authValue is empty until
/// `TPM2_HierarchyChangeAuth`, which is upstream's. (Only the owner
/// hierarchy, [`AUTH_HANDLE`], is ever authorized.)
pub(crate) fn entity_auth_value(_entity: EntityHandle<'_>) -> &'static [u8] {
    &[]
}

/// `EntityGetAuthPolicy()` and `IsAuthPolicyAvailable()`: the owner
/// hierarchy's authPolicy, if set by [`set_primary_policy`]. Needs
/// upstream's hierarchies (and objects, NV indices and PCRs).
pub(crate) fn entity_auth_policy<P: Platform>(
    state: &State<P>,
    entity: EntityHandle<'_>,
) -> Option<TpmtHaBuf> {
    match entity.handle() {
        Handle::RH_OWNER => state.hack.owner_policy.clone(),
        _ => None,
    }
}

/// Whether an NV index entity has `TPMA_NV_WRITTEN` set, or `None` if the
/// entity isn't an NV index. Needs upstream's NV support: no entity is an
/// NV index yet.
pub(crate) fn entity_nv_written(_entity: EntityHandle<'_>) -> Option<bool> {
    None
}

/// `IncrementLockout()`: the error for a failed authorization of `entity`.
/// Hierarchies other than `TPM_RH_LOCKOUT` are exempt from dictionary
/// attack protection (`IsDAExempted()`). ATTN: Dictionary attack protection
/// (counting failures, for `TPM_RC_AUTH_FAIL`) is upstream's.
pub(crate) fn auth_failure(entity: EntityHandle<'_>) -> Fmt1 {
    let handle = entity.handle();
    if handle.handle_type() == Some(TpmHt::Permanent) && handle != Handle::RH_LOCKOUT {
        TpmRc::BAD_AUTH
    } else {
        TpmRc::AUTH_FAIL
    }
}

/// The entity hierarchy of the hard-coded [`AUTH_HANDLE`] and
/// [`AUTH_OBJECT`] (`EntityGetHierarchy()`), for the tickets of
/// `TPM2_PolicySecret` and `TPM2_PolicySigned`.
pub(crate) fn entity_hierarchy(_entity: EntityHandle<'_>) -> Handle {
    Handle::RH_OWNER
}

/// Fake `TPM2_SetPrimaryPolicy` (TPM 2.0 Part 3, Section 24.6), so that the
/// owner hierarchy has an authPolicy for policy sessions to authorize with.
/// `authHandle` is hard-coded to the owner hierarchy ([`AUTH_HANDLE`]).
/// Upstream's hierarchy support replaces this.
pub(crate) fn set_primary_policy<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: SetPrimaryPolicy<'_> = unmarshal_command(&[AUTH_HANDLE], params)?;
    // The policy must be a digest of `hashAlg`, or empty for TPM_ALG_NULL.
    let policy = cmd.auth_policy.as_slice();
    let size_error = TpmRc::SIZE.with(Position::parameter(1));
    engine.state.hack.owner_policy = match cmd.hash_alg {
        Some(alg) => Some(TpmtHaBuf::new(alg, policy).ok_or(size_error)?),
        None if policy.is_empty() => None,
        None => return Err(size_error),
    };
    Ok(0)
}

/// Signature validation for `TPM2_PolicySigned` (`CryptValidateSignature()`
/// over `aHash`, or over the message for signature schemes that sign
/// messages; TPM 2.0 Part 3, Section 23.3). Needs upstream's object support:
/// no object is loaded, so this fails as for an unloaded `authObject`.
pub(crate) fn validate_policy_signed(
    _auth_object: Handle,
    _a_hash_parts: &[&[u8]],
    _auth: &TpmtSignature<'_>,
) -> Result<(), TpmRc> {
    Err(TpmRc::REFERENCE_H0)
}

/// The lookup of `nvIndex` and the read access check for `authHandle` of
/// `TPM2_PolicyNV` and `TPM2_PolicyAuthorizeNV`
/// (`NvGetIndexInfo()` and `NvReadAccessChecks()`).
/// Returns the index's `dataSize`. Needs upstream's NV support: no index is
/// defined, so this fails as for an undefined `nvIndex`.
pub(crate) fn nv_policy_read_checks(_auth_handle: Handle, _nv_index: Handle) -> Result<u16, TpmRc> {
    Err(TpmRc::HANDLE.with(Position::handle(2)))
}

/// Reads `out.len()` bytes of `nvIndex` at `offset`
/// (`NvGetIndexData()`). Needs upstream's NV support (see
/// [`nv_policy_read_checks`]).
pub(crate) fn nv_read(_nv_index: Handle, _offset: u16, _out: &mut [u8]) -> Result<(), TpmRc> {
    Err(TpmRc::HANDLE.with(Position::handle(2)))
}

/// `PCRComputeCurrentDigest()`.
///
/// Pretends every PCR is all zeros, which is their value after
/// `TPM2_Startup(TPM_SU_CLEAR)` for PCRs 0-15 (PC Client). The digest is
/// `H(PCR[i] || PCR[j] || ...)` over the selection, bank by bank, using the
/// session's hash algorithm. Needs upstream's PCR support.
pub(crate) fn pcr_digest<C: Crypto>(
    alg: TpmiAlgHash,
    pcrs: &TpmlPcrSelection,
) -> Result<TpmtHaBuf, CryptoError> {
    let mut stream = tpm2::crypto::HashContext::<C>::new(alg)?;
    let zeros = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    for bank in pcrs.as_slice() {
        for byte in bank.selection.pcrs() {
            for _ in 0..byte.count_ones() {
                stream.update(&zeros[..bank.hash.digest_size()])?;
            }
        }
    }
    let mut out = TpmtHaBuf::zeroed(alg);
    stream.finalize(out.digest_mut())?;
    Ok(out)
}

/// `gr.pcrCounter`, which PCR changes increment. Needs
/// upstream's PCR support.
pub(crate) fn pcr_counter() -> u32 {
    0
}

/// `g_time`, the TPM's time in milliseconds. Needs a clock. As it
/// never advances, nothing expires yet.
pub(crate) fn time() -> u64 {
    0
}

/// `g_timeEpoch`. Needs a clock.
pub(crate) fn time_epoch() -> u64 {
    0
}

/// `go.clock`, the TPM's Clock in milliseconds. Needs a clock.
fn clock() -> u64 {
    0
}

/// `TimeGetMarshaled()`: the TPM's current `TPMS_TIME_INFO`, marshaled.
///
/// `resetCount` and `restartCount` are the TPM's. Time and Clock are
/// [`time`] and [`clock`], which never advance, and Clock is always safe
/// (`go.clockSafe`). Needs a clock.
pub(crate) fn time_info<P: Platform>(state: &State<P>) -> [u8; TpmsTimeInfo::MAX_SIZE] {
    let info = TpmsTimeInfo {
        time: time(),
        clock_info: TpmsClockInfo {
            clock: clock(),
            reset_count: state.nv.persistent.reset_count,
            restart_count: state.nv.reset.restart_count,
            safe: true,
        },
    };
    let mut out = [0u8; TpmsTimeInfo::MAX_SIZE];
    // TPMS_TIME_INFO has no variable-size fields.
    let len = info.marshal(&mut out);
    debug_assert_eq!(len, out.len());
    out
}

/// `RETURN_IF_NV_IS_NOT_AVAILABLE`: Time and Clock stop while NV is
/// unavailable (`TPM_RC_NV_UNAVAILABLE`, `TPM_RC_NV_RATE`). Needs upstream's
/// NV support: NV is always available.
pub(crate) fn nv_is_available() -> Result<(), TpmRc> {
    Ok(())
}

/// The largest property [`get_one_capability`] reports: a
/// `TPMS_TAGGED_POLICY`.
pub(crate) const MAX_CAPABILITY_PROPERTY: usize = TpmsTaggedPolicy::MAX_SIZE;

/// The one property of a capability that `TPM2_PolicyCapability` compares
/// with (`AlgorithmCapGetOneImplemented()`, `ObjectCapGetOneLoaded()`,
/// `PermanentHandleGetOnePolicy()` and the rest), marshaled into `out` as
/// `TPM2_GetCapability` would report it. Returns its size, or `None` if the
/// TPM doesn't have it.
///
/// Needs upstream's `TPM2_GetCapability`. Until then, this only answers what
/// the stand-ins know:
///
/// - `TPM_CAP_HANDLES` for sessions (the one session slot) and transient
///   objects (none is ever loaded).
/// - `TPM_CAP_AUTH_POLICIES` for the hierarchies.
///
/// Every other capability and handle type fails as if the TPM didn't
/// implement it (`TPM_RC_VALUE` for `capability`), rather than reporting
/// that the property doesn't exist, which would satisfy `TPM_EO_NEQ`.
pub(crate) fn get_one_capability<P: Platform>(
    state: &State<P>,
    capability: TpmCap,
    property: u32,
    out: &mut [u8; MAX_CAPABILITY_PROPERTY],
) -> Result<Option<usize>, TpmRc> {
    let not_implemented = TpmRc::VALUE.with(Position::parameter(4));
    let handle = Handle(property);
    let (head, rest) = out.split_first_chunk_mut::<{ Handle::MAX_SIZE }>().unwrap();
    match capability {
        TpmCap::Handles => {
            let found = match handle.handle_type() {
                Some(TpmHt::Transient) => object_is_present(handle),
                // `SessionCapGetOneLoaded()` and `SessionCapGetOneSaved()`:
                // whether the session slot is in use, whatever the type.
                Some(TpmHt::HMACSession | TpmHt::PolicySession) => {
                    handle.0 & 0x00FF_FFFF == SESSION_HANDLE.0 & 0x00FF_FFFF
                        && state.hack.session.is_some()
                }
                Some(TpmHt::Persistent | TpmHt::NVIndex | TpmHt::PCR | TpmHt::Permanent) => {
                    return Err(not_implemented);
                }
                _ => return Err(TpmRc::HANDLE.with(Position::parameter(5))),
            };
            Ok(found.then(|| handle.marshal(head)))
        }
        TpmCap::AuthPolicies => {
            if handle.handle_type() != Some(TpmHt::Permanent) {
                return Err(TpmRc::VALUE.with(Position::parameter(5)));
            }
            let policy = match handle {
                Handle::RH_OWNER => state.hack.owner_policy.clone(),
                // Nothing sets the other hierarchies' authPolicy yet (their
                // `TPM2_SetPrimaryPolicy` is upstream's).
                Handle::RH_ENDORSEMENT | Handle::RH_PLATFORM | Handle::RH_LOCKOUT => None,
                // Other permanent handles have no authPolicy, and there are
                // no ACTs.
                _ => return Ok(None),
            };
            // A TPMS_TAGGED_POLICY, with TPM_ALG_NULL for no policy.
            let rest: &mut [u8; TpmtHa::MAX_SIZE] = rest.try_into().unwrap();
            let len = handle.marshal(head) + policy.as_ref().map(TpmtHa::from).marshal(rest);
            Ok(Some(len))
        }
        _ => Err(not_implemented),
    }
}

/// `IsSpdmSessionActive()`: the requester's and the TPM's key Names of the
/// SPDM secure channel that the command came over. Needs an SPDM transport:
/// no command comes over a secure channel.
pub(crate) fn spdm_session() -> Option<(Name<'static>, Name<'static>)> {
    None
}

/// `CONTEXT_INTEGRITY_HASH_ALG`, the HMAC algorithm of tickets.
/// Upstream decides this with the rest of the hierarchy/context support.
pub(crate) const TICKET_HASH_ALG: TpmiAlgHash = TpmiAlgHash::Sha256;

/// `HierarchyGetProof()`.
///
/// ATTN: This is a fixed, public value, so tickets made with it can be
/// forged. It only lets the ticket code paths run until upstream adds the
/// hierarchy proofs.
fn hierarchy_proof(_hierarchy: Handle) -> [u8; 32] {
    [0x5A; 32]
}

/// `TicketComputeAuth()` (TPM 2.0 Part 2, Section 10.6.5),
/// whose HMAC key is the hierarchy proof (see [`hierarchy_proof`]).
///
/// `timeout` is without `EXPIRATION_BIT`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn ticket_compute_auth<C: Crypto>(
    total_reset_count: u64,
    tag: TpmSt,
    hierarchy: Handle,
    timeout: u64,
    expires_on_reset: bool,
    cp_hash_a: &[u8],
    policy_ref: &[u8],
    entity_name: Name<'_>,
    out: &mut [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
) -> Result<usize, CryptoError> {
    let mut name_buf = [0u8; Name::MAX_BYTES];
    let tag = tag.id().to_be_bytes();
    let timeout = timeout.to_be_bytes();
    let epoch = time_epoch().to_be_bytes();
    let total_reset_count = total_reset_count.to_be_bytes();
    let mut parts: [&[u8]; 7] = [
        &tag,
        cp_hash_a,
        policy_ref,
        entity_name.to_bytes(&mut name_buf),
        &timeout,
        &[],
        &[],
    ];
    if timeout != [0; 8] {
        parts[5] = &epoch;
        if expires_on_reset {
            parts[6] = &total_reset_count;
        }
    }
    let proof = hierarchy_proof(hierarchy);
    Ok(hmac::<C>(TICKET_HASH_ALG, &proof, &parts, out)?
        .digest()
        .len())
}

/// `TicketComputeVerified()` (TPM 2.0 Part 2, Section 10.6.4),
/// whose HMAC key is the hierarchy proof (see [`hierarchy_proof`]).
pub(crate) fn ticket_compute_verified<C: Crypto>(
    hierarchy: Handle,
    digest: &[u8],
    key_name: Name<'_>,
    out: &mut [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
) -> Result<usize, CryptoError> {
    let mut name_buf = [0u8; Name::MAX_BYTES];
    let tag = TpmSt::VERIFIED.id().to_be_bytes();
    let proof = hierarchy_proof(hierarchy);
    Ok(hmac::<C>(
        TICKET_HASH_ALG,
        &proof,
        &[&tag, digest, key_name.to_bytes(&mut name_buf)],
        out,
    )?
    .digest()
    .len())
}
