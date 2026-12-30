//! Shared policy session helpers, authorization timeout/ticket math, and
//! entity resolution used by `TPM2_StartAuthSession` and the `TPM2_Policy*`
//! command handlers.

use tpm2::crypto::{Crypto, HashContext, HmacContext, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Name, NameBuf, Tpm2bDigest, TpmCc, TpmHt, TpmSt, TpmaNv, TpmiAlgHash, TpmtHaBuf,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::nv::index::NvIndexHeader;
use crate::object::reference_handle_rc;
use crate::pcr::PcrState;
use crate::platform::Platform;
use crate::state::{MAX_ACTIVE_SESSIONS, SESSION_INDEX_MASK, Session};

/// Byte length of the TPM-specific `timeout` buffer returned by
/// `TPM2_PolicySigned` and `TPM2_PolicySecret`.
pub(crate) const AUTH_TIMEOUT_SIZE: usize = 8;

/// High bit of the encoded `timeout` buffer indicating that the authorization
/// expires on TPM Reset (`nonceTPM` was empty).
const AUTH_TIMEOUT_EXPIRATION_BIT: u64 = 1 << 63;

/// Encodes `auth_timeout` and `expires_on_reset` into the 8-byte `TPM2B_TIMEOUT`
/// payload returned by `TPM2_PolicySigned` and `TPM2_PolicySecret`.
pub(crate) const fn encode_auth_timeout(
    auth_timeout: u64,
    expires_on_reset: bool,
) -> [u8; AUTH_TIMEOUT_SIZE] {
    let mut val = auth_timeout & !AUTH_TIMEOUT_EXPIRATION_BIT;
    if expires_on_reset {
        val |= AUTH_TIMEOUT_EXPIRATION_BIT;
    }
    val.to_be_bytes()
}

/// Computes the absolute expiration timestamp (in TPM `Time` milliseconds) for
/// `TPM2_PolicySigned` and `TPM2_PolicySecret` (`ComputeAuthTimeout`,
/// Part 3 §23.3 / §23.4).
///
/// Returns `0` when `expiration == 0` (no time limit). Uses `unsigned_abs()` so
/// `i32::MIN` (`0x8000_0000`) is handled without signed overflow.
pub(crate) const fn compute_auth_timeout(
    time_ms: u64,
    start_time: u64,
    expiration: i32,
    nonce_tpm: &[u8],
) -> u64 {
    if expiration == 0 {
        return 0;
    }
    let exp_ms = (expiration.unsigned_abs() as u64).saturating_mul(1000);
    if nonce_tpm.is_empty() {
        exp_ms.saturating_add(time_ms % 1000)
    } else {
        start_time.saturating_add(exp_ms)
    }
}

/// Computes the bind value (`u1.boundEntity`) of a bound HMAC session
/// (`SessionComputeBoundEntity`, Part 1 §16.6.10).
///
/// Zero-pads `name` to `Name::MAX_BYTES` and XORs the trailing-zero-stripped
/// `auth` into the last `auth.len()` bytes.
pub(crate) fn compute_bound_entity(
    name: &[u8],
    auth: &[u8],
) -> Result<[u8; Name::MAX_BYTES], TpmRc> {
    const BIND_SIZE: usize = Name::MAX_BYTES;
    if name.len() > BIND_SIZE || auth.len() > BIND_SIZE {
        return Err(TpmRc::FAILURE);
    }
    let mut bind = [0u8; BIND_SIZE];
    bind[..name.len()].copy_from_slice(name);
    for (dst, &src) in bind[BIND_SIZE - auth.len()..].iter_mut().zip(auth) {
        *dst ^= src;
    }
    Ok(bind)
}

/// Attaches `pos` to unpositioned `TPM_RC_FW_LIMITED` / `TPM_RC_SVN_LIMITED`
/// errors returned by [`Engine::resolve_hierarchy_proof`].
fn position_limited_hierarchy(rc: TpmRc, pos: Position) -> TpmRc {
    if rc == TpmRc::FW_LIMITED.to_rc() {
        TpmRc::FW_LIMITED.with(pos)
    } else if rc == TpmRc::SVN_LIMITED.to_rc() {
        TpmRc::SVN_LIMITED.with(pos)
    } else {
        rc
    }
}

/// Extends `old` with `cc` and `extra` slices:
/// `H_authHash(old || cc || extra[0] || ...)`.
pub(crate) fn extend_policy_digest<C: Crypto>(
    old: &TpmtHaBuf,
    cc: TpmCc,
    extra: &[&[u8]],
) -> Result<TpmtHaBuf, TpmRc> {
    let alg = old.hash_alg();
    let mut ctx = HashContext::<C>::new(alg).map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    ctx.update(old.digest())
        .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    ctx.update(&cc.code().to_be_bytes())
        .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    for part in extra {
        ctx.update(part)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    }
    let mut out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let digest = ctx
        .finalize(&mut out)
        .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    Ok(digest.to_buf())
}

/// Performs the two-step policy digest extension used by `TPM2_PolicySigned`,
/// `TPM2_PolicySecret`, and `TPM2_PolicyAuthorize`:
///
/// 1. `digest1 = H_alg(base_digest || cc || name_bytes)`
/// 2. `new_digest = H_alg(digest1 || policy_ref)`
pub(crate) fn extend_policy_digest_two_step<C: Crypto>(
    base_digest: &[u8],
    alg: TpmiAlgHash,
    cc: TpmCc,
    name_bytes: &[u8],
    policy_ref: &[u8],
) -> Result<TpmtHaBuf, TpmRc> {
    let cc_bytes = cc.code().to_be_bytes();
    let mut step1_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let step1 = hash::<C>(alg, &[base_digest, &cc_bytes, name_bytes], &mut step1_buf)
        .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    let mut step2_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let step2 = hash::<C>(alg, &[step1.digest(), policy_ref], &mut step2_buf)
        .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
    Ok(step2.to_buf())
}

/// Entity kind resolved from a `TPMI_DH_ENTITY` handle (excluding `TPM_RH_NULL`).
pub(crate) enum ResolvedEntity {
    /// Loaded transient or persistent object (still resides in `state.objects`).
    Object(Handle),
    /// Defined, accessible NV Index with its decoded header.
    NvIndex(NvIndexHeader),
    /// Implemented PCR handle.
    Pcr(Handle),
    /// Enabled permanent entity (`RH_OWNER`, `RH_ENDORSEMENT`, `RH_PLATFORM`, `RH_LOCKOUT`).
    Permanent(Handle),
}

impl<P: Platform> Engine<'_, P> {
    /// Resolves a `TPMI_SH_POLICY` handle in `state.sessions` (Part 2 §7.5 & §9.10,
    /// Part 3 §5.4).
    ///
    /// - Non-policy MSO or index `>= MAX_ACTIVE_SESSIONS` -> `TPM_RC_VALUE + pos`.
    /// - Unloaded in-range slot -> `TPM_RC_REFERENCE_H0..H6`.
    /// - Slot occupied by an HMAC/audit session -> `TPM_RC_HANDLE + pos`.
    pub(crate) fn resolve_policy_session(
        &self,
        handle: Handle,
        pos: Position,
    ) -> Result<&Session, TpmRc> {
        if handle.handle_type() != Some(TpmHt::PolicySession)
            || (handle.0 & SESSION_INDEX_MASK) as usize >= MAX_ACTIVE_SESSIONS
        {
            return Err(TpmRc::VALUE.with(pos));
        }
        let session = self
            .state
            .sessions
            .get(handle)
            .ok_or_else(|| reference_handle_rc(pos))?;
        if session.handle != handle || session.policy().is_none() {
            return Err(TpmRc::HANDLE.with(pos));
        }
        Ok(session)
    }

    /// Mutable variant of [`Self::resolve_policy_session`].
    pub(crate) fn resolve_policy_session_mut(
        &mut self,
        handle: Handle,
        pos: Position,
    ) -> Result<&mut Session, TpmRc> {
        if handle.handle_type() != Some(TpmHt::PolicySession)
            || (handle.0 & SESSION_INDEX_MASK) as usize >= MAX_ACTIVE_SESSIONS
        {
            return Err(TpmRc::VALUE.with(pos));
        }
        let session = self
            .state
            .sessions
            .get_mut(handle)
            .ok_or_else(|| reference_handle_rc(pos))?;
        if session.handle != handle || session.policy().is_none() {
            return Err(TpmRc::HANDLE.with(pos));
        }
        Ok(session)
    }

    /// Resolves load status and hierarchy enablement for a non-null
    /// `TPMI_DH_ENTITY` handle (Part 3 §5.4 `EntityGetLoadStatus`).
    pub(crate) fn resolve_entity(
        &mut self,
        handle: Handle,
        pos: Position,
    ) -> Result<ResolvedEntity, TpmRc> {
        match handle.handle_type() {
            Some(TpmHt::Transient | TpmHt::Persistent) => {
                self.ensure_object_loaded(handle, pos, false)?;
                let _ = self.resolve_object(handle, pos)?;
                Ok(ResolvedEntity::Object(handle))
            }
            Some(TpmHt::NVIndex) => {
                let hdr = self.nv_accessible_index_header(handle, pos)?;
                Ok(ResolvedEntity::NvIndex(hdr))
            }
            Some(TpmHt::PCR) => {
                if self.state.pcrs.attributes(handle.0 as usize).is_some() {
                    Ok(ResolvedEntity::Pcr(handle))
                } else {
                    Err(TpmRc::VALUE.with(pos))
                }
            }
            Some(TpmHt::Permanent) => match handle {
                Handle::RH_OWNER => {
                    if !self.state.nv.clear.sh_enable {
                        return Err(TpmRc::HIERARCHY.with(pos));
                    }
                    Ok(ResolvedEntity::Permanent(handle))
                }
                Handle::RH_ENDORSEMENT => {
                    if !self.state.nv.clear.eh_enable {
                        return Err(TpmRc::HIERARCHY.with(pos));
                    }
                    Ok(ResolvedEntity::Permanent(handle))
                }
                Handle::RH_PLATFORM => {
                    if !self.state.ph_enable {
                        return Err(TpmRc::HIERARCHY.with(pos));
                    }
                    Ok(ResolvedEntity::Permanent(handle))
                }
                Handle::RH_LOCKOUT => Ok(ResolvedEntity::Permanent(handle)),
                _ => Err(TpmRc::VALUE.with(pos)),
            },
            _ => Err(TpmRc::VALUE.with(pos)),
        }
    }

    /// Validates `nonceTPM`, `auth_timeout`, and `cpHashA` against `session`
    /// (`PolicyParameterChecks`, Part 3 §23.3 / §23.4).
    pub(crate) fn policy_parameter_checks(
        &self,
        session: &Session,
        auth_timeout: u64,
        cp_hash_a: &[u8],
        nonce_tpm: &[u8],
        blame: (Position, Position, Position),
    ) -> Result<(), TpmRc> {
        let (blame_nonce, blame_cp_hash, blame_expiration) = blame;
        let policy = session.policy().ok_or(TpmRc::FAILURE)?;

        if !nonce_tpm.is_empty() && !P::Crypto::ct_eq(nonce_tpm, session.nonce_tpm.as_slice()) {
            return Err(TpmRc::VALUE.with(blame_nonce));
        }

        if auth_timeout != 0
            && (auth_timeout < self.state.time_ms
                || policy.epoch != self.state.nv.persistent.time_epoch)
        {
            return Err(TpmRc::EXPIRED.with(blame_expiration));
        }

        if !cp_hash_a.is_empty() {
            if cp_hash_a.len() != policy.digest.digest().len() {
                return Err(TpmRc::SIZE.with(blame_cp_hash));
            }
            if let Some(existing) = &policy.cp_hash
                && existing.digest() != cp_hash_a
            {
                return Err(TpmRc::CPHASH);
            }
        }

        Ok(())
    }

    /// Computes the HMAC digest for a `TPMT_TK_AUTH` ticket (`TicketComputeAuth`,
    /// Part 2 §10.6.6):
    ///
    /// `HMAC(proof, tag || cpHashA || policyRef || entityName || timeout_masked
    ///       [|| timeEpoch [|| totalResetCount]])`
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn compute_auth_ticket<'a>(
        &self,
        tag: TpmSt,
        hierarchy: Handle,
        hierarchy_pos: Position,
        cp_hash_a: &[u8],
        policy_ref: &[u8],
        entity_name: &[u8],
        auth_timeout: u64,
        expires_on_reset: bool,
        out_buf: &'a mut [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    ) -> Result<Tpm2bDigest<'a>, TpmRc> {
        let proof = self
            .resolve_hierarchy_proof(hierarchy)
            .map_err(|rc| position_limited_hierarchy(rc, hierarchy_pos))?;

        let mut ctx = HmacContext::<P::Crypto>::new(P::CONTEXT_INTEGRITY_HASH_ALG, proof)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
        let mut feed = |bytes: &[u8]| {
            ctx.update(bytes)
                .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))
        };
        feed(&tag.id().to_be_bytes())?;
        feed(cp_hash_a)?;
        feed(policy_ref)?;
        feed(entity_name)?;
        let timeout_masked = auth_timeout & !AUTH_TIMEOUT_EXPIRATION_BIT;
        feed(&timeout_masked.to_be_bytes())?;
        if timeout_masked != 0 {
            feed(&self.state.nv.persistent.time_epoch.to_be_bytes())?;
            if expires_on_reset {
                feed(&self.state.nv.persistent.total_reset_count.to_be_bytes())?;
            }
        }
        let mut mac_buf = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
        let mac = ctx
            .finalize(&mut *mac_buf)
            .map_err(|e| e.map_unsupported(TpmRc::HASH.to_rc()))?;
        let len = mac.digest().len();
        out_buf[..len].copy_from_slice(mac.digest());
        Tpm2bDigest::new(&out_buf[..len]).ok_or(TpmRc::FAILURE)
    }

    /// Computes the entity `Name` and owning ticket hierarchy (`EntityGetHierarchy`)
    /// for a [`ResolvedEntity`].
    pub(crate) fn entity_name_and_hierarchy(
        &self,
        entity: &ResolvedEntity,
    ) -> Result<(NameBuf, Handle), TpmRc> {
        match entity {
            ResolvedEntity::Object(handle) => {
                let obj = self.state.objects.get(*handle).ok_or(TpmRc::FAILURE)?;
                if obj.sequence.is_some() {
                    Ok((NameBuf::Empty, Handle::RH_NULL))
                } else {
                    Ok((obj.name.clone(), obj.hierarchy))
                }
            }
            ResolvedEntity::NvIndex(hdr) => {
                let name = hdr.compute_name::<P::Crypto>()?;
                let hierarchy = if hdr.attributes.contains(TpmaNv::PLATFORMCREATE) {
                    Handle::RH_PLATFORM
                } else {
                    Handle::RH_OWNER
                };
                Ok((name, hierarchy))
            }
            ResolvedEntity::Pcr(handle) => Ok((NameBuf::Handle(*handle), Handle::RH_OWNER)),
            ResolvedEntity::Permanent(handle) => {
                let hierarchy = match *handle {
                    Handle::RH_PLATFORM | Handle::RH_ENDORSEMENT | Handle::RH_NULL => *handle,
                    _ => Handle::RH_OWNER,
                };
                Ok((NameBuf::Handle(*handle), hierarchy))
            }
        }
    }
}
