//! Shared policy session helpers and entity resolution used by
//! `TPM2_StartAuthSession` and the `TPM2_Policy*` command handlers.

use tpm2::crypto::{Crypto, HashContext, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::{Handle, Name, NameBuf, TpmCc, TpmHt, TpmaNv, TpmiAlgHash, TpmtHaBuf};

use crate::Engine;
use crate::nv::index::NvIndexHeader;
use crate::object::reference_handle_rc;
use crate::pcr::PcrState;
use crate::platform::Platform;
use crate::state::Session;

/// Computes the bind value (`u1.boundEntity`) of a bound HMAC session
/// (`SessionComputeBoundEntity`, Part 1 §19.6.5).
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
pub(crate) fn position_limited_hierarchy(rc: TpmRc, pos: Position) -> TpmRc {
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
    /// Resolves a `TPMI_SH_POLICY` handle in `state.sessions` (Part 3 §5.4).
    ///
    /// - Non-policy MSO -> `TPM_RC_VALUE + pos`.
    /// - Unloaded slot -> `TPM_RC_REFERENCE_H0..H6`.
    /// - Slot occupied by an HMAC/audit session -> `TPM_RC_HANDLE + pos`.
    pub(crate) fn resolve_policy_session(
        &self,
        handle: Handle,
        pos: Position,
    ) -> Result<&Session, TpmRc> {
        if handle.handle_type() != Some(TpmHt::PolicySession) {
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
        if handle.handle_type() != Some(TpmHt::PolicySession) {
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
        &self,
        handle: Handle,
        pos: Position,
    ) -> Result<ResolvedEntity, TpmRc> {
        match handle.handle_type() {
            Some(TpmHt::Transient | TpmHt::Persistent) => {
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
                h if (Handle::RH_AUTH_00.0..=Handle::RH_AUTH_FF.0).contains(&h.0) => {
                    Err(TpmRc::HANDLE.with(pos))
                }
                _ => Err(TpmRc::VALUE.with(pos)),
            },
            _ => Err(TpmRc::VALUE.with(pos)),
        }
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
