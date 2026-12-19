//! Shared session and entity resolution helpers used by `TPM2_StartAuthSession`
//! and the `TPM2_Policy*` command handlers.

use tpm2::errors::{Position, TpmRc};
use tpm2::{Handle, Name, NameBuf, TpmHt, TpmaNv};

use crate::Engine;
use crate::nv::index::NvIndexHeader;
use crate::pcr::PcrState;
use crate::platform::Platform;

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
