use crate::Platform;
use crate::TpmEngine;
use crate::handle_checks::{Tpmi, check};
use crate::req_resp::RequestThenResponse;
use crate::secret_sizes::{PRIMARY_SEED_SIZE, PROOF_SIZE};
use tpm2::Handle;
#[allow(unused_imports)]
use tpm2::TpmCc;
use tpm2::commands::ChangePPS;
use tpm2::errors::{Position, TpmRc};

/// Handles the [TpmCc::ChangePPS] (`0x125`) command.
///
/// # Description
/// This command replaces the current Platform Primary Seed (PPS) with a new value from the RNG,
/// invalidating all objects in the Platform hierarchy. It also flushes all platform objects,
/// clears platform policy, and generates a new `phProof` value.
///
/// # Spec Citation
/// TCG TPM 2.0 Library Specification, Part 3: Commands, Section 24.2 (TPM2_ChangePPS).
pub(crate) fn change_pps<P: Platform>(
    engine: &mut TpmEngine<P>,
    request_response: RequestThenResponse<'_, '_>,
) -> Result<(), TpmRc> {
    let mut request = request_response;

    let handles = request.try_unmarshal_handles::<ChangePPS>()?;
    let [auth_handle] = handles;
    check(auth_handle, Tpmi::RhPlatform, Position::handle(1))?;
    let auth_handle = auth_handle.0;

    if auth_handle != Handle::RH_PLATFORM.0 {
        return Err(TpmRc::VALUE.with(Position::handle(1)));
    }

    let (session_responses, num_sessions) = engine.parse_and_validate_sessions(&mut request)?;

    let _cmd = request.try_unmarshal_command::<ChangePPS>(handles)?;
    if request.remaining_bytes() != 0 {
        return Err(TpmRc::SIZE.to_rc());
    }

    // Check if NV is available (`RETURN_IF_NV_IS_NOT_AVAILABLE`, `ChangePPS.c`).
    engine.return_if_nv_is_not_available()?;

    let mut new_pp_seed = [0u8; 64];
    let mut new_ph_proof = [0u8; 64];

    engine.crypt_random_generate(&mut new_pp_seed[..PRIMARY_SEED_SIZE])?;
    engine.crypt_random_generate(&mut new_ph_proof[..PROOF_SIZE])?;

    engine.nv_clear_orderly()?;

    // Update state
    engine
        .state
        .nv
        .persistent
        .pp_seed
        .copy_from_slice(&new_pp_seed);
    engine.state.nv.persistent.pp_seed_size = PRIMARY_SEED_SIZE as u16;

    engine
        .state
        .nv
        .persistent
        .ph_proof
        .copy_from_slice(&new_ph_proof);
    engine.state.nv.persistent.ph_proof_size = PROOF_SIZE as u16;

    engine.state.nv.clear.platform_policy = crate::owned::OwnedDigest::default();
    engine.state.nv.clear.platform_alg = None;
    engine.state.nv.persistent.pcr_policy_alg = None;
    engine.state.nv.persistent.pcr_policy = crate::owned::OwnedDigest::default();

    // Flush loaded objects in platform hierarchy
    for slot in engine.state.transient_objects.iter_mut() {
        if let Some(obj) = slot
            && crate::hierarchy::normalize(obj.hierarchy) == Handle::RH_PLATFORM.0
        {
            *slot = None;
        }
    }

    // Flush platform evict objects stored in NV (`NvFlushHierarchy(TPM_RH_PLATFORM)`; NV
    // indices are not affected).
    engine.nv_flush_hierarchy(Handle::RH_PLATFORM.0)?;

    engine.save_hierarchy_auths();

    let response = request.into_response();
    engine.write_response_none(response, &session_responses[..num_sessions])?;
    Ok(())
}
