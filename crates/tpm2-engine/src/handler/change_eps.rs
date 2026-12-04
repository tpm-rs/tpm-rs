use crate::Platform;
use crate::TpmEngine;
use crate::handle_checks::{Tpmi, check};
use crate::req_resp::RequestThenResponse;
use crate::secret_sizes::{PRIMARY_SEED_SIZE, PROOF_SIZE};
use tpm2::Handle;
#[allow(unused_imports)]
use tpm2::TpmCc;
use tpm2::commands::ChangeEPS;
use tpm2::errors::{Position, TpmRc};

/// Handles the [TpmCc::ChangeEPS] (`0x124`) command.
///
/// # Description
/// This command replaces the current Endorsement Primary Seed (EPS) with a new value from the RNG,
/// invalidating all objects in the Endorsement hierarchy. It also flushes all endorsement objects,
/// clears endorsement auth and policy, enables endorsement hierarchy, and generates a new `ehProof`.
///
/// # Spec Citation
/// TCG TPM 2.0 Library Specification, Part 3: Commands, Section 24.3 (TPM2_ChangeEPS).
pub(crate) fn change_eps<P: Platform>(
    engine: &mut TpmEngine<P>,
    request_response: RequestThenResponse<'_, '_>,
) -> Result<(), TpmRc> {
    let mut request = request_response;

    let handles = request.try_unmarshal_handles::<ChangeEPS>()?;
    let [auth_handle] = handles;
    check(auth_handle, Tpmi::RhPlatform, Position::handle(1))?;
    let auth_handle = auth_handle.0;

    if auth_handle != Handle::RH_PLATFORM.0 {
        return Err(TpmRc::VALUE.with(Position::handle(1)));
    }

    let (session_responses, num_sessions) = engine.parse_and_validate_sessions(&mut request)?;

    let _cmd = request.try_unmarshal_command::<ChangeEPS>(handles)?;
    if request.remaining_bytes() != 0 {
        return Err(TpmRc::SIZE.to_rc());
    }

    // The command needs NV update (`RETURN_IF_NV_IS_NOT_AVAILABLE`, `ChangeEPS.c`).
    engine.return_if_nv_is_not_available()?;

    let mut new_ep_seed = [0u8; 64];
    let mut new_eh_proof = [0u8; 64];

    engine.crypt_random_generate(&mut new_ep_seed[..PRIMARY_SEED_SIZE])?;
    engine.crypt_random_generate(&mut new_eh_proof[..PROOF_SIZE])?;

    engine.nv_clear_orderly()?;

    // Update state
    engine
        .state
        .nv
        .persistent
        .ep_seed
        .copy_from_slice(&new_ep_seed);
    engine.state.nv.persistent.ep_seed_size = PRIMARY_SEED_SIZE as u16;

    engine
        .state
        .nv
        .persistent
        .eh_proof
        .copy_from_slice(&new_eh_proof);
    engine.state.nv.persistent.eh_proof_size = PROOF_SIZE as u16;

    engine.state.nv.clear.eh_enable = true;
    engine.state.nv.persistent.endorsement_auth = crate::owned::OwnedAuth::default();
    engine.state.nv.persistent.endorsement_policy = crate::owned::OwnedDigest::default();
    engine.state.nv.persistent.endorsement_alg = None;

    // Flush loaded objects in endorsement hierarchy
    for slot in engine.state.transient_objects.iter_mut() {
        if let Some(obj) = slot
            && crate::hierarchy::normalize(obj.hierarchy) == Handle::RH_ENDORSEMENT.0
        {
            *slot = None;
        }
    }

    // Flush evict objects of the endorsement hierarchy stored in NV (`NvFlushHierarchy`).
    engine.nv_flush_hierarchy(Handle::RH_ENDORSEMENT.0)?;

    engine.save_hierarchy_auths();

    let response = request.into_response();
    engine.write_response_none(response, &session_responses[..num_sessions])?;
    Ok(())
}
