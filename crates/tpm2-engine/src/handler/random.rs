use tpm2::commands::{GetRandom, StirRandom, responses};
use tpm2::crypto::Rng;
use tpm2::errors::TpmRc;
use tpm2::{Locality, Tpm2bDigest, TpmiStCommandTag};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{marshal_response, unmarshal_command};
use crate::platform::Platform;

/// Handles `TPM2_GetRandom`.
pub(crate) fn get_random<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    _tag: TpmiStCommandTag,
    params: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: GetRandom = unmarshal_command(&[], params)?;
    let count = usize::from(cmd.bytes_requested).min(Tpm2bDigest::CAP);

    let mut random_buf = [0u8; Tpm2bDigest::CAP];
    let out = &mut random_buf[..count];
    engine
        .state
        .rng
        .fill_bytes(out)
        .map_err(|_| TpmRc::FAILURE)?;

    let random_bytes = Tpm2bDigest::new(out).unwrap();
    Ok(marshal_response(
        &responses::GetRandom { random_bytes },
        rsp_body,
    ))
}

/// Handles `TPM2_StirRandom`.
///
/// Stricter than the TCG reference, which discards errors from stirring: any
/// [`Rng::stir_bytes`] error enters failure mode.
pub(crate) fn stir_random<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    _tag: TpmiStCommandTag,
    params: &[u8],
    _rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: StirRandom<'_> = unmarshal_command(&[], params)?;
    engine
        .state
        .rng
        .stir_bytes(cmd.in_data.as_slice())
        .map_err(|_| TpmRc::FAILURE)?;
    Ok(0)
}
