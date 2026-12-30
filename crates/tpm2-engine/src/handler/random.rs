use tpm2::commands::{GetRandom, StirRandom, responses};
use tpm2::crypto::Rng;
use tpm2::errors::TpmRc;
use tpm2::{Locality, Tpm2bDigest, TpmCc, TpmiStCommandTag};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::{MAX_COMMAND_SIZE, MAX_RESPONSE_BODY};
use crate::handler::unmarshal_command;
use crate::platform::Platform;
use crate::session::{
    marshal_empty_response_with_sessions, marshal_response_with_sessions, parse_sessions,
};

/// Handles `TPM2_GetRandom`.
pub(crate) fn get_random<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let mut sessions = parse_sessions(
        TpmCc::GetRandom,
        tag,
        &mut body,
        &[],
        0,
        &engine.state.sessions,
    )?;
    engine.verify_non_auth_sessions(&mut sessions)?;
    let cmd: GetRandom = unmarshal_command(&[], body)?;
    let count = usize::from(cmd.bytes_requested).min(Tpm2bDigest::CAP);

    let mut random_buf = [0u8; Tpm2bDigest::CAP];
    let out = &mut random_buf[..count];
    engine
        .state
        .rng
        .fill_bytes(out)
        .map_err(|_| TpmRc::FAILURE)?;

    let random_bytes = Tpm2bDigest::new(out).unwrap();
    marshal_response_with_sessions(
        engine,
        &responses::GetRandom { random_bytes },
        &sessions,
        rsp_body,
    )
}

/// Handles `TPM2_StirRandom`.
///
/// Stricter than the TCG reference, which discards errors from stirring: any
/// [`Rng::stir_bytes`] error enters failure mode.
pub(crate) fn stir_random<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let mut sessions = parse_sessions(
        TpmCc::StirRandom,
        tag,
        &mut body,
        &[],
        0,
        &engine.state.sessions,
    )?;
    let mut decrypt_buf = Zeroizing::new([0u8; MAX_COMMAND_SIZE]);
    let body = engine.finish_command_sessions(&mut sessions, body, &mut decrypt_buf)?;
    let cmd: StirRandom<'_> = unmarshal_command(&[], body)?;
    engine
        .state
        .rng
        .stir_bytes(cmd.in_data.as_slice())
        .map_err(|_| TpmRc::FAILURE)?;
    marshal_empty_response_with_sessions(engine, &sessions, rsp_body)
}
