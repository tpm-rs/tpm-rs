//! Handler for `TPM2_ReadPublic` (`0x00000173`, Part 3 §12.4).

use tpm2::commands::{ReadPublic, responses};
use tpm2::errors::{Position, TpmRc};
use tpm2::{Locality, Tpm2b, TpmiStCommandTag, UnmarshalCommand};

use crate::Engine;
use crate::dispatch::MAX_RESPONSE_BODY;
use crate::handler::{to_entity_handles, unmarshal_command};
use crate::object::PublicKeyExportBuf;
use crate::platform::Platform;
use crate::session::{marshal_response_with_sessions, parse_sessions};

/// Handles `TPM2_ReadPublic` (Part 3, Section 12.4).
pub(crate) fn read_public<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let raw_handles = ReadPublic::unmarshal_handles(&mut body)?;
    engine.ensure_object_loaded(raw_handles[0], Position::handle(1), false)?;
    let obj = engine.resolve_object(raw_handles[0], Position::handle(1))?;

    let sessions = parse_sessions(tag, &mut body, 0, &engine.state.sessions)?;
    let handles = to_entity_handles(raw_handles);
    let _cmd: ReadPublic<'_> = unmarshal_command(&handles, body)?;

    // Part 3 §12.4: sequence objects have no public area (`TPM_RC_SEQUENCE`).
    if obj.sequence.is_some() {
        return Err(TpmRc::SEQUENCE);
    }

    let mut key_buf = PublicKeyExportBuf::default();
    let out_public = obj.export_public(&mut key_buf)?;
    marshal_response_with_sessions(
        &responses::ReadPublic {
            out_public: Tpm2b(out_public),
            name: obj.name.as_name(),
            qualified_name: obj.qualified_name.as_name(),
        },
        &sessions,
        rsp_body,
    )
}
