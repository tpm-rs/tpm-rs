//! Authorization session area parsing, password verification, and session
//! response marshaling (TPM 2.0 Part 1, "Authorizations and Sessions").

use tpm2::crypto::Crypto;
use tpm2::errors::{Position, TpmRc, UnmarshalError};
use tpm2::{
    Handle, Marshal, Response, Tpm2bAuth, Tpm2bData, Tpm2bNonce, TpmHt, TpmaObject, TpmaSession,
    TpmiStCommandTag, TpmsAuthCommand, TpmsAuthResponse, Unmarshal,
};
use zeroize::Zeroizing;

use crate::dispatch::MAX_RESPONSE_BODY;
use crate::object::LoadedObject;
use crate::platform::SlotStorage;
use crate::state::{MAX_ACTIVE_SESSIONS, SESSION_INDEX_MASK, Session, SessionStore};

/// Maximum number of authorization sessions per command (`MAX_SESSION_NUM`).
pub(crate) const MAX_SESSIONS: usize = 3;

/// Minimum byte length of a single marshaled `TPMS_AUTH_COMMAND`
/// (`sessionHandle` 4B + empty `nonce` 2B + `sessionAttributes` 1B + empty `hmac` 2B).
const MIN_AUTH_SESSION_SIZE: usize = 9;

fn reference_session_rc(session_num: u8) -> TpmRc {
    match session_num {
        1 => TpmRc::REFERENCE_S0,
        2 => TpmRc::REFERENCE_S1,
        3 => TpmRc::REFERENCE_S2,
        _ => unreachable!(),
    }
}

/// Parsed authorization sessions from a command's session area.
#[derive(Clone, Copy)]
pub(crate) struct ParsedSessions<'a> {
    pub(crate) tag: TpmiStCommandTag,
    pub(crate) auths: [TpmsAuthCommand<'a>; MAX_SESSIONS],
    pub(crate) count: usize,
}

impl<'a> ParsedSessions<'a> {
    /// Returns the slice of parsed [`TpmsAuthCommand`] entries.
    pub(crate) fn as_slice(&self) -> &[TpmsAuthCommand<'a>] {
        &self.auths[..self.count]
    }
}

/// Returns the first authorization session or [`TpmRc::AUTH_MISSING`].
pub(crate) fn require_single_auth<'a>(
    sessions: &'a ParsedSessions<'a>,
) -> Result<&'a TpmsAuthCommand<'a>, TpmRc> {
    sessions.as_slice().first().ok_or(TpmRc::AUTH_MISSING)
}

/// Returns the first two authorization sessions or [`TpmRc::AUTH_MISSING`].
pub(crate) fn require_two_auths<'a>(
    sessions: &'a ParsedSessions<'a>,
) -> Result<(&'a TpmsAuthCommand<'a>, &'a TpmsAuthCommand<'a>), TpmRc> {
    match sessions.as_slice() {
        [first, second, ..] => Ok((first, second)),
        _ => Err(TpmRc::AUTH_MISSING),
    }
}

/// Authorizes USER-role password access to `obj` on `session_num` (1-indexed).
pub(crate) fn authorize_object_user_at<C: Crypto>(
    obj: &LoadedObject<C>,
    auth: &TpmsAuthCommand<'_>,
    session_num: u8,
) -> Result<(), TpmRc> {
    let pos = Position::session(session_num);
    if obj.sequence.is_none() {
        if !obj.has_auth_available() {
            return Err(TpmRc::AUTH_UNAVAILABLE);
        }
        // Part 3 §5.6 item 7.1: USER role with `userWithAuth` clear requires a
        // policy session (`TPM_RC_POLICY_FAIL`).
        if !obj.object_attributes.contains(TpmaObject::USER_WITH_AUTH) {
            return Err(TpmRc::POLICY_FAIL.with(pos));
        }
    }
    if !verify_password_auth::<C>(auth, obj.auth_value.as_slice()) {
        let rc = if obj.sequence.is_some() || obj.object_attributes.contains(TpmaObject::NO_DA) {
            TpmRc::BAD_AUTH
        } else {
            TpmRc::AUTH_FAIL
        };
        return Err(rc.with(pos));
    }
    Ok(())
}

/// Authorizes ADMIN-role password access to `obj` on `session_num` (1-indexed).
pub(crate) fn authorize_object_admin_at<C: Crypto>(
    obj: &LoadedObject<C>,
    auth: &TpmsAuthCommand<'_>,
    session_num: u8,
) -> Result<(), TpmRc> {
    let pos = Position::session(session_num);
    if obj.sequence.is_none() {
        if !obj.has_auth_available() {
            return Err(TpmRc::AUTH_UNAVAILABLE);
        }
        // Part 3 §5.6 item 5.1: ADMIN role with `adminWithPolicy` set requires
        // a policy session (`TPM_RC_AUTH_TYPE`).
        if obj
            .object_attributes
            .contains(TpmaObject::ADMIN_WITH_POLICY)
        {
            return Err(TpmRc::AUTH_TYPE);
        }
    }
    if !verify_password_auth::<C>(auth, obj.auth_value.as_slice()) {
        let rc = if obj.sequence.is_some() || obj.object_attributes.contains(TpmaObject::NO_DA) {
            TpmRc::BAD_AUTH
        } else {
            TpmRc::AUTH_FAIL
        };
        return Err(rc.with(pos));
    }
    Ok(())
}

/// Authorizes USER-role password access to an optional signing handle (`None`
/// represents `TPM_RH_NULL`, which has an empty `authValue` and is DA-exempt)
/// on `session_num` (1-indexed).
pub(crate) fn authorize_optional_signer_at<C: Crypto>(
    signer: Option<&LoadedObject<C>>,
    auth: &TpmsAuthCommand<'_>,
    session_num: u8,
) -> Result<(), TpmRc> {
    match signer {
        Some(obj) => authorize_object_user_at::<C>(obj, auth, session_num),
        None => {
            if !verify_password_auth::<C>(auth, &[]) {
                return Err(TpmRc::BAD_AUTH.with(Position::session(session_num)));
            }
            Ok(())
        }
    }
}

/// Parses the authorization area following the handle area when `tag` is
/// [`TpmiStCommandTag::Sessions`], validating that any `TPM_RS_PW` session
/// corresponds to one of the command's `n_auth` authorized handles.
pub(crate) fn parse_sessions<'a, S: SlotStorage<Item = Session>>(
    tag: TpmiStCommandTag,
    body: &mut &'a [u8],
    n_auth: usize,
    sessions: &SessionStore<S>,
) -> Result<ParsedSessions<'a>, TpmRc> {
    let empty_auth = TpmsAuthCommand {
        session_handle: Handle::RS_PW,
        nonce: Tpm2bNonce::default(),
        session_attributes: TpmaSession(0),
        hmac: Tpm2bAuth::default(),
    };
    let mut parsed = ParsedSessions {
        tag,
        auths: [empty_auth; MAX_SESSIONS],
        count: 0,
    };

    if tag != TpmiStCommandTag::Sessions {
        if n_auth > 0 {
            return Err(TpmRc::AUTH_MISSING);
        }
        return Ok(parsed);
    }

    let auth_size = u32::unmarshal(body).map_err(UnmarshalError::to_rc)? as usize;
    // Part 3 §5.5 item 3: `authorizationSize` must be at least one minimal
    // session (9 bytes) and fit within the remaining command buffer.
    if auth_size < MIN_AUTH_SESSION_SIZE {
        return Err(TpmRc::AUTHSIZE);
    }
    let (mut auth_slice, rest) = body.split_at_checked(auth_size).ok_or(TpmRc::AUTHSIZE)?;
    *body = rest;

    while !auth_slice.is_empty() {
        // Part 3 §5.5 item 4.3: more than `MAX_SESSION_NUM` (3) sessions in
        // `authorizationSize` returns `TPM_RC_AUTHSIZE`.
        if parsed.count >= MAX_SESSIONS {
            return Err(TpmRc::AUTHSIZE);
        }
        let session_num = (parsed.count + 1) as u8;
        let session_pos = Position::session(session_num);

        // Unmarshal `TPMS_AUTH_COMMAND` fields in wire order so that
        // `TPMI_SH_AUTH_SESSION` handle-type checks and `TPMA_SESSION`
        // reserved-bit checks occur at their specification positions
        // (Part 2 §9.8 & §8.4).
        let session_handle = Handle::unmarshal(&mut auth_slice).map_err(|e| e.with(session_pos))?;
        let is_pw = session_handle == Handle::RS_PW;
        if !is_pw {
            let valid_type = matches!(
                session_handle.handle_type(),
                Some(TpmHt::HMACSession | TpmHt::PolicySession)
            );
            let index = (session_handle.0 & SESSION_INDEX_MASK) as usize;
            if !valid_type || index >= MAX_ACTIVE_SESSIONS {
                // Part 2 §7.2 & §9.8 (`TPMI_SH_AUTH_SESSION`) and `tcgtpm`
                // (`Marshal.c`) specify `TPM_RC_VALUE` here, whereas Part 3
                // §5.5 item 4.1 specifies `TPM_RC_HANDLE`.
                return Err(TpmRc::VALUE.with(session_pos));
            }
        }
        let nonce = Tpm2bNonce::unmarshal(&mut auth_slice).map_err(|e| e.with(session_pos))?;
        let session_attributes =
            TpmaSession::unmarshal(&mut auth_slice).map_err(|e| e.with(session_pos))?;
        if (session_attributes.0 & !TpmaSession::all().bits()) != 0 {
            return Err(TpmRc::RESERVED_BITS.with(session_pos));
        }
        let hmac = Tpm2bAuth::unmarshal(&mut auth_slice).map_err(|e| e.with(session_pos))?;
        let auth = TpmsAuthCommand {
            session_handle,
            nonce,
            session_attributes,
            hmac,
        };

        if is_pw {
            // Part 1, "Password Authorizations": only `continueSession` may be
            // set and the nonce must be empty.
            if !auth
                .session_attributes
                .difference(TpmaSession::CONTINUE_SESSION)
                .is_empty()
            {
                return Err(TpmRc::ATTRIBUTES.with(session_pos));
            }
            if !auth.nonce.as_slice().is_empty() {
                return Err(TpmRc::NONCE.with(session_pos));
            }
        } else {
            let Some(loaded) = sessions.get(session_handle) else {
                return Err(reference_session_rc(session_num));
            };
            // Part 3 §5.5 item 4.2 Note (`SessionProcess.c:1278-1280`): when
            // HMAC and policy sessions share a slot table, the handle MSO must
            // match the loaded session's type.
            if loaded.handle != session_handle {
                return Err(TpmRc::HANDLE.with(session_pos));
            }
            // TODO: wire loaded HMAC / policy / audit / parameter-encryption
            // session execution in a follow-up PR; fail closed until then.
            return Err(reference_session_rc(session_num));
        }

        parsed.auths[parsed.count] = auth;
        parsed.count += 1;
    }

    // Part 3 §5.5 item 4.4.2 / Part 1 §15.6.4 & §16.4: a session not used for
    // authorization must have `decrypt`, `encrypt`, or `audit` set; `TPM_RS_PW`
    // cannot carry any of those attributes.
    if parsed.count > n_auth {
        return Err(TpmRc::ATTRIBUTES.with(Position::session((n_auth + 1) as u8)));
    }
    if parsed.count < n_auth {
        return Err(TpmRc::AUTH_MISSING);
    }

    Ok(parsed)
}

/// Strips trailing zero bytes per TPM 2.0 Part 1 §16.4 / §16.6.4.3 authorization rules.
pub(crate) fn strip_trailing_zeros(mut bytes: &[u8]) -> &[u8] {
    while let Some((&0, rest)) = bytes.split_last() {
        bytes = rest;
    }
    bytes
}

/// Verifies password authorization (`TPM_RS_PW`) in constant time after
/// stripping trailing zeros from both values.
pub(crate) fn verify_password_auth<C: Crypto>(
    auth: &TpmsAuthCommand<'_>,
    expected_auth: &[u8],
) -> bool {
    if auth.session_handle == Handle::RS_PW {
        let provided = strip_trailing_zeros(auth.hmac.as_slice());
        let expected = strip_trailing_zeros(expected_auth);
        C::ct_eq(expected, provided)
    } else {
        false
    }
}

/// Marshals a zero-handle response parameter area and (when `sessions.tag` is
/// [`TpmiStCommandTag::Sessions`]) the `parameterSize` prefix and session
/// response entries into `dst`.
pub(crate) fn marshal_response_with_sessions<R, const N: usize>(
    rsp: &R,
    sessions: &ParsedSessions<'_>,
    dst: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc>
where
    R: Response<Handle = (), MaxBuffer = [u8; N]>,
{
    let mut param_buf = Zeroizing::new([0u8; N]);
    let param_len = rsp.marshal(&mut param_buf);
    write_response_bytes(None, &param_buf[..param_len], sessions, dst)
}

/// Marshals a single-handle response (`handle || params`, or
/// `handle || parameterSize || params || sessions` when `sessions.tag` is
/// [`TpmiStCommandTag::Sessions`]) into `dst`.
pub(crate) fn marshal_handle_response_with_sessions<R, const N: usize>(
    rsp: &R,
    sessions: &ParsedSessions<'_>,
    dst: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc>
where
    R: Response<Handle = Handle, MaxBuffer = [u8; N]>,
{
    let mut param_buf = Zeroizing::new([0u8; N]);
    let param_len = rsp.marshal(&mut param_buf);
    write_response_bytes(Some(rsp.handle()), &param_buf[..param_len], sessions, dst)
}

/// Marshals an empty response body (zero handles, zero parameters) along with
/// `parameterSize = 0` and session responses when `sessions.tag == Sessions`.
pub(crate) fn marshal_empty_response_with_sessions(
    sessions: &ParsedSessions<'_>,
    dst: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    write_response_bytes(None, &[], sessions, dst)
}

fn write_response_bytes(
    handle: Option<Handle>,
    params: &[u8],
    sessions: &ParsedSessions<'_>,
    dst: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let mut offset = 0usize;
    if let Some(h) = handle {
        let handle_bytes = h.0.to_be_bytes();
        if offset + handle_bytes.len() > dst.len() {
            return Err(TpmRc::FAILURE);
        }
        dst[offset..offset + handle_bytes.len()].copy_from_slice(&handle_bytes);
        offset += handle_bytes.len();
    }

    if sessions.tag != TpmiStCommandTag::Sessions {
        if offset + params.len() > dst.len() {
            return Err(TpmRc::FAILURE);
        }
        dst[offset..offset + params.len()].copy_from_slice(params);
        return Ok(offset + params.len());
    }

    let param_size_bytes = (params.len() as u32).to_be_bytes();
    if offset + 4 + params.len() > dst.len() {
        return Err(TpmRc::FAILURE);
    }
    dst[offset..offset + 4].copy_from_slice(&param_size_bytes);
    offset += 4;
    dst[offset..offset + params.len()].copy_from_slice(params);
    offset += params.len();

    for auth in sessions.as_slice() {
        // Password sessions always report `continueSession = 1` in responses.
        let continue_bit = (auth.session_attributes.0 & 1) | 1;
        let auth_rsp = TpmsAuthResponse {
            nonce: Tpm2bNonce::default(),
            session_attributes: TpmaSession(continue_bit),
            hmac: Tpm2bData::default(),
        };
        let mut s_buf = [0u8; TpmsAuthResponse::MAX_SIZE];
        let s_len = auth_rsp.marshal(&mut s_buf);
        if offset + s_len > dst.len() {
            return Err(TpmRc::FAILURE);
        }
        dst[offset..offset + s_len].copy_from_slice(&s_buf[..s_len]);
        offset += s_len;
    }

    Ok(offset)
}

#[cfg(test)]
mod tests {
    use tpm2::commands::responses;
    use tpm2::crypto::{
        Crypto, CryptoError, Drbg, Rng,
        backend::{Cmac, Ecc, Hash, Hmac, Mldsa, Mlkem, Random, Rsa, Symmetric},
    };
    use tpm2::errors::{Position, TpmRc};
    use tpm2::{
        Handle, Tpm2bAuth, Tpm2bDigest, Tpm2bNonce, TpmaSession, TpmiAlgHash, TpmiStCommandTag,
        TpmsAuthCommand,
    };

    use super::{
        ParsedSessions, marshal_empty_response_with_sessions, marshal_response_with_sessions,
        parse_sessions, verify_password_auth,
    };
    use crate::dispatch::MAX_RESPONSE_BODY;
    use crate::platform::FixedSlots;
    use crate::state::{Session, SessionKind, SessionStore};

    #[derive(Default)]
    struct DummyRng;
    impl Rng for DummyRng {
        fn fill_bytes(&mut self, _out: &mut [u8]) -> Result<(), CryptoError> {
            Ok(())
        }
        fn stir_bytes(&mut self, _data: &[u8]) -> Result<(), CryptoError> {
            Ok(())
        }
    }
    impl Drbg for DummyRng {
        fn from_seed(_seed: &[u8]) -> Result<Self, CryptoError> {
            Ok(Self)
        }
    }

    struct DummyCrypto;
    impl Random for DummyCrypto {
        type Rng = DummyRng;
        type Drbg = DummyRng;
    }
    impl Hash for DummyCrypto {
        type Sha1 = !;
        type Sha256 = !;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Hmac for DummyCrypto {
        type Sha1 = !;
        type Sha256 = !;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Cmac for DummyCrypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Symmetric for DummyCrypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Rsa for DummyCrypto {
        type Rsa1024 = !;
        type Rsa2048 = !;
        type Rsa3072 = !;
        type Rsa4096 = !;
    }
    impl Ecc for DummyCrypto {
        type NistP192 = !;
        type NistP224 = !;
        type NistP256 = !;
        type NistP384 = !;
        type NistP521 = !;
        type BNP256 = !;
        type BNP638 = !;
        type SM2P256 = !;
        type BpP256R1 = !;
        type BpP384R1 = !;
        type BpP512R1 = !;
        type Ed25519 = !;
        type Ed448 = !;
        type X25519 = !;
        type X448 = !;
    }
    impl Mldsa for DummyCrypto {
        type Mldsa44 = !;
        type Mldsa65 = !;
        type Mldsa87 = !;
    }
    impl Mlkem for DummyCrypto {
        type Mlkem512 = !;
        type Mlkem768 = !;
        type Mlkem1024 = !;
    }
    impl Crypto for DummyCrypto {
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            a == b
        }
    }

    #[test]
    fn verify_password_auth_rejects_non_pw_session_handle() {
        let non_pw = TpmsAuthCommand {
            session_handle: Handle(0x0200_0000),
            nonce: Tpm2bNonce::default(),
            session_attributes: TpmaSession(0),
            hmac: Tpm2bAuth::default(),
        };
        assert!(!verify_password_auth::<DummyCrypto>(&non_pw, &[]));
        assert!(!verify_password_auth::<DummyCrypto>(&non_pw, b"secret"));

        let pw = TpmsAuthCommand {
            session_handle: Handle::RS_PW,
            nonce: Tpm2bNonce::default(),
            session_attributes: TpmaSession(0),
            hmac: Tpm2bAuth::new(b"secret\0").unwrap(),
        };
        assert!(verify_password_auth::<DummyCrypto>(&pw, b"secret\0\0"));
        assert!(!verify_password_auth::<DummyCrypto>(&pw, b"wrong"));
    }

    const PW_MIN: [u8; 9] = [0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00];

    fn run_parse(body_bytes: &[u8], n_auth: usize) -> Result<usize, TpmRc> {
        let sessions = SessionStore::<FixedSlots<Session, 4>>::default();
        let mut cursor = body_bytes;
        parse_sessions(TpmiStCommandTag::Sessions, &mut cursor, n_auth, &sessions).map(|s| s.count)
    }

    #[test]
    fn parse_sessions_auth_size_and_count_checks() {
        // Truncated 4-byte authorizationSize header -> bare INSUFFICIENT.
        for truncated in [&[][..], &[0x00], &[0x00, 0x00], &[0x00, 0x00, 0x00]] {
            assert_eq!(run_parse(truncated, 1), Err(TpmRc::INSUFFICIENT.to_rc()));
        }

        // authorizationSize < 9 (0..=8) -> AUTHSIZE.
        for bad_size in [0u32, 1, 4, 8] {
            let mut buf = [0u8; 16];
            buf[..4].copy_from_slice(&bad_size.to_be_bytes());
            assert_eq!(
                run_parse(&buf[..4 + bad_size as usize], 1),
                Err(TpmRc::AUTHSIZE),
                "bad_size={bad_size}"
            );
        }

        // authorizationSize larger than remaining buffer -> AUTHSIZE.
        let mut oversized = [0u8; 13];
        oversized[..4].copy_from_slice(&10u32.to_be_bytes());
        oversized[4..13].copy_from_slice(&PW_MIN);
        assert_eq!(run_parse(&oversized, 1), Err(TpmRc::AUTHSIZE));

        // More than 3 sessions -> AUTHSIZE across 0-, 1-, and 2-auth commands.
        let mut four_sessions = [0u8; 4 + 36];
        four_sessions[..4].copy_from_slice(&36u32.to_be_bytes());
        for i in 0..4 {
            four_sessions[4 + i * 9..4 + (i + 1) * 9].copy_from_slice(&PW_MIN);
        }
        for n_auth in 0..=2 {
            assert_eq!(
                run_parse(&four_sessions, n_auth),
                Err(TpmRc::AUTHSIZE),
                "n_auth={n_auth}"
            );
        }

        // Truncated second session entry inside authorizationSize -> INSUFFICIENT + S2.
        let mut trailing_byte = [0u8; 4 + 10];
        trailing_byte[..4].copy_from_slice(&10u32.to_be_bytes());
        trailing_byte[4..13].copy_from_slice(&PW_MIN);
        trailing_byte[13] = 0x40;
        assert_eq!(
            run_parse(&trailing_byte, 1),
            Err(TpmRc::INSUFFICIENT.with(Position::session(2)))
        );
    }

    #[test]
    fn parse_sessions_handles_attributes_and_nonces() {
        // Invalid handle types and out-of-range session indices -> VALUE + S1
        // (even if reserved bits or truncated hmac follow).
        for bad_handle in [
            0x8000_0000u32,
            0x4000_0001,
            0x0100_0000,
            0xFF00_0000,
            0x0200_0040,
            0x0200_FFFF,
            0x0300_0040,
            0x0300_FFFF,
        ] {
            let mut buf = [0u8; 4 + 9];
            buf[..4].copy_from_slice(&9u32.to_be_bytes());
            buf[4..8].copy_from_slice(&bad_handle.to_be_bytes());
            buf[10] = 0x08; // reserved bit
            buf[12] = 0x05; // truncated hmac
            assert_eq!(
                run_parse(&buf, 1),
                Err(TpmRc::VALUE.with(Position::session(1))),
                "bad_handle={bad_handle:#010x}"
            );
        }

        // Reserved TPMA_SESSION bits 3-4 -> RESERVED_BITS + S1 (preceding ATTRIBUTES/NONCE/REFERENCE_S0).
        for handle in [Handle::RS_PW.0, 0x0200_0000, 0x0300_0000] {
            for attr in [0x08u8, 0x10, 0x18, 0x28] {
                let mut buf = [0u8; 4 + 10];
                buf[..4].copy_from_slice(&10u32.to_be_bytes());
                buf[4..8].copy_from_slice(&handle.to_be_bytes());
                buf[8..11].copy_from_slice(&[0x00, 0x01, 0xAA]); // non-empty nonce
                buf[11] = attr;
                buf[12..14].copy_from_slice(&[0x00, 0x05]); // truncated hmac
                assert_eq!(
                    run_parse(&buf, 1),
                    Err(TpmRc::RESERVED_BITS.with(Position::session(1))),
                    "handle={handle:#010x} attr={attr:#04x}"
                );
            }
        }

        // Non-continueSession attributes on TPM_RS_PW -> ATTRIBUTES + S1 (preceding NONCE).
        for attr in [0x02u8, 0x04, 0x20, 0x40, 0x80] {
            let mut buf = [0u8; 4 + 10];
            buf[..4].copy_from_slice(&10u32.to_be_bytes());
            buf[4..8].copy_from_slice(&Handle::RS_PW.0.to_be_bytes());
            buf[8..11].copy_from_slice(&[0x00, 0x01, 0xFF]); // non-empty nonce
            buf[11] = attr;
            buf[12..14].copy_from_slice(&[0x00, 0x00]);
            assert_eq!(
                run_parse(&buf, 1),
                Err(TpmRc::ATTRIBUTES.with(Position::session(1))),
                "attr={attr:#04x}"
            );
        }

        // Non-empty nonce on TPM_RS_PW -> NONCE + S1.
        let mut bad_nonce = [0u8; 4 + 10];
        bad_nonce[..4].copy_from_slice(&10u32.to_be_bytes());
        bad_nonce[4..8].copy_from_slice(&Handle::RS_PW.0.to_be_bytes());
        bad_nonce[8..11].copy_from_slice(&[0x00, 0x01, 0xFF]);
        bad_nonce[11] = TpmaSession::CONTINUE_SESSION.bits();
        bad_nonce[12..14].copy_from_slice(&[0x00, 0x00]);
        assert_eq!(
            run_parse(&bad_nonce, 1),
            Err(TpmRc::NONCE.with(Position::session(1)))
        );

        // Unloaded HMAC and policy sessions in slots 1, 2, 3 -> REFERENCE_S0/S1/S2.
        for (handle, expected_s1, expected_s2, expected_s3) in [
            (
                0x0200_0000u32,
                TpmRc::REFERENCE_S0,
                TpmRc::REFERENCE_S1,
                TpmRc::REFERENCE_S2,
            ),
            (
                0x0300_0000u32,
                TpmRc::REFERENCE_S0,
                TpmRc::REFERENCE_S1,
                TpmRc::REFERENCE_S2,
            ),
        ] {
            let mut s = [0u8; 9];
            s[..4].copy_from_slice(&handle.to_be_bytes());

            let mut one = [0u8; 4 + 9];
            one[..4].copy_from_slice(&9u32.to_be_bytes());
            one[4..13].copy_from_slice(&s);
            assert_eq!(run_parse(&one, 1), Err(expected_s1));

            let mut two = [0u8; 4 + 18];
            two[..4].copy_from_slice(&18u32.to_be_bytes());
            two[4..13].copy_from_slice(&PW_MIN);
            two[13..22].copy_from_slice(&s);
            assert_eq!(run_parse(&two, 2), Err(expected_s2));

            let mut three = [0u8; 4 + 27];
            three[..4].copy_from_slice(&27u32.to_be_bytes());
            three[4..13].copy_from_slice(&PW_MIN);
            three[13..22].copy_from_slice(&PW_MIN);
            three[22..31].copy_from_slice(&s);
            assert_eq!(run_parse(&three, 2), Err(expected_s3));
        }

        // Loaded session referenced with mismatched MSO (policy handle for loaded HMAC) -> HANDLE + S1.
        let mut loaded_sessions = SessionStore::<FixedSlots<Session, 4>>::default();
        loaded_sessions
            .insert(Session::new(
                Handle(0x0200_0000),
                SessionKind::Hmac {
                    auth_hash: TpmiAlgHash::Sha256,
                },
            ))
            .unwrap();
        let mut mismatch_buf = [0u8; 4 + 9];
        mismatch_buf[..4].copy_from_slice(&9u32.to_be_bytes());
        mismatch_buf[4..8].copy_from_slice(&0x0300_0000u32.to_be_bytes());
        let mut mismatch_cursor = &mismatch_buf[..];
        assert_eq!(
            parse_sessions(
                TpmiStCommandTag::Sessions,
                &mut mismatch_cursor,
                1,
                &loaded_sessions
            )
            .err(),
            Some(TpmRc::HANDLE.with(Position::session(1)))
        );

        // Extra TPM_RS_PW sessions -> ATTRIBUTES + S(n_auth + 1).
        let mut two_pw = [0u8; 4 + 18];
        two_pw[..4].copy_from_slice(&18u32.to_be_bytes());
        two_pw[4..13].copy_from_slice(&PW_MIN);
        two_pw[13..22].copy_from_slice(&PW_MIN);
        assert_eq!(
            run_parse(&two_pw, 0),
            Err(TpmRc::ATTRIBUTES.with(Position::session(1)))
        );
        assert_eq!(
            run_parse(&two_pw, 1),
            Err(TpmRc::ATTRIBUTES.with(Position::session(2)))
        );
        assert_eq!(run_parse(&two_pw, 2), Ok(2));

        // Valid single TPM_RS_PW with continueSession set and trailing parameter bytes preserved.
        let mut one_pw_plus_param = [0u8; 4 + 9 + 2];
        one_pw_plus_param[..4].copy_from_slice(&9u32.to_be_bytes());
        one_pw_plus_param[4..13].copy_from_slice(&PW_MIN);
        one_pw_plus_param[10] = TpmaSession::CONTINUE_SESSION.bits();
        one_pw_plus_param[13..15].copy_from_slice(&[0xDE, 0xAD]);
        let empty_sessions = SessionStore::<FixedSlots<Session, 4>>::default();
        let mut cursor = &one_pw_plus_param[..];
        let parsed =
            parse_sessions(TpmiStCommandTag::Sessions, &mut cursor, 1, &empty_sessions).unwrap();
        assert_eq!(parsed.count, 1);
        assert_eq!(cursor, &[0xDE, 0xAD]);

        // `TPM_ST_NO_SESSIONS` on a command requiring auth (`n_auth > 0`) returns AUTH_MISSING.
        let mut empty = &[][..];
        assert_eq!(
            parse_sessions(TpmiStCommandTag::NoSessions, &mut empty, 1, &empty_sessions)
                .err()
                .unwrap(),
            TpmRc::AUTH_MISSING
        );
        assert_eq!(
            parse_sessions(TpmiStCommandTag::NoSessions, &mut empty, 0, &empty_sessions)
                .unwrap()
                .count,
            0
        );

        // Fewer sessions than `n_auth` under `TPM_ST_SESSIONS` returns AUTH_MISSING.
        let mut one_pw = [0u8; 4 + 9];
        one_pw[..4].copy_from_slice(&9u32.to_be_bytes());
        one_pw[4..13].copy_from_slice(&PW_MIN);
        assert_eq!(run_parse(&one_pw, 2), Err(TpmRc::AUTH_MISSING));
    }

    #[test]
    fn marshal_with_sessions_frames_parameter_size_and_auth_responses() {
        let auth_entry = TpmsAuthCommand {
            session_handle: Handle::RS_PW,
            nonce: Tpm2bNonce::default(),
            session_attributes: TpmaSession(0),
            hmac: Tpm2bAuth::default(),
        };
        let no_sessions = ParsedSessions {
            tag: TpmiStCommandTag::NoSessions,
            auths: [auth_entry; super::MAX_SESSIONS],
            count: 0,
        };
        let one_session = ParsedSessions {
            tag: TpmiStCommandTag::Sessions,
            auths: [auth_entry; super::MAX_SESSIONS],
            count: 1,
        };

        let rsp = responses::GetRandom {
            random_bytes: Tpm2bDigest::new(&[0xDE, 0xAD, 0xBE, 0xEF]).unwrap(),
        };
        let mut dst = [0u8; MAX_RESPONSE_BODY];

        // NoSessions: bare parameter bytes (`size = 4` + 4 data bytes = 6 bytes).
        let len = marshal_response_with_sessions(&rsp, &no_sessions, &mut dst).unwrap();
        assert_eq!(&dst[..len], &[0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF]);

        // Sessions: 4-byte parameterSize (6) || 6 param bytes || 5-byte TPMS_AUTH_RESPONSE.
        let len = marshal_response_with_sessions(&rsp, &one_session, &mut dst).unwrap();
        assert_eq!(
            &dst[..len],
            &[
                0x00, 0x00, 0x00, 0x06, // parameterSize
                0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF, // randomBytes
                0x00, 0x00, 0x01, 0x00, 0x00, // TPMS_AUTH_RESPONSE (continueSession = 1)
            ]
        );

        // Empty response with NoSessions -> 0 bytes; with Sessions -> parameterSize(0) || authRsp.
        assert_eq!(
            marshal_empty_response_with_sessions(&no_sessions, &mut dst).unwrap(),
            0
        );
        let len = marshal_empty_response_with_sessions(&one_session, &mut dst).unwrap();
        assert_eq!(
            &dst[..len],
            &[
                0x00, 0x00, 0x00, 0x00, // parameterSize = 0
                0x00, 0x00, 0x01, 0x00, 0x00, // TPMS_AUTH_RESPONSE
            ]
        );
    }
}
