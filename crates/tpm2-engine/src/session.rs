//! Authorization session area parsing, password verification, and session
//! response marshaling (TPM 2.0 Part 1 §18–19, ported from `exp`).

use tpm2::crypto::Crypto;
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Handle, Marshal, Response, Tpm2bAuth, Tpm2bData, Tpm2bNonce, TpmaObject, TpmaSession,
    TpmiStCommandTag, TpmsAuthCommand, TpmsAuthResponse, Unmarshal,
};

use crate::dispatch::MAX_RESPONSE_BODY;
use crate::object::LoadedObject;

/// Maximum number of authorization sessions per command (`MAX_SESSION_NUM`).
pub(crate) const MAX_SESSIONS: usize = 3;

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

/// Parses the authorization area following the handle area when `tag` is
/// [`TpmiStCommandTag::Sessions`], validating that any `TPM_RS_PW` session
/// corresponds to one of the command's `n_auth` authorized handles.
pub(crate) fn parse_sessions<'a>(
    tag: TpmiStCommandTag,
    body: &mut &'a [u8],
    n_auth: usize,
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
        return Ok(parsed);
    }

    let auth_size = u32::unmarshal(body).map_err(|_| TpmRc::SIZE.to_rc())? as usize;
    if auth_size == 0 {
        return Err(TpmRc::SIZE.to_rc());
    }
    let (mut auth_slice, rest) = body
        .split_at_checked(auth_size)
        .ok_or_else(|| TpmRc::SIZE.to_rc())?;
    *body = rest;

    while !auth_slice.is_empty() {
        if parsed.count >= MAX_SESSIONS {
            return Err(TpmRc::SIZE.with(Position::session(4)));
        }
        let session_num = (parsed.count + 1) as u8;
        let auth = TpmsAuthCommand::unmarshal(&mut auth_slice)
            .map_err(|e| e.with(Position::session(session_num)))?;

        if auth.session_handle == Handle::RS_PW {
            // Part 1 §19.6.3: password session nonce must be empty, and only
            // `continueSession` (bit 0) may be set (ignored on input).
            if !auth.nonce.as_slice().is_empty() {
                return Err(TpmRc::SIZE.with(Position::session(session_num)));
            }
            if (auth.session_attributes.0 & !0x01) != 0 {
                return Err(TpmRc::ATTRIBUTES.with(Position::session(session_num)));
            }
            // Part 3 §5.5 item 4.4.2 / Part 1 §18.6.2: a session not used for
            // authorization must have `decrypt`, `encrypt`, or `audit` set;
            // `TPM_RS_PW` cannot carry any of those attributes.
            if usize::from(session_num) > n_auth {
                return Err(TpmRc::ATTRIBUTES.with(Position::session(session_num)));
            }
        } else {
            // HMAC and policy session tables are not yet implemented.
            return Err(TpmRc::HANDLE.with(Position::session(session_num)));
        }

        parsed.auths[parsed.count] = auth;
        parsed.count += 1;
    }

    Ok(parsed)
}

/// Strips trailing zero bytes per TPM 2.0 Part 1 §19.6.3 authorization rules.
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

/// Authorizes USER-role password access to a loaded object (`signHandle`, etc.)
/// on `session_pos`.
pub(crate) fn authorize_object_user<C: Crypto>(
    obj: &LoadedObject<C>,
    auth: &TpmsAuthCommand<'_>,
    session_pos: Position,
) -> Result<(), TpmRc> {
    if obj.sequence.is_none()
        && (!obj.key.has_private() || !obj.object_attributes.contains(TpmaObject::USER_WITH_AUTH))
    {
        return Err(TpmRc::AUTH_UNAVAILABLE);
    }
    if !verify_password_auth::<C>(auth, obj.auth_value.as_slice()) {
        let rc = if obj.object_attributes.contains(TpmaObject::NO_DA) {
            TpmRc::BAD_AUTH
        } else {
            TpmRc::AUTH_FAIL
        };
        return Err(rc.with(session_pos));
    }
    Ok(())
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
    let mut param_buf = [0u8; N];
    let param_len = rsp.marshal(&mut param_buf);
    write_response_bytes(&param_buf[..param_len], sessions, dst)
}

/// Marshals an empty response body (zero handles, zero parameters) along with
/// `parameterSize = 0` and session responses when `sessions.tag == Sessions`.
pub(crate) fn marshal_empty_response_with_sessions(
    sessions: &ParsedSessions<'_>,
    dst: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    write_response_bytes(&[], sessions, dst)
}

fn write_response_bytes(
    params: &[u8],
    sessions: &ParsedSessions<'_>,
    dst: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    if sessions.tag != TpmiStCommandTag::Sessions {
        if params.len() > dst.len() {
            return Err(TpmRc::FAILURE);
        }
        dst[..params.len()].copy_from_slice(params);
        return Ok(params.len());
    }

    let mut offset = 0usize;
    let param_size_bytes = (params.len() as u32).to_be_bytes();
    if offset + 4 + params.len() > dst.len() {
        return Err(TpmRc::FAILURE);
    }
    dst[offset..offset + 4].copy_from_slice(&param_size_bytes);
    offset += 4;
    dst[offset..offset + params.len()].copy_from_slice(params);
    offset += params.len();

    for auth in sessions.as_slice() {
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
    use tpm2::crypto::{
        Crypto, CryptoError, Drbg, Rng,
        backend::{Cmac, Ecc, Hash, Hmac, Mldsa, Mlkem, Random, Rsa, Symmetric},
    };
    use tpm2::{Handle, Tpm2bAuth, Tpm2bNonce, TpmaSession, TpmsAuthCommand};

    use super::verify_password_auth;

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
}
