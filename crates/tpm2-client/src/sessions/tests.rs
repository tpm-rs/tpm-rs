use crate::test_crypto::{TestCrypto, hex};
use tpm2::{
    EntityHandle, Handle, Name, Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bNonce, TpmCc, TpmaSession,
    TpmiAlgHash, TpmsAuthResponse, TpmtHa,
};

use super::*;

const SESSION_HANDLE: Handle = Handle(0x02000000);
const NV_INDEX: Handle = Handle(0x01422224);
const ALG: TpmiAlgHash = TpmiAlgHash::Sha256;
const CODE: TpmCc = TpmCc::NVWrite;
const NONCE_CALLER: [u8; 32] = [0x11; 32];
const NONCE_TPM: [u8; 32] = [0x22; 32];

/// Returns the bytes of a SHA-256 digest Name (`nameAlg || digest`), with a
/// digest of `byte` repeated.
fn name_bytes(byte: u8) -> [u8; 34] {
    let mut name = [byte; 34];
    name[..2].copy_from_slice(&0x000Bu16.to_be_bytes()); // TPM_ALG_SHA256
    name
}

/// Returns the digest Name whose bytes are `name` (see [`name_bytes`]).
fn digest_name(name: &[u8; 34]) -> Name<'_> {
    Name::Digest(TpmtHa::new(ALG, &name[2..]).unwrap())
}

/// Returns `NV_INDEX` with the Name whose bytes are `name`.
fn nv_index(name: &[u8; 34]) -> EntityHandle<'_> {
    EntityHandle::from_name(NV_INDEX, digest_name(name)).unwrap()
}

fn new_hmac_session() -> HmacSession<TestCrypto> {
    HmacSession::new(
        SESSION_HANDLE,
        ALG,
        Tpm2bNonce::new(&NONCE_CALLER).unwrap(),
        Tpm2bNonce::new(&NONCE_TPM).unwrap(),
    )
}

// Known-answer values of command and response HMACs (computed with the
// OpenSSL command-line tool), where `A1`, `A2`, ... are the nonceCallers that
// `TestCrypto` generates (in order, on each test's thread), `11`, `22`, ... are
// repeated bytes, `NAME_AB` is the Name from `name_bytes(0xAB)`, and the
// session attributes are `continueSession` (`01`), unless stated otherwise:
//
// cpHash := H(commandCode || Name(handle1) || ... || parameters)
// rpHash := H(00000000 || TPM_CC_NV_Write || "response")

/// `HMAC("auth", cpHash(TPM_CC_NV_Write, TPM_RH_OWNER, NAME_AB, "params") || A1 || 22 || 01)`
const CMD_HMAC_AUTH_OWNER_NV: [u8; 32] =
    hex("81e4672628dd2d6f06c54a6d205b16ad4c8da8052e047658e87ca2ce0a10ad20");
/// `HMAC("", cpHash(TPM_CC_NV_Write, TPM_RH_OWNER, "params") || A2 || 33 || 01)`
const CMD_HMAC_OWNER_A2_NT33: [u8; 32] =
    hex("a2f0a8ec6f9a83713201f5d3b2690260033b36a3eba313b5fcf6b97b1f06f28c");
/// `HMAC("", cpHash(TPM_CC_NV_Write, TPM_RH_OWNER, "params") || A1 || 22 || 00)`
const CMD_HMAC_OWNER_NO_ATTRIBUTES: [u8; 32] =
    hex("ae9848fd9f65b780bc7471e83af9616ace6dc8ea46f172d6303a605e59abee40");
/// `HMAC("auth", cpHash(TPM_CC_SequenceUpdate, "params") || A1 || 22 || 01)`
const CMD_HMAC_SEQUENCE: [u8; 32] =
    hex("fad5785a9965942fa7a8a33e6f05db40f625b93bae9ecdbde3e3bb9a3ca515b9");
/// `HMAC("", cpHash(TPM_CC_NV_Write, NAME_AB, NAME_AB, "params") || A1 || 22 || 01)`
const CMD_HMAC_NV_NV: [u8; 32] =
    hex("ba925aa401e42e20625028c884b6d7e34919668497086a311e0ef5a637db30c8");
/// `HMAC("auth", cpHash(TPM_CC_NV_Write, NAME_AB, "params") || A1 || 22 || 01)`
const CMD_HMAC_NV_AUTH: [u8; 32] =
    hex("d7592abf7b1433cdbb3ffbc9ca7b8fc67381310d8401173d3c6ac0d86a145611");
/// `HMAC("auth", cpHash(TPM_CC_NV_Write, NAME_AB, "params") || A2 || 22 || 01)`
const CMD_HMAC_NV_AUTH_A2: [u8; 32] =
    hex("4f71e766e60d997532f75c9b9895ee7355fe7bad75713627eaa7102cbf6660a1");
/// `HMAC("", cpHash(TPM_CC_NV_Write, NAME_AB, "params") || A2 || 33 || 01)`
const CMD_HMAC_NV_A2_NT33: [u8; 32] =
    hex("687c15beb5b758898b516ac8bfe2cc215a5a6a8aab48b4050a7166e53c1721e3");
/// `HMAC("", cpHash(TPM_CC_NV_Write, NAME_AB, "params") || A3 || 33 || 01)`
const CMD_HMAC_NV_A3_NT33: [u8; 32] =
    hex("76b1e89e54d9f2d14d5cc403a020ce9fdbf7128c9a801eade355067301966f89");
/// `HMAC("", rpHash || 33 || A1 || 01)`
const RSP_HMAC_EMPTY_KEY: [u8; 32] =
    hex("6699ca0e844f58cf348a782689404c4f022845553018eb66138ab45fa218f2e8");
/// `HMAC("auth", rpHash || 33 || A1 || 01)`
const RSP_HMAC_AUTH: [u8; 32] =
    hex("79315c7e002b3871bd59f81200dac81a396cfa2060ef86fe8de36bc00e3b5948");

/// Returns the TPM's response with the new nonce `nonce_tpm`, and the
/// response HMAC `hmac`.
fn tpm_response<'a>(nonce_tpm: &'a [u8; 32], hmac: &'a [u8]) -> TpmsAuthResponse<'a> {
    TpmsAuthResponse {
        nonce: Tpm2bNonce::new(nonce_tpm).unwrap(),
        session_attributes: TpmaSession::CONTINUE_SESSION,
        hmac: Tpm2bData::new(hmac).unwrap(),
    }
}

#[test]
fn test_hmac_session_command_hmac() {
    let mut session = new_hmac_session();
    session.set_auth_value(Tpm2bAuth::new(b"auth\0\0").unwrap());

    let name = name_bytes(0xAB);
    let cmd = CommandData {
        code: CODE,
        handles: &[EntityHandle::OWNER, nv_index(&name)],
        params: b"params",
    };
    let auth = session.auth_command(&cmd).unwrap();
    assert_eq!(auth.session_handle, SESSION_HANDLE);
    assert_eq!(auth.session_attributes, TpmaSession::CONTINUE_SESSION);
    // A fresh nonceCaller is generated for each command.
    assert_eq!(auth.nonce.as_slice(), TestCrypto::nonce::<32>(1));

    // RH_OWNER's Name is its handle; the NV index's Name is provided.
    // Unbound/unsalted: hmacKey is the authValue with trailing zeros removed.
    assert_eq!(auth.hmac.as_slice(), CMD_HMAC_AUTH_OWNER_NV);
}

#[test]
fn test_hmac_session_rolls_nonces() {
    let mut session = new_hmac_session();
    let cmd = CommandData {
        code: CODE,
        handles: &[EntityHandle::OWNER],
        params: b"params",
    };
    let rsp = ResponseData {
        code: CODE,
        params: b"response",
    };

    // First command.
    let mut nonce_caller = [0u8; 32];
    nonce_caller.copy_from_slice(session.auth_command(&cmd).unwrap().nonce.as_slice());

    let new_nonce_tpm = [0x33; 32];
    let mut response = tpm_response(&new_nonce_tpm, &RSP_HMAC_EMPTY_KEY);

    // A tampered HMAC is rejected, and nonceTPM is not updated.
    let good_hmac = response.hmac;
    let mut bad_hmac = [0u8; 32];
    bad_hmac.copy_from_slice(good_hmac.as_slice());
    bad_hmac[0] ^= 1;
    response.hmac = Tpm2bData::new(&bad_hmac).unwrap();
    assert_eq!(
        session.validate_auth_response(&rsp, &response),
        Err(AuthError::InvalidResponse)
    );
    assert_eq!(session.nonce_tpm().as_slice(), NONCE_TPM);

    // The correct HMAC is accepted, and nonceTPM rolls forward.
    response.hmac = good_hmac;
    assert_eq!(session.validate_auth_response(&rsp, &response), Ok(()));
    assert_eq!(session.nonce_tpm().as_slice(), new_nonce_tpm);

    // The second command's HMAC uses the new nonceTPM.
    let auth = session.auth_command(&cmd).unwrap();
    assert_ne!(auth.nonce.as_slice(), nonce_caller);
    assert_eq!(auth.hmac.as_slice(), CMD_HMAC_OWNER_A2_NT33);
}

#[test]
fn test_hmac_session_attributes() {
    // Clearing continueSession (to end the session with the command) is sent,
    // and covered by the command HMAC.
    let mut session = new_hmac_session();
    session.clear_session_attributes(TpmaSession::CONTINUE_SESSION);
    assert_eq!(session.session_attributes(), TpmaSession(0));
    let cmd = CommandData {
        code: CODE,
        handles: &[EntityHandle::OWNER],
        params: b"params",
    };
    let auth = session.auth_command(&cmd).unwrap();
    assert_eq!(auth.session_attributes, TpmaSession(0));
    assert_eq!(auth.hmac.as_slice(), CMD_HMAC_OWNER_NO_ATTRIBUTES);
}

#[test]
fn test_hmac_session_bound_or_salted() {
    let new = |bind: &[u8], salt: &[u8]| {
        HmacSession::<TestCrypto>::new_bound_or_salted(
            SESSION_HANDLE,
            ALG,
            Tpm2bNonce::new(&NONCE_CALLER).unwrap(),
            Tpm2bNonce::new(&NONCE_TPM).unwrap(),
            Tpm2bAuth::new(bind).unwrap(),
            Tpm2bDigest::new(salt).unwrap(),
        )
        .unwrap()
    };
    let salt = [0x5A; 32];

    // Known-answer values of
    // sessionKey := KDFa(SHA256, bindAuth || salt, "ATH", nonceTPM, nonceCaller, 256),
    // where trailing zeros are removed from bindAuth.
    assert_eq!(
        new(b"bindauth\0\0", &[]).session_key(),
        hex::<32>("cdf03b7d51ac6905fe6a8f58f1ba274a8190afafa1b74e0094313e0c0c34722a")
    );
    assert_eq!(
        new(&[], &salt).session_key(),
        hex::<32>("7956f8de9ed0aca7b9f64a8344b0779ff8cd99fb3aafbed037a410dbb76be969")
    );
    // Both (`KEY_BOTH`).
    let session_key = hex::<32>("2d49b10118d903949f01528076746d06a200d9ad17dee6ec19b92d845397ebe3");
    let mut session = new(b"bindauth", &salt);
    assert_eq!(session.session_key(), session_key);
    // Neither: no session key, as for an unbound, unsalted session.
    assert!(new(b"\0\0", &[]).session_key().is_empty());

    // The HMAC key is sessionKey || authValue.
    session.set_auth_value(Tpm2bAuth::new(b"auth").unwrap());
    let name = name_bytes(0xAB);
    let cmd = CommandData {
        code: CODE,
        handles: &[EntityHandle::OWNER, nv_index(&name)],
        params: b"params",
    };
    let auth = session.auth_command(&cmd).unwrap();
    // HMAC(KEY_BOTH || "auth",
    //      cpHash(TPM_CC_NV_Write, TPM_RH_OWNER, NAME_AB, "params") || A1 || 22 || 01)
    assert_eq!(
        auth.hmac.as_slice(),
        hex::<32>("352c1507a760145abfc5a4a09c24dd60481605aaa8037000cdd7d20f10162a5d")
    );
}

#[test]
fn test_hmac_session_sha512_maximum_sizes() {
    // The largest digest, with the largest bindAuth, salt and authValue, fills
    // the secret and HMAC key buffers.
    let mut session = HmacSession::<TestCrypto>::new_bound_or_salted(
        SESSION_HANDLE,
        TpmiAlgHash::Sha512,
        Tpm2bNonce::new(&[0x11; 64]).unwrap(),
        Tpm2bNonce::new(&[0x22; 64]).unwrap(),
        Tpm2bAuth::new(&[0xB1; 64]).unwrap(),
        Tpm2bDigest::new(&[0xC1; 64]).unwrap(),
    )
    .unwrap();
    assert_eq!(session.session_key().len(), 64);
    session.set_auth_value(Tpm2bAuth::new(&[0xD1; 64]).unwrap());
    let cmd = CommandData {
        code: CODE,
        handles: &[EntityHandle::OWNER],
        params: b"params",
    };
    let auth = session.auth_command(&cmd).unwrap();
    assert_eq!(auth.nonce.as_slice().len(), 64);
    assert_eq!(auth.hmac.as_slice().len(), 64);
}

#[test]
fn test_hmac_session_empty_name() {
    // An empty Name (e.g. of a sequence object) adds nothing to the cpHash.
    let mut session = new_hmac_session();
    session.set_auth_value(Tpm2bAuth::new(b"auth").unwrap());
    const SEQUENCE: Handle = Handle(0x80000001);
    let cmd = CommandData {
        code: TpmCc::SequenceUpdate,
        handles: &[EntityHandle::Empty(SEQUENCE)],
        params: b"params",
    };
    let auth = session.auth_command(&cmd).unwrap();
    assert_eq!(auth.hmac.as_slice(), CMD_HMAC_SEQUENCE);
}

#[test]
fn test_null_hmac_session() {
    let mut session: NullHmacSession<TestCrypto> = NullHmacSession::new(
        SESSION_HANDLE,
        ALG,
        Tpm2bNonce::new(&NONCE_CALLER).unwrap(),
        Tpm2bNonce::new(&NONCE_TPM).unwrap(),
    );
    let name = name_bytes(0xAB);
    let cmd = CommandData {
        code: CODE,
        handles: &[EntityHandle::OWNER, nv_index(&name)],
        params: b"params",
    };
    let rsp = ResponseData {
        code: CODE,
        params: b"response",
    };

    let auth = session.auth_command(&cmd).unwrap();
    assert_eq!(auth.session_handle, SESSION_HANDLE);
    assert_eq!(auth.session_attributes, TpmaSession::CONTINUE_SESSION);
    assert!(auth.hmac.as_slice().is_empty());
    // The nonce still rolls.
    assert_eq!(auth.nonce.as_slice().len(), ALG.digest_size());
    assert_ne!(auth.nonce.as_slice(), NONCE_CALLER);
    let mut nonce_caller = [0u8; 32];
    nonce_caller.copy_from_slice(auth.nonce.as_slice());
    assert_eq!(session.nonce_caller().as_slice(), nonce_caller);

    // A non-empty response HMAC (even a correct one for the empty key) is
    // rejected, and nonceTPM is not updated.
    let new_nonce_tpm = [0x33; 32];
    let mut response = tpm_response(&new_nonce_tpm, &RSP_HMAC_EMPTY_KEY);
    assert_eq!(
        session.validate_auth_response(&rsp, &response),
        Err(AuthError::InvalidResponse)
    );
    assert_eq!(session.nonce_tpm().as_slice(), NONCE_TPM);

    // A nonce of the wrong length is rejected.
    response.hmac = Tpm2bData::default();
    let short_nonce = [0x33; 16];
    let short = TpmsAuthResponse {
        nonce: Tpm2bNonce::new(&short_nonce).unwrap(),
        ..response
    };
    assert_eq!(
        session.validate_auth_response(&rsp, &short),
        Err(AuthError::InvalidResponse)
    );
    assert_eq!(session.nonce_tpm().as_slice(), NONCE_TPM);

    // An empty response HMAC is accepted, and nonceTPM rolls forward.
    assert_eq!(session.validate_auth_response(&rsp, &response), Ok(()));
    assert_eq!(session.nonce_tpm().as_slice(), new_nonce_tpm);
}

#[test]
fn test_password_auth_command() {
    let mut session = PasswordSession::new("hello").unwrap();
    let name = name_bytes(0xAB);
    let cmd = CommandData {
        code: CODE,
        handles: &[nv_index(&name)],
        params: &[],
    };
    // Password sessions don't use Names.
    let tpm_auth = session.auth_command(&cmd).unwrap();
    assert_eq!(tpm_auth.session_handle, Handle::RS_PW);
    assert_eq!(tpm_auth.hmac.as_slice().len(), 5);
    assert_eq!(tpm_auth.hmac.as_slice(), b"hello");
}
/// policyDigest after `TPM2_PolicyAuthValue` (or `TPM2_PolicyPassword`) on a
/// new SHA-256 session.
const POLICY_AUTH_VALUE: [u8; 32] =
    hex("8fcd2169ab92694e0c633f1ab772842b8241bbc20288981fc7ac1eddc1fddb0e");

const POLICY_SESSION_HANDLE: Handle = Handle(0x03000000);

fn new_policy_session() -> PolicySession<TestCrypto> {
    PolicySession::new(
        POLICY_SESSION_HANDLE,
        ALG,
        Tpm2bNonce::new(&NONCE_CALLER).unwrap(),
        Tpm2bNonce::new(&NONCE_TPM).unwrap(),
    )
}

#[test]
fn test_policy_session_policy_only() {
    // Without PolicyAuthValue/PolicyPassword, the authValue isn't part of the
    // HMAC key, even if it is set.
    let mut session = new_policy_session();
    session.set_auth_value(Tpm2bAuth::new(b"auth").unwrap());
    session
        .policy_mut()
        .policy_command_code(TpmCc::NVRead)
        .unwrap();
    assert_ne!(session.policy().digest().as_slice(), [0u8; 32]);

    let name = name_bytes(0xAB);
    let cmd = CommandData {
        code: CODE,
        handles: &[nv_index(&name), nv_index(&name)],
        params: b"params",
    };
    let rsp = ResponseData {
        code: CODE,
        params: b"response",
    };
    let auth = session.auth_command(&cmd).unwrap();
    assert_eq!(auth.session_handle, POLICY_SESSION_HANDLE);
    assert_eq!(auth.hmac.as_slice(), CMD_HMAC_NV_NV);

    // Nor of the response HMAC key.
    let new_nonce_tpm = [0x33; 32];
    let response = tpm_response(&new_nonce_tpm, &RSP_HMAC_EMPTY_KEY);
    assert_eq!(session.validate_auth_response(&rsp, &response), Ok(()));
}

#[test]
fn test_policy_session_auth_value() {
    let mut session = new_policy_session();
    session
        .policy_auth_value(Tpm2bAuth::new(b"auth\0\0").unwrap())
        .unwrap();
    assert_eq!(session.policy().digest().as_slice(), POLICY_AUTH_VALUE);

    let name = name_bytes(0xAB);
    let cmd = CommandData {
        code: CODE,
        handles: &[nv_index(&name)],
        params: b"params",
    };
    let rsp = ResponseData {
        code: CODE,
        params: b"response",
    };

    // The HMAC key is the authValue, with trailing zeros removed.
    let auth = session.auth_command(&cmd).unwrap();
    assert_eq!(auth.hmac.as_slice(), CMD_HMAC_NV_AUTH);

    // So is the response HMAC key.
    let new_nonce_tpm = [0x33; 32];
    let response = tpm_response(&new_nonce_tpm, &RSP_HMAC_EMPTY_KEY);
    assert_eq!(
        session.validate_auth_response(&rsp, &response),
        Err(AuthError::InvalidResponse)
    );
    let response = tpm_response(&new_nonce_tpm, &RSP_HMAC_AUTH);
    assert_eq!(session.validate_auth_response(&rsp, &response), Ok(()));

    // Setting the authValue and updating the policy directly is equivalent.
    let mut session = new_policy_session();
    session.set_auth_value(Tpm2bAuth::new(b"auth").unwrap());
    session.policy_mut().policy_auth_value().unwrap();
    assert_eq!(session.policy().digest().as_slice(), POLICY_AUTH_VALUE);
    let auth = session.auth_command(&cmd).unwrap();
    assert_eq!(auth.hmac.as_slice(), CMD_HMAC_NV_AUTH_A2);
}

#[test]
fn test_policy_session_password() {
    let mut session = new_policy_session();
    session
        .policy_password(Tpm2bAuth::new(b"password").unwrap())
        .unwrap();
    assert_eq!(session.policy().digest().as_slice(), POLICY_AUTH_VALUE);

    // The Names aren't used, as there is no cpHash.
    let name = name_bytes(0xAB);
    let cmd = CommandData {
        code: CODE,
        handles: &[nv_index(&name)],
        params: b"params",
    };
    let rsp = ResponseData {
        code: CODE,
        params: b"response",
    };

    // The authValue is sent in place of the HMAC, but the nonce still rolls.
    let auth = session.auth_command(&cmd).unwrap();
    assert_eq!(auth.session_handle, POLICY_SESSION_HANDLE);
    assert_eq!(auth.hmac.as_slice(), b"password");
    assert_eq!(auth.nonce.as_slice().len(), ALG.digest_size());
    assert_ne!(auth.nonce.as_slice(), NONCE_CALLER);

    // The response HMAC must be empty.
    let new_nonce_tpm = [0x33; 32];
    let mut response = tpm_response(&new_nonce_tpm, &RSP_HMAC_EMPTY_KEY);
    assert_eq!(
        session.validate_auth_response(&rsp, &response),
        Err(AuthError::InvalidResponse)
    );
    assert_eq!(session.nonce_tpm().as_slice(), NONCE_TPM);

    response.hmac = Tpm2bData::default();
    assert_eq!(session.validate_auth_response(&rsp, &response), Ok(()));
}

#[test]
fn test_policy_session_reset() {
    // Like the TPM, a successful use resets the policy (and rolls nonceTPM),
    // so the session authorizes with the policy alone again. A failed use
    // changes neither.
    let mut session = new_policy_session();
    session
        .policy_auth_value(Tpm2bAuth::new(b"auth").unwrap())
        .unwrap();

    let name = name_bytes(0xAB);
    let cmd = CommandData {
        code: CODE,
        handles: &[nv_index(&name)],
        params: b"params",
    };
    let rsp = ResponseData {
        code: CODE,
        params: b"response",
    };
    session.auth_command(&cmd).unwrap();

    let new_nonce_tpm = [0x33; 32];
    let response = tpm_response(&new_nonce_tpm, &RSP_HMAC_EMPTY_KEY);
    assert_eq!(
        session.validate_auth_response(&rsp, &response),
        Err(AuthError::InvalidResponse)
    );
    assert_eq!(session.policy().digest().as_slice(), POLICY_AUTH_VALUE);
    assert_eq!(session.nonce_tpm().as_slice(), NONCE_TPM);

    let response = tpm_response(&new_nonce_tpm, &RSP_HMAC_AUTH);
    assert_eq!(session.validate_auth_response(&rsp, &response), Ok(()));
    assert_eq!(session.policy().digest().as_slice(), [0u8; 32]);
    assert_eq!(session.nonce_tpm().as_slice(), new_nonce_tpm);
    let auth = session.auth_command(&cmd).unwrap();
    assert_eq!(auth.hmac.as_slice(), CMD_HMAC_NV_A2_NT33);

    // PolicyRestart also resets the policy (here, after PolicyPassword).
    session
        .policy_password(Tpm2bAuth::new(b"password").unwrap())
        .unwrap();
    session.policy_restart();
    assert_eq!(session.policy().digest().as_slice(), [0u8; 32]);
    let auth = session.auth_command(&cmd).unwrap();
    assert_eq!(auth.hmac.as_slice(), CMD_HMAC_NV_A3_NT33);
}
