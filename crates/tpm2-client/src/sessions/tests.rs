use crate::CryptoBackend;
use crate::test_crypto::TestCrypto;
use tpm2::{
    EntityHandle, Handle, Name, Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bNonce, TpmCc, TpmaSession,
    TpmiAlgHash, TpmsAuthResponse, TpmtHa,
};

use super::*;
use crate::nv_name;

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
// OpenSSL command-line tool), where `A1` and `A2` are the first and second
// nonceCallers that `TestCrypto` generates, `11`, `22`, ... are repeated bytes,
// `NAME_AB` is the Name from `name_bytes(0xAB)`, and the session attributes
// are `continueSession` (`01`), unless stated otherwise:
//
// cpHash := H(commandCode || Name(handle1) || ... || parameters)
// rpHash := H(00000000 || TPM_CC_NV_Write || "response")

/// `HMAC("auth", cpHash(TPM_CC_NV_Write, TPM_RH_OWNER, NAME_AB, "params") || A1 || 22 || 01)`
const CMD_HMAC_AUTH_OWNER_NV: &str =
    "81e4672628dd2d6f06c54a6d205b16ad4c8da8052e047658e87ca2ce0a10ad20";
/// `HMAC("", cpHash(TPM_CC_NV_Write, TPM_RH_OWNER, "params") || A2 || 33 || 01)`
const CMD_HMAC_OWNER_A2_NT33: &str =
    "a2f0a8ec6f9a83713201f5d3b2690260033b36a3eba313b5fcf6b97b1f06f28c";
/// `HMAC("", cpHash(TPM_CC_NV_Write, TPM_RH_OWNER, "params") || A1 || 22 || 00)`
const CMD_HMAC_OWNER_NO_ATTRIBUTES: &str =
    "ae9848fd9f65b780bc7471e83af9616ace6dc8ea46f172d6303a605e59abee40";
/// `HMAC("auth", cpHash(TPM_CC_SequenceUpdate, "params") || A1 || 22 || 01)`
const CMD_HMAC_SEQUENCE: &str = "fad5785a9965942fa7a8a33e6f05db40f625b93bae9ecdbde3e3bb9a3ca515b9";
/// `HMAC("", cpHash(TPM_CC_NV_Write, NAME_AB, NAME_AB, "params") || A1 || 22 || 01)`
const CMD_HMAC_NV_NV: &str = "ba925aa401e42e20625028c884b6d7e34919668497086a311e0ef5a637db30c8";
/// `HMAC("", cpHash(TPM_CC_NV_Write, NAME_AB, "params") || A1 || 22 || 01)`
const CMD_HMAC_NV: &str = "aa623fe5059f89834f5a7b667b3bcca222ffde29d03a5aea590641a82131b56e";
/// `HMAC("auth", cpHash(TPM_CC_NV_Write, NAME_AB, "params") || A1 || 22 || 01)`
const CMD_HMAC_NV_AUTH: &str = "d7592abf7b1433cdbb3ffbc9ca7b8fc67381310d8401173d3c6ac0d86a145611";
/// `HMAC("", cpHash(TPM_CC_NV_Write, NAME_AB, "params") || A2 || 33 || 01)`
const CMD_HMAC_NV_A2_NT33: &str =
    "687c15beb5b758898b516ac8bfe2cc215a5a6a8aab48b4050a7166e53c1721e3";
/// `HMAC("", rpHash || 33 || A1 || 01)`
const RSP_HMAC_EMPTY_KEY: &str = "6699ca0e844f58cf348a782689404c4f022845553018eb66138ab45fa218f2e8";
/// `HMAC("auth", rpHash || 33 || A1 || 01)`
const RSP_HMAC_AUTH: &str = "79315c7e002b3871bd59f81200dac81a396cfa2060ef86fe8de36bc00e3b5948";

/// Returns the TPM's response with the new nonce `nonce_tpm`, and the
/// response HMAC `hmac` (in hex).
fn tpm_response<'a>(
    nonce_tpm: &'a [u8; 32],
    hmac: &str,
    hmac_out: &'a mut [u8; 32],
) -> TpmsAuthResponse<'a> {
    *hmac_out = hex32(hmac);
    TpmsAuthResponse {
        nonce: Tpm2bNonce::new(nonce_tpm).unwrap(),
        session_attributes: TpmaSession::CONTINUE_SESSION,
        hmac: Tpm2bData::new(hmac_out).unwrap(),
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
    assert_eq!(auth.nonce.as_slice().len(), ALG.digest_size());
    assert_ne!(auth.nonce.as_slice(), NONCE_CALLER);

    // RH_OWNER's Name is its handle; the NV index's Name is provided.
    // Unbound/unsalted: hmacKey is the authValue with trailing zeros removed.
    assert_eq!(auth.hmac.as_slice(), hex32(CMD_HMAC_AUTH_OWNER_NV));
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
    let mut hmac_buf = [0u8; 32];
    let mut response = tpm_response(&new_nonce_tpm, RSP_HMAC_EMPTY_KEY, &mut hmac_buf);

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
    assert_eq!(auth.hmac.as_slice(), hex32(CMD_HMAC_OWNER_A2_NT33));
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
    assert_eq!(auth.hmac.as_slice(), hex32(CMD_HMAC_OWNER_NO_ATTRIBUTES));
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
        new(b"bindauth\0\0", &[]).session_key.as_slice(),
        hex32("cdf03b7d51ac6905fe6a8f58f1ba274a8190afafa1b74e0094313e0c0c34722a")
    );
    assert_eq!(
        new(&[], &salt).session_key.as_slice(),
        hex32("7956f8de9ed0aca7b9f64a8344b0779ff8cd99fb3aafbed037a410dbb76be969")
    );
    // Both (`KEY_BOTH`).
    let session_key = hex32("2d49b10118d903949f01528076746d06a200d9ad17dee6ec19b92d845397ebe3");
    let mut session = new(b"bindauth", &salt);
    assert_eq!(session.session_key.as_slice(), session_key);
    // Neither: no session key, as for an unbound, unsalted session.
    assert!(new(b"\0\0", &[]).session_key.as_slice().is_empty());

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
        hex32("352c1507a760145abfc5a4a09c24dd60481605aaa8037000cdd7d20f10162a5d")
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
    assert_eq!(session.session_key.as_slice().len(), 64);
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
    assert_eq!(auth.hmac.as_slice(), hex32(CMD_HMAC_SEQUENCE));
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
    let mut hmac_buf = [0u8; 32];
    let mut response = tpm_response(&new_nonce_tpm, RSP_HMAC_EMPTY_KEY, &mut hmac_buf);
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

#[test]
fn test_nv_name() {
    let mut public = tpm2::TpmsNvPublic {
        nv_index: NV_INDEX,
        name_alg: ALG,
        attributes: tpm2::TpmaNv::from(tpm2::TpmNt::Ordinary)
            | tpm2::TpmaNv::OWNERREAD
            | tpm2::TpmaNv::OWNERWRITE,
        auth_policy: tpm2::Tpm2bDigest::default(),
        data_size: 16,
    };
    let mut digest_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let name = nv_name::<CryptoBackend>(&public, &mut digest_buf).unwrap();

    // Name := nameAlg || H(nvIndex || nameAlg || attributes || authPolicy || dataSize)
    //       = 000B || H(01422224 || 000B || 00020002 || 0000 || 0010)
    let digest = hex32("1ab3ac2e334861a72ca644f54dd4c356786379ecd2cea6b334cfec0d494b7413");
    let mut name_buf = [0u8; Name::MAX_BYTES];
    let bytes = name.to_bytes(&mut name_buf);
    assert_eq!(bytes.len(), 2 + 32);
    assert_eq!(bytes[..2], 0x000Bu16.to_be_bytes());
    assert_eq!(bytes[2..], digest);

    // Setting TPMA_NV_WRITTEN changes the Name.
    public.attributes |= tpm2::TpmaNv::WRITTEN;
    let mut written_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let written_name = nv_name::<CryptoBackend>(&public, &mut written_buf).unwrap();
    assert_ne!(written_name, name);
}

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// policyDigest after `TPM2_PolicyAuthValue` (or `TPM2_PolicyPassword`) on a
/// new SHA-256 session.
const POLICY_AUTH_VALUE: &str = "8fcd2169ab92694e0c633f1ab772842b8241bbc20288981fc7ac1eddc1fddb0e";

#[test]
fn test_policy_digest_known_values() {
    let mut policy: PolicyDigest = PolicyDigest::new(ALG);
    assert_eq!(policy.digest().as_slice(), [0u8; 32]);

    policy.policy_auth_value().unwrap();
    assert_eq!(policy.digest().as_slice(), hex32(POLICY_AUTH_VALUE));

    policy.reset();
    assert_eq!(policy.digest().as_slice(), [0u8; 32]);
    policy.policy_password().unwrap();
    assert_eq!(policy.digest().as_slice(), hex32(POLICY_AUTH_VALUE));

    // The policy of the default EK templates (TPM 2.0 EK Credential Profile):
    // PolicySecret(TPM_RH_ENDORSEMENT) with an empty policyRef.
    let mut policy: PolicyDigest = PolicyDigest::new(ALG);
    policy
        .policy_secret(Name::Handle(Handle::RH_ENDORSEMENT), Tpm2bNonce::default())
        .unwrap();
    assert_eq!(
        policy.digest().as_slice(),
        hex32("837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa")
    );
}

#[test]
fn test_policy_digest_updates() {
    // PolicyCommandCode extends the current digest.
    let mut policy: PolicyDigest = PolicyDigest::new(ALG);
    policy.policy_command_code(TpmCc::NVRead).unwrap();
    // H(0...0 || TPM_CC_PolicyCommandCode || TPM_CC_NV_Read)
    let expected = hex32("47ce3032d8bad1f3089cb0c09088de43501491d460402b90cd1b7fc0b68ca92f");
    assert_eq!(policy.digest().as_slice(), expected);

    // PolicyNV hashes its arguments first.
    let nv_name = name_bytes(0xAB);
    policy
        .policy_nv(
            tpm2::Tpm2bOperand::new(b"operand").unwrap(),
            3,
            tpm2::TpmEo::UnsignedLT,
            digest_name(&nv_name),
        )
        .unwrap();
    // H(previous || TPM_CC_PolicyNV || H("operand" || 0003 || TPM_EO_UNSIGNED_LT) || NAME_AB)
    let expected = hex32("06acca7068f9c1bda89b4f4694ab18e4fc3feb0f3ce7f2b4da3bf15dff57a743");
    assert_eq!(policy.digest().as_slice(), expected);

    // PolicyOR replaces the digest, regardless of its current value.
    let a = [0x01; 32];
    let b = [0x02; 32];
    policy
        .policy_or(&[Tpm2bDigest::new(&a).unwrap(), Tpm2bDigest::new(&b).unwrap()])
        .unwrap();
    // H(0...0 || TPM_CC_PolicyOR || 01... || 02...)
    let expected = hex32("b7f2739ce512b4d913cf42f92ce548cec940017dd3149d7c38ab236ff8e50fc3");
    assert_eq!(policy.digest().as_slice(), expected);

    // PolicyAuthorize also replaces the digest, and always does the second
    // (policyRef) update.
    let key_name = name_bytes(0xCD);
    policy
        .policy_authorize(digest_name(&key_name), Tpm2bNonce::default())
        .unwrap();
    // H(H(0...0 || TPM_CC_PolicyAuthorize || NAME_CD) || "")
    let expected = hex32("426db94e38ac57935e7f2df9178a78fa12915a9dcc4999c6e642cde0d2d65d8e");
    assert_eq!(policy.digest().as_slice(), expected);

    // PolicyAuthorizeNV also replaces the digest, without a policyRef update.
    policy.policy_authorize_nv(digest_name(&nv_name)).unwrap();
    // H(0...0 || TPM_CC_PolicyAuthorizeNV || NAME_AB)
    let expected = hex32("f8cd518d4c207d489e67657f61bb9a656a658a3264b746c32c66122ee6a436fa");
    assert_eq!(policy.digest().as_slice(), expected);

    // PolicyDuplicationSelect only includes objectName if includeObject.
    let mut policy: PolicyDigest = PolicyDigest::new(ALG);
    let object_name = name_bytes(0x11);
    let parent_name = name_bytes(0x22);
    policy
        .policy_duplication_select(digest_name(&object_name), digest_name(&parent_name), false)
        .unwrap();
    // H(0...0 || TPM_CC_PolicyDuplicationSelect || NAME_22 || 00)
    let expected = hex32("820aae210e1deb8ce8335ab6cfee2818fea5e0cd43c9f1e55bf178d4604dadce");
    assert_eq!(policy.digest().as_slice(), expected);

    // PolicyPCR includes the marshaled TPML_PCR_SELECTION.
    let mut policy: PolicyDigest = PolicyDigest::new(ALG);
    let pcr_digest = [0x33; 32];
    policy
        .policy_pcr(
            Tpm2bDigest::new(&pcr_digest).unwrap(),
            &tpm2::TpmlPcrSelection::default(),
        )
        .unwrap();
    // H(0...0 || TPM_CC_PolicyPCR || 00000000 (an empty list) || 33...)
    let expected = hex32("313b8586850cfaf6c2eb05fb105311ae5274b10923ebf1c4a0cf9aeb32e1f81c");
    assert_eq!(policy.digest().as_slice(), expected);
}

#[test]
fn test_policy_digest_commands() {
    // The digest after a single update of a new policy.
    fn digest_after(
        update: impl FnOnce(&mut PolicyDigest) -> Result<(), tpm2::crypto::CryptoError>,
    ) -> [u8; 32] {
        let mut policy: PolicyDigest = PolicyDigest::new(ALG);
        update(&mut policy).unwrap();
        policy.digest().as_slice().try_into().unwrap()
    }
    let name_cd = name_bytes(0xCD);
    let owner = Name::Handle(Handle::RH_OWNER);
    let policy_ref = Tpm2bNonce::new(b"ref").unwrap();
    let operand = tpm2::Tpm2bOperand::new(b"operand").unwrap();
    let ticket_digest = Tpm2bDigest::new(&[0x88; 32]).unwrap();

    // Known-answer values, where `NAME_CD` is the Name of `name_cd`, and `0`
    // is the zero digest.

    // H(H(0 || TPM_CC_PolicySigned || NAME_CD) || "ref")
    let signed = digest_after(|p| p.policy_signed(digest_name(&name_cd), policy_ref));
    assert_eq!(
        signed,
        hex32("c0e49ba1aeb220d62a8ed39ff213c55d9444f61ae851af0b83aafed37cc7c7bf")
    );
    // PolicyTicket has the effect of the PolicySigned or PolicySecret that
    // produced the ticket.
    let ticket = tpm2::TpmtTkAuth::Signed(Handle::RH_OWNER, ticket_digest);
    assert_eq!(
        digest_after(|p| p.policy_ticket(&ticket, digest_name(&name_cd), policy_ref)),
        signed
    );
    let ticket = tpm2::TpmtTkAuth::Secret(Handle::RH_OWNER, ticket_digest);
    assert_eq!(
        digest_after(|p| p.policy_ticket(&ticket, owner, policy_ref)),
        digest_after(|p| p.policy_secret(owner, policy_ref))
    );

    // H(0 || TPM_CC_PolicyLocality || 03)
    assert_eq!(
        digest_after(
            |p| p.policy_locality(tpm2::TpmaLocality::LOC_ZERO | tpm2::TpmaLocality::LOC_ONE)
        ),
        hex32("7794f6c3e3a87b98111a7b2e04429e241b7ab16235732336a971c170e375af3a")
    );
    // H(0 || TPM_CC_PolicyCounterTimer || H("operand" || 0008 || TPM_EO_SIGNED_GE))
    assert_eq!(
        digest_after(|p| p.policy_counter_timer(operand, 8, tpm2::TpmEo::SignedGE)),
        hex32("8f83bc6f6028e45eaab8c1d693efea3360a3893ae2a3f7b5061dac969916df30")
    );
    // H(0 || TPM_CC_PolicyPhysicalPresence)
    assert_eq!(
        digest_after(|p| p.policy_physical_presence()),
        hex32("0d7c6747b1b9facbba03492097aa9d5af792e5efc07346e05f9daa8b3d9e13b5")
    );
    // H(0 || TPM_CC_PolicyCpHash || 44...)
    assert_eq!(
        digest_after(|p| p.policy_cp_hash(Tpm2bDigest::new(&[0x44; 32]).unwrap())),
        hex32("276f395538ce6020ff973fb0c08a7c16aef6cbaa0678d12fe4ed8e6aa604ddc7")
    );
    // H(0 || TPM_CC_PolicyNameHash || 55...)
    assert_eq!(
        digest_after(|p| p.policy_name_hash(Tpm2bDigest::new(&[0x55; 32]).unwrap())),
        hex32("a3de237f516d3b1109fda40784b771edd477b5f5c7ee4fdbead252cf869bb407")
    );
    // With includeObject, objectName is included:
    // H(0 || TPM_CC_PolicyDuplicationSelect || NAME_11 || NAME_22 || 01)
    let object_name = name_bytes(0x11);
    let parent_name = name_bytes(0x22);
    assert_eq!(
        digest_after(|p| p.policy_duplication_select(
            digest_name(&object_name),
            digest_name(&parent_name),
            true
        )),
        hex32("cb20b19c2f10e6a1658196c10f2c778cc19923891bb615d331cc2990bf3f56bf")
    );
    // H(0 || TPM_CC_PolicyNvWritten || 01)
    assert_eq!(
        digest_after(|p| p.policy_nv_written(true)),
        hex32("f7887d158ae8d38be0ac5319f37a9e07618bf54885453c7a54ddb0c6a6193beb")
    );
    // H(0 || TPM_CC_PolicyTemplate || 66...)
    assert_eq!(
        digest_after(|p| p.policy_template(Tpm2bDigest::new(&[0x66; 32]).unwrap())),
        hex32("0d5e747cf3aea1785cd62cba1133fe722eb81cf799b0872989756018f9190a36")
    );
    // H(0 || TPM_CC_PolicyCapability ||
    //   H("operand" || 0004 || TPM_EO_UNSIGNED_LT || TPM_CAP_PCRS || 00000007))
    assert_eq!(
        digest_after(|p| p.policy_capability(
            operand,
            4,
            tpm2::TpmEo::UnsignedLT,
            tpm2::TpmCap::PCRs,
            7
        )),
        hex32("e7a2da48a7aea3a17d350366b9679fd5a7170f799d169fc8ddc9ee3d2330ef3b")
    );
    // H(0 || TPM_CC_PolicyParameters || 77...)
    assert_eq!(
        digest_after(|p| p.policy_parameters(Tpm2bDigest::new(&[0x77; 32]).unwrap())),
        hex32("29c3527fbb395d8116a9fae87c8a872280ba4615160ded07debcd52333fe6323")
    );
}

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
    assert_eq!(auth.hmac.as_slice(), hex32(CMD_HMAC_NV_NV));

    let new_nonce_tpm = [0x33; 32];
    let mut hmac_buf = [0u8; 32];
    let response = tpm_response(&new_nonce_tpm, RSP_HMAC_EMPTY_KEY, &mut hmac_buf);
    assert_eq!(session.validate_auth_response(&rsp, &response), Ok(()));
    assert_eq!(session.nonce_tpm().as_slice(), new_nonce_tpm);

    // A successful use resets the policy.
    assert_eq!(session.policy().digest().as_slice(), [0u8; 32]);
}

#[test]
fn test_policy_session_auth_value() {
    let mut session = new_policy_session();
    session
        .policy_auth_value(Tpm2bAuth::new(b"auth\0\0").unwrap())
        .unwrap();
    assert_eq!(
        session.policy().digest().as_slice(),
        hex32(POLICY_AUTH_VALUE)
    );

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
    assert_eq!(auth.hmac.as_slice(), hex32(CMD_HMAC_NV_AUTH));

    // So is the response HMAC key.
    let new_nonce_tpm = [0x33; 32];
    let mut hmac_buf = [0u8; 32];
    let response = tpm_response(&new_nonce_tpm, RSP_HMAC_EMPTY_KEY, &mut hmac_buf);
    assert_eq!(
        session.validate_auth_response(&rsp, &response),
        Err(AuthError::InvalidResponse)
    );
    // A failed validation doesn't reset the policy.
    assert_eq!(
        session.policy().digest().as_slice(),
        hex32(POLICY_AUTH_VALUE)
    );
    let response = tpm_response(&new_nonce_tpm, RSP_HMAC_AUTH, &mut hmac_buf);
    assert_eq!(session.validate_auth_response(&rsp, &response), Ok(()));

    // A successful use resets the policy, so the authValue is no longer used.
    assert_eq!(session.policy().digest().as_slice(), [0u8; 32]);
    let auth = session.auth_command(&cmd).unwrap();
    assert_eq!(auth.hmac.as_slice(), hex32(CMD_HMAC_NV_A2_NT33));
}

#[test]
fn test_policy_session_password() {
    let mut session = new_policy_session();
    session
        .policy_password(Tpm2bAuth::new(b"password").unwrap())
        .unwrap();
    assert_eq!(
        session.policy().digest().as_slice(),
        hex32(POLICY_AUTH_VALUE)
    );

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
    let mut hmac_buf = [0u8; 32];
    let mut response = tpm_response(&new_nonce_tpm, RSP_HMAC_EMPTY_KEY, &mut hmac_buf);
    assert_eq!(
        session.validate_auth_response(&rsp, &response),
        Err(AuthError::InvalidResponse)
    );
    assert_eq!(session.nonce_tpm().as_slice(), NONCE_TPM);

    response.hmac = Tpm2bData::default();
    assert_eq!(session.validate_auth_response(&rsp, &response), Ok(()));
    assert_eq!(session.nonce_tpm().as_slice(), new_nonce_tpm);

    // A successful use resets the policy.
    assert_eq!(session.policy().digest().as_slice(), [0u8; 32]);
    let auth = session.auth_command(&cmd).unwrap();
    assert_eq!(auth.hmac.as_slice(), hex32(CMD_HMAC_NV_A2_NT33));
}

#[test]
fn test_policy_session_restart() {
    let mut session = new_policy_session();
    session
        .policy_password(Tpm2bAuth::new(b"password").unwrap())
        .unwrap();
    session.policy_restart();
    assert_eq!(session.policy().digest().as_slice(), [0u8; 32]);

    let name = name_bytes(0xAB);
    let cmd = CommandData {
        code: CODE,
        handles: &[nv_index(&name)],
        params: b"params",
    };
    let auth = session.auth_command(&cmd).unwrap();
    assert_eq!(auth.hmac.as_slice(), hex32(CMD_HMAC_NV));
}

#[test]
fn test_policy_session_policy_mut_auth_value() {
    // Updating the policy directly also changes how the session authorizes.
    let mut session = new_policy_session();
    session.set_auth_value(Tpm2bAuth::new(b"auth").unwrap());
    session.policy_mut().policy_auth_value().unwrap();
    assert_eq!(
        session.policy().digest().as_slice(),
        hex32(POLICY_AUTH_VALUE)
    );

    let name = name_bytes(0xAB);
    let cmd = CommandData {
        code: CODE,
        handles: &[nv_index(&name)],
        params: b"params",
    };
    let auth = session.auth_command(&cmd).unwrap();
    assert_eq!(auth.hmac.as_slice(), hex32(CMD_HMAC_NV_AUTH));
}
