//! End-to-end tests of policy sessions in the authorization area (the
//! deferred checks of each assertion, and the command and response
//! authorizations), and of `TPM2_FlushContext`, through `tpm2-client`.
//!
//! The command the policy session authorizes is `TPM2_SetPrimaryPolicy` for
//! the owner hierarchy, whose authPolicy is also set with it (with the empty
//! password). HACK(DNM): That command is a fake that only does this, until
//! upstream has hierarchies (see `hack::set_primary_policy`).
//!
//! Tests that need what upstream hasn't landed yet (PCR updates, a clock)
//! are `#[ignore]`d with an ATTN reason, but kept, so they run as soon as the
//! glue is there.

mod common;

use common::{TestEvictData, TestIndexData};
use tpm2::commands::{
    FlushContext, GetRandom, PolicyAuthValue, PolicyCapability, PolicyCommandCode,
    PolicyCounterTimer, PolicyCpHash, PolicyGetDigest, PolicyLocality, PolicyNameHash,
    PolicyNvWritten, PolicyPCR, PolicyParameters, PolicyPassword, PolicySecret, PolicyTemplate,
    PolicyTicket, PolicyTransportSPDM, SetPrimaryPolicy, StartAuthSession, Startup,
};
use tpm2::crypto::backend::Random;
use tpm2::crypto::{CryptoError, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Command, CommandHeader, Connection, EntityHandle, Handle, Locality, Marshal, Name,
    PolicyDigest, ResponseHeader, Tpm2bAuth, Tpm2bDigest, Tpm2bEncryptedSecret, Tpm2bNonce,
    Tpm2bOperand, Tpm2bTimeout, TpmCap, TpmCc, TpmEo, TpmSe, TpmSu, TpmaLocality, TpmaSession,
    TpmiAlgHash, TpmiStCommandTag, TpmlPcrSelection, TpmsAuthCommand, TpmsAuthResponse,
    TpmsPcrSelect, TpmsPcrSelection, TpmtTkAuth, Unmarshal,
};
use tpm2_client::protocol::RESP_BUFFER_SIZE;
use tpm2_client::sessions::{
    AuthError, AuthorizationArea, CommandData, PasswordSession, PolicySession, ResponseData,
    Session,
};
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::platform::Platform;
use tpm2_engine::state::State;
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, ResponseBufferTooSmall};
use tpm2_rustcrypto::RustCrypto;

/// A [`Platform`] with real cryptography, which policy sessions need.
#[derive(Default)]
struct PolicyPlatform;

impl Platform for PolicyPlatform {
    type Crypto = RustCrypto;
    type IndexData = TestIndexData;
    type EvictData = TestEvictData;

    fn reseed(&mut self, _: &mut <RustCrypto as Random>::Rng) -> Result<(), CryptoError> {
        Ok(())
    }
}

type Tpm<'a> = Engine<'a, PolicyPlatform>;
type Digest = PolicyDigest<RustCrypto>;
type Policy = PolicySession<RustCrypto>;

const SHA256: TpmiAlgHash = TpmiAlgHash::Sha256;

/// Runs `body` on a TPM after `TPM2_Startup(TPM_SU_CLEAR)`.
fn with_tpm(body: impl FnOnce(&mut Tpm<'_>)) {
    let mut platform = PolicyPlatform;
    let mut state = State::default();
    let mut tpm = Engine::init(&mut platform, &mut state);
    run(
        &mut tpm,
        &Startup {
            startup_type: TpmSu::Clear,
        },
    )
    .unwrap();
    body(&mut tpm);
}

/// The TPM at another locality.
struct AtLocality<'t, 'a>(&'t mut Tpm<'a>, Locality);

impl Connection for AtLocality<'_, '_> {
    type Error = ResponseBufferTooSmall;

    fn transact<'r>(
        &mut self,
        _: Locality,
        cmd: &[u8],
        rsp: &'r mut [u8],
    ) -> Result<&'r mut [u8], Self::Error> {
        self.0.transact(self.1, cmd, rsp)
    }
}

/// The response code of a failed command.
fn rc(e: ClientError<ResponseBufferTooSmall>) -> TpmRc {
    match e {
        ClientError::Tpm(rc) => rc,
        other => panic!("not a TPM error: {other:?}"),
    }
}

/// Runs a command without sessions, discarding the response.
fn run<C: Command<MaxBuffer = [u8; N]>, const N: usize>(
    tpm: &mut Tpm<'_>,
    cmd: &C,
) -> Result<(), TpmRc> {
    let mut rsp = [0u8; RESP_BUFFER_SIZE];
    run_command(cmd, tpm, &mut rsp).map(|_| ()).map_err(rc)
}

/// Runs a command with `sessions`, discarding the response. The client
/// checks the response authorizations.
fn run_with<C: Command<MaxBuffer = [u8; N]>, const N: usize>(
    tpm: &mut impl Connection<Error = ResponseBufferTooSmall>,
    cmd: &C,
    sessions: &mut impl AuthorizationArea,
) -> Result<(), TpmRc> {
    let mut rsp = [0u8; RESP_BUFFER_SIZE];
    run_command_with_sessions(cmd, sessions, tpm, &mut rsp)
        .map(|_| ())
        .map_err(rc)
}

/// The owner hierarchy's (empty) password.
fn password() -> PasswordSession<'static> {
    PasswordSession::new("").unwrap()
}

fn d(bytes: &[u8]) -> Tpm2bDigest<'_> {
    Tpm2bDigest::new(bytes).unwrap()
}

/// `n` bytes of `fill`, the size of a SHA-256 digest.
fn digest_of(fill: u8) -> Vec<u8> {
    vec![fill; SHA256.digest_size()]
}

fn s1() -> Position {
    Position::session(1)
}

/// Starts a policy (or trial) session, as the client tracks it.
fn start(tpm: &mut Tpm<'_>, session_type: TpmSe) -> Policy {
    let nonce_caller = [0xA5; 16];
    let cmd = StartAuthSession {
        tpm_key: None,
        bind: EntityHandle::NULL,
        nonce_caller: Tpm2bNonce::new(&nonce_caller).unwrap(),
        encrypted_salt: Tpm2bEncryptedSecret::default(),
        session_type,
        symmetric: None,
        auth_hash: SHA256,
    };
    let mut rsp = [0u8; RESP_BUFFER_SIZE];
    let out = run_command(&cmd, tpm, &mut rsp).unwrap();
    Policy::new(
        out.session_handle,
        SHA256,
        Tpm2bNonce::new(&nonce_caller).unwrap(),
        out.nonce_tpm,
    )
}

/// The policyDigest of the TPM's session.
fn get_digest(tpm: &mut Tpm<'_>, session: &Policy) -> Vec<u8> {
    let cmd = PolicyGetDigest {
        policy_session: session.handle(),
    };
    let mut rsp = [0u8; RESP_BUFFER_SIZE];
    let out = run_command(&cmd, tpm, &mut rsp).unwrap();
    out.policy_digest.as_slice().to_vec()
}

/// A SHA-256 policy, built by `assertions`.
fn policy(assertions: impl FnOnce(&mut Digest)) -> Digest {
    let mut digest = Digest::new(SHA256);
    assertions(&mut digest);
    digest
}

/// `TPM2_SetPrimaryPolicy` for the owner hierarchy.
fn set_primary_policy(auth_policy: &[u8], hash_alg: Option<TpmiAlgHash>) -> SetPrimaryPolicy<'_> {
    SetPrimaryPolicy {
        auth_handle: Handle::RH_OWNER,
        auth_policy: d(auth_policy),
        hash_alg,
    }
}

/// Sets the owner hierarchy's authPolicy to `policy`, with its password.
fn set_owner_policy(tpm: &mut Tpm<'_>, policy: &Digest) {
    let cmd = set_primary_policy(policy.digest().as_slice(), Some(policy.alg()));
    run_with(tpm, &cmd, &mut password()).unwrap();
}

/// The command the policy session authorizes in these tests: clearing the
/// owner hierarchy's authPolicy.
fn authorized() -> SetPrimaryPolicy<'static> {
    SetPrimaryPolicy {
        auth_handle: Handle::RH_OWNER,
        auth_policy: Tpm2bDigest::new(&[]).unwrap(),
        hash_alg: None,
    }
}

/// Sets the owner's authPolicy to `policy` and asserts the same on a new
/// policy session, with `assert` (on the TPM and the client), then runs
/// [`authorized`] with the session.
fn authorize_with(
    tpm: &mut Tpm<'_>,
    policy: &Digest,
    assert: impl FnOnce(&mut Tpm<'_>, &mut Policy),
) -> Result<(), TpmRc> {
    set_owner_policy(tpm, policy);
    let mut session = start(tpm, TpmSe::Policy);
    assert(tpm, &mut session);
    assert_eq!(session.policy().digest(), policy.digest());
    run_with(tpm, &authorized(), &mut session)
}

/// A session that sends exactly what it is told, and records the response
/// authorization.
struct RawSession {
    handle: Handle,
    nonce: Vec<u8>,
    attributes: TpmaSession,
    hmac: Vec<u8>,
    response: Option<(Vec<u8>, TpmaSession, Vec<u8>)>,
}

impl RawSession {
    fn new(handle: Handle, attributes: TpmaSession) -> Self {
        Self {
            handle,
            nonce: vec![0x11; 16],
            attributes,
            hmac: vec![],
            response: None,
        }
    }
}

impl Session for RawSession {
    fn auth_command(&mut self, _: &CommandData) -> Result<TpmsAuthCommand<'_>, AuthError> {
        Ok(TpmsAuthCommand {
            session_handle: self.handle,
            nonce: Tpm2bNonce::new(&self.nonce).unwrap(),
            session_attributes: self.attributes,
            hmac: Tpm2bAuth::new(&self.hmac).unwrap(),
        })
    }

    fn validate_auth_response(
        &mut self,
        _: &ResponseData,
        auth: &TpmsAuthResponse,
    ) -> Result<(), AuthError> {
        self.response = Some((
            auth.nonce.as_slice().to_vec(),
            auth.session_attributes,
            auth.hmac.as_slice().to_vec(),
        ));
        Ok(())
    }
}

/// The empty policy: a SHA-256 policyDigest of zeros.
fn empty_policy() -> Digest {
    Digest::new(SHA256)
}

// Authorization with the policy itself.

#[test]
fn policy_session_authorizes_with_its_policy() {
    with_tpm(|tpm| {
        let policy = policy(|p| p.policy_command_code(TpmCc::SetPrimaryPolicy).unwrap());
        set_owner_policy(tpm, &policy);
        let mut session = start(tpm, TpmSe::Policy);
        for _ in 0..2 {
            // Each use needs the policy again: the session starts over after
            // it (as the client expects, and checks with the response HMAC
            // and the new nonceTPM).
            assert_eq!(
                run_with(
                    tpm,
                    &set_primary_policy(policy.digest().as_slice(), Some(SHA256)),
                    &mut session
                ),
                Err(TpmRc::POLICY_FAIL.with(s1()))
            );
            run(
                tpm,
                &PolicyCommandCode {
                    policy_session: session.handle(),
                    code: TpmCc::SetPrimaryPolicy,
                },
            )
            .unwrap();
            session
                .policy_mut()
                .policy_command_code(TpmCc::SetPrimaryPolicy)
                .unwrap();
            let keep = set_primary_policy(policy.digest().as_slice(), Some(SHA256));
            run_with(tpm, &keep, &mut session).unwrap();
            assert_eq!(
                get_digest(tpm, &session),
                empty_policy().digest().as_slice()
            );
        }
    });
}

#[test]
fn policy_session_needs_an_auth_policy() {
    with_tpm(|tpm| {
        let mut session = start(tpm, TpmSe::Policy);
        assert_eq!(
            run_with(tpm, &authorized(), &mut session),
            Err(TpmRc::AUTH_UNAVAILABLE)
        );
    });
}

#[test]
fn policy_session_needs_the_auth_policy() {
    with_tpm(|tpm| {
        let other = policy(|p| p.policy_command_code(TpmCc::GetRandom).unwrap());
        set_owner_policy(tpm, &other);
        let mut session = start(tpm, TpmSe::Policy);
        assert_eq!(
            run_with(tpm, &authorized(), &mut session),
            Err(TpmRc::POLICY_FAIL.with(s1()))
        );
        // A policy of another hash algorithm never matches.
        let sha384 = PolicyDigest::<RustCrypto>::new(TpmiAlgHash::Sha384);
        set_owner_policy(tpm, &sha384);
        assert_eq!(
            run_with(tpm, &authorized(), &mut session),
            Err(TpmRc::POLICY_FAIL.with(s1()))
        );
    });
}

#[test]
fn trial_session_cannot_authorize() {
    with_tpm(|tpm| {
        set_owner_policy(tpm, &empty_policy());
        let mut session = start(tpm, TpmSe::Trial);
        assert_eq!(
            run_with(tpm, &authorized(), &mut session),
            Err(TpmRc::ATTRIBUTES.with(s1()))
        );
    });
}

// The deferred checks of the assertions.

#[test]
fn policy_command_code_is_checked() {
    with_tpm(|tpm| {
        for (code, expected) in [
            (TpmCc::SetPrimaryPolicy, Ok(())),
            (TpmCc::GetRandom, Err(TpmRc::POLICY_CC.with(s1()))),
        ] {
            let policy = policy(|p| p.policy_command_code(code).unwrap());
            let result = authorize_with(tpm, &policy, |tpm, s| {
                run(
                    tpm,
                    &PolicyCommandCode {
                        policy_session: s.handle(),
                        code,
                    },
                )
                .unwrap();
                s.policy_mut().policy_command_code(code).unwrap();
            });
            assert_eq!(result, expected, "{code:?}");
        }
    });
}

#[test]
fn policy_locality_is_checked() {
    with_tpm(|tpm| {
        for (allowed, at, ok) in [
            (TpmaLocality::ONE, Locality::ONE, true),
            (TpmaLocality::ONE, Locality::ZERO, false),
            (
                TpmaLocality(TpmaLocality::ZERO.0 | TpmaLocality::TWO.0),
                Locality::TWO,
                true,
            ),
            (
                TpmaLocality(TpmaLocality::ZERO.0 | TpmaLocality::TWO.0),
                Locality::THREE,
                false,
            ),
            (TpmaLocality(32), Locality::from_id(32).unwrap(), true),
            (TpmaLocality(32), Locality::from_id(33).unwrap(), false),
            (TpmaLocality(32), Locality::ZERO, false),
        ] {
            let policy = policy(|p| p.policy_locality(allowed).unwrap());
            set_owner_policy(tpm, &policy);
            let mut session = start(tpm, TpmSe::Policy);
            run(
                tpm,
                &PolicyLocality {
                    policy_session: session.handle(),
                    locality: allowed,
                },
            )
            .unwrap();
            session.policy_mut().policy_locality(allowed).unwrap();
            let result = run_with(&mut AtLocality(tpm, at), &authorized(), &mut session);
            let expected = if ok { Ok(()) } else { Err(TpmRc::LOCALITY) };
            assert_eq!(result, expected, "{allowed:?} at {at:?}");
        }
    });
}

/// `authorized()`'s Names and parameters.
fn authorized_parts() -> (Vec<u8>, Vec<u8>) {
    let mut params = [0u8; SetPrimaryPolicy::MAX_SIZE];
    let len = authorized().marshal(&mut params);
    let mut name = [0u8; Name::MAX_BYTES];
    let name = Name::Handle(Handle::RH_OWNER).to_bytes(&mut name).to_vec();
    (name, params[..len].to_vec())
}

fn sha256(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    hash::<RustCrypto>(SHA256, parts, &mut out)
        .unwrap()
        .digest()
        .to_vec()
}

#[test]
fn policy_cp_hash_is_checked() {
    with_tpm(|tpm| {
        let (name, params) = authorized_parts();
        let code = TpmCc::SetPrimaryPolicy.code().to_be_bytes();
        let cp_hash = sha256(&[&code, &name, &params]);
        for (digest, expected) in [
            (cp_hash, Ok(())),
            (digest_of(1), Err(TpmRc::POLICY_FAIL.with(s1()))),
        ] {
            let policy = policy(|p| p.policy_cp_hash(d(&digest)).unwrap());
            let result = authorize_with(tpm, &policy, |tpm, s| {
                run(
                    tpm,
                    &PolicyCpHash {
                        policy_session: s.handle(),
                        cp_hash_a: d(&digest),
                    },
                )
                .unwrap();
                s.policy_mut().policy_cp_hash(d(&digest)).unwrap();
            });
            assert_eq!(result, expected);
        }
    });
}

#[test]
fn policy_name_hash_is_checked() {
    with_tpm(|tpm| {
        let (name, _) = authorized_parts();
        let name_hash = sha256(&[&name]);
        for (digest, expected) in [
            (name_hash, Ok(())),
            (digest_of(1), Err(TpmRc::POLICY_FAIL.with(s1()))),
        ] {
            let policy = policy(|p| p.policy_name_hash(d(&digest)).unwrap());
            let result = authorize_with(tpm, &policy, |tpm, s| {
                run(
                    tpm,
                    &PolicyNameHash {
                        policy_session: s.handle(),
                        name_hash: d(&digest),
                    },
                )
                .unwrap();
                s.policy_mut().policy_name_hash(d(&digest)).unwrap();
            });
            assert_eq!(result, expected);
        }
    });
}

#[test]
fn policy_parameters_is_checked() {
    with_tpm(|tpm| {
        let (_, params) = authorized_parts();
        let code = TpmCc::SetPrimaryPolicy.code().to_be_bytes();
        let p_hash = sha256(&[&code, &params]);
        for (digest, expected) in [
            (p_hash, Ok(())),
            (digest_of(1), Err(TpmRc::POLICY_FAIL.with(s1()))),
        ] {
            let policy = policy(|p| p.policy_parameters(d(&digest)).unwrap());
            let result = authorize_with(tpm, &policy, |tpm, s| {
                run(
                    tpm,
                    &PolicyParameters {
                        policy_session: s.handle(),
                        p_hash: d(&digest),
                    },
                )
                .unwrap();
                s.policy_mut().policy_parameters(d(&digest)).unwrap();
            });
            assert_eq!(result, expected);
        }
    });
}

#[test]
fn policy_template_only_matches_object_creation() {
    with_tpm(|tpm| {
        let digest = digest_of(1);
        let policy = policy(|p| p.policy_template(d(&digest)).unwrap());
        let result = authorize_with(tpm, &policy, |tpm, s| {
            run(
                tpm,
                &PolicyTemplate {
                    policy_session: s.handle(),
                    template_hash: d(&digest),
                },
            )
            .unwrap();
            s.policy_mut().policy_template(d(&digest)).unwrap();
        });
        assert_eq!(result, Err(TpmRc::POLICY_FAIL.with(s1())));
    });
}

#[test]
fn policy_nv_written_needs_an_nv_index() {
    with_tpm(|tpm| {
        for written_set in [false, true] {
            let policy = policy(|p| p.policy_nv_written(written_set).unwrap());
            let result = authorize_with(tpm, &policy, |tpm, s| {
                run(
                    tpm,
                    &PolicyNvWritten {
                        policy_session: s.handle(),
                        written_set,
                    },
                )
                .unwrap();
                s.policy_mut().policy_nv_written(written_set).unwrap();
            });
            assert_eq!(result, Err(TpmRc::POLICY_FAIL.with(s1())));
        }
    });
}

#[test]
fn policy_transport_spdm_needs_a_secure_channel() {
    // ATTN: Without an SPDM transport, no command comes over a secure
    // channel, so this always fails.
    with_tpm(|tpm| {
        let policy = policy(|p| p.policy_transport_spdm(Name::Empty, Name::Empty).unwrap());
        let result = authorize_with(tpm, &policy, |tpm, s| {
            run(
                tpm,
                &PolicyTransportSPDM {
                    policy_session: s.handle(),
                    req_key_name: Name::Empty,
                    tpm_key_name: Name::Empty,
                },
            )
            .unwrap();
            s.policy_mut()
                .policy_transport_spdm(Name::Empty, Name::Empty)
                .unwrap();
        });
        assert_eq!(result, Err(TpmRc::CHANNEL.with(s1())));
    });
}

#[test]
fn policy_ticket_stands_in_for_policy_secret() {
    with_tpm(|tpm| {
        // A ticket from TPM2_PolicySecret on another session.
        let other = start(tpm, TpmSe::Policy);
        let cmd = PolicySecret {
            auth_handle: EntityHandle::OWNER,
            policy_session: other.handle(),
            nonce_tpm: Tpm2bNonce::default(),
            cp_hash_a: Tpm2bDigest::default(),
            policy_ref: Tpm2bNonce::default(),
            expiration: -10,
        };
        let mut rsp = [0u8; RESP_BUFFER_SIZE];
        let out = run_command_with_sessions(&cmd, &mut password(), tpm, &mut rsp).unwrap();
        let timeout = out.timeout.as_slice().to_vec();
        let (hierarchy, digest) = match out.policy_ticket {
            TpmtTkAuth::Secret(hierarchy, digest) => (hierarchy, digest.as_slice().to_vec()),
            other => panic!("{other:?}"),
        };
        let ticket = TpmtTkAuth::Secret(hierarchy, d(&digest));

        let result = authorize_with(tpm, &policy_secret_policy(), |tpm, s| {
            run(
                tpm,
                &PolicyTicket {
                    policy_session: s.handle(),
                    timeout: Tpm2bTimeout::new(&timeout).unwrap(),
                    cp_hash_a: Tpm2bDigest::default(),
                    policy_ref: Tpm2bNonce::default(),
                    auth_name: Name::Handle(Handle::RH_OWNER),
                    ticket,
                },
            )
            .unwrap();
            s.policy_mut()
                .policy_ticket(
                    &ticket,
                    Name::Handle(Handle::RH_OWNER),
                    Tpm2bNonce::default(),
                )
                .unwrap();
        });
        assert_eq!(result, Ok(()));
    });
}

#[test]
fn policy_counter_timer_and_capability_authorize() {
    // Neither has a check when the session authorizes.
    with_tpm(|tpm| {
        let reset_count = Tpm2bOperand::new(&[0, 0, 0, 1]).unwrap();
        // The endorsement hierarchy's authPolicy is TPM_ALG_NULL.
        let null_policy = Tpm2bOperand::new(&[0x00, 0x10]).unwrap();
        let endorsement = Handle::RH_ENDORSEMENT.0;
        let policy = policy(|p| {
            p.policy_counter_timer(reset_count, 16, TpmEo::Eq).unwrap();
            p.policy_capability(null_policy, 4, TpmEo::Eq, TpmCap::AuthPolicies, endorsement)
                .unwrap();
        });
        let result = authorize_with(tpm, &policy, |tpm, s| {
            let cmd = PolicyCounterTimer {
                policy_session: s.handle(),
                operand_b: reset_count,
                offset: 16,
                operation: TpmEo::Eq,
            };
            run(tpm, &cmd).unwrap();
            s.policy_mut()
                .policy_counter_timer(reset_count, 16, TpmEo::Eq)
                .unwrap();
            let cmd = PolicyCapability {
                policy_session: s.handle(),
                operand_b: null_policy,
                offset: 4,
                operation: TpmEo::Eq,
                capability: TpmCap::AuthPolicies,
                property: endorsement,
            };
            run(tpm, &cmd).unwrap();
            s.policy_mut()
                .policy_capability(null_policy, 4, TpmEo::Eq, TpmCap::AuthPolicies, endorsement)
                .unwrap();
        });
        assert_eq!(result, Ok(()));
    });
}

fn pcr_selection() -> TpmlPcrSelection {
    TpmlPcrSelection::new(&[TpmsPcrSelection {
        hash: SHA256,
        selection: TpmsPcrSelect::new(&[0x01, 0x00, 0x00]).unwrap(),
    }])
    .unwrap()
}

/// Asserts the PCRs of [`pcr_selection`] as they are after
/// `TPM2_Startup(TPM_SU_CLEAR)` (PCR 0 is all zeros).
fn assert_startup_pcrs(tpm: &mut Tpm<'_>, s: &mut Policy) {
    let pcrs = pcr_selection();
    run(
        tpm,
        &PolicyPCR {
            policy_session: s.handle(),
            pcr_digest: Tpm2bDigest::default(),
            pcrs,
        },
    )
    .unwrap();
    let current = sha256(&[&[0; 32]]);
    s.policy_mut().policy_pcr(d(&current), &pcrs).unwrap();
}

fn startup_pcrs_policy() -> Digest {
    let current = sha256(&[&[0; 32]]);
    policy(|p| p.policy_pcr(d(&current), &pcr_selection()).unwrap())
}

#[test]
fn policy_pcr_passes_while_pcrs_are_unchanged() {
    with_tpm(|tpm| {
        let result = authorize_with(tpm, &startup_pcrs_policy(), assert_startup_pcrs);
        assert_eq!(result, Ok(()));
    });
}

#[test]
#[ignore = "ATTN: needs upstream's PCR support (TPM2_PCR_Extend)"]
fn policy_pcr_fails_after_pcrs_change() {
    with_tpm(|tpm| {
        set_owner_policy(tpm, &startup_pcrs_policy());
        let mut session = start(tpm, TpmSe::Policy);
        assert_startup_pcrs(tpm, &mut session);
        let extend = tpm2::commands::PCRExtend {
            pcr_handle: Handle(16),
            digests: tpm2::TpmlDigestValues::new(&[tpm2::TpmtHa::Sha256(&[0x11; 32])]).unwrap(),
        };
        run_with(tpm, &extend, &mut password()).unwrap();
        // Any PCR change counts, not only one of the selected PCRs.
        assert_eq!(
            run_with(tpm, &authorized(), &mut session),
            Err(TpmRc::PCR_CHANGED)
        );
    });
}

/// `TPM2_PolicySecret` for the owner hierarchy, with its password.
fn assert_policy_secret(tpm: &mut Tpm<'_>, s: &mut Policy, expiration: i32) {
    let cmd = PolicySecret {
        auth_handle: EntityHandle::OWNER,
        policy_session: s.handle(),
        nonce_tpm: s.nonce_tpm(),
        cp_hash_a: Tpm2bDigest::default(),
        policy_ref: Tpm2bNonce::default(),
        expiration,
    };
    run_with(tpm, &cmd, &mut password()).unwrap();
    s.policy_mut()
        .policy_secret(Name::Handle(Handle::RH_OWNER), Tpm2bNonce::default())
        .unwrap();
}

fn policy_secret_policy() -> Digest {
    policy(|p| {
        p.policy_secret(Name::Handle(Handle::RH_OWNER), Tpm2bNonce::default())
            .unwrap()
    })
}

#[test]
fn policy_secret_timeout_passes_before_it_expires() {
    with_tpm(|tpm| {
        let result = authorize_with(tpm, &policy_secret_policy(), |tpm, s| {
            assert_policy_secret(tpm, s, 10)
        });
        assert_eq!(result, Ok(()));
    });
}

#[test]
#[ignore = "ATTN: needs a clock (TPM time that advances)"]
fn policy_secret_timeout_expires() {
    with_tpm(|tpm| {
        let result = authorize_with(tpm, &policy_secret_policy(), |tpm, s| {
            assert_policy_secret(tpm, s, 1);
            // ...and then let more than a second of TPM time pass.
            todo!("advance TPM time by more than 1 s");
        });
        assert_eq!(result, Err(TpmRc::EXPIRED.with(s1())));
    });
}

// Proof of the authValue.

#[test]
fn policy_auth_value_needs_the_hmac_with_the_auth_value() {
    with_tpm(|tpm| {
        let policy = policy(|p| p.policy_auth_value().unwrap());
        for (auth_value, expected) in [
            (&b""[..], Ok(())),
            // Trailing zeros don't count.
            (&[0, 0][..], Ok(())),
            (b"wrong", Err(TpmRc::BAD_AUTH.with(s1()))),
        ] {
            let result = authorize_with(tpm, &policy, |tpm, s| {
                run(
                    tpm,
                    &PolicyAuthValue {
                        policy_session: s.handle(),
                    },
                )
                .unwrap();
                s.policy_auth_value(Tpm2bAuth::new(auth_value).unwrap())
                    .unwrap();
            });
            assert_eq!(result, expected, "{auth_value:?}");
        }
    });
}

#[test]
fn policy_password_needs_the_password() {
    with_tpm(|tpm| {
        let policy = policy(|p| p.policy_password().unwrap());
        for (auth_value, expected) in [
            (&b""[..], Ok(())),
            (&[0, 0][..], Ok(())),
            (b"wrong", Err(TpmRc::BAD_AUTH.with(s1()))),
        ] {
            // The client checks that the response HMAC is empty.
            let result = authorize_with(tpm, &policy, |tpm, s| {
                run(
                    tpm,
                    &PolicyPassword {
                        policy_session: s.handle(),
                    },
                )
                .unwrap();
                s.policy_password(Tpm2bAuth::new(auth_value).unwrap())
                    .unwrap();
            });
            assert_eq!(result, expected, "{auth_value:?}");
        }
    });
}

#[test]
fn policy_hmac_must_match() {
    with_tpm(|tpm| {
        set_owner_policy(tpm, &empty_policy());
        start(tpm, TpmSe::Policy);
        // An HMAC with the empty key is still checked.
        let mut session = RawSession::new(Handle(0x0300_0000), TpmaSession::CONTINUE_SESSION);
        session.hmac = vec![0; 32];
        assert_eq!(
            run_with(tpm, &authorized(), &mut session),
            Err(TpmRc::BAD_AUTH.with(s1()))
        );
    });
}

#[test]
fn policy_secret_authorized_by_a_policy_session_needs_the_auth_value() {
    with_tpm(|tpm| {
        // The policy session is also TPM2_PolicySecret's policySession, as
        // there can only be one. It starts over after the command anyway.
        for (assert_auth_value, expected) in [(false, Err(TpmRc::MODE.with(s1()))), (true, Ok(()))]
        {
            let policy = policy(|p| {
                if assert_auth_value {
                    p.policy_auth_value().unwrap();
                }
            });
            set_owner_policy(tpm, &policy);
            let mut session = start(tpm, TpmSe::Policy);
            if assert_auth_value {
                run(
                    tpm,
                    &PolicyAuthValue {
                        policy_session: session.handle(),
                    },
                )
                .unwrap();
                session.policy_auth_value(Tpm2bAuth::default()).unwrap();
            }
            let cmd = PolicySecret {
                auth_handle: EntityHandle::OWNER,
                policy_session: session.handle(),
                nonce_tpm: Tpm2bNonce::default(),
                cp_hash_a: Tpm2bDigest::default(),
                policy_ref: Tpm2bNonce::default(),
                expiration: 0,
            };
            assert_eq!(run_with(tpm, &cmd, &mut session), expected);
        }
    });
}

// The authorization area.

#[test]
fn policy_session_must_be_loaded() {
    with_tpm(|tpm| {
        set_owner_policy(tpm, &empty_policy());
        let session = start(tpm, TpmSe::Policy);
        for handle in [
            // Not the started session's handle.
            Handle(0x0300_0001),
            // No HMAC session is loaded.
            Handle(0x0200_0000),
        ] {
            let mut raw = RawSession::new(handle, TpmaSession::CONTINUE_SESSION);
            assert_eq!(
                run_with(tpm, &authorized(), &mut raw),
                Err(TpmRc::REFERENCE_S0)
            );
        }
        run(
            tpm,
            &FlushContext {
                flush_handle: session.handle(),
            },
        )
        .unwrap();
        let mut raw = RawSession::new(session.handle(), TpmaSession::CONTINUE_SESSION);
        assert_eq!(
            run_with(tpm, &authorized(), &mut raw),
            Err(TpmRc::REFERENCE_S0)
        );
        // Not a session handle at all.
        let mut raw = RawSession::new(Handle::RH_OWNER, TpmaSession::CONTINUE_SESSION);
        assert_eq!(
            run_with(tpm, &authorized(), &mut raw),
            Err(TpmRc::VALUE.with(s1()))
        );
    });
}

#[test]
fn policy_session_rolls_its_nonce_and_continues_or_not() {
    with_tpm(|tpm| {
        for continue_session in [true, false] {
            set_owner_policy(tpm, &empty_policy());
            let session = start(tpm, TpmSe::Policy);
            let attributes = if continue_session {
                TpmaSession::CONTINUE_SESSION
            } else {
                TpmaSession(0)
            };
            // With the policy alone, the HMAC key is empty, so an empty HMAC
            // is accepted (and returned).
            let mut raw = RawSession::new(session.handle(), attributes);
            run_with(tpm, &authorized(), &mut raw).unwrap();
            let (nonce, response_attributes, hmac) = raw.response.unwrap();
            assert_eq!(nonce.len(), 16);
            assert_ne!(nonce, session.nonce_tpm().as_slice());
            assert_eq!(response_attributes, attributes);
            assert!(hmac.is_empty());
            let digest = PolicyGetDigest {
                policy_session: session.handle(),
            };
            let mut rsp = [0u8; RESP_BUFFER_SIZE];
            let result = run_command(&digest, tpm, &mut rsp).map(|_| ()).map_err(rc);
            let expected = if continue_session {
                Ok(())
            } else {
                Err(TpmRc::REFERENCE_H0)
            };
            assert_eq!(result, expected);
        }
    });
}

#[test]
fn policy_session_cannot_encrypt_or_audit() {
    with_tpm(|tpm| {
        set_owner_policy(tpm, &empty_policy());
        let session = start(tpm, TpmSe::Policy);
        for (attributes, expected) in [
            (TpmaSession::DECRYPT, TpmRc::SYMMETRIC.with(s1())),
            (TpmaSession::ENCRYPT, TpmRc::SYMMETRIC.with(s1())),
            (TpmaSession::AUDIT, TpmRc::ATTRIBUTES.with(s1())),
        ] {
            let mut raw =
                RawSession::new(session.handle(), attributes | TpmaSession::CONTINUE_SESSION);
            assert_eq!(run_with(tpm, &authorized(), &mut raw), Err(expected));
        }
    });
}

#[test]
fn every_session_must_have_a_use() {
    with_tpm(|tpm| {
        set_owner_policy(tpm, &empty_policy());
        let session = start(tpm, TpmSe::Policy);
        let raw = || RawSession::new(session.handle(), TpmaSession::CONTINUE_SESSION);
        // A policy session that authorizes nothing.
        let get_random = GetRandom { bytes_requested: 1 };
        assert_eq!(
            run_with(tpm, &get_random, &mut raw()),
            Err(TpmRc::ATTRIBUTES.with(s1()))
        );
        assert_eq!(
            run_with(tpm, &authorized(), &mut (password(), raw())),
            Err(TpmRc::ATTRIBUTES.with(Position::session(2)))
        );
        // A password session that authorizes nothing.
        assert_eq!(
            run_with(tpm, &get_random, &mut password()),
            Err(TpmRc::HANDLE.with(s1()))
        );
        // The same session twice.
        assert_eq!(
            run_with(tpm, &authorized(), &mut (raw(), raw())),
            Err(TpmRc::HANDLE.with(Position::session(2)))
        );
    });
}

#[test]
fn commands_with_an_auth_handle_need_a_session() {
    with_tpm(|tpm| {
        start(tpm, TpmSe::Policy);
        assert_eq!(run(tpm, &authorized()), Err(TpmRc::AUTH_MISSING));
        let secret = PolicySecret {
            auth_handle: EntityHandle::OWNER,
            policy_session: Handle(0x0300_0000),
            nonce_tpm: Tpm2bNonce::default(),
            cp_hash_a: Tpm2bDigest::default(),
            policy_ref: Tpm2bNonce::default(),
            expiration: 0,
        };
        assert_eq!(run(tpm, &secret), Err(TpmRc::AUTH_MISSING));
    });
}

#[test]
fn password_session_checks() {
    with_tpm(|tpm| {
        // The owner's authValue is empty, with or without trailing zeros.
        run_with(
            tpm,
            &authorized(),
            &mut PasswordSession::new(&[0, 0]).unwrap(),
        )
        .unwrap();
        assert_eq!(
            run_with(
                tpm,
                &authorized(),
                &mut PasswordSession::new("wrong").unwrap()
            ),
            Err(TpmRc::BAD_AUTH.with(s1()))
        );
        // A password session has no nonce, and can only authorize.
        let mut with_nonce = RawSession::new(Handle::RS_PW, TpmaSession::CONTINUE_SESSION);
        assert_eq!(
            run_with(tpm, &authorized(), &mut with_nonce),
            Err(TpmRc::NONCE.with(s1()))
        );
        for attributes in [
            TpmaSession::AUDIT,
            TpmaSession::AUDIT_EXCLUSIVE,
            TpmaSession::AUDIT_RESET,
            TpmaSession::DECRYPT,
            TpmaSession::ENCRYPT,
        ] {
            let mut raw = RawSession::new(Handle::RS_PW, attributes);
            raw.nonce.clear();
            assert_eq!(
                run_with(tpm, &authorized(), &mut raw),
                Err(TpmRc::ATTRIBUTES.with(s1()))
            );
        }
        // The response always has continueSession.
        let mut raw = RawSession::new(Handle::RS_PW, TpmaSession(0));
        raw.nonce.clear();
        run_with(tpm, &authorized(), &mut raw).unwrap();
        assert_eq!(
            raw.response,
            Some((vec![], TpmaSession::CONTINUE_SESSION, vec![]))
        );
    });
}

#[test]
fn at_most_three_sessions() {
    with_tpm(|tpm| {
        let password = [0x40, 0, 0, 0x09, 0, 0, 0, 0, 0];
        let mut rest = vec![];
        rest.extend_from_slice(&(4 * password.len() as u32).to_be_bytes());
        for _ in 0..4 {
            rest.extend_from_slice(&password);
        }
        rest.extend_from_slice(&1u16.to_be_bytes());
        let size = (CommandHeader::MAX_SIZE + rest.len()) as u32;
        let mut hdr = [0u8; CommandHeader::MAX_SIZE];
        CommandHeader {
            tag: TpmiStCommandTag::Sessions,
            size,
            code: TpmCc::GetRandom,
        }
        .marshal(&mut hdr);
        let cmd = [&hdr[..], &rest].concat();
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        let mut out: &[u8] = tpm.execute_command(Locality::ZERO, &cmd, &mut rsp);
        let rsp = ResponseHeader::unmarshal(&mut out).unwrap();
        assert_eq!(rsp.rc, Err(TpmRc::SIZE.with(Position::session(4))));
    });
}

// TPM2_SetPrimaryPolicy (the fake).

#[test]
fn set_primary_policy_checks_the_size() {
    with_tpm(|tpm| {
        let size = Err(TpmRc::SIZE.with(Position::parameter(1)));
        for cmd in [
            set_primary_policy(&[1; 20], Some(SHA256)),
            set_primary_policy(&[], Some(SHA256)),
            set_primary_policy(&[1; 32], None),
        ] {
            assert_eq!(run_with(tpm, &cmd, &mut password()), size);
        }
    });
}

// TPM2_FlushContext

#[test]
fn flush_context() {
    with_tpm(|tpm| {
        let session = start(tpm, TpmSe::Policy);
        let flush = |handle| FlushContext {
            flush_handle: handle,
        };
        let not_loaded = Err(TpmRc::HANDLE.with(Position::parameter(1)));
        for handle in [
            // Another policy session.
            Handle(0x0300_0001),
            // No HMAC session, and no object, is ever loaded yet.
            Handle(0x0200_0000),
            Handle(0x8000_0000),
        ] {
            assert_eq!(run(tpm, &flush(handle)), not_loaded, "{handle:?}");
        }
        // Only objects and sessions can be flushed.
        for handle in [Handle::RH_OWNER, Handle(0x8100_0000), Handle(0x0100_0000)] {
            assert_eq!(
                run(tpm, &flush(handle)),
                Err(TpmRc::VALUE.with(Position::parameter(1))),
                "{handle:?}"
            );
        }
        // TPM2_FlushContext takes no sessions.
        assert_eq!(
            run_with(tpm, &flush(session.handle()), &mut password()),
            Err(TpmRc::AUTH_CONTEXT)
        );

        run(tpm, &flush(session.handle())).unwrap();
        assert_eq!(
            run(
                tpm,
                &PolicyGetDigest {
                    policy_session: session.handle()
                }
            ),
            Err(TpmRc::REFERENCE_H0)
        );
        assert_eq!(run(tpm, &flush(session.handle())), not_loaded);
    });
}
