//! End-to-end tests of policy sessions and the `TPM2_Policy*` assertion
//! commands, through `tpm2-client`.
//!
//! Every policyDigest is checked against [`PolicyDigest`], the client's
//! offline calculator, so the TPM and the client can't disagree.
//!
//! Tests that need what upstream hasn't landed yet (objects, NV indices, PCR
//! updates, a clock, hierarchy proofs, `TPM2_GetCapability`) are `#[ignore]`d
//! with an ATTN reason, but kept, so they run as soon as the glue is there.
//! So are tests that need real handles: until upstream parses the handle
//! area, every handle is hard-coded (one policy session, `TPM_RH_OWNER` for
//! `authHandle`), whatever the command says.

mod common;

use common::{TestEvictData, TestIndexData};
use tpm2::commands::{
    LoadExternal, NVDefineSpace, NVWrite, PolicyAuthValue, PolicyAuthorize, PolicyAuthorizeNV,
    PolicyCapability, PolicyCommandCode, PolicyCounterTimer, PolicyCpHash, PolicyDuplicationSelect,
    PolicyGetDigest, PolicyLocality, PolicyNV, PolicyNameHash, PolicyNvWritten, PolicyOR,
    PolicyPCR, PolicyParameters, PolicyPassword, PolicyRestart, PolicySecret, PolicySigned,
    PolicyTemplate, PolicyTicket, PolicyTransportSPDM, SetPrimaryPolicy, Shutdown,
    StartAuthSession, Startup,
};
use tpm2::crypto::backend::Random;
use tpm2::crypto::{CryptoError, EccPrivateKey, SignatureBuffer, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    AlgSym, Command, CommandHeader, EntityHandle, Handle, Locality, Marshal, Name, NameBuf,
    NvHandle, ObjectHandle, PolicyDigest, PublicParmsAndId, ResponseHeader, Tpm2b, Tpm2bAuth,
    Tpm2bDigest, Tpm2bEncryptedSecret, Tpm2bMaxNvBuffer, Tpm2bNonce, Tpm2bOperand, Tpm2bTimeout,
    TpmCap, TpmCc, TpmEccCurve, TpmEo, TpmHt, TpmSe, TpmSu, TpmaLocality, TpmaNv, TpmaObject,
    TpmiAlgCipherMode, TpmiAlgHash, TpmiAlgSymMode, TpmiStCommandTag, TpmlDigest, TpmlPcrSelection,
    TpmsEccParms, TpmsNvPublic, TpmsPcrSelect, TpmsPcrSelection, TpmtEccScheme, TpmtHa, TpmtPublic,
    TpmtSigScheme, TpmtSignature, TpmtSymDef, TpmtSymDefObject, TpmtTkAuth, TpmtTkVerified,
    Unmarshal,
};
use tpm2_client::protocol::RESP_BUFFER_SIZE;
use tpm2_client::sessions::{AuthorizationArea, PasswordSession};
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

const SHA256: TpmiAlgHash = TpmiAlgHash::Sha256;
const ALGS: [TpmiAlgHash; 4] = [
    TpmiAlgHash::Sha1,
    TpmiAlgHash::Sha256,
    TpmiAlgHash::Sha384,
    TpmiAlgHash::Sha512,
];
const KINDS: [TpmSe; 2] = [TpmSe::Policy, TpmSe::Trial];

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

/// Runs a command with an empty password session for its authorization
/// (hierarchies have an empty authValue after `TPM2_Startup(TPM_SU_CLEAR)`
/// on a new TPM), discarding the response.
fn run_with_password<C: Command<MaxBuffer = [u8; N]>, const N: usize>(
    tpm: &mut Tpm<'_>,
    cmd: &C,
) -> Result<(), TpmRc> {
    let mut rsp = [0u8; RESP_BUFFER_SIZE];
    run_command_with_sessions(cmd, &mut password(), tpm, &mut rsp)
        .map(|_| ())
        .map_err(rc)
}

fn password() -> impl AuthorizationArea {
    PasswordSession::new("").unwrap()
}

/// Sends raw command bytes, returning the response code of a header-only
/// response.
fn raw_rc(tpm: &mut Tpm<'_>, tag: TpmiStCommandTag, code: TpmCc, rest: &[u8]) -> TpmRc {
    let size = (CommandHeader::MAX_SIZE + rest.len()) as u32;
    let mut cmd = [0u8; CommandHeader::MAX_SIZE];
    CommandHeader { tag, size, code }.marshal(&mut cmd);
    let cmd = [&cmd[..], rest].concat();
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    let mut out: &[u8] = tpm.execute_command(Locality::ZERO, &cmd, &mut rsp);
    let hdr = ResponseHeader::unmarshal(&mut out).unwrap();
    assert!(out.is_empty());
    hdr.rc.unwrap_err()
}

fn d(bytes: &[u8]) -> Tpm2bDigest<'_> {
    Tpm2bDigest::new(bytes).unwrap()
}

fn nonce(bytes: &[u8]) -> Tpm2bNonce<'_> {
    Tpm2bNonce::new(bytes).unwrap()
}

/// A started policy session.
struct Session {
    handle: Handle,
    nonce_tpm: Vec<u8>,
    alg: TpmiAlgHash,
    session_type: TpmSe,
}

impl Session {
    fn is_trial(&self) -> bool {
        self.session_type == TpmSe::Trial
    }

    /// A [`PolicyDigest`] for this session's algorithm.
    fn expected(&self) -> Digest {
        Digest::new(self.alg)
    }

    /// `n` bytes of `fill`, the size of this session's digests.
    fn digest_of(&self, fill: u8) -> Vec<u8> {
        vec![fill; self.alg.digest_size()]
    }
}

/// `TPM2_StartAuthSession` for an unbound, unsalted session.
fn try_start(
    tpm: &mut Tpm<'_>,
    session_type: TpmSe,
    alg: TpmiAlgHash,
    nonce_caller: &[u8],
) -> Result<Session, TpmRc> {
    let cmd = StartAuthSession {
        tpm_key: None,
        bind: EntityHandle::NULL,
        nonce_caller: nonce(nonce_caller),
        encrypted_salt: Tpm2bEncryptedSecret::default(),
        session_type,
        symmetric: None,
        auth_hash: alg,
    };
    let mut rsp = [0u8; RESP_BUFFER_SIZE];
    let out = run_command(&cmd, tpm, &mut rsp).map_err(rc)?;
    Ok(Session {
        handle: out.session_handle,
        nonce_tpm: out.nonce_tpm.as_slice().to_vec(),
        alg,
        session_type,
    })
}

fn start(tpm: &mut Tpm<'_>, session_type: TpmSe, alg: TpmiAlgHash) -> Session {
    try_start(tpm, session_type, alg, &[0xA5; 16]).unwrap()
}

fn get_digest(tpm: &mut Tpm<'_>, session: &Session) -> Vec<u8> {
    let cmd = PolicyGetDigest {
        policy_session: session.handle,
    };
    let mut rsp = [0u8; RESP_BUFFER_SIZE];
    let out = run_command(&cmd, tpm, &mut rsp).unwrap();
    out.policy_digest.as_slice().to_vec()
}

#[track_caller]
fn assert_digest(tpm: &mut Tpm<'_>, session: &Session, expected: &Digest) {
    assert_eq!(get_digest(tpm, session), expected.digest().as_slice());
}

/// A digest Name of `alg` filled with `fill`.
fn digest_name(alg: TpmiAlgHash, fill: u8) -> NameBuf {
    let mut buf = tpm2::TpmtHaBuf::zeroed(alg);
    buf.digest_mut().fill(fill);
    Name::Digest(buf.as_tpmt_ha()).to_buf()
}

// TPM2_StartAuthSession

#[test]
fn start_auth_session_policy_and_trial() {
    with_tpm(|tpm| {
        for alg in ALGS {
            for kind in KINDS {
                for len in [16, alg.digest_size()] {
                    let session = try_start(tpm, kind, alg, &vec![0x11; len]).unwrap();
                    assert_eq!(session.handle.handle_type(), Some(TpmHt::PolicySession));
                    // nonceTPM is the size of nonceCaller.
                    assert_eq!(session.nonce_tpm.len(), len);
                    // A new session's policyDigest is all zeros.
                    assert_eq!(get_digest(tpm, &session), vec![0; alg.digest_size()]);
                }
            }
        }
    });
}

#[test]
fn start_auth_session_nonce_and_salt_errors() {
    with_tpm(|tpm| {
        let size = TpmRc::SIZE.with(Position::parameter(1));
        assert_eq!(
            try_start(tpm, TpmSe::Policy, SHA256, &[0; 15]).err(),
            Some(size)
        );
        assert_eq!(
            try_start(tpm, TpmSe::Policy, SHA256, &[0; 33]).err(),
            Some(size)
        );
        assert_eq!(
            try_start(tpm, TpmSe::Trial, TpmiAlgHash::Sha1, &[0; 21]).err(),
            Some(size)
        );

        // No tpmKey, so there can't be an encryptedSalt.
        let salt = [0x22; 32];
        let cmd = StartAuthSession {
            tpm_key: None,
            bind: EntityHandle::NULL,
            nonce_caller: nonce(&[0; 16]),
            encrypted_salt: Tpm2bEncryptedSecret::new(&salt).unwrap(),
            session_type: TpmSe::Policy,
            symmetric: None,
            auth_hash: SHA256,
        };
        assert_eq!(
            run(tpm, &cmd),
            Err(TpmRc::VALUE.with(Position::parameter(2)))
        );
    });
}

#[test]
fn start_auth_session_symmetric_must_be_cfb_or_xor() {
    with_tpm(|tpm| {
        let mut cmd = StartAuthSession {
            tpm_key: None,
            bind: EntityHandle::NULL,
            nonce_caller: nonce(&[0; 16]),
            encrypted_salt: Tpm2bEncryptedSecret::default(),
            session_type: TpmSe::Policy,
            symmetric: Some(TpmtSymDef::Obj(TpmtSymDefObject {
                alg: AlgSym::Aes128,
                mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
            })),
            auth_hash: SHA256,
        };
        assert_eq!(run(tpm, &cmd), Ok(()));
        cmd.symmetric = Some(TpmtSymDef::Xor(SHA256));
        assert_eq!(run(tpm, &cmd), Ok(()));
        cmd.symmetric = Some(TpmtSymDef::Obj(TpmtSymDefObject {
            alg: AlgSym::Aes128,
            mode: None,
        }));
        assert_eq!(
            run(tpm, &cmd),
            Err(TpmRc::MODE.with(Position::parameter(4)))
        );
    });
}

#[test]
fn start_auth_session_bound_to_hierarchy() {
    with_tpm(|tpm| {
        let cmd = StartAuthSession {
            tpm_key: None,
            bind: EntityHandle::OWNER,
            nonce_caller: nonce(&[0; 16]),
            encrypted_salt: Tpm2bEncryptedSecret::default(),
            session_type: TpmSe::Policy,
            symmetric: None,
            auth_hash: SHA256,
        };
        let mut rsp = [0u8; RESP_BUFFER_SIZE];
        let out = run_command(&cmd, tpm, &mut rsp).unwrap();
        assert_eq!(out.session_handle.handle_type(), Some(TpmHt::PolicySession));
    });
}

#[test]
#[ignore = "ATTN: needs upstream's object support (TPM2_LoadExternal, salt decryption)"]
fn start_auth_session_salted() {
    with_tpm(|tpm| {
        // A salted session needs a loaded decryption key; without one,
        // tpmKey can't be loaded.
        let key = load_ecc_signing_key(tpm);
        let cmd = StartAuthSession {
            tpm_key: Some(ObjectHandle {
                handle: key.handle,
                digest: None,
            }),
            bind: EntityHandle::NULL,
            nonce_caller: nonce(&[0; 16]),
            encrypted_salt: Tpm2bEncryptedSecret::new(&[0; 32]).unwrap(),
            session_type: TpmSe::Policy,
            symmetric: None,
            auth_hash: SHA256,
        };
        // A signing key can't decrypt the salt.
        assert_eq!(
            run(tpm, &cmd),
            Err(TpmRc::ATTRIBUTES.with(Position::handle(1)))
        );
    });
}

// Session lookup

#[test]
fn policy_commands_need_a_loaded_session() {
    with_tpm(|tpm| {
        let handle = Handle(0x0300_0000);
        let cmd = PolicyGetDigest {
            policy_session: handle,
        };
        let mut rsp = [0u8; RESP_BUFFER_SIZE];
        assert_eq!(
            run_command(&cmd, tpm, &mut rsp).map_err(rc).err(),
            Some(TpmRc::REFERENCE_H0)
        );
        // policySession is the second handle of TPM2_PolicySecret.
        let cmd = PolicySecret {
            auth_handle: EntityHandle::OWNER,
            policy_session: handle,
            nonce_tpm: Tpm2bNonce::default(),
            cp_hash_a: Tpm2bDigest::default(),
            policy_ref: Tpm2bNonce::default(),
            expiration: 0,
        };
        assert_eq!(run_with_password(tpm, &cmd), Err(TpmRc::REFERENCE_H1));
    });
}

#[test]
fn sessions_do_not_survive_tpm_init() {
    let mut platform = PolicyPlatform;
    let mut state = State::default();
    let handle = {
        let mut tpm = Engine::init(&mut platform, &mut state);
        run(
            &mut tpm,
            &Startup {
                startup_type: TpmSu::Clear,
            },
        )
        .unwrap();
        start(&mut tpm, TpmSe::Policy, SHA256).handle
    };
    let mut tpm = Engine::init(&mut platform, &mut state);
    run(
        &mut tpm,
        &Startup {
            startup_type: TpmSu::Clear,
        },
    )
    .unwrap();
    assert_eq!(
        run(
            &mut tpm,
            &PolicyRestart {
                session_handle: handle
            }
        ),
        Err(TpmRc::REFERENCE_H0)
    );
}

#[test]
#[ignore = "ATTN: policySession is ignored (there is one session) until upstream parses the handle area"]
fn policy_session_handle_must_be_a_policy_session() {
    with_tpm(|tpm| {
        start(tpm, TpmSe::Policy, SHA256);
        for handle in [Handle(0x0200_0000), Handle::RH_OWNER, Handle(0x0000_0001)] {
            assert_eq!(
                run(
                    tpm,
                    &PolicyAuthValue {
                        policy_session: handle
                    }
                ),
                Err(TpmRc::VALUE.with(Position::handle(1)))
            );
        }
    });
}

#[test]
fn policy_physical_presence_is_not_implemented() {
    // Neither on the Standard nor on the Extended list, so it is an
    // unimplemented command.
    with_tpm(|tpm| {
        assert_eq!(
            raw_rc(
                tpm,
                TpmiStCommandTag::NoSessions,
                TpmCc::PolicyPhysicalPresence,
                &0x0300_0000u32.to_be_bytes()
            ),
            TpmRc::COMMAND_CODE
        );
    });
}

// TPM2_PolicyRestart, TPM2_PolicyGetDigest

#[test]
fn policy_restart_forgets_every_assertion() {
    with_tpm(|tpm| {
        for kind in KINDS {
            let s = start(tpm, kind, SHA256);
            run(
                tpm,
                &PolicyCommandCode {
                    policy_session: s.handle,
                    code: TpmCc::StirRandom,
                },
            )
            .unwrap();
            run(
                tpm,
                &PolicyCpHash {
                    policy_session: s.handle,
                    cp_hash_a: d(&s.digest_of(1)),
                },
            )
            .unwrap();
            run(
                tpm,
                &PolicyNvWritten {
                    policy_session: s.handle,
                    written_set: true,
                },
            )
            .unwrap();
            run(
                tpm,
                &PolicyLocality {
                    policy_session: s.handle,
                    locality: TpmaLocality::ONE,
                },
            )
            .unwrap();
            run(
                tpm,
                &PolicyRestart {
                    session_handle: s.handle,
                },
            )
            .unwrap();
            assert_digest(tpm, &s, &s.expected());

            // None of the earlier assertions conflict any more.
            let mut expected = s.expected();
            run(
                tpm,
                &PolicyCommandCode {
                    policy_session: s.handle,
                    code: TpmCc::GetRandom,
                },
            )
            .unwrap();
            expected.policy_command_code(TpmCc::GetRandom).unwrap();
            run(
                tpm,
                &PolicyNameHash {
                    policy_session: s.handle,
                    name_hash: d(&s.digest_of(2)),
                },
            )
            .unwrap();
            expected.policy_name_hash(d(&s.digest_of(2))).unwrap();
            run(
                tpm,
                &PolicyNvWritten {
                    policy_session: s.handle,
                    written_set: false,
                },
            )
            .unwrap();
            expected.policy_nv_written(false).unwrap();
            run(
                tpm,
                &PolicyLocality {
                    policy_session: s.handle,
                    locality: TpmaLocality::TWO,
                },
            )
            .unwrap();
            expected.policy_locality(TpmaLocality::TWO).unwrap();
            assert_digest(tpm, &s, &expected);
        }
    });
}

#[test]
fn trial_session_stays_trial_after_restart() {
    with_tpm(|tpm| {
        let s = start(tpm, TpmSe::Trial, SHA256);
        run(
            tpm,
            &PolicyRestart {
                session_handle: s.handle,
            },
        )
        .unwrap();
        // A trial session's TPM2_PolicyOR doesn't need the current digest in
        // the list.
        let (a, b) = (s.digest_of(1), s.digest_of(2));
        let list = [d(&a), d(&b)];
        run(
            tpm,
            &PolicyOR {
                policy_session: s.handle,
                p_hash_list: TpmlDigest::new(&list).unwrap(),
            },
        )
        .unwrap();
        let mut expected = s.expected();
        expected.policy_or(&list).unwrap();
        assert_digest(tpm, &s, &expected);
    });
}

// TPM2_PolicyAuthValue, TPM2_PolicyPassword

#[test]
fn policy_auth_value_and_password() {
    with_tpm(|tpm| {
        for alg in ALGS {
            for kind in KINDS {
                let s = start(tpm, kind, alg);
                let mut expected = s.expected();
                run(
                    tpm,
                    &PolicyAuthValue {
                        policy_session: s.handle,
                    },
                )
                .unwrap();
                expected.policy_auth_value().unwrap();
                assert_digest(tpm, &s, &expected);
                run(
                    tpm,
                    &PolicyPassword {
                        policy_session: s.handle,
                    },
                )
                .unwrap();
                expected.policy_password().unwrap();
                assert_digest(tpm, &s, &expected);
            }
        }
        // Both extend with TPM_CC_PolicyAuthValue.
        let s = start(tpm, TpmSe::Policy, SHA256);
        run(
            tpm,
            &PolicyPassword {
                policy_session: s.handle,
            },
        )
        .unwrap();
        let mut expected = s.expected();
        expected.policy_auth_value().unwrap();
        assert_digest(tpm, &s, &expected);
    });
}

// TPM2_PolicyCommandCode

#[test]
fn policy_command_code() {
    with_tpm(|tpm| {
        for kind in KINDS {
            let s = start(tpm, kind, SHA256);
            let mut expected = s.expected();
            let assert = |tpm: &mut Tpm<'_>, code, result| {
                assert_eq!(
                    run(
                        tpm,
                        &PolicyCommandCode {
                            policy_session: s.handle,
                            code
                        }
                    ),
                    result
                );
            };
            assert(tpm, TpmCc::PolicyOR, Ok(()));
            expected.policy_command_code(TpmCc::PolicyOR).unwrap();
            // The same code again is fine (and extends the digest again).
            assert(tpm, TpmCc::PolicyOR, Ok(()));
            expected.policy_command_code(TpmCc::PolicyOR).unwrap();
            // A different one isn't, even for a trial session.
            assert(
                tpm,
                TpmCc::GetRandom,
                Err(TpmRc::VALUE.with(Position::parameter(1))),
            );
            assert_digest(tpm, &s, &expected);

            // Only implemented commands.
            let s = start(tpm, kind, SHA256);
            for code in [
                TpmCc::ReadClock,
                TpmCc::PolicyPhysicalPresence,
                TpmCc::new(0x0000_0100),
            ] {
                assert_eq!(
                    run(
                        tpm,
                        &PolicyCommandCode {
                            policy_session: s.handle,
                            code
                        }
                    ),
                    Err(TpmRc::POLICY_CC.with(Position::parameter(1)))
                );
            }
            assert_digest(tpm, &s, &s.expected());
        }
    });
}

// TPM2_PolicyOR

#[test]
fn policy_or() {
    with_tpm(|tpm| {
        for alg in ALGS {
            let s = start(tpm, TpmSe::Policy, alg);
            let current = s.digest_of(0);
            let other = s.digest_of(7);
            let or_list = |list| or_cmd(s.handle, list);

            // The current digest must be in the list.
            let other8 = s.digest_of(8);
            let missing = [d(&other), d(&other8)];
            assert_eq!(
                run(tpm, &or_list(&missing)),
                Err(TpmRc::VALUE.with(Position::parameter(1)))
            );
            // Even a shorter prefix of zeros isn't the current digest.
            let prefix = [d(&current[..current.len() - 1]), d(&other)];
            assert_eq!(
                run(tpm, &or_list(&prefix)),
                Err(TpmRc::VALUE.with(Position::parameter(1)))
            );
            assert_digest(tpm, &s, &s.expected());

            for list in [[d(&current), d(&other)], [d(&other), d(&current)]] {
                run(
                    tpm,
                    &PolicyRestart {
                        session_handle: s.handle,
                    },
                )
                .unwrap();
                run(tpm, &or_cmd(s.handle, &list)).unwrap();
                let mut expected = s.expected();
                expected.policy_or(&list).unwrap();
                assert_digest(tpm, &s, &expected);
            }

            // Chained: OR of a branch that is the current digest.
            let mut branch = s.expected();
            branch.policy_auth_value().unwrap();
            run(
                tpm,
                &PolicyRestart {
                    session_handle: s.handle,
                },
            )
            .unwrap();
            run(
                tpm,
                &PolicyAuthValue {
                    policy_session: s.handle,
                },
            )
            .unwrap();
            let list = [d(&other), branch.digest()];
            run(tpm, &or_list(&list)).unwrap();
            let mut expected = s.expected();
            expected.policy_or(&list).unwrap();
            assert_digest(tpm, &s, &expected);
        }

        // A trial session takes any list.
        let s = start(tpm, TpmSe::Trial, SHA256);
        let (one, two, three) = (s.digest_of(1), s.digest_of(2), s.digest_of(3));
        let list = [d(&one), d(&two), d(&three)];
        run(
            tpm,
            &PolicyOR {
                policy_session: s.handle,
                p_hash_list: TpmlDigest::new(&list).unwrap(),
            },
        )
        .unwrap();
        let mut expected = s.expected();
        expected.policy_or(&list).unwrap();
        assert_digest(tpm, &s, &expected);

        // At least two digests.
        let one = [d(&one)];
        assert_eq!(
            run(
                tpm,
                &PolicyOR {
                    policy_session: s.handle,
                    p_hash_list: TpmlDigest::new(&one).unwrap()
                }
            ),
            Err(TpmRc::SIZE.with(Position::parameter(1)))
        );
    });
}

// TPM2_PolicyLocality

#[test]
fn policy_locality() {
    with_tpm(|tpm| {
        for kind in KINDS {
            let s = start(tpm, kind, SHA256);
            let range = Err(TpmRc::RANGE.with(Position::parameter(1)));
            let locality = |tpm: &mut Tpm<'_>, l: u8| {
                run(
                    tpm,
                    &PolicyLocality {
                        policy_session: s.handle,
                        locality: TpmaLocality(l),
                    },
                )
            };

            assert_eq!(locality(tpm, 0), range);

            // Masks of localities 0-4 narrow down; the digest gets each
            // assertion as given.
            let mut expected = s.expected();
            assert_eq!(locality(tpm, 0b0_0110), Ok(()));
            expected.policy_locality(TpmaLocality(0b0_0110)).unwrap();
            assert_eq!(locality(tpm, 0b0_1100), Ok(()));
            expected.policy_locality(TpmaLocality(0b0_1100)).unwrap();
            // Only locality 2 is left, so excluding it fails.
            assert_eq!(locality(tpm, 0b0_1000), range);
            // Neither mixes with an extended locality.
            assert_eq!(locality(tpm, 32), range);
            assert_eq!(locality(tpm, 0b0_0100), Ok(()));
            expected.policy_locality(TpmaLocality(0b0_0100)).unwrap();
            assert_digest(tpm, &s, &expected);

            // An extended locality is a single value.
            run(
                tpm,
                &PolicyRestart {
                    session_handle: s.handle,
                },
            )
            .unwrap();
            let mut expected = s.expected();
            assert_eq!(locality(tpm, 200), Ok(()));
            expected.policy_locality(TpmaLocality(200)).unwrap();
            assert_eq!(locality(tpm, 200), Ok(()));
            expected.policy_locality(TpmaLocality(200)).unwrap();
            assert_eq!(locality(tpm, 201), range);
            assert_eq!(locality(tpm, 0b0_0001), range);
            assert_digest(tpm, &s, &expected);
        }
    });
}

// TPM2_PolicyCpHash, TPM2_PolicyNameHash, TPM2_PolicyTemplate,
// TPM2_PolicyParameters

/// One of the commands that set a policy session's deferred hash.
#[derive(Clone, Copy, Debug, PartialEq)]
enum BoundHash {
    CpHash,
    NameHash,
    Template,
    Parameters,
}

const BOUND_HASHES: [BoundHash; 4] = [
    BoundHash::CpHash,
    BoundHash::NameHash,
    BoundHash::Template,
    BoundHash::Parameters,
];

impl BoundHash {
    fn run(self, tpm: &mut Tpm<'_>, s: &Session, digest: &[u8]) -> Result<(), TpmRc> {
        let policy_session = s.handle;
        match self {
            Self::CpHash => run(
                tpm,
                &PolicyCpHash {
                    policy_session,
                    cp_hash_a: d(digest),
                },
            ),
            Self::NameHash => run(
                tpm,
                &PolicyNameHash {
                    policy_session,
                    name_hash: d(digest),
                },
            ),
            Self::Template => run(
                tpm,
                &PolicyTemplate {
                    policy_session,
                    template_hash: d(digest),
                },
            ),
            Self::Parameters => run(
                tpm,
                &PolicyParameters {
                    policy_session,
                    p_hash: d(digest),
                },
            ),
        }
    }

    fn expect(self, expected: &mut Digest, digest: &[u8]) {
        match self {
            Self::CpHash => expected.policy_cp_hash(d(digest)),
            Self::NameHash => expected.policy_name_hash(d(digest)),
            Self::Template => expected.policy_template(d(digest)),
            Self::Parameters => expected.policy_parameters(d(digest)),
        }
        .unwrap();
    }

    /// Whether repeating it with the same value is allowed.
    fn repeatable(self) -> bool {
        matches!(self, Self::CpHash | Self::Template)
    }
}

#[test]
fn bound_hash_digests() {
    with_tpm(|tpm| {
        for alg in ALGS {
            for kind in KINDS {
                for bound in BOUND_HASHES {
                    let s = start(tpm, kind, alg);
                    let digest = s.digest_of(0x42);
                    let mut expected = s.expected();
                    bound.run(tpm, &s, &digest).unwrap();
                    bound.expect(&mut expected, &digest);
                    assert_digest(tpm, &s, &expected);
                }
            }
        }
    });
}

#[test]
fn bound_hash_must_be_session_digest_size() {
    with_tpm(|tpm| {
        for kind in KINDS {
            for bound in BOUND_HASHES {
                let s = start(tpm, kind, SHA256);
                for len in [0, 20, 31, 33, 48] {
                    assert_eq!(
                        bound.run(tpm, &s, &vec![1; len]),
                        Err(TpmRc::SIZE.with(Position::parameter(1))),
                        "{bound:?} {len}"
                    );
                }
                assert_digest(tpm, &s, &s.expected());
            }
        }
    });
}

#[test]
fn bound_hash_is_set_once() {
    with_tpm(|tpm| {
        for kind in KINDS {
            for first in BOUND_HASHES {
                for second in BOUND_HASHES {
                    let s = start(tpm, kind, SHA256);
                    let digest = s.digest_of(1);
                    first.run(tpm, &s, &digest).unwrap();
                    let mut expected = s.expected();
                    first.expect(&mut expected, &digest);

                    // Repeating the same kind with the same value.
                    let same = second.run(tpm, &s, &digest);
                    if first == second && first.repeatable() {
                        assert_eq!(same, Ok(()), "{first:?} {second:?}");
                        second.expect(&mut expected, &digest);
                    } else {
                        assert_eq!(same, Err(TpmRc::CPHASH), "{first:?} {second:?}");
                    }
                    // A different value always conflicts.
                    assert_eq!(
                        second.run(tpm, &s, &s.digest_of(2)),
                        Err(TpmRc::CPHASH),
                        "{first:?} {second:?}"
                    );
                    assert_digest(tpm, &s, &expected);
                }
            }
        }
    });
}

#[test]
fn policy_template_checks_conflicts_before_size() {
    with_tpm(|tpm| {
        let s = start(tpm, TpmSe::Policy, SHA256);
        BoundHash::CpHash.run(tpm, &s, &s.digest_of(1)).unwrap();
        assert_eq!(
            BoundHash::Template.run(tpm, &s, &[1; 3]),
            Err(TpmRc::CPHASH)
        );
        // The others check the size first.
        for bound in [
            BoundHash::NameHash,
            BoundHash::Parameters,
            BoundHash::CpHash,
        ] {
            assert_eq!(
                bound.run(tpm, &s, &[1; 3]),
                Err(TpmRc::SIZE.with(Position::parameter(1)))
            );
        }
    });
}

// TPM2_PolicyDuplicationSelect

#[test]
fn policy_duplication_select() {
    with_tpm(|tpm| {
        for kind in KINDS {
            for include_object in [false, true] {
                let s = start(tpm, kind, SHA256);
                let object = digest_name(SHA256, 1);
                let parent = digest_name(TpmiAlgHash::Sha384, 2);
                let cmd = PolicyDuplicationSelect {
                    policy_session: s.handle,
                    object_name: object.as_name(),
                    new_parent_name: parent.as_name(),
                    include_object,
                };
                run(tpm, &cmd).unwrap();
                let mut expected = s.expected();
                expected
                    .policy_duplication_select(object.as_name(), parent.as_name(), include_object)
                    .unwrap();
                assert_digest(tpm, &s, &expected);

                // It sets the command code to TPM2_Duplicate...
                let code = |code| PolicyCommandCode {
                    policy_session: s.handle,
                    code,
                };
                assert_eq!(
                    run(tpm, &code(TpmCc::Unseal)),
                    Err(TpmRc::VALUE.with(Position::parameter(1)))
                );
                // ...and the nameHash.
                assert_eq!(
                    BoundHash::NameHash.run(tpm, &s, &s.digest_of(3)),
                    Err(TpmRc::CPHASH)
                );
                assert_eq!(run(tpm, &cmd), Err(TpmRc::CPHASH));
                assert_digest(tpm, &s, &expected);
            }
        }
    });
}

#[test]
fn policy_duplication_select_conflicts() {
    with_tpm(|tpm| {
        let object = digest_name(SHA256, 1);
        let parent = digest_name(SHA256, 2);
        let s = start(tpm, TpmSe::Policy, SHA256);
        let cmd = PolicyDuplicationSelect {
            policy_session: s.handle,
            object_name: object.as_name(),
            new_parent_name: parent.as_name(),
            include_object: false,
        };

        // With a command code already.
        run(
            tpm,
            &PolicyCommandCode {
                policy_session: s.handle,
                code: TpmCc::GetRandom,
            },
        )
        .unwrap();
        assert_eq!(run(tpm, &cmd), Err(TpmRc::COMMAND_CODE));

        // The deferred hash is checked first.
        run(
            tpm,
            &PolicyRestart {
                session_handle: s.handle,
            },
        )
        .unwrap();
        run(
            tpm,
            &PolicyCommandCode {
                policy_session: s.handle,
                code: TpmCc::GetRandom,
            },
        )
        .unwrap();
        BoundHash::CpHash.run(tpm, &s, &s.digest_of(1)).unwrap();
        assert_eq!(run(tpm, &cmd), Err(TpmRc::CPHASH));
    });
}

#[test]
#[ignore = "ATTN: needs upstream's TPM2_Duplicate (TPM2_PolicyCommandCode rejects unimplemented codes)"]
fn policy_duplication_select_after_command_code_duplicate() {
    with_tpm(|tpm| {
        let object = digest_name(SHA256, 1);
        let parent = digest_name(SHA256, 2);
        let s = start(tpm, TpmSe::Policy, SHA256);
        let cmd = PolicyDuplicationSelect {
            policy_session: s.handle,
            object_name: object.as_name(),
            new_parent_name: parent.as_name(),
            include_object: false,
        };
        // Even TPM2_Duplicate's own command code conflicts.
        run(
            tpm,
            &PolicyCommandCode {
                policy_session: s.handle,
                code: TpmCc::Duplicate,
            },
        )
        .unwrap();
        assert_eq!(run(tpm, &cmd), Err(TpmRc::COMMAND_CODE));
    });
}

// TPM2_PolicyNvWritten

#[test]
fn policy_nv_written() {
    with_tpm(|tpm| {
        for kind in KINDS {
            for written_set in [false, true] {
                let s = start(tpm, kind, SHA256);
                let cmd = |written_set| PolicyNvWritten {
                    policy_session: s.handle,
                    written_set,
                };
                let mut expected = s.expected();
                run(tpm, &cmd(written_set)).unwrap();
                expected.policy_nv_written(written_set).unwrap();
                run(tpm, &cmd(written_set)).unwrap();
                expected.policy_nv_written(written_set).unwrap();
                assert_eq!(
                    run(tpm, &cmd(!written_set)),
                    Err(TpmRc::VALUE.with(Position::parameter(1)))
                );
                assert_digest(tpm, &s, &expected);
            }
        }
    });
}

// TPM2_PolicyPCR

/// PCRs 0-7 of the SHA-256 bank, and PCRs 0 and 15 of the SHA-1 bank.
fn pcr_selection() -> TpmlPcrSelection {
    TpmlPcrSelection::new(&[
        TpmsPcrSelection {
            hash: SHA256,
            selection: TpmsPcrSelect::new(&[0xFF, 0x00, 0x00]).unwrap(),
        },
        TpmsPcrSelection {
            hash: TpmiAlgHash::Sha1,
            selection: TpmsPcrSelect::new(&[0x01, 0x80, 0x00]).unwrap(),
        },
    ])
    .unwrap()
}

/// The digest of the PCRs in [`pcr_selection`] after
/// `TPM2_Startup(TPM_SU_CLEAR)`, when PCRs 0-15 are all zeros.
fn startup_pcr_digest(alg: TpmiAlgHash) -> Vec<u8> {
    let zeros = [0u8; 8 * 32 + 2 * 20];
    let mut out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    hash::<RustCrypto>(alg, &[&zeros], &mut out)
        .unwrap()
        .digest()
        .to_vec()
}

#[test]
fn policy_pcr() {
    with_tpm(|tpm| {
        let pcrs = pcr_selection();
        for alg in ALGS {
            let current = startup_pcr_digest(alg);
            for kind in KINDS {
                let s = start(tpm, kind, alg);
                let cmd = |digest| pcr_cmd(s.handle, digest, pcrs);
                let mut expected = s.expected();
                // An empty pcrDigest means the current PCR values.
                run(tpm, &cmd(&[])).unwrap();
                expected.policy_pcr(d(&current), &pcrs).unwrap();
                assert_digest(tpm, &s, &expected);
                // As does the current digest given explicitly.
                run(tpm, &cmd(&current)).unwrap();
                expected.policy_pcr(d(&current), &pcrs).unwrap();
                assert_digest(tpm, &s, &expected);

                // Any other digest is taken as given by a trial session, and
                // rejected otherwise.
                let other = s.digest_of(0x33);
                if s.is_trial() {
                    run(tpm, &cmd(&other)).unwrap();
                    expected.policy_pcr(d(&other), &pcrs).unwrap();
                } else {
                    assert_eq!(
                        run(tpm, &cmd(&other)),
                        Err(TpmRc::VALUE.with(Position::parameter(1)))
                    );
                }
                assert_digest(tpm, &s, &expected);
            }
        }
    });
}

#[test]
#[ignore = "ATTN: needs upstream's PCR support (TPM2_PCR_Extend)"]
fn policy_pcr_fails_after_pcrs_change() {
    with_tpm(|tpm| {
        let pcrs = pcr_selection();
        let current = startup_pcr_digest(SHA256);
        let s = start(tpm, TpmSe::Policy, SHA256);
        let cmd = PolicyPCR {
            policy_session: s.handle,
            pcr_digest: d(&current),
            pcrs,
        };
        run(tpm, &cmd).unwrap();
        let extend = tpm2::commands::PCRExtend {
            pcr_handle: Handle(0),
            digests: tpm2::TpmlDigestValues::new(&[TpmtHa::Sha256(&[0x11; 32])]).unwrap(),
        };
        run_with_password(tpm, &extend).unwrap();
        // The PCRs changed since the last TPM2_PolicyPCR.
        let empty = PolicyPCR {
            policy_session: s.handle,
            pcr_digest: Tpm2bDigest::default(),
            pcrs,
        };
        assert_eq!(run(tpm, &empty), Err(TpmRc::PCR_CHANGED));
        // And the old digest is no longer current.
        run(
            tpm,
            &PolicyRestart {
                session_handle: s.handle,
            },
        )
        .unwrap();
        assert_eq!(
            run(tpm, &cmd),
            Err(TpmRc::VALUE.with(Position::parameter(1)))
        );
    });
}

// TPM2_PolicySecret

/// The response of `TPM2_PolicySecret` / `TPM2_PolicySigned`.
#[derive(Debug, PartialEq)]
struct AuthResponse {
    timeout: Vec<u8>,
    signed: bool,
    hierarchy: Handle,
    ticket: Vec<u8>,
}

impl AuthResponse {
    fn new(timeout: &[u8], ticket: TpmtTkAuth<'_>) -> Self {
        let (signed, hierarchy, digest) = match ticket {
            TpmtTkAuth::Signed(h, digest) => (true, h, digest),
            TpmtTkAuth::Secret(h, digest) => (false, h, digest),
        };
        Self {
            timeout: timeout.to_vec(),
            signed,
            hierarchy,
            ticket: digest.as_slice().to_vec(),
        }
    }

    /// No timeout and a NULL ticket.
    fn null(signed: bool) -> Self {
        Self {
            timeout: vec![],
            signed,
            hierarchy: Handle::RH_NULL,
            ticket: vec![],
        }
    }
}

struct SecretArgs<'a> {
    auth_handle: EntityHandle<'a>,
    nonce_tpm: &'a [u8],
    cp_hash_a: &'a [u8],
    policy_ref: &'a [u8],
    expiration: i32,
}

impl Default for SecretArgs<'_> {
    fn default() -> Self {
        Self {
            auth_handle: EntityHandle::OWNER,
            nonce_tpm: &[],
            cp_hash_a: &[],
            policy_ref: &[],
            expiration: 0,
        }
    }
}

fn policy_secret(
    tpm: &mut Tpm<'_>,
    s: &Session,
    args: &SecretArgs<'_>,
) -> Result<AuthResponse, TpmRc> {
    let cmd = PolicySecret {
        auth_handle: args.auth_handle,
        policy_session: s.handle,
        nonce_tpm: nonce(args.nonce_tpm),
        cp_hash_a: d(args.cp_hash_a),
        policy_ref: nonce(args.policy_ref),
        expiration: args.expiration,
    };
    let mut rsp = [0u8; RESP_BUFFER_SIZE];
    let out = run_command_with_sessions(&cmd, &mut password(), tpm, &mut rsp).map_err(rc)?;
    Ok(AuthResponse::new(out.timeout.as_slice(), out.policy_ticket))
}

/// The `authHandle`s that the PolicySecret tests can use yet.
const OWNER_ONLY: [EntityHandle<'static>; 1] = [EntityHandle::OWNER];

/// The `authHandle`s that the PolicySecret tests can't use yet.
const OTHER_HIERARCHIES: [EntityHandle<'static>; 2] =
    [EntityHandle::ENDORSEMENT, EntityHandle::PLATFORM];

#[test]
fn policy_secret_digest() {
    policy_secret_digest_for(&OWNER_ONLY);
}

#[test]
#[ignore = "ATTN: authHandle is hard-coded to TPM_RH_OWNER until upstream parses the handle area"]
fn policy_secret_digest_other_hierarchies() {
    policy_secret_digest_for(&OTHER_HIERARCHIES);
}

fn policy_secret_digest_for(auth_handles: &[EntityHandle<'static>]) {
    with_tpm(|tpm| {
        for alg in ALGS {
            for kind in KINDS {
                for &auth_handle in auth_handles {
                    for policy_ref in [&[][..], b"policy reference"] {
                        let s = start(tpm, kind, alg);
                        let args = SecretArgs {
                            auth_handle,
                            policy_ref,
                            nonce_tpm: &s.nonce_tpm,
                            ..Default::default()
                        };
                        assert_eq!(policy_secret(tpm, &s, &args), Ok(AuthResponse::null(false)));
                        let mut expected = s.expected();
                        expected
                            .policy_secret(auth_handle.name(), nonce(policy_ref))
                            .unwrap();
                        assert_digest(tpm, &s, &expected);
                    }
                }
            }
        }
    });
}

#[test]
fn policy_secret_parameter_checks() {
    with_tpm(|tpm| {
        let s = start(tpm, TpmSe::Policy, SHA256);
        // nonceTPM is optional, but must be the session's if given.
        let mut wrong_nonce = s.nonce_tpm.clone();
        wrong_nonce[0] ^= 1;
        for bad in [&wrong_nonce[..], &s.nonce_tpm[1..], &[0; 32]] {
            let args = SecretArgs {
                nonce_tpm: bad,
                ..Default::default()
            };
            assert_eq!(
                policy_secret(tpm, &s, &args),
                Err(TpmRc::NONCE.with(Position::parameter(1)))
            );
        }
        // cpHashA is optional, but must be a digest of the session's size.
        for len in [1, 20, 48] {
            let cp = vec![1; len];
            let args = SecretArgs {
                cp_hash_a: &cp,
                ..Default::default()
            };
            assert_eq!(
                policy_secret(tpm, &s, &args),
                Err(TpmRc::SIZE.with(Position::parameter(2)))
            );
        }
        assert_digest(tpm, &s, &s.expected());

        // A trial session checks neither.
        let t = start(tpm, TpmSe::Trial, SHA256);
        let args = SecretArgs {
            nonce_tpm: &wrong_nonce,
            cp_hash_a: &[1; 3],
            ..Default::default()
        };
        assert_eq!(policy_secret(tpm, &t, &args), Ok(AuthResponse::null(false)));
        let mut expected = t.expected();
        expected
            .policy_secret(Name::Handle(Handle::RH_OWNER), Tpm2bNonce::default())
            .unwrap();
        assert_digest(tpm, &t, &expected);
    });
}

#[test]
fn policy_secret_cp_hash() {
    with_tpm(|tpm| {
        let s = start(tpm, TpmSe::Policy, SHA256);
        let cp = s.digest_of(1);
        let args = SecretArgs {
            cp_hash_a: &cp,
            ..Default::default()
        };
        policy_secret(tpm, &s, &args).unwrap();
        // The same cpHashA again is fine, a different one isn't.
        policy_secret(tpm, &s, &args).unwrap();
        let other = s.digest_of(2);
        let conflict = SecretArgs {
            cp_hash_a: &other,
            ..Default::default()
        };
        assert_eq!(policy_secret(tpm, &s, &conflict), Err(TpmRc::CPHASH));
        // It is the session's cpHash.
        assert_eq!(BoundHash::CpHash.run(tpm, &s, &other), Err(TpmRc::CPHASH));
        BoundHash::CpHash.run(tpm, &s, &cp).unwrap();
        assert_eq!(BoundHash::NameHash.run(tpm, &s, &cp), Err(TpmRc::CPHASH));

        let mut expected = s.expected();
        expected
            .policy_secret(Name::Handle(Handle::RH_OWNER), Tpm2bNonce::default())
            .unwrap();
        expected
            .policy_secret(Name::Handle(Handle::RH_OWNER), Tpm2bNonce::default())
            .unwrap();
        expected.policy_cp_hash(d(&cp)).unwrap();
        assert_digest(tpm, &s, &expected);

        // ...and must match an earlier deferred hash.
        let s = start(tpm, TpmSe::Policy, SHA256);
        BoundHash::Parameters.run(tpm, &s, &cp).unwrap();
        assert_eq!(policy_secret(tpm, &s, &conflict), Err(TpmRc::CPHASH));
    });
}

#[test]
fn policy_secret_tickets() {
    policy_secret_tickets_for(&OWNER_ONLY);
}

#[test]
#[ignore = "ATTN: authHandle is hard-coded to TPM_RH_OWNER until upstream parses the handle area"]
fn policy_secret_tickets_other_hierarchies() {
    policy_secret_tickets_for(&OTHER_HIERARCHIES);
}

fn policy_secret_tickets_for(auth_handles: &[EntityHandle<'static>]) {
    with_tpm(|tpm| {
        for &auth_handle in auth_handles {
            for bind_to_session in [false, true] {
                let s = start(tpm, TpmSe::Policy, SHA256);
                let nonce_tpm = if bind_to_session {
                    &s.nonce_tpm[..]
                } else {
                    &[]
                };
                // A non-negative expiration produces no ticket.
                let args = SecretArgs {
                    auth_handle,
                    nonce_tpm,
                    expiration: 100,
                    ..Default::default()
                };
                assert_eq!(policy_secret(tpm, &s, &args), Ok(AuthResponse::null(false)));

                // A negative one does, for the entity's hierarchy.
                let args = SecretArgs {
                    expiration: -100,
                    ..args
                };
                let rsp = policy_secret(tpm, &s, &args).unwrap();
                assert!(!rsp.signed);
                assert_eq!(rsp.hierarchy, auth_handle.handle());
                assert!(!rsp.ticket.is_empty());
                // The timeout is when it expires, in milliseconds of TPM time,
                // with the top bit set if it also expires on TPM Reset (when
                // it isn't bound to the session by nonceTPM).
                let timeout = u64::from_be_bytes(rsp.timeout.try_into().unwrap());
                assert_eq!(timeout >> 63 == 1, !bind_to_session);
                assert!(timeout & !(1 << 63) >= 100_000);

                // A trial session never produces one.
                let t = start(tpm, TpmSe::Trial, SHA256);
                assert_eq!(policy_secret(tpm, &t, &args), Ok(AuthResponse::null(false)));
            }
        }
    });
}

#[test]
#[ignore = "ATTN: needs a clock (TPM time that advances)"]
fn policy_secret_expiration() {
    with_tpm(|tpm| {
        let s = start(tpm, TpmSe::Policy, SHA256);
        // Expires one second after the session started.
        let args = SecretArgs {
            nonce_tpm: &s.nonce_tpm,
            expiration: 1,
            ..Default::default()
        };
        policy_secret(tpm, &s, &args).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert_eq!(
            policy_secret(tpm, &s, &args),
            Err(TpmRc::EXPIRED.with(Position::parameter(4)))
        );
    });
}

// TPM2_PolicySigned

/// A public-only ECDSA P-256 key loaded with `TPM2_LoadExternal`.
struct SigningKey {
    handle: Handle,
    name: NameBuf,
    key: EccPrivateKey<RustCrypto>,
}

fn load_ecc_signing_key(tpm: &mut Tpm<'_>) -> SigningKey {
    let mut rng = <RustCrypto as Random>::Rng::default();
    let scheme = TpmtEccScheme::Ecdsa(SHA256);
    let key = EccPrivateKey::<RustCrypto>::generate(&mut rng, TpmEccCurve::NistP256, Some(scheme))
        .unwrap();
    let (mut x, mut y) = ([0u8; 32], [0u8; 32]);
    let point = key.point(&mut x, &mut y).unwrap();
    let public = TpmtPublic {
        name_alg: Some(SHA256),
        object_attributes: TpmaObject::SIGN_ENCRYPT | TpmaObject::USER_WITH_AUTH,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Ecc(
            TpmsEccParms {
                symmetric: None,
                scheme: Some(scheme),
                curve_id: TpmEccCurve::NistP256,
                kdf: None,
            },
            point,
        ),
    };
    let cmd = LoadExternal {
        in_private: None,
        in_public: Tpm2b(public),
        hierarchy: Handle::RH_OWNER,
    };
    let mut rsp = [0u8; RESP_BUFFER_SIZE];
    let out = run_command(&cmd, tpm, &mut rsp).unwrap();
    SigningKey {
        handle: out.object_handle,
        name: out.name.to_buf(),
        key,
    }
}

struct SignedArgs<'a> {
    nonce_tpm: &'a [u8],
    cp_hash_a: &'a [u8],
    policy_ref: &'a [u8],
    expiration: i32,
}

fn policy_signed(
    tpm: &mut Tpm<'_>,
    s: &Session,
    key: &SigningKey,
    args: &SignedArgs<'_>,
    auth: TpmtSignature<'_>,
) -> Result<AuthResponse, TpmRc> {
    let cmd = PolicySigned {
        auth_object: ObjectHandle::from_name(key.handle, key.name.as_name()).unwrap(),
        policy_session: s.handle,
        nonce_tpm: nonce(args.nonce_tpm),
        cp_hash_a: d(args.cp_hash_a),
        policy_ref: nonce(args.policy_ref),
        expiration: args.expiration,
        auth,
    };
    let mut rsp = [0u8; RESP_BUFFER_SIZE];
    let out = run_command(&cmd, tpm, &mut rsp).map_err(rc)?;
    Ok(AuthResponse::new(out.timeout.as_slice(), out.policy_ticket))
}

/// Signs `aHash := H(nonceTPM || expiration || cpHashA || policyRef)`.
fn sign_policy<'o>(
    key: &SigningKey,
    args: &SignedArgs<'_>,
    out: &'o mut SignatureBuffer,
) -> TpmtSignature<'o> {
    let mut a_hash = [0u8; 32];
    hash::<RustCrypto>(
        SHA256,
        &[
            args.nonce_tpm,
            &args.expiration.to_be_bytes(),
            args.cp_hash_a,
            args.policy_ref,
        ],
        &mut a_hash,
    )
    .unwrap();
    let mut rng = <RustCrypto as Random>::Rng::default();
    key.key
        .sign(&mut rng, TpmtSigScheme::Ecdsa(SHA256), &a_hash, out)
        .unwrap()
}

#[test]
#[ignore = "ATTN: authObject is hard-coded until upstream parses the handle area (and loads objects)"]
fn policy_signed_needs_a_loaded_auth_object() {
    with_tpm(|tpm| {
        let s = start(tpm, TpmSe::Trial, SHA256);
        let cmd = PolicySigned {
            auth_object: ObjectHandle {
                handle: Handle(0x8000_0000),
                digest: None,
            },
            policy_session: s.handle,
            nonce_tpm: Tpm2bNonce::default(),
            cp_hash_a: Tpm2bDigest::default(),
            policy_ref: Tpm2bNonce::default(),
            expiration: 0,
            auth: TpmtSignature::Hmac(TpmtHa::Sha256(&[0; 32])),
        };
        assert_eq!(run(tpm, &cmd), Err(TpmRc::REFERENCE_H0));
    });
}

#[test]
#[ignore = "ATTN: needs upstream's object support (TPM2_LoadExternal)"]
fn policy_signed_digest() {
    with_tpm(|tpm| {
        let key = load_ecc_signing_key(tpm);
        for kind in KINDS {
            let s = start(tpm, kind, SHA256);
            let cp = s.digest_of(5);
            let args = SignedArgs {
                nonce_tpm: &s.nonce_tpm,
                cp_hash_a: &cp,
                policy_ref: b"ref",
                expiration: 0,
            };
            let mut sig = [0u8; _];
            let auth = sign_policy(&key, &args, &mut sig);
            assert_eq!(
                policy_signed(tpm, &s, &key, &args, auth),
                Ok(AuthResponse::null(true))
            );
            let mut expected = s.expected();
            expected
                .policy_signed(key.name.as_name(), nonce(b"ref"))
                .unwrap();
            assert_digest(tpm, &s, &expected);
            // cpHashA is now the session's cpHash.
            assert_eq!(
                BoundHash::CpHash.run(tpm, &s, &s.digest_of(6)),
                Err(TpmRc::CPHASH)
            );
        }
    });
}

#[test]
#[ignore = "ATTN: needs upstream's object support (TPM2_LoadExternal)"]
fn policy_signed_checks() {
    with_tpm(|tpm| {
        let key = load_ecc_signing_key(tpm);
        let s = start(tpm, TpmSe::Policy, SHA256);
        let args = SignedArgs {
            nonce_tpm: &s.nonce_tpm,
            cp_hash_a: &[],
            policy_ref: &[],
            expiration: 0,
        };
        let mut sig = [0u8; _];
        let auth = sign_policy(&key, &args, &mut sig);

        // A signature over something else.
        let other = SignedArgs {
            policy_ref: b"other",
            ..args
        };
        assert_eq!(
            policy_signed(tpm, &s, &key, &other, auth),
            Err(TpmRc::SIGNATURE.with(Position::parameter(5)))
        );
        // nonceTPM and cpHashA are checked before the signature.
        let wrong_nonce = [0u8; 16];
        let bad = SignedArgs {
            nonce_tpm: &wrong_nonce,
            ..args
        };
        assert_eq!(
            policy_signed(tpm, &s, &key, &bad, auth),
            Err(TpmRc::NONCE.with(Position::parameter(1)))
        );
        let bad = SignedArgs {
            cp_hash_a: &[1; 3],
            ..args
        };
        assert_eq!(
            policy_signed(tpm, &s, &key, &bad, auth),
            Err(TpmRc::SIZE.with(Position::parameter(2)))
        );
        assert_digest(tpm, &s, &s.expected());

        // A trial session doesn't check the signature.
        let t = start(tpm, TpmSe::Trial, SHA256);
        assert_eq!(
            policy_signed(tpm, &t, &key, &other, auth),
            Ok(AuthResponse::null(true))
        );

        // A negative expiration produces a ticket.
        let args = SignedArgs {
            expiration: -10,
            ..args
        };
        let mut sig = [0u8; _];
        let auth = sign_policy(&key, &args, &mut sig);
        let rsp = policy_signed(tpm, &s, &key, &args, auth).unwrap();
        assert!(rsp.signed);
        assert_eq!(rsp.hierarchy, Handle::RH_OWNER);
        assert!(!rsp.ticket.is_empty());
        assert_eq!(rsp.timeout.len(), 8);
    });
}

// TPM2_PolicyAuthorize

#[test]
fn policy_authorize_key_sign_must_be_a_digest_name() {
    with_tpm(|tpm| {
        for kind in KINDS {
            let s = start(tpm, kind, SHA256);
            let ticket = TpmtTkVerified::Verified(Handle::RH_OWNER, d(&[0x11; 32]));
            let cmd = |key_sign| PolicyAuthorize {
                policy_session: s.handle,
                approved_policy: d(&[0; 32]),
                policy_ref: Tpm2bNonce::default(),
                key_sign,
                check_ticket: ticket,
            };
            assert_eq!(
                run(tpm, &cmd(Name::Empty)),
                Err(TpmRc::SIZE.with(Position::parameter(3)))
            );
            assert_eq!(
                run(tpm, &cmd(Name::Handle(Handle::RH_OWNER))),
                Err(TpmRc::HASH.with(Position::parameter(3)))
            );
            assert_digest(tpm, &s, &s.expected());
        }
    });
}

#[test]
fn policy_authorize_trial() {
    with_tpm(|tpm| {
        for alg in ALGS {
            let s = start(tpm, TpmSe::Trial, alg);
            run(
                tpm,
                &PolicyAuthValue {
                    policy_session: s.handle,
                },
            )
            .unwrap();
            let key_sign = digest_name(TpmiAlgHash::Sha384, 9);
            // A trial session checks neither approvedPolicy nor checkTicket.
            let cmd = PolicyAuthorize {
                policy_session: s.handle,
                approved_policy: d(&[0x77; 3]),
                policy_ref: nonce(b"ref"),
                key_sign: key_sign.as_name(),
                check_ticket: TpmtTkVerified::Verified(Handle::RH_NULL, Tpm2bDigest::default()),
            };
            run(tpm, &cmd).unwrap();
            // It replaces the digest.
            let mut expected = s.expected();
            expected
                .policy_authorize(key_sign.as_name(), nonce(b"ref"))
                .unwrap();
            assert_digest(tpm, &s, &expected);
        }
    });
}

#[test]
fn policy_authorize_checks() {
    with_tpm(|tpm| {
        let s = start(tpm, TpmSe::Policy, SHA256);
        run(
            tpm,
            &PolicyAuthValue {
                policy_session: s.handle,
            },
        )
        .unwrap();
        let mut current = s.expected();
        current.policy_auth_value().unwrap();
        let key_sign = digest_name(SHA256, 9);
        let cmd = |approved_policy, check_ticket| PolicyAuthorize {
            policy_session: s.handle,
            approved_policy,
            policy_ref: Tpm2bNonce::default(),
            key_sign: key_sign.as_name(),
            check_ticket,
        };
        let forged = TpmtTkVerified::Verified(Handle::RH_OWNER, d(&[0x11; 32]));

        // approvedPolicy must be the current digest.
        assert_eq!(
            run(tpm, &cmd(d(&[0; 32]), forged)),
            Err(TpmRc::VALUE.with(Position::parameter(1)))
        );
        // checkTicket must be the TPM's ticket for it.
        for ticket in [
            forged,
            TpmtTkVerified::Verified(Handle::RH_NULL, Tpm2bDigest::default()),
            TpmtTkVerified::Verified(Handle::RH_ENDORSEMENT, Tpm2bDigest::default()),
        ] {
            assert_eq!(
                run(tpm, &cmd(current.digest(), ticket)),
                Err(TpmRc::VALUE.with(Position::parameter(4)))
            );
        }
        assert_digest(tpm, &s, &current);
    });
}

#[test]
#[ignore = "ATTN: needs upstream's object support (TPM2_LoadExternal, TPM2_VerifySignature)"]
#[allow(deprecated)] // `TPM2_PolicyAuthorize` checks a `TPM_ST_VERIFIED` ticket.
fn policy_authorize_with_verified_ticket() {
    with_tpm(|tpm| {
        let key = load_ecc_signing_key(tpm);
        let s = start(tpm, TpmSe::Policy, SHA256);
        run(
            tpm,
            &PolicyAuthValue {
                policy_session: s.handle,
            },
        )
        .unwrap();
        let mut approved = s.expected();
        approved.policy_auth_value().unwrap();
        let policy_ref = b"approved";

        // aHash := H(approvedPolicy || policyRef), signed by keySign and
        // verified by the TPM.
        let mut a_hash = [0u8; 32];
        hash::<RustCrypto>(
            SHA256,
            &[approved.digest().as_slice(), policy_ref],
            &mut a_hash,
        )
        .unwrap();
        let mut rng = <RustCrypto as Random>::Rng::default();
        let mut sig = [0u8; _];
        let signature = key
            .key
            .sign(&mut rng, TpmtSigScheme::Ecdsa(SHA256), &a_hash, &mut sig)
            .unwrap();
        let verify = tpm2::commands::VerifySignature {
            key_handle: ObjectHandle::from_name(key.handle, key.name.as_name()).unwrap(),
            digest: d(&a_hash),
            signature,
        };
        let mut rsp = [0u8; RESP_BUFFER_SIZE];
        let ticket = run_command(&verify, tpm, &mut rsp).unwrap().validation;

        let cmd = PolicyAuthorize {
            policy_session: s.handle,
            approved_policy: approved.digest(),
            policy_ref: nonce(policy_ref),
            key_sign: key.name.as_name(),
            check_ticket: ticket,
        };
        run(tpm, &cmd).unwrap();
        let mut expected = s.expected();
        expected
            .policy_authorize(key.name.as_name(), nonce(policy_ref))
            .unwrap();
        assert_digest(tpm, &s, &expected);
    });
}

// TPM2_PolicyNV

#[test]
#[ignore = "ATTN: nvIndex is hard-coded until upstream parses the handle area (and defines NV indices)"]
fn policy_nv_needs_a_defined_index() {
    with_tpm(|tpm| {
        let s = start(tpm, TpmSe::Trial, SHA256);
        let cmd = PolicyNV {
            auth_handle: EntityHandle::OWNER,
            nv_index: NvHandle {
                handle: Handle(0x0100_0001),
                digest: TpmtHa::Sha256(&[0; 32]),
            },
            policy_session: s.handle,
            operand_b: Tpm2bOperand::new(&[1]).unwrap(),
            offset: 0,
            operation: TpmEo::Eq,
        };
        assert_eq!(
            run_with_password(tpm, &cmd),
            Err(TpmRc::HANDLE.with(Position::handle(2)))
        );
    });
}

/// Defines an owner index of `data.len()` bytes, authorized by its authValue,
/// and writes `data` at offset 0.
fn define_nv_index(tpm: &mut Tpm<'_>, data: &[u8]) -> (Handle, NameBuf) {
    let mut public = TpmsNvPublic {
        nv_index: Handle(0x0100_0001),
        name_alg: SHA256,
        attributes: TpmaNv::AUTHREAD | TpmaNv::AUTHWRITE | TpmaNv::NO_DA,
        auth_policy: Tpm2bDigest::default(),
        data_size: data.len() as u16,
    };
    let define = NVDefineSpace {
        auth_handle: Handle::RH_OWNER,
        auth: Tpm2bAuth::default(),
        public_info: Tpm2b(public),
    };
    run_with_password(tpm, &define).unwrap();
    let name = tpm2_client::nv_name::<RustCrypto>(&public).unwrap();
    let write = NVWrite {
        auth_handle: EntityHandle::OWNER,
        nv_index: NvHandle::from_name(public.nv_index, name.as_name()).unwrap(),
        data: Tpm2bMaxNvBuffer::new(data).unwrap(),
        offset: 0,
    };
    run_with_password(tpm, &write).unwrap();
    public.attributes |= TpmaNv::WRITTEN;
    (
        public.nv_index,
        tpm2_client::nv_name::<RustCrypto>(&public).unwrap(),
    )
}

fn policy_nv(
    tpm: &mut Tpm<'_>,
    s: &Session,
    index: &(Handle, NameBuf),
    operand_b: &[u8],
    offset: u16,
    operation: TpmEo,
) -> Result<(), TpmRc> {
    let cmd = PolicyNV {
        auth_handle: EntityHandle::OWNER,
        nv_index: NvHandle::from_name(index.0, index.1.as_name()).unwrap(),
        policy_session: s.handle,
        operand_b: Tpm2bOperand::new(operand_b).unwrap(),
        offset,
        operation,
    };
    run_with_password(tpm, &cmd)
}

#[test]
#[ignore = "ATTN: needs upstream's NV support (TPM2_NV_DefineSpace, TPM2_NV_Write)"]
fn policy_nv_digest() {
    with_tpm(|tpm| {
        let index = define_nv_index(tpm, &[0, 0, 0, 0, 0, 0, 0x12, 0x34]);
        for kind in KINDS {
            let s = start(tpm, kind, SHA256);
            policy_nv(tpm, &s, &index, &[0x12, 0x34], 6, TpmEo::Eq).unwrap();
            policy_nv(tpm, &s, &index, &[0x12], 6, TpmEo::UnsignedLE).unwrap();
            let mut expected = s.expected();
            expected
                .policy_nv(
                    Tpm2bOperand::new(&[0x12, 0x34]).unwrap(),
                    6,
                    TpmEo::Eq,
                    index.1.as_name(),
                )
                .unwrap();
            expected
                .policy_nv(
                    Tpm2bOperand::new(&[0x12]).unwrap(),
                    6,
                    TpmEo::UnsignedLE,
                    index.1.as_name(),
                )
                .unwrap();
            assert_digest(tpm, &s, &expected);
        }
    });
}

#[test]
#[ignore = "ATTN: needs upstream's NV support (TPM2_NV_DefineSpace, TPM2_NV_Write)"]
fn policy_nv_checks() {
    with_tpm(|tpm| {
        let index = define_nv_index(tpm, &[0, 0, 0, 0, 0, 0, 0x12, 0x34]);
        let s = start(tpm, TpmSe::Policy, SHA256);
        // The comparison fails.
        assert_eq!(
            policy_nv(tpm, &s, &index, &[0x12, 0x35], 6, TpmEo::Eq),
            Err(TpmRc::POLICY)
        );
        assert_eq!(
            policy_nv(tpm, &s, &index, &[0x12, 0x34], 6, TpmEo::UnsignedLT),
            Err(TpmRc::POLICY)
        );
        // offset is past the end, or operandB is longer than what's left.
        assert_eq!(
            policy_nv(tpm, &s, &index, &[], 9, TpmEo::Eq),
            Err(TpmRc::VALUE.with(Position::parameter(2)))
        );
        assert_eq!(
            policy_nv(tpm, &s, &index, &[0x12, 0x34, 0x00], 6, TpmEo::Eq),
            Err(TpmRc::SIZE.with(Position::parameter(1)))
        );
        assert_digest(tpm, &s, &s.expected());

        // A trial session checks none of it.
        let t = start(tpm, TpmSe::Trial, SHA256);
        policy_nv(tpm, &t, &index, &[0x12, 0x35], 6, TpmEo::Eq).unwrap();
        policy_nv(tpm, &t, &index, &[0x12, 0x34, 0x00], 6, TpmEo::Eq).unwrap();
    });
}

// TPM2_PolicyTicket

/// What `TPM2_PolicyTicket` repeats: the arguments and the ticket of a
/// `TPM2_PolicySecret` or `TPM2_PolicySigned`.
#[derive(Clone)]
struct TicketArgs {
    timeout: Vec<u8>,
    cp_hash_a: Vec<u8>,
    policy_ref: Vec<u8>,
    auth_name: NameBuf,
    signed: bool,
    hierarchy: Handle,
    ticket: Vec<u8>,
}

/// The ticket of a `TPM2_PolicySecret` for the owner hierarchy with a
/// negative `expiration`, bound to its session by `nonceTPM` or not.
fn secret_ticket(
    tpm: &mut Tpm<'_>,
    bind_to_session: bool,
    cp_hash_a: &[u8],
    policy_ref: &[u8],
    expiration: i32,
) -> TicketArgs {
    let s = start(tpm, TpmSe::Policy, SHA256);
    let args = SecretArgs {
        nonce_tpm: if bind_to_session {
            &s.nonce_tpm[..]
        } else {
            &[]
        },
        cp_hash_a,
        policy_ref,
        expiration,
        ..Default::default()
    };
    let rsp = policy_secret(tpm, &s, &args).unwrap();
    TicketArgs {
        timeout: rsp.timeout,
        cp_hash_a: cp_hash_a.to_vec(),
        policy_ref: policy_ref.to_vec(),
        auth_name: NameBuf::Handle(Handle::RH_OWNER),
        signed: rsp.signed,
        hierarchy: rsp.hierarchy,
        ticket: rsp.ticket,
    }
}

impl TicketArgs {
    fn ticket(&self) -> TpmtTkAuth<'_> {
        if self.signed {
            TpmtTkAuth::Signed(self.hierarchy, d(&self.ticket))
        } else {
            TpmtTkAuth::Secret(self.hierarchy, d(&self.ticket))
        }
    }
}

fn policy_ticket(tpm: &mut Tpm<'_>, s: &Session, t: &TicketArgs) -> Result<(), TpmRc> {
    run(
        tpm,
        &PolicyTicket {
            policy_session: s.handle,
            timeout: Tpm2bTimeout::new(&t.timeout).unwrap(),
            cp_hash_a: d(&t.cp_hash_a),
            policy_ref: nonce(&t.policy_ref),
            auth_name: t.auth_name.as_name(),
            ticket: t.ticket(),
        },
    )
}

#[test]
fn policy_ticket_repeats_policy_secret() {
    with_tpm(|tpm| {
        let cp = vec![7; SHA256.digest_size()];
        for bind_to_session in [false, true] {
            for (cp_hash_a, policy_ref) in [(&[][..], &[][..]), (&cp[..], &b"policy ref"[..])] {
                let t = secret_ticket(tpm, bind_to_session, cp_hash_a, policy_ref, -100);
                // On another session, as often as needed.
                let s = start(tpm, TpmSe::Policy, SHA256);
                policy_ticket(tpm, &s, &t).unwrap();
                policy_ticket(tpm, &s, &t).unwrap();
                let mut expected = s.expected();
                for _ in 0..2 {
                    expected
                        .policy_ticket(&t.ticket(), t.auth_name.as_name(), nonce(policy_ref))
                        .unwrap();
                }
                assert_digest(tpm, &s, &expected);
            }
        }
    });
}

#[test]
fn policy_ticket_checks() {
    with_tpm(|tpm| {
        let t = secret_ticket(tpm, false, &[], &[], -100);
        let s = start(tpm, TpmSe::Policy, SHA256);
        let wrong_ticket = Err(TpmRc::TICKET.with(Position::parameter(5)));
        // Anything other than what the ticket was made for.
        let changes: [fn(&mut TicketArgs); 7] = [
            |t| t.ticket[0] ^= 1,
            // Without EXPIRATION_BIT, it wouldn't expire on TPM Reset.
            |t| t.timeout[0] ^= 0x80,
            |t| t.timeout[7] ^= 1,
            |t| t.cp_hash_a = vec![1; SHA256.digest_size()],
            |t| t.policy_ref = b"other".to_vec(),
            |t| t.auth_name = NameBuf::Handle(Handle::RH_ENDORSEMENT),
            // A ticket for TPM2_PolicySigned.
            |t| t.signed = true,
        ];
        for change in changes {
            let mut wrong = t.clone();
            change(&mut wrong);
            assert_eq!(policy_ticket(tpm, &s, &wrong), wrong_ticket);
        }
        // timeout is the TPM's own 8 bytes (and a TPM2B_TIMEOUT holds at most 8).
        for timeout in [vec![], t.timeout[1..].to_vec()] {
            let wrong = TicketArgs {
                timeout,
                ..t.clone()
            };
            assert_eq!(
                policy_ticket(tpm, &s, &wrong),
                Err(TpmRc::SIZE.with(Position::parameter(1)))
            );
        }
        // cpHashA is a digest of the session's size.
        let wrong = TicketArgs {
            cp_hash_a: vec![1; 20],
            ..t.clone()
        };
        assert_eq!(
            policy_ticket(tpm, &s, &wrong),
            Err(TpmRc::SIZE.with(Position::parameter(2)))
        );
        assert_digest(tpm, &s, &s.expected());

        // A trial session asserts what the ticket stands in for instead.
        let trial = start(tpm, TpmSe::Trial, SHA256);
        assert_eq!(
            policy_ticket(tpm, &trial, &t),
            Err(TpmRc::ATTRIBUTES.with(Position::handle(1)))
        );

        // cpHashA must agree with the session's deferred hash.
        let cp = s.digest_of(1);
        let t = secret_ticket(tpm, false, &cp, &[], -100);
        let s = start(tpm, TpmSe::Policy, SHA256);
        BoundHash::CpHash.run(tpm, &s, &s.digest_of(2)).unwrap();
        assert_eq!(policy_ticket(tpm, &s, &t), Err(TpmRc::CPHASH));
    });
}

#[test]
fn policy_ticket_expires_on_tpm_reset() {
    let mut platform = PolicyPlatform;
    let mut state = State::default();
    let unbound = {
        let mut tpm = Engine::init(&mut platform, &mut state);
        let startup = Startup {
            startup_type: TpmSu::Clear,
        };
        run(&mut tpm, &startup).unwrap();
        let unbound = secret_ticket(&mut tpm, false, &[], &[], -100);
        let s = start(&mut tpm, TpmSe::Policy, SHA256);
        policy_ticket(&mut tpm, &s, &unbound).unwrap();
        let shutdown = Shutdown {
            shutdown_type: TpmSu::Clear,
        };
        run(&mut tpm, &shutdown).unwrap();
        unbound
    };
    let mut tpm = Engine::init(&mut platform, &mut state);
    let startup = Startup {
        startup_type: TpmSu::Clear,
    };
    run(&mut tpm, &startup).unwrap();
    let s = start(&mut tpm, TpmSe::Policy, SHA256);
    assert_eq!(
        policy_ticket(&mut tpm, &s, &unbound),
        Err(TpmRc::TICKET.with(Position::parameter(5)))
    );
}

#[test]
#[ignore = "ATTN: needs upstream's hierarchy proofs (one per hierarchy)"]
fn policy_ticket_is_for_its_hierarchy() {
    with_tpm(|tpm| {
        let t = secret_ticket(tpm, false, &[], &[], -100);
        let s = start(tpm, TpmSe::Policy, SHA256);
        let wrong = TicketArgs {
            hierarchy: Handle::RH_ENDORSEMENT,
            ..t
        };
        assert_eq!(
            policy_ticket(tpm, &s, &wrong),
            Err(TpmRc::TICKET.with(Position::parameter(5)))
        );
    });
}

#[test]
#[ignore = "ATTN: needs a clock (TPM time that advances)"]
fn policy_ticket_expires() {
    with_tpm(|tpm| {
        let t = secret_ticket(tpm, false, &[], &[], -1);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let s = start(tpm, TpmSe::Policy, SHA256);
        assert_eq!(
            policy_ticket(tpm, &s, &t),
            Err(TpmRc::EXPIRED.with(Position::parameter(1)))
        );
    });
}

// TPM2_PolicyCounterTimer

/// Offsets into `TPMS_TIME_INFO`.
const TIME: u16 = 0;
const CLOCK: u16 = 8;
const RESET_COUNT: u16 = 16;
const RESTART_COUNT: u16 = 20;
const SAFE: u16 = 24;
const TIME_INFO_SIZE: u16 = 25;

fn counter_timer(
    tpm: &mut Tpm<'_>,
    s: &Session,
    operand_b: &[u8],
    offset: u16,
    operation: TpmEo,
) -> Result<(), TpmRc> {
    run(
        tpm,
        &PolicyCounterTimer {
            policy_session: s.handle,
            operand_b: Tpm2bOperand::new(operand_b).unwrap(),
            offset,
            operation,
        },
    )
}

#[test]
fn policy_counter_timer_digest() {
    with_tpm(|tpm| {
        for alg in ALGS {
            for kind in KINDS {
                let s = start(tpm, kind, alg);
                let assertions: [(&[u8], u16, TpmEo); 6] = [
                    // The TPM has been reset once (by TPM2_Startup), and
                    // not restarted.
                    (&[0, 0, 0, 1], RESET_COUNT, TpmEo::Eq),
                    (&[0; 4], RESTART_COUNT, TpmEo::Eq),
                    (
                        &[0, 0, 0, 0, 0, 0, 0, 2],
                        RESET_COUNT - 4,
                        TpmEo::UnsignedLE,
                    ),
                    (&[1], SAFE, TpmEo::Eq),
                    (&[0x80], SAFE, TpmEo::BitClear),
                    // Nothing, at the end.
                    (&[], TIME_INFO_SIZE, TpmEo::Eq),
                ];
                let mut expected = s.expected();
                for (operand_b, offset, operation) in assertions {
                    counter_timer(tpm, &s, operand_b, offset, operation).unwrap();
                    expected
                        .policy_counter_timer(
                            Tpm2bOperand::new(operand_b).unwrap(),
                            offset,
                            operation,
                        )
                        .unwrap();
                }
                assert_digest(tpm, &s, &expected);
            }
        }
    });
}

#[test]
fn policy_counter_timer_checks() {
    with_tpm(|tpm| {
        // The comparison fails.
        let s = start(tpm, TpmSe::Policy, SHA256);
        for (operand_b, offset, operation) in [
            (&[0, 0, 0, 2][..], RESET_COUNT, TpmEo::Eq),
            (&[0, 0, 0, 1], RESET_COUNT, TpmEo::UnsignedLT),
            (&[0], SAFE, TpmEo::Eq),
        ] {
            assert_eq!(
                counter_timer(tpm, &s, operand_b, offset, operation),
                Err(TpmRc::POLICY)
            );
        }
        assert_digest(tpm, &s, &s.expected());

        // Out of the bounds of TPMS_TIME_INFO, even for a trial session.
        for kind in KINDS {
            let s = start(tpm, kind, SHA256);
            assert_eq!(
                counter_timer(tpm, &s, &[], TIME_INFO_SIZE + 1, TpmEo::Eq),
                Err(TpmRc::VALUE.with(Position::parameter(2)))
            );
            assert_eq!(
                counter_timer(tpm, &s, &[1, 0], SAFE, TpmEo::Eq),
                Err(TpmRc::RANGE.to_rc())
            );
            assert_eq!(
                counter_timer(tpm, &s, &[0; 26], TIME, TpmEo::Eq),
                Err(TpmRc::RANGE.to_rc())
            );
            assert_digest(tpm, &s, &s.expected());
        }

        // A trial session doesn't compare.
        let t = start(tpm, TpmSe::Trial, SHA256);
        counter_timer(tpm, &t, &[0], SAFE, TpmEo::Eq).unwrap();
    });
}

#[test]
#[ignore = "ATTN: needs a clock (TPM time that advances)"]
fn policy_counter_timer_time_advances() {
    with_tpm(|tpm| {
        std::thread::sleep(std::time::Duration::from_millis(10));
        let s = start(tpm, TpmSe::Policy, SHA256);
        counter_timer(tpm, &s, &[0; 8], TIME, TpmEo::UnsignedGT).unwrap();
        counter_timer(tpm, &s, &[0; 8], CLOCK, TpmEo::UnsignedGT).unwrap();
    });
}

// TPM2_PolicyCapability

fn capability(
    tpm: &mut Tpm<'_>,
    s: &Session,
    operand_b: &[u8],
    offset: u16,
    operation: TpmEo,
    capability: TpmCap,
    property: u32,
) -> Result<(), TpmRc> {
    run(
        tpm,
        &PolicyCapability {
            policy_session: s.handle,
            operand_b: Tpm2bOperand::new(operand_b).unwrap(),
            offset,
            operation,
            capability,
            property,
        },
    )
}

type CapabilityArgs<'a> = (&'a [u8], u16, TpmEo, TpmCap, u32);

/// Asserts each capability on a new session of `kind`, and checks the
/// digest.
fn assert_capabilities(tpm: &mut Tpm<'_>, kind: TpmSe, assertions: &[CapabilityArgs<'_>]) {
    let s = start(tpm, kind, SHA256);
    let mut expected = s.expected();
    for &(operand_b, offset, operation, cap, property) in assertions {
        capability(tpm, &s, operand_b, offset, operation, cap, property).unwrap();
        expected
            .policy_capability(
                Tpm2bOperand::new(operand_b).unwrap(),
                offset,
                operation,
                cap,
                property,
            )
            .unwrap();
    }
    assert_digest(tpm, &s, &expected);
}

const OWNER: u32 = Handle::RH_OWNER.0;
const ALG_NULL: [u8; 2] = [0x00, 0x10];
const ALG_SHA256: [u8; 2] = [0x00, 0x0B];

#[test]
fn policy_capability_auth_policies() {
    with_tpm(|tpm| {
        use TpmCap::AuthPolicies;
        // A TPMS_TAGGED_POLICY, with TPM_ALG_NULL without a policy.
        assert_capabilities(
            tpm,
            TpmSe::Policy,
            &[
                (&OWNER.to_be_bytes(), 0, TpmEo::Eq, AuthPolicies, OWNER),
                (&ALG_NULL, 4, TpmEo::Eq, AuthPolicies, OWNER),
                (&[], 6, TpmEo::Eq, AuthPolicies, OWNER),
                (
                    &ALG_NULL,
                    4,
                    TpmEo::Eq,
                    AuthPolicies,
                    Handle::RH_ENDORSEMENT.0,
                ),
                // TPM_RH_NULL has no authPolicy at all.
                (&[], 0, TpmEo::Neq, AuthPolicies, Handle::RH_NULL.0),
            ],
        );
        let policy = [0x42; 32];
        let set = SetPrimaryPolicy {
            auth_handle: Handle::RH_OWNER,
            auth_policy: d(&policy),
            hash_alg: Some(SHA256),
        };
        run_with_password(tpm, &set).unwrap();
        assert_capabilities(
            tpm,
            TpmSe::Policy,
            &[
                (&ALG_SHA256, 4, TpmEo::Eq, AuthPolicies, OWNER),
                (&policy, 6, TpmEo::Eq, AuthPolicies, OWNER),
                (&[0x43], 37, TpmEo::UnsignedLT, AuthPolicies, OWNER),
            ],
        );

        let s = start(tpm, TpmSe::Policy, SHA256);
        let checks: [(CapabilityArgs<'_>, TpmRc); 5] = [
            (
                (&[], 0, TpmEo::Eq, AuthPolicies, Handle::RH_NULL.0),
                TpmRc::POLICY,
            ),
            ((&[0x41], 37, TpmEo::Eq, AuthPolicies, OWNER), TpmRc::POLICY),
            (
                (&[], 39, TpmEo::Eq, AuthPolicies, OWNER),
                TpmRc::VALUE.with(Position::parameter(2)),
            ),
            (
                (&[0x42; 2], 37, TpmEo::Eq, AuthPolicies, OWNER),
                TpmRc::SIZE.with(Position::parameter(1)),
            ),
            // Only permanent handles have one.
            (
                (&[], 0, TpmEo::Neq, AuthPolicies, 0x0100_0000),
                TpmRc::VALUE.with(Position::parameter(5)),
            ),
        ];
        for ((operand_b, offset, operation, cap, property), rc) in checks {
            assert_eq!(
                capability(tpm, &s, operand_b, offset, operation, cap, property),
                Err(rc)
            );
        }
        assert_digest(tpm, &s, &s.expected());
    });
}

#[test]
fn policy_capability_handles() {
    with_tpm(|tpm| {
        use TpmCap::Handles;
        let s = start(tpm, TpmSe::Policy, SHA256);
        let session = s.handle.0;
        assert_eq!(
            capability(tpm, &s, &[], 0, TpmEo::Eq, Handles, session + 1),
            Err(TpmRc::POLICY)
        );
        // Not a handle type TPM_CAP_HANDLES knows.
        for property in [0x1100_0000, 0x5000_0000, 0x9000_0000] {
            assert_eq!(
                capability(tpm, &s, &[], 0, TpmEo::Neq, Handles, property),
                Err(TpmRc::HANDLE.with(Position::parameter(5)))
            );
        }
        assert_digest(tpm, &s, &s.expected());

        // The policy session (the next one, in the same slot).
        assert_capabilities(
            tpm,
            TpmSe::Policy,
            &[
                (&session.to_be_bytes(), 0, TpmEo::Eq, Handles, session),
                (&[], 0, TpmEo::Neq, Handles, session + 1),
                // `SessionCapGetOneLoaded()` only looks at the slot, so the
                // slot's HMAC session handle is there too.
                (
                    &0x0200_0000u32.to_be_bytes(),
                    0,
                    TpmEo::Eq,
                    Handles,
                    0x0200_0000,
                ),
                // No object.
                (&[], 0, TpmEo::Neq, Handles, 0x8000_0000),
            ],
        );
    });
}

#[test]
fn policy_capability_pcrs_cannot_be_compared() {
    // TPM_CAP_PCRS reports every bank at once, so there is no one property.
    with_tpm(|tpm| {
        let s = start(tpm, TpmSe::Policy, SHA256);
        assert_eq!(
            capability(tpm, &s, &[], 0, TpmEo::Neq, TpmCap::PCRs, 0),
            Err(TpmRc::VALUE.with(Position::parameter(4)))
        );
    });
}

#[test]
fn policy_capability_trial_checks_nothing() {
    with_tpm(|tpm| {
        assert_capabilities(
            tpm,
            TpmSe::Trial,
            &[
                (&[1], 0, TpmEo::Eq, TpmCap::Handles, 0x8000_0000),
                (&[1], 0, TpmEo::Eq, TpmCap::Handles, 0x5000_0000),
                (&[1], 0, TpmEo::Eq, TpmCap::PCRs, 0),
                (&[1], 9, TpmEo::Eq, TpmCap::AuthPolicies, 0x0100_0000),
            ],
        );
    });
}

#[test]
#[ignore = "ATTN: needs upstream's TPM2_GetCapability"]
fn policy_capability_other_capabilities() {
    with_tpm(|tpm| {
        assert_capabilities(
            tpm,
            TpmSe::Policy,
            &[
                // A TPMS_ALG_PROPERTY: TPM_ALG_SHA256 is a hash.
                (&ALG_SHA256, 0, TpmEo::Eq, TpmCap::Algs, 0x000B),
                (&[0, 0, 0, 0x04], 2, TpmEo::BitSet, TpmCap::Algs, 0x000B),
                // A TPMA_CC, whose commandIndex is the command code.
                (&[0x01, 0x9B], 2, TpmEo::Eq, TpmCap::Commands, 0x019B),
                // Permanent handles, PCRs, persistent objects, NV indices.
                (&OWNER.to_be_bytes(), 0, TpmEo::Eq, TpmCap::Handles, OWNER),
                (&[0; 4], 0, TpmEo::Eq, TpmCap::Handles, 0),
                (&[], 0, TpmEo::Neq, TpmCap::Handles, 0x8100_0000),
                (&[], 0, TpmEo::Neq, TpmCap::Handles, 0x0100_0000),
            ],
        );
    });
}

// TPM2_PolicyAuthorizeNV

fn policy_authorize_nv(
    tpm: &mut Tpm<'_>,
    s: &Session,
    index: &(Handle, NameBuf),
) -> Result<(), TpmRc> {
    let cmd = PolicyAuthorizeNV {
        auth_handle: EntityHandle::OWNER,
        nv_index: NvHandle::from_name(index.0, index.1.as_name()).unwrap(),
        policy_session: s.handle,
    };
    run_with_password(tpm, &cmd)
}

/// An NV index holding `policy`, as a `TPMT_HA`.
fn define_policy_index(tpm: &mut Tpm<'_>, policy: &Digest) -> (Handle, NameBuf) {
    let mut alg = [0u8; 2];
    policy.alg().marshal(&mut alg);
    define_nv_index(tpm, &[&alg[..], policy.digest().as_slice()].concat())
}

#[test]
#[ignore = "ATTN: nvIndex is hard-coded until upstream parses the handle area (and defines NV indices)"]
fn policy_authorize_nv_needs_a_defined_index() {
    with_tpm(|tpm| {
        let s = start(tpm, TpmSe::Trial, SHA256);
        let index = (Handle(0x0100_0001), NameBuf::Handle(Handle(0x0100_0001)));
        let cmd = PolicyAuthorizeNV {
            auth_handle: EntityHandle::OWNER,
            nv_index: NvHandle {
                handle: index.0,
                digest: TpmtHa::Sha256(&[0; 32]),
            },
            policy_session: s.handle,
        };
        assert_eq!(
            run_with_password(tpm, &cmd),
            Err(TpmRc::HANDLE.with(Position::handle(2)))
        );
    });
}

#[test]
#[ignore = "ATTN: needs upstream's NV support (TPM2_NV_DefineSpace, TPM2_NV_Write)"]
fn policy_authorize_nv_digest() {
    with_tpm(|tpm| {
        let mut approved = Digest::new(SHA256);
        approved.policy_auth_value().unwrap();
        let index = define_policy_index(tpm, &approved);
        for kind in KINDS {
            let s = start(tpm, kind, SHA256);
            run(
                tpm,
                &PolicyAuthValue {
                    policy_session: s.handle,
                },
            )
            .unwrap();
            policy_authorize_nv(tpm, &s, &index).unwrap();
            let mut expected = s.expected();
            expected.policy_authorize_nv(index.1.as_name()).unwrap();
            assert_digest(tpm, &s, &expected);
        }
    });
}

#[test]
#[ignore = "ATTN: needs upstream's NV support (TPM2_NV_DefineSpace, TPM2_NV_Write)"]
fn policy_authorize_nv_checks() {
    with_tpm(|tpm| {
        let mut approved = Digest::new(SHA256);
        approved.policy_auth_value().unwrap();
        let index = define_policy_index(tpm, &approved);
        // The session's digest isn't the approved policy.
        let s = start(tpm, TpmSe::Policy, SHA256);
        assert_eq!(
            policy_authorize_nv(tpm, &s, &index),
            Err(TpmRc::VALUE.to_rc())
        );
        // Nor is its hash algorithm.
        let s = start(tpm, TpmSe::Policy, TpmiAlgHash::Sha384);
        assert_eq!(
            policy_authorize_nv(tpm, &s, &index),
            Err(TpmRc::HASH.to_rc())
        );
        // A trial session checks neither.
        let t = start(tpm, TpmSe::Trial, TpmiAlgHash::Sha384);
        policy_authorize_nv(tpm, &t, &index).unwrap();
    });
}

// TPM2_PolicyTransportSPDM

fn transport_spdm(
    tpm: &mut Tpm<'_>,
    s: &Session,
    req: Name<'_>,
    key: Name<'_>,
) -> Result<(), TpmRc> {
    run(
        tpm,
        &PolicyTransportSPDM {
            policy_session: s.handle,
            req_key_name: req,
            tpm_key_name: key,
        },
    )
}

#[test]
fn policy_transport_spdm_digest() {
    with_tpm(|tpm| {
        let req = digest_name(SHA256, 1);
        let key = digest_name(TpmiAlgHash::Sha384, 2);
        for kind in KINDS {
            for (req, key) in [
                (Name::Empty, Name::Empty),
                (req.as_name(), Name::Empty),
                (Name::Empty, key.as_name()),
                (req.as_name(), key.as_name()),
            ] {
                let s = start(tpm, kind, SHA256);
                transport_spdm(tpm, &s, req, key).unwrap();
                let mut expected = s.expected();
                expected.policy_transport_spdm(req, key).unwrap();
                assert_digest(tpm, &s, &expected);
            }
        }
    });
}

#[test]
fn policy_transport_spdm_checks() {
    with_tpm(|tpm| {
        let key = digest_name(SHA256, 1);
        for kind in KINDS {
            // Only once...
            let s = start(tpm, kind, SHA256);
            transport_spdm(tpm, &s, key.as_name(), Name::Empty).unwrap();
            assert_eq!(
                transport_spdm(tpm, &s, Name::Empty, Name::Empty),
                Err(TpmRc::VALUE.to_rc())
            );
            // ...until the policy starts over.
            run(
                tpm,
                &PolicyRestart {
                    session_handle: s.handle,
                },
            )
            .unwrap();
            transport_spdm(tpm, &s, Name::Empty, Name::Empty).unwrap();

            // A key's Name is a digest Name.
            let s = start(tpm, kind, SHA256);
            let handle = Name::Handle(Handle(0x8000_0000));
            assert_eq!(
                transport_spdm(tpm, &s, handle, Name::Empty),
                Err(TpmRc::HASH.with(Position::parameter(1)))
            );
            assert_eq!(
                transport_spdm(tpm, &s, Name::Empty, handle),
                Err(TpmRc::HASH.with(Position::parameter(2)))
            );
            assert_digest(tpm, &s, &s.expected());
        }
    });
}

#[test]
fn policy_transport_spdm_names_are_checked_when_unmarshaled() {
    with_tpm(|tpm| {
        let s = start(tpm, TpmSe::Policy, SHA256);
        let mut rest = s.handle.0.to_be_bytes().to_vec();
        // Only a hash algorithm, without a digest.
        let params = [&[0x00, 0x02][..], &ALG_SHA256, &[0x00, 0x00]].concat();
        let cmd = [&rest[..], &params].concat();
        assert_eq!(
            raw_rc(
                tpm,
                TpmiStCommandTag::NoSessions,
                TpmCc::PolicyTransportSPDM,
                &cmd
            ),
            TpmRc::SIZE.with(Position::parameter(1))
        );
        // Not a hash algorithm.
        // TPM_ALG_RSA.
        let not_a_hash = [&[0x00, 0x22, 0x00, 0x01][..], &[0; 32]].concat();
        rest.extend_from_slice(&[0x00, 0x00]);
        rest.extend_from_slice(&not_a_hash);
        assert_eq!(
            raw_rc(
                tpm,
                TpmiStCommandTag::NoSessions,
                TpmCc::PolicyTransportSPDM,
                &rest
            ),
            TpmRc::HASH.with(Position::parameter(2))
        );
        assert_digest(tpm, &s, &s.expected());
    });
}

// Combined

#[test]
fn chained_assertions_match_policy_digest() {
    with_tpm(|tpm| {
        for alg in ALGS {
            for kind in KINDS {
                let s = start(tpm, kind, alg);
                let h = s.handle;
                let mut expected = s.expected();

                run(
                    tpm,
                    &PolicyLocality {
                        policy_session: h,
                        locality: TpmaLocality(0b1_1000),
                    },
                )
                .unwrap();
                expected.policy_locality(TpmaLocality(0b1_1000)).unwrap();
                run(
                    tpm,
                    &PolicyCommandCode {
                        policy_session: h,
                        code: TpmCc::PolicyGetDigest,
                    },
                )
                .unwrap();
                expected
                    .policy_command_code(TpmCc::PolicyGetDigest)
                    .unwrap();
                policy_secret(
                    tpm,
                    &s,
                    &SecretArgs {
                        policy_ref: b"x",
                        ..Default::default()
                    },
                )
                .unwrap();
                expected
                    .policy_secret(Name::Handle(Handle::RH_OWNER), nonce(b"x"))
                    .unwrap();
                run(
                    tpm,
                    &PolicyNvWritten {
                        policy_session: h,
                        written_set: true,
                    },
                )
                .unwrap();
                expected.policy_nv_written(true).unwrap();
                let pcrs = pcr_selection();
                run(
                    tpm,
                    &PolicyPCR {
                        policy_session: h,
                        pcr_digest: Tpm2bDigest::default(),
                        pcrs,
                    },
                )
                .unwrap();
                expected
                    .policy_pcr(d(&startup_pcr_digest(alg)), &pcrs)
                    .unwrap();
                let template = s.digest_of(0x99);
                BoundHash::Template.run(tpm, &s, &template).unwrap();
                expected.policy_template(d(&template)).unwrap();
                run(tpm, &PolicyPassword { policy_session: h }).unwrap();
                expected.policy_password().unwrap();
                assert_digest(tpm, &s, &expected);

                let branch = expected.digest().as_slice().to_vec();
                let other = s.digest_of(1);
                let list = [d(&other), d(&branch)];
                run(
                    tpm,
                    &PolicyOR {
                        policy_session: h,
                        p_hash_list: TpmlDigest::new(&list).unwrap(),
                    },
                )
                .unwrap();
                expected.policy_or(&list).unwrap();
                assert_digest(tpm, &s, &expected);
            }
        }
    });
}

fn or_cmd<'a>(policy_session: Handle, list: &[Tpm2bDigest<'a>]) -> PolicyOR<'a> {
    PolicyOR {
        policy_session,
        p_hash_list: TpmlDigest::new(list).unwrap(),
    }
}

fn pcr_cmd(policy_session: Handle, digest: &[u8], pcrs: TpmlPcrSelection) -> PolicyPCR<'_> {
    PolicyPCR {
        policy_session,
        pcr_digest: Tpm2bDigest::new(digest).unwrap(),
        pcrs,
    }
}
