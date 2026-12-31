mod common;

use std::cell::Cell;

use common::{
    SESSIONS, TestCrypto, TestIndexData, TestPlatform, TestRng, clear, exec_rc, get_random,
    hierarchy_change_auth, raw_cmd, read_clock, set_primary_policy, shutdown, startup,
};
use tpm2::commands::{
    Clear, DictionaryAttackLockReset, DictionaryAttackParameters, GetCapability,
    HierarchyChangeAuth, NVDefineSpace, NVIncrement, NVRead, NVReadPublic, NVWrite, NVWriteLock,
    SetPrimaryPolicy, Unseal,
};
use tpm2::crypto::{CryptoError, Rng, backend::Random};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    EntityHandle, Handle, Marshal, NameBuf, NvHandle, ObjectHandle, Tpm2b, Tpm2bAuth, Tpm2bDigest,
    Tpm2bMaxNvBuffer, Tpm2bNvPublic, TpmCap, TpmCc, TpmNt, TpmPt, TpmSu, TpmaNv, TpmaObject,
    TpmaPermanent, TpmiAlgHash, TpmsCapabilityData, TpmsNvPublic, TpmtHa, TpmtHaBuf,
};
use tpm2_boringssl::BoringSsl as CryptoBackend;
use tpm2_client::sessions::PasswordSession;
use tpm2_client::{ClientError, run_command, run_command_with_sessions};
use tpm2_engine::nv::record::NV_INDEX_HEADER_BUF_SIZE;
use tpm2_engine::nv::{IndexState, StorageError};
use tpm2_engine::object::{AuthBuf, KeyedHashSecret, LoadedObject, ObjectKey};
use tpm2_engine::platform::{FixedSlots, Platform};
use tpm2_engine::state::{
    DEFAULT_LOCKOUT_RECOVERY, DEFAULT_MAX_TRIES, DEFAULT_RECOVERY_TIME, NV_CLOCK_UPDATE_INTERVAL,
    Nv, OrderlyState, PRIMARY_SEED_SIZE, PROOF_SIZE, PersistentData, Session, State,
};
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE};

/// Minimal platform backed by `RustCrypto` for tests exercising hash validation.
#[derive(Default)]
struct CryptoTestPlatform;

impl Platform for CryptoTestPlatform {
    type Crypto = CryptoBackend;
    type IndexData = TestIndexData;
    type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 0>;
    type SessionSlots = FixedSlots<Session, 0>;
    type PcrState = ();

    fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
        Ok(())
    }

    fn time_ms(&self) -> u64 {
        0
    }

    fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
        Ok(())
    }
}

#[test]
fn hierarchy_change_auth_lifecycle_and_trailing_zeros() {
    let mut platform = TestPlatform::default();
    let mut state = State::default();

    // Boot 1: change auth on all four management hierarchies.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();

        // Trailing zeros are stripped when storing and comparing passwords.
        hierarchy_change_auth(&mut engine, Handle::RH_OWNER, b"", b"owner\x00\x00").unwrap();
        assert_eq!(engine.state().nv.persistent.owner_auth(), b"owner");

        // Authorizing with extra trailing zeros matches; wrong password fails with BAD_AUTH + S1.
        assert_eq!(
            hierarchy_change_auth(&mut engine, Handle::RH_OWNER, b"wrong", b"next"),
            Err(ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1))))
        );
        hierarchy_change_auth(&mut engine, Handle::RH_OWNER, b"owner\x00", b"owner2").unwrap();
        assert_eq!(engine.state().nv.persistent.owner_auth(), b"owner2");

        // Endorsement hierarchy.
        hierarchy_change_auth(&mut engine, Handle::RH_ENDORSEMENT, b"", b"endorse").unwrap();
        assert_eq!(
            hierarchy_change_auth(&mut engine, Handle::RH_ENDORSEMENT, b"bad", b"x"),
            Err(ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1))))
        );

        // Lockout hierarchy returns AUTH_FAIL + S1 (DA-protected).
        hierarchy_change_auth(&mut engine, Handle::RH_LOCKOUT, b"", b"lockout").unwrap();
        assert_eq!(
            hierarchy_change_auth(&mut engine, Handle::RH_LOCKOUT, b"bad", b"x"),
            Err(ClientError::Tpm(
                TpmRc::AUTH_FAIL.with(Position::session(1))
            ))
        );

        // 32 non-zero bytes plus trailing zeros succeeds (stripped length ==
        // CONTEXT_INTEGRITY_HASH_ALG digest size, SHA-256 = 32B).
        const MAX_AUTH: usize = TestPlatform::CONTEXT_INTEGRITY_HASH_ALG.digest_size();
        assert_eq!(MAX_AUTH, 32);
        let mut max_with_zeros = [0u8; 40];
        max_with_zeros[..MAX_AUTH].fill(0xA5);
        hierarchy_change_auth(&mut engine, Handle::RH_OWNER, b"owner2", &max_with_zeros).unwrap();
        assert_eq!(engine.state().nv.persistent.owner_auth(), &[0xA5; MAX_AUTH]);

        // 33 non-zero bytes fails with SIZE + P1 even though AuthBuf capacity is 64B.
        assert_eq!(
            hierarchy_change_auth(
                &mut engine,
                Handle::RH_OWNER,
                &[0xA5; MAX_AUTH],
                &[0xBB; MAX_AUTH + 1],
            ),
            Err(ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(1))))
        );

        // Platform auth clears pending orderly_state and persists across Shutdown(State) -> Resume.
        shutdown(&mut engine, TpmSu::State).unwrap();
        assert!(engine.state().nv.persistent.orderly_state.is_some());
        hierarchy_change_auth(&mut engine, Handle::RH_PLATFORM, b"", b"plat").unwrap();
        assert!(engine.state().nv.persistent.orderly_state.is_none());
        assert_eq!(engine.state().nv.clear.platform_auth(), b"plat");
        shutdown(&mut engine, TpmSu::State).unwrap();
    }

    // Boot 2 (TPM Resume): platform_auth is preserved.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::State).unwrap();
        assert_eq!(engine.state().nv.clear.platform_auth(), b"plat");
        hierarchy_change_auth(&mut engine, Handle::RH_PLATFORM, b"plat", b"plat2").unwrap();
    }

    // Boot 3 (TPM Reset): platform_auth resets to empty; owner/endorsement/lockout persist.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        assert!(engine.state().nv.clear.platform_auth().is_empty());
        assert_eq!(engine.state().nv.persistent.owner_auth(), &[0xA5; 32]);
        assert_eq!(engine.state().nv.persistent.endorsement_auth(), b"endorse");
        assert_eq!(engine.state().nv.persistent.lockout_auth(), b"lockout");
    }
}

#[test]
fn set_primary_policy_validation_and_persistence() {
    // Unsupported hash algorithm is rejected with HASH + P2 even when
    // `auth_policy` also has the wrong digest length.
    {
        let mut platform = TestPlatform::default();
        let mut state = State::default();
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        assert_eq!(
            set_primary_policy(
                &mut engine,
                Handle::RH_OWNER,
                b"",
                Some(TpmiAlgHash::Sha256),
                &[0u8; 16],
            ),
            Err(ClientError::Tpm(TpmRc::HASH.with(Position::parameter(2))))
        );
    }

    let mut platform = CryptoTestPlatform;
    let mut state = State::default();

    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();

        let sha256_policy = [0x11u8; 32];
        let sha384_policy = [0x22u8; 48];
        let sha512_policy = [0x33u8; 64];

        set_primary_policy(
            &mut engine,
            Handle::RH_OWNER,
            b"",
            Some(TpmiAlgHash::Sha256),
            &sha256_policy,
        )
        .unwrap();
        assert_eq!(
            engine.state().nv.persistent.owner_policy,
            Some(TpmtHaBuf::Sha256(sha256_policy))
        );

        set_primary_policy(
            &mut engine,
            Handle::RH_ENDORSEMENT,
            b"",
            Some(TpmiAlgHash::Sha384),
            &sha384_policy,
        )
        .unwrap();
        assert_eq!(
            engine.state().nv.persistent.endorsement_policy,
            Some(TpmtHaBuf::Sha384(sha384_policy))
        );

        set_primary_policy(
            &mut engine,
            Handle::RH_LOCKOUT,
            b"",
            Some(TpmiAlgHash::Sha512),
            &sha512_policy,
        )
        .unwrap();
        assert_eq!(
            engine.state().nv.persistent.lockout_policy,
            Some(TpmtHaBuf::Sha512(sha512_policy))
        );

        // Wrong digest size for algorithm -> SIZE + P1.
        assert_eq!(
            set_primary_policy(
                &mut engine,
                Handle::RH_OWNER,
                b"",
                Some(TpmiAlgHash::Sha256),
                &[0u8; 16],
            ),
            Err(ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(1))))
        );

        // Non-empty digest with hash_alg = None -> SIZE + P1.
        assert_eq!(
            set_primary_policy(&mut engine, Handle::RH_OWNER, b"", None, &[1]),
            Err(ClientError::Tpm(TpmRc::SIZE.with(Position::parameter(1))))
        );

        // Clearing a policy with hash_alg = None and empty digest succeeds.
        set_primary_policy(&mut engine, Handle::RH_OWNER, b"", None, &[]).unwrap();
        assert_eq!(engine.state().nv.persistent.owner_policy, None);

        // Platform policy clears orderly_state and survives TPM Resume.
        shutdown(&mut engine, TpmSu::State).unwrap();
        set_primary_policy(
            &mut engine,
            Handle::RH_PLATFORM,
            b"",
            Some(TpmiAlgHash::Sha256),
            &sha256_policy,
        )
        .unwrap();
        assert!(engine.state().nv.persistent.orderly_state.is_none());
        assert_eq!(
            engine.state().nv.clear.platform_policy,
            Some(TpmtHaBuf::Sha256(sha256_policy))
        );
        shutdown(&mut engine, TpmSu::State).unwrap();
    }

    // TPM Resume keeps platform_policy.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::State).unwrap();
        assert_eq!(
            engine.state().nv.clear.platform_policy,
            Some(TpmtHaBuf::Sha256([0x11u8; 32]))
        );
    }

    // TPM Reset clears platform_policy while retaining endorsement and lockout policies.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        assert_eq!(engine.state().nv.clear.platform_policy, None);
        assert_eq!(
            engine.state().nv.persistent.endorsement_policy,
            Some(TpmtHaBuf::Sha384([0x22u8; 48]))
        );
        assert_eq!(
            engine.state().nv.persistent.lockout_policy,
            Some(TpmtHaBuf::Sha512([0x33u8; 64]))
        );
    }
}

#[test]
fn clear_resets_state_via_lockout_and_platform() {
    let mut platform = CryptoTestPlatform;
    let mut state = State::default();
    state.nv.persistent.ph_proof = [0xEE; PROOF_SIZE];
    state.nv.orderly.clock = 123_456;

    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();

        // Populate auths, policies, and disable sh/eh hierarchies.
        hierarchy_change_auth(&mut engine, Handle::RH_OWNER, b"", b"own").unwrap();
        hierarchy_change_auth(&mut engine, Handle::RH_ENDORSEMENT, b"", b"end").unwrap();
        hierarchy_change_auth(&mut engine, Handle::RH_LOCKOUT, b"", b"loc").unwrap();
        hierarchy_change_auth(&mut engine, Handle::RH_PLATFORM, b"", b"plt").unwrap();

        let p = [0x44u8; 32];
        set_primary_policy(
            &mut engine,
            Handle::RH_OWNER,
            b"own",
            Some(TpmiAlgHash::Sha256),
            &p,
        )
        .unwrap();
        set_primary_policy(
            &mut engine,
            Handle::RH_ENDORSEMENT,
            b"end",
            Some(TpmiAlgHash::Sha256),
            &p,
        )
        .unwrap();
        set_primary_policy(
            &mut engine,
            Handle::RH_LOCKOUT,
            b"loc",
            Some(TpmiAlgHash::Sha256),
            &p,
        )
        .unwrap();
        set_primary_policy(
            &mut engine,
            Handle::RH_PLATFORM,
            b"plt",
            Some(TpmiAlgHash::Sha256),
            &p,
        )
        .unwrap();

        // Wrong lockout password -> AUTH_FAIL + S1 and immediately locks out `RH_LOCKOUT`.
        assert_eq!(
            clear(&mut engine, Handle::RH_LOCKOUT, b"wrong"),
            Err(ClientError::Tpm(
                TpmRc::AUTH_FAIL.with(Position::session(1))
            ))
        );
        assert_eq!(
            clear(&mut engine, Handle::RH_LOCKOUT, b"loc"),
            Err(ClientError::Tpm(TpmRc::LOCKOUT))
        );
        // Invalid handles -> VALUE + H1.
        assert_eq!(
            clear(&mut engine, Handle::RH_OWNER, b"own"),
            Err(ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1))))
        );
        assert_eq!(
            clear(&mut engine, Handle::RH_ENDORSEMENT, b"end"),
            Err(ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1))))
        );
        assert_eq!(
            clear(&mut engine, Handle::RH_NULL, b""),
            Err(ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1))))
        );

        shutdown(&mut engine, TpmSu::State).unwrap();
    }

    // Mutate state to simulate disabled sh/eh, restart/clear counts, and
    // recovered lockoutAuth before Clear.
    state.nv.clear.sh_enable = false;
    state.nv.clear.eh_enable = false;
    state.nv.reset.restart_count = 7;
    state.nv.reset.clear_count = 3;
    state.nv.persistent.lockout_auth_enabled = true;
    state.nv.persistent.failed_tries = 2;
    state.nv.persistent.max_tries = 9;
    state.nv.persistent.recovery_time = 42;
    state.nv.persistent.lockout_recovery = 77;

    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::State).unwrap();

        let prev_sp_seed = engine.state().nv.persistent.sp_seed;
        let prev_sh_proof = engine.state().nv.persistent.sh_proof;
        let prev_eh_proof = engine.state().nv.persistent.eh_proof;

        // Clear using RH_LOCKOUT succeeds.
        clear(&mut engine, Handle::RH_LOCKOUT, b"loc").unwrap();

        let s = engine.state();
        assert!(s.nv.clear.sh_enable);
        assert!(s.nv.clear.eh_enable);
        assert!(s.nv.persistent.orderly_state.is_none());
        assert_eq!(s.nv.persistent.reset_count, 0);
        assert_eq!(s.nv.reset.restart_count, 0);
        // Part 3 §24.6: `clearCount` is preserved across `TPM2_Clear`.
        assert_eq!(s.nv.reset.clear_count, 3);
        assert_eq!(s.nv.reset.pcr_update_counter, 1);
        assert_eq!(s.nv.orderly.clock, 0);
        assert!(s.nv.orderly.clock_safe);

        // Replacement secrets were generated; platform proof/auth/policy remain intact.
        assert_ne!(s.nv.persistent.sp_seed, prev_sp_seed);
        assert_ne!(s.nv.persistent.sh_proof, prev_sh_proof);
        assert_ne!(s.nv.persistent.eh_proof, prev_eh_proof);
        assert_eq!(s.nv.persistent.ph_proof, [0xEE; PROOF_SIZE]);
        assert_eq!(s.nv.clear.platform_auth(), b"plt");
        assert_eq!(
            s.nv.clear.platform_policy,
            Some(TpmtHaBuf::Sha256([0x44u8; 32]))
        );

        // Owner/endorsement/lockout auths, policies, and DA parameters are reset.
        assert!(s.nv.persistent.owner_auth().is_empty());
        assert!(s.nv.persistent.endorsement_auth().is_empty());
        assert!(s.nv.persistent.lockout_auth().is_empty());
        assert_eq!(s.nv.persistent.owner_policy, None);
        assert_eq!(s.nv.persistent.endorsement_policy, None);
        assert_eq!(s.nv.persistent.lockout_policy, None);
        assert_eq!(s.nv.persistent.failed_tries, 0);
        assert_eq!(s.nv.persistent.max_tries, DEFAULT_MAX_TRIES);
        assert_eq!(s.nv.persistent.recovery_time, DEFAULT_RECOVERY_TIME);
        assert_eq!(s.nv.persistent.lockout_recovery, DEFAULT_LOCKOUT_RECOVERY);
        assert!(s.nv.persistent.lockout_auth_enabled);

        // ReadClock observes clock == 0 and safe == true.
        let time_info = read_clock(&mut engine).unwrap();
        assert_eq!(time_info.clock_info.clock, 0);
        assert_eq!(time_info.clock_info.reset_count, 0);
        assert_eq!(time_info.clock_info.restart_count, 0);
        assert!(time_info.clock_info.safe);

        // Second Clear using RH_PLATFORM with platform password also succeeds.
        clear(&mut engine, Handle::RH_PLATFORM, b"plt").unwrap();
        assert_eq!(engine.state().nv.reset.pcr_update_counter, 2);
    }
}

#[test]
fn management_disabled_hierarchies_disable_clear_and_session_errors() {
    let mut platform = TestPlatform::default();
    let mut state = State::default();
    state.nv.persistent.disable_clear = true;
    state.nv.clear.sh_enable = false;
    state.nv.clear.eh_enable = false;

    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();

        // Startup(Clear) resets ClearData, so disable them again for this check via Resume.
        shutdown(&mut engine, TpmSu::State).unwrap();
    }

    state.nv.clear.sh_enable = false;
    state.nv.clear.eh_enable = false;

    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::State).unwrap();

        // Disabled hierarchies return HIERARCHY + H1.
        assert_eq!(
            hierarchy_change_auth(&mut engine, Handle::RH_OWNER, b"", b"x"),
            Err(ClientError::Tpm(TpmRc::HIERARCHY.with(Position::handle(1))))
        );
        assert_eq!(
            set_primary_policy(&mut engine, Handle::RH_ENDORSEMENT, b"", None, &[]),
            Err(ClientError::Tpm(TpmRc::HIERARCHY.with(Position::handle(1))))
        );

        // Invalid handles return VALUE + H1.
        assert_eq!(
            hierarchy_change_auth(&mut engine, Handle::RH_NULL, b"", b"x"),
            Err(ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1))))
        );
        assert_eq!(
            set_primary_policy(&mut engine, Handle::RH_NULL, b"", None, &[]),
            Err(ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1))))
        );

        // disable_clear returns TPM_RC_DISABLED.
        assert_eq!(
            clear(&mut engine, Handle::RH_LOCKOUT, b""),
            Err(ClientError::Tpm(TpmRc::DISABLED))
        );

        // Missing auth session returns AUTH_MISSING.
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        assert_eq!(
            run_command(
                &Clear {
                    auth_handle: Handle::RH_LOCKOUT
                },
                &mut engine,
                &mut rsp
            ),
            Err(ClientError::Tpm(TpmRc::AUTH_MISSING))
        );
        assert_eq!(
            run_command(
                &HierarchyChangeAuth {
                    auth_handle: Handle::RH_LOCKOUT,
                    new_auth: Tpm2bAuth::new(b"x").unwrap(),
                },
                &mut engine,
                &mut rsp,
            ),
            Err(ClientError::Tpm(TpmRc::AUTH_MISSING))
        );
        assert_eq!(
            run_command(
                &SetPrimaryPolicy {
                    auth_handle: Handle::RH_LOCKOUT,
                    auth_policy: Tpm2bDigest::default(),
                    hash_alg: None,
                },
                &mut engine,
                &mut rsp,
            ),
            Err(ClientError::Tpm(TpmRc::AUTH_MISSING))
        );

        // Extra password session returns ATTRIBUTES + S2.
        let pw = PasswordSession::new(b"").unwrap();
        assert_eq!(
            run_command_with_sessions(
                &Clear {
                    auth_handle: Handle::RH_LOCKOUT,
                },
                (pw, pw),
                &mut engine,
                &mut rsp,
            ),
            Err(ClientError::Tpm(
                TpmRc::ATTRIBUTES.with(Position::session(2))
            ))
        );

        // Malformed session areas:
        // - truncated authorizationSize (< 4 bytes) -> INSUFFICIENT
        // - auth_size == 0 or < 9, or auth_size > remaining -> AUTHSIZE
        // - unloaded HMAC session -> REFERENCE_S0
        // - invalid session handle type -> VALUE + S1 (even if nonce is truncated)
        // - reserved attribute bits -> RESERVED_BITS + S1 (even if hmac is truncated)
        // - non-empty password nonce -> NONCE + S1
        // - bad session attributes -> ATTRIBUTES + S1
        let lockout_be = Handle::RH_LOCKOUT.0.to_be_bytes();
        for trunc_len in 0..4usize {
            let mut trunc_auth_size = Vec::new();
            trunc_auth_size.extend_from_slice(&lockout_be);
            trunc_auth_size.resize(trunc_auth_size.len() + trunc_len, 0);
            assert_eq!(
                exec_rc(
                    &mut engine,
                    &raw_cmd(
                        SESSIONS,
                        (10 + trunc_auth_size.len()) as u32,
                        TpmCc::Clear,
                        &trunc_auth_size,
                    ),
                ),
                TpmRc::INSUFFICIENT.to_rc()
            );
        }

        for bad_size in [0u32, 4u32, 8u32] {
            let mut small_auth_size = Vec::new();
            small_auth_size.extend_from_slice(&lockout_be);
            small_auth_size.extend_from_slice(&bad_size.to_be_bytes());
            small_auth_size.resize(small_auth_size.len() + bad_size as usize, 0);
            assert_eq!(
                exec_rc(
                    &mut engine,
                    &raw_cmd(
                        SESSIONS,
                        (10 + small_auth_size.len()) as u32,
                        TpmCc::Clear,
                        &small_auth_size,
                    ),
                ),
                TpmRc::AUTHSIZE
            );
        }

        // auth_size > remaining bytes -> AUTHSIZE.
        let mut overrun_auth_size = Vec::new();
        overrun_auth_size.extend_from_slice(&lockout_be);
        overrun_auth_size.extend_from_slice(&20u32.to_be_bytes());
        overrun_auth_size.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
        overrun_auth_size.extend_from_slice(&[0, 0, 0, 0, 0]);
        assert_eq!(
            exec_rc(
                &mut engine,
                &raw_cmd(
                    SESSIONS,
                    (10 + overrun_auth_size.len()) as u32,
                    TpmCc::Clear,
                    &overrun_auth_size,
                ),
            ),
            TpmRc::AUTHSIZE
        );

        let mut unloaded_hmac_sess = Vec::new();
        unloaded_hmac_sess.extend_from_slice(&lockout_be);
        unloaded_hmac_sess.extend_from_slice(&9u32.to_be_bytes());
        unloaded_hmac_sess.extend_from_slice(&0x0200_0000u32.to_be_bytes());
        unloaded_hmac_sess.extend_from_slice(&[0, 0, 0, 0, 0]);
        assert_eq!(
            exec_rc(
                &mut engine,
                &raw_cmd(
                    SESSIONS,
                    (10 + unloaded_hmac_sess.len()) as u32,
                    TpmCc::Clear,
                    &unloaded_hmac_sess,
                ),
            ),
            TpmRc::REFERENCE_S0
        );

        let mut invalid_sess_type = Vec::new();
        invalid_sess_type.extend_from_slice(&lockout_be);
        invalid_sess_type.extend_from_slice(&9u32.to_be_bytes());
        invalid_sess_type.extend_from_slice(&Handle::RH_OWNER.0.to_be_bytes());
        invalid_sess_type.extend_from_slice(&[0, 0, 0, 0, 0]);
        assert_eq!(
            exec_rc(
                &mut engine,
                &raw_cmd(
                    SESSIONS,
                    (10 + invalid_sess_type.len()) as u32,
                    TpmCc::Clear,
                    &invalid_sess_type,
                ),
            ),
            TpmRc::VALUE.with(Position::session(1))
        );

        // Invalid handle type wins over truncated nonce (field-by-field unmarshaling).
        let mut invalid_handle_trunc_nonce = Vec::new();
        invalid_handle_trunc_nonce.extend_from_slice(&lockout_be);
        invalid_handle_trunc_nonce.extend_from_slice(&9u32.to_be_bytes());
        invalid_handle_trunc_nonce.extend_from_slice(&Handle::RH_OWNER.0.to_be_bytes());
        invalid_handle_trunc_nonce.extend_from_slice(&[0x00, 0x10, 0, 0, 0]);
        assert_eq!(
            exec_rc(
                &mut engine,
                &raw_cmd(
                    SESSIONS,
                    (10 + invalid_handle_trunc_nonce.len()) as u32,
                    TpmCc::Clear,
                    &invalid_handle_trunc_nonce,
                ),
            ),
            TpmRc::VALUE.with(Position::session(1))
        );

        let mut reserved_bits = Vec::new();
        reserved_bits.extend_from_slice(&lockout_be);
        reserved_bits.extend_from_slice(&9u32.to_be_bytes());
        reserved_bits.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
        reserved_bits.extend_from_slice(&[0, 0, 0x08, 0, 0]);
        assert_eq!(
            exec_rc(
                &mut engine,
                &raw_cmd(
                    SESSIONS,
                    (10 + reserved_bits.len()) as u32,
                    TpmCc::Clear,
                    &reserved_bits,
                ),
            ),
            TpmRc::RESERVED_BITS.with(Position::session(1))
        );

        // Reserved attribute bits win over truncated hmac (field-by-field unmarshaling).
        let mut reserved_bits_trunc_hmac = Vec::new();
        reserved_bits_trunc_hmac.extend_from_slice(&lockout_be);
        reserved_bits_trunc_hmac.extend_from_slice(&9u32.to_be_bytes());
        reserved_bits_trunc_hmac.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
        reserved_bits_trunc_hmac.extend_from_slice(&[0, 0, 0x08, 0x00, 0x10]);
        assert_eq!(
            exec_rc(
                &mut engine,
                &raw_cmd(
                    SESSIONS,
                    (10 + reserved_bits_trunc_hmac.len()) as u32,
                    TpmCc::Clear,
                    &reserved_bits_trunc_hmac,
                ),
            ),
            TpmRc::RESERVED_BITS.with(Position::session(1))
        );

        let mut bad_nonce = Vec::new();
        bad_nonce.extend_from_slice(&lockout_be);
        bad_nonce.extend_from_slice(&10u32.to_be_bytes());
        bad_nonce.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
        bad_nonce.extend_from_slice(&[0, 1, 0xFF, 0, 0, 0]);
        assert_eq!(
            exec_rc(
                &mut engine,
                &raw_cmd(
                    SESSIONS,
                    (10 + bad_nonce.len()) as u32,
                    TpmCc::Clear,
                    &bad_nonce,
                ),
            ),
            TpmRc::NONCE.with(Position::session(1))
        );

        let mut bad_attrs = Vec::new();
        bad_attrs.extend_from_slice(&lockout_be);
        bad_attrs.extend_from_slice(&9u32.to_be_bytes());
        bad_attrs.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
        bad_attrs.extend_from_slice(&[0, 0, 0x20, 0, 0]);
        assert_eq!(
            exec_rc(
                &mut engine,
                &raw_cmd(
                    SESSIONS,
                    (10 + bad_attrs.len()) as u32,
                    TpmCc::Clear,
                    &bad_attrs,
                ),
            ),
            TpmRc::ATTRIBUTES.with(Position::session(1))
        );

        // Authorization failure takes precedence over malformed/truncated parameters.
        let mut bad_auth_and_trunc_params = Vec::new();
        bad_auth_and_trunc_params.extend_from_slice(&Handle::RH_PLATFORM.0.to_be_bytes());
        bad_auth_and_trunc_params.extend_from_slice(&12u32.to_be_bytes());
        bad_auth_and_trunc_params.extend_from_slice(&Handle::RS_PW.0.to_be_bytes());
        bad_auth_and_trunc_params.extend_from_slice(&[0, 0, 0, 0, 3, b'b', b'a', b'd']);
        bad_auth_and_trunc_params.push(0xFF); // truncated HierarchyChangeAuth parameter area
        assert_eq!(
            exec_rc(
                &mut engine,
                &raw_cmd(
                    SESSIONS,
                    (10 + bad_auth_and_trunc_params.len()) as u32,
                    TpmCc::HierarchyChangeAuth,
                    &bad_auth_and_trunc_params,
                ),
            ),
            TpmRc::BAD_AUTH.with(Position::session(1))
        );
    }

    // Engine::init clears ph_enable until TPM2_Startup sets it; pre-startup commands return INITIALIZE.
    state.ph_enable = true;
    let mut engine = Engine::init(&mut platform, &mut state);
    assert!(!engine.state().ph_enable);
    assert_eq!(
        clear(&mut engine, Handle::RH_LOCKOUT, b""),
        Err(ClientError::Tpm(TpmRc::INITIALIZE))
    );
    assert_eq!(
        hierarchy_change_auth(&mut engine, Handle::RH_OWNER, b"", b"x"),
        Err(ClientError::Tpm(TpmRc::INITIALIZE))
    );
    assert_eq!(
        set_primary_policy(&mut engine, Handle::RH_OWNER, b"", None, &[]),
        Err(ClientError::Tpm(TpmRc::INITIALIZE))
    );

    // Disabled platform hierarchy returns HIERARCHY + H1 across all three commands.
    startup(&mut engine, TpmSu::Clear).unwrap();
    assert!(engine.state().ph_enable);
    engine.state_mut().ph_enable = false;
    assert_eq!(
        clear(&mut engine, Handle::RH_PLATFORM, b""),
        Err(ClientError::Tpm(TpmRc::HIERARCHY.with(Position::handle(1))))
    );
    assert_eq!(
        hierarchy_change_auth(&mut engine, Handle::RH_PLATFORM, b"", b"x"),
        Err(ClientError::Tpm(TpmRc::HIERARCHY.with(Position::handle(1))))
    );
    assert_eq!(
        set_primary_policy(&mut engine, Handle::RH_PLATFORM, b"", None, &[]),
        Err(ClientError::Tpm(TpmRc::HIERARCHY.with(Position::handle(1))))
    );
}

#[test]
fn clear_rng_failure_is_atomic_and_latches_failure_mode() {
    let mut platform = TestPlatform {
        fail_fill: true,
        fail_fill_after: 2,
        ..Default::default()
    };
    let mut state = State::<TestPlatform>::default();
    state.nv.persistent.set_owner_auth(b"keep").unwrap();
    state.nv.persistent.reset_count = 5;
    state.nv.persistent.sp_seed = [0xAA; PRIMARY_SEED_SIZE];
    state.nv.orderly.clock = 9_999;

    // Pre-populate an Owner NV index so we verify RNG failure leaves NV indices intact too.
    let owner_idx = Handle(0x0100_0099);
    let auth = Tpm2bAuth::new(b"").unwrap();
    let public = Tpm2b(TpmsNvPublic {
        nv_index: owner_idx,
        name_alg: TpmiAlgHash::Sha256,
        attributes: TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
        auth_policy: Tpm2bDigest::default(),
        data_size: 4,
    });
    let mut hdr_buf = [0u8; NV_INDEX_HEADER_BUF_SIZE];
    let auth_len = auth.marshal((&mut hdr_buf[..Tpm2bAuth::MAX_SIZE]).try_into().unwrap());
    let pub_len = public.marshal(
        (&mut hdr_buf[auth_len..auth_len + Tpm2bNvPublic::MAX_SIZE])
            .try_into()
            .unwrap(),
    );
    let hdr_len = auth_len + pub_len;
    state
        .nv
        .index
        .define_space(
            owner_idx.0,
            (hdr_len + 4) as u16,
            public.0.attributes.bits(),
        )
        .unwrap();
    state
        .nv
        .index
        .write_item(owner_idx.0, 0, &hdr_buf[..hdr_len])
        .unwrap();

    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear).unwrap();

    assert_eq!(
        clear(&mut engine, Handle::RH_LOCKOUT, b""),
        Err(ClientError::Tpm(TpmRc::FAILURE))
    );
    assert!(engine.state().failure.is_some());
    assert_eq!(engine.state().nv.persistent.owner_auth(), b"keep");
    assert_eq!(engine.state().nv.persistent.reset_count, 6);
    assert_eq!(
        engine.state().nv.persistent.sp_seed,
        [0xAA; PRIMARY_SEED_SIZE]
    );
    assert_eq!(engine.state().nv.orderly.clock, 9_999);
    assert!(engine.state().nv.index.get_metadata(owner_idx.0).is_ok());
}

#[test]
fn clear_pcr_counter_overflow_is_atomic() {
    let mut platform = TestPlatform::default();
    let mut state = State::default();
    state.nv.persistent.set_owner_auth(b"keep").unwrap();
    state.nv.persistent.sp_seed = [0xAA; PRIMARY_SEED_SIZE];
    state.nv.orderly.clock = 9_999;

    let mut engine = Engine::init(&mut platform, &mut state);
    startup(&mut engine, TpmSu::Clear).unwrap();
    engine.state_mut().nv.reset.pcr_update_counter = u32::MAX;

    assert_eq!(
        clear(&mut engine, Handle::RH_LOCKOUT, b""),
        Err(ClientError::Tpm(TpmRc::FAILURE))
    );
    assert!(engine.state().failure.is_some());
    assert_eq!(engine.state().nv.reset.pcr_update_counter, u32::MAX);
    assert_eq!(engine.state().nv.persistent.owner_auth(), b"keep");
    assert_eq!(
        engine.state().nv.persistent.sp_seed,
        [0xAA; PRIMARY_SEED_SIZE]
    );
    assert_eq!(engine.state().nv.orderly.clock, 9_999);

    // Subsequent commands remain stuck in failure mode.
    assert_eq!(
        read_clock(&mut engine),
        Err(ClientError::Tpm(TpmRc::FAILURE))
    );
}

#[test]
fn nv_load_and_store_hooks_and_reload() {
    #[derive(Default)]
    struct TrackingPlatform {
        now_ms: Cell<u64>,
        load_calls: usize,
        store_calls: usize,
        saved_clock: u64,
        saved_clock_safe: bool,
        saved_orderly_state: Option<OrderlyState>,
        saved_owner_auth: Vec<u8>,
    }

    impl Platform for TrackingPlatform {
        type Crypto = TestCrypto;
        type IndexData = TestIndexData;
        type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 0>;
        type SessionSlots = FixedSlots<Session, 0>;
        type PcrState = ();

        fn reseed(&mut self, _rng: &mut TestRng) -> Result<(), CryptoError> {
            Ok(())
        }

        fn time_ms(&self) -> u64 {
            self.now_ms.get()
        }

        fn load_nv(&mut self, nv: &mut Nv<Self>) -> Result<(), StorageError> {
            self.load_calls += 1;
            nv.orderly.clock = self.saved_clock;
            nv.orderly.clock_safe = self.saved_clock_safe;
            nv.persistent.orderly_state = self.saved_orderly_state;
            nv.persistent.set_owner_auth(&self.saved_owner_auth);
            Ok(())
        }

        fn store_nv(&mut self, nv: &Nv<Self>) -> Result<(), StorageError> {
            self.store_calls += 1;
            self.saved_clock = nv.orderly.clock;
            self.saved_clock_safe = nv.orderly.clock_safe;
            self.saved_orderly_state = nv.persistent.orderly_state;
            self.saved_owner_auth = nv.persistent.owner_auth().to_vec();
            Ok(())
        }

        fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
            Ok(())
        }
    }

    let mut platform = TrackingPlatform::default();
    let mut state = State::default();

    {
        let mut engine = Engine::init(&mut platform, &mut state);
        assert_eq!(engine.platform().load_calls, 1);
        assert_eq!(engine.platform().store_calls, 0);

        startup(&mut engine, TpmSu::Clear).unwrap();
        assert_eq!(engine.platform().store_calls, 1);

        get_random(&mut engine, 8).unwrap();
        read_clock(&mut engine).unwrap();
        assert_eq!(engine.platform().store_calls, 3);

        shutdown(&mut engine, TpmSu::Clear).unwrap();
        read_clock(&mut engine).unwrap();
        assert!(engine.platform().saved_orderly_state.is_none());

        hierarchy_change_auth(&mut engine, Handle::RH_OWNER, b"", b"pw").unwrap();

        // Cross NV_CLOCK_UPDATE_INTERVAL and run a failing command (AUTH_FAIL):
        // store_nv must still run to persist the updated orderly clock.
        engine.platform().now_ms.set(NV_CLOCK_UPDATE_INTERVAL + 500);
        assert_eq!(
            clear(&mut engine, Handle::RH_LOCKOUT, b"wrong"),
            Err(ClientError::Tpm(
                TpmRc::AUTH_FAIL.with(Position::session(1))
            ))
        );
        assert_eq!(
            engine.platform().saved_clock,
            NV_CLOCK_UPDATE_INTERVAL + 500
        );
        assert!(engine.platform().saved_clock_safe);
    }

    // Reload into a fresh State and verify load_nv restores owner_auth and clock.
    let mut fresh_state = State::default();
    let engine = Engine::init(&mut platform, &mut fresh_state);
    assert_eq!(engine.platform().load_calls, 2);
    assert_eq!(
        engine.state().nv.orderly.clock,
        NV_CLOCK_UPDATE_INTERVAL + 500
    );
    assert!(engine.state().nv.orderly.clock_safe);
    assert_eq!(engine.state().nv.persistent.owner_auth(), b"pw");
}

fn nv_handle(handle: Handle) -> NvHandle<'static> {
    static ZERO: [u8; 32] = [0u8; 32];
    NvHandle {
        handle,
        digest: TpmtHa::Sha256(&ZERO),
    }
}

fn define_nv_index(
    engine: &mut Engine<'_, CryptoTestPlatform>,
    auth_handle: Handle,
    nv_index: Handle,
    nt: TpmNt,
    extra_attrs: TpmaNv,
    data_size: u16,
) {
    let mut attrs = TpmaNv::from(nt) | extra_attrs;
    if auth_handle == Handle::RH_PLATFORM {
        attrs |= TpmaNv::PLATFORMCREATE;
    }
    let mut rsp = [0u8; MAX_RESPONSE_SIZE];
    run_command_with_sessions(
        &NVDefineSpace {
            auth_handle,
            auth: Tpm2bAuth::new(b"").unwrap(),
            public_info: Tpm2b(TpmsNvPublic {
                nv_index,
                name_alg: TpmiAlgHash::Sha256,
                attributes: attrs,
                auth_policy: Tpm2bDigest::new(b"").unwrap(),
                data_size,
            }),
        },
        PasswordSession::default(),
        engine,
        &mut rsp,
    )
    .unwrap();
}

#[test]
fn clear_deletes_owner_nv_indices_and_preserves_platform_indices() {
    let mut platform = CryptoTestPlatform;
    let mut state = State::default();

    let owner_locked = Handle(0x0100_0001);
    let owner_counter = Handle(0x0100_0002);
    let owner_orderly = Handle(0x0100_0003);
    let new_counter = Handle(0x0100_0004);
    let plat_ord = Handle(0x0100_0010);
    let plat_orderly = Handle(0x0100_0011);

    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];

        // 1. Owner ordinary index (written and write-locked via WRITEDEFINE).
        define_nv_index(
            &mut engine,
            Handle::RH_OWNER,
            owner_locked,
            TpmNt::Ordinary,
            TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::WRITEDEFINE,
            12,
        );
        run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(owner_locked),
                data: Tpm2bMaxNvBuffer::new(b"owner-secret").unwrap(),
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        run_command_with_sessions(
            &NVWriteLock {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(owner_locked),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        // 2. Owner counter index incremented to 5.
        define_nv_index(
            &mut engine,
            Handle::RH_OWNER,
            owner_counter,
            TpmNt::Counter,
            TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
            8,
        );
        for _ in 0..5 {
            run_command_with_sessions(
                &NVIncrement {
                    auth_handle: EntityHandle::OWNER,
                    nv_index: nv_handle(owner_counter),
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp,
            )
            .unwrap();
        }

        // 3. Owner orderly ordinary index.
        define_nv_index(
            &mut engine,
            Handle::RH_OWNER,
            owner_orderly,
            TpmNt::Ordinary,
            TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD | TpmaNv::ORDERLY,
            11,
        );
        run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(owner_orderly),
                data: Tpm2bMaxNvBuffer::new(b"orderly-own").unwrap(),
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        // 4. Platform-created ordinary index.
        define_nv_index(
            &mut engine,
            Handle::RH_PLATFORM,
            plat_ord,
            TpmNt::Ordinary,
            TpmaNv::PPWRITE | TpmaNv::PPREAD,
            9,
        );
        run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::PLATFORM,
                nv_index: nv_handle(plat_ord),
                data: Tpm2bMaxNvBuffer::new(b"plat-keep").unwrap(),
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        // 5. Platform-created orderly index.
        define_nv_index(
            &mut engine,
            Handle::RH_PLATFORM,
            plat_orderly,
            TpmNt::Ordinary,
            TpmaNv::PPWRITE | TpmaNv::PPREAD | TpmaNv::ORDERLY,
            8,
        );
        run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::PLATFORM,
                nv_index: nv_handle(plat_orderly),
                data: Tpm2bMaxNvBuffer::new(b"plat-ord").unwrap(),
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        // Disable both `sh_enable` and `ph_enable_nv` before `TPM2_Clear` to
        // verify Owner indices are still deleted and Platform indices are
        // still skipped without triggering `TPM_RC_HANDLE`.
        engine.state_mut().nv.clear.sh_enable = false;
        engine.state_mut().nv.clear.ph_enable_nv = false;

        clear(&mut engine, Handle::RH_LOCKOUT, b"").unwrap();
        assert!(engine.state().nv.clear.sh_enable);
        engine.state_mut().nv.clear.ph_enable_nv = true;

        // Every Owner NV index was deleted.
        for deleted in [owner_locked, owner_counter, owner_orderly] {
            assert_eq!(
                run_command(
                    &NVReadPublic {
                        nv_index: nv_handle(deleted),
                    },
                    &mut engine,
                    &mut rsp,
                )
                .unwrap_err(),
                ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1)))
            );
        }

        // Deleting the written Owner counter advanced `max_counter`, so a new
        // counter starts strictly above 5.
        assert_eq!(engine.state().nv.persistent.max_counter, 5);
        define_nv_index(
            &mut engine,
            Handle::RH_OWNER,
            new_counter,
            TpmNt::Counter,
            TpmaNv::OWNERWRITE | TpmaNv::OWNERREAD,
            8,
        );
        run_command_with_sessions(
            &NVIncrement {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(new_counter),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let ctr_rsp = run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::OWNER,
                nv_index: nv_handle(new_counter),
                size: 8,
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert_eq!(
            u64::from_be_bytes(ctr_rsp.data.as_slice().try_into().unwrap()),
            6
        );

        // Both Platform-created indices and their payloads remain intact.
        let p1 = run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::PLATFORM,
                nv_index: nv_handle(plat_ord),
                size: 9,
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert_eq!(p1.data.as_slice(), b"plat-keep");
        let p2 = run_command_with_sessions(
            &NVRead {
                auth_handle: EntityHandle::PLATFORM,
                nv_index: nv_handle(plat_orderly),
                size: 8,
                offset: 0,
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert_eq!(p2.data.as_slice(), b"plat-ord");
    }

    // Unorderly reset + Startup(Clear): `orderly_ram::restore` succeeds cleanly,
    // deleted Owner orderly index does not return, and Platform orderly index persists.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];

        assert_eq!(
            run_command(
                &NVReadPublic {
                    nv_index: nv_handle(owner_orderly),
                },
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::HANDLE.with(Position::handle(1)))
        );
        assert!(
            run_command(
                &NVReadPublic {
                    nv_index: nv_handle(plat_orderly),
                },
                &mut engine,
                &mut rsp,
            )
            .is_ok()
        );
    }
}

#[test]
fn persistent_data_provision_draws_sp_seed_and_propagates_rng_error() {
    struct FailingRng {
        fail_on_call: usize,
        calls: usize,
        next: u8,
    }

    impl Rng for FailingRng {
        fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
            let call = self.calls;
            self.calls += 1;
            if call == self.fail_on_call {
                return Err(CryptoError::Internal);
            }
            for byte in out {
                self.next = self.next.wrapping_add(1);
                *byte = self.next ^ (call as u8).wrapping_mul(0x37);
            }
            Ok(())
        }

        fn stir_bytes(&mut self, _data: &[u8]) -> Result<(), CryptoError> {
            Ok(())
        }
    }

    // Failure on any of the 6 secret draws (sp_seed, ep_seed, pp_seed,
    // sh_proof, eh_proof, ph_proof) must propagate the RNG error.
    for fail_on_call in 0..6 {
        let mut rng = FailingRng {
            fail_on_call,
            calls: 0,
            next: 0,
        };
        assert!(matches!(
            PersistentData::provision(&mut rng),
            Err(CryptoError::Internal)
        ));
    }

    // Succeeding draw initializes all six secrets to non-zero, pairwise distinct values.
    let mut rng = FailingRng {
        fail_on_call: usize::MAX,
        calls: 0,
        next: 0,
    };
    let pd = PersistentData::provision(&mut rng).unwrap();
    assert_eq!(rng.calls, 6);
    let secrets: [&[u8]; 6] = [
        &pd.sp_seed,
        &pd.ep_seed,
        &pd.pp_seed,
        &pd.sh_proof,
        &pd.eh_proof,
        &pd.ph_proof,
    ];
    for (i, a) in secrets.iter().enumerate() {
        assert_ne!(*a, &[0u8; PRIMARY_SEED_SIZE][..]);
        for b in &secrets[i + 1..] {
            assert_ne!(a, b);
        }
    }
    assert_eq!(pd.failed_tries, 0);
    assert_eq!(pd.max_tries, DEFAULT_MAX_TRIES);
    assert_eq!(pd.recovery_time, DEFAULT_RECOVERY_TIME);
    assert_eq!(pd.lockout_recovery, DEFAULT_LOCKOUT_RECOVERY);
    assert!(pd.lockout_auth_enabled);
}

/// Regression test for TPM 2.0 Part 1 §16.8, Part 3 §5.6 item 3, and Part 3 §25:
/// verifies dictionary-attack failure counting, NV persistence on `AUTH_FAIL`,
/// `TPM_RC_LOCKOUT` enforcement across objects, NV indices, and `TPM_RH_LOCKOUT`,
/// `NO_DA` exemption, live `TPM2_GetCapability` DA properties and `IN_LOCKOUT`,
/// time-based self-healing, `TPM2_DictionaryAttackLockReset`,
/// `TPM2_DictionaryAttackParameters`, `TPM2_Clear` reset, and disorderly shutdown
/// penalties.
#[test]
fn dictionary_attack_lockout_self_heal_and_commands() {
    #[derive(Default)]
    struct DaPlatform {
        now_ms: Cell<u64>,
        store_calls: usize,
        saved_failed_tries: u32,
        saved_lockout_enabled: bool,
    }

    impl Platform for DaPlatform {
        type Crypto = CryptoBackend;
        type IndexData = TestIndexData;
        type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 4>;
        type SessionSlots = FixedSlots<Session, 4>;
        type PcrState = ();

        fn reseed(&mut self, _rng: &mut <Self::Crypto as Random>::Rng) -> Result<(), CryptoError> {
            Ok(())
        }

        fn time_ms(&self) -> u64 {
            self.now_ms.get()
        }

        fn store_nv(&mut self, nv: &Nv<Self>) -> Result<(), StorageError> {
            self.store_calls += 1;
            self.saved_failed_tries = nv.persistent.failed_tries;
            self.saved_lockout_enabled = nv.persistent.lockout_auth_enabled;
            Ok(())
        }

        fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
            Ok(())
        }
    }

    let read_da_caps =
        |engine: &mut Engine<'_, DaPlatform>| -> (TpmaPermanent, u32, u32, u32, u32) {
            let mut rsp = [0u8; MAX_RESPONSE_SIZE];
            let out = run_command(
                &GetCapability {
                    capability: TpmCap::TPMProperties,
                    property: u32::from(TpmPt::Permanent),
                    property_count: 64,
                },
                engine,
                &mut rsp,
            )
            .unwrap();
            let TpmsCapabilityData::TpmProperties(props) = out.capability_data else {
                panic!("expected TpmProperties");
            };
            let get_pt = |pt: TpmPt| {
                props
                    .as_slice()
                    .iter()
                    .find(|p| p.property == pt)
                    .map(|p| p.value)
                    .unwrap()
            };
            (
                TpmaPermanent::from_bits_truncate(get_pt(TpmPt::Permanent)),
                get_pt(TpmPt::LockoutCounter),
                get_pt(TpmPt::MaxAuthFail),
                get_pt(TpmPt::LockoutInterval),
                get_pt(TpmPt::LockoutRecovery),
            )
        };

    let mut platform = DaPlatform::default();
    let mut state = State::default();

    let make_sealed = |handle: Handle, attrs: TpmaObject, auth: &[u8], data: &[u8]| LoadedObject {
        handle,
        hierarchy: Handle::RH_OWNER,
        object_attributes: attrs,
        name_alg: TpmiAlgHash::Sha256,
        name: NameBuf::Empty,
        qualified_name: NameBuf::Empty,
        auth_value: AuthBuf::from_slice(auth).unwrap(),
        auth_policy: Default::default(),
        seed_value: Default::default(),
        st_clear: false,
        is_external: false,
        is_evict_copy: false,
        sequence: None,
        key: ObjectKey::KeyedHash {
            scheme: None,
            unique: Default::default(),
            secret: Some(KeyedHashSecret::new(data).unwrap()),
        },
    };

    let da_obj = Handle(0x8000_0001);
    let noda_obj = Handle(0x8000_0002);
    let da_nv = Handle(0x0100_0081);

    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        assert_eq!(engine.state().nv.persistent.failed_tries, 0);
        assert_eq!(engine.state().nv.persistent.max_tries, DEFAULT_MAX_TRIES);

        let (perm, counter, max_fail, interval, recovery) = read_da_caps(&mut engine);
        assert!(!perm.contains(TpmaPermanent::IN_LOCKOUT));
        assert_eq!(counter, 0);
        assert_eq!(max_fail, DEFAULT_MAX_TRIES);
        assert_eq!(interval, DEFAULT_RECOVERY_TIME);
        assert_eq!(recovery, DEFAULT_LOCKOUT_RECOVERY);

        hierarchy_change_auth(&mut engine, Handle::RH_LOCKOUT, b"", b"lockpw").unwrap();

        engine
            .state_mut()
            .objects
            .insert(make_sealed(
                da_obj,
                TpmaObject::USER_WITH_AUTH,
                b"pin",
                b"sealed-secret",
            ))
            .unwrap();
        engine
            .state_mut()
            .objects
            .insert(make_sealed(
                noda_obj,
                TpmaObject::USER_WITH_AUTH | TpmaObject::NO_DA,
                b"noda",
                b"exempt-secret",
            ))
            .unwrap();

        let mut rsp = [0u8; MAX_RESPONSE_SIZE];

        // 1. Three bad passwords on DA-protected object increment & persist
        //    `failed_tries` to `max_tries = 3`.
        for expected_tries in 1..=DEFAULT_MAX_TRIES {
            let prev_stores = engine.platform().store_calls;
            let err = run_command_with_sessions(
                &Unseal {
                    item_handle: ObjectHandle {
                        handle: da_obj,
                        digest: None,
                    },
                },
                PasswordSession::new(b"wrong").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err();
            assert_eq!(
                err,
                ClientError::Tpm(TpmRc::AUTH_FAIL.with(Position::session(1)))
            );
            assert_eq!(engine.state().nv.persistent.failed_tries, expected_tries);
            assert_eq!(engine.platform().store_calls, prev_stores + 1);
            assert_eq!(engine.platform().saved_failed_tries, expected_tries);
        }

        // `GetCapability` reflects `LockoutCounter == 3` and `IN_LOCKOUT` SET.
        let (perm, counter, ..) = read_da_caps(&mut engine);
        assert!(perm.contains(TpmaPermanent::IN_LOCKOUT));
        assert_eq!(counter, DEFAULT_MAX_TRIES);

        // 2. Once `failed_tries == max_tries`, even the CORRECT password is
        //    rejected with `TPM_RC_LOCKOUT`.
        let err = run_command_with_sessions(
            &Unseal {
                item_handle: ObjectHandle {
                    handle: da_obj,
                    digest: None,
                },
            },
            PasswordSession::new(b"pin").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::LOCKOUT));

        // 3. `NO_DA` objects remain usable during lockout (and return BAD_AUTH on failure).
        let err = run_command_with_sessions(
            &Unseal {
                item_handle: ObjectHandle {
                    handle: noda_obj,
                    digest: None,
                },
            },
            PasswordSession::new(b"wrong").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::BAD_AUTH.with(Position::session(1)))
        );
        let unsealed = run_command_with_sessions(
            &Unseal {
                item_handle: ObjectHandle {
                    handle: noda_obj,
                    digest: None,
                },
            },
            PasswordSession::new(b"noda").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert_eq!(unsealed.out_data.as_slice(), b"exempt-secret");

        // 4. `TPM2_DictionaryAttackLockReset` clears `failed_tries`, restoring access.
        run_command_with_sessions(
            &DictionaryAttackLockReset {
                lock_handle: Handle::RH_LOCKOUT,
            },
            PasswordSession::new(b"lockpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert_eq!(engine.state().nv.persistent.failed_tries, 0);
        let (perm, counter, ..) = read_da_caps(&mut engine);
        assert!(!perm.contains(TpmaPermanent::IN_LOCKOUT));
        assert_eq!(counter, 0);

        let unsealed = run_command_with_sessions(
            &Unseal {
                item_handle: ObjectHandle {
                    handle: da_obj,
                    digest: None,
                },
            },
            PasswordSession::new(b"pin").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert_eq!(unsealed.out_data.as_slice(), b"sealed-secret");

        // 5. NV index DA lockout and time-based self-healing (`recoveryTime`).
        run_command_with_sessions(
            &NVDefineSpace {
                auth_handle: Handle::RH_OWNER,
                auth: Tpm2bAuth::new(b"nvpw").unwrap(),
                public_info: Tpm2b(TpmsNvPublic {
                    nv_index: da_nv,
                    name_alg: TpmiAlgHash::Sha256,
                    attributes: TpmaNv::AUTHWRITE | TpmaNv::AUTHREAD,
                    auth_policy: Tpm2bDigest::default(),
                    data_size: 4,
                }),
            },
            PasswordSession::default(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();

        for _ in 0..DEFAULT_MAX_TRIES {
            let err = run_command_with_sessions(
                &NVWrite {
                    auth_handle: EntityHandle::Handle(da_nv),
                    nv_index: nv_handle(da_nv),
                    data: Tpm2bMaxNvBuffer::new(b"1234").unwrap(),
                    offset: 0,
                },
                PasswordSession::new(b"bad").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err();
            assert_eq!(
                err,
                ClientError::Tpm(TpmRc::AUTH_FAIL.with(Position::session(1)))
            );
        }
        assert_eq!(engine.state().nv.persistent.failed_tries, 3);

        // Just before `recovery_time` elapses: still locked out.
        let recovery_ms = u64::from(DEFAULT_RECOVERY_TIME) * 1000;
        engine.platform().now_ms.set(recovery_ms - 1);
        let err = run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::Handle(da_nv),
                nv_index: nv_handle(da_nv),
                data: Tpm2bMaxNvBuffer::new(b"1234").unwrap(),
                offset: 0,
            },
            PasswordSession::new(b"nvpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err();
        assert_eq!(err, ClientError::Tpm(TpmRc::LOCKOUT));

        // Exactly at `recovery_time`: `failed_tries` decays 3 -> 2 and write succeeds.
        engine.platform().now_ms.set(recovery_ms);
        run_command_with_sessions(
            &NVWrite {
                auth_handle: EntityHandle::Handle(da_nv),
                nv_index: nv_handle(da_nv),
                data: Tpm2bMaxNvBuffer::new(b"1234").unwrap(),
                offset: 0,
            },
            PasswordSession::new(b"nvpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert_eq!(engine.state().nv.persistent.failed_tries, 2);

        // 2 more intervals decay `failed_tries` to 0.
        engine.platform().now_ms.set(recovery_ms * 3);
        let _ = read_clock(&mut engine).unwrap();
        assert_eq!(engine.state().nv.persistent.failed_tries, 0);

        // 6. `TPM_RH_LOCKOUT` failure immediately disables `lockoutAuth`, and
        //    self-heals after `lockoutRecovery` seconds.
        let t0 = engine.platform().now_ms.get();
        let err = run_command_with_sessions(
            &DictionaryAttackLockReset {
                lock_handle: Handle::RH_LOCKOUT,
            },
            PasswordSession::new(b"wrong-lock").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err();
        assert_eq!(
            err,
            ClientError::Tpm(TpmRc::AUTH_FAIL.with(Position::session(1)))
        );
        assert!(!engine.state().nv.persistent.lockout_auth_enabled);
        assert!(!engine.platform().saved_lockout_enabled);

        let lockout_ms = u64::from(DEFAULT_LOCKOUT_RECOVERY) * 1000;
        engine.platform().now_ms.set(t0 + lockout_ms - 1);
        assert_eq!(
            run_command_with_sessions(
                &DictionaryAttackLockReset {
                    lock_handle: Handle::RH_LOCKOUT,
                },
                PasswordSession::new(b"lockpw").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::LOCKOUT)
        );

        engine.platform().now_ms.set(t0 + lockout_ms);
        run_command_with_sessions(
            &DictionaryAttackLockReset {
                lock_handle: Handle::RH_LOCKOUT,
            },
            PasswordSession::new(b"lockpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        assert!(engine.state().nv.persistent.lockout_auth_enabled);

        // 7. `TPM2_DictionaryAttackParameters` updates parameters while
        //    preserving `failed_tries` (per TPM 2.0 Errata), and setting
        //    `lockout_recovery = 0` requires a reboot to recover `lockoutAuth`.
        let _ = run_command_with_sessions(
            &Unseal {
                item_handle: ObjectHandle {
                    handle: da_obj,
                    digest: None,
                },
            },
            PasswordSession::new(b"wrong").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err();
        assert_eq!(engine.state().nv.persistent.failed_tries, 1);

        run_command_with_sessions(
            &DictionaryAttackParameters {
                lock_handle: Handle::RH_LOCKOUT,
                new_max_tries: 1,
                new_recovery_time: 10,
                lockout_recovery: 0,
            },
            PasswordSession::new(b"lockpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        // `failed_tries` stays 1 -> now immediately locked out since `max_tries == 1`.
        assert_eq!(engine.state().nv.persistent.failed_tries, 1);
        let (perm, counter, max_fail, interval, recovery) = read_da_caps(&mut engine);
        assert!(perm.contains(TpmaPermanent::IN_LOCKOUT));
        assert_eq!((counter, max_fail, interval, recovery), (1, 1, 10, 0));

        assert_eq!(
            run_command_with_sessions(
                &Unseal {
                    item_handle: ObjectHandle {
                        handle: da_obj,
                        digest: None,
                    },
                },
                PasswordSession::new(b"pin").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::LOCKOUT)
        );

        // With `lockout_recovery == 0`, a wrong lockoutAuth stays locked even
        // after time advances (meanwhile `failed_tries` decays to 0 after
        // `recovery_time = 10` s), until reboot.
        let _ = run_command_with_sessions(
            &DictionaryAttackLockReset {
                lock_handle: Handle::RH_LOCKOUT,
            },
            PasswordSession::new(b"wrong-lock").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap_err();
        engine.platform().now_ms.set(t0 + lockout_ms * 10);
        assert_eq!(
            run_command_with_sessions(
                &DictionaryAttackLockReset {
                    lock_handle: Handle::RH_LOCKOUT,
                },
                PasswordSession::new(b"lockpw").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::LOCKOUT)
        );
        assert_eq!(engine.state().nv.persistent.failed_tries, 0);

        shutdown(&mut engine, TpmSu::Clear).unwrap();
    }

    // 8. Reboot after orderly shutdown re-enables `lockoutAuth` (since
    //    `lockout_recovery == 0`) without incrementing `failed_tries`.
    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        assert!(engine.state().nv.persistent.lockout_auth_enabled);
        assert_eq!(engine.state().nv.persistent.failed_tries, 0);

        // Raise `max_tries` to 5, then do a disorderly reset (no `Shutdown`)
        // to verify disorderly-shutdown DA penalty (`failed_tries` 0 -> 1).
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        run_command_with_sessions(
            &DictionaryAttackParameters {
                lock_handle: Handle::RH_LOCKOUT,
                new_max_tries: 5,
                new_recovery_time: 100,
                lockout_recovery: 100,
            },
            PasswordSession::new(b"lockpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
    }

    {
        let mut engine = Engine::init(&mut platform, &mut state);
        startup(&mut engine, TpmSu::Clear).unwrap();
        assert_eq!(engine.state().nv.persistent.failed_tries, 1);

        // `recovery_time == 0` disables DA and clears `failed_tries` on next command.
        let mut rsp = [0u8; MAX_RESPONSE_SIZE];
        run_command_with_sessions(
            &DictionaryAttackParameters {
                lock_handle: Handle::RH_LOCKOUT,
                new_max_tries: 3,
                new_recovery_time: 0,
                lockout_recovery: 100,
            },
            PasswordSession::new(b"lockpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let _ = read_clock(&mut engine).unwrap();
        assert_eq!(engine.state().nv.persistent.failed_tries, 0);

        // Invalid handle (`RH_OWNER`) -> `VALUE + H1`, missing session -> `AUTH_MISSING`.
        assert_eq!(
            run_command_with_sessions(
                &DictionaryAttackLockReset {
                    lock_handle: Handle::RH_OWNER,
                },
                PasswordSession::default(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::VALUE.with(Position::handle(1)))
        );
        assert_eq!(
            run_command(
                &DictionaryAttackParameters {
                    lock_handle: Handle::RH_LOCKOUT,
                    new_max_tries: 3,
                    new_recovery_time: 1000,
                    lockout_recovery: 1000,
                },
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::AUTH_MISSING)
        );

        // `new_max_tries == 0` puts DA entities in lockout (`IN_LOCKOUT` SET)
        // even when `failed_tries == 0` and `new_recovery_time == 0`.
        run_command_with_sessions(
            &DictionaryAttackParameters {
                lock_handle: Handle::RH_LOCKOUT,
                new_max_tries: 0,
                new_recovery_time: 0,
                lockout_recovery: 100,
            },
            PasswordSession::new(b"lockpw").unwrap(),
            &mut engine,
            &mut rsp,
        )
        .unwrap();
        let (perm, counter, max_fail, ..) = read_da_caps(&mut engine);
        assert!(perm.contains(TpmaPermanent::IN_LOCKOUT));
        assert_eq!((counter, max_fail), (0, 0));

        // Even while both `failed_tries >= max_tries` AND `lockout_auth_enabled == false`,
        // `TPM2_Clear(RH_PLATFORM)` bypasses DA lockout and restores all DA defaults.
        assert_eq!(
            run_command_with_sessions(
                &DictionaryAttackLockReset {
                    lock_handle: Handle::RH_LOCKOUT,
                },
                PasswordSession::new(b"wrong-lock").unwrap(),
                &mut engine,
                &mut rsp,
            )
            .unwrap_err(),
            ClientError::Tpm(TpmRc::AUTH_FAIL.with(Position::session(1)))
        );
        assert!(!engine.state().nv.persistent.lockout_auth_enabled);
        clear(&mut engine, Handle::RH_PLATFORM, b"").unwrap();
        assert_eq!(engine.state().nv.persistent.failed_tries, 0);
        assert_eq!(engine.state().nv.persistent.max_tries, DEFAULT_MAX_TRIES);
        assert_eq!(
            engine.state().nv.persistent.recovery_time,
            DEFAULT_RECOVERY_TIME
        );
        assert_eq!(
            engine.state().nv.persistent.lockout_recovery,
            DEFAULT_LOCKOUT_RECOVERY
        );
        assert!(engine.state().nv.persistent.lockout_auth_enabled);
        let (perm, counter, max_fail, interval, recovery) = read_da_caps(&mut engine);
        assert!(!perm.contains(TpmaPermanent::IN_LOCKOUT));
        assert_eq!(
            (counter, max_fail, interval, recovery),
            (
                0,
                DEFAULT_MAX_TRIES,
                DEFAULT_RECOVERY_TIME,
                DEFAULT_LOCKOUT_RECOVERY
            )
        );
    }
}
