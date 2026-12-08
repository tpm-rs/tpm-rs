use common::marshal_to_slice;
use tpm2::errors::{Position, TpmRc};

use tpm2::Unmarshal;
use tpm2::commands::UnmarshalResponse;
mod common;

use common::FakePlatform;
use common::{FakeCrypto, FakeStorage, FakeTimer};
use tpm2_engine::handler::TransientObject;
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, State};

#[test]
fn test_context_save_load_uses_hierarchy_proof_and_ignores_sp_seed() {
    let mut crypto = FakeCrypto;
    let mut storage = FakeStorage::default();
    let mut timer = FakeTimer;
    let mut platform = FakePlatform::new(&mut crypto, &mut timer);
    let mut state = State::new(&mut storage);
    let mut tpm = Engine::init(&mut platform, &mut state);
    tpm.init_storage();
    tpm.state_mut().nv_available = true;
    tpm.state_mut().initialized = true;
    tpm.state_mut().nv.persistent.sh_proof = [0x42; 64];
    tpm.state_mut().nv.persistent.sh_proof_size = 64;

    let handle: u32 = 0x80000001;
    let mut tpmt_public_buf = [0u8; 1024];
    tpmt_public_buf[0] = 0x00;
    tpmt_public_buf[1] = 0x08;
    tpmt_public_buf[2] = 0x00;
    tpmt_public_buf[3] = 0x0B;
    tpmt_public_buf[10] = 0x00;
    tpmt_public_buf[11] = 0x10;

    tpm.state_mut().transient_objects[0] = Some(TransientObject {
        handle,
        seed: [0u8; 64],
        seed_len: 32,
        external: false,
        public_only: false,
        name: Default::default(),
        auth: (tpm2::Tpm2bAuth::default()).into(),
        public: (tpm2::TpmtPublic::unmarshal(&mut (&tpmt_public_buf[..])).unwrap()).into(),
        private: [0u8; tpm2_engine::handler::MAX_PRIVATE_KEY_SIZE],
        private_len: 0,
        qualified_name: Default::default(),
        hierarchy: 0x40000001, // RH_OWNER
        st_clear: false,
    });

    let mut req1 = [0u8; 14];
    marshal_to_slice(&(0x8001u16), &mut req1[0..2]);
    marshal_to_slice(&(14u32), &mut req1[2..6]);
    marshal_to_slice(&(0x162u32), &mut req1[6..10]);
    marshal_to_slice(&(handle), &mut req1[10..14]);

    let mut rsp1 = [0u8; MAX_RESPONSE_SIZE];
    let rsp1_len = tpm
        .execute_command(tpm2::Locality::ZERO, &req1[..], &mut rsp1)
        .len();
    assert_eq!(u32::from_be_bytes([rsp1[6], rsp1[7], rsp1[8], rsp1[9]]), 0);

    let mut unmarshal_buf = &rsp1[10..rsp1_len];
    let rsp1_parsed =
        <tpm2::commands::ContextSave as tpm2::commands::Command>::Response::unmarshal(
            (),
            &mut unmarshal_buf,
        )
        .unwrap();

    // Mutate sp_seed completely: ContextLoad should still succeed since proof is used instead of sp_seed
    tpm.state_mut().nv.persistent.sp_seed = [0xFF; 64];

    let req2_cmd = tpm2::commands::ContextLoad {
        context: rsp1_parsed.context,
    };
    let mut req2 = [0u8; tpm2_engine::MAX_COMMAND_SIZE];
    marshal_to_slice(&(0x8001u16), &mut req2[0..2]);
    marshal_to_slice(&(0x161u32), &mut req2[6..10]);
    let parameters_len = marshal_to_slice(&(req2_cmd), &mut req2[10..]);
    let total_len2 = (10 + parameters_len) as u32;
    marshal_to_slice(&(total_len2), &mut req2[2..6]);

    let mut rsp2 = [0u8; MAX_RESPONSE_SIZE];
    tpm.execute_command(
        tpm2::Locality::ZERO,
        &req2[..total_len2 as usize],
        &mut rsp2,
    );
    let rc_success = u32::from_be_bytes([rsp2[6], rsp2[7], rsp2[8], rsp2[9]]);
    assert_eq!(
        rc_success, 0,
        "ContextLoad should succeed even if sp_seed changed"
    );

    // Mutate sh_proof: ContextLoad should fail with INTEGRITY
    tpm.state_mut().nv.persistent.sh_proof[0] ^= 0x01;
    let mut rsp3 = [0u8; MAX_RESPONSE_SIZE];
    tpm.execute_command(
        tpm2::Locality::ZERO,
        &req2[..total_len2 as usize],
        &mut rsp3,
    );
    let rc_fail = u32::from_be_bytes([rsp3[6], rsp3[7], rsp3[8], rsp3[9]]);
    assert_eq!(
        rc_fail,
        // C: TPM_RCS_INTEGRITY + RC_ContextLoad_context (0x1DF), ContextLoad.c:76.
        TpmRc::INTEGRITY.with(Position::parameter(1)).get(),
        "ContextLoad must fail when hierarchy proof changes"
    );
}
