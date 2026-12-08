mod common;

use common::FakePlatform;
use common::{FakeCrypto, FakeStorage, FakeTimer};
use tpm2::Handle;
use tpm2::TpmiAlgHash;
use tpm2_engine::{Engine, MAX_RESPONSE_SIZE, State};

#[test]
fn test_hcrtm_pre_startup_sequence_and_slot_eviction() {
    let mut crypto = FakeCrypto;
    let mut storage = FakeStorage::default();
    let mut timer = FakeTimer::new();
    let mut platform = FakePlatform::new(&mut crypto, &mut timer);
    let mut state = State::new(&mut storage);
    let mut tpm = Engine::init(&mut platform, &mut state);
    tpm.init_storage();
    tpm.state_mut().nv_available = true;
    tpm.state_mut().locality = 0;
    tpm.state_mut().g_nv_ok = true;
    tpm.state_mut().ph_enable = true;

    // Fill all 3 sequence/transient slots before starting H-CRTM sequence
    for (i, slot) in tpm
        .state_mut()
        .active_sequences
        .iter_mut()
        .enumerate()
        .take(3)
    {
        *slot = Some(tpm2_engine::ActiveSequence::new(
            0x8000_0000 | (i as u32),
            tpm2::Tpm2bAuth::default(),
            tpm2_engine::SequenceType::Event,
        ));
    }

    // 1. Pre-startup _TPM_Hash_Start must evict slot 0 (0x80000000) and succeed
    assert!(tpm.hash_start());
    assert_eq!(tpm.state().drtm_handle, 0x80000000);

    // 2. Feed H-CRTM data
    let hcrtm_data = b"H-CRTM Bootloader Measurement";
    assert!(tpm.hash_data(hcrtm_data));

    // 3. Complete H-CRTM before TPM2_Startup
    assert!(tpm.hash_end());
    assert!(tpm.state().drtm_pre_startup);
    assert_eq!(tpm.state().drtm_handle, Handle::RH_UNASSIGNED.0);

    // Expected PCR 0 before and after Startup(CLEAR): Hash(0x00..04 || Hash(hcrtm_data))
    use tpm2_engine::hash_state::StreamingHashState;
    let mut h_payload = StreamingHashState::new(TpmiAlgHash::Sha256);
    h_payload.update(hcrtm_data);
    let (digest, _) = h_payload.finalize();

    let mut initial_pcr0 = [0u8; 32];
    initial_pcr0[31] = 4;
    let mut h_pcr0 = StreamingHashState::new(TpmiAlgHash::Sha256);
    h_pcr0.update(&initial_pcr0);
    h_pcr0.update(&digest[..32]);
    let (expected_pcr0, _) = h_pcr0.finalize();
    assert_eq!(tpm.state().pcrs.sha256[0], expected_pcr0[..32]);

    // 4. Issue TPM2_Startup(CLEAR) and verify PCR 0 is preserved
    let startup_req = [
        0x80, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x01, 0x44, 0x00, 0x00,
    ];
    let mut resp = [0u8; MAX_RESPONSE_SIZE];
    tpm.execute_command(tpm2::Locality::ZERO, &startup_req, &mut resp);
    assert_eq!(u32::from_be_bytes(resp[6..10].try_into().unwrap()), 0);
    assert_eq!(tpm.state().pcrs.sha256[0], expected_pcr0[..32]);
}
