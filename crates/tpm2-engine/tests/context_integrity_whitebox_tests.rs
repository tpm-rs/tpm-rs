//! White-box test for the `TPM2_ContextSave` integrity HMAC.
//!
//! Moved from the black-box `testing` crate: recomputing the HMAC requires the
//! TPM-internal hierarchy proof and `totalResetCount`, which are only reachable
//! through [`tpm2_engine::State`].

mod common;

use common::{
    FakePlatform, FakeStorage, FakeTimer, TestCryptoProvider, execute_command, password_auth,
    setup_real_crypto_tpm,
};
use tpm2::commands::{ContextSave, CreatePrimary};
use tpm2::{
    Handle, PublicParmsAndId, Tpm2bAuth, Tpm2bDigest, Tpm2bEccParameter, Tpm2bSensitiveData,
    TpmEccCurve, TpmaObject, TpmiAlgHash, TpmsEccParms, TpmsEccPoint, TpmsSchemeEcdaa,
    TpmsSensitiveCreate, TpmtEccScheme, TpmtPublic, Unmarshal,
};

/// The integrity value of a saved context must be
/// `HMAC_SHA512(hProof, totalResetCount || sequence || savedHandle || encContext)`,
/// where `encContext` is every octet of the blob after the integrity value (the TCG
/// reference's context has no size field there) (TPM 2.0 Part 1, "Context Integrity
/// Protection"), keyed with the proof of the hierarchy the object belongs to (here: the
/// owner/storage hierarchy).
#[test]
fn test_context_save_kdfa_bug() {
    let mut crypto = common::test_crypto();
    let mut storage = FakeStorage::default();
    let mut timer = FakeTimer;
    let mut platform = FakePlatform::new(&mut crypto, &mut timer);
    let mut state = tpm2_engine::State::new(&mut storage);
    let mut tpm = setup_real_crypto_tpm(&mut platform, &mut state);

    let in_sensitive = tpm2::Tpm2b(TpmsSensitiveCreate {
        user_auth: Tpm2bAuth::from_bytes(b"pass").unwrap(),
        data: Tpm2bSensitiveData::default(),
    });
    let in_public = tpm2::Tpm2b(TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::SIGN_ENCRYPT,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Ecc(
            TpmsEccParms {
                symmetric: None,
                scheme: Some(TpmtEccScheme::Ecdaa(TpmsSchemeEcdaa {
                    hash_alg: TpmiAlgHash::Sha256,
                    count: 0,
                })),
                curve_id: TpmEccCurve::NistP256,
                kdf: None,
            },
            TpmsEccPoint {
                x: Tpm2bEccParameter::default(),
                y: Tpm2bEccParameter::default(),
            },
        ),
    });
    let create = CreatePrimary {
        primary_handle: Handle::RH_OWNER,
        in_sensitive,
        in_public,
        outside_info: Default::default(),
        creation_pcr: Default::default(),
    };
    let create_resp =
        execute_command(&mut tpm, &create, &[password_auth(b"")]).expect("CreatePrimary failed");

    let save_resp = execute_command(
        &mut tpm,
        &ContextSave {
            save_handle: create_resp.object_handle,
        },
        &[],
    )
    .expect("ContextSave failed");
    let context = save_resp.context;
    assert_eq!(context.hierarchy, Handle::RH_OWNER);

    let blob = context.context_blob.get_buffer();
    let mut unmarshal_blob = blob;
    let integrity = tpm2::Tpm2bDigest::unmarshal(&mut unmarshal_blob).unwrap();
    // encContext: every byte after the integrity value.
    let enc_context = unmarshal_blob;

    let proof =
        &tpm.state().nv.persistent.sh_proof[..tpm.state().nv.persistent.sh_proof_size as usize];
    // CONTEXT_INTEGRITY_HASH_ALG: the strongest implemented hash (Part 1, "Context Integrity
    // Protection"), or SHA-256 with `context-hash-sha256`.
    let mut hmac = tpm2::crypto::HmacContext::<TestCryptoProvider>::new(
        common::context_integrity_hash_alg(),
        proof,
    )
    .unwrap();
    hmac.update(&tpm.state().nv.persistent.total_reset_count.to_be_bytes())
        .unwrap();
    hmac.update(&context.sequence.to_be_bytes()).unwrap();
    hmac.update(&context.saved_handle.0.to_be_bytes()).unwrap();
    hmac.update(enc_context).unwrap();
    let mut mac_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let mac = hmac.finalize(&mut mac_buf).unwrap();

    assert_eq!(
        mac.digest(),
        integrity.get_buffer(),
        "ContextSave HMAC must match TCG spec (proof key + totalResetCount + sequence + savedHandle + encContext)"
    );
}
