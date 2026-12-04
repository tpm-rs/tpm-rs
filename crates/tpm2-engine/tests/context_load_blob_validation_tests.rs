//! Regression tests for `TPM2_ContextLoad` context-blob validation.
//!
//! The context blob returned by `TPM2_ContextSave` is the TCG reference's
//! `integrity (TPM2B_DIGEST) || encrypted` (no size field), where the encrypted
//! plaintext is `sequence (8 bytes, little-endian) || entity (the reference's
//! in-memory OBJECT/SEQUENCE_OBJECT/SESSION)`.
//! TPM 2.0 requires that:
//! - the integrity HMAC covers everything after the integrity value
//!   (Part 1, "Context Integrity Protection"), so any modification — including
//!   appended bytes — yields `TPM_RC_INTEGRITY`
//!   (Part 3, TPM2_ContextLoad);
//! - a blob too short to hold the integrity value / protected data yields
//!   `TPM_RC_SIZE` (reference implementation: `TPM_RCS_SIZE + RC_ContextLoad_context`);
//! - only inconsistencies found *after* integrity verification (a decrypted
//!   sequence fingerprint mismatch, Part 1 "Context Confidentiality
//!   Protection") are treated as a TPM failure.
//!
//! The tests left here forge blobs with the TPM's internal hierarchy proof
//! (white-box); the black-box tests live in
//! `testing/src/impl_context_load_blob_validation_tests.rs`.

mod common;

use common::{
    FakePlatform, FakeStorage, FakeTimer, RealCryptoEngine, TestCryptoProvider, execute_command,
    password_auth, setup_real_crypto_tpm,
};
use tpm2::commands::{ContextLoad, ContextSave, CreatePrimary, FlushContext};
use tpm2::crypto::{CipherInput, Direction, HmacContext, SymmetricKey};
use tpm2::errors::TpmRc;
use tpm2::{
    AlgSym, Handle, PublicParmsAndId, Tpm2bAuth, Tpm2bContextData, Tpm2bDigest, Tpm2bSensitiveData,
    TpmEccCurve, TpmaObject, TpmiAlgHash, TpmsContext, TpmsEccParms, TpmsSensitiveCreate,
    TpmtEccScheme, TpmtPublic,
};

/// Offset of the encrypted context in the blob: `integrity.size (2) || integrity` (the integrity HMAC
/// uses the strongest implemented hash: 64 octets with SHA-512, 48 without; 32 with
/// `context-hash-sha256`).
const ENC_OFFSET: usize = 2 + if cfg!(feature = "context-hash-sha256") {
    32
} else {
    tpm2::TpmiAlgHash::MAX_DIGEST_BYTES
};
/// Size of the sequence fingerprint at the start of the encrypted plaintext.
const FINGERPRINT_SIZE: usize = 8;

/// Creates an ECDSA primary key under the owner hierarchy, saves its context
/// and flushes it. Returns the saved context.
fn save_object_context(tpm: &mut RealCryptoEngine<'_, '_>) -> TpmsContext<'static> {
    let create = CreatePrimary {
        primary_handle: Handle::RH_OWNER,
        in_sensitive: tpm2::Tpm2b(TpmsSensitiveCreate {
            user_auth: Tpm2bAuth::from_bytes(b"pass").unwrap(),
            data: Tpm2bSensitiveData::default(),
        }),
        in_public: tpm2::Tpm2b(TpmtPublic {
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
                    scheme: Some(TpmtEccScheme::Ecdsa(TpmiAlgHash::Sha256)),
                    curve_id: TpmEccCurve::NistP256,
                    kdf: None,
                },
                tpm2::TpmsEccPoint::default(),
            ),
        }),
        outside_info: Default::default(),
        creation_pcr: Default::default(),
    };
    let created =
        execute_command(tpm, &create, &[password_auth(b"")]).expect("CreatePrimary failed");
    let save = execute_command(
        tpm,
        &ContextSave {
            save_handle: created.object_handle,
        },
        &[],
    )
    .expect("ContextSave failed");
    flush(tpm, created.object_handle);
    save.context
}

fn flush(tpm: &mut RealCryptoEngine<'_, '_>, handle: Handle) {
    execute_command(
        tpm,
        &FlushContext {
            flush_handle: handle,
        },
        &[],
    )
    .expect("FlushContext failed");
}

fn load(tpm: &mut RealCryptoEngine<'_, '_>, context: TpmsContext<'static>) -> Result<Handle, u32> {
    execute_command(tpm, &ContextLoad { context }, &[]).map(|rsp| rsp.loaded_handle)
}

/// Returns `context` with its blob replaced by `blob`.
fn with_blob(context: TpmsContext<'static>, blob: Vec<u8>) -> TpmsContext<'static> {
    let mut context = context;
    context.context_blob = Tpm2bContextData::from_bytes(Vec::leak(blob)).unwrap();
    context
}

macro_rules! setup {
    ($tpm:ident) => {
        let mut crypto = common::test_crypto();
        let mut storage = FakeStorage::default();
        let mut timer = FakeTimer;
        let mut platform = FakePlatform::new(&mut crypto, &mut timer);
        let mut state = tpm2_engine::State::new(&mut storage);
        let mut $tpm = setup_real_crypto_tpm(&mut platform, &mut state);
    };
}

/// Recomputes the context integrity HMAC over `enc_context` (white-box: uses
/// the owner hierarchy proof and `totalResetCount`).
fn forge_integrity<P: tpm2_engine::Platform>(
    gs: &tpm2_engine::State<P>,
    context: &TpmsContext<'_>,
    enc_context: &[u8],
) -> Vec<u8> {
    let proof = &gs.nv.persistent.sh_proof[..gs.nv.persistent.sh_proof_size as usize];
    let mut hmac =
        HmacContext::<TestCryptoProvider>::new(common::context_integrity_hash_alg(), proof)
            .unwrap();
    hmac.update(&gs.nv.persistent.total_reset_count.to_be_bytes())
        .unwrap();
    hmac.update(&context.sequence.to_be_bytes()).unwrap();
    hmac.update(&context.saved_handle.0.to_be_bytes()).unwrap();
    hmac.update(enc_context).unwrap();
    let mut out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    hmac.finalize(&mut out).unwrap().digest().to_vec()
}

/// Builds `integrity || enc_context` with a correctly forged integrity value.
fn forge_blob<P: tpm2_engine::Platform>(
    gs: &tpm2_engine::State<P>,
    context: &TpmsContext<'_>,
    enc_context: &[u8],
) -> Vec<u8> {
    let integrity = forge_integrity(gs, context, enc_context);
    let mut blob = Vec::new();
    blob.extend_from_slice(&(integrity.len() as u16).to_be_bytes());
    blob.extend_from_slice(&integrity);
    blob.extend_from_slice(enc_context);
    blob
}

/// AES-256-CFB keystream for the context, as derived by the TPM (white-box: uses the owner
/// hierarchy proof): `KDFa(hash, proof, "CONTEXT", sequence, savedHandle, 384)` with the
/// little-endian `sequence` and `savedHandle` of the TCG reference.
fn context_cfb<P: tpm2_engine::Platform>(
    gs: &tpm2_engine::State<P>,
    context: &TpmsContext<'_>,
    data: &mut [u8],
    encrypt: bool,
) {
    let proof = &gs.nv.persistent.sh_proof[..gs.nv.persistent.sh_proof_size as usize];
    let mut key_iv = [0u8; 48];
    tpm2::crypto::kdfa_bits::<TestCryptoProvider>(
        common::context_integrity_hash_alg(),
        proof,
        b"CONTEXT",
        (
            &context.sequence.to_le_bytes(),
            &context.saved_handle.0.to_le_bytes(),
        ),
        384,
        &mut key_iv,
    )
    .unwrap();
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&key_iv[32..]);
    let key = SymmetricKey::new(AlgSym::Aes256, &key_iv[..32]).unwrap();
    let dir = if encrypt {
        Direction::Encrypt
    } else {
        Direction::Decrypt
    };
    let input = CipherInput::new(tpm2::TpmiAlgCipherMode::Cfb, &mut iv, data).unwrap();
    key.crypt::<TestCryptoProvider>(dir, input).unwrap();
}

/// The integrity value is genuine (white-box forged with the hierarchy proof) and the
/// fingerprint matches, but the decrypted `OBJECT` is not one this TPM can load (an unknown
/// public area type): an authentic blob that is not a valid context is rejected like an
/// unauthentic one (`TPM_RC_INTEGRITY + P1`); only the fingerprint check is a TPM failure (TPM 2.0
/// Part 3, TPM2_ContextLoad: "The TPM shall perform a check on the decrypted context as described
/// in the \"Context Confidentiality Protection\" clause of TPM 2.0 Part 1 and enter failure mode
/// if the check fails.").
#[test]
fn context_load_malformed_object_behind_valid_integrity_is_integrity_error() {
    setup!(tpm);
    let context = save_object_context(&mut tpm);
    let blob = context.context_blob.get_buffer();
    let mut plaintext = blob[ENC_OFFSET..].to_vec();
    context_cfb(tpm.state(), &context, &mut plaintext, false);
    // `OBJECT.publicArea.type` (after the fingerprint and the 4-octet attributes).
    plaintext[FINGERPRINT_SIZE + 4..FINGERPRINT_SIZE + 6].copy_from_slice(&0x4242u16.to_le_bytes());
    context_cfb(tpm.state(), &context, &mut plaintext, true);
    let forged = forge_blob(tpm.state(), &context, &plaintext);
    assert_eq!(
        load(&mut tpm, with_blob(context, forged)),
        Err(TpmRc::INTEGRITY
            .with(tpm2::errors::Position::parameter(1))
            .get())
    );
}

/// The integrity value is genuine but the decrypted sequence fingerprint does
/// not match `context.sequence`: the TPM must treat this as a failure
/// (Part 1, "Context Confidentiality Protection").
#[test]
fn context_load_fingerprint_mismatch_is_failure() {
    setup!(tpm);
    let context = save_object_context(&mut tpm);
    let blob = context.context_blob.get_buffer();
    let mut plaintext = blob[ENC_OFFSET..].to_vec();
    context_cfb(tpm.state(), &context, &mut plaintext, false);
    assert_eq!(
        plaintext[..FINGERPRINT_SIZE],
        context.sequence.to_le_bytes(),
        "ContextSave must prepend the (little-endian) sequence fingerprint"
    );
    plaintext[FINGERPRINT_SIZE - 1] ^= 0x01;
    context_cfb(tpm.state(), &context, &mut plaintext, true);

    let forged = forge_blob(tpm.state(), &context, &plaintext);
    assert_eq!(
        load(&mut tpm, with_blob(context, forged)),
        Err(TpmRc::FAILURE.get())
    );
}

/// Sanity check for the forging helpers: re-forging an unmodified blob yields
/// the original blob, which loads.
#[test]
fn context_load_forged_unmodified_blob_loads() {
    setup!(tpm);
    let context = save_object_context(&mut tpm);
    let blob = context.context_blob.get_buffer().to_vec();
    let forged = forge_blob(tpm.state(), &context, &blob[ENC_OFFSET..]);
    assert_eq!(forged, blob);
    load(&mut tpm, with_blob(context, forged)).expect("ContextLoad failed");
}
