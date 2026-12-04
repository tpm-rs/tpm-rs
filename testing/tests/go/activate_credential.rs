#![forbid(unsafe_code)]
// Ported from go-tpm/tpm2/test/activate_credential_test.go

use crate::_common::{ClientCrypto, client_ecc_key, client_ecc_mul_point, client_rsa_encrypt};
use crate::audit::{SessionAuth, create_primary_pw, execute_mixed};
use crate::test_utils::{flush_context, marshal_to_slice, start_auth_session, sym_encrypt};
use testing::tpm::Tpm;
use tpm2::Handle;
use tpm2::commands::{ActivateCredential, CreatePrimary, MakeCredential, PolicySecret};
use tpm2::crypto::Rng;
use tpm2::crypto::{RsaEncryptScheme, kdfa_bits};
use tpm2::{
    AlgSym, PublicParmsAndId, Tpm2bAuth, Tpm2bDigest, Tpm2bEccParameter, Tpm2bEncryptedSecret,
    Tpm2bIdObject, Tpm2bNonce, Tpm2bPublicKeyRsa, Tpm2bSensitiveData, TpmSe, TpmaObject,
    TpmiAlgCipherMode, TpmiAlgHash, TpmiAlgSymMode, TpmiRsaKeyBits, TpmsEccParms, TpmsEccPoint,
    TpmsRsaParms, TpmsSensitiveCreate, TpmtPublic, TpmtSymDefObject,
};
use tpm2_platform_linux::LinuxRng;

/// Returns go-tpm's `ECCEKTemplate`: the TCG reference ECC-P256 EK template
/// (SHA-256 name algorithm, PolicyA auth policy, zero-filled 32-byte unique).
fn get_ecc_ek_template() -> TpmtPublic<'static> {
    TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::ADMIN_WITH_POLICY
            | TpmaObject::RESTRICTED
            | TpmaObject::DECRYPT,
        auth_policy: Tpm2bDigest::from_bytes(&[
            // PolicyA SHA256 value from TCG EK Profile
            0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xB3, 0xF8, 0x1A, 0x90, 0xCC, 0x8D, 0x46, 0xA5,
            0xD7, 0x24, 0xFD, 0x52, 0xD7, 0x6E, 0x06, 0x52, 0x0B, 0x64, 0xF2, 0xA1, 0xDA, 0x1B,
            0x33, 0x14, 0x69, 0xAA,
        ])
        .unwrap(),
        parms_and_id: PublicParmsAndId::Ecc(
            TpmsEccParms {
                symmetric: Some(TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                }),
                scheme: None,
                curve_id: tpm2::TpmEccCurve::NistP256,
                kdf: None,
            },
            TpmsEccPoint {
                x: Tpm2bEccParameter::from_bytes(&[0u8; 32]).unwrap(),
                y: Tpm2bEccParameter::from_bytes(&[0u8; 32]).unwrap(),
            },
        ),
    }
}

/// Returns go-tpm's `ECCSRKTemplate`: the TCG reference ECC-P256 SRK template
/// (SHA-256 name algorithm, NoDA, zero-filled 32-byte unique).
fn get_ecc_srk_template() -> TpmtPublic<'static> {
    TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::NO_DA
            | TpmaObject::RESTRICTED
            | TpmaObject::DECRYPT,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Ecc(
            TpmsEccParms {
                symmetric: Some(TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                }),
                scheme: None,
                curve_id: tpm2::TpmEccCurve::NistP256,
                kdf: None,
            },
            TpmsEccPoint {
                x: Tpm2bEccParameter::from_bytes(&[0u8; 32]).unwrap(),
                y: Tpm2bEccParameter::from_bytes(&[0u8; 32]).unwrap(),
            },
        ),
    }
}

/// Returns go-tpm's `RSASRKTemplate`: the TCG reference RSA-2048 SRK template
/// (SHA-256 name algorithm, NoDA, zero-filled 256-byte unique).
fn get_rsa_srk_template() -> TpmtPublic<'static> {
    TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha256),
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::NO_DA
            | TpmaObject::RESTRICTED
            | TpmaObject::DECRYPT,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Rsa(
            TpmsRsaParms {
                symmetric: Some(TpmtSymDefObject {
                    alg: AlgSym::Aes128,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                }),
                scheme: None,
                key_bits: TpmiRsaKeyBits::Rsa2048,
                exponent: 0,
            },
            Tpm2bPublicKeyRsa::from_bytes(&[0u8; 256]).unwrap(),
        ),
    }
}

/// Returns the Go test's `p384Template`: an SRK-like ECDH-P384 key with a
/// SHA-384 name algorithm (different from the other keys in this test).
fn get_p384_template() -> TpmtPublic<'static> {
    TpmtPublic {
        name_alg: Some(TpmiAlgHash::Sha384),
        object_attributes: TpmaObject::FIXED_TPM
            | TpmaObject::FIXED_PARENT
            | TpmaObject::SENSITIVE_DATA_ORIGIN
            | TpmaObject::USER_WITH_AUTH
            | TpmaObject::RESTRICTED
            | TpmaObject::DECRYPT,
        auth_policy: Tpm2bDigest::default(),
        parms_and_id: PublicParmsAndId::Ecc(
            TpmsEccParms {
                symmetric: Some(TpmtSymDefObject {
                    alg: AlgSym::Aes256,
                    mode: Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)),
                }),
                scheme: None,
                curve_id: tpm2::TpmEccCurve::NistP384,
                kdf: None,
            },
            TpmsEccPoint {
                x: Tpm2bEccParameter::default(),
                y: Tpm2bEccParameter::default(),
            },
        ),
    }
}

/// Software implementation of go-tpm's `CreateCredential` (with
/// `ImportEncapsulationKey(ek_pub)`): encapsulates a seed to `ek_pub` with the
/// "IDENTITY" label, encrypts the credential as a TPM2B_DIGEST with the
/// KDFa("STORAGE") key, and computes the KDFa("INTEGRITY") HMAC over
/// `encIdentity || subject_name`.
fn create_credential_software(
    ek_pub: &TpmtPublic,
    subject_name: &[u8],
    plaintext: &[u8],
) -> (Tpm2bIdObject<'static>, Tpm2bEncryptedSecret<'static>) {
    let mut rng = LinuxRng::new();

    let name_alg = ek_pub.name_alg.unwrap();
    let digest_size = name_alg.digest_size();

    let (seed, secret) = match &ek_pub.parms_and_id {
        PublicParmsAndId::Rsa(_, pub_key) => {
            let mut seed = [0u8; 64];
            rng.fill_bytes(&mut seed[..digest_size]).unwrap();

            let scheme = RsaEncryptScheme::Oaep {
                hash: name_alg,
                label: Some(c"IDENTITY"),
            };
            let encrypted_seed =
                client_rsa_encrypt(pub_key.get_buffer(), 0, scheme, &seed[..digest_size]).unwrap();
            let secret =
                Tpm2bEncryptedSecret::from_bytes(crate::test_utils::leak_bytes(&encrypted_seed))
                    .unwrap();
            (seed, secret)
        }
        PublicParmsAndId::Ecc(parms, point) => {
            let param_size = match parms.curve_id {
                tpm2::TpmEccCurve::NistP224 => 28,
                tpm2::TpmEccCurve::NistP256 | tpm2::TpmEccCurve::BNP256 => 32,
                tpm2::TpmEccCurve::NistP384 => 48,
                tpm2::TpmEccCurve::NistP521 => 66,
                // Reachable only with the optional curve features.
                #[allow(unreachable_patterns)]
                _ => panic!("Unsupported curve {:?}", parms.curve_id),
            };

            let mut parent_ecc_pub_point = [0u8; 256];
            parent_ecc_pub_point[0..param_size].copy_from_slice(point.x.get_buffer());
            parent_ecc_pub_point[param_size..param_size * 2].copy_from_slice(point.y.get_buffer());

            let (eph_priv, eph_pub) = client_ecc_key(parms.curve_id);
            let ecdh_point = client_ecc_mul_point(
                parms.curve_id,
                &eph_priv,
                &parent_ecc_pub_point[..param_size * 2],
            )
            .unwrap();

            let mut ex = [0u8; 128];
            ex[..param_size].copy_from_slice(&eph_pub[0..param_size]);
            let mut ey = [0u8; 128];
            ey[..param_size].copy_from_slice(&eph_pub[param_size..param_size * 2]);

            let eph_point = tpm2::TpmsEccPoint {
                x: tpm2::Tpm2bEccParameter::from_bytes(&ex[..param_size]).unwrap(),
                y: tpm2::Tpm2bEccParameter::from_bytes(&ey[..param_size]).unwrap(),
            };

            let mut secret_buf = [0u8; 512];
            let secret_len = marshal_to_slice(&eph_point, &mut secret_buf);
            let secret = Tpm2bEncryptedSecret::from_bytes(crate::test_utils::leak_bytes(
                &secret_buf[..secret_len],
            ))
            .unwrap();

            let mut seed = [0u8; 64];
            let total_bits = (digest_size * 8) as u32;
            tpm2::crypto::kdfe_bits::<ClientCrypto>(
                name_alg,
                &ecdh_point[..param_size],
                b"IDENTITY",
                (&eph_pub[..param_size], &parent_ecc_pub_point[..param_size]),
                total_bits,
                &mut seed,
            )
            .unwrap();
            (seed, secret)
        }
        _ => panic!("Unsupported key type"),
    };

    let sym_alg = match &ek_pub.parms_and_id {
        PublicParmsAndId::Rsa(parms, _) => parms.symmetric,
        PublicParmsAndId::Ecc(parms, _) => parms.symmetric,
        _ => panic!("Unsupported key type"),
    };
    let sym_key_bits = match sym_alg {
        Some(TpmtSymDefObject {
            alg: AlgSym::Aes128,
            ..
        }) => 128,
        Some(TpmtSymDefObject {
            alg: AlgSym::Aes256,
            ..
        }) => 256,
        _ => 0,
    };
    let outer_key_len = (sym_key_bits / 8) as usize;

    let mut sym_key_iv = [0u8; 64];
    let mut integrity_key = [0u8; 64];

    kdfa_bits::<ClientCrypto>(
        name_alg,
        &seed[..digest_size],
        b"STORAGE",
        (subject_name, &[]),
        sym_key_bits,
        &mut sym_key_iv,
    )
    .unwrap();
    kdfa_bits::<ClientCrypto>(
        name_alg,
        &seed[..digest_size],
        b"INTEGRITY",
        (&[], &[]),
        (digest_size * 8) as u32,
        &mut integrity_key,
    )
    .unwrap();

    let mut credential_to_encrypt = [0u8; 68];
    let cred_len = plaintext.len();
    if cred_len > digest_size {
        panic!("Credential too long");
    }
    credential_to_encrypt[0..2].copy_from_slice(&(cred_len as u16).to_be_bytes());
    credential_to_encrypt[2..2 + cred_len].copy_from_slice(plaintext);
    let encrypt_len = 2 + cred_len;

    let mut iv = [0u8; 16];
    let sym_alg = sym_alg.expect("Unsupported symmetric algorithm");
    sym_encrypt(
        sym_alg,
        &sym_key_iv[..outer_key_len],
        &mut iv,
        &mut credential_to_encrypt[..encrypt_len],
    )
    .unwrap();

    let mut hmac_state =
        tpm2::crypto::HmacContext::<ClientCrypto>::new(name_alg, &integrity_key[..digest_size])
            .unwrap();
    hmac_state
        .update(&credential_to_encrypt[..encrypt_len])
        .unwrap();
    hmac_state.update(subject_name).unwrap();
    let mut hmac_buf = [0u8; tpm2::TpmtHa::MAX_DIGEST_SIZE];
    let hmac_digest = hmac_state.finalize(&mut hmac_buf).unwrap();
    let integrity_hmac = Tpm2bDigest::from_bytes(hmac_digest.digest()).unwrap();

    let id_obj =
        tpm2::TpmsIdObject::new(integrity_hmac, &credential_to_encrypt[..encrypt_len]).unwrap();
    let credential_blob = Tpm2bIdObject::from_bytes(crate::test_utils::leak_bytes(
        &crate::test_utils::marshal_to_vec(&id_obj),
    ))
    .unwrap();

    (credential_blob, secret)
}

// Original Go test: activate_credential_test.go - TestActivateTPMCredential
#[test]
fn test_activate_tpm_credential() {
    let mut sim = Tpm::new();

    let in_sensitive = tpm2::Tpm2b(TpmsSensitiveCreate {
        user_auth: Tpm2bAuth::default(),
        data: Tpm2bSensitiveData::default(),
    });

    let ek_create = CreatePrimary {
        in_sensitive,
        in_public: tpm2::Tpm2b(get_ecc_ek_template()),
        primary_handle: Default::default(),
        outside_info: Default::default(),
        creation_pcr: Default::default(),
    };
    let ek_create_rsp = create_primary_pw(&mut sim, Handle::RH_ENDORSEMENT, &ek_create)
        .expect("could not generate EK");

    let srk_create = CreatePrimary {
        in_sensitive,
        in_public: tpm2::Tpm2b(get_ecc_srk_template()),
        primary_handle: Default::default(),
        outside_info: Default::default(),
        creation_pcr: Default::default(),
    };
    let srk_create_rsp =
        create_primary_pw(&mut sim, Handle::RH_OWNER, &srk_create).expect("could not generate SRK");

    let secret = Tpm2bDigest::from_bytes(b"Secrets!!!").unwrap();

    let mc = MakeCredential {
        handle: crate::_common::obj_handle(ek_create_rsp.object_handle),
        credential: secret,
        object_name: srk_create_rsp.name,
    };
    let mc_rsp = execute_mixed(
        &mut sim,
        &mc,
        &[crate::_common::name_bytes(ek_create_rsp.name).as_slice()],
        &mut [],
    )
    .expect("could not make credential");

    // KeyHandle auth: Policy(TPMAlgSHA256, 16, ekPolicy). go-tpm starts a
    // one-off (no continueSession) unbound, unsalted policy session and runs
    // ekPolicy = PolicySecret(TPMRHEndorsement, PasswordAuth(nil)) on it.
    let mut policy_session = start_auth_session(
        &mut sim,
        Handle::RH_NULL,
        Handle::RH_NULL,
        &[],
        TpmSe::Policy,
        None,
        TpmiAlgHash::Sha256,
    )
    .expect("could not start policy session");
    let policy_secret = PolicySecret {
        auth_handle: crate::_common::entity_handle(Handle::RH_ENDORSEMENT),
        policy_session: policy_session.session_handle,
        nonce_tpm: policy_session.nonce_tpm,
        cp_hash_a: Tpm2bDigest::default(),
        policy_ref: Tpm2bNonce::default(),
        expiration: 0,
    };
    execute_mixed(
        &mut sim,
        &policy_secret,
        &[
            &Handle::RH_ENDORSEMENT.0.to_be_bytes(),
            &policy_session.session_handle.0.to_be_bytes(),
        ],
        &mut [SessionAuth::Password(&[])],
    )
    .expect("ekPolicy PolicySecret failed");

    // ActivateHandle is a NamedHandle, so go-tpm authorizes it with
    // PasswordAuth(nil); KeyHandle uses the policy session.
    let ac = ActivateCredential {
        activate_handle: crate::_common::obj_handle(srk_create_rsp.object_handle),
        key_handle: crate::_common::obj_handle(ek_create_rsp.object_handle),
        credential_blob: mc_rsp.credential_blob,
        secret: mc_rsp.secret,
    };
    let ac_rsp = execute_mixed(
        &mut sim,
        &ac,
        &[
            crate::_common::name_bytes(srk_create_rsp.name).as_slice(),
            crate::_common::name_bytes(ek_create_rsp.name).as_slice(),
        ],
        &mut [
            SessionAuth::Password(&[]),
            SessionAuth::Session {
                session: &mut policy_session,
                auth: &[],
            },
        ],
    )
    .expect("could not activate credential");

    assert_eq!(ac_rsp.cert_info.get_buffer(), secret.get_buffer());

    // Deferred cleanup (Go runs defers in reverse order): flush the SRK, then
    // the EK.
    flush_context(&mut sim, srk_create_rsp.object_handle).expect("could not flush SRK");
    flush_context(&mut sim, ek_create_rsp.object_handle).expect("could not flush EK");
}

/// Shared body of the `TestActivateSWCredential` subtests: `pub_template` is
/// the storage key that decrypts the credential challenge and `sub_template`
/// is the credentialed (named) object.
fn run_activate_sw_credential_test(pub_template: TpmtPublic, sub_template: TpmtPublic) {
    let mut sim = Tpm::new();

    let in_sensitive = tpm2::Tpm2b(TpmsSensitiveCreate {
        user_auth: Tpm2bAuth::default(),
        data: Tpm2bSensitiveData::default(),
    });

    // Create the key that is going to decrypt the credential challenge.
    let primary = create_primary_pw(
        &mut sim,
        Handle::RH_OWNER,
        &CreatePrimary {
            in_sensitive,
            in_public: tpm2::Tpm2b(pub_template),
            primary_handle: Default::default(),
            outside_info: Default::default(),
            creation_pcr: Default::default(),
        },
    )
    .expect("CreatePrimary() failed");

    let public = primary.out_public.0;

    // Create the key that is going to be named in the challenge.
    let subject = create_primary_pw(
        &mut sim,
        Handle::RH_OWNER,
        &CreatePrimary {
            in_sensitive,
            in_public: tpm2::Tpm2b(sub_template),
            primary_handle: Default::default(),
            outside_info: Default::default(),
            creation_pcr: Default::default(),
        },
    )
    .expect("CreatePrimary() failed");

    // Create the challenge.
    let plaintext: &[u8] = b"hello, credential";
    let (id_object, enc_secret) = create_credential_software(
        &public,
        crate::_common::name_bytes(subject.name).as_slice(),
        plaintext,
    );

    // Get the challenge decrypted. Both handles are NamedHandles, so go-tpm
    // authorizes each with PasswordAuth(nil).
    let activate = execute_mixed(
        &mut sim,
        &ActivateCredential {
            activate_handle: crate::_common::obj_handle(subject.object_handle),
            key_handle: crate::_common::obj_handle(primary.object_handle),
            credential_blob: id_object,
            secret: enc_secret,
        },
        &[
            crate::_common::name_bytes(subject.name).as_slice(),
            crate::_common::name_bytes(primary.name).as_slice(),
        ],
        &mut [SessionAuth::Password(&[]), SessionAuth::Password(&[])],
    )
    .expect("ActivateCredential() failed");

    assert_eq!(activate.cert_info.get_buffer(), plaintext);

    // Deferred cleanup (Go runs defers in reverse order and ignores errors):
    // flush the subject, then the primary.
    let _ = flush_context(&mut sim, subject.object_handle);
    let _ = flush_context(&mut sim, primary.object_handle);
}

// Original Go test: activate_credential_test.go - TestActivateSWCredential/ECDH-P256 SRK activating RSA SRK
#[test]
fn test_activate_sw_credential_ecdh_p256_srk_activating_rsa_srk() {
    run_activate_sw_credential_test(get_ecc_srk_template(), get_rsa_srk_template());
}

// Original Go test: activate_credential_test.go - TestActivateSWCredential/RSA-2048 SRK activating P256 SRK
#[test]
fn test_activate_sw_credential_rsa_2048_srk_activating_p256_srk() {
    run_activate_sw_credential_test(get_rsa_srk_template(), get_ecc_srk_template());
}

// Original Go test: activate_credential_test.go - TestActivateSWCredential/ECDH-P256 SRK activating P384 key
#[test]
fn test_activate_sw_credential_ecdh_p256_srk_activating_p384_key() {
    run_activate_sw_credential_test(get_ecc_srk_template(), get_p384_template());
}

// Original Go test: activate_credential_test.go - TestActivateSWCredential/RSA-2048 SRK activating P384 key
#[test]
fn test_activate_sw_credential_rsa_2048_srk_activating_p384_key() {
    run_activate_sw_credential_test(get_rsa_srk_template(), get_p384_template());
}

// Original Go test: activate_credential_test.go - TestActivateSWCredential/P384 key activating P256 SRK
#[test]
fn test_activate_sw_credential_p384_key_activating_p256_srk() {
    run_activate_sw_credential_test(get_p384_template(), get_ecc_srk_template());
}

// Original Go test: activate_credential_test.go - TestActivateSWCredential/P384 key activating RSA SRK
#[test]
fn test_activate_sw_credential_p384_key_activating_rsa_srk() {
    run_activate_sw_credential_test(get_p384_template(), get_rsa_srk_template());
}
