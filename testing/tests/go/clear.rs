use crate::test_utils::*;
use testing::tpm::Tpm;
use tpm2::commands::{Clear, CreatePrimary};
use tpm2::*;

/// Equivalent of go-tpm's `ECCSRKTemplate`.
fn ecc_srk_template() -> TpmtPublic<'static> {
    static ZEROS: [u8; 32] = [0u8; 32];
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
                curve_id: TpmEccCurve::NistP256,
                kdf: None,
            },
            TpmsEccPoint {
                x: Tpm2bEccParameter::from_bytes(&ZEROS).unwrap(),
                y: Tpm2bEccParameter::from_bytes(&ZEROS).unwrap(),
            },
        ),
    }
}

// Original Go test: clear_test.go - TestClear
#[test]
fn test_clear() {
    let mut sim = Tpm::new();

    let srk_create = CreatePrimary {
        primary_handle: Handle::RH_OWNER,
        in_public: tpm2::Tpm2b(ecc_srk_template()),
        in_sensitive: Default::default(),
        outside_info: Default::default(),
        creation_pcr: Default::default(),
    };

    let srk_create_rsp = execute_with_password_sessions(&mut sim, &srk_create, 1, &[])
        .expect("could not generate SRK");
    let srk_name1 = srk_create_rsp.name;

    let clear = Clear {
        auth_handle: Handle::RH_LOCKOUT,
    };
    execute_with_password_sessions(&mut sim, &clear, 1, &[]).expect("could not clear TPM");

    let srk_create_rsp = execute_with_password_sessions(&mut sim, &srk_create, 1, &[])
        .expect("could not generate SRK");

    let srk_name2 = srk_create_rsp.name;

    // Go's `t.Errorf` does not abort the test, so the deferred flush still
    // runs before the test is reported as failed.
    let names_equal = crate::_common::name_bytes(srk_name1).as_slice()
        == crate::_common::name_bytes(srk_name2).as_slice();

    flush_context(&mut sim, srk_create_rsp.object_handle).expect("could not flush SRK");

    assert!(
        !names_equal,
        "SRK Name did not change across clear, was {:02x?} both times",
        crate::_common::name_bytes(srk_name1).as_slice()
    );
}
