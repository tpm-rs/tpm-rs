//! TPM2_TestParms parsing and cross-checks: unknown selectors, truncation, NULL hashes and
//! randomized comparison with a reference oracle.

use crate::_common::Connection;
use crate::_common::{
    CC_ECC_PARAMETERS, ST_NO_SESSIONS, SimpleRng, build_raw_cmd, gen_random_parms, hex,
    mssim_rc_of, oracle_validate_parms, rc_p, symcipher_parms, test_parms, transact_rc_of,
};
use testing::tpm::ExecuteError;
use testing::tpm::Tpm;
use tpm2::commands::TestParms;
use tpm2::errors::{Position, TpmRc};

/// Differential fuzzing of `TPM2_TestParms` against a reference oracle with a fixed seed.
#[test]
fn differential_fuzz_against_oracle() {
    let mut sim = Tpm::new();

    // Use a fixed seed for reproducible fuzzing
    let mut fuzzer_rng = SimpleRng::new(13372026);

    let num_iterations = 2000;
    let mut passed_count = 0;

    for i in 0..num_iterations {
        let parms = gen_random_parms(&mut fuzzer_rng);
        let expected = oracle_validate_parms(&parms);

        let cmd = TestParms { parameters: parms };
        let res = sim.execute(cmd).map_err(|e| e.get());

        match (expected, res) {
            (Ok(()), Ok(_)) => {
                passed_count += 1;
            }
            (Err(exp_err), Err(act_err)) => {
                assert_eq!(
                    exp_err.get(),
                    act_err,
                    "Mismatch on iteration {}. Parms: {:?}",
                    i,
                    parms
                );
                passed_count += 1;
            }
            (Ok(()), Err(act_err)) => {
                panic!(
                    "Iteration {} mismatch! Oracle expected SUCCESS, but TPM returned error code: 0x{:08X}. Parms: {:?}",
                    i, act_err, parms
                );
            }
            (Err(exp_err), Ok(_)) => {
                panic!(
                    "Iteration {} mismatch! Oracle expected error code 0x{:08X}, but TPM returned SUCCESS. Parms: {:?}",
                    i,
                    exp_err.get(),
                    parms
                );
            }
        }
    }

    println!(
        "Passed {} differential fuzz test cases successfully.",
        passed_count
    );
}

/// Fuzzes `TPM2_TestParms` with 1000 random (valid and invalid) parameter sets and compares
/// every response code against an oracle of the C reference behaviour.
#[test]
fn random_parms_match_reference_oracle() {
    let mut sim = Tpm::new();

    let mut rng = SimpleRng::new(42);
    let mut passed = 0;

    for i in 0..1000 {
        let parms = gen_random_parms(&mut rng);
        let expected = oracle_validate_parms(&parms);
        let res = sim
            .execute(TestParms { parameters: parms })
            .map_err(|e| match e {
                ExecuteError::Tpm(rc) => rc.get(),
                other => panic!("Unexpected execution error on case {i}: {other}"),
            });

        match (expected, res) {
            (Ok(()), Ok(_)) => {
                passed += 1;
            }
            (Err(exp_err), Err(act_err)) => {
                assert_eq!(
                    exp_err.get(),
                    act_err,
                    "Mismatch on case {}: expected error code {:X}, got {:X}. Parameters: {:?}",
                    i,
                    exp_err.get(),
                    act_err,
                    parms
                );
                passed += 1;
            }
            (Ok(()), Err(act_err)) => {
                panic!(
                    "Mismatch on case {}: expected SUCCESS, but got error {:X}. Parameters: {:?}",
                    i, act_err, parms
                );
            }
            (Err(exp_err), Ok(_)) => {
                panic!(
                    "Mismatch on case {}: expected error {:X}, but got SUCCESS. Parameters: {:?}",
                    i,
                    exp_err.get(),
                    parms
                );
            }
        }
    }
    println!("Fuzz stress test passed {} iterations", passed);
}

/// TestParms with a non-NULL RSA/ECC/keyedHash scheme but a NULL hash or KDF fails with TPM_RC_HASH / TPM_RC_KDF.
#[test]
fn scheme_with_null_hash_or_kdf_rejected() {
    let mut sim = Tpm::new();

    // 1. TPM2_TestParms (0x018A) with RSA (0x0001), symmetric=NULL (0x0010), scheme=RSASSA (0x0014), hash=NULL (0x0010), keyBits=2048 (0x0800), exponent=0 (0x00000000)
    // Total size: 10 (hdr) + 2 (RSA) + 2 (sym) + 2 (RSASSA) + 2 (hash) + 2 (keyBits) + 4 (exponent) = 24 (0x18)
    let req_test_parms_rsa_null_hash =
        hex("8001 00000018 0000018A 0001 0010 0014 0010 0800 00000000");
    assert_eq!(
        transact_rc_of(&mut sim, &req_test_parms_rsa_null_hash),
        TpmRc::HASH.with(Position::parameter(1)).get(),
        "TestParms RSA RSASSA with TPM_ALG_NULL inner hash must return TPM_RC_HASH + P1"
    );

    // 2. TPM2_TestParms (0x018A) with ECC (0x0023), symmetric=NULL (0x0010), scheme=ECDSA (0x0018), hash=NULL (0x0010), curve=NIST_P256 (0x0003), kdf=NULL (0x0010)
    // Total size: 10 + 2 + 2 + 2 + 2 + 2 + 2 = 22 (0x16)
    let req_test_parms_ecc_null_hash = hex("8001 00000016 0000018A 0023 0010 0018 0010 0003 0010");
    assert_eq!(
        transact_rc_of(&mut sim, &req_test_parms_ecc_null_hash),
        TpmRc::HASH.with(Position::parameter(1)).get(),
        "TestParms ECC ECDSA with TPM_ALG_NULL inner hash must return TPM_RC_HASH + P1"
    );

    // 3. TPM2_TestParms (0x018A) with KeyedHash (0x0008), scheme=XOR (0x000A), hash=SHA256 (0x000B), kdf=NULL (0x0010)
    // Total size: 10 + 2 + 2 + 2 + 2 = 18 (0x12)
    // Part 2 Table 166 defines `TPMS_SCHEME_XOR.kdf` as `TPMI_ALG_KDF+` (`TPM_ALG_NULL` allowed).
    let req_test_parms_xor_null_kdf = hex("8001 00000012 0000018A 0008 000A 000B 0010");
    assert_eq!(
        transact_rc_of(&mut sim, &req_test_parms_xor_null_kdf),
        0,
        "TestParms KeyedHash XOR with TPM_ALG_NULL inner KDF must return TPM_RC_SUCCESS"
    );

    // 4. TPM2_TestParms (0x018A) with KeyedHash (0x0008), scheme=XOR (0x000A), hash=NULL (0x0010), kdf=NULL (0x0010)
    // Total size: 18 (0x12)
    let req_test_parms_xor_null_hash = hex("8001 00000012 0000018A 0008 000A 0010 0010");
    assert_eq!(
        transact_rc_of(&mut sim, &req_test_parms_xor_null_hash),
        TpmRc::HASH.with(Position::parameter(1)).get(),
        "TestParms KeyedHash XOR with TPM_ALG_NULL inner hash must return TPM_RC_HASH + P1"
    );

    // 5. TPM2_TestParms (0x018A) with KeyedHash (0x0008), scheme=XOR (0x000A), hash=SHA256 (0x000B), kdf=SHA256 (0x000B, invalid KDF)
    // Total size: 18 (0x12)
    let req_test_parms_xor_invalid_kdf = hex("8001 00000012 0000018A 0008 000A 000B 000B");
    assert_eq!(
        transact_rc_of(&mut sim, &req_test_parms_xor_invalid_kdf),
        TpmRc::KDF.with(Position::parameter(1)).get(),
        "TestParms KeyedHash XOR with invalid inner KDF must return TPM_RC_KDF + P1"
    );
}

/// Truncated `TPM2_TestParms` input reports the unmarshal error; `TPM2_ECC_Parameters` rejects an
/// unimplemented curve before checking for trailing bytes.
#[test]
fn truncated_input_and_unsupported_curve() {
    let mut sim = Tpm::new();
    let mut trailing = symcipher_parms(0x0043);
    trailing.push(0xAA);
    assert_eq!(test_parms(&mut sim, &trailing), TpmRc::SIZE.to_rc().get());

    // SYMCIPHER / AES without keyBits and mode.
    let mut truncated = 0x0025u16.to_be_bytes().to_vec();
    truncated.extend_from_slice(&0x0006u16.to_be_bytes());
    assert_eq!(
        test_parms(&mut sim, &truncated),
        rc_p(TpmRc::INSUFFICIENT, 1)
    );

    // Brainpool P-256 unmarshals as a curve ID but is not implemented.
    let mut params = 0x0030u16.to_be_bytes().to_vec();
    params.push(0);
    let cmd = build_raw_cmd(ST_NO_SESSIONS, CC_ECC_PARAMETERS, &[], None, &params);
    assert_eq!(mssim_rc_of(&mut sim, &cmd), rc_p(TpmRc::CURVE, 1));
    // An implemented curve with trailing bytes is a size error.
    let mut params = 0x0003u16.to_be_bytes().to_vec();
    params.push(0);
    let cmd = build_raw_cmd(ST_NO_SESSIONS, CC_ECC_PARAMETERS, &[], None, &params);
    assert_eq!(mssim_rc_of(&mut sim, &cmd), TpmRc::SIZE.to_rc().get());
}

/// Malformed `TPM2_TestParms` parameter buffers: unknown selector and truncated parameters.
#[test]
fn unknown_selector_and_truncated_parameters() {
    let mut sim = Tpm::new();
    let mut response = [0u8; 256];

    // 1. Unknown selector in TpmtPublicParms (e.g. 0x0004 which is SHA1, not a valid public parms algorithm)
    // Header: Tag (8001), Size (0000000C), CmdCode (0000018A), Discriminant (0004)
    let request_unknown_selector = [
        0x80, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x01, 0x8a, 0x00, 0x04,
    ];
    let resp = sim
        .transact(
            tpm2::Locality::ZERO,
            &request_unknown_selector,
            &mut response,
        )
        .unwrap();
    let rc = u32::from_be_bytes(resp[6..10].try_into().unwrap());
    // C TPMI_ALG_PUBLIC_Unmarshal rejects an unknown selector with TPM_RC_TYPE (+ RC_P1).
    assert_eq!(rc, TpmRc::TYPE.with(Position::parameter(1)).get());

    // 2. Truncated buffer
    // Discriminant is RSA (0001), but nothing else is provided.
    // TpmsRsaParms needs symmetric, scheme, key_bits, exponent.
    let request_truncated = [
        0x80, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x01, 0x8a, 0x00, 0x01,
    ];
    let resp = sim
        .transact(tpm2::Locality::ZERO, &request_truncated, &mut response)
        .unwrap();
    let rc = u32::from_be_bytes(resp[6..10].try_into().unwrap());
    // C: the parameter buffer runs out while unmarshaling -> TPM_RC_INSUFFICIENT + RC_P1.
    assert_eq!(rc, TpmRc::INSUFFICIENT.with(Position::parameter(1)).get());
}

/// `TPM2_TestParms` accepts a NULL KDF in `TPMS_SCHEME_XOR` and reports trailing bytes as
/// `TPM_RC_SIZE`.
#[test]
fn xor_null_kdf_and_trailing_bytes() {
    let mut sim = Tpm::new();
    let mut xor = 0x0008u16.to_be_bytes().to_vec();
    xor.extend_from_slice(&0x000Au16.to_be_bytes()); // XOR
    xor.extend_from_slice(&0x000Bu16.to_be_bytes()); // SHA256
    xor.extend_from_slice(&0x0010u16.to_be_bytes()); // kdf NULL
    assert_eq!(test_parms(&mut sim, &xor), 0);

    let mut xor_valid = 0x0008u16.to_be_bytes().to_vec();
    xor_valid.extend_from_slice(&0x000Au16.to_be_bytes()); // XOR
    xor_valid.extend_from_slice(&0x000Bu16.to_be_bytes()); // SHA256
    xor_valid.extend_from_slice(&0x0022u16.to_be_bytes()); // kdf KDF1_SP800_108
    assert_eq!(test_parms(&mut sim, &xor_valid), 0);

    let mut trailing = symcipher_parms(0x0043);
    trailing.push(0);
    assert_eq!(test_parms(&mut sim, &trailing), TpmRc::SIZE.to_rc().get());
}

/// TPM2_TestParms reports the first parameter field that fails to unmarshal, in wire order, with
/// the unmarshaler's response code (found by differential fuzzing; both references agree):
/// e.g. an invalid AES `keyBits` before an invalid mode (VALUE, not MODE), an RSA scheme selector
/// outside `TPMI_ALG_RSA_SCHEME` (VALUE, not HASH), an ECC scheme selector outside the profile
/// (SCHEME, not CURVE/HASH). TPM 2.0 Part 3, TPM2_TestParms: "The TPM will unmarshal the
/// provided `TPMT_PUBLIC_PARMS`. ... The TPM will return the appropriate unmarshaling error if a
/// parameter is not valid."
#[test]
fn first_invalid_field_in_wire_order_is_reported() {
    let mut sim = Tpm::new();
    let cases: [(&str, u32); 7] = [
        // SYMCIPHER: AES, keyBits 769, mode 0x0001.
        ("8001000000120000018a0025000603010001", 0x1C4),
        // RSA: symmetric NULL, scheme 0x0008 (not an RSA scheme).
        ("8001000000160000018a000100100008000000000010", 0x1C4),
        // ECC: symmetric NULL, scheme 0x0010 0x0b03 ... (curve/kdf garbage).
        ("8001000000160000018a0023001000100b030000000b", 0x1E6),
        ("8001000000160000018a002300100016000000000a0b", 0x1D2),
        // ECDAA with SHA-512 (0x000D): without `sha512`, SHA-512 fails first with HASH (0x1C3);
        // with `sha512`, KDF1_SP800_108 (0x0022) fails before kdf hash (0x1CC).
        (
            "80010000001e0000018a0023000600800043001a000d0000000400220000",
            if cfg!(feature = "sha512") {
                0x1CC
            } else {
                0x1C3
            },
        ),
        // Same with SHA-256 (0x000B): KDF1_SP800_108 fails with KDF before kdf hash 0x0000.
        (
            "80010000001e0000018a0023000600800043001a000b0000000400220000",
            0x1CC,
        ),
        ("8001000000160000018a0023001000100b030007370b", 0x1E6),
    ];
    for (cmd, expected) in cases {
        assert_eq!(transact_rc_of(&mut sim, &hex(cmd)), expected, "{cmd}");
    }
}
