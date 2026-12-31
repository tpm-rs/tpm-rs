//! Tests for the OpenSSL backend.

type C = tpm2_openssl::OpensslBackend;

#[path = "common/suite.rs"]
mod suite;

/// SM2 private scalar `d = n - 1` must be rejected (GB/T 32918.2 / TPM 2.0
/// Part 1 §45.2.2 require `1 <= d <= n - 2`; OpenSSL's `sm2_sig_gen` loops
/// forever on `d = n - 1`), and non-32-byte SM2 digests must return
/// `CryptoError::Unsupported` instead of `CryptoError::Internal` (sign) or
/// silent `Ok(false)` (verify).
#[test]
fn openssl_sm2_rejects_n_minus_1_and_non_32_byte_digests() {
    use tpm2::crypto::{
        CryptoError,
        backend::{Ecc, EccCurve, PrivateKey, Random},
    };

    type Sm2 = <C as Ecc>::SM2P256;

    // `d = n - 1`, `Q = [n - 1]G = -G = (x_G, p - y_G)` on SM2P256.
    let d_n_minus_1: [u8; 32] =
        hex_literal::hex!("fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54122");
    let q_neg_g: [u8; 64] = hex_literal::hex!(
        "32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7"
        "43c8c95c0b098863a642311c9496deac2f56788239d5b8c0fd20cd1adec60f5f"
    );

    let pub_key = Sm2::load_public((), &q_neg_g)
        .unwrap()
        .expect("-G is a valid SM2 public point");
    assert!(
        Sm2::load(pub_key, &d_n_minus_1).unwrap().is_none(),
        "SM2 private key d = n - 1 must be rejected"
    );

    // Non-32-byte digests (SHA-1 20B, SHA-384 48B, SHA-512 64B) must return
    // `CryptoError::Unsupported` rather than `Internal` (sticky TPM_RC_FAILURE)
    // or silent `Ok(false)`.
    let mut rng = <C as Random>::Rng::default();
    let key = Sm2::generate(&mut rng, ()).unwrap();
    let (mut r, mut s) = ([1u8; 32], [1u8; 32]);
    for digest_len in [20usize, 48, 64] {
        let digest = vec![0x42u8; digest_len];
        assert_eq!(
            key.sm2_sign(&mut rng, &digest, &mut r, &mut s),
            Err(CryptoError::Unsupported),
            "sm2_sign must return Unsupported for {digest_len}-byte digest"
        );
        assert_eq!(
            Sm2::sm2_verify(key.as_public(), &digest, &r, &s),
            Err(CryptoError::Unsupported),
            "sm2_verify must return Unsupported for {digest_len}-byte digest"
        );
    }
}

/// Pure ML-DSA sign and verify succeed when `context` and/or `msg` are empty
/// without passing Rust's `0x1` dangling slice pointer into OpenSSL `memcpy`.
#[test]
fn mldsa_empty_context_and_message() {
    use tpm2::crypto::backend::{Mldsa, MldsaKey, PrivateKey, Random};

    type Mldsa44 = <C as Mldsa>::Mldsa44;
    let mut rng = <C as Random>::Rng::default();
    let key = Mldsa44::generate(&mut rng, ()).unwrap();
    let mut sig = [0u8; 2420];

    for (ctx, msg) in [
        (&b""[..], &[][..]),
        (&b""[..], &[&b""[..]][..]),
        (&b""[..], &[&b"hello"[..]][..]),
        (&b"ctx"[..], &[][..]),
    ] {
        key.sign_message(&mut rng, ctx, msg, &mut sig).unwrap();
        assert!(Mldsa44::verify_message(key.as_public(), ctx, msg, &sig).unwrap());
    }
}

/// Each ML-DSA and ML-KEM parameter set has a distinct opaque `PublicKey` type
/// so keys from different parameter sets cannot be mixed at compile time.
#[test]
fn pqc_public_keys_are_distinct_types() {
    use core::any::TypeId;
    use tpm2::crypto::backend::{Mldsa, Mlkem, PrivateKey};

    assert_ne!(
        TypeId::of::<<<C as Mldsa>::Mldsa44 as PrivateKey<1312, 32, C>>::PublicKey>(),
        TypeId::of::<<<C as Mldsa>::Mldsa65 as PrivateKey<1952, 32, C>>::PublicKey>(),
    );
    assert_ne!(
        TypeId::of::<<<C as Mldsa>::Mldsa65 as PrivateKey<1952, 32, C>>::PublicKey>(),
        TypeId::of::<<<C as Mldsa>::Mldsa87 as PrivateKey<2592, 32, C>>::PublicKey>(),
    );
    assert_ne!(
        TypeId::of::<<<C as Mlkem>::Mlkem512 as PrivateKey<800, 64, C>>::PublicKey>(),
        TypeId::of::<<<C as Mlkem>::Mlkem768 as PrivateKey<1184, 64, C>>::PublicKey>(),
    );
    assert_ne!(
        TypeId::of::<<<C as Mlkem>::Mlkem768 as PrivateKey<1184, 64, C>>::PublicKey>(),
        TypeId::of::<<<C as Mlkem>::Mlkem1024 as PrivateKey<1568, 64, C>>::PublicKey>(),
    );
}
