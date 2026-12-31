//! Tests for the RustCrypto backend.

type C = tpm2_rustcrypto::RustCrypto;

#[path = "common/suite.rs"]
mod suite;

use testing_crypto::vectors;
use tpm2::{
    Tpm2bPrivateKeyRsa, Tpm2bPublicKeyRsa, TpmiRsaKeyBits,
    crypto::{
        CryptoError, RsaEncryptScheme, RsaPrivateKey, RsaPublicKey,
        backend::{PrivateKey, Random, Rsa, RsaKey},
    },
};

/// Regression test for TPM 2.0 Part 3 §14.3 (`TPM2_RSA_Decrypt`):
/// `tpm2-rustcrypto` must report `RSAES-PKCS1-v1_5` decryption as
/// `CryptoError::Unsupported` rather than silently returning fabricated
/// implicit-rejection plaintext on invalid padding.
#[test]
fn rustcrypto_rsaes_decrypt_returns_unsupported() {
    use vectors::rsa::{N2048, P2048, RSAES_C2048};

    type Rsa2048 = <C as Rsa>::Rsa2048;
    let mut rng = <C as Random>::Rng::default();

    let public = Rsa2048::load_public(65537, &N2048)
        .unwrap()
        .expect("valid modulus");
    let key = Rsa2048::load(public, &P2048).unwrap().expect("valid prime");
    let mut out = [0u8; 256];

    // Valid RSAES ciphertext returns `CryptoError::Unsupported`.
    assert_eq!(
        key.rsaes_decrypt(&mut rng, &RSAES_C2048, &mut out),
        Err(CryptoError::Unsupported)
    );

    // Tampered RSAES ciphertext must NOT return `Ok(Some(_))` with synthetic
    // implicit-rejection bytes.
    let mut tampered = RSAES_C2048;
    tampered[255] ^= 1;
    assert_eq!(
        key.rsaes_decrypt(&mut rng, &tampered, &mut out),
        Err(CryptoError::Unsupported)
    );

    // Also verified through the `tpm2` dispatch wrapper.
    let pub_key = RsaPublicKey::<C>::load(
        TpmiRsaKeyBits::Rsa2048,
        0,
        Tpm2bPublicKeyRsa::new(&N2048).unwrap(),
    )
    .unwrap()
    .unwrap();
    let priv_key = RsaPrivateKey::<C>::load(pub_key, Tpm2bPrivateKeyRsa::new(&P2048).unwrap())
        .unwrap()
        .unwrap();
    let mut pt = [0u8; 512];
    assert!(matches!(
        priv_key.decrypt(&mut rng, RsaEncryptScheme::Rsaes, &tampered, &mut pt),
        Err(CryptoError::Unsupported)
    ));
}
