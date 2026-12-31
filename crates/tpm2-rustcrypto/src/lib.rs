//! RustCrypto backend implementation
//!
//! ## Supported Algorithms
//!
//! | Algorithm Family | Supported | Details |
//! | --- | --- | --- |
//! | Hashes | Yes | SHA-1, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512, SM3_256 |
//! | HMAC | Yes | Supported for all available hashes |
//! | CMAC | Yes | AES |
//! | Symmetric | Yes | AES (128, 192, 256) in CTR, OFB, CBC, CFB, ECB modes. SM4/Camellia supported. |
//! | RSA | Yes (Opt-in) | RSA 1024, 2048, 3072, 4096 (requires `rsa` feature). `RSAES-PKCS1-v1_5` decryption is unsupported (returns [`CryptoError::Unsupported`](tpm2::crypto::CryptoError::Unsupported)) because `rsa` uses implicit rejection rather than the explicit rejection required by TPM 2.0 Part 3. |
//! | ECC Curves | Yes | NIST P-192, P-224, P-256, P-384, P-521, SM2. |
//! | ECC Schemes | Partial | ECDSA, ECDH. SM2 is currently unsupported. |
//! | BN Curves | No | Bound to `!` (Not available in RustCrypto) |
//! | Brainpool | No | Bound to `!` (Not available in RustCrypto) |
//! | EdDSA | Partial | Ed25519 (`EdDSA` and `HashEdDSA`). Ed448 bound to `!`. |
//! | Montgomery | Partial | X25519 (`ECDH`). X448 bound to `!`. |
//! | ML-DSA | Yes | ML-DSA-44, ML-DSA-65, ML-DSA-87 (pure `ML-DSA`, external `µ`, `HashML-DSA`). |
//! | ML-KEM | Yes | ML-KEM-512, ML-KEM-768, ML-KEM-1024. |
//! | RNG | Yes | OS RNG via `getrandom` and seeded ChaCha20 RNG |
//! | Constant Time Eq| Yes | Using `ct_eq` from `ctutils` |
//!
//! ## Note on `#![no_std]` and ML-DSA Stack Usage
//! This crate is `#![no_std]` compatible. The `rsa` module requires the `alloc` crate,
//! which is enabled via the optional `rsa` feature.
//!
//! To keep resident key handles small in `#![no_std]` environments, ML-DSA public keys store
//! only the encoded public key bytes (`[u8; PUB_SIZE]`) and private keys store only the
//! 32-byte seed plus the encoded public key (`1,344` B for ML-DSA-44, `1,984` B for ML-DSA-65,
//! `2,624` B for ML-DSA-87). Because `ml-dsa` runs without `alloc`, `load`, `generate`,
//! `sign_*`, and `verify_*` expand the NTT matrix $\hat{A}$ and polynomial vectors on the stack
//! inside `#[inline(never)]` helpers for the duration of the call:
//!
//! | Parameter Set | Private Key Size | Transient Signing / Keygen Stack (`SigningKey`) | Transient Verification Stack (`VerifyingKey`) |
//! | --- | --- | --- | --- |
//! | ML-DSA-44 | 1,344 B | ~43 KB | ~26 KB |
//! | ML-DSA-65 | 1,984 B | ~72 KB | ~45 KB |
//! | ML-DSA-87 | 2,624 B | ~103 KB | ~75 KB |
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod cmac;
mod ecc;
mod ed25519;
mod hash;
mod mldsa;
mod mlkem;
mod rng;
#[cfg(feature = "rsa")]
mod rsa;
mod symmetric;
mod x25519;

#[cfg(feature = "rsa")]
pub use rsa::RsaKeyPair;
pub use {
    cmac::CmacWrapper,
    ecc::EccKeyPair,
    ed25519::KeyPair as Ed25519KeyPair,
    hash::{HashWrapper, HmacWrapper},
    mldsa::MldsaKeyPair,
    mlkem::MlkemKeyWrapper,
    rng::{DrbgWrapper, RngWrapper},
    symmetric::AesKey,
    x25519::KeyPair as X25519KeyPair,
};

/// Cryptography backend implemented using the RustCrypto crates.
pub struct RustCrypto;

impl tpm2::crypto::backend::Hash for RustCrypto {
    type Sha1 = HashWrapper<sha1::Sha1>;
    type Sha256 = HashWrapper<sha2::Sha256>;
    type Sha384 = HashWrapper<sha2::Sha384>;
    type Sha512 = HashWrapper<sha2::Sha512>;
    type Sm3_256 = HashWrapper<sm3::Sm3>;
    type Sha3_256 = HashWrapper<sha3::Sha3_256>;
    type Sha3_384 = HashWrapper<sha3::Sha3_384>;
    type Sha3_512 = HashWrapper<sha3::Sha3_512>;
}

impl tpm2::crypto::backend::Hmac for RustCrypto {
    type Sha1 = HmacWrapper<sha1::Sha1>;
    type Sha256 = HmacWrapper<sha2::Sha256>;
    type Sha384 = HmacWrapper<sha2::Sha384>;
    type Sha512 = HmacWrapper<sha2::Sha512>;
    type Sm3_256 = HmacWrapper<sm3::Sm3>;
    type Sha3_256 = HmacWrapper<sha3::Sha3_256>;
    type Sha3_384 = HmacWrapper<sha3::Sha3_384>;
    type Sha3_512 = HmacWrapper<sha3::Sha3_512>;
}

impl tpm2::crypto::backend::Symmetric for RustCrypto {
    type Aes128 = AesKey<aes::Aes128>;
    type Aes192 = AesKey<aes::Aes192>;
    type Aes256 = AesKey<aes::Aes256>;
    type Sm4_128 = AesKey<sm4::Sm4>;
    type Camellia128 = AesKey<camellia::Camellia128>;
    type Camellia192 = AesKey<camellia::Camellia192>;
    type Camellia256 = AesKey<camellia::Camellia256>;
}

impl tpm2::crypto::backend::Cmac for RustCrypto {
    type Aes128 = CmacWrapper<aes::Aes128>;
    type Aes192 = CmacWrapper<aes::Aes192>;
    type Aes256 = CmacWrapper<aes::Aes256>;
    type Sm4_128 = CmacWrapper<sm4::Sm4>;
    type Camellia128 = CmacWrapper<camellia::Camellia128>;
    type Camellia192 = CmacWrapper<camellia::Camellia192>;
    type Camellia256 = CmacWrapper<camellia::Camellia256>;
}

#[cfg(feature = "rsa")]
impl tpm2::crypto::backend::Rsa for RustCrypto {
    type Rsa1024 = RsaKeyPair<128, 64>;
    type Rsa2048 = RsaKeyPair<256, 128>;
    type Rsa3072 = RsaKeyPair<384, 192>;
    type Rsa4096 = RsaKeyPair<512, 256>;
}

#[cfg(not(feature = "rsa"))]
impl tpm2::crypto::backend::Rsa for RustCrypto {
    type Rsa1024 = !;
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}

impl tpm2::crypto::backend::Ecc for RustCrypto {
    type NistP192 = EccKeyPair<p192::NistP192>;
    type NistP224 = EccKeyPair<p224::NistP224>;
    type NistP256 = EccKeyPair<p256::NistP256>;
    type NistP384 = EccKeyPair<p384::NistP384>;
    type NistP521 = EccKeyPair<p521::NistP521>;
    type BNP256 = !;
    type BNP638 = !;
    type SM2P256 = EccKeyPair<sm2::Sm2>;
    type BpP256R1 = !;
    type BpP384R1 = !;
    type BpP512R1 = !;
    type Ed25519 = Ed25519KeyPair;
    type Ed448 = !;
    type X25519 = X25519KeyPair;
    type X448 = !;
}

impl tpm2::crypto::backend::Mldsa for RustCrypto {
    type Mldsa44 = MldsaKeyPair<ml_dsa::MlDsa44>;
    type Mldsa65 = MldsaKeyPair<ml_dsa::MlDsa65>;
    type Mldsa87 = MldsaKeyPair<ml_dsa::MlDsa87>;
}

impl tpm2::crypto::backend::Mlkem for RustCrypto {
    type Mlkem512 = MlkemKeyWrapper<ml_kem::MlKem512>;
    type Mlkem768 = MlkemKeyWrapper<ml_kem::MlKem768>;
    type Mlkem1024 = MlkemKeyWrapper<ml_kem::MlKem1024>;
}

impl tpm2::crypto::backend::Random for RustCrypto {
    type Rng = RngWrapper<getrandom::SysRng>;
    type Drbg = DrbgWrapper<rand_chacha::ChaCha20Rng>;
}

impl tpm2::crypto::Crypto for RustCrypto {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        ctutils::CtEq::ct_eq(a, b).into()
    }
}

#[cfg(test)]
mod zeroize_tests {
    use zeroize::ZeroizeOnDrop;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    /// Regression test for TPM 2.0 Part 1 §27.1 / Part 3 §28.4:
    /// verifies that secret key, cipher, hash, HMAC, and DRBG types in
    /// `tpm2-rustcrypto` implement `ZeroizeOnDrop` so flushed contexts erase
    /// key material from RAM.
    #[test]
    fn secret_key_and_state_types_implement_zeroize_on_drop() {
        assert_zeroize_on_drop::<aes::Aes128>();
        assert_zeroize_on_drop::<aes::Aes256>();
        assert_zeroize_on_drop::<sha2::Sha256>();
        assert_zeroize_on_drop::<sha2::Sha512>();
        assert_zeroize_on_drop::<crate::HmacWrapper<sha2::Sha256>>();
        assert_zeroize_on_drop::<ed25519_dalek::SigningKey>();
        assert_zeroize_on_drop::<x25519_dalek::StaticSecret>();
        assert_zeroize_on_drop::<x25519_dalek::SharedSecret>();
        assert_zeroize_on_drop::<ml_kem::DecapsulationKey<ml_kem::MlKem512>>();
        assert_zeroize_on_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa44>>();
        assert_zeroize_on_drop::<crate::MldsaKeyPair<ml_dsa::MlDsa44>>();
        assert_zeroize_on_drop::<crate::DrbgWrapper<rand_chacha::ChaCha20Rng>>();
    }
}
