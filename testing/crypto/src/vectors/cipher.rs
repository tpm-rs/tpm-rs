// Known-answer test vectors. See the crate documentation for sources.

use hex_literal::hex;
use tpm2::{AlgSym, TpmiAlgCipherMode};

/// Block cipher modes, in the order of the `MODES_*` tables.
pub const MODES: [TpmiAlgCipherMode; 5] = [
    TpmiAlgCipherMode::Ctr,
    TpmiAlgCipherMode::Ofb,
    TpmiAlgCipherMode::Cbc,
    TpmiAlgCipherMode::Cfb,
    TpmiAlgCipherMode::Ecb,
];

/// Plaintext block of FIPS-197, Appendix C.
pub const FIPS197_PLAINTEXT: [u8; 16] = hex!("00112233445566778899aabbccddeeff");
/// `(algorithm, key, ciphertext)` of [`FIPS197_PLAINTEXT`] (FIPS-197, Appendix C).
pub const FIPS197: [(AlgSym, &[u8], [u8; 16]); 2] = [
    (
        AlgSym::Aes128,
        &hex!("000102030405060708090a0b0c0d0e0f"),
        hex!("69c4e0d86a7b0430d8cdb78070b4c55a"),
    ),
    (
        AlgSym::Aes256,
        &hex!("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        hex!("8ea2b7ca516745bfeafc49904b496089"),
    ),
];

/// 128-bit key of NIST SP 800-38A.
pub const KEY128: [u8; 16] = hex!("2b7e151628aed2a6abf7158809cf4f3c");
/// 256-bit key of NIST SP 800-38A.
pub const KEY256: [u8; 32] =
    hex!("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
/// Four-block plaintext of NIST SP 800-38A.
pub const PLAINTEXT: [u8; 64] = hex!(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
);
/// IV used for CBC, CFB, and OFB (NIST SP 800-38A).
pub const IV: [u8; 16] = hex!("000102030405060708090a0b0c0d0e0f");
/// Initial counter block used for CTR (NIST SP 800-38A).
pub const CTR_IV: [u8; 16] = hex!("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");

/// `(ciphertext, iv_out)` of `PLAINTEXT` with Aes128 for CTR, OFB, CBC, CFB, and ECB.
pub const MODES_AES128: [([u8; 64], [u8; 16]); 5] = [
    // Ctr
    (
        hex!(
            "874d6191b620e3261bef6864990db6ce"
            "9806f66b7970fdff8617187bb9fffdff"
            "5ae4df3edbd5d35e5b4f09020db03eab"
            "1e031dda2fbe03d1792170a0f3009cee"
        ),
        hex!("f0f1f2f3f4f5f6f7f8f9fafbfcfdff03"),
    ),
    // Ofb
    (
        hex!(
            "3b3fd92eb72dad20333449f8e83cfb4a"
            "7789508d16918f03f53c52dac54ed825"
            "9740051e9c5fecf64344f7a82260edcc"
            "304c6528f659c77866a510d9c1d6ae5e"
        ),
        hex!("c6d3416d29165c6fcb8e51a227ba994e"),
    ),
    // Cbc
    (
        hex!(
            "7649abac8119b246cee98e9b12e9197d"
            "5086cb9b507219ee95db113a917678b2"
            "73bed6b8e3c1743b7116e69e22229516"
            "3ff1caa1681fac09120eca307586e1a7"
        ),
        hex!("3ff1caa1681fac09120eca307586e1a7"),
    ),
    // Cfb
    (
        hex!(
            "3b3fd92eb72dad20333449f8e83cfb4a"
            "c8a64537a0b3a93fcde3cdad9f1ce58b"
            "26751f67a3cbb140b1808cf187a4f4df"
            "c04b05357c5d1c0eeac4c66f9ff7f2e6"
        ),
        hex!("c04b05357c5d1c0eeac4c66f9ff7f2e6"),
    ),
    // Ecb
    (
        hex!(
            "3ad77bb40d7a3660a89ecaf32466ef97"
            "f5d3d58503b9699de785895a96fdbaaf"
            "43b1cd7f598ece23881b00e3ed030688"
            "7b0c785e27e8ad3f8223207104725dd4"
        ),
        hex!("00000000000000000000000000000000"),
    ),
];
/// `(ciphertext, iv_out)` of `PLAINTEXT` with Aes256 for CTR, OFB, CBC, CFB, and ECB.
pub const MODES_AES256: [([u8; 64], [u8; 16]); 5] = [
    // Ctr
    (
        hex!(
            "601ec313775789a5b7a7f504bbf3d228"
            "f443e3ca4d62b59aca84e990cacaf5c5"
            "2b0930daa23de94ce87017ba2d84988d"
            "dfc9c58db67aada613c2dd08457941a6"
        ),
        hex!("f0f1f2f3f4f5f6f7f8f9fafbfcfdff03"),
    ),
    // Ofb
    (
        hex!(
            "dc7e84bfda79164b7ecd8486985d3860"
            "4febdc6740d20b3ac88f6ad82a4fb08d"
            "71ab47a086e86eedf39d1c5bba97c408"
            "0126141d67f37be8538f5a8be740e484"
        ),
        hex!("f7b93058b8bce0fffea41bf0012cd394"),
    ),
    // Cbc
    (
        hex!(
            "f58c4c04d6e5f1ba779eabfb5f7bfbd6"
            "9cfc4e967edb808d679f777bc6702c7d"
            "39f23369a9d9bacfa530e26304231461"
            "b2eb05e2c39be9fcda6c19078c6a9d1b"
        ),
        hex!("b2eb05e2c39be9fcda6c19078c6a9d1b"),
    ),
    // Cfb
    (
        hex!(
            "dc7e84bfda79164b7ecd8486985d3860"
            "39ffed143b28b1c832113c6331e5407b"
            "df10132415e54b92a13ed0a8267ae2f9"
            "75a385741ab9cef82031623d55b1e471"
        ),
        hex!("75a385741ab9cef82031623d55b1e471"),
    ),
    // Ecb
    (
        hex!(
            "f3eed1bdb5d2a03c064b5a7e3db181f8"
            "591ccb10d410ed26dc5ba74a31362870"
            "b6ed21b99ca6f4f9f153e7b1beafed1d"
            "23304b7a39f9f3ff067d8d8f9e24ecc7"
        ),
        hex!("00000000000000000000000000000000"),
    ),
];
