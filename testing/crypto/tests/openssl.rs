//! Tests for the OpenSSL backend.

type C = tpm2_openssl::OpensslBackend;

#[path = "common/suite.rs"]
mod suite;

/// Seeded `CTR_DRBG` matches `tcgtpm`'s `DRBG_InstantiateSeeded()` + `DRBG_Generate()`
/// (golden vector from `crates/tpm2-platforms/linux/src/reference_rng/vectors.rs`).
#[test]
fn drbg_instantiate_seeded_matches_tcgtpm() {
    use tpm2::crypto::{Drbg, Rng, backend::Random};

    let pattern = |n: usize, start: u8| -> Vec<u8> {
        (0..n).map(|i| start.wrapping_add((i * 7) as u8)).collect()
    };
    let (seed, name, add) = (pattern(32, 1), pattern(34, 100), pattern(5, 200));
    let mut drbg =
        <C as Random>::Drbg::instantiate_seeded(&seed, b"Primary Object Creation\0", &name, &add)
            .unwrap();
    let mut out = [0u8; 100];
    drbg.fill_bytes(&mut out).unwrap();
    assert_eq!(
        out,
        hex_literal::hex!(
            "0abe824fe60a933d40ec1c357a0a410a26201984ec0914c3b6cbcbb6de047540"
            "0bf5ffd48611027de5dde15953fc50ce5678ec7130d45a535d9863b5f6ec337e"
            "159d20c37a5d1ea8ac67896690188486cdec03b21a97d5aab039c12aed4a69fe"
            "df48c786"
        )
    );
}
