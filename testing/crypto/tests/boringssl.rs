//! Tests for the BoringSSL backend, including the algorithms it doesn't
//! implement.

type C = tpm2_boringssl::BoringSsl;

#[path = "common/suite.rs"]
mod suite;

use tpm2::{
    AlgSym, TpmEccCurve, TpmiAlgHash, TpmiMldsaParms, TpmiMlkemParms, TpmtEccScheme, TpmtHa,
    crypto::{
        CipherInput, CmacContext, CryptoError, Direction, EccPrivateKey, MAX_SIGNATURE_BYTES,
        MldsaPrivateKey, MlkemPrivateKey, SymmetricKey,
        backend::{
            Ecc, EdwardsCurve, Hash, HashState, Hmac, HmacState, PrivateKey, Random, Rsa, RsaKey,
            Symmetric, SymmetricState,
        },
        hash, hmac,
    },
};

type CRng = <C as Random>::Rng;

/// BoringSSL hash states can be cloned both immediately after `init` and
/// mid-stream (including SHA-384 and SHA-512, whose BoringSSL init functions
/// leave the internal staging buffer unwritten).
#[test]
fn hash_state_clone() {
    fn check<const N: usize, H: HashState<N> + Clone>(expected: &[u8]) {
        let mut fresh = H::init().unwrap();
        let mut from_fresh = fresh.clone();
        fresh.update(b"a").unwrap();
        let mut mid = fresh.clone();
        fresh.update(b"bc").unwrap();
        mid.update(b"bc").unwrap();
        from_fresh.update(b"abc").unwrap();

        let (mut out_fresh, mut out_mid, mut out_from_fresh) = ([0; N], [0; N], [0; N]);
        fresh.finalize(&mut out_fresh).unwrap();
        mid.finalize(&mut out_mid).unwrap();
        from_fresh.finalize(&mut out_from_fresh).unwrap();
        assert_eq!(&out_fresh[..], expected);
        assert_eq!(&out_mid[..], expected);
        assert_eq!(&out_from_fresh[..], expected);
    }

    check::<20, <C as Hash>::Sha1>(testing_crypto::vectors::hash::SHA1[1].1);
    check::<32, <C as Hash>::Sha256>(testing_crypto::vectors::hash::SHA256[1].1);
    check::<48, <C as Hash>::Sha384>(testing_crypto::vectors::hash::SHA384[1].1);
    check::<64, <C as Hash>::Sha512>(testing_crypto::vectors::hash::SHA512[1].1);
}

#[test]
fn unsupported_hashes() {
    let mut out = [0; TpmiAlgHash::MAX_DIGEST_BYTES];
    for alg in [
        TpmiAlgHash::Sm3_256,
        TpmiAlgHash::Sha3_256,
        TpmiAlgHash::Sha3_384,
        TpmiAlgHash::Sha3_512,
    ] {
        let result = hash::<C>(alg, &[b"abc"], &mut out);
        assert_eq!(result, Err(CryptoError::Unsupported), "{alg:?}");
        let result = hmac::<C>(alg, b"key", &[b"abc"], &mut out);
        assert_eq!(result, Err(CryptoError::Unsupported), "{alg:?}");
    }
}

#[test]
fn unsupported_ciphers() {
    for (alg, len) in [
        (AlgSym::Sm4_128, 16),
        (AlgSym::Camellia128, 16),
        (AlgSym::Camellia192, 24),
        (AlgSym::Camellia256, 32),
    ] {
        let bytes = [0; 32];
        let key = SymmetricKey::new(alg, &bytes[..len]).unwrap();
        let (mut iv, mut data) = ([0; 16], [0; 16]);
        let input = CipherInput::Ctr(&mut iv, &mut data);
        let result = key.crypt::<C>(Direction::Encrypt, input);
        assert_eq!(result, Err(CryptoError::Unsupported), "{alg:?}");
        let result = CmacContext::<C>::new(key);
        assert!(matches!(result, Err(CryptoError::Unsupported)), "{alg:?}");
    }
}

#[test]
fn unsupported_curves() {
    let mut rng = CRng::default();
    for curve in [
        TpmEccCurve::NistP192,
        TpmEccCurve::BNP256,
        TpmEccCurve::BNP638,
        TpmEccCurve::SM2P256,
        TpmEccCurve::BpP256R1,
        TpmEccCurve::BpP384R1,
        TpmEccCurve::BpP512R1,
        TpmEccCurve::Curve448,
    ] {
        let result = EccPrivateKey::<C>::generate(&mut rng, curve, None);
        assert!(matches!(result, Err(CryptoError::Unsupported)), "{curve:?}");
    }
    let result =
        EccPrivateKey::<C>::generate(&mut rng, TpmEccCurve::Curve448, Some(TpmtEccScheme::Eddsa));
    assert!(matches!(result, Err(CryptoError::Unsupported)));
}

#[test]
fn unsupported_mlkem512() {
    let mut rng = CRng::default();
    let result = MlkemPrivateKey::<C>::generate(&mut rng, TpmiMlkemParms::Mlkem512);
    assert!(matches!(result, Err(CryptoError::Unsupported)));
}

/// RSA signatures need a SHA-1 or SHA-2 digest.
#[test]
fn unsupported_rsa_signature_hashes() {
    type Rsa1024 = <C as Rsa>::Rsa1024;
    let mut rng = CRng::default();
    let key = Rsa1024::generate(&mut rng, 65537).unwrap();
    let digest = TpmtHa::new(TpmiAlgHash::Sha3_256, &[0x5a; 32]).unwrap();
    let mut sig = [0; 128];
    let result = key.rsassa_sign(&mut rng, digest, &mut sig);
    assert_eq!(result, Err(CryptoError::Unsupported));
    let result = key.rsapss_sign(&mut rng, digest, &mut sig);
    assert_eq!(result, Err(CryptoError::Unsupported));
}

/// HashML-DSA needs a FIPS 204 approved hash (not SHA-1).
#[test]
fn unsupported_hash_mldsa_sha1() {
    let mut rng = CRng::default();
    let key = MldsaPrivateKey::<C>::generate(&mut rng, TpmiMldsaParms::Mldsa44).unwrap();
    let mut buf = [0; MAX_SIGNATURE_BYTES];
    let result = key.sign_prehash(&mut rng, TpmiAlgHash::Sha1, b"", &[0; 20], &mut buf);
    assert_eq!(result, Err(CryptoError::Unsupported));
}

/// Multi-part EdDSA messages are copied into a 4096-byte buffer, as BoringSSL
/// needs them contiguous.
#[test]
fn eddsa_long_multi_part_messages() {
    type Ed25519 = <C as Ecc>::Ed25519;
    let mut rng = CRng::default();
    let key = Ed25519::generate(&mut rng, ()).unwrap();
    let (a, b) = ([0x41; 2048], [0x42; 2049]);
    let (mut r, mut s) = ([0; 32], [0; 32]);
    let result = key.sign_message(&[&a, &b], &mut r, &mut s);
    assert_eq!(result, Err(CryptoError::Unsupported));
    let result = Ed25519::verify_message(key.as_public(), &[&a, &b], &r, &s);
    assert_eq!(result, Err(CryptoError::Unsupported));
    // A single slice of any length is passed through directly.
    let whole = [a.as_slice(), b.as_slice()].concat();
    key.sign_message(&[&whole], &mut r, &mut s).unwrap();
    assert!(Ed25519::verify_message(key.as_public(), &[&whole], &r, &s).unwrap());
}

/// All five in-place AES modes round-trip cleanly without split-reborrow aliasing UB.
#[test]
fn aes_in_place_all_modes() {
    let key = <C as Symmetric>::Aes128::init(&[0x11; 16]).unwrap();
    let iv_init = [0x22; 16];
    let plain_bytes = *b"0123456789abcdef0123456789abcdef!";

    // CTR
    let mut buf = plain_bytes;
    let mut iv = iv_init;
    key.ctr(&mut iv, &mut buf).unwrap();
    assert_ne!(buf, plain_bytes);
    let mut iv = iv_init;
    key.ctr(&mut iv, &mut buf).unwrap();
    assert_eq!(buf, plain_bytes);

    // OFB
    let mut buf = plain_bytes;
    let mut iv = iv_init;
    key.ofb(&mut iv, &mut buf).unwrap();
    assert_ne!(buf, plain_bytes);
    let mut iv = iv_init;
    key.ofb(&mut iv, &mut buf).unwrap();
    assert_eq!(buf, plain_bytes);

    // CFB
    let mut buf = plain_bytes;
    let mut iv = iv_init;
    key.cfb(Direction::Encrypt, &mut iv, &mut buf).unwrap();
    assert_ne!(buf, plain_bytes);
    let mut iv = iv_init;
    key.cfb(Direction::Decrypt, &mut iv, &mut buf).unwrap();
    assert_eq!(buf, plain_bytes);

    // CBC
    let plain_blocks = [[0x33; 16], [0x44; 16]];
    let mut blocks = plain_blocks;
    let mut iv = iv_init;
    key.cbc(Direction::Encrypt, &mut iv, &mut blocks).unwrap();
    assert_ne!(blocks, plain_blocks);
    let mut iv = iv_init;
    key.cbc(Direction::Decrypt, &mut iv, &mut blocks).unwrap();
    assert_eq!(blocks, plain_blocks);

    // ECB
    let mut blocks = plain_blocks;
    key.ecb(Direction::Encrypt, &mut blocks).unwrap();
    assert_ne!(blocks, plain_blocks);
    key.ecb(Direction::Decrypt, &mut blocks).unwrap();
    assert_eq!(blocks, plain_blocks);
}

/// Reusing a spent `BoringSslHmacState` after `finalize` returns an error
/// rather than invoking BoringSSL on a cleansed `HMAC_CTX`.
#[test]
fn hmac_spent_state_rejected() {
    fn check<const N: usize, H: HmacState<N>>() {
        let mut state = H::init(b"secret-key").unwrap();
        state.update(b"message").unwrap();
        let mut out = [0u8; N];
        state.finalize(&mut out).unwrap();
        assert_eq!(state.update(b"more"), Err(CryptoError::Internal));
        assert_eq!(state.finalize(&mut out), Err(CryptoError::Internal));
    }

    check::<20, <C as Hmac>::Sha1>();
    check::<32, <C as Hmac>::Sha256>();
    check::<48, <C as Hmac>::Sha384>();
    check::<64, <C as Hmac>::Sha512>();
}

/// Keys remain `Send + Sync`, while mutable streaming/DRBG handles are `Send`
/// (and no longer inherit `Sync` from `Owned<T>`).
#[test]
fn send_sync_bounds() {
    fn assert_send<T: Send>() {}
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send::<tpm2_boringssl::BoringSslDrbg>();
    assert_send::<tpm2_boringssl::BoringSslHmacState<32>>();
    assert_send::<tpm2_boringssl::BoringSslCmacState<16>>();

    assert_send_sync::<tpm2_boringssl::BoringSslRsaPublicKey<256>>();
    assert_send_sync::<tpm2_boringssl::BoringSslRsaPrivateKey<256, 128>>();
    assert_send_sync::<tpm2_boringssl::BoringSslEccPublicKey<32>>();
    assert_send_sync::<tpm2_boringssl::BoringSslEccPrivateKey<32, 64>>();
}

/// `BoringSslAesKey::init` explicitly rejects non-AES key sizes without a
/// wrapping integer cast.
#[test]
fn unsupported_aes_key_sizes() {
    assert!(matches!(
        tpm2_boringssl::BoringSslAesKey::<0>::init(&[]),
        Err(CryptoError::Unsupported)
    ));
    assert!(matches!(
        tpm2_boringssl::BoringSslAesKey::<15>::init(&[0; 15]),
        Err(CryptoError::Unsupported)
    ));
    assert!(matches!(
        tpm2_boringssl::BoringSslAesKey::<17>::init(&[0; 17]),
        Err(CryptoError::Unsupported)
    ));
    assert!(matches!(
        tpm2_boringssl::BoringSslAesKey::<64>::init(&[0; 64]),
        Err(CryptoError::Unsupported)
    ));
}
