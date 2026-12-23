#![cfg(feature = "sha256")]

use tpm2::errors::UnmarshalError;
use tpm2::{Handle, Marshal, Name, NameBuf, TpmtHa, Unmarshal};

const DIGEST: [u8; 32] = [7; 32];

fn assert_round_trip(name: Name<'_>, bare: &[u8]) {
    let mut buf = [0u8; Name::MAX_BYTES];
    assert_eq!(name.to_bytes(&mut buf), bare);

    let mut wire = [0u8; Name::MAX_SIZE];
    let n = name.marshal(&mut wire);
    assert_eq!(wire[..2], (bare.len() as u16).to_be_bytes());
    assert_eq!(&wire[2..n], bare);

    let mut src = &wire[..n];
    assert_eq!(Name::unmarshal(&mut src), Ok(name));
    assert!(src.is_empty());

    let owned = name.to_buf();
    assert_eq!(owned, name);
    assert_eq!(name, owned);
    assert_eq!(Name::from(&owned), name);
    assert_eq!(NameBuf::from(name), owned);
}

#[test]
fn name_encoding() {
    assert_round_trip(Name::Empty, &[]);
    assert_round_trip(Name::Handle(Handle::RH_OWNER), &[0x40, 0, 0, 1]);
    let mut bare = [7u8; 34];
    bare[..2].copy_from_slice(&[0x00, 0x0b]);
    assert_round_trip(Name::Digest(TpmtHa::Sha256(&DIGEST)), &bare);
}

#[test]
fn name_rejects_malformed() {
    let mut unknown_alg = [0u8; 36];
    unknown_alg[..4].copy_from_slice(&[0, 34, 0xff, 0xff]);
    let mut wrong_len = [0u8; 36];
    wrong_len[..4].copy_from_slice(&[0, 34, 0x00, 0x0c]); // SHA-384
    let mut trailing_byte = [0u8; 37];
    trailing_byte[..4].copy_from_slice(&[0, 35, 0x00, 0x0b]); // SHA-256 + 1 trailing byte

    let wrong_len_err = if cfg!(feature = "sha384") {
        UnmarshalError::Size
    } else {
        UnmarshalError::Hash
    };

    let mut oversized = [0u8; Name::MAX_BYTES + 3];
    oversized[..2].copy_from_slice(&((Name::MAX_BYTES as u16) + 1).to_be_bytes());
    oversized[2..4].copy_from_slice(&[0xff, 0xff]);
    let oversized_truncated = ((Name::MAX_BYTES as u16) + 1).to_be_bytes();

    let bad: [(&[u8], UnmarshalError); 12] = [
        (&[], UnmarshalError::Insufficient),
        (&[0, 1], UnmarshalError::Insufficient),
        (&[0, 1, 0xAA], UnmarshalError::Size),
        (&[0, 2, 0x00, 0x10], UnmarshalError::Hash), // TPM_ALG_NULL
        (&[0, 3, 1, 2, 3], UnmarshalError::Hash),
        (&[0, 4, 0x40, 0, 0], UnmarshalError::Insufficient),
        (&[0, 6, 0x00, 0x0b, 1, 2, 3, 4], UnmarshalError::Size),
        (&unknown_alg, UnmarshalError::Hash),
        (&wrong_len, wrong_len_err),
        (&trailing_byte, UnmarshalError::Size),
        (&oversized, UnmarshalError::Size),
        (&oversized_truncated, UnmarshalError::Size),
    ];
    for (mut src, expected) in bad {
        assert_eq!(Name::unmarshal(&mut src), Err(expected), "{src:?}");
    }
}
