use tpm2::errors::{Position, TpmRc, UnmarshalError};
use tpm2::*;

#[test]
fn alg_sym_distinguishes_algorithm_from_key_bits() {
    assert_eq!(
        AlgSym::unmarshal(&mut &Alg::SHA256.id().to_be_bytes()[..]),
        Err(UnmarshalError::Symmetric)
    );

    #[cfg(feature = "aes128")]
    {
        let [a, b] = Alg::AES.id().to_be_bytes();
        let [c, d] = 999u16.to_be_bytes();
        assert_eq!(
            AlgSym::unmarshal(&mut &[a, b, c, d][..]),
            Err(UnmarshalError::Value)
        );
    }
}

#[test]
fn eager_object_type_validation() {
    assert_eq!(
        TpmtSensitive::unmarshal(&mut &Alg::SHA256.id().to_be_bytes()[..]),
        Err(UnmarshalError::Type)
    );
}

#[test]
fn tpm2b_size_error_mapping() {
    let oversized_digest = ((Tpm2bDigest::CAP + 1) as u16).to_be_bytes();
    assert_eq!(
        Tpm2bDigest::unmarshal(&mut &oversized_digest[..]),
        Err(UnmarshalError::Size)
    );
    assert_eq!(
        Tpm2bSensitiveCreate::unmarshal(&mut &[0, 1, 0xAA][..]),
        Err(UnmarshalError::Size)
    );
}

#[test]
fn tpmt_nv_public_2_invalid_selector() {
    assert_eq!(
        TpmtNvPublic2::unmarshal(&mut &[0xFF][..]),
        Err(UnmarshalError::Selector)
    );
}

#[test]
fn unmarshal_error_to_rc_and_position() {
    assert_eq!(size_of::<UnmarshalError>(), 1);
    let p2 = Position::parameter(2);
    for (err, fmt1) in [
        (UnmarshalError::Insufficient, TpmRc::INSUFFICIENT),
        (UnmarshalError::Size, TpmRc::SIZE),
        (UnmarshalError::Value, TpmRc::VALUE),
        (UnmarshalError::ReservedBits, TpmRc::RESERVED_BITS),
        (UnmarshalError::Curve, TpmRc::CURVE),
        (UnmarshalError::Hash, TpmRc::HASH),
        (UnmarshalError::Kdf, TpmRc::KDF),
        (UnmarshalError::Mode, TpmRc::MODE),
        (UnmarshalError::Parms, TpmRc::PARMS),
        (UnmarshalError::Scheme, TpmRc::SCHEME),
        (UnmarshalError::Selector, TpmRc::SELECTOR),
        (UnmarshalError::Symmetric, TpmRc::SYMMETRIC),
        (UnmarshalError::Tag, TpmRc::TAG),
        (UnmarshalError::Type, TpmRc::TYPE),
        (UnmarshalError::Handle, TpmRc::HANDLE),
    ] {
        assert_eq!(err.to_rc(), fmt1.to_rc());
        assert_eq!(err.with(p2), fmt1.with(p2));
    }
    assert_eq!(
        format!("{}", UnmarshalError::Insufficient),
        "Insufficient (TPM_RC(0x09A))"
    );
}
