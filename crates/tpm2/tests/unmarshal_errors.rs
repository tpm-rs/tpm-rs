use tpm2::errors::{Position, TpmRc, UnmarshalError};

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
