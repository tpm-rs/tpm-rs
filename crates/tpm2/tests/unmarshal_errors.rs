use tpm2::errors::{Position, TpmRc, UnmarshalError};
use tpm2::*;

#[test]
fn distinct_unmarshal_error_codes() {
    let sha256 = Alg::SHA256.id().to_be_bytes();
    let null_alg = Alg::NULL.id().to_be_bytes();
    let null_st = TpmSt::NULL.id().to_be_bytes();
    let bad_u16 = 0xFFFFu16.to_be_bytes();
    assert_eq!(
        u16::unmarshal(&mut &[0x00][..]),
        Err(UnmarshalError::Insufficient)
    );
    assert_eq!(bool::unmarshal(&mut &[2][..]), Err(UnmarshalError::Value));
    assert_eq!(
        TpmSu::unmarshal(&mut &[0, 2][..]),
        Err(UnmarshalError::Value)
    );
    assert_eq!(
        TpmEccCurve::unmarshal(&mut &bad_u16[..]),
        Err(UnmarshalError::Curve)
    );
    assert_eq!(
        TpmiAlgHash::unmarshal(&mut &null_alg[..]),
        Err(UnmarshalError::Hash)
    );
    assert_eq!(
        Option::<TpmiAlgKdf>::unmarshal(&mut &sha256[..]),
        Err(UnmarshalError::Kdf)
    );
    assert_eq!(
        Option::<TpmiAlgCipherMode>::unmarshal(&mut &sha256[..]),
        Err(UnmarshalError::Mode)
    );
    #[cfg(feature = "mlkem")]
    assert_eq!(
        TpmiMlkemParms::unmarshal(&mut &bad_u16[..]),
        Err(UnmarshalError::Parms)
    );
    #[cfg(feature = "mldsa")]
    assert_eq!(
        TpmiMldsaParms::unmarshal(&mut &bad_u16[..]),
        Err(UnmarshalError::Parms)
    );
    assert_eq!(
        TpmtSignature::unmarshal(&mut &sha256[..]),
        Err(UnmarshalError::Scheme)
    );
    assert_eq!(
        Option::<TpmtSigScheme>::unmarshal(&mut &sha256[..]),
        Err(UnmarshalError::Scheme)
    );
    assert_eq!(
        TpmuAttest::unmarshal_variant(TpmSt::NULL, &mut &[][..]),
        Err(UnmarshalError::Selector)
    );
    assert_eq!(
        TpmtTkCreation::unmarshal(&mut &null_st[..]),
        Err(UnmarshalError::Tag)
    );
    assert_eq!(
        TpmtPublicParms::unmarshal(&mut &sha256[..]),
        Err(UnmarshalError::Type)
    );
    assert_eq!(
        TpmiStCommandTag::unmarshal(&mut &null_st[..]),
        Err(UnmarshalError::Tag)
    );
    assert_eq!(
        TpmiStCommandTag::unmarshal(&mut &[0x80][..]),
        Err(UnmarshalError::Insufficient)
    );
}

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
    // Truncated inner struct returns Insufficient (matching TCG reference
    // unmarshaling), while size == 0 or size != consumed returns Size.
    assert_eq!(
        Tpm2bSensitiveCreate::unmarshal(&mut &[0, 1, 0xAA][..]),
        Err(UnmarshalError::Insufficient)
    );
    assert_eq!(
        Tpm2bSensitiveCreate::unmarshal(&mut &[0, 0][..]),
        Err(UnmarshalError::Size)
    );
    assert_eq!(
        Tpm2bSensitiveCreate::unmarshal(&mut &[0, 1, 0, 0, 0, 0][..]),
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
