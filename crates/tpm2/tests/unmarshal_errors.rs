use tpm2::errors::{Position, TpmRc, UnmarshalError};
use tpm2::*;

fn assert_err<'a, T: Unmarshal<'a> + core::fmt::Debug>(mut src: &'a [u8], err: UnmarshalError) {
    assert_eq!(T::unmarshal(&mut src).unwrap_err(), err);
}

#[test]
fn distinct_unmarshal_error_codes() {
    let sha256 = Alg::SHA256.id().to_be_bytes();
    assert_err::<u16>(&[0x00], UnmarshalError::Insufficient);
    assert_err::<bool>(&[2], UnmarshalError::Value);
    assert_err::<TpmSu>(&[0, 2], UnmarshalError::Value);
    assert_err::<TpmEccCurve>(&0xFFFFu16.to_be_bytes(), UnmarshalError::Curve);
    assert_err::<TpmiAlgHash>(&Alg::NULL.id().to_be_bytes(), UnmarshalError::Hash);
    assert_err::<Option<TpmiAlgKdf>>(&sha256, UnmarshalError::Kdf);
    assert_err::<Option<TpmiAlgCipherMode>>(&sha256, UnmarshalError::Mode);
    #[cfg(feature = "mlkem")]
    assert_err::<TpmiMlkemParms>(&0xFFFFu16.to_be_bytes(), UnmarshalError::Parms);
    #[cfg(feature = "mldsa")]
    assert_err::<TpmiMldsaParms>(&0xFFFFu16.to_be_bytes(), UnmarshalError::Parms);
    assert_err::<TpmtSignature>(&sha256, UnmarshalError::Scheme);
    assert_err::<Option<TpmtSigScheme>>(&sha256, UnmarshalError::Scheme);
    assert_eq!(
        TpmuAttest::unmarshal_variant(TpmSt::NULL, &mut &[][..]),
        Err(UnmarshalError::Selector)
    );
    assert_err::<TpmtTkCreation>(&TpmSt::NULL.id().to_be_bytes(), UnmarshalError::Tag);
    assert_err::<TpmtPublicParms>(&sha256, UnmarshalError::Type);
    assert_err::<TpmiStCommandTag>(&TpmSt::NULL.id().to_be_bytes(), UnmarshalError::Tag);
    assert_err::<TpmiStCommandTag>(&[0x80], UnmarshalError::Insufficient);
}

#[test]
fn alg_sym_distinguishes_algorithm_from_key_bits() {
    assert_err::<AlgSym>(&Alg::SHA256.id().to_be_bytes(), UnmarshalError::Symmetric);

    #[cfg(feature = "aes128")]
    {
        let [a, b] = Alg::AES.id().to_be_bytes();
        let [c, d] = 999u16.to_be_bytes();
        assert_err::<AlgSym>(&[a, b, c, d], UnmarshalError::Value);
    }
}

#[test]
fn eager_object_type_validation() {
    assert_err::<TpmtSensitive>(&Alg::SHA256.id().to_be_bytes(), UnmarshalError::Type);
}

#[test]
fn tpm2b_checks_max_size_before_insufficient() {
    assert_err::<Tpm2bDigest>(
        &((Tpm2bDigest::CAP + 1) as u16).to_be_bytes(),
        UnmarshalError::Size,
    );
    assert_err::<Tpm2bSensitiveCreate>(
        &((Tpm2bSensitiveCreate::CAP + 1) as u16).to_be_bytes(),
        UnmarshalError::Size,
    );
    assert_err::<Tpm2bSensitiveCreate>(&[0, 1, 0xAA], UnmarshalError::Size);
}

#[test]
fn tpmt_nv_public_2_selector_and_handle_type() {
    assert_err::<TpmtNvPublic2>(&[0xFF], UnmarshalError::Selector);
    assert_err::<TpmtNvPublic2>(
        &[TpmHt::NVIndex as u8, 0x00, 0x00, 0x00, 0x01],
        UnmarshalError::Value,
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
