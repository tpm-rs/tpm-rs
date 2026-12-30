use tpm2::*;

#[test]
fn test_attributes_field() {
    let mut cc = TpmaCc::NV | TpmaCc::FLUSHED | TpmaCc::command_index(0x8);
    assert_eq!(cc.get_command_index(), 0x8);
    cc.set_command_index(0xA0);
    assert_eq!(cc.get_command_index(), 0xA0);

    // Set a field to a value that is wider than the field.
    cc.set_c_handles(0xFF);
    assert_eq!(cc.get_c_handles(), 0x7, "Only the field bits should be set");
    assert_eq!(cc.get_command_index(), 0xA0);
    assert!(cc.contains(TpmaCc::NV));
    assert!((cc & TpmaCc::FLUSHED).0 != 0);

    let nv = TpmaNv::from(TpmNt::Counter) | TpmaNv::OWNERWRITE;
    let mut nv_exp = TpmaNvExp::from(nv) | TpmaNvExp::EXTERNAL_NV_ENCRYPTION;
    assert_eq!(nv_exp.get_index_type(), Some(TpmNt::Counter));
    nv_exp.set_type(TpmNt::Extend);
    assert_eq!(nv_exp.get_index_type(), Some(TpmNt::Extend));
    assert!(nv_exp.contains(TpmaNvExp::OWNERWRITE | TpmaNvExp::EXTERNAL_NV_ENCRYPTION));
    assert_eq!(TpmaNv::try_from(TpmaNvExp::from(nv)), Ok(nv));
    assert!(TpmaNv::try_from(nv_exp).is_err());
}

#[test]
fn test_sig_scheme_hash_and_crypto_error_map() {
    use tpm2::crypto::CryptoError;
    use tpm2::errors::TpmRc;

    assert_eq!(
        CryptoError::Unsupported.map_unsupported(TpmRc::HASH.to_rc()),
        TpmRc::HASH.to_rc()
    );
    assert_eq!(
        CryptoError::NoResult.map_unsupported(TpmRc::HASH.to_rc()),
        TpmRc::NO_RESULT
    );
    assert_eq!(
        CryptoError::Internal.map_unsupported(TpmRc::HASH.to_rc()),
        TpmRc::FAILURE
    );

    #[cfg(feature = "sha256")]
    {
        assert_eq!(
            TpmtSigScheme::Hmac(TpmiAlgHash::Sha256).hash_alg(),
            Some(TpmiAlgHash::Sha256)
        );
        #[cfg(feature = "ecdsa")]
        assert_eq!(
            TpmtSigScheme::Ecdsa(TpmiAlgHash::Sha256).hash_alg(),
            Some(TpmiAlgHash::Sha256)
        );
        #[cfg(feature = "mldsa")]
        assert_eq!(TpmtSigScheme::Mldsa.hash_alg(), None);
        #[cfg(feature = "eddsa")]
        assert_eq!(TpmtSigScheme::Eddsa.hash_alg(), None);
    }
}
