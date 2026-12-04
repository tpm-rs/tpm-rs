#![cfg(feature = "sha256")]

use tpm2::{TpmiAlgHash, TpmtHa, TpmtHaBuf};

const BYTES: [u8; 32] = [0xab; 32];

#[test]
fn tpmt_ha_buf_conversions() {
    let view = TpmtHa::Sha256(&BYTES);
    let buf = view.to_buf();

    assert_eq!(buf.hash_alg(), TpmiAlgHash::Sha256);
    assert_eq!(buf.digest(), &BYTES);
    assert_eq!(buf, view);
    assert_eq!(view, buf);
    assert_eq!(TpmtHa::from(&buf), view);
    assert_eq!(TpmtHaBuf::from(view), buf);
}

#[test]
fn tpmt_ha_buf_constructors() {
    let view = TpmtHa::Sha256(&BYTES);
    assert_eq!(
        TpmtHaBuf::new(TpmiAlgHash::Sha256, &BYTES),
        Some(view.to_buf())
    );
    assert_eq!(TpmtHaBuf::new(TpmiAlgHash::Sha256, &BYTES[..16]), None);

    let mut zeroed = TpmtHaBuf::zeroed(TpmiAlgHash::Sha256);
    assert_eq!(zeroed.digest(), &[0u8; 32]);
    zeroed.digest_mut().copy_from_slice(&BYTES);
    assert_eq!(zeroed, view);
}
