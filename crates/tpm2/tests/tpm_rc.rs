use tpm2::errors::{Fmt1, Position, TpmRc};

#[test]
fn tpm_rc_fmt1_and_position_invariants() {
    assert_eq!(size_of::<Fmt1>(), 1);
    assert_eq!(size_of::<Option<Fmt1>>(), 1);
    assert_eq!(size_of::<Position>(), 2);
    assert_eq!(size_of::<Option<(Fmt1, Option<Position>)>>(), 4);

    // Format-0 classification, warnings, and vendor codes.
    assert!(TpmRc::FAILURE.is_fmt0());
    assert!(!TpmRc::FAILURE.is_fmt1());
    assert!(!TpmRc::FAILURE.is_warning());
    assert!(!TpmRc::FAILURE.is_vendor());
    assert_eq!(TpmRc::FAILURE.to_fmt1(), None);

    assert!(TpmRc::RETRY.is_fmt0() && TpmRc::RETRY.is_warning() && !TpmRc::RETRY.is_vendor());

    let ve = TpmRc::vendor_error(0x05);
    assert!(ve.is_fmt0() && ve.is_vendor() && !ve.is_warning());
    let vw = TpmRc::vendor_warning(0x05);
    assert!(vw.is_fmt0() && vw.is_vendor() && vw.is_warning());

    // Legacy BAD_TAG is Format-Zero legacy (V=0, not TPM 2.0 ver1, not fmt1);
    // reserved high bits are neither fmt0 nor fmt1.
    assert!(
        TpmRc::BAD_TAG.is_fmt0()
            && TpmRc::BAD_TAG.is_legacy()
            && !TpmRc::BAD_TAG.is_ver1()
            && !TpmRc::BAD_TAG.is_fmt1()
    );
    assert_eq!(TpmRc::BAD_TAG.to_fmt1(), None);
    let reserved = TpmRc::new(0x1000_0084).unwrap();
    assert!(!reserved.is_fmt1() && reserved.to_fmt1().is_none());

    // PartialEq<Fmt1> ignores Position, whereas TpmRc == TpmRc preserves it.
    let val_p1 = TpmRc::VALUE.with(Position::parameter(1));
    assert!(val_p1.is_fmt1() && !val_p1.is_fmt0());
    assert_eq!(val_p1, TpmRc::VALUE);
    assert_eq!(TpmRc::VALUE, val_p1);
    assert_ne!(val_p1, TpmRc::VALUE.to_rc());
    assert_ne!(TpmRc::FAILURE, TpmRc::VALUE);
    assert_ne!(TpmRc::BAD_TAG, TpmRc::VALUE);

    // Unspecified position encodings (P=1,N=0 -> 0x040; S=1,N=0 -> 0x800) normalize to None.
    for mask in [0x040, 0x800] {
        let rc = TpmRc::new(TpmRc::VALUE.to_rc().get() | mask).unwrap();
        assert_eq!(rc.to_fmt1(), Some((TpmRc::VALUE, None)));
    }

    // Parameter 8 sets bit 11 (same bit as FMT1_S), but P=1 keeps it a parameter.
    let val_p8 = TpmRc::VALUE.with(Position::parameter(8));
    assert_eq!(
        val_p8.to_fmt1(),
        Some((TpmRc::VALUE, Some(Position::parameter(8))))
    );

    for n in 1..=7 {
        let h = Position::handle(n);
        assert_eq!(
            (h.handle_num(), h.session_num(), h.parameter_num()),
            (Some(n), None, None)
        );
        let s = Position::session(n);
        assert_eq!(
            (s.handle_num(), s.session_num(), s.parameter_num()),
            (None, Some(n), None)
        );
    }
    for n in 1..=15 {
        let p = Position::parameter(n);
        assert_eq!(
            (p.handle_num(), p.session_num(), p.parameter_num()),
            (None, None, Some(n))
        );
    }

    assert_eq!(format!("{}", TpmRc::VALUE), "Fmt1(0x084)");
    assert_eq!(format!("{}", val_p1), "TPM_RC(0x1C4)");
    assert_eq!(format!("{}", Position::handle(2)), "Position::handle(2)");
    assert_eq!(format!("{}", Position::session(3)), "Position::session(3)");
    assert_eq!(
        format!("{}", Position::parameter(8)),
        "Position::parameter(8)"
    );
}
