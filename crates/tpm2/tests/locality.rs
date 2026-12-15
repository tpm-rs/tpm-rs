use tpm2::{Locality, Marshal, TpmaLocality, Unmarshal, errors::UnmarshalError};

#[test]
fn locality_size_and_niche() {
    assert_eq!(size_of::<Locality>(), 1);
    assert_eq!(size_of::<Option<Locality>>(), 1);
    assert_eq!(Locality::default(), Locality::ZERO);
}

#[test]
fn locality_from_id_and_tpma_exhaustive() {
    let std_locs = [
        (0u8, Locality::ZERO, TpmaLocality::ZERO, 1u8 << 0),
        (1u8, Locality::ONE, TpmaLocality::ONE, 1u8 << 1),
        (2u8, Locality::TWO, TpmaLocality::TWO, 1u8 << 2),
        (3u8, Locality::THREE, TpmaLocality::THREE, 1u8 << 3),
        (4u8, Locality::FOUR, TpmaLocality::FOUR, 1u8 << 4),
    ];

    for (id, loc, tpma, wire) in std_locs {
        assert_eq!(Locality::from_id(id), Some(loc));
        assert_eq!(loc.id(), id);
        assert!(!loc.is_extended());
        assert_eq!(TpmaLocality::from(loc), tpma);
        assert_eq!(tpma.0, wire);
        assert!(!tpma.is_extended());
        assert_eq!(Locality::try_from(tpma), Ok(loc));
        assert_eq!(format!("{loc:?}"), format!("Locality({id})"));
        assert_eq!(format!("{loc}"), format!("{id}"));
    }

    // Localities 5..=31 are invalid.
    for id in 5..=31 {
        assert_eq!(Locality::from_id(id), None);
    }

    // Extended localities 32..=255.
    for id in 32..=255 {
        let loc = Locality::from_id(id).unwrap();
        assert_eq!(loc.id(), id);
        assert!(loc.is_extended());
        let tpma = TpmaLocality::from(loc);
        assert_eq!(tpma.0, id);
        assert!(tpma.is_extended());
        assert_eq!(Locality::try_from(tpma), Ok(loc));
    }

    // Exhaustive TryFrom<TpmaLocality> over all 256 byte values.
    for byte in 0..=255u8 {
        let tpma = TpmaLocality(byte);
        let expected_valid = byte >= 32 || byte.is_power_of_two();
        match Locality::try_from(tpma) {
            Ok(loc) => {
                assert!(expected_valid, "byte {byte:#x} should be rejected");
                assert_eq!(TpmaLocality::from(loc), tpma);
            }
            Err(err) => {
                assert!(!expected_valid, "byte {byte:#x} should be accepted");
                assert_eq!(err, UnmarshalError::Value);
            }
        }
    }
}

#[test]
fn locality_ordering_matches_id() {
    let mut prev = Locality::ZERO;
    for id in (1..=4).chain(32..=255) {
        let curr = Locality::from_id(id).unwrap();
        assert!(prev < curr);
        prev = curr;
    }
}

#[test]
fn tpma_locality_contains_and_marshal() {
    for id in (0..=4).chain(32..=255) {
        let loc = Locality::from_id(id).unwrap();
        assert!(!TpmaLocality::NONE.contains(loc));
        assert_eq!(TpmaLocality::ALL.contains(loc), id <= 4);
    }

    let mask = TpmaLocality(TpmaLocality::ONE.0 | TpmaLocality::THREE.0);
    assert!(!mask.is_extended());
    assert!(!mask.contains(Locality::ZERO));
    assert!(mask.contains(Locality::ONE));
    assert!(!mask.contains(Locality::TWO));
    assert!(mask.contains(Locality::THREE));
    assert!(!mask.contains(Locality::FOUR));
    // Extended locality 33 (0x21 = 0b0010_0001) and 34 (0x22 = 0b0010_0010) share low bits
    // with standard localities, but must never match standard bitmasks or vice versa.
    for ext_id in [32u8, 33, 34, 42, 255] {
        let ext_loc = Locality::from_id(ext_id).unwrap();
        assert!(!mask.contains(ext_loc));
        let ext_tpma = TpmaLocality::from(ext_loc);
        assert!(ext_tpma.contains(ext_loc));
        assert!(!ext_tpma.contains(Locality::ZERO));
        assert!(!ext_tpma.contains(Locality::ONE));
        assert!(!ext_tpma.contains(Locality::FOUR));
    }
    assert!(!TpmaLocality(33).contains(Locality::from_id(32).unwrap()));

    let mut buf = [0u8; TpmaLocality::MAX_SIZE];
    assert_eq!(mask.marshal(&mut buf), 1);
    assert_eq!(buf, [0x0A]);
    let mut slice = &buf[..];
    assert_eq!(TpmaLocality::unmarshal(&mut slice), Ok(mask));
    assert!(slice.is_empty());
}
