//! TPM2_Rewrap: re-wrapping duplication blobs between parents and blob validation.

use crate::_common::*;
use testing::tpm::Tpm;
use tpm2::commands::Rewrap;
use tpm2::errors::TpmRc;
use tpm2::{Handle, Name, Tpm2bEncryptedSecret, Tpm2bPrivate, *};

/// The capacity of this TPM's `TPM2B_PRIVATE` (`sizeof(_PRIVATE)` of its profile: RSA keys of up
/// to 2048 bits, the default features of `tpm2`; 910 octets with SHA-512).
const PRIVATE_CAP: usize = tpm2::Tpm2bPrivate::CAP;

/// Rewrap to an ECC/NULL parent produces a fresh seed that imports and loads; max-size unwrapped duplicate is VALUE+P1.
///
/// tpm2-rewrap-reuses-old-protection-seed-instead
#[test]
fn fresh_seed_for_new_parent() {
    let mut sim = Tpm::new();
    let srk = owner_srk(&mut sim);
    let ecc_parent = try_create_primary_in(
        &mut sim,
        Handle::RH_OWNER,
        ecc_storage_template_with(TpmiAlgHash::Sha256, TpmaObject::empty()),
        &[],
    )
    .unwrap()
    .0;
    let (obj, obj_rsp) = create_and_load(
        &mut sim,
        srk,
        duplicable_sign_template(TpmiAlgHash::Sha256),
        &[],
        &[],
    );
    let name = read_public(&mut sim, obj).unwrap().name;

    // Unwrapped duplicate -> Rewrap to an ECC parent (fresh ECDH seed) -> Import -> Load.
    let dup = duplicate(&mut sim, obj, Handle::RH_NULL, None).unwrap();
    // Free the slots of the source object and its parent for the Load below.
    flush_context(&mut sim, obj).unwrap();
    flush_context(&mut sim, srk).unwrap();
    let wrapped = rewrap(
        &mut sim,
        Handle::RH_NULL,
        ecc_parent,
        dup.duplicate,
        name,
        Tpm2bEncryptedSecret::default(),
    )
    .expect("Rewrap to an ECC parent");
    assert!(wrapped.out_sym_seed.get_size() > 0);
    let private = import(
        &mut sim,
        ecc_parent,
        obj_rsp.out_public,
        wrapped.out_duplicate,
        wrapped.out_sym_seed,
    )
    .expect("Import of a rewrapped duplicate");
    load(&mut sim, ecc_parent, private, obj_rsp.out_public).unwrap();

    // ECC old parent: unwrap and wrap again to a NULL parent.
    let back = rewrap(
        &mut sim,
        ecc_parent,
        Handle::RH_NULL,
        wrapped.out_duplicate,
        name,
        wrapped.out_sym_seed,
    )
    .expect("Rewrap from an ECC parent");
    assert_eq!(back.out_duplicate.get_buffer(), dup.duplicate.get_buffer());

    // A larger inDuplicate does not unmarshal (Part 2, TPM2B_PRIVATE: #TPM_RC_SIZE).
    let too_big = vec![0x42u8; PRIVATE_CAP + 1];
    let mut cmd = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0x01, 0x52, 0x40, 0, 0, 7];
    cmd.extend_from_slice(&ecc_parent.0.to_be_bytes());
    cmd.extend_from_slice(&[0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 1, 0, 0]);
    cmd.extend_from_slice(&((PRIVATE_CAP + 1) as u16).to_be_bytes());
    cmd.extend_from_slice(&too_big);
    cmd.extend_from_slice(&[0, 0, 0, 0]);
    let len = cmd.len() as u32;
    cmd[2..6].copy_from_slice(&len.to_be_bytes());
    let rsp = sim.send_command(&cmd);
    assert_eq!(&rsp[6..10], &rc_p(TpmRc::SIZE, 1).to_be_bytes());

    // A maximum-size unwrapped duplicate can not get an outer wrapper: VALUE + RC_P1 (no panic).
    let big = vec![0x42u8; PRIVATE_CAP];
    assert_eq!(
        rewrap(
            &mut sim,
            Handle::RH_NULL,
            ecc_parent,
            Tpm2bPrivate::from_bytes(leak_bytes(&big)).unwrap(),
            name,
            Tpm2bEncryptedSecret::default(),
        )
        .unwrap_err(),
        rc_p(TpmRc::VALUE, 1)
    );
}

/// Rewrap reports truncated (INSUFFICIENT), corrupted (INTEGRITY) and overflowing (VALUE) inDuplicate at RC_P1.
///
/// tpm2-rewrap-unwrap-outer-and-overflow-missing-rc-p1-error-positions
#[test]
fn malformed_duplicate_error_positions() {
    let mut sim = Tpm::new();
    let srk = owner_srk(&mut sim);
    let parent = try_create_primary_in(
        &mut sim,
        Handle::RH_OWNER,
        rsa_storage_template_with(TpmiAlgHash::Sha256, TpmaObject::empty()),
        &[],
    )
    .unwrap()
    .0;
    let (obj, _) = create_and_load(
        &mut sim,
        srk,
        duplicable_sign_template(TpmiAlgHash::Sha256),
        &[],
        &[],
    );
    let name = read_public(&mut sim, obj).unwrap().name;
    let dup = duplicate(&mut sim, obj, parent, None).unwrap();

    // Truncated inDuplicate -> INSUFFICIENT + RC_P1.
    assert_eq!(
        rewrap(
            &mut sim,
            parent,
            Handle::RH_NULL,
            Tpm2bPrivate::from_bytes(&[0]).unwrap(),
            name,
            dup.out_sym_seed,
        )
        .unwrap_err(),
        rc_p(TpmRc::INSUFFICIENT, 1)
    );
    // Corrupted integrity -> INTEGRITY + RC_P1.
    let mut blob = dup.duplicate.get_buffer().to_vec();
    blob[3] ^= 1;
    assert_eq!(
        rewrap(
            &mut sim,
            parent,
            Handle::RH_NULL,
            Tpm2bPrivate::from_bytes(leak_bytes(&blob)).unwrap(),
            name,
            dup.out_sym_seed,
        )
        .unwrap_err(),
        rc_p(TpmRc::INTEGRITY, 1)
    );
    // Output overflow -> VALUE + RC_P1.
    let big = vec![0x42u8; PRIVATE_CAP];
    assert_eq!(
        rewrap(
            &mut sim,
            Handle::RH_NULL,
            parent,
            Tpm2bPrivate::from_bytes(leak_bytes(&big)).unwrap(),
            name,
            Tpm2bEncryptedSecret::default(),
        )
        .unwrap_err(),
        rc_p(TpmRc::VALUE, 1)
    );
}

/// Rewrap with NULL old and new parents returns the input blob and an empty seed.
#[test]
fn null_parents_pass_blob_through() {
    let mut sim = Tpm::new();

    let test_blob = [1, 2, 3, 4, 5, 6, 7, 8];
    let cmd = Rewrap {
        old_parent: crate::_common::opt_obj_handle(Handle::RH_NULL),
        new_parent: crate::_common::opt_obj_handle(Handle::RH_NULL),
        in_duplicate: Tpm2bPrivate::from_bytes(&test_blob).unwrap(),
        name: Name::Empty,
        in_sym_seed: Tpm2bEncryptedSecret::default(),
    };

    let resp = execute_with_password_sessions(&mut sim, &cmd, 1, &[])
        .expect("Rewrap with null parents failed");

    assert_eq!(resp.out_duplicate.get_buffer(), &test_blob);
    assert_eq!(resp.out_sym_seed.get_size(), 0);
}

/// Rewrap with a non-empty inSymSeed and NULL oldParent fails.
#[test]
fn seed_with_null_old_parent_rejected() {
    let mut sim = Tpm::new();

    // Non-empty in_sym_seed with RHNull old_parent must return handle error
    let cmd = Rewrap {
        old_parent: crate::_common::opt_obj_handle(Handle::RH_NULL),
        new_parent: crate::_common::opt_obj_handle(Handle::RH_NULL),
        in_duplicate: Tpm2bPrivate::default(),
        name: Name::Empty,
        in_sym_seed: Tpm2bEncryptedSecret::from_bytes(&[1u8; 16]).unwrap(),
    };

    let err = execute_with_password_sessions(&mut sim, &cmd, 1, &[])
        .map(|_| ())
        .expect_err("Rewrap should fail when in_sym_seed is non-empty for null old_parent");

    assert_ne!(err, 0);
}
