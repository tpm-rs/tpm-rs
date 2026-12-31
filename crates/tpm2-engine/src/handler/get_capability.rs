use tpm2::commands::{GetCapability, responses};
use tpm2::crypto::{
    Crypto, any_ecc_supported, any_ecdsa_supported, any_hash_mldsa_supported,
    any_mldsa_ext_mu_supported, any_mldsa_supported, any_mlkem_supported, any_rsa_supported,
    any_sm2_supported, any_weierstrass_ecc_supported, ecc_curve_supported, eddsa_supported,
    hash_supported, hmac_supported, mldsa_supported, mlkem_supported, montgomery_supported,
    sym_supported,
};
use tpm2::errors::{Position, TpmRc};
use tpm2::limits::{MAX_CAP_BUFFER, MaxBuffer, MaxNvBuffer, Tag};
use tpm2::{
    Alg, AlgSym, Handle, Locality, TpmCap, TpmEccCurve, TpmHt, TpmPt, TpmPtPcr, TpmaAlgorithm,
    TpmaCc, TpmaMemory, TpmaMlParameterSet, TpmaModes, TpmaPermanent, TpmaStartupClear,
    TpmiAlgHash, TpmiMldsaParms, TpmiMlkemParms, TpmiStCommandTag, TpmlAlgProperty, TpmlCc,
    TpmlCca, TpmlEccCurve, TpmlHandle, TpmlPcrSelection, TpmlTaggedPcrProperty, TpmlTaggedPolicy,
    TpmlTaggedTpmProperty, TpmsAlgProperty, TpmsCapabilityData, TpmsPcrSelect, TpmsPcrSelection,
    TpmsTaggedPcrSelect, TpmsTaggedPolicy, TpmsTaggedProperty, TpmtHaBuf,
};

use crate::Engine;
use crate::context::{max_object_context_size, max_session_context_size};
use crate::dispatch::{
    IMPLEMENTED_COMMANDS, MAX_COMMAND_SIZE, MAX_RESPONSE_BODY, MAX_RESPONSE_SIZE,
};
use crate::handler::{marshal_response, unmarshal_command};
use crate::nv::{IndexState, StorageError, nv_capacity};
use crate::pcr::PcrState;
use crate::platform::Platform;
use crate::session::{marshal_response_with_sessions, parse_sessions};
use crate::state::{MAX_ACTIVE_SESSIONS, NV_CLOCK_UPDATE_INTERVAL, SESSION_INDEX_MASK};

const P1: Position = Position::parameter(1);
const P2: Position = Position::parameter(2);

/// TPM 2.0 specification identification reported in `TPM_CAP_TPM_PROPERTIES`
/// (v1.85 + Errata v1).
const TPM_SPEC_FAMILY: u32 = u32::from_be_bytes(*b"2.0\0");
const TPM_SPEC_LEVEL: u32 = 0;
const TPM_SPEC_REVISION: u32 = 185;
const TPM_SPEC_ERRATA: u32 = 1;
const TPM_SPEC_YEAR: u32 = 0;

/// Handles `TPM2_GetCapability` (`0x0000017A`, Part 3 §30.2) in normal mode.
pub(crate) fn get_capability<P: Platform>(
    engine: &mut Engine<'_, P>,
    _locality: Locality,
    tag: TpmiStCommandTag,
    mut body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let sessions = parse_sessions(tag, &mut body, 0, &engine.state.sessions)?;
    let cmd: GetCapability = unmarshal_command(&[], body)?;

    let (more_data, capability_data) = build_capability_data(engine, &cmd)?;
    marshal_response_with_sessions(
        &responses::GetCapability {
            more_data,
            capability_data,
        },
        &sessions,
        rsp_body,
    )
}

/// Handles `TPM2_GetCapability` in Failure mode (Part 1 §9.4 & Part 3 §30.2).
///
/// Caller has already verified `tag == TPM_ST_NO_SESSIONS`.
/// Returns the mandatory vendor/firmware `TPM_CAP_TPM_PROPERTIES` subset
/// (`TPM_PT_MANUFACTURER`..=`TPM_PT_FIRMWARE_VERSION_2`), and an empty list
/// with `more_data = false` for other supported capabilities.
pub(crate) fn get_capability_failure_mode<P: Platform>(
    engine: &Engine<'_, P>,
    body: &[u8],
    rsp_body: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let cmd: GetCapability = unmarshal_command(&[], body).map_err(|_| TpmRc::FAILURE)?;

    let (more_data, capability_data) = match cmd.capability {
        TpmCap::TPMProperties => {
            let fw = engine.platform.firmware_version();
            let vs = engine.platform.vendor_strings();
            let props = [
                (TpmPt::Manufacturer, engine.platform.manufacturer()),
                (TpmPt::VendorString1, vs[0]),
                (TpmPt::VendorString2, vs[1]),
                (TpmPt::VendorString3, vs[2]),
                (TpmPt::VendorString4, vs[3]),
                (TpmPt::VendorTPMType, engine.platform.vendor_tpm_type()),
                (TpmPt::FirmwareVersion1, (fw >> 32) as u32),
                (TpmPt::FirmwareVersion2, fw as u32),
            ];
            let start = cmd.property.max(u32::from(TpmPt::Manufacturer));
            let end = u32::from(TpmPt::FirmwareVersion2);
            let mut out = [TpmsTaggedProperty {
                property: TpmPt::FamilyIndicator,
                value: 0,
            }; TpmlTaggedTpmProperty::CAP];
            let mut count = 0;
            let mut more_data = false;
            let max = (cmd.property_count as usize).min(TpmlTaggedTpmProperty::CAP);

            if start <= end {
                for &(property, value) in &props {
                    if u32::from(property) >= start {
                        if count < max {
                            out[count] = TpmsTaggedProperty { property, value };
                            count += 1;
                        } else {
                            more_data = true;
                            break;
                        }
                    }
                }
            }
            (
                more_data,
                TpmsCapabilityData::TpmProperties(
                    TpmlTaggedTpmProperty::new(&out[..count]).ok_or(TpmRc::FAILURE)?,
                ),
            )
        }
        TpmCap::Algs => (
            false,
            TpmsCapabilityData::Algorithms(TpmlAlgProperty::default()),
        ),
        TpmCap::Handles => (false, TpmsCapabilityData::Handles(TpmlHandle::default())),
        TpmCap::Commands => (false, TpmsCapabilityData::Command(TpmlCca::default())),
        TpmCap::PPCommands => (false, TpmsCapabilityData::PPCommands(TpmlCc::default())),
        TpmCap::AuditCommands => (false, TpmsCapabilityData::AuditCommands(TpmlCc::default())),
        TpmCap::PCRs => (
            false,
            TpmsCapabilityData::AssignedPcr(TpmlPcrSelection::default()),
        ),
        TpmCap::PCRProperties => (
            false,
            TpmsCapabilityData::PcrProperties(TpmlTaggedPcrProperty::default()),
        ),
        TpmCap::ECCCurves => (
            false,
            TpmsCapabilityData::EccCurves(TpmlEccCurve::default()),
        ),
        TpmCap::AuthPolicies => (
            false,
            TpmsCapabilityData::AuthPolicies(TpmlTaggedPolicy::default()),
        ),
        _ => return Err(TpmRc::FAILURE),
    };

    let rsp = responses::GetCapability {
        more_data,
        capability_data,
    };
    Ok(marshal_response(&rsp, rsp_body))
}

fn build_capability_data<'a, P: Platform>(
    engine: &'a Engine<'_, P>,
    cmd: &GetCapability,
) -> Result<(bool, TpmsCapabilityData<'a>), TpmRc> {
    match cmd.capability {
        TpmCap::Algs => cap_algs::<P::Crypto>(cmd.property, cmd.property_count),
        TpmCap::Handles => cap_handles(engine, cmd.property, cmd.property_count),
        TpmCap::Commands => cap_commands(cmd.property, cmd.property_count),
        TpmCap::PPCommands => Ok((false, TpmsCapabilityData::PPCommands(TpmlCc::default()))),
        TpmCap::AuditCommands => Ok((false, TpmsCapabilityData::AuditCommands(TpmlCc::default()))),
        TpmCap::PCRs => cap_pcrs(engine, cmd.property, cmd.property_count),
        TpmCap::TPMProperties => cap_tpm_properties(engine, cmd.property, cmd.property_count),
        TpmCap::PCRProperties => cap_pcr_properties(engine, cmd.property, cmd.property_count),
        TpmCap::ECCCurves => cap_ecc_curves::<P::Crypto>(cmd.property, cmd.property_count),
        TpmCap::AuthPolicies => cap_auth_policies(engine, cmd.property, cmd.property_count),
        // ACTs are not implemented (matches `tcgtpm` when `!ACT_SUPPORT`).
        TpmCap::ACT => Err(TpmRc::VALUE.with(P2)),
        // SPDM capabilities (`PubKeys`, `SpdmSessionInfo`) are not implemented.
        _ => Err(TpmRc::VALUE.with(P1)),
    }
}

fn pcr_count<S: PcrState>(pcrs: &S) -> usize {
    let mut n = 0;
    while n < TpmsPcrSelect::MAX_PCRS && pcrs.attributes(n).is_some() {
        n += 1;
    }
    n
}

fn any_hash_supported<C: Crypto>() -> bool {
    TpmiAlgHash::ALL.iter().copied().any(hash_supported::<C>)
}

fn any_hmac_supported<C: Crypto>() -> bool {
    TpmiAlgHash::ALL.iter().copied().any(hmac_supported::<C>)
}

fn any_sym_family<C: Crypto>(family: Alg) -> bool {
    AlgSym::ALL
        .iter()
        .copied()
        .any(|alg| alg.algorithm() == family && sym_supported::<C>(alg))
}

fn any_sym_supported<C: Crypto>() -> bool {
    AlgSym::ALL.iter().copied().any(sym_supported::<C>)
}

fn largest_supported_digest<C: Crypto>() -> u32 {
    let mut best = 0usize;
    for &alg in TpmiAlgHash::ALL {
        if hash_supported::<C>(alg) && alg.digest_size() > best {
            best = alg.digest_size();
        }
    }
    best as u32
}

fn context_sym_info<P: Platform>() -> (u32, u32) {
    if sym_supported::<P::Crypto>(P::CONTEXT_ENCRYPT_ALG) {
        (
            u16::from(P::CONTEXT_ENCRYPT_ALG.algorithm()) as u32,
            u32::from(P::CONTEXT_ENCRYPT_ALG.key_bits()),
        )
    } else {
        (u16::from(Alg::NULL) as u32, 0)
    }
}

fn map_nv_storage_error(err: StorageError) -> TpmRc {
    match err {
        StorageError::Unavailable => TpmRc::NV_UNAVAILABLE,
        StorageError::RateLimited => TpmRc::NV_RATE,
        StorageError::HardwareError | StorageError::OutOfBounds | StorageError::AccessDenied => {
            TpmRc::FAILURE
        }
    }
}

fn insert_sorted_handle(
    handles: &mut [Handle],
    count: &mut usize,
    more_data: &mut bool,
    candidate: Handle,
    key: impl Fn(Handle) -> u32,
) {
    let max = handles.len();
    if max == 0 {
        *more_data = true;
        return;
    }
    let cand_key = key(candidate);
    let pos = handles[..*count].partition_point(|&h| key(h) < cand_key);
    if pos >= max {
        *more_data = true;
        return;
    }
    if *count < max {
        handles.copy_within(pos..*count, pos + 1);
        handles[pos] = candidate;
        *count += 1;
    } else {
        *more_data = true;
        handles.copy_within(pos..max - 1, pos + 1);
        handles[pos] = candidate;
    }
}

fn ml_parameter_sets<C: Crypto>() -> TpmaMlParameterSet {
    let mut sets = TpmaMlParameterSet::empty();
    if mlkem_supported::<C>(TpmiMlkemParms::Mlkem512) {
        sets |= TpmaMlParameterSet::ML_KEM_512;
    }
    if mlkem_supported::<C>(TpmiMlkemParms::Mlkem768) {
        sets |= TpmaMlParameterSet::ML_KEM_768;
    }
    if mlkem_supported::<C>(TpmiMlkemParms::Mlkem1024) {
        sets |= TpmaMlParameterSet::ML_KEM_1024;
    }
    if mldsa_supported::<C>(TpmiMldsaParms::Mldsa44) {
        sets |= TpmaMlParameterSet::ML_DSA_44;
    }
    if mldsa_supported::<C>(TpmiMldsaParms::Mldsa65) {
        sets |= TpmaMlParameterSet::ML_DSA_65;
    }
    if mldsa_supported::<C>(TpmiMldsaParms::Mldsa87) {
        sets |= TpmaMlParameterSet::ML_DSA_87;
    }
    if any_mldsa_ext_mu_supported::<C>() {
        sets |= TpmaMlParameterSet::EXT_MU;
    }
    sets
}

fn loaded_curves_count<C: Crypto>() -> u32 {
    TpmEccCurve::ALL
        .iter()
        .copied()
        .filter(|&c| ecc_curve_supported::<C>(c))
        .count() as u32
}

fn cap_algs<'a, C: Crypto>(
    property: u32,
    property_count: u32,
) -> Result<(bool, TpmsCapabilityData<'a>), TpmRc> {
    let any_hash = any_hash_supported::<C>();
    let any_hmac = any_hmac_supported::<C>();
    let any_hash_and_hmac = TpmiAlgHash::ALL
        .iter()
        .copied()
        .any(|alg| hash_supported::<C>(alg) && hmac_supported::<C>(alg));
    let any_sym = any_sym_supported::<C>();
    let any_rsa = any_rsa_supported::<C>();
    let any_ecc = any_ecc_supported::<C>();
    let any_weierstrass = any_weierstrass_ecc_supported::<C>();
    let any_ecdsa = any_ecdsa_supported::<C>();
    let any_sm2 = any_sm2_supported::<C>();
    let any_eddsa = TpmEccCurve::ALL.iter().copied().any(eddsa_supported::<C>);
    let hash_eddsa_ok =
        eddsa_supported::<C>(TpmEccCurve::Curve25519) && hash_supported::<C>(TpmiAlgHash::Sha512);
    let any_montgomery = TpmEccCurve::ALL
        .iter()
        .copied()
        .any(montgomery_supported::<C>);
    let any_mldsa = any_mldsa_supported::<C>();
    let any_hash_mldsa = any_hash_mldsa_supported::<C>();
    let any_mlkem = any_mlkem_supported::<C>();

    let hash_ok = |alg: Alg| -> bool {
        TpmiAlgHash::try_from(alg)
            .map(hash_supported::<C>)
            .unwrap_or(false)
    };

    // Ordered by strictly ascending `TPM_ALG_ID`. CMAC is omitted per #364;
    // unimplemented schemes (`ECDAA`, `ECSCHNORR`, `ECMQV`, `KDF2`) are omitted.
    let candidates: [(Alg, TpmaAlgorithm, bool); 37] = [
        (
            Alg::RSA,
            TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::OBJECT,
            any_rsa,
        ),
        (Alg::SHA1, TpmaAlgorithm::HASH, hash_ok(Alg::SHA1)),
        (
            Alg::HMAC,
            TpmaAlgorithm::HASH | TpmaAlgorithm::SIGNING,
            any_hash_and_hmac,
        ),
        (
            Alg::AES,
            TpmaAlgorithm::SYMMETRIC,
            any_sym_family::<C>(Alg::AES),
        ),
        (
            Alg::MGF1,
            TpmaAlgorithm::HASH | TpmaAlgorithm::METHOD,
            any_hash,
        ),
        (
            Alg::KEYEDHASH,
            TpmaAlgorithm::HASH
                | TpmaAlgorithm::OBJECT
                | TpmaAlgorithm::SIGNING
                | TpmaAlgorithm::ENCRYPTING,
            true,
        ),
        (
            Alg::XOR,
            TpmaAlgorithm::SYMMETRIC | TpmaAlgorithm::HASH,
            any_hash_and_hmac,
        ),
        (Alg::SHA256, TpmaAlgorithm::HASH, hash_ok(Alg::SHA256)),
        (Alg::SHA384, TpmaAlgorithm::HASH, hash_ok(Alg::SHA384)),
        (Alg::SHA512, TpmaAlgorithm::HASH, hash_ok(Alg::SHA512)),
        (Alg::SM3_256, TpmaAlgorithm::HASH, hash_ok(Alg::SM3_256)),
        (
            Alg::SM4,
            TpmaAlgorithm::SYMMETRIC,
            any_sym_family::<C>(Alg::SM4),
        ),
        (
            Alg::RSASSA,
            TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::SIGNING,
            any_rsa,
        ),
        (
            Alg::RSAES,
            TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::ENCRYPTING,
            any_rsa,
        ),
        (
            Alg::RSAPSS,
            TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::SIGNING,
            any_rsa,
        ),
        (
            Alg::OAEP,
            TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::ENCRYPTING,
            any_rsa,
        ),
        (
            Alg::ECDSA,
            TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::SIGNING,
            any_ecdsa,
        ),
        (
            Alg::ECDH,
            TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::METHOD,
            any_weierstrass || any_montgomery,
        ),
        (
            Alg::SM2,
            TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::SIGNING | TpmaAlgorithm::METHOD,
            any_sm2,
        ),
        (
            Alg::KDF1_SP800_56A,
            TpmaAlgorithm::HASH | TpmaAlgorithm::METHOD,
            any_hash,
        ),
        (
            Alg::KDF1_SP800_108,
            TpmaAlgorithm::HASH | TpmaAlgorithm::METHOD,
            any_hmac,
        ),
        (
            Alg::ECC,
            TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::OBJECT,
            any_ecc,
        ),
        (Alg::SYMCIPHER, TpmaAlgorithm::OBJECT, any_sym),
        (
            Alg::CAMELLIA,
            TpmaAlgorithm::SYMMETRIC,
            any_sym_family::<C>(Alg::CAMELLIA),
        ),
        (Alg::SHA3_256, TpmaAlgorithm::HASH, hash_ok(Alg::SHA3_256)),
        (Alg::SHA3_384, TpmaAlgorithm::HASH, hash_ok(Alg::SHA3_384)),
        (Alg::SHA3_512, TpmaAlgorithm::HASH, hash_ok(Alg::SHA3_512)),
        (
            Alg::CTR,
            TpmaAlgorithm::SYMMETRIC | TpmaAlgorithm::ENCRYPTING,
            any_sym,
        ),
        (
            Alg::OFB,
            TpmaAlgorithm::SYMMETRIC | TpmaAlgorithm::ENCRYPTING,
            any_sym,
        ),
        (
            Alg::CBC,
            TpmaAlgorithm::SYMMETRIC | TpmaAlgorithm::ENCRYPTING,
            any_sym,
        ),
        (
            Alg::CFB,
            TpmaAlgorithm::SYMMETRIC | TpmaAlgorithm::ENCRYPTING,
            any_sym,
        ),
        (
            Alg::ECB,
            TpmaAlgorithm::SYMMETRIC | TpmaAlgorithm::ENCRYPTING,
            any_sym,
        ),
        (
            Alg::EDDSA,
            TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::SIGNING,
            any_eddsa,
        ),
        (
            Alg::HASH_EDDSA,
            TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::SIGNING,
            hash_eddsa_ok,
        ),
        (
            Alg::MLKEM,
            TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::OBJECT,
            any_mlkem,
        ),
        (
            Alg::MLDSA,
            TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::OBJECT | TpmaAlgorithm::SIGNING,
            any_mldsa,
        ),
        (
            Alg::HASH_MLDSA,
            TpmaAlgorithm::ASYMMETRIC | TpmaAlgorithm::OBJECT | TpmaAlgorithm::SIGNING,
            any_hash_mldsa,
        ),
    ];

    debug_assert!(
        candidates
            .windows(2)
            .all(|w| u16::from(w[0].0) < u16::from(w[1].0)),
        "TPM_CAP_ALGS candidates must be strictly ascending"
    );

    // Part 3 §30.2: `TPM_ALG_ID` values are zero-extended into `UINT32` `property`;
    // compare in `u32` so `property > 0xFFFF` returns an empty list instead of wrapping.
    let max = (property_count as usize).min(TpmlAlgProperty::CAP);
    let mut out = [TpmsAlgProperty {
        alg: Alg::NULL,
        alg_properties: TpmaAlgorithm::empty(),
    }; TpmlAlgProperty::CAP];
    let mut count = 0;
    let mut more_data = false;

    for &(alg, alg_properties, enabled) in &candidates {
        if !enabled || u32::from(u16::from(alg)) < property {
            continue;
        }
        if count < max {
            out[count] = TpmsAlgProperty {
                alg,
                alg_properties,
            };
            count += 1;
        } else {
            more_data = true;
            break;
        }
    }

    Ok((
        more_data,
        TpmsCapabilityData::Algorithms(TpmlAlgProperty::new(&out[..count]).ok_or(TpmRc::FAILURE)?),
    ))
}

fn cap_handles<'a, P: Platform>(
    engine: &Engine<'_, P>,
    property: u32,
    property_count: u32,
) -> Result<(bool, TpmsCapabilityData<'a>), TpmRc> {
    let mso = (property >> 24) as u8;
    let max = (property_count as usize).min(TpmlHandle::CAP);
    let mut handles = [Handle(0); TpmlHandle::CAP];
    let mut count = 0;
    let mut more_data = false;

    match mso {
        // TPM_HT_PCR
        0x00 => {
            let total = pcr_count(&engine.state.pcrs) as u32;
            let mut h = property.min(total);
            while h < total {
                if count < max {
                    handles[count] = Handle(h);
                    count += 1;
                } else {
                    more_data = true;
                    break;
                }
                h += 1;
            }
        }
        // TPM_HT_NV_INDEX / TPM_HT_PERSISTENT
        0x01 | 0x81 => {
            let toc = engine
                .state
                .nv
                .index
                .items()
                .map_err(map_nv_storage_error)?;
            for item in toc.iter() {
                if item.in_use != 0 && (item.handle >> 24) as u8 == mso && item.handle >= property {
                    insert_sorted_handle(
                        &mut handles[..max],
                        &mut count,
                        &mut more_data,
                        Handle(item.handle),
                        |h| h.0,
                    );
                }
            }
        }
        // TPM_HT_LOADED_SESSION (0x02)
        0x02 => {
            let start_idx = property & SESSION_INDEX_MASK;
            for sess in engine.state.sessions.iter() {
                if (sess.handle.0 & SESSION_INDEX_MASK) >= start_idx {
                    insert_sorted_handle(
                        &mut handles[..max],
                        &mut count,
                        &mut more_data,
                        sess.handle,
                        |h| h.0 & SESSION_INDEX_MASK,
                    );
                }
            }
        }
        // TPM_HT_SAVED_SESSION (0x03)
        // Part 3 §30.2: returned handles always use `TPM_HT_HMAC_SESSION` (`0x02`)
        // because the TPM does not track the session type of saved sessions.
        0x03 => {
            let start_idx = (property & SESSION_INDEX_MASK) as usize;
            let hmac_prefix = u32::from(u8::from(TpmHt::HMACSession)) << 24;
            for (idx, &entry) in engine
                .state
                .nv
                .reset
                .context_array
                .iter()
                .enumerate()
                .skip(start_idx)
            {
                if entry != 0 {
                    if count < max {
                        handles[count] = Handle(hmac_prefix | idx as u32);
                        count += 1;
                    } else {
                        more_data = true;
                        break;
                    }
                }
            }
        }
        // TPM_HT_PERMANENT (0x40)
        // Firmware- and SVN-limited handles are omitted until those hierarchies are implemented.
        0x40 => {
            let permanent = [
                Handle::RH_OWNER.0,
                Handle::RH_NULL.0,
                Handle::RS_PW.0,
                Handle::RH_LOCKOUT.0,
                Handle::RH_ENDORSEMENT.0,
                Handle::RH_PLATFORM.0,
                Handle::RH_PLATFORM_NV.0,
            ];
            for &h in &permanent {
                if h >= property {
                    if count < max {
                        handles[count] = Handle(h);
                        count += 1;
                    } else {
                        more_data = true;
                        break;
                    }
                }
            }
        }
        // TPM_HT_TRANSIENT (0x80)
        0x80 => {
            for obj in engine.state.objects.iter() {
                if (obj.handle.0 >> 24) == 0x80 && obj.handle.0 >= property {
                    insert_sorted_handle(
                        &mut handles[..max],
                        &mut count,
                        &mut more_data,
                        obj.handle,
                        |h| h.0,
                    );
                }
            }
        }
        _ => return Err(TpmRc::HANDLE.with(P2)),
    }

    Ok((
        more_data,
        TpmsCapabilityData::Handles(TpmlHandle::new(&handles[..count]).ok_or(TpmRc::FAILURE)?),
    ))
}

fn cap_commands<'a>(
    property: u32,
    property_count: u32,
) -> Result<(bool, TpmsCapabilityData<'a>), TpmRc> {
    let max = (property_count as usize).min(TpmlCca::CAP);
    let mut out = [TpmaCc(0); TpmlCca::CAP];
    let mut count = 0;
    let mut more_data = false;

    for &(cc, attrs) in IMPLEMENTED_COMMANDS {
        if cc.code() < property {
            continue;
        }
        if count < max {
            out[count] = attrs;
            count += 1;
        } else {
            more_data = true;
            break;
        }
    }

    Ok((
        more_data,
        TpmsCapabilityData::Command(TpmlCca::new(&out[..count]).ok_or(TpmRc::FAILURE)?),
    ))
}

fn cap_pcrs<'a, P: Platform>(
    engine: &Engine<'_, P>,
    property: u32,
    property_count: u32,
) -> Result<(bool, TpmsCapabilityData<'a>), TpmRc> {
    if property != 0 {
        return Err(TpmRc::VALUE.with(P2));
    }

    let total = pcr_count(&engine.state.pcrs);
    let select_bytes = total.div_ceil(8).max(TpmsPcrSelect::MIN);
    let mut selections = [TpmsPcrSelection {
        hash: TpmiAlgHash::Sha256,
        selection: TpmsPcrSelect::new(&[0; TpmsPcrSelect::MIN]).unwrap(),
    }; TpmlPcrSelection::CAP];
    let mut bank_count = 0;

    for &alg in TpmiAlgHash::ALL {
        let mut mask = [0u8; TpmsPcrSelect::MAX];
        let mut any = false;
        for pcr in 0..total {
            if engine.state.pcrs.read(alg, pcr).is_some() {
                mask[pcr / 8] |= 1u8 << (pcr % 8);
                any = true;
            }
        }
        if any && bank_count < selections.len() {
            selections[bank_count] = TpmsPcrSelection {
                hash: alg,
                selection: TpmsPcrSelect::new(&mask[..select_bytes]).ok_or(TpmRc::FAILURE)?,
            };
            bank_count += 1;
        }
    }

    if property_count == 0 {
        return Ok((
            bank_count > 0,
            TpmsCapabilityData::AssignedPcr(TpmlPcrSelection::default()),
        ));
    }

    Ok((
        false,
        TpmsCapabilityData::AssignedPcr(
            TpmlPcrSelection::new(&selections[..bank_count]).ok_or(TpmRc::FAILURE)?,
        ),
    ))
}

fn cap_tpm_properties<'a, P: Platform>(
    engine: &Engine<'_, P>,
    property: u32,
    property_count: u32,
) -> Result<(bool, TpmsCapabilityData<'a>), TpmRc> {
    // Part 3 §30.2: properties are returned in groups on 256-value boundaries;
    // a property below `PT_FIXED` (0x100) starts at `PT_FIXED`.
    const PT_GROUP: u32 = 0x100;
    const PT_VAR: u32 = 0x200;
    let start = property.max(PT_GROUP);
    let group_end = (start / PT_GROUP)
        .saturating_mul(PT_GROUP)
        .saturating_add(PT_GROUP);

    let loaded_sessions = engine.state.sessions.len() as u32;
    let saved_sessions = engine
        .state
        .nv
        .reset
        .context_array
        .iter()
        .filter(|&&entry| entry != 0)
        .count() as u32;
    let active_sessions = loaded_sessions.saturating_add(saved_sessions);
    let active_sessions_max = MAX_ACTIVE_SESSIONS as u32;
    let session_cap = engine.state.sessions.capacity() as u32;
    let object_cap = engine.state.objects.capacity() as u32;
    let transient_avail = object_cap.saturating_sub(engine.state.objects.len() as u32);

    let (persistent_count, nv_index_count, nv_usage) =
        if (PT_VAR..PT_VAR + PT_GROUP).contains(&start) {
            let toc = engine
                .state
                .nv
                .index
                .items()
                .map_err(map_nv_storage_error)?;
            let p = toc
                .iter()
                .filter(|item| item.in_use != 0 && (item.handle >> 24) == 0x81)
                .count() as u32;
            let n = toc
                .iter()
                .filter(|item| item.in_use != 0 && (item.handle >> 24) == 0x01)
                .count() as u32;
            let usage = nv_capacity::scan(&engine.state.nv.index).map_err(map_nv_storage_error)?;
            (p, n, usage)
        } else {
            (0, 0, nv_capacity::NvUsage::default())
        };

    let mut permanent = TpmaPermanent::TPM_GENERATED_EPS;
    if !engine.state.nv.persistent.owner_auth().is_empty() {
        permanent |= TpmaPermanent::OWNER_AUTH_SET;
    }
    if !engine.state.nv.persistent.endorsement_auth().is_empty() {
        permanent |= TpmaPermanent::ENDORSEMENT_AUTH_SET;
    }
    if !engine.state.nv.persistent.lockout_auth().is_empty() {
        permanent |= TpmaPermanent::LOCKOUT_AUTH_SET;
    }
    if engine.state.nv.persistent.disable_clear {
        permanent |= TpmaPermanent::DISABLE_CLEAR;
    }
    if engine.state.nv.persistent.failed_tries >= engine.state.nv.persistent.max_tries {
        permanent |= TpmaPermanent::IN_LOCKOUT;
    }

    let mut startup_clear = TpmaStartupClear::empty();
    if engine.state.ph_enable {
        startup_clear |= TpmaStartupClear::PH_ENABLE;
    }
    if engine.state.nv.clear.sh_enable {
        startup_clear |= TpmaStartupClear::SH_ENABLE;
    }
    if engine.state.nv.clear.eh_enable {
        startup_clear |= TpmaStartupClear::EH_ENABLE;
    }
    if engine.state.nv.clear.ph_enable_nv {
        startup_clear |= TpmaStartupClear::PH_ENABLE_NV;
    }
    if engine.state.prev_orderly_state.is_some() {
        startup_clear |= TpmaStartupClear::ORDERLY;
    }

    let fw = engine.platform.firmware_version();
    let vs = engine.platform.vendor_strings();
    let (fw_svn, fw_max_svn) = engine.platform.firmware_svn();
    let pcr_cnt = pcr_count(&engine.state.pcrs);
    let pcr_select_min = pcr_cnt.div_ceil(8).max(TpmsPcrSelect::MIN) as u32;
    let (context_sym, context_sym_size) = context_sym_info::<P>();
    let ml_sets = ml_parameter_sets::<P::Crypto>();
    let cmd_count = IMPLEMENTED_COMMANDS.len() as u32;

    // Group 1 (`PT_FIXED`, 0x100..0x200) and Group 2 (`PT_VAR`, 0x200..0x300),
    // in strictly ascending `TpmPt` tag order.
    let all_properties: [(TpmPt, u32, bool); 70] = [
        (TpmPt::FamilyIndicator, TPM_SPEC_FAMILY, true),
        (TpmPt::Level, TPM_SPEC_LEVEL, true),
        (TpmPt::Revision, TPM_SPEC_REVISION, true),
        (TpmPt::DayofYear, TPM_SPEC_ERRATA, true),
        (TpmPt::Year, TPM_SPEC_YEAR, true),
        (TpmPt::Manufacturer, engine.platform.manufacturer(), true),
        (TpmPt::VendorString1, vs[0], true),
        (TpmPt::VendorString2, vs[1], true),
        (TpmPt::VendorString3, vs[2], true),
        (TpmPt::VendorString4, vs[3], true),
        (
            TpmPt::VendorTPMType,
            engine.platform.vendor_tpm_type(),
            true,
        ),
        (TpmPt::FirmwareVersion1, (fw >> 32) as u32, true),
        (TpmPt::FirmwareVersion2, fw as u32, true),
        (TpmPt::InputBuffer, MaxBuffer::CAP as u32, true),
        (TpmPt::HRTransientMin, object_cap, true),
        (TpmPt::HRPersistentMin, nv_capacity::MIN_EVICT_OBJECTS, true),
        (TpmPt::HRLoadedMin, session_cap, true),
        (TpmPt::ActiveSessionsMax, active_sessions_max, true),
        (TpmPt::PCRCount, pcr_cnt as u32, true),
        (TpmPt::PCRSelectMin, pcr_select_min, true),
        (TpmPt::ContextGapMax, 0xFFFF, true),
        (TpmPt::NVCountersMax, 0, true),
        (
            TpmPt::NVIndexMax,
            nv_capacity::MAX_NV_INDEX_SIZE as u32,
            true,
        ),
        (TpmPt::Memory, TpmaMemory::SHARED_NV.bits(), true),
        (TpmPt::ClockUpdate, NV_CLOCK_UPDATE_INTERVAL as u32, true),
        (
            TpmPt::ContextHash,
            u16::from(Alg::from(P::CONTEXT_INTEGRITY_HASH_ALG)) as u32,
            true,
        ),
        (TpmPt::ContextSym, context_sym, true),
        (TpmPt::ContextSymSize, context_sym_size, true),
        (TpmPt::OrderlyCount, 0xFF, true),
        (TpmPt::MaxCommandSize, MAX_COMMAND_SIZE as u32, true),
        (TpmPt::MaxResponseSize, MAX_RESPONSE_SIZE as u32, true),
        (
            TpmPt::MaxDigest,
            largest_supported_digest::<P::Crypto>(),
            true,
        ),
        (
            TpmPt::MaxObjectContext,
            max_object_context_size::<P>(),
            true,
        ),
        (
            TpmPt::MaxSessionContext,
            max_session_context_size::<P>(),
            true,
        ),
        (TpmPt::PSFamilyIndicator, 0, true),
        (TpmPt::PSLevel, 0, true),
        (TpmPt::PSRevision, 0, true),
        (TpmPt::PSDayOfYear, 0, true),
        (TpmPt::PSYear, 0, true),
        (TpmPt::SplitMax, 0, true),
        (TpmPt::TotalCommands, cmd_count, true),
        (TpmPt::LibraryCommands, cmd_count, true),
        (TpmPt::VendorCommands, 0, true),
        (TpmPt::NVBufferMax, MaxNvBuffer::CAP as u32, true),
        (TpmPt::Modes, TpmaModes::empty().bits(), true),
        (TpmPt::MaxCapBuffer, MAX_CAP_BUFFER as u32, true),
        (TpmPt::FirmwareSVN, u32::from(fw_svn), true),
        (TpmPt::FirmwareMaxSVN, u32::from(fw_max_svn), true),
        (TpmPt::MLParameterSets, ml_sets.bits(), !ml_sets.is_empty()),
        (TpmPt::Permanent, permanent.bits(), true),
        (TpmPt::StartupClear, startup_clear.bits(), true),
        (TpmPt::HRNVIndex, nv_index_count, true),
        (TpmPt::HRLoaded, loaded_sessions, true),
        (
            TpmPt::HRLoadedAvail,
            session_cap.saturating_sub(loaded_sessions),
            true,
        ),
        (TpmPt::HRActive, active_sessions, true),
        (
            TpmPt::HRActiveAvail,
            active_sessions_max.saturating_sub(active_sessions),
            true,
        ),
        (TpmPt::HRTransientAvail, transient_avail, true),
        (TpmPt::HRPersistent, persistent_count, true),
        (TpmPt::HRPersistentAvail, nv_usage.persistent_avail(), true),
        (TpmPt::NVCounters, nv_usage.counters, true),
        (TpmPt::NVCountersAvail, nv_usage.counter_avail(), true),
        (TpmPt::AlgorithmSet, 0, true),
        (
            TpmPt::LoadedCurves,
            loaded_curves_count::<P::Crypto>(),
            true,
        ),
        (
            TpmPt::LockoutCounter,
            engine.state.nv.persistent.failed_tries,
            true,
        ),
        (
            TpmPt::MaxAuthFail,
            engine.state.nv.persistent.max_tries,
            true,
        ),
        (
            TpmPt::LockoutInterval,
            engine.state.nv.persistent.recovery_time,
            true,
        ),
        (
            TpmPt::LockoutRecovery,
            engine.state.nv.persistent.lockout_recovery,
            true,
        ),
        (TpmPt::NVWriteRecovery, 0, true),
        (TpmPt::AuditCounter0, 0, true),
        (TpmPt::AuditCounter1, 0, true),
    ];

    let max = (property_count as usize).min(TpmlTaggedTpmProperty::CAP);
    let mut out = [TpmsTaggedProperty {
        property: TpmPt::FamilyIndicator,
        value: 0,
    }; TpmlTaggedTpmProperty::CAP];
    let mut count = 0;
    let mut more_data = false;

    for &(pt, value, present) in &all_properties {
        let tag = u32::from(pt);
        if !present || !(start..group_end).contains(&tag) {
            continue;
        }
        if count < max {
            out[count] = TpmsTaggedProperty {
                property: pt,
                value,
            };
            count += 1;
        } else {
            more_data = true;
            break;
        }
    }

    Ok((
        more_data,
        TpmsCapabilityData::TpmProperties(
            TpmlTaggedTpmProperty::new(&out[..count]).ok_or(TpmRc::FAILURE)?,
        ),
    ))
}

fn cap_pcr_properties<'a, P: Platform>(
    engine: &Engine<'_, P>,
    property: u32,
    property_count: u32,
) -> Result<(bool, TpmsCapabilityData<'a>), TpmRc> {
    let total = pcr_count(&engine.state.pcrs);
    let select_bytes = total.div_ceil(8).max(TpmsPcrSelect::MIN);
    let mut save = [0u8; TpmsPcrSelect::MAX];
    let mut extend_l = [[0u8; TpmsPcrSelect::MAX]; 5];
    let mut reset_l = [[0u8; TpmsPcrSelect::MAX]; 5];
    let mut no_increment = [0u8; TpmsPcrSelect::MAX];
    let mut drtm_reset = [0u8; TpmsPcrSelect::MAX];

    let localities = [
        Locality::ZERO,
        Locality::ONE,
        Locality::TWO,
        Locality::THREE,
        Locality::FOUR,
    ];

    for pcr in 0..total {
        let Some(attrs) = engine.state.pcrs.attributes(pcr) else {
            break;
        };
        let byte = pcr / 8;
        let bit = 1u8 << (pcr % 8);
        if attrs.save_state {
            save[byte] |= bit;
        }
        if attrs.no_increment {
            no_increment[byte] |= bit;
        }
        if attrs.drtm_reset {
            drtm_reset[byte] |= bit;
        }
        for (idx, &loc) in localities.iter().enumerate() {
            if attrs.extend_locality.contains(loc) {
                extend_l[idx][byte] |= bit;
            }
            if attrs.reset_locality.contains(loc) {
                reset_l[idx][byte] |= bit;
            }
        }
    }

    // `TPM_PT_PCR_POLICY` and `TPM_PT_PCR_AUTH` are omitted per Part 2 Table 26
    // until PCR policy/auth groups are implemented.
    let pcr_props: [(TpmPtPcr, [u8; TpmsPcrSelect::MAX]); 13] = [
        (TpmPtPcr::Save, save),
        (TpmPtPcr::ExtendL0, extend_l[0]),
        (TpmPtPcr::ResetL0, reset_l[0]),
        (TpmPtPcr::ExtendL1, extend_l[1]),
        (TpmPtPcr::ResetL1, reset_l[1]),
        (TpmPtPcr::ExtendL2, extend_l[2]),
        (TpmPtPcr::ResetL2, reset_l[2]),
        (TpmPtPcr::ExtendL3, extend_l[3]),
        (TpmPtPcr::ResetL3, reset_l[3]),
        (TpmPtPcr::ExtendL4, extend_l[4]),
        (TpmPtPcr::ResetL4, reset_l[4]),
        (TpmPtPcr::NoIncrement, no_increment),
        (TpmPtPcr::DRTMReset, drtm_reset),
    ];

    let max = (property_count as usize).min(TpmlTaggedPcrProperty::CAP);
    let mut out = [TpmsTaggedPcrSelect {
        tag: TpmPtPcr::Save,
        selection: TpmsPcrSelect::new(&[0; TpmsPcrSelect::MIN]).unwrap(),
    }; TpmlTaggedPcrProperty::CAP];
    let mut count = 0;
    let mut more_data = false;

    for &(tag, mask) in &pcr_props {
        if u32::from(tag) < property {
            continue;
        }
        if count < max {
            out[count] = TpmsTaggedPcrSelect {
                tag,
                selection: TpmsPcrSelect::new(&mask[..select_bytes]).ok_or(TpmRc::FAILURE)?,
            };
            count += 1;
        } else {
            more_data = true;
            break;
        }
    }

    Ok((
        more_data,
        TpmsCapabilityData::PcrProperties(
            TpmlTaggedPcrProperty::new(&out[..count]).ok_or(TpmRc::FAILURE)?,
        ),
    ))
}

fn cap_ecc_curves<'a, C: Crypto>(
    property: u32,
    property_count: u32,
) -> Result<(bool, TpmsCapabilityData<'a>), TpmRc> {
    let max = (property_count as usize).min(TpmlEccCurve::CAP);
    let mut out = [TpmEccCurve::ALL[0]; TpmlEccCurve::CAP];
    let mut count = 0;
    let mut more_data = false;

    for &curve in TpmEccCurve::ALL {
        if !ecc_curve_supported::<C>(curve) || u32::from(curve as u16) < property {
            continue;
        }
        if count < max {
            out[count] = curve;
            count += 1;
        } else {
            more_data = true;
            break;
        }
    }

    Ok((
        more_data,
        TpmsCapabilityData::EccCurves(TpmlEccCurve::new(&out[..count]).ok_or(TpmRc::FAILURE)?),
    ))
}

fn cap_auth_policies<'a, P: Platform>(
    engine: &'a Engine<'_, P>,
    property: u32,
    property_count: u32,
) -> Result<(bool, TpmsCapabilityData<'a>), TpmRc> {
    if (property >> 24) != 0x40 {
        return Err(TpmRc::VALUE.with(P2));
    }

    // Firmware- and SVN-limited handles are omitted until those hierarchies are implemented.
    let entries: [(Handle, Option<&'a TpmtHaBuf>); 4] = [
        (
            Handle::RH_OWNER,
            engine.state.nv.persistent.owner_policy.as_ref(),
        ),
        (
            Handle::RH_LOCKOUT,
            engine.state.nv.persistent.lockout_policy.as_ref(),
        ),
        (
            Handle::RH_ENDORSEMENT,
            engine.state.nv.persistent.endorsement_policy.as_ref(),
        ),
        (
            Handle::RH_PLATFORM,
            engine.state.nv.clear.platform_policy.as_ref(),
        ),
    ];

    let max = (property_count as usize).min(TpmlTaggedPolicy::CAP);
    let mut out = [TpmsTaggedPolicy {
        handle: Handle(0),
        policy_hash: None,
    }; TpmlTaggedPolicy::CAP];
    let mut count = 0;
    let mut more_data = false;

    for &(handle, policy) in &entries {
        if handle.0 < property {
            continue;
        }
        if count < max {
            out[count] = TpmsTaggedPolicy {
                handle,
                policy_hash: policy.map(TpmtHaBuf::as_tpmt_ha),
            };
            count += 1;
        } else {
            more_data = true;
            break;
        }
    }

    Ok((
        more_data,
        TpmsCapabilityData::AuthPolicies(
            TpmlTaggedPolicy::new(&out[..count]).ok_or(TpmRc::FAILURE)?,
        ),
    ))
}
