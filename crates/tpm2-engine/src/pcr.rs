//! Platform-defined PCR configuration, storage, and internal helpers.

use core::marker::PhantomData;

use tpm2::crypto::{CryptoError, HashContext, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::{Handle, Locality, TpmaLocality, TpmiAlgHash, TpmsPcrSelect, TpmtHa};

use crate::Engine;
use crate::platform::Platform;

/// Static attributes of a single PCR (PC Client PTP Table 14 — PCR Attributes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcrAttributes {
    /// Localities permitted to extend or event this PCR.
    pub extend_locality: TpmaLocality,
    /// Localities permitted to reset this PCR via `TPM2_PCR_Reset`.
    pub reset_locality: TpmaLocality,
    /// Whether this PCR is saved by `TPM2_Shutdown(STATE)` and restored by
    /// `TPM2_Startup(STATE)` (TPM Resume).
    #[doc(alias = "TPM_PT_PCR_SAVE")]
    pub save_state: bool,
    /// Whether updates to this PCR do **not** increment `pcrUpdateCounter`
    /// (TCB group).
    #[doc(alias = "TPM_PT_PCR_NO_INCREMENT")]
    pub no_increment: bool,
}

const PC_CLIENT_SAVED_PCRS: usize = 16;

/// Standard 24-PCR attribute table from the TCG PC Client Platform TPM
/// Profile (PTP) for TPM 2.0, Version 1.07, Table 14 — PCR Attributes.
///
/// Locality masks have bit `n` set for locality `n`. Table 14 lists
/// localities in the order 4, 3, 2, 1, 0.
pub const PC_CLIENT_PCR_ATTRIBUTES: [PcrAttributes; TpmsPcrSelect::PLATFORM_PCRS] = {
    // PCR 0–15: Static RTM. Saved across TPM Resume, extended from any
    // locality, never reset by `TPM2_PCR_Reset`.
    let static_rtm = PcrAttributes {
        extend_locality: TpmaLocality::ALL,
        reset_locality: TpmaLocality::NONE,
        save_state: true,
        no_increment: false,
    };
    let mut table = [static_rtm; TpmsPcrSelect::PLATFORM_PCRS];

    // PCR 16 (Debug) and PCR 23 (Application Specific): extended from any
    // locality, reset from localities 0–3, do not increment the counter.
    let resettable = PcrAttributes {
        extend_locality: TpmaLocality::ALL,
        reset_locality: TpmaLocality(0b0_1111),
        save_state: false,
        no_increment: true,
    };
    table[16] = resettable;

    // PCR 17 (Locality 4) and PCR 18 (Locality 3): extended from localities
    // 2–4, reset only by a D-RTM sequence.
    let drtm_17_18 = PcrAttributes {
        extend_locality: TpmaLocality(0b1_1100),
        reset_locality: TpmaLocality::NONE,
        save_state: false,
        no_increment: false,
    };
    table[17] = drtm_17_18;
    table[18] = drtm_17_18;

    // PCR 19 (Locality 2): extended from localities 2–3, reset only by a
    // D-RTM sequence.
    table[19] = PcrAttributes {
        extend_locality: TpmaLocality(0b0_1100),
        reset_locality: TpmaLocality::NONE,
        save_state: false,
        no_increment: false,
    };

    // PCR 20 (Locality 1): extended from localities 1–3, reset from
    // localities 2–3.
    table[20] = PcrAttributes {
        extend_locality: TpmaLocality(0b0_1110),
        reset_locality: TpmaLocality(0b0_1100),
        save_state: false,
        no_increment: false,
    };

    // PCR 21–22 (Dynamic OS Controlled): extended from locality 2, reset
    // from localities 2–3, do not increment the counter.
    let dynamic_os = PcrAttributes {
        extend_locality: TpmaLocality(0b0_0100),
        reset_locality: TpmaLocality(0b0_1100),
        save_state: false,
        no_increment: true,
    };
    table[21] = dynamic_os;
    table[22] = dynamic_os;
    table[23] = resettable;
    table
};

/// Platform-defined PCR state, attributes, and backing storage.
///
/// Dictates which PCR indices exist, their static [`PcrAttributes`], which
/// `(alg, pcr)` slots are allocated, how PCRs initialize on startup/reset, and
/// how state-saved PCRs are persisted across `TPM2_Shutdown(STATE)` /
/// `TPM2_Startup(STATE)`.
pub trait PcrState: Sized {
    /// Storage for state-saved PCR values persisted in
    /// [`ClearData::pcr_save`](crate::state::ClearData::pcr_save).
    type Saved;

    /// All-zero initial value used when constructing [`State`](crate::state::State)
    /// before calling [`PcrState::reset`] in place.
    const ZEROED: Self;

    /// All-zero initial value for [`ClearData::pcr_save`](crate::state::ClearData::pcr_save).
    const ZEROED_SAVED: Self::Saved;

    /// Returns the static attributes for `pcr`, or `None` if `pcr` is not
    /// implemented.
    ///
    /// Implemented PCR indices must be contiguous starting at `0`, with at most
    /// [`TpmsPcrSelect::MAX_PCRS`] (32) PCRs.
    fn attributes(&self, pcr: usize) -> Option<PcrAttributes>;

    /// Resets all volatile PCR values in place to their startup initial values
    /// for `locality`.
    fn reset(&mut self, locality: Locality);

    /// Copies all `save_state` PCRs from `self` into `saved`
    /// (`TPM2_Shutdown(TPM_SU_STATE)`).
    fn save(&self, saved: &mut Self::Saved);

    /// Restores all `save_state` PCRs from `saved` into `self`
    /// (`TPM2_Startup(TPM_SU_STATE)`).
    fn restore(&mut self, saved: &Self::Saved);

    /// Returns a borrowed digest for `(alg, pcr)`, or `None` if that bank/PCR
    /// is not allocated.
    ///
    /// When returning `Some(digest)`, `digest.hash_alg()` must equal `alg`.
    fn read(&self, alg: TpmiAlgHash, pcr: usize) -> Option<TpmtHa<'_>>;

    /// Writes `value` into `(value.hash_alg(), pcr)`, returning `true` if the
    /// bank/PCR is allocated and updated, or `false` otherwise.
    fn write(&mut self, pcr: usize, value: TpmtHa<'_>) -> bool;
}

/// Empty PCR configuration with 0 PCRs and 0 banks, useful for minimal
/// platforms and test fixtures that do not exercise PCRs.
impl PcrState for () {
    type Saved = ();
    const ZEROED: Self = ();
    const ZEROED_SAVED: Self::Saved = ();

    fn attributes(&self, _pcr: usize) -> Option<PcrAttributes> {
        None
    }

    fn reset(&mut self, _locality: Locality) {}
    fn save(&self, _saved: &mut ()) {}
    fn restore(&mut self, _saved: &()) {}

    fn read(&self, _alg: TpmiAlgHash, _pcr: usize) -> Option<TpmtHa<'_>> {
        None
    }

    fn write(&mut self, _pcr: usize, _value: TpmtHa<'_>) -> bool {
        false
    }
}

/// Zero-sized hash algorithm marker types for [`PcClientBank`].
pub mod alg {
    /// SHA-1 hash bank marker.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Sha1;

    /// SHA-256 hash bank marker.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Sha256;

    /// SHA-384 hash bank marker.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Sha384;

    /// SHA-512 hash bank marker.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Sha512;

    /// SM3-256 hash bank marker.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Sm3_256;

    /// SHA3-256 hash bank marker.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Sha3_256;

    /// SHA3-384 hash bank marker.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Sha3_384;

    /// SHA3-512 hash bank marker.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Sha3_512;
}

/// Binds a hash algorithm marker in [`alg`] to its [`TpmiAlgHash`] identifier,
/// digest width `D`, unique bank bitmask, and [`TpmtHa`] conversions.
pub trait PcrHashAlg<const D: usize> {
    /// Hash algorithm identifier for this bank.
    const ALG: TpmiAlgHash;

    /// Unique single-bit mask used to reject duplicate hash banks in tuples at
    /// compile time.
    const BANK_MASK: u8;

    /// Borrows a fixed-size digest array as a tagged [`TpmtHa`].
    fn as_tpmt_ha(digest: &[u8; D]) -> TpmtHa<'_>;

    /// Extracts a fixed-size digest reference if `value` has algorithm [`Self::ALG`].
    fn from_tpmt_ha(value: TpmtHa<'_>) -> Option<&[u8; D]>;
}

impl PcrHashAlg<{ TpmiAlgHash::Sha1.digest_size() }> for alg::Sha1 {
    const ALG: TpmiAlgHash = TpmiAlgHash::Sha1;
    const BANK_MASK: u8 = 1 << 0;

    fn as_tpmt_ha(digest: &[u8; TpmiAlgHash::Sha1.digest_size()]) -> TpmtHa<'_> {
        TpmtHa::Sha1(digest)
    }

    fn from_tpmt_ha(value: TpmtHa<'_>) -> Option<&[u8; TpmiAlgHash::Sha1.digest_size()]> {
        match value {
            TpmtHa::Sha1(d) => Some(d),
            _ => None,
        }
    }
}

impl PcrHashAlg<{ TpmiAlgHash::Sha256.digest_size() }> for alg::Sha256 {
    const ALG: TpmiAlgHash = TpmiAlgHash::Sha256;
    const BANK_MASK: u8 = 1 << 1;

    fn as_tpmt_ha(digest: &[u8; TpmiAlgHash::Sha256.digest_size()]) -> TpmtHa<'_> {
        TpmtHa::Sha256(digest)
    }

    fn from_tpmt_ha(value: TpmtHa<'_>) -> Option<&[u8; TpmiAlgHash::Sha256.digest_size()]> {
        match value {
            TpmtHa::Sha256(d) => Some(d),
            _ => None,
        }
    }
}

impl PcrHashAlg<{ TpmiAlgHash::Sha384.digest_size() }> for alg::Sha384 {
    const ALG: TpmiAlgHash = TpmiAlgHash::Sha384;
    const BANK_MASK: u8 = 1 << 2;

    fn as_tpmt_ha(digest: &[u8; TpmiAlgHash::Sha384.digest_size()]) -> TpmtHa<'_> {
        TpmtHa::Sha384(digest)
    }

    fn from_tpmt_ha(value: TpmtHa<'_>) -> Option<&[u8; TpmiAlgHash::Sha384.digest_size()]> {
        match value {
            TpmtHa::Sha384(d) => Some(d),
            _ => None,
        }
    }
}

impl PcrHashAlg<{ TpmiAlgHash::Sha512.digest_size() }> for alg::Sha512 {
    const ALG: TpmiAlgHash = TpmiAlgHash::Sha512;
    const BANK_MASK: u8 = 1 << 3;

    fn as_tpmt_ha(digest: &[u8; TpmiAlgHash::Sha512.digest_size()]) -> TpmtHa<'_> {
        TpmtHa::Sha512(digest)
    }

    fn from_tpmt_ha(value: TpmtHa<'_>) -> Option<&[u8; TpmiAlgHash::Sha512.digest_size()]> {
        match value {
            TpmtHa::Sha512(d) => Some(d),
            _ => None,
        }
    }
}

impl PcrHashAlg<{ TpmiAlgHash::Sm3_256.digest_size() }> for alg::Sm3_256 {
    const ALG: TpmiAlgHash = TpmiAlgHash::Sm3_256;
    const BANK_MASK: u8 = 1 << 4;

    fn as_tpmt_ha(digest: &[u8; TpmiAlgHash::Sm3_256.digest_size()]) -> TpmtHa<'_> {
        TpmtHa::Sm3_256(digest)
    }

    fn from_tpmt_ha(value: TpmtHa<'_>) -> Option<&[u8; TpmiAlgHash::Sm3_256.digest_size()]> {
        match value {
            TpmtHa::Sm3_256(d) => Some(d),
            _ => None,
        }
    }
}

impl PcrHashAlg<{ TpmiAlgHash::Sha3_256.digest_size() }> for alg::Sha3_256 {
    const ALG: TpmiAlgHash = TpmiAlgHash::Sha3_256;
    const BANK_MASK: u8 = 1 << 5;

    fn as_tpmt_ha(digest: &[u8; TpmiAlgHash::Sha3_256.digest_size()]) -> TpmtHa<'_> {
        TpmtHa::Sha3_256(digest)
    }

    fn from_tpmt_ha(value: TpmtHa<'_>) -> Option<&[u8; TpmiAlgHash::Sha3_256.digest_size()]> {
        match value {
            TpmtHa::Sha3_256(d) => Some(d),
            _ => None,
        }
    }
}

impl PcrHashAlg<{ TpmiAlgHash::Sha3_384.digest_size() }> for alg::Sha3_384 {
    const ALG: TpmiAlgHash = TpmiAlgHash::Sha3_384;
    const BANK_MASK: u8 = 1 << 6;

    fn as_tpmt_ha(digest: &[u8; TpmiAlgHash::Sha3_384.digest_size()]) -> TpmtHa<'_> {
        TpmtHa::Sha3_384(digest)
    }

    fn from_tpmt_ha(value: TpmtHa<'_>) -> Option<&[u8; TpmiAlgHash::Sha3_384.digest_size()]> {
        match value {
            TpmtHa::Sha3_384(d) => Some(d),
            _ => None,
        }
    }
}

impl PcrHashAlg<{ TpmiAlgHash::Sha3_512.digest_size() }> for alg::Sha3_512 {
    const ALG: TpmiAlgHash = TpmiAlgHash::Sha3_512;
    const BANK_MASK: u8 = 1 << 7;

    fn as_tpmt_ha(digest: &[u8; TpmiAlgHash::Sha3_512.digest_size()]) -> TpmtHa<'_> {
        TpmtHa::Sha3_512(digest)
    }

    fn from_tpmt_ha(value: TpmtHa<'_>) -> Option<&[u8; TpmiAlgHash::Sha3_512.digest_size()]> {
        match value {
            TpmtHa::Sha3_512(d) => Some(d),
            _ => None,
        }
    }
}

/// Composable set of PC Client PCR banks backed by [`PcClientBank`] or a tuple
/// of distinct banks.
pub trait PcClientBankSet: Sized {
    /// Saved storage for state-saved PCRs (`0..min(N, 16)`) across all banks in
    /// the set.
    type Saved;

    /// Bitmask of hash algorithms present in this bank set.
    const BANK_MASK: u8;

    /// All-zero volatile storage for this bank set.
    const ZEROED: Self;

    /// All-zero saved storage for this bank set.
    const ZEROED_SAVED: Self::Saved;

    /// Resets every bank in place to PC Client initial values for `locality`.
    fn reset(&mut self, locality: Locality);

    /// Copies state-saved PCRs from `self` into `saved`.
    fn save(&self, saved: &mut Self::Saved);

    /// Restores state-saved PCRs from `saved` into `self`.
    fn restore(&mut self, saved: &Self::Saved);

    /// Reads `(alg, pcr)` if present in any bank in this set.
    fn read(&self, alg: TpmiAlgHash, pcr: usize) -> Option<TpmtHa<'_>>;

    /// Writes `value` to `(value.hash_alg(), pcr)` if present in any bank in
    /// this set.
    fn write(&mut self, pcr: usize, value: TpmtHa<'_>) -> bool;
}

const fn assert_valid_pc_client_bank(n: usize, saved: usize) {
    assert!(
        n <= TpmsPcrSelect::PLATFORM_PCRS,
        "PC Client PCR bank cannot exceed 24 PCRs"
    );
    let expected_saved = if n < PC_CLIENT_SAVED_PCRS {
        n
    } else {
        PC_CLIENT_SAVED_PCRS
    };
    assert!(
        saved == expected_saved,
        "PC Client PCR bank SAVED must equal min(N, 16)"
    );
}

const fn combine_bank_masks(a: u8, b: u8) -> u8 {
    assert!(a & b == 0, "duplicate hash bank in PC Client PCR bank set");
    a | b
}

/// Single PC Client PCR bank for hash algorithm `H` with digest width `D`,
/// storing `N` volatile PCRs (`0..N`) and `SAVED = min(N, 16)` state-saved PCRs.
///
/// Prefer the algorithm-specific aliases ([`Sha256Bank`], [`Sha384Bank`], etc.)
/// which fill in `H` and `D` automatically.
///
/// # Compile-time checks
///
/// `N` must be at most 24 and `SAVED` must equal `min(N, 16)`:
///
/// ```compile_fail,E0080
/// use tpm2_engine::pcr::{PcClientPcrs, PcrState, Sha256Bank};
///
/// let _ = PcClientPcrs::<Sha256Bank<25, 16>>::ZEROED;
/// ```
///
/// ```compile_fail,E0080
/// use tpm2_engine::pcr::{PcClientPcrs, PcrState, Sha384Bank};
///
/// let _ = PcClientPcrs::<Sha384Bank<8, 16>>::ZEROED;
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcClientBank<H, const D: usize, const N: usize = 24, const SAVED: usize = 16> {
    /// Volatile digests for PCRs `0..N`.
    pub digests: [[u8; D]; N],
    _alg: PhantomData<H>,
}

impl<H: PcrHashAlg<D>, const D: usize, const N: usize, const SAVED: usize> PcClientBankSet
    for PcClientBank<H, D, N, SAVED>
{
    type Saved = [[u8; D]; SAVED];

    const BANK_MASK: u8 = {
        assert_valid_pc_client_bank(N, SAVED);
        H::BANK_MASK
    };

    const ZEROED: Self = {
        let _ = Self::BANK_MASK;
        Self {
            digests: [[0u8; D]; N],
            _alg: PhantomData,
        }
    };

    const ZEROED_SAVED: Self::Saved = {
        let _ = Self::BANK_MASK;
        [[0u8; D]; SAVED]
    };

    fn reset(&mut self, locality: Locality) {
        let _ = Self::BANK_MASK;
        for slot in &mut self.digests {
            slot.fill(0x00);
        }
        // PCR 0: startup locality indicator in the last byte.
        if let Some(pcr0) = self.digests.first_mut()
            && let Some(last) = pcr0.last_mut()
        {
            *last = locality.id();
        }
        // PCR 17–22: DRTM PCRs initialize to all 0xFF.
        for pcr in 17..=22 {
            if let Some(slot) = self.digests.get_mut(pcr) {
                slot.fill(0xFF);
            }
        }
    }

    fn save(&self, saved: &mut Self::Saved) {
        let _ = Self::BANK_MASK;
        saved.copy_from_slice(&self.digests[..SAVED]);
    }

    fn restore(&mut self, saved: &Self::Saved) {
        let _ = Self::BANK_MASK;
        self.digests[..SAVED].copy_from_slice(saved);
    }

    fn read(&self, alg: TpmiAlgHash, pcr: usize) -> Option<TpmtHa<'_>> {
        let _ = Self::BANK_MASK;
        if alg != H::ALG {
            return None;
        }
        self.digests.get(pcr).map(H::as_tpmt_ha)
    }

    fn write(&mut self, pcr: usize, value: TpmtHa<'_>) -> bool {
        let _ = Self::BANK_MASK;
        let Some(src) = H::from_tpmt_ha(value) else {
            return false;
        };
        let Some(dst) = self.digests.get_mut(pcr) else {
            return false;
        };
        *dst = *src;
        true
    }
}

/// PC Client SHA-1 PCR bank (defaults to 24 PCRs with 16 saved).
pub type Sha1Bank<const N: usize = 24, const SAVED: usize = 16> =
    PcClientBank<alg::Sha1, { TpmiAlgHash::Sha1.digest_size() }, N, SAVED>;

/// PC Client SHA-256 PCR bank (defaults to 24 PCRs with 16 saved).
pub type Sha256Bank<const N: usize = 24, const SAVED: usize = 16> =
    PcClientBank<alg::Sha256, { TpmiAlgHash::Sha256.digest_size() }, N, SAVED>;

/// PC Client SHA-384 PCR bank (defaults to 24 PCRs with 16 saved).
pub type Sha384Bank<const N: usize = 24, const SAVED: usize = 16> =
    PcClientBank<alg::Sha384, { TpmiAlgHash::Sha384.digest_size() }, N, SAVED>;

/// PC Client SHA-512 PCR bank (defaults to 24 PCRs with 16 saved).
pub type Sha512Bank<const N: usize = 24, const SAVED: usize = 16> =
    PcClientBank<alg::Sha512, { TpmiAlgHash::Sha512.digest_size() }, N, SAVED>;

/// PC Client SM3-256 PCR bank (defaults to 24 PCRs with 16 saved).
pub type Sm3_256Bank<const N: usize = 24, const SAVED: usize = 16> =
    PcClientBank<alg::Sm3_256, { TpmiAlgHash::Sm3_256.digest_size() }, N, SAVED>;

/// PC Client SHA3-256 PCR bank (defaults to 24 PCRs with 16 saved).
pub type Sha3_256Bank<const N: usize = 24, const SAVED: usize = 16> =
    PcClientBank<alg::Sha3_256, { TpmiAlgHash::Sha3_256.digest_size() }, N, SAVED>;

/// PC Client SHA3-384 PCR bank (defaults to 24 PCRs with 16 saved).
pub type Sha3_384Bank<const N: usize = 24, const SAVED: usize = 16> =
    PcClientBank<alg::Sha3_384, { TpmiAlgHash::Sha3_384.digest_size() }, N, SAVED>;

/// PC Client SHA3-512 PCR bank (defaults to 24 PCRs with 16 saved).
pub type Sha3_512Bank<const N: usize = 24, const SAVED: usize = 16> =
    PcClientBank<alg::Sha3_512, { TpmiAlgHash::Sha3_512.digest_size() }, N, SAVED>;

impl<A: PcClientBankSet, B: PcClientBankSet> PcClientBankSet for (A, B) {
    type Saved = (A::Saved, B::Saved);

    const BANK_MASK: u8 = combine_bank_masks(A::BANK_MASK, B::BANK_MASK);

    const ZEROED: Self = {
        let _ = Self::BANK_MASK;
        (A::ZEROED, B::ZEROED)
    };

    const ZEROED_SAVED: Self::Saved = {
        let _ = Self::BANK_MASK;
        (A::ZEROED_SAVED, B::ZEROED_SAVED)
    };

    fn reset(&mut self, locality: Locality) {
        let _ = Self::BANK_MASK;
        self.0.reset(locality);
        self.1.reset(locality);
    }

    fn save(&self, saved: &mut Self::Saved) {
        let _ = Self::BANK_MASK;
        self.0.save(&mut saved.0);
        self.1.save(&mut saved.1);
    }

    fn restore(&mut self, saved: &Self::Saved) {
        let _ = Self::BANK_MASK;
        self.0.restore(&saved.0);
        self.1.restore(&saved.1);
    }

    fn read(&self, alg: TpmiAlgHash, pcr: usize) -> Option<TpmtHa<'_>> {
        let _ = Self::BANK_MASK;
        self.0.read(alg, pcr).or_else(|| self.1.read(alg, pcr))
    }

    fn write(&mut self, pcr: usize, value: TpmtHa<'_>) -> bool {
        let _ = Self::BANK_MASK;
        self.0.write(pcr, value) || self.1.write(pcr, value)
    }
}

impl<A: PcClientBankSet, B: PcClientBankSet, C: PcClientBankSet> PcClientBankSet for (A, B, C) {
    type Saved = (A::Saved, B::Saved, C::Saved);

    const BANK_MASK: u8 =
        combine_bank_masks(combine_bank_masks(A::BANK_MASK, B::BANK_MASK), C::BANK_MASK);

    const ZEROED: Self = {
        let _ = Self::BANK_MASK;
        (A::ZEROED, B::ZEROED, C::ZEROED)
    };

    const ZEROED_SAVED: Self::Saved = {
        let _ = Self::BANK_MASK;
        (A::ZEROED_SAVED, B::ZEROED_SAVED, C::ZEROED_SAVED)
    };

    fn reset(&mut self, locality: Locality) {
        let _ = Self::BANK_MASK;
        self.0.reset(locality);
        self.1.reset(locality);
        self.2.reset(locality);
    }

    fn save(&self, saved: &mut Self::Saved) {
        let _ = Self::BANK_MASK;
        self.0.save(&mut saved.0);
        self.1.save(&mut saved.1);
        self.2.save(&mut saved.2);
    }

    fn restore(&mut self, saved: &Self::Saved) {
        let _ = Self::BANK_MASK;
        self.0.restore(&saved.0);
        self.1.restore(&saved.1);
        self.2.restore(&saved.2);
    }

    fn read(&self, alg: TpmiAlgHash, pcr: usize) -> Option<TpmtHa<'_>> {
        let _ = Self::BANK_MASK;
        self.0
            .read(alg, pcr)
            .or_else(|| self.1.read(alg, pcr))
            .or_else(|| self.2.read(alg, pcr))
    }

    fn write(&mut self, pcr: usize, value: TpmtHa<'_>) -> bool {
        let _ = Self::BANK_MASK;
        self.0.write(pcr, value) || self.1.write(pcr, value) || self.2.write(pcr, value)
    }
}

impl<A: PcClientBankSet, B: PcClientBankSet, C: PcClientBankSet, D: PcClientBankSet> PcClientBankSet
    for (A, B, C, D)
{
    type Saved = (A::Saved, B::Saved, C::Saved, D::Saved);

    const BANK_MASK: u8 = combine_bank_masks(
        combine_bank_masks(combine_bank_masks(A::BANK_MASK, B::BANK_MASK), C::BANK_MASK),
        D::BANK_MASK,
    );

    const ZEROED: Self = {
        let _ = Self::BANK_MASK;
        (A::ZEROED, B::ZEROED, C::ZEROED, D::ZEROED)
    };

    const ZEROED_SAVED: Self::Saved = {
        let _ = Self::BANK_MASK;
        (
            A::ZEROED_SAVED,
            B::ZEROED_SAVED,
            C::ZEROED_SAVED,
            D::ZEROED_SAVED,
        )
    };

    fn reset(&mut self, locality: Locality) {
        let _ = Self::BANK_MASK;
        self.0.reset(locality);
        self.1.reset(locality);
        self.2.reset(locality);
        self.3.reset(locality);
    }

    fn save(&self, saved: &mut Self::Saved) {
        let _ = Self::BANK_MASK;
        self.0.save(&mut saved.0);
        self.1.save(&mut saved.1);
        self.2.save(&mut saved.2);
        self.3.save(&mut saved.3);
    }

    fn restore(&mut self, saved: &Self::Saved) {
        let _ = Self::BANK_MASK;
        self.0.restore(&saved.0);
        self.1.restore(&saved.1);
        self.2.restore(&saved.2);
        self.3.restore(&saved.3);
    }

    fn read(&self, alg: TpmiAlgHash, pcr: usize) -> Option<TpmtHa<'_>> {
        let _ = Self::BANK_MASK;
        self.0
            .read(alg, pcr)
            .or_else(|| self.1.read(alg, pcr))
            .or_else(|| self.2.read(alg, pcr))
            .or_else(|| self.3.read(alg, pcr))
    }

    fn write(&mut self, pcr: usize, value: TpmtHa<'_>) -> bool {
        let _ = Self::BANK_MASK;
        self.0.write(pcr, value)
            || self.1.write(pcr, value)
            || self.2.write(pcr, value)
            || self.3.write(pcr, value)
    }
}

/// Standard 24-PCR PC Client PCR state ([`PC_CLIENT_PCR_ATTRIBUTES`]) composed
/// over one or more [`PcClientBank`]s.
///
/// # Compile-time checks
///
/// Duplicate hash banks in a tuple are rejected at compile time:
///
/// ```compile_fail,E0080
/// use tpm2_engine::pcr::{PcClientPcrs, PcrState, Sha256Bank};
///
/// let _ = PcClientPcrs::<(Sha256Bank, Sha256Bank)>::ZEROED;
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcClientPcrs<B> {
    /// Backing storage for the configured hash banks.
    pub banks: B,
}

impl<B: PcClientBankSet> Default for PcClientPcrs<B> {
    fn default() -> Self {
        let mut pcrs = Self::ZEROED;
        pcrs.reset(Locality::ZERO);
        pcrs
    }
}

impl<B: PcClientBankSet> PcrState for PcClientPcrs<B> {
    type Saved = B::Saved;

    const ZEROED: Self = {
        let _ = B::BANK_MASK;
        Self { banks: B::ZEROED }
    };

    const ZEROED_SAVED: Self::Saved = {
        let _ = B::BANK_MASK;
        B::ZEROED_SAVED
    };

    fn attributes(&self, pcr: usize) -> Option<PcrAttributes> {
        PC_CLIENT_PCR_ATTRIBUTES.get(pcr).copied()
    }

    fn reset(&mut self, locality: Locality) {
        self.banks.reset(locality);
    }

    fn save(&self, saved: &mut Self::Saved) {
        self.banks.save(saved);
    }

    fn restore(&mut self, saved: &Self::Saved) {
        self.banks.restore(saved);
    }

    fn read(&self, alg: TpmiAlgHash, pcr: usize) -> Option<TpmtHa<'_>> {
        self.banks.read(alg, pcr)
    }

    fn write(&mut self, pcr: usize, value: TpmtHa<'_>) -> bool {
        self.banks.write(pcr, value)
    }
}

/// Standard PC Client PCR configuration with 24 PCRs
/// ([`PC_CLIENT_PCR_ATTRIBUTES`]) and a single SHA-256 bank.
pub type PcClientSha256Pcrs = PcClientPcrs<Sha256Bank>;

pub(crate) const fn map_hash_err(err: CryptoError, pos: Position) -> TpmRc {
    match err {
        CryptoError::Unsupported => TpmRc::HASH.with(pos),
        CryptoError::Internal => TpmRc::FAILURE,
    }
}

/// Validates that `alg` is implemented by `P::Crypto`.
pub(crate) fn check_hash_supported<P: Platform>(
    alg: TpmiAlgHash,
    pos: Position,
) -> Result<(), TpmRc> {
    HashContext::<P::Crypto>::new(alg)
        .map(|_| ())
        .map_err(|e| map_hash_err(e, pos))
}

/// Validates a `TPMI_DH_PCR+` handle: either `TPM_RH_NULL` (`Ok(None)`) or an
/// implemented PCR index `0..TpmsPcrSelect::MAX_PCRS` with attributes
/// (`Ok(Some((idx, attrs)))`).
pub(crate) fn check_pcr_handle_or_null<S: PcrState>(
    pcrs: &S,
    handle: Handle,
    pos: Position,
) -> Result<Option<(usize, PcrAttributes)>, TpmRc> {
    if handle == Handle::RH_NULL {
        return Ok(None);
    }
    let idx = handle.0 as usize;
    if idx < TpmsPcrSelect::MAX_PCRS
        && let Some(attrs) = pcrs.attributes(idx)
    {
        return Ok(Some((idx, attrs)));
    }
    Err(TpmRc::VALUE.with(pos))
}

impl<P: Platform> Engine<'_, P> {
    /// Increments `pcrUpdateCounter` unless `pcr` has
    /// [`PcrAttributes::no_increment`] set.
    ///
    /// Overflow enters failure mode (`FATAL_ERROR_COUNTER_OVERFLOW` in `tcgtpm`).
    pub(crate) fn pcr_changed(&mut self, pcr: usize) -> Result<(), TpmRc> {
        let attrs = self.state.pcrs.attributes(pcr).ok_or(TpmRc::FAILURE)?;
        if !attrs.no_increment {
            self.state.nv.reset.pcr_update_counter = self
                .state
                .nv
                .reset
                .pcr_update_counter
                .checked_add(1)
                .ok_or(TpmRc::FAILURE)?;
        }
        Ok(())
    }

    /// Extends `data` into `(alg, pcr)` if that bank/PCR exists
    /// (`NewValue = H_alg(OldValue || data)`). Unallocated banks are skipped.
    pub(crate) fn pcr_extend_bank(
        &mut self,
        pcr: usize,
        alg: TpmiAlgHash,
        data: &[u8],
    ) -> Result<(), TpmRc> {
        let mut new_buf = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let new_digest = {
            let Some(old) = self.state.pcrs.read(alg, pcr) else {
                return Ok(());
            };
            if old.hash_alg() != alg {
                return Err(TpmRc::FAILURE);
            }
            hash::<P::Crypto>(alg, &[old.digest(), data], &mut new_buf)
                .map_err(|e| map_hash_err(e, Position::parameter(1)))?
        };
        if !self.state.pcrs.write(pcr, new_digest) {
            return Err(TpmRc::FAILURE);
        }
        self.pcr_changed(pcr)
    }
}
