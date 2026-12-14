//! Policy sessions (TPM 2.0 Part 1, Section 19.7) and the effect of the
//! `TPM2_Policy*` assertion commands on them (Part 3, Section 23).
//!
//! The policyDigest updates happen in [`PolicyDigest`], which the client
//! also uses to compute `authPolicy` values, so the two can't disagree.
//! This module adds the TPM-only half of each assertion: checking it
//! against the session and the TPM's state, and recording what must be
//! checked again when the session authorizes a command (the deferred checks).
//!
//! For a trial session, assertions that would check TPM state are skipped,
//! and only the digest is updated.
//!
//! Each function takes its inputs already unmarshaled and looked up;
//! it's the command handler's responsibility to do that.

use crate::session_shim::{CommandView, SessionRc};
use tpm2::crypto::{Crypto, CryptoError, hash};
use tpm2::errors::{Position, TpmRc};
use tpm2::{
    Locality, Marshal, Name, PolicyAuth, PolicyDigest, Tpm2bDigest, Tpm2bNonce, Tpm2bOperand,
    Tpm2bTimeout, TpmCap, TpmCc, TpmEo, TpmaLocality, TpmiAlgHash, TpmlPcrSelection, TpmtHa,
    TpmtHaBuf, Unmarshal,
};

/// `EXPIRATION_BIT`: set in a ticket's `timeout` if it expires on TPM Reset
/// (TPM 2.0 Part 3, Section 23.3).
pub(crate) const EXPIRATION_BIT: u64 = 1 << 63;

/// Which kind of hash a policy session's deferred hash check compares
/// against. A session holds at most one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BoundHashKind {
    /// `TPM2_PolicyCpHash`, or `cpHashA` in `TPM2_PolicySecret` /
    /// `TPM2_PolicySigned`.
    Cp,
    /// `TPM2_PolicyNameHash` and `TPM2_PolicyDuplicationSelect`.
    Name,
    /// `TPM2_PolicyTemplate`.
    Template,
    /// `TPM2_PolicyParameters`.
    Parameters,
}

/// A policy session's deferred hash check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BoundHash {
    pub(crate) kind: BoundHashKind,
    pub(crate) digest: TpmtHaBuf,
}

/// What `TPM2_PolicyTransportSPDM` requires of the secure channel that the
/// authorized command comes over (`checkSecureChannel`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SecureChannel {
    /// `scKeyNameHash`, if either key is required.
    key_name_hash: Option<TpmtHaBuf>,
    /// `checkReqKey`: whether the requester's key is required.
    req_key: bool,
    /// `checkTpmKey`: whether the TPM's key is required.
    tpm_key: bool,
}

/// Policy session-specific state.
///
/// Everything but `trial`, `start_time` and `epoch` is reset by
/// `TPM2_PolicyRestart`, and when the session authorizes a command.
pub(crate) struct PolicyState<C> {
    /// The PolicyDigest calculator.
    digest: PolicyDigest<C>,
    /// Whether this is a trial session.
    trial: bool,
    /// The session's start time. `g_time` when the session was started,
    /// which relative `expiration`s count from.
    start_time: u64,
    /// `g_timeEpoch` when the session was started.
    epoch: u64,
    /// `TPM2_PolicyCommandCode` (and `TPM2_PolicyDuplicationSelect`).
    command_code: Option<TpmCc>,
    /// `TPM2_PolicyLocality`, as either a mask of localities 0-4 or a single
    /// extended locality.
    locality: Option<TpmaLocality>,
    /// The bound hash, see above.
    bound_hash: Option<BoundHash>,
    /// `TPM2_PolicyNvWritten`'s state.
    nv_written: Option<bool>,
    /// The `pcrCounter` when `TPM2_PolicyPCR` was executed, so
    /// authorization fails if PCRs change afterwards.
    pcr_counter: Option<u32>,
    /// The earliest expiration (from `TPM2_PolicySecret` / `TPM2_PolicySigned`),
    /// in `g_time` (milliseconds).
    timeout: Option<u64>,
    /// `TPM2_PolicyTransportSPDM`.
    secure_channel: Option<SecureChannel>,
}

/// The entity a policy session authorizes, as far as its checks need it.
pub(crate) struct AuthEntity<'a> {
    /// The entity's `authPolicy`, with its hash algorithm.
    pub(crate) auth_policy: &'a TpmtHaBuf,
    /// For an NV index, whether `TPMA_NV_WRITTEN` is set.
    pub(crate) nv_written: Option<bool>,
}

/// Maps crypto failures while using (supported) hash algorithms to `TPM_RC_FAILURE`.
pub(crate) fn crypto_rc(_: CryptoError) -> TpmRc {
    TpmRc::FAILURE
}

impl<C> PolicyState<C> {
    /// A new policy session's state: an all-zero policyDigest, no assertions,
    /// and the session's start time and epoch.
    pub(crate) fn new(alg: TpmiAlgHash, trial: bool, start_time: u64, epoch: u64) -> Self {
        Self {
            digest: PolicyDigest::new(alg),
            trial,
            start_time,
            epoch,
            command_code: None,
            locality: None,
            bound_hash: None,
            nv_written: None,
            pcr_counter: None,
            timeout: None,
            secure_channel: None,
        }
    }

    /// The session's hash algorithm (`authHash`).
    pub(crate) const fn alg(&self) -> TpmiAlgHash {
        self.digest.alg()
    }

    /// Whether this is a trial policy session.
    pub(crate) const fn is_trial(&self) -> bool {
        self.trial
    }

    /// Check that a digest parameter is the right size.
    fn check_size(&self, digest: Tpm2bDigest<'_>, pos: Position) -> Result<(), TpmRc> {
        if digest.as_slice().len() != self.alg().digest_size() {
            return Err(TpmRc::SIZE.with(pos));
        }
        Ok(())
    }

    /// Records a digest for the session's deferred hash check.
    fn bind_hash(&mut self, kind: BoundHashKind, digest: &[u8]) -> Result<(), TpmRc> {
        let digest = TpmtHaBuf::new(self.alg(), digest).ok_or(TpmRc::FAILURE)?;
        self.bound_hash = Some(BoundHash { kind, digest });
        Ok(())
    }
}

/// Whether a session's `commandLocality` allows `current`: a mask of
/// localities 0-4, or a single extended locality.
fn locality_allowed(allowed: TpmaLocality, current: Locality) -> bool {
    let id = current.id();
    if id < 5 {
        allowed.0 < 32 && allowed.0 & (1 << id) != 0
    } else {
        allowed.0 == id
    }
}

/// Compare `operand_a` (from the TPM) with `operand_b` (from the command),
/// which have the same size, as big-endian integers or bit fields.
pub(crate) fn check_condition(operation: TpmEo, operand_a: &[u8], operand_b: &[u8]) -> bool {
    use core::cmp::Ordering;
    debug_assert_eq!(operand_a.len(), operand_b.len());
    let unsigned = || operand_a.cmp(operand_b);
    let signed = || {
        let negative = |operand: &[u8]| operand.first().is_some_and(|b| b & 0x80 != 0);
        match (negative(operand_a), negative(operand_b)) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            // With the same sign, two's complement orders like unsigned.
            _ => unsigned(),
        }
    };
    match operation {
        TpmEo::Eq => unsigned().is_eq(),
        TpmEo::Neq => unsigned().is_ne(),
        TpmEo::SignedGT => signed().is_gt(),
        TpmEo::UnsignedGT => unsigned().is_gt(),
        TpmEo::SignedLT => signed().is_lt(),
        TpmEo::UnsignedLT => unsigned().is_lt(),
        TpmEo::SignedGE => signed().is_ge(),
        TpmEo::UnsignedGE => unsigned().is_ge(),
        TpmEo::SignedLE => signed().is_le(),
        TpmEo::UnsignedLE => unsigned().is_le(),
        TpmEo::BitSet => operand_a.iter().zip(operand_b).all(|(a, b)| a & b == *b),
        TpmEo::BitClear => operand_a.iter().zip(operand_b).all(|(a, b)| a & b == 0),
    }
}

impl<C: Crypto> PolicyState<C> {
    /// How the session proves knowledge of the entity's authValue:
    /// `TPM2_PolicyAuthValue` or `TPM2_PolicyPassword`.
    pub(crate) fn auth(&self) -> PolicyAuth {
        self.digest.auth()
    }

    /// After authorizing a command and continuing, the policy starts over,
    /// and so does its timing.
    pub(crate) fn reset_after_use(&mut self, now: u64, epoch: u64) {
        self.policy_restart();
        self.start_time = now;
        self.epoch = epoch;
    }

    /// Whether `cmd` is the command (or has the Names, parameters or template)
    /// that the session is bound to.
    fn bound_hash_matches(bound: &BoundHash, cmd: &CommandView<'_>) -> Result<bool, CryptoError> {
        let alg = bound.digest.hash_alg();
        let actual = match bound.kind {
            BoundHashKind::Cp => cmd.cp_hash::<C>(alg)?,
            BoundHashKind::Name => cmd.name_hash::<C>(alg)?,
            BoundHashKind::Parameters => cmd.parameters_hash::<C>(alg)?,
            BoundHashKind::Template => match cmd.template() {
                Some(template) => {
                    let mut out = TpmtHaBuf::zeroed(alg);
                    hash::<C>(alg, &[template], out.digest_mut())?;
                    out
                }
                // Only TPM2_Create, TPM2_CreatePrimary and TPM2_CreateLoaded
                // have a template.
                None => return Ok(false),
            },
        };
        Ok(C::ct_eq(bound.digest.digest(), actual.digest()))
    }

    /// The deferred checks of the assertions, when the session authorizes
    /// `cmd` for `entity` (`CheckPolicyAuthSession()`). `pcr_counter`, `now`
    /// and `epoch` are the TPM's current PCR update counter and time.
    ///
    /// Format-One errors are without the session's number, which the caller
    /// adds.
    pub(crate) fn check_authorization(
        &self,
        cmd: &CommandView<'_>,
        entity: &AuthEntity<'_>,
        pcr_counter: u32,
        now: u64,
        epoch: u64,
    ) -> Result<(), SessionRc> {
        // TPM2_PolicySecret authorized by a policy session would otherwise
        // prove nothing: it needs TPM2_PolicyAuthValue or TPM2_PolicyPassword.
        if cmd.code == TpmCc::PolicySecret && self.auth() == PolicyAuth::Policy {
            return Err(TpmRc::MODE.into());
        }
        // TPM2_PolicyPCR.
        if self
            .pcr_counter
            .is_some_and(|counter| counter != pcr_counter)
        {
            return Err(TpmRc::PCR_CHANGED.into());
        }
        // The policy itself.
        if !C::ct_eq(self.digest.digest().as_slice(), entity.auth_policy.digest())
            || entity.auth_policy.hash_alg() != self.alg()
        {
            return Err(TpmRc::POLICY_FAIL.into());
        }
        // TPM2_PolicySecret and TPM2_PolicySigned.
        if let Some(timeout) = self.timeout
            && (timeout < now || epoch != self.epoch)
        {
            return Err(TpmRc::EXPIRED.into());
        }
        // TPM2_PolicyCommandCode and TPM2_PolicyDuplicationSelect.
        // ATTN: Without a command code, a command whose authorization role is
        // ADMIN or DUP fails (`TPM_RC_POLICY_FAIL`): no implemented command
        // has one yet.
        if self.command_code.is_some_and(|code| code != cmd.code) {
            return Err(TpmRc::POLICY_CC.into());
        }
        // TPM2_PolicyLocality.
        if let Some(allowed) = self.locality
            && !locality_allowed(allowed, cmd.locality)
        {
            return Err(TpmRc::LOCALITY.into());
        }
        // ATTN: TPM2_PolicyPhysicalPresence isn't implemented, so neither is
        // its check (`TPM_RC_PP`).
        //
        // TPM2_PolicyCpHash, TPM2_PolicyNameHash (and
        // TPM2_PolicyDuplicationSelect), TPM2_PolicyParameters and
        // TPM2_PolicyTemplate.
        if let Some(bound) = &self.bound_hash
            && !Self::bound_hash_matches(bound, cmd).map_err(|e| SessionRc::from(crypto_rc(e)))?
        {
            return Err(TpmRc::POLICY_FAIL.into());
        }
        // TPM2_PolicyNvWritten: the entity must be an NV index, written or
        // not as asserted.
        if let Some(written) = self.nv_written
            && entity.nv_written != Some(written)
        {
            return Err(TpmRc::POLICY_FAIL.into());
        }
        // TPM2_PolicyTransportSPDM: the command must have come over a secure
        // channel, with the required keys (`CompareScKeyNameHash()`).
        if let Some(channel) = &self.secure_channel {
            let Some((req_key_name, tpm_key_name)) = cmd.secure_channel else {
                return Err(TpmRc::CHANNEL.into());
            };
            if channel.req_key || channel.tpm_key {
                // Only the required keys' Names count.
                let actual = self
                    .digest
                    .sc_key_name_hash(
                        if channel.req_key {
                            req_key_name
                        } else {
                            Name::Empty
                        },
                        if channel.tpm_key {
                            tpm_key_name
                        } else {
                            Name::Empty
                        },
                    )
                    .map_err(|e| SessionRc::from(crypto_rc(e)))?;
                let matches = match (&channel.key_name_hash, &actual) {
                    (Some(expected), Some(actual)) => C::ct_eq(expected.digest(), actual.digest()),
                    _ => false,
                };
                if !matches {
                    return Err(TpmRc::CHANNEL_KEY.into());
                }
            }
        }
        Ok(())
    }

    /// `TPM2_PolicyNV`. Unless this is a trial session, check the access
    /// permissions for `nvIndex` (as authorized by `authHandle`), get its size,
    /// then `read` the bytes at `offset` that `operandB` is compared with.
    ///
    /// ATTN/FIXME: Once NV support lands, use the crate, rather than function pointer.
    pub(crate) fn policy_nv(
        &mut self,
        operand_b: Tpm2bOperand<'_>,
        offset: u16,
        operation: TpmEo,
        nv_index_name: Name<'_>,
        data_size: impl FnOnce() -> Result<u16, TpmRc>,
        read: impl FnOnce(u16, &mut [u8]) -> Result<(), TpmRc>,
    ) -> Result<(), TpmRc> {
        if !self.trial {
            let data_size = data_size()?;
            if offset > data_size {
                return Err(TpmRc::VALUE.with(Position::parameter(2)));
            }
            let operand_b = operand_b.as_slice();
            if usize::from(data_size - offset) < operand_b.len() {
                return Err(TpmRc::SIZE.with(Position::parameter(1)));
            }
            let mut buf = [0u8; Tpm2bOperand::CAP];
            let operand_a = &mut buf[..operand_b.len()];
            read(offset, operand_a)?;
            if !check_condition(operation, operand_a, operand_b) {
                return Err(TpmRc::POLICY);
            }
        }
        self.digest
            .policy_nv(operand_b, offset, operation, nv_index_name)
            .map_err(crypto_rc)
    }

    /// The checks after `nonceTPM` that [`PolicyState::check_auth_parameters`]
    /// shares with `TPM2_PolicyTicket`: that the authorization hasn't expired,
    /// and that `cp_hash_a` (if any) is a digest that agrees with the session's
    /// deferred hash check.
    fn parameter_checks(
        &self,
        auth_timeout: u64,
        cp_hash_a: Tpm2bDigest<'_>,
        cp_hash_pos: Position,
        expiration_pos: Position,
        now: u64,
        epoch: u64,
    ) -> Result<(), TpmRc> {
        // ATTN: Time doesn't advance while NV is unavailable, so before
        // comparing it, the reference fails with TPM_RC_NV_UNAVAILABLE or
        // TPM_RC_NV_RATE (`RETURN_IF_NV_IS_NOT_AVAILABLE`). Needs upstream's
        // NV support and a clock.
        if auth_timeout != 0 && (auth_timeout < now || epoch != self.epoch) {
            return Err(TpmRc::EXPIRED.with(expiration_pos));
        }
        let cp_hash_a = cp_hash_a.as_slice();
        if !cp_hash_a.is_empty() {
            if cp_hash_a.len() != self.alg().digest_size() {
                return Err(TpmRc::SIZE.with(cp_hash_pos));
            }
            // Compared with whatever deferred hash the session has, as the
            // reference implementation does (`u1` is a union).
            if self
                .bound_hash
                .as_ref()
                .is_some_and(|bound| !C::ct_eq(bound.digest.digest(), cp_hash_a))
            {
                return Err(TpmRc::CPHASH);
            }
        }
        Ok(())
    }

    /// Computes the authorization timeout and checks the parameters common
    /// between `TPM2_PolicySecret` and `TPM2_PolicySigned`, which both have
    /// `nonceTPM` as parameter 1, `cpHashA` as parameter 2 and
    /// `expiration` as parameter 4.
    ///
    /// Returns the authorization's timeout in `g_time` (0 if none). A trial
    /// session checks nothing, and its authorizations never time out.
    pub(crate) fn check_auth_parameters(
        &self,
        session_nonce_tpm: &[u8],
        nonce_tpm: Tpm2bNonce<'_>,
        expiration: i32,
        cp_hash_a: Tpm2bDigest<'_>,
        now: u64,
        epoch: u64,
    ) -> Result<u64, TpmRc> {
        if self.trial {
            return Ok(0);
        }
        // An expiration counts from the start of the session
        // if the authorization is bound to it by nonceTPM.
        let auth_timeout = match expiration {
            0 => 0,
            _ => {
                let millis = u64::from(expiration.unsigned_abs()) * 1000;
                if nonce_tpm.as_slice().is_empty() {
                    millis + now % 1000
                } else {
                    self.start_time + millis
                }
            }
        };
        // Now, check the parameters.
        let nonce_tpm = nonce_tpm.as_slice();
        if !nonce_tpm.is_empty() && !C::ct_eq(nonce_tpm, session_nonce_tpm) {
            return Err(TpmRc::NONCE.with(Position::parameter(1)));
        }
        self.parameter_checks(
            auth_timeout,
            cp_hash_a,
            Position::parameter(2),
            Position::parameter(4),
            now,
            epoch,
        )?;
        Ok(auth_timeout)
    }

    /// Performs policy state handling common to `TPM2_PolicySecret` and
    /// and `TPM2_PolicySigned` (after [`PolicyState::check_auth_parameters`]).
    pub(crate) fn policy_secret_or_signed(
        &mut self,
        signed: bool,
        auth_name: Name<'_>,
        policy_ref: Tpm2bNonce<'_>,
        cp_hash_a: Tpm2bDigest<'_>,
        auth_timeout: u64,
    ) -> Result<(), TpmRc> {
        if signed {
            self.digest.policy_signed(auth_name, policy_ref)
        } else {
            self.digest.policy_secret(auth_name, policy_ref)
        }
        .map_err(crypto_rc)?;
        let cp_hash_a = cp_hash_a.as_slice();
        // `check_auth_parameters()` enforces matching lengths for non-trial sessions.
        // Now, suppress the mismatched-length error for trial sessions.
        if !cp_hash_a.is_empty() && (cp_hash_a.len() == self.alg().digest_size()) {
            self.bind_hash(BoundHashKind::Cp, cp_hash_a)?;
        }
        if auth_timeout != 0 {
            self.timeout = Some(self.timeout.map_or(auth_timeout, |t| t.min(auth_timeout)));
        }
        Ok(())
    }

    /// `TPM2_PolicyAuthorize`. Unless this is a trial session, the current
    /// digest must be `approved_policy`, and `ticket_matches` must accept
    /// `aHash := H_keyAlg(approvedPolicy || policyRef)` as the digest of
    /// `checkTicket`.
    ///
    /// ATTN/FIXME: Once ticket support lands, use the crate, rather than function pointer.
    pub(crate) fn policy_authorize(
        &mut self,
        approved_policy: Tpm2bDigest<'_>,
        policy_ref: Tpm2bNonce<'_>,
        key_sign: Name<'_>,
        ticket_matches: impl FnOnce(&[u8]) -> Result<bool, TpmRc>,
    ) -> Result<(), TpmRc> {
        // keySign must be a digest Name: its first two bytes are a hash
        // algorithm, followed by a digest of that size.
        let key_alg = match key_sign {
            Name::Digest(digest) => digest.hash_alg(),
            Name::Empty => return Err(TpmRc::SIZE.with(Position::parameter(3))),
            Name::Handle(_) => return Err(TpmRc::HASH.with(Position::parameter(3))),
        };
        if !self.trial {
            if !C::ct_eq(self.digest.digest().as_slice(), approved_policy.as_slice()) {
                return Err(TpmRc::VALUE.with(Position::parameter(1)));
            }
            let mut a_hash = TpmtHaBuf::zeroed(key_alg);
            hash::<C>(
                key_alg,
                &[approved_policy.as_slice(), policy_ref.as_slice()],
                a_hash.digest_mut(),
            )
            .map_err(crypto_rc)?;
            if !ticket_matches(a_hash.digest())? {
                return Err(TpmRc::VALUE.with(Position::parameter(4)));
            }
        }
        self.digest
            .policy_authorize(key_sign, policy_ref)
            .map_err(crypto_rc)
    }

    /// `TPM2_PolicyAuthValue`.
    pub(crate) fn policy_auth_value(&mut self) -> Result<(), TpmRc> {
        self.digest.policy_auth_value().map_err(crypto_rc)
    }

    /// `TPM2_PolicyCommandCode`. `implemented` is whether or not the TPM implements `code`.
    pub(crate) fn policy_command_code(
        &mut self,
        code: TpmCc,
        implemented: bool,
    ) -> Result<(), TpmRc> {
        if self.command_code.is_some_and(|existing| existing != code) {
            return Err(TpmRc::VALUE.with(Position::parameter(1)));
        }
        if !implemented {
            return Err(TpmRc::POLICY_CC.with(Position::parameter(1)));
        }
        self.digest.policy_command_code(code).map_err(crypto_rc)?;
        self.command_code = Some(code);
        Ok(())
    }

    /// `TPM2_PolicyOR`. The current digest must be one of `p_hash_list`
    /// (unless this is a trial session).
    pub(crate) fn policy_or(&mut self, p_hash_list: &[Tpm2bDigest<'_>]) -> Result<(), TpmRc> {
        let current = self.digest.digest();
        if !self.trial
            && !p_hash_list
                .iter()
                .any(|digest| C::ct_eq(digest.as_slice(), current.as_slice()))
        {
            return Err(TpmRc::VALUE.with(Position::parameter(1)));
        }
        self.digest.policy_or(p_hash_list).map_err(crypto_rc)
    }

    /// `TPM2_PolicyPCR`. `current` is the digest of the selected PCRs'
    /// current values, using the session's hash algorithm, and
    /// `pcr_counter` is the TPM's current PCR update counter.
    ///
    /// A trial session takes `pcr_digest` as given (if not empty), instead
    /// of the current PCR values.
    pub(crate) fn policy_pcr(
        &mut self,
        pcr_digest: Tpm2bDigest<'_>,
        pcrs: &TpmlPcrSelection,
        current: &TpmtHaBuf,
        pcr_counter: u32,
    ) -> Result<(), TpmRc> {
        let current = Tpm2bDigest::new(current.digest()).ok_or(TpmRc::FAILURE)?;
        let digest = if self.trial {
            if !pcr_digest.as_slice().is_empty() {
                pcr_digest
            } else {
                current
            }
        } else {
            if self
                .pcr_counter
                .is_some_and(|counter| counter != pcr_counter)
            {
                return Err(TpmRc::PCR_CHANGED);
            }
            if !pcr_digest.as_slice().is_empty()
                && !C::ct_eq(pcr_digest.as_slice(), current.as_slice())
            {
                return Err(TpmRc::VALUE.with(Position::parameter(1)));
            }
            current
        };
        self.digest.policy_pcr(digest, pcrs).map_err(crypto_rc)?;
        if !self.trial {
            self.pcr_counter = Some(pcr_counter);
        }
        Ok(())
    }

    /// Reset PolicyState for `TPM2_PolicyRestart` and used policy sessions:
    /// clear all state, but preserve the `trial` field.
    pub(crate) fn policy_restart(&mut self) {
        self.digest.reset();
        self.command_code = None;
        self.locality = None;
        self.bound_hash = None;
        self.nv_written = None;
        self.pcr_counter = None;
        self.timeout = None;
        self.secure_channel = None;
    }

    /// `TPM2_PolicyGetDigest`.
    pub(crate) fn policy_get_digest(&self) -> Tpm2bDigest<'_> {
        self.digest.digest()
    }

    /// `TPM2_PolicyPassword`.
    pub(crate) fn policy_password(&mut self) -> Result<(), TpmRc> {
        self.digest.policy_password().map_err(crypto_rc)
    }

    /// `TPM2_PolicyCounterTimer`. `time_info` is the TPM's current
    /// `TPMS_TIME_INFO`, marshaled, and `clock_running` fails if Time and
    /// Clock aren't advancing (while NV is unavailable).
    ///
    /// The offsets are checked even for a trial session, as a policy that
    /// refers past the end of `TPMS_TIME_INFO` can never be satisfied.
    pub(crate) fn policy_counter_timer(
        &mut self,
        operand_b: Tpm2bOperand<'_>,
        offset: u16,
        operation: TpmEo,
        time_info: &[u8],
        clock_running: impl FnOnce() -> Result<(), TpmRc>,
    ) -> Result<(), TpmRc> {
        let start = usize::from(offset);
        if start > time_info.len() {
            return Err(TpmRc::VALUE.with(Position::parameter(2)));
        }
        let operand_b_bytes = operand_b.as_slice();
        let operand_a = time_info[start..]
            .get(..operand_b_bytes.len())
            .ok_or(TpmRc::RANGE.to_rc())?;
        if !self.trial {
            // Time and Clock are the first two 64-bit values.
            if start < 2 * size_of::<u64>() {
                clock_running()?;
            }
            if !check_condition(operation, operand_a, operand_b_bytes) {
                return Err(TpmRc::POLICY);
            }
        }
        self.digest
            .policy_counter_timer(operand_b, offset, operation)
            .map_err(crypto_rc)
    }

    /// `TPM_RC_CPHASH` unless the session has no deferred hash check, or has
    /// this `kind` with this `digest` already.
    fn check_bound_hash(&self, kind: BoundHashKind, digest: &[u8]) -> Result<(), TpmRc>
    where
        C: Crypto,
    {
        match &self.bound_hash {
            None => Ok(()),
            Some(bound) if bound.kind == kind && C::ct_eq(bound.digest.digest(), digest) => Ok(()),
            Some(_) => Err(TpmRc::CPHASH),
        }
    }

    /// `TPM2_PolicyCpHash`.
    pub(crate) fn policy_cp_hash(&mut self, cp_hash_a: Tpm2bDigest<'_>) -> Result<(), TpmRc> {
        self.check_size(cp_hash_a, Position::parameter(1))?;
        self.check_bound_hash(BoundHashKind::Cp, cp_hash_a.as_slice())?;
        self.digest.policy_cp_hash(cp_hash_a).map_err(crypto_rc)?;
        self.bind_hash(BoundHashKind::Cp, cp_hash_a.as_slice())
    }

    /// `TPM2_PolicyLocality`.
    ///
    /// Localities 0-4 are a mask, and repeated assertions narrow it down.
    /// An extended locality (32-255) is a single value, which can't be
    /// combined with a mask or a different extended locality.
    pub(crate) fn policy_locality(&mut self, locality: TpmaLocality) -> Result<(), TpmRc> {
        let new = locality.0;
        if new == 0 {
            return Err(TpmRc::RANGE.with(Position::parameter(1)));
        }
        let prev = self.locality.map_or(0, |l| l.0);
        if prev != 0 && ((prev < 32) != (new < 32)) {
            return Err(TpmRc::RANGE.with(Position::parameter(1)));
        }
        let combined = if new < 32 {
            let mask = if prev == 0 { 0x1F } else { prev } & new;
            if mask == 0 {
                return Err(TpmRc::RANGE.with(Position::parameter(1)));
            }
            mask
        } else {
            if prev != 0 && prev != new {
                return Err(TpmRc::RANGE.with(Position::parameter(1)));
            }
            new
        };
        // The digest gets the locality as given, not the combined mask.
        self.digest.policy_locality(locality).map_err(crypto_rc)?;
        self.locality = Some(TpmaLocality(combined));
        Ok(())
    }

    /// `TPM2_PolicyNameHash`. Unlike `TPM2_PolicyCpHash`, this can't be
    /// repeated, even with the same value.
    pub(crate) fn policy_name_hash(&mut self, name_hash: Tpm2bDigest<'_>) -> Result<(), TpmRc> {
        self.check_size(name_hash, Position::parameter(1))?;
        if self.bound_hash.is_some() {
            return Err(TpmRc::CPHASH);
        }
        self.digest.policy_name_hash(name_hash).map_err(crypto_rc)?;
        self.bind_hash(BoundHashKind::Name, name_hash.as_slice())
    }

    /// `TPM2_PolicyTicket`: repeats the `TPM2_PolicySigned` (`signed` is
    /// true) or `TPM2_PolicySecret` that produced the ticket, whose
    /// `timeout`, `cpHashA`, `policyRef` and `authName` these are.
    ///
    /// `ticket_matches` recomputes the ticket from its tag and hierarchy,
    /// the timeout (without [`EXPIRATION_BIT`]) and whether it expires on
    /// TPM Reset (from `EXPIRATION_BIT`), and compares it with the ticket's
    /// digest.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn policy_ticket(
        &mut self,
        timeout: Tpm2bTimeout<'_>,
        cp_hash_a: Tpm2bDigest<'_>,
        policy_ref: Tpm2bNonce<'_>,
        auth_name: Name<'_>,
        signed: bool,
        now: u64,
        epoch: u64,
        ticket_matches: impl FnOnce(u64, bool) -> Result<bool, TpmRc>,
    ) -> Result<(), TpmRc> {
        // A trial session should assert what the ticket stands in for.
        if self.trial {
            return Err(TpmRc::ATTRIBUTES.with(Position::handle(1)));
        }
        // The format of the timeout is the TPM's own (see `TPM2_PolicySecret`).
        let timeout: [u8; 8] = timeout
            .as_slice()
            .try_into()
            .map_err(|_| TpmRc::SIZE.with(Position::parameter(1)))?;
        let timeout = u64::from_be_bytes(timeout);
        let expires_on_reset = timeout & EXPIRATION_BIT != 0;
        let auth_timeout = timeout & !EXPIRATION_BIT;
        self.parameter_checks(
            auth_timeout,
            cp_hash_a,
            Position::parameter(2),
            Position::parameter(1),
            now,
            epoch,
        )?;
        if !ticket_matches(auth_timeout, expires_on_reset)? {
            return Err(TpmRc::TICKET.with(Position::parameter(5)));
        }
        self.policy_secret_or_signed(signed, auth_name, policy_ref, cp_hash_a, auth_timeout)
    }

    /// `TPM2_PolicyDuplicationSelect`: binds the session to `TPM2_Duplicate`
    /// with the nameHash `H(objectName || newParentName)`.
    pub(crate) fn policy_duplication_select(
        &mut self,
        object_name: Name<'_>,
        new_parent_name: Name<'_>,
        include_object: bool,
    ) -> Result<(), TpmRc> {
        if self.bound_hash.is_some() {
            return Err(TpmRc::CPHASH);
        }
        if self.command_code.is_some() {
            return Err(TpmRc::COMMAND_CODE);
        }
        let mut object_buf = [0u8; Name::MAX_BYTES];
        let mut parent_buf = [0u8; Name::MAX_BYTES];
        let mut name_hash = TpmtHaBuf::zeroed(self.alg());
        hash::<C>(
            self.alg(),
            &[
                object_name.to_bytes(&mut object_buf),
                new_parent_name.to_bytes(&mut parent_buf),
            ],
            name_hash.digest_mut(),
        )
        .map_err(crypto_rc)?;
        self.digest
            .policy_duplication_select(object_name, new_parent_name, include_object)
            .map_err(crypto_rc)?;
        self.bound_hash = Some(BoundHash {
            kind: BoundHashKind::Name,
            digest: name_hash,
        });
        self.command_code = Some(TpmCc::Duplicate);
        Ok(())
    }

    /// `TPM2_PolicyNvWritten`.
    pub(crate) fn policy_nv_written(&mut self, written_set: bool) -> Result<(), TpmRc> {
        if self
            .nv_written
            .is_some_and(|existing| existing != written_set)
        {
            return Err(TpmRc::VALUE.with(Position::parameter(1)));
        }
        self.digest
            .policy_nv_written(written_set)
            .map_err(crypto_rc)?;
        self.nv_written = Some(written_set);
        Ok(())
    }

    /// `TPM2_PolicyTemplate`. Unlike the others, this checks for a conflict
    /// before checking the size.
    pub(crate) fn policy_template(&mut self, template_hash: Tpm2bDigest<'_>) -> Result<(), TpmRc> {
        self.check_bound_hash(BoundHashKind::Template, template_hash.as_slice())?;
        self.check_size(template_hash, Position::parameter(1))?;
        self.digest
            .policy_template(template_hash)
            .map_err(crypto_rc)?;
        self.bind_hash(BoundHashKind::Template, template_hash.as_slice())
    }

    /// `TPM2_PolicyAuthorizeNV`. Unless this is a trial session,
    /// `read_policy` checks the access to `nvIndex` (as authorized by
    /// `authHandle`), and reads its first bytes (at most a `TPMT_HA`) into
    /// the buffer, returning how many: they must be the session's current
    /// policyDigest, as a `TPMT_HA`.
    pub(crate) fn policy_authorize_nv(
        &mut self,
        nv_index_name: Name<'_>,
        read_policy: impl FnOnce(&mut [u8; TpmtHa::MAX_SIZE]) -> Result<usize, TpmRc>,
    ) -> Result<(), TpmRc> {
        if !self.trial {
            let mut buf = [0u8; TpmtHa::MAX_SIZE];
            let len = read_policy(&mut buf)?;
            // Anything after the TPMT_HA is ignored.
            let policy = TpmtHa::unmarshal(&mut &buf[..len]).map_err(|e| e.to_rc())?;
            if policy.hash_alg() != self.alg() {
                return Err(TpmRc::HASH.to_rc());
            }
            if !C::ct_eq(policy.digest(), self.digest.digest().as_slice()) {
                return Err(TpmRc::VALUE.to_rc());
            }
        }
        self.digest
            .policy_authorize_nv(nv_index_name)
            .map_err(crypto_rc)
    }

    /// `TPM2_PolicyCapability`. `property` is the TPM's value of the
    /// property, marshaled as `TPM2_GetCapability` would report it (e.g. a
    /// `TPMS_TAGGED_POLICY`), or `None` if the TPM doesn't have it. A trial
    /// session ignores it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn policy_capability(
        &mut self,
        operand_b: Tpm2bOperand<'_>,
        offset: u16,
        operation: TpmEo,
        capability: TpmCap,
        property: u32,
        value: Option<&[u8]>,
    ) -> Result<(), TpmRc> {
        if !self.trial {
            match value {
                // A property that doesn't exist only satisfies TPM_EO_NEQ.
                None => {
                    if operation != TpmEo::Neq {
                        return Err(TpmRc::POLICY);
                    }
                }
                Some(value) => {
                    let start = usize::from(offset);
                    if start > value.len() {
                        return Err(TpmRc::VALUE.with(Position::parameter(2)));
                    }
                    let operand_b = operand_b.as_slice();
                    let operand_a = value[start..]
                        .get(..operand_b.len())
                        .ok_or(TpmRc::SIZE.with(Position::parameter(1)))?;
                    if !check_condition(operation, operand_a, operand_b) {
                        return Err(TpmRc::POLICY);
                    }
                }
            }
        }
        self.digest
            .policy_capability(operand_b, offset, operation, capability, property)
            .map_err(crypto_rc)
    }

    /// `TPM2_PolicyParameters`. Like `TPM2_PolicyNameHash`, this can't be
    /// repeated.
    pub(crate) fn policy_parameters(&mut self, p_hash: Tpm2bDigest<'_>) -> Result<(), TpmRc> {
        self.check_size(p_hash, Position::parameter(1))?;
        if self.bound_hash.is_some() {
            return Err(TpmRc::CPHASH);
        }
        self.digest.policy_parameters(p_hash).map_err(crypto_rc)?;
        self.bind_hash(BoundHashKind::Parameters, p_hash.as_slice())
    }

    /// `TPM2_PolicyTransportSPDM`: the authorized command must come over an
    /// SPDM secure channel, using the keys with these Names (each
    /// [`Name::Empty`] if any key will do). This can only be asserted once.
    ///
    /// Unmarshaling a [`Name`] already checks that a digest Name has a
    /// supported hash algorithm and a digest of its size.
    pub(crate) fn policy_transport_spdm(
        &mut self,
        req_key_name: Name<'_>,
        tpm_key_name: Name<'_>,
    ) -> Result<(), TpmRc> {
        if self.secure_channel.is_some() {
            return Err(TpmRc::VALUE.to_rc());
        }
        // A key's Name is a digest Name. A handle (4 bytes) doesn't start
        // with a hash algorithm.
        for (name, pos) in [
            (req_key_name, Position::parameter(1)),
            (tpm_key_name, Position::parameter(2)),
        ] {
            if let Name::Handle(_) = name {
                return Err(TpmRc::HASH.with(pos));
            }
        }
        let key_name_hash = self
            .digest
            .sc_key_name_hash(req_key_name, tpm_key_name)
            .map_err(crypto_rc)?;
        self.digest
            .policy_transport_spdm(req_key_name, tpm_key_name)
            .map_err(crypto_rc)?;
        self.secure_channel = Some(SecureChannel {
            key_name_hash,
            req_key: req_key_name != Name::Empty,
            tpm_key: tpm_key_name != Name::Empty,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{AuthEntity, PolicyState, check_condition};
    use crate::session_shim::{CommandView, SessionRc};
    use tpm2::errors::TpmRc;
    use tpm2::{
        Handle, Locality, Marshal, Name, PolicyDigest, TpmCc, TpmEo, TpmiAlgHash, TpmtHa, TpmtHaBuf,
    };
    use tpm2_rustcrypto::RustCrypto;

    fn state(trial: bool) -> PolicyState<RustCrypto> {
        PolicyState::new(TpmiAlgHash::Sha256, trial, 0, 0)
    }

    #[test]
    fn check_condition_unsigned_and_equality() {
        let (lo, hi) = ([0x00, 0xFF], [0x01, 0x00]);
        assert!(check_condition(TpmEo::Eq, &lo, &lo));
        assert!(!check_condition(TpmEo::Eq, &lo, &hi));
        assert!(check_condition(TpmEo::Neq, &lo, &hi));
        assert!(!check_condition(TpmEo::Neq, &hi, &hi));
        assert!(check_condition(TpmEo::UnsignedLT, &lo, &hi));
        assert!(check_condition(TpmEo::UnsignedLE, &lo, &hi));
        assert!(check_condition(TpmEo::UnsignedLE, &hi, &hi));
        assert!(!check_condition(TpmEo::UnsignedLT, &hi, &hi));
        assert!(check_condition(TpmEo::UnsignedGT, &hi, &lo));
        assert!(check_condition(TpmEo::UnsignedGE, &hi, &hi));
        assert!(!check_condition(TpmEo::UnsignedGE, &lo, &hi));
        // Empty operands are equal.
        assert!(check_condition(TpmEo::Eq, &[], &[]));
        assert!(check_condition(TpmEo::SignedGE, &[], &[]));
    }

    #[test]
    fn check_condition_signed() {
        let minus_one = [0xFF, 0xFF];
        let minus_two = [0xFF, 0xFE];
        let zero = [0x00, 0x00];
        let max = [0x7F, 0xFF];
        assert!(check_condition(TpmEo::SignedLT, &minus_one, &zero));
        assert!(check_condition(TpmEo::UnsignedGT, &minus_one, &zero));
        assert!(check_condition(TpmEo::SignedGT, &max, &minus_one));
        assert!(check_condition(TpmEo::SignedLT, &minus_two, &minus_one));
        assert!(check_condition(TpmEo::SignedLE, &minus_one, &minus_one));
        assert!(check_condition(TpmEo::SignedGE, &zero, &minus_two));
        assert!(!check_condition(TpmEo::SignedGT, &minus_one, &max));
    }

    #[test]
    fn check_condition_bits() {
        assert!(check_condition(TpmEo::BitSet, &[0b1011], &[0b0011]));
        assert!(!check_condition(TpmEo::BitSet, &[0b1001], &[0b0011]));
        assert!(check_condition(TpmEo::BitClear, &[0b1000], &[0b0011]));
        assert!(!check_condition(TpmEo::BitClear, &[0b1010], &[0b0011]));
        // An empty operand sets and clears nothing.
        assert!(check_condition(TpmEo::BitSet, &[], &[]));
        assert!(check_condition(TpmEo::BitClear, &[], &[]));
    }

    /// An NV index's contents, for `TPM2_PolicyAuthorizeNV`.
    fn read(contents: &[u8]) -> impl FnOnce(&mut [u8; TpmtHa::MAX_SIZE]) -> Result<usize, TpmRc> {
        move |out| {
            let len = contents.len().min(out.len());
            out[..len].copy_from_slice(&contents[..len]);
            Ok(len)
        }
    }

    // The end-to-end tests of TPM2_PolicyAuthorizeNV need NV indices.
    #[test]
    fn policy_authorize_nv_compares_the_index_with_the_digest() {
        let name = Name::Handle(Handle(0x0100_0001));
        let mut s = state(false);
        s.policy_auth_value().unwrap();
        let approved = s.policy_get_digest().as_slice().to_vec();
        let mut expected = PolicyDigest::<RustCrypto>::new(TpmiAlgHash::Sha256);
        expected.policy_authorize_nv(name).unwrap();

        // The index holds the current digest, as a TPMT_HA (and anything
        // after it).
        let sha256 = 0x000Bu16.to_be_bytes();
        let contents = [&sha256[..], &approved, &[0xFF; 3]].concat();
        s.policy_authorize_nv(name, read(&contents)).unwrap();
        assert_eq!(s.policy_get_digest(), expected.digest());

        // A different digest.
        let mut s = state(false);
        assert_eq!(
            s.policy_authorize_nv(name, read(&contents)),
            Err(TpmRc::VALUE.to_rc())
        );
        // The same digest, of another hash algorithm.
        let mut s = state(false);
        s.policy_auth_value().unwrap();
        let sha1 = [&0x0004u16.to_be_bytes()[..], &approved[..20]].concat();
        assert_eq!(
            s.policy_authorize_nv(name, read(&sha1)),
            Err(TpmRc::HASH.to_rc())
        );
        // Not a TPMT_HA: too short, or TPM_ALG_NULL.
        assert_eq!(
            s.policy_authorize_nv(name, read(&contents[..33])),
            Err(TpmRc::INSUFFICIENT.to_rc())
        );
        assert_eq!(
            s.policy_authorize_nv(name, read(&[0x00, 0x10])),
            Err(TpmRc::HASH.to_rc())
        );
        // The read's errors (e.g. no read access).
        assert_eq!(
            s.policy_authorize_nv(name, |_| Err(TpmRc::NV_AUTHORIZATION)),
            Err(TpmRc::NV_AUTHORIZATION)
        );
        assert_eq!(s.policy_get_digest().as_slice(), approved);

        // A trial session doesn't read the index.
        let mut t = state(true);
        t.policy_authorize_nv(name, |_| panic!("read")).unwrap();
        assert_eq!(t.policy_get_digest(), expected.digest());
    }

    // The end-to-end tests of TPM2_PolicyTransportSPDM need an SPDM
    // transport.
    #[test]
    fn policy_transport_spdm_checks_the_channel_keys() {
        let (req_digest, tpm_digest, other_digest) = ([1; 32], [2; 32], [3; 32]);
        let req = Name::Digest(TpmtHa::Sha256(&req_digest));
        let tpm = Name::Digest(TpmtHa::Sha256(&tpm_digest));
        let other = Name::Digest(TpmtHa::Sha256(&other_digest));
        let check = |s: &PolicyState<RustCrypto>, channel| {
            let policy =
                TpmtHaBuf::new(TpmiAlgHash::Sha256, s.policy_get_digest().as_slice()).unwrap();
            let entity = AuthEntity {
                auth_policy: &policy,
                nv_written: None,
            };
            let cmd = CommandView {
                code: TpmCc::GetRandom,
                locality: Locality::ZERO,
                handles: &[],
                params: &[],
                secure_channel: channel,
            };
            s.check_authorization(&cmd, &entity, 0, 0, 0)
        };
        let channel_key = Err(SessionRc::Fmt1(TpmRc::CHANNEL_KEY));
        for (req_required, tpm_required) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let mut s = state(false);
            s.policy_transport_spdm(
                if req_required { req } else { Name::Empty },
                if tpm_required { tpm } else { Name::Empty },
            )
            .unwrap();
            // Not over a secure channel.
            assert_eq!(check(&s, None), Err(SessionRc::Fmt1(TpmRc::CHANNEL)));
            // Over one, with the required keys. The others don't matter.
            assert_eq!(check(&s, Some((req, tpm))), Ok(()));
            let req_used = if req_required { req } else { other };
            let tpm_used = if tpm_required { tpm } else { other };
            assert_eq!(check(&s, Some((req_used, tpm_used))), Ok(()));
            // With a different key than required.
            if req_required {
                assert_eq!(check(&s, Some((other, tpm))), channel_key);
                assert_eq!(check(&s, Some((Name::Empty, tpm))), channel_key);
            }
            if tpm_required {
                assert_eq!(check(&s, Some((req, other))), channel_key);
            }
        }
    }

    #[test]
    fn policy_transport_spdm_is_asserted_once() {
        let digest = [1; 32];
        let key = Name::Digest(TpmtHa::Sha256(&digest));
        let mut s = state(false);
        assert_eq!(
            s.policy_transport_spdm(Name::Handle(Handle::RH_OWNER), Name::Empty),
            Err(TpmRc::HASH.with(tpm2::errors::Position::parameter(1)))
        );
        assert_eq!(
            s.policy_transport_spdm(key, Name::Handle(Handle::RH_OWNER)),
            Err(TpmRc::HASH.with(tpm2::errors::Position::parameter(2)))
        );
        s.policy_transport_spdm(key, Name::Empty).unwrap();
        let after = s.policy_get_digest().as_slice().to_vec();
        assert_eq!(
            s.policy_transport_spdm(Name::Empty, Name::Empty),
            Err(TpmRc::VALUE.to_rc())
        );
        assert_eq!(s.policy_get_digest().as_slice(), after);
        // ...until the policy starts over.
        s.policy_restart();
        s.policy_transport_spdm(Name::Empty, Name::Empty).unwrap();
    }
}
