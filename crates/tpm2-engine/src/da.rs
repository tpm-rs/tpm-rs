//! Dictionary-attack (DA) lockout protection, self-healing, and DA-aware
//! authorization helpers (TPM 2.0 Part 1 §16.8, Part 3 §5.6 item 3).

use tpm2::errors::{Position, TpmRc};
use tpm2::{Handle, TpmaObject, TpmsAuthCommand};

use crate::Engine;
use crate::platform::Platform;
use crate::session::verify_password_auth;
use crate::state::OrderlyState;

impl<P: Platform> Engine<'_, P> {
    /// Checks whether the TPM is currently locked out for DA-protected
    /// authorizations (`CheckLockedOut` in `SessionProcess.c`).
    ///
    /// Pass `is_lockout_handle = true` when authorizing `TPM_RH_LOCKOUT`, and
    /// `false` for all other DA-protected entities (objects without `NO_DA`
    /// and NV indices without `TPMA_NV_NO_DA`).
    pub(crate) fn da_check_locked_out(&self, is_lockout_handle: bool) -> Result<(), TpmRc> {
        let persistent = &self.state.nv.persistent;
        if is_lockout_handle {
            if !persistent.lockout_auth_enabled {
                return Err(TpmRc::LOCKOUT);
            }
        } else if persistent.failed_tries >= persistent.max_tries {
            return Err(TpmRc::LOCKOUT);
        }
        Ok(())
    }

    /// Records a dictionary-attack authorization failure (`IncrementLockout` /
    /// `DARegisterFailure`).
    ///
    /// Caller-returned errors (such as `TPM_RC_AUTH_FAIL`) still persist
    /// `self.state.nv` via [`Engine::execute_command`].
    pub(crate) fn da_register_failure(&mut self, is_lockout_handle: bool) {
        let now = self.state.time_ms;
        let persistent = &mut self.state.nv.persistent;
        if is_lockout_handle {
            persistent.lockout_auth_enabled = false;
            self.state.lockout_timer_ms = now;
        } else {
            if persistent.recovery_time != 0 {
                persistent.failed_tries = persistent.failed_tries.saturating_add(1);
            }
            self.state.self_heal_timer_ms = now;
        }
    }

    /// Applies time-based DA self-healing to `failed_tries` and
    /// `lockout_auth_enabled` (`DASelfHeal`), called on [`Engine::update_time`].
    pub(crate) fn da_self_heal(&mut self) {
        let now = self.state.time_ms;
        let persistent = &mut self.state.nv.persistent;

        if persistent.failed_tries != 0 {
            if persistent.recovery_time == 0 {
                persistent.failed_tries = 0;
            } else {
                let recovery_ms = u64::from(persistent.recovery_time) * 1000;
                let elapsed = now.saturating_sub(self.state.self_heal_timer_ms);
                let decrease = elapsed / recovery_ms;
                if decrease != 0 {
                    let dec_u32 = u32::try_from(decrease).unwrap_or(u32::MAX);
                    persistent.failed_tries = persistent.failed_tries.saturating_sub(dec_u32);
                    self.state.self_heal_timer_ms = self
                        .state
                        .self_heal_timer_ms
                        .saturating_add(decrease.saturating_mul(recovery_ms));
                }
            }
        }

        if !persistent.lockout_auth_enabled && persistent.lockout_recovery != 0 {
            let lockout_ms = u64::from(persistent.lockout_recovery) * 1000;
            let elapsed = now.saturating_sub(self.state.lockout_timer_ms);
            if elapsed >= lockout_ms {
                persistent.lockout_auth_enabled = true;
            }
        }
    }

    /// Initializes volatile DA timers and applies startup DA rules (`DAStartup`,
    /// Part 1 §16.8).
    ///
    /// Per `tpm-rs#364`, self-heal timers always reset on boot
    /// (`!ACCUMULATE_SELF_HEAL_TIMER`) and `USE_DA_USED` is omitted.
    pub(crate) fn da_startup(&mut self, prev_orderly: Option<OrderlyState>, had_prior_boot: bool) {
        self.state.self_heal_timer_ms = 0;
        self.state.lockout_timer_ms = 0;

        let persistent = &mut self.state.nv.persistent;
        if persistent.lockout_recovery == 0 {
            persistent.lockout_auth_enabled = true;
        }
        if had_prior_boot
            && prev_orderly.is_none()
            && persistent.recovery_time != 0
            && persistent.failed_tries < persistent.max_tries
        {
            persistent.failed_tries = persistent.failed_tries.saturating_add(1);
        }
    }

    /// Authorizes password access to a permanent hierarchy handle (`RH_OWNER`,
    /// `RH_ENDORSEMENT`, `RH_PLATFORM`, or `RH_LOCKOUT`) on `session_num`
    /// (1-indexed), enforcing DA lockout and failure tracking for `RH_LOCKOUT`.
    pub(crate) fn authorize_hierarchy_password(
        &mut self,
        handle: Handle,
        auth: &TpmsAuthCommand<'_>,
        session_num: u8,
    ) -> Result<(), TpmRc> {
        let pos = Position::session(session_num);
        if handle == Handle::RH_LOCKOUT {
            self.da_check_locked_out(true)?;
            let ok =
                verify_password_auth::<P::Crypto>(auth, self.state.nv.persistent.lockout_auth());
            if !ok {
                self.da_register_failure(true);
                return Err(TpmRc::AUTH_FAIL.with(pos));
            }
            return Ok(());
        }
        let expected = match handle {
            Handle::RH_OWNER => self.state.nv.persistent.owner_auth(),
            Handle::RH_ENDORSEMENT => self.state.nv.persistent.endorsement_auth(),
            Handle::RH_PLATFORM => self.state.nv.clear.platform_auth(),
            _ => return Err(TpmRc::HANDLE.with(Position::handle(1))),
        };
        if !verify_password_auth::<P::Crypto>(auth, expected) {
            return Err(TpmRc::BAD_AUTH.with(pos));
        }
        Ok(())
    }

    /// Authorizes USER-role password access to a loaded object `handle` on
    /// `session_num` (1-indexed), enforcing DA lockout and failure tracking
    /// whenever `TPMA_OBJECT_NO_DA` is clear.
    pub(crate) fn authorize_object_user_at(
        &mut self,
        handle: Handle,
        auth: &TpmsAuthCommand<'_>,
        session_num: u8,
    ) -> Result<(), TpmRc> {
        let pos = Position::session(session_num);
        let obj = self.state.objects.get(handle).ok_or(TpmRc::FAILURE)?;
        let is_seq = obj.sequence.is_some();
        let attrs = obj.object_attributes;
        let has_auth = obj.has_auth_available();
        let da_exempt = is_seq || attrs.contains(TpmaObject::NO_DA);

        // Part 3 §5.6 item 1: public & sensitive portions must be present.
        if !is_seq && !has_auth {
            return Err(TpmRc::AUTH_UNAVAILABLE);
        }
        // Part 3 §5.6 item 3: check DA lockout before verifying password.
        if !da_exempt {
            self.da_check_locked_out(false)?;
        }
        // Part 3 §5.6 item 7.1: USER role with `userWithAuth` clear requires a
        // policy session (`TPM_RC_POLICY_FAIL`).
        if !is_seq && !attrs.contains(TpmaObject::USER_WITH_AUTH) {
            return Err(TpmRc::POLICY_FAIL.with(pos));
        }

        let password_ok = {
            let obj = self.state.objects.get(handle).ok_or(TpmRc::FAILURE)?;
            verify_password_auth::<P::Crypto>(auth, obj.auth_value.as_slice())
        };
        if !password_ok {
            if da_exempt {
                return Err(TpmRc::BAD_AUTH.with(pos));
            }
            self.da_register_failure(false);
            return Err(TpmRc::AUTH_FAIL.with(pos));
        }
        Ok(())
    }

    /// Authorizes USER-role password access to an optional signing handle
    /// (`None` represents `TPM_RH_NULL`, which has an empty `authValue` and is
    /// DA-exempt) on `session_num` (1-indexed).
    pub(crate) fn authorize_optional_signer_at(
        &mut self,
        sign_handle: Option<Handle>,
        auth: &TpmsAuthCommand<'_>,
        session_num: u8,
    ) -> Result<(), TpmRc> {
        match sign_handle {
            Some(handle) => self.authorize_object_user_at(handle, auth, session_num),
            None => {
                if !verify_password_auth::<P::Crypto>(auth, &[]) {
                    return Err(TpmRc::BAD_AUTH.with(Position::session(session_num)));
                }
                Ok(())
            }
        }
    }
}
