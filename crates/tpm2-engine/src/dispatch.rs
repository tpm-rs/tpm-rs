//! Command dispatch and maximum wire-buffer sizes.
//!
//! Buffer sizes are computed from the headers, handle areas, and parameter
//! areas of the implemented commands (session areas are not yet supported).

use crate::Platform;
use crate::TpmEngine;
use crate::handler;
use crate::req_resp::RequestThenResponse;
use tpm2::TpmCc;
use tpm2::errors::TpmRc;

pub(crate) type Handler<P> =
    fn(&mut TpmEngine<P>, RequestThenResponse<'_, '_>) -> Result<(), TpmRc>;

/// Resolves a command code to its handler, or `None` if unimplemented.
pub(crate) fn handler<P: Platform>(code: TpmCc) -> Option<Handler<P>> {
    Some(match code {
        TpmCc::GetRandom => handler::random::get_random,
        TpmCc::StirRandom => handler::random::stir_random,
        TpmCc::PCRRead => handler::pcr::pcr_read,
        TpmCc::PCRExtend => handler::pcr::pcr_extend,
        TpmCc::PCREvent => handler::pcr::pcr_event,
        TpmCc::PCRReset => handler::pcr::pcr_reset,
        TpmCc::PCRAllocate => handler::pcr::pcr_allocate,
        TpmCc::PCRSetAuthPolicy => handler::pcr::pcr_set_auth_policy,
        TpmCc::PCRSetAuthValue => handler::pcr::pcr_set_auth_value,
        TpmCc::Startup => handler::startup::startup,
        TpmCc::Shutdown => handler::shutdown::shutdown,
        TpmCc::Clear => handler::clear::clear,
        TpmCc::ClearControl => handler::clear_control::clear_control,
        TpmCc::ChangePPS => handler::change_pps::change_pps,
        TpmCc::ChangeEPS => handler::change_eps::change_eps,
        TpmCc::CreatePrimary => handler::create_primary::create_primary,
        TpmCc::CreateLoaded => handler::create_loaded::create_loaded,
        TpmCc::StartAuthSession => handler::session::start_auth_session,
        TpmCc::Commit => handler::commit::commit,
        TpmCc::FlushContext => handler::flush_context::flush_context,
        TpmCc::GetTime => handler::get_time::get_time,
        TpmCc::ReadClock => handler::read_clock::read_clock,
        TpmCc::ClockSet => handler::clock_ops::clock_set,
        TpmCc::ClockRateAdjust => handler::clock_ops::clock_rate_adjust,
        TpmCc::ACTSetTimeout => handler::act_set_timeout::act_set_timeout,
        TpmCc::ContextSave => handler::context_save::context_save,
        TpmCc::ContextLoad => handler::context_load::context_load,
        TpmCc::ReadPublic => handler::read_public::read_public,
        TpmCc::EvictControl => handler::evict_control::evict_control,
        TpmCc::HierarchyChangeAuth => handler::hierarchy_change_auth::hierarchy_change_auth,
        TpmCc::HierarchyControl => handler::hierarchy_control::hierarchy_control,
        TpmCc::SetPrimaryPolicy => handler::set_primary_policy::set_primary_policy,
        TpmCc::LoadExternal => handler::load_external::load_external,
        TpmCc::VerifySignature => handler::crypt_ops::verify_signature,
        TpmCc::Sign => handler::crypt_ops::sign,
        TpmCc::EncryptDecrypt => handler::encrypt_decrypt::encrypt_decrypt,
        TpmCc::EncryptDecrypt2 => handler::encrypt_decrypt::encrypt_decrypt_2,
        TpmCc::RSADecrypt => handler::crypt_ops::rsa_decrypt,
        TpmCc::RSAEncrypt => handler::crypt_ops::rsa_encrypt,
        TpmCc::ECDHZGen => handler::crypt_ops::ecdh_zgen,
        // With CMAC the TPM implements `TPM2_MAC` (same command code as `TPM2_HMAC`).
        #[cfg(feature = "cmac")]
        TpmCc::MAC => handler::mac::mac_with_scheme,
        #[cfg(not(feature = "cmac"))]
        TpmCc::MAC => handler::crypt_ops::mac,
        TpmCc::NVDefineSpace => handler::nv_storage::nv_define_space,
        TpmCc::NVUndefineSpace => handler::nv_storage::nv_undefine_space,
        TpmCc::NVUndefineSpaceSpecial => handler::nv_storage::nv_undefine_space_special,
        TpmCc::NVReadPublic => handler::nv_storage::nv_read_public,
        #[cfg(feature = "cc-nv-define-space2")]
        TpmCc::NVDefineSpace2 => handler::nv_storage::nv_define_space2,
        #[cfg(feature = "cc-nv-read-public2")]
        TpmCc::NVReadPublic2 => handler::nv_storage::nv_read_public2,
        #[cfg(feature = "cc-read-only-control")]
        TpmCc::ReadOnlyControl => handler::read_only_control::read_only_control,
        TpmCc::GetCapability => handler::capability::get_capability,
        TpmCc::TestParms => handler::capability::test_parms,
        TpmCc::SelfTest => handler::testing::self_test,
        TpmCc::IncrementalSelfTest => handler::testing::incremental_self_test,
        TpmCc::GetTestResult => handler::testing::get_test_result,
        TpmCc::Certify => handler::certify::certify,
        TpmCc::Quote => handler::quote::quote,
        TpmCc::GetSessionAuditDigest => handler::get_session_audit_digest::get_session_audit_digest,
        TpmCc::GetCommandAuditDigest => handler::get_command_audit_digest::get_command_audit_digest,
        TpmCc::SetCommandCodeAuditStatus => {
            handler::set_command_code_audit_status::set_command_code_audit_status
        }
        TpmCc::CertifyCreation => handler::certify::certify_creation,
        TpmCc::NVWrite => handler::nv_storage::nv_write,
        TpmCc::NVCertify => handler::nv_storage::nv_certify,
        TpmCc::NVRead => handler::nv_storage::nv_read,
        TpmCc::NVIncrement => handler::nv_storage::nv_increment,
        TpmCc::NVExtend => handler::nv_storage::nv_extend,
        TpmCc::NVSetBits => handler::nv_storage::nv_set_bits,
        TpmCc::NVChangeAuth => handler::nv_storage::nv_change_auth,
        TpmCc::DictionaryAttackLockReset => handler::da::dictionary_attack_lock_reset,
        TpmCc::DictionaryAttackParameters => handler::da::dictionary_attack_parameters,
        TpmCc::NVWriteLock => handler::nv_storage::nv_write_lock,
        TpmCc::NVGlobalWriteLock => handler::nv_storage::nv_global_write_lock,
        TpmCc::NVReadLock => handler::nv_storage::nv_read_lock,
        TpmCc::PolicyCommandCode => handler::session::policy_command_code,
        TpmCc::PolicyCounterTimer => handler::policy_counter_timer::policy_counter_timer,
        TpmCc::PolicyCpHash => handler::policy_cp_hash::policy_cp_hash,
        TpmCc::PolicyDuplicationSelect => {
            handler::policy_duplication_select::policy_duplication_select
        }
        TpmCc::PolicyLocality => handler::policy_locality::policy_locality,
        TpmCc::PolicyNameHash => handler::policy_name_hash::policy_name_hash,
        TpmCc::PolicyNV => handler::policy_nv::policy_nv,
        TpmCc::PolicyNvWritten => handler::policy_nv_written::policy_nv_written,
        TpmCc::PolicyGetDigest => handler::session::policy_get_digest,
        TpmCc::MakeCredential => handler::make_credential::make_credential,
        TpmCc::ActivateCredential => handler::activate_credential::activate_credential,
        TpmCc::PolicySecret => handler::policy_secret::policy_secret,
        TpmCc::PolicySigned => handler::policy_signed::policy_signed,
        TpmCc::PolicyTicket => handler::policy_ticket::policy_ticket,
        TpmCc::PolicyAuthorize => handler::policy_authorize::policy_authorize,
        TpmCc::Duplicate => handler::duplicate::duplicate,
        TpmCc::Import => handler::import::import,
        TpmCc::Rewrap => handler::rewrap::rewrap,
        TpmCc::Load => handler::load::load,
        TpmCc::Unseal => handler::unseal::unseal,
        TpmCc::ObjectChangeAuth => handler::object_change_auth::object_change_auth,
        TpmCc::Create => handler::create::create,
        TpmCc::PolicyOR => handler::policy_or::policy_or,
        TpmCc::PolicyAuthorizeNV => handler::policy_authorize_nv::policy_authorize_nv,
        TpmCc::PolicyTemplate => handler::policy_template::policy_template,
        #[cfg(feature = "cc-policy-transport-spdm")]
        TpmCc::PolicyTransportSPDM => handler::policy_transport_spdm::policy_transport_spdm,
        TpmCc::PolicyAuthValue => handler::policy_auth_value::policy_auth_value,
        TpmCc::PolicyPassword => handler::policy_password::policy_password,
        TpmCc::PolicyPCR => handler::policy_pcr::policy_pcr,
        TpmCc::Hash => handler::sequence::hash,
        TpmCc::HashSequenceStart => handler::sequence::hash_sequence_start,
        TpmCc::SequenceUpdate => handler::sequence::sequence_update,
        TpmCc::SequenceComplete => handler::sequence::sequence_complete,
        TpmCc::EventSequenceComplete => handler::sequence::event_sequence_complete,
        // With CMAC the TPM implements `TPM2_MAC_Start` (same command code as
        // `TPM2_HMAC_Start`).
        #[cfg(feature = "cmac")]
        TpmCc::MACStart => handler::mac::mac_start_with_scheme,
        #[cfg(not(feature = "cmac"))]
        TpmCc::MACStart => handler::sequence::mac_start,
        #[cfg(feature = "cc-sign-digest")]
        TpmCc::SignDigest => handler::sign_digest::sign_digest,
        #[cfg(feature = "cc-verify-digest-signature")]
        TpmCc::VerifyDigestSignature => handler::sign_digest::verify_digest_signature,
        #[cfg(feature = "cc-sign-sequence-start")]
        TpmCc::SignSequenceStart => handler::signature_sequence::sign_sequence_start,
        #[cfg(feature = "cc-sign-sequence-complete")]
        TpmCc::SignSequenceComplete => handler::signature_sequence::sign_sequence_complete,
        #[cfg(feature = "cc-verify-sequence-start")]
        TpmCc::VerifySequenceStart => handler::signature_sequence::verify_sequence_start,
        #[cfg(feature = "cc-verify-sequence-complete")]
        TpmCc::VerifySequenceComplete => handler::signature_sequence::verify_sequence_complete,
        TpmCc::PolicyRestart => handler::session::policy_restart,
        TpmCc::ECDHKeyGen => handler::ecdh::ecdh_keygen,
        #[cfg(feature = "cc-ec-ephemeral")]
        TpmCc::ECEphemeral => handler::ecc_key_exchange::ec_ephemeral,
        #[cfg(feature = "cc-zgen-2phase")]
        TpmCc::ZGen2Phase => handler::ecc_key_exchange::zgen_2phase,
        #[cfg(feature = "cc-ecc-encrypt")]
        TpmCc::ECCEncrypt => handler::ecc_encrypt_decrypt::ecc_encrypt,
        #[cfg(feature = "cc-ecc-decrypt")]
        TpmCc::ECCDecrypt => handler::ecc_encrypt_decrypt::ecc_decrypt,
        #[cfg(feature = "cc-encapsulate")]
        TpmCc::Encapsulate => handler::kem::encapsulate,
        #[cfg(feature = "cc-decapsulate")]
        TpmCc::Decapsulate => handler::kem::decapsulate,
        TpmCc::ECCParameters => handler::capability::ecc_parameters,
        #[cfg(feature = "cc-pp-commands")]
        TpmCc::PPCommands => handler::platform_settings::pp_commands,
        #[cfg(feature = "cc-set-algorithm-set")]
        TpmCc::SetAlgorithmSet => handler::platform_settings::set_algorithm_set,
        #[cfg(feature = "cc-policy-physical-presence")]
        TpmCc::PolicyPhysicalPresence => {
            handler::policy_physical_presence::policy_physical_presence
        }
        #[cfg(feature = "cc-policy-ac-send-select")]
        TpmCc::PolicyACSendSelect => handler::policy_ac_send_select::policy_ac_send_select,
        #[cfg(feature = "cc-policy-capability")]
        TpmCc::PolicyCapability => handler::policy_capability::policy_capability,
        #[cfg(feature = "cc-policy-parameters")]
        TpmCc::PolicyParameters => handler::policy_parameters::policy_parameters,
        TpmCc::VendorTcgTest => handler::vendor::vendor_tcg_test,
        _ => return None,
    })
}
