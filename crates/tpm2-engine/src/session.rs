//! Authorization session area parsing, password/HMAC verification, parameter
//! encryption/decryption, and session response marshaling (TPM 2.0 Part 1
//! §16, §19.6; Part 3 §5.5–§5.9).

use tpm2::crypto::{
    CipherInput, Crypto, Direction, HashContext, HmacContext, Rng, SymmetricKey, kdfa, kdfa_xor,
};
use tpm2::errors::{Position, TpmRc, UnmarshalError};
use tpm2::{
    AlgSym, Handle, Marshal, Name, NameBuf, Response, Tpm2bAuth, Tpm2bData, Tpm2bNonce, TpmCc,
    TpmHt, TpmaSession, TpmiAlgCipherMode, TpmiAlgHash, TpmiAlgSymMode, TpmiStCommandTag,
    TpmsAuthCommand, TpmsAuthResponse, TpmtHaBuf, TpmtSymDef, Unmarshal,
};
use zeroize::Zeroizing;

use crate::Engine;
use crate::dispatch::{MAX_COMMAND_SIZE, MAX_RESPONSE_BODY};
use crate::object::AuthBuf;
use crate::platform::{Platform, SlotStorage};
use crate::policy::compute_bound_entity;
use crate::state::{MAX_ACTIVE_SESSIONS, SESSION_INDEX_MASK, Session, SessionKind, SessionStore};

/// Maximum number of authorization sessions per command (`MAX_SESSION_NUM`).
pub(crate) const MAX_SESSIONS: usize = 3;

/// Maximum number of command handles in any TPM 2.0 command (`MAX_HANDLE_NUM`).
pub(crate) const MAX_HANDLES: usize = 3;

/// Minimum byte length of a single marshaled `TPMS_AUTH_COMMAND`
/// (`sessionHandle` 4B + empty `nonce` 2B + `sessionAttributes` 1B + empty `hmac` 2B).
const MIN_AUTH_SESSION_SIZE: usize = 9;

fn reference_session_rc(session_num: u8) -> TpmRc {
    match session_num {
        1 => TpmRc::REFERENCE_S0,
        2 => TpmRc::REFERENCE_S1,
        3 => TpmRc::REFERENCE_S2,
        _ => unreachable!(),
    }
}

/// Returns `true` if `cc`'s first command parameter is a `TPM2B` eligible for
/// command parameter decryption (`TPMA_SESSION::DECRYPT`, Part 1 §16.2).
pub(crate) const fn command_supports_decrypt(cc: TpmCc) -> bool {
    matches!(
        cc,
        TpmCc::StirRandom
            | TpmCc::ActivateCredential
            | TpmCc::Certify
            | TpmCc::CertifyCreation
            | TpmCc::Create
            | TpmCc::CreatePrimary
            | TpmCc::Decapsulate
            | TpmCc::GetSessionAuditDigest
            | TpmCc::HMAC
            | TpmCc::HierarchyChangeAuth
            | TpmCc::Import
            | TpmCc::Load
            | TpmCc::LoadExternal
            | TpmCc::Quote
            | TpmCc::MakeCredential
            | TpmCc::NVCertify
            | TpmCc::NVDefineSpace
            | TpmCc::NVExtend
            | TpmCc::NVWrite
            | TpmCc::PCREvent
            | TpmCc::PolicyAuthorize
            | TpmCc::PolicyNV
            | TpmCc::PolicyPCR
            | TpmCc::PolicySecret
            | TpmCc::PolicySigned
            | TpmCc::SetPrimaryPolicy
            | TpmCc::SignDigest
            | TpmCc::StartAuthSession
            | TpmCc::VerifyDigestSignature
    )
}

/// Returns `true` if `cc`'s first response parameter is a `TPM2B` eligible for
/// response parameter encryption (`TPMA_SESSION::ENCRYPT`, Part 1 §16.3).
pub(crate) const fn command_supports_encrypt(cc: TpmCc) -> bool {
    matches!(
        cc,
        TpmCc::GetTestResult
            | TpmCc::GetRandom
            | TpmCc::ActivateCredential
            | TpmCc::Certify
            | TpmCc::CertifyCreation
            | TpmCc::Create
            | TpmCc::CreatePrimary
            | TpmCc::Decapsulate
            | TpmCc::Encapsulate
            | TpmCc::GetSessionAuditDigest
            | TpmCc::HMAC
            | TpmCc::Import
            | TpmCc::Load
            | TpmCc::LoadExternal
            | TpmCc::Quote
            | TpmCc::MakeCredential
            | TpmCc::NVCertify
            | TpmCc::NVRead
            | TpmCc::NVReadPublic
            | TpmCc::PolicyGetDigest
            | TpmCc::PolicySecret
            | TpmCc::PolicySigned
            | TpmCc::ReadPublic
            | TpmCc::StartAuthSession
            | TpmCc::Unseal
    )
}

/// Parsed authorization sessions from a command's session area together with
/// command metadata needed for HMAC verification, parameter encryption /
/// decryption, and response session marshaling.
#[derive(Clone)]
pub(crate) struct ParsedSessions<'a> {
    pub(crate) cc: TpmCc,
    pub(crate) tag: TpmiStCommandTag,
    pub(crate) auths: [TpmsAuthCommand<'a>; MAX_SESSIONS],
    pub(crate) count: usize,
    pub(crate) n_auth: usize,
    cmd_handles: [Handle; MAX_HANDLES],
    cmd_handle_count: usize,
    raw_params: &'a [u8],
    decrypt_idx: Option<usize>,
    encrypt_idx: Option<usize>,
    audit_idx: Option<usize>,
    include_auth: [bool; MAX_SESSIONS],
    cp_hashes: [Option<TpmtHaBuf>; MAX_SESSIONS],
}

impl<'a> ParsedSessions<'a> {
    /// Returns the slice of parsed [`TpmsAuthCommand`] entries.
    pub(crate) fn as_slice(&self) -> &[TpmsAuthCommand<'a>] {
        &self.auths[..self.count]
    }
}

/// Parses and validates the authorization area following the handle area when
/// `tag` is [`TpmiStCommandTag::Sessions`] (Part 3 §5.5).
///
/// Advances `*body` past the session area so it points to the raw command
/// parameters, and captures `cc`, `cmd_handles`, and the raw parameter slice
/// for subsequent HMAC verification (`cpHash`) and parameter decryption.
pub(crate) fn parse_sessions<'a, S: SlotStorage<Item = Session>>(
    cc: TpmCc,
    tag: TpmiStCommandTag,
    body: &mut &'a [u8],
    cmd_handles: &[Handle],
    n_auth: usize,
    sessions: &SessionStore<S>,
) -> Result<ParsedSessions<'a>, TpmRc> {
    let empty_auth = TpmsAuthCommand {
        session_handle: Handle::RS_PW,
        nonce: Tpm2bNonce::default(),
        session_attributes: TpmaSession(0),
        hmac: Tpm2bAuth::default(),
    };
    let mut stored_handles = [Handle::RH_NULL; MAX_HANDLES];
    let cmd_handle_count = cmd_handles.len().min(MAX_HANDLES);
    stored_handles[..cmd_handle_count].copy_from_slice(&cmd_handles[..cmd_handle_count]);

    let mut parsed = ParsedSessions {
        cc,
        tag,
        auths: [empty_auth; MAX_SESSIONS],
        count: 0,
        n_auth,
        cmd_handles: stored_handles,
        cmd_handle_count,
        raw_params: body,
        decrypt_idx: None,
        encrypt_idx: None,
        audit_idx: None,
        include_auth: [false; MAX_SESSIONS],
        cp_hashes: [None, None, None],
    };

    if tag != TpmiStCommandTag::Sessions {
        if n_auth > 0 {
            return Err(TpmRc::AUTH_MISSING);
        }
        return Ok(parsed);
    }

    let auth_size = u32::unmarshal(body).map_err(UnmarshalError::to_rc)? as usize;
    // Part 3 §5.5 item 3: `authorizationSize` must be at least one minimal
    // session (9 bytes) and fit within the remaining command buffer.
    if auth_size < MIN_AUTH_SESSION_SIZE {
        return Err(TpmRc::AUTHSIZE);
    }
    let (mut auth_slice, rest) = body.split_at_checked(auth_size).ok_or(TpmRc::AUTHSIZE)?;
    *body = rest;
    parsed.raw_params = rest;

    while !auth_slice.is_empty() {
        // Part 3 §5.5 item 4.3: more than `MAX_SESSION_NUM` (3) sessions in
        // `authorizationSize` returns `TPM_RC_AUTHSIZE`.
        if parsed.count >= MAX_SESSIONS {
            return Err(TpmRc::AUTHSIZE);
        }
        let idx = parsed.count;
        let session_num = (idx + 1) as u8;
        let session_pos = Position::session(session_num);

        // Unmarshal `TPMS_AUTH_COMMAND` fields in wire order so that
        // `TPMI_SH_AUTH_SESSION` handle-type checks and `TPMA_SESSION`
        // reserved-bit checks occur at their specification positions
        // (Part 2 §9.8 & §8.4).
        let session_handle = Handle::unmarshal(&mut auth_slice).map_err(|e| e.with(session_pos))?;
        let is_pw = session_handle == Handle::RS_PW;
        if !is_pw {
            let valid_type = matches!(
                session_handle.handle_type(),
                Some(TpmHt::HMACSession | TpmHt::PolicySession)
            );
            let index = (session_handle.0 & SESSION_INDEX_MASK) as usize;
            if !valid_type || index >= MAX_ACTIVE_SESSIONS {
                // Part 2 §7.2 & §9.8 (`TPMI_SH_AUTH_SESSION`) and `tcgtpm`
                // (`Marshal.c`) specify `TPM_RC_VALUE` here, whereas Part 3
                // §5.5 item 4.1 specifies `TPM_RC_HANDLE`.
                return Err(TpmRc::VALUE.with(session_pos));
            }
        }
        let nonce = Tpm2bNonce::unmarshal(&mut auth_slice).map_err(|e| e.with(session_pos))?;
        let session_attributes =
            TpmaSession::unmarshal(&mut auth_slice).map_err(|e| e.with(session_pos))?;
        if (session_attributes.0 & !TpmaSession::all().bits()) != 0 {
            return Err(TpmRc::RESERVED_BITS.with(session_pos));
        }
        let hmac = Tpm2bAuth::unmarshal(&mut auth_slice).map_err(|e| e.with(session_pos))?;
        let auth = TpmsAuthCommand {
            session_handle,
            nonce,
            session_attributes,
            hmac,
        };

        if is_pw {
            // Part 1, "Password Authorizations": only `continueSession` may be
            // set and the nonce must be empty.
            if !auth
                .session_attributes
                .difference(TpmaSession::CONTINUE_SESSION)
                .is_empty()
            {
                return Err(TpmRc::ATTRIBUTES.with(session_pos));
            }
            if !auth.nonce.as_slice().is_empty() {
                return Err(TpmRc::NONCE.with(session_pos));
            }
        } else {
            let Some(loaded) = sessions.get(session_handle) else {
                return Err(reference_session_rc(session_num));
            };
            // Part 3 §5.5 item 4.2 Note (`SessionProcess.c:1278-1280`): when
            // HMAC and policy sessions share a slot table, the handle MSO must
            // match the loaded session's type.
            if loaded.handle != session_handle {
                return Err(TpmRc::HANDLE.with(session_pos));
            }
            // Duplicate session handle in the same command (`SessionProcess.c:1286`).
            if parsed.auths[..idx]
                .iter()
                .any(|prev| prev.session_handle == session_handle)
            {
                return Err(TpmRc::HANDLE.with(session_pos));
            }
            // Part 2 §8.4: `auditExclusive` and `auditReset` require `audit`.
            if auth
                .session_attributes
                .intersects(TpmaSession::AUDIT_EXCLUSIVE | TpmaSession::AUDIT_RESET)
                && !auth.session_attributes.contains(TpmaSession::AUDIT)
            {
                return Err(TpmRc::ATTRIBUTES.with(session_pos));
            }
            // `DECRYPT` attribute checks (`SessionProcess.c:1292-1306`).
            if auth.session_attributes.contains(TpmaSession::DECRYPT) {
                if !command_supports_decrypt(cc) || parsed.decrypt_idx.is_some() {
                    return Err(TpmRc::ATTRIBUTES.with(session_pos));
                }
                match loaded.symmetric {
                    None => return Err(TpmRc::SYMMETRIC.with(session_pos)),
                    Some(TpmtSymDef::Obj(sym_obj))
                        if sym_obj.mode != Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)) =>
                    {
                        return Err(TpmRc::MODE.with(session_pos));
                    }
                    Some(_) => {}
                }
                parsed.decrypt_idx = Some(idx);
            }
            // `ENCRYPT` attribute checks (`SessionProcess.c:1308-1322`).
            if auth.session_attributes.contains(TpmaSession::ENCRYPT) {
                if !command_supports_encrypt(cc) || parsed.encrypt_idx.is_some() {
                    return Err(TpmRc::ATTRIBUTES.with(session_pos));
                }
                match loaded.symmetric {
                    None => return Err(TpmRc::SYMMETRIC.with(session_pos)),
                    Some(TpmtSymDef::Obj(sym_obj))
                        if sym_obj.mode != Some(TpmiAlgSymMode::Cipher(TpmiAlgCipherMode::Cfb)) =>
                    {
                        return Err(TpmRc::MODE.with(session_pos));
                    }
                    Some(_) => {}
                }
                parsed.encrypt_idx = Some(idx);
            }
            // `AUDIT` attribute checks (`SessionProcess.c:1324-1345`).
            if auth.session_attributes.contains(TpmaSession::AUDIT) {
                if parsed.audit_idx.is_some()
                    || session_handle.handle_type() == Some(TpmHt::PolicySession)
                {
                    return Err(TpmRc::ATTRIBUTES.with(session_pos));
                }
                if !auth.session_attributes.contains(TpmaSession::AUDIT_RESET)
                    && matches!(loaded.kind, SessionKind::Audit { .. })
                    && auth
                        .session_attributes
                        .contains(TpmaSession::AUDIT_EXCLUSIVE)
                    && sessions.exclusive_audit() != Some(session_handle)
                {
                    return Err(TpmRc::EXCLUSIVE);
                }
                parsed.audit_idx = Some(idx);
            }
        }

        parsed.auths[idx] = auth;
        parsed.count += 1;
    }

    if parsed.count < n_auth {
        return Err(TpmRc::AUTH_MISSING);
    }

    // Per-session consistency checks (`SessionProcess.c:1665-1720`):
    // - Trial sessions cannot appear in the session area (`ATTRIBUTES + Sx`).
    // - Policy session evaluation is deferred to the policy-execution PR
    //   (`AUTH_TYPE`, not `REFERENCE_Sx`).
    // - Non-authorization sessions (`idx >= n_auth`): `TPM_RS_PW` returns
    //   `ATTRIBUTES + Sx`; non-PW sessions must set `DECRYPT | ENCRYPT | AUDIT`.
    for (idx, auth) in parsed.auths[..parsed.count].iter().enumerate() {
        let session_pos = Position::session((idx + 1) as u8);
        if auth.session_handle == Handle::RS_PW {
            if idx >= n_auth {
                return Err(TpmRc::ATTRIBUTES.with(session_pos));
            }
            continue;
        }
        let loaded = sessions.get(auth.session_handle).ok_or(TpmRc::FAILURE)?;
        if matches!(loaded.kind, SessionKind::Trial(_)) {
            return Err(TpmRc::ATTRIBUTES.with(session_pos));
        }
        if idx >= n_auth
            && !auth
                .session_attributes
                .intersects(TpmaSession::DECRYPT | TpmaSession::ENCRYPT | TpmaSession::AUDIT)
        {
            return Err(TpmRc::ATTRIBUTES.with(session_pos));
        }
    }

    Ok(parsed)
}

/// Strips trailing zero bytes per TPM 2.0 Part 1 §16.4 / §16.6.4.3 authorization rules.
pub(crate) fn strip_trailing_zeros(mut bytes: &[u8]) -> &[u8] {
    while let Some((&0, rest)) = bytes.split_last() {
        bytes = rest;
    }
    bytes
}

/// Verifies password authorization (`TPM_RS_PW`) in constant time after
/// stripping trailing zeros from both values.
pub(crate) fn verify_password_auth<C: Crypto>(
    auth: &TpmsAuthCommand<'_>,
    expected_auth: &[u8],
) -> bool {
    if auth.session_handle == Handle::RS_PW {
        let provided = strip_trailing_zeros(auth.hmac.as_slice());
        let expected = strip_trailing_zeros(expected_auth);
        C::ct_eq(expected, provided)
    } else {
        false
    }
}

/// Applies symmetric CFB or XOR parameter encryption/decryption in place to
/// the payload bytes of the first `TPM2B` parameter (`CryptUtil.c:736-759, 817-842`).
fn crypt_param_2b<C: Crypto>(
    session: &Session,
    dir: Direction,
    key: &[u8],
    nonces: (&[u8], &[u8]),
    data: &mut [u8],
) -> Result<(), TpmRc> {
    let sym = session.symmetric.ok_or(TpmRc::FAILURE)?;
    if data.is_empty() {
        return Ok(());
    }
    match sym {
        TpmtSymDef::Xor(_) => kdfa_xor::<C>(session.auth_hash(), key, c"XOR", nonces, data)
            .map_err(|_| TpmRc::FAILURE),
        TpmtSymDef::Obj(sym_obj) => {
            let key_bytes = sym_obj.alg.key_bytes();
            let total = key_bytes + AlgSym::BLOCK_SIZE;
            let mut kdf = Zeroizing::new([0u8; AlgSym::MAX_KEY_BYTES + AlgSym::BLOCK_SIZE]);
            kdfa::<C>(session.auth_hash(), key, c"CFB", nonces, &mut kdf[..total])
                .map_err(|_| TpmRc::FAILURE)?;
            let sym_key =
                SymmetricKey::new(sym_obj.alg, &kdf[..key_bytes]).ok_or(TpmRc::FAILURE)?;
            let mut iv = Zeroizing::new([0u8; AlgSym::BLOCK_SIZE]);
            iv.copy_from_slice(&kdf[key_bytes..total]);
            sym_key
                .crypt::<C>(dir, CipherInput::Cfb(&mut iv, data))
                .map_err(|_| TpmRc::FAILURE)
        }
    }
}

impl<P: Platform> Engine<'_, P> {
    /// Resolves the `Name` of a command handle for `cpHash` and bind matching
    /// (`EntityGetName`, Part 1 §16).
    fn resolve_handle_name(&self, handle: Handle) -> Result<NameBuf, TpmRc> {
        match handle.handle_type() {
            Some(TpmHt::Transient | TpmHt::Persistent) => {
                let obj = self.state.objects.get(handle).ok_or(TpmRc::FAILURE)?;
                if obj.sequence.is_some() {
                    Ok(NameBuf::Empty)
                } else {
                    Ok(obj.name.clone())
                }
            }
            Some(TpmHt::NVIndex) => {
                let hdr = self.nv_read_index_header(handle, TpmRc::FAILURE)?;
                hdr.compute_name::<P::Crypto>()
            }
            _ => Ok(NameBuf::Handle(handle)),
        }
    }

    /// Reads the current trailing-zero-stripped `authValue` of `handle` into
    /// `out` (`EntityGetAuthValue`, Part 1 §16). Returns `0` for `RH_NULL`,
    /// PCRs, or entities removed during command execution.
    fn resolve_entity_auth_value(
        &self,
        handle: Handle,
        out: &mut Zeroizing<[u8; TpmiAlgHash::MAX_DIGEST_BYTES]>,
    ) -> Result<usize, TpmRc> {
        let mut copy_stripped = |src: &[u8]| -> usize {
            let stripped = strip_trailing_zeros(src);
            let len = stripped.len().min(out.len());
            out[..len].copy_from_slice(&stripped[..len]);
            len
        };
        match handle.handle_type() {
            Some(TpmHt::Transient | TpmHt::Persistent) => Ok(self
                .state
                .objects
                .get(handle)
                .map_or(0, |obj| copy_stripped(obj.auth_value.as_slice()))),
            Some(TpmHt::NVIndex) => {
                match self.nv_read_index_header(handle, TpmRc::HANDLE.to_rc()) {
                    Ok(hdr) => Ok(copy_stripped(hdr.auth_slice())),
                    Err(rc) if rc == TpmRc::HANDLE.to_rc() => Ok(0),
                    Err(err) => Err(err),
                }
            }
            Some(TpmHt::Permanent) => Ok(match handle.normalize_hierarchy() {
                Handle::RH_OWNER => copy_stripped(self.state.nv.persistent.owner_auth()),
                Handle::RH_ENDORSEMENT => {
                    copy_stripped(self.state.nv.persistent.endorsement_auth())
                }
                Handle::RH_PLATFORM => copy_stripped(self.state.nv.clear.platform_auth()),
                Handle::RH_LOCKOUT => copy_stripped(self.state.nv.persistent.lockout_auth()),
                _ => 0,
            }),
            _ => Ok(0),
        }
    }

    /// Computes (or retrieves cached) `cpHash = H(hash_alg, cc || Name_1 || ... || raw_params)`
    /// prior to parameter decryption (`SessionProcess.c:587-620`).
    fn get_or_compute_cp_hash(
        &self,
        sessions: &mut ParsedSessions<'_>,
        hash_alg: TpmiAlgHash,
    ) -> Result<TpmtHaBuf, TpmRc> {
        for cached in sessions.cp_hashes.iter().flatten() {
            if cached.hash_alg() == hash_alg {
                return Ok(cached.clone());
            }
        }

        let mut ctx = HashContext::<P::Crypto>::new(hash_alg).map_err(|_| TpmRc::FAILURE)?;
        ctx.update(&sessions.cc.code().to_be_bytes())
            .map_err(|_| TpmRc::FAILURE)?;
        for &handle in &sessions.cmd_handles[..sessions.cmd_handle_count] {
            let name = self.resolve_handle_name(handle)?;
            let mut name_buf = [0u8; Name::MAX_BYTES];
            let name_bytes = name.as_name().to_bytes(&mut name_buf);
            ctx.update(name_bytes).map_err(|_| TpmRc::FAILURE)?;
        }
        ctx.update(sessions.raw_params)
            .map_err(|_| TpmRc::FAILURE)?;
        let mut out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        let digest = ctx.finalize(&mut out).map_err(|_| TpmRc::FAILURE)?.to_buf();

        for slot in &mut sessions.cp_hashes {
            if slot.is_none() {
                *slot = Some(digest.clone());
                break;
            }
        }
        Ok(digest)
    }

    /// Verifies the command HMAC for a loaded HMAC/Audit session at
    /// `session_idx` (`SessionProcess.c:866-1006`).
    fn verify_loaded_session_hmac(
        &self,
        sessions: &mut ParsedSessions<'_>,
        session_idx: usize,
        stripped_entity_auth: &[u8],
        include_auth: bool,
        da_exempt: bool,
    ) -> Result<(), TpmRc> {
        let auth = sessions.auths[session_idx];
        let session_pos = Position::session((session_idx + 1) as u8);
        let session = self
            .state
            .sessions
            .get(auth.session_handle)
            .ok_or(TpmRc::FAILURE)?;
        let auth_hash = session.auth_hash();
        let is_da_bound = session.is_da_bound;
        let is_lockout_bound = session.is_lockout_bound;

        let mut key = Zeroizing::new([0u8; 2 * TpmiAlgHash::MAX_DIGEST_BYTES]);
        let sk = session.session_key.as_slice();
        let mut key_len = sk.len();
        if key_len > key.len() {
            return Err(TpmRc::FAILURE);
        }
        key[..key_len].copy_from_slice(sk);
        if include_auth {
            if key_len + stripped_entity_auth.len() > key.len() {
                return Err(TpmRc::FAILURE);
            }
            key[key_len..key_len + stripped_entity_auth.len()]
                .copy_from_slice(stripped_entity_auth);
            key_len += stripped_entity_auth.len();
        }

        // Eagerly compute and cache `cpHash` for audit sessions before the
        // command executes (and before decryption), even when the session has
        // an empty HMAC key and empty command HMAC (`UpdateAuditDigest`).
        if sessions.audit_idx == Some(session_idx) {
            let _ = self.get_or_compute_cp_hash(sessions, auth_hash)?;
        }

        // Part 1 §19.6.4 / `SessionProcess.c:940`: if the HMAC key is empty, an
        // empty command HMAC is accepted without hashing.
        if key_len == 0 && auth.hmac.as_slice().is_empty() {
            return Ok(());
        }

        let cp_hash = self.get_or_compute_cp_hash(sessions, auth_hash)?;
        let session = self
            .state
            .sessions
            .get(auth.session_handle)
            .ok_or(TpmRc::FAILURE)?;

        let mut ctx = HmacContext::<P::Crypto>::new(auth_hash, &key[..key_len])
            .map_err(|_| TpmRc::FAILURE)?;
        ctx.update(cp_hash.digest()).map_err(|_| TpmRc::FAILURE)?;
        ctx.update(auth.nonce.as_slice())
            .map_err(|_| TpmRc::FAILURE)?;
        ctx.update(session.nonce_tpm.as_slice())
            .map_err(|_| TpmRc::FAILURE)?;

        // `SessionProcess.c:890-914`: include distinct decrypt/encrypt session
        // `nonceTPM` values ONLY for session 0 when it is an authorization session.
        if session_idx == 0 && session_idx < sessions.n_auth {
            if let Some(di) = sessions.decrypt_idx
                && di != 0
            {
                let dec_sess = self
                    .state
                    .sessions
                    .get(sessions.auths[di].session_handle)
                    .ok_or(TpmRc::FAILURE)?;
                ctx.update(dec_sess.nonce_tpm.as_slice())
                    .map_err(|_| TpmRc::FAILURE)?;
            }
            if let Some(ei) = sessions.encrypt_idx
                && ei != 0
                && Some(ei) != sessions.decrypt_idx
            {
                let enc_sess = self
                    .state
                    .sessions
                    .get(sessions.auths[ei].session_handle)
                    .ok_or(TpmRc::FAILURE)?;
                ctx.update(enc_sess.nonce_tpm.as_slice())
                    .map_err(|_| TpmRc::FAILURE)?;
            }
        }

        ctx.update(&[auth.session_attributes.0])
            .map_err(|_| TpmRc::FAILURE)?;
        let mut mac_buf = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
        let mac = ctx.finalize(&mut *mac_buf).map_err(|_| TpmRc::FAILURE)?;

        if !P::Crypto::ct_eq(mac.digest(), auth.hmac.as_slice()) {
            // `SessionProcess.c:111-118` (`IncrementLockout`).
            let rc = if is_da_bound || is_lockout_bound {
                TpmRc::AUTH_FAIL
            } else if da_exempt || !include_auth {
                TpmRc::BAD_AUTH
            } else {
                TpmRc::AUTH_FAIL
            };
            return Err(rc.with(session_pos));
        }

        Ok(())
    }

    /// Verifies authorization for handle `session_idx` (`0..n_auth`), handling
    /// both `TPM_RS_PW` and loaded unbound/bound HMAC sessions.
    pub(crate) fn verify_auth_session(
        &self,
        sessions: &mut ParsedSessions<'_>,
        session_idx: usize,
        expected_auth: &[u8],
        da_exempt: bool,
    ) -> Result<(), TpmRc> {
        let auth = sessions
            .as_slice()
            .get(session_idx)
            .copied()
            .ok_or(TpmRc::AUTH_MISSING)?;
        let session_pos = Position::session((session_idx + 1) as u8);

        if auth.session_handle == Handle::RS_PW {
            if !verify_password_auth::<P::Crypto>(&auth, expected_auth) {
                let rc = if da_exempt {
                    TpmRc::BAD_AUTH
                } else {
                    TpmRc::AUTH_FAIL
                };
                return Err(rc.with(session_pos));
            }
            return Ok(());
        }

        let stripped_auth = strip_trailing_zeros(expected_auth);
        let session = self
            .state
            .sessions
            .get(auth.session_handle)
            .ok_or(TpmRc::FAILURE)?;
        if matches!(session.kind, SessionKind::Policy(_)) {
            return Err(TpmRc::AUTH_TYPE);
        }
        let is_bound = if let Some(bound) = &session.bound_entity {
            let entity_handle = sessions.cmd_handles[session_idx];
            let entity_name = self.resolve_handle_name(entity_handle)?;
            let mut name_buf = [0u8; Name::MAX_BYTES];
            let name_bytes = entity_name.as_name().to_bytes(&mut name_buf);
            let expected_bind = compute_bound_entity(name_bytes, stripped_auth)?;
            P::Crypto::ct_eq(bound, &expected_bind)
        } else {
            false
        };
        let include_auth = !is_bound;
        sessions.include_auth[session_idx] = include_auth;

        self.verify_loaded_session_hmac(
            sessions,
            session_idx,
            stripped_auth,
            include_auth,
            da_exempt,
        )
    }

    /// Verifies command HMACs for all non-authorization sessions (`n_auth..count`).
    ///
    /// Use this on commands that do not support `DECRYPT`; commands whose first
    /// parameter is a `TPM2B` should call [`Self::finish_command_sessions`]
    /// instead so command parameter decryption runs immediately after HMAC checks.
    pub(crate) fn verify_non_auth_sessions(
        &self,
        sessions: &mut ParsedSessions<'_>,
    ) -> Result<(), TpmRc> {
        for idx in sessions.n_auth..sessions.count {
            sessions.include_auth[idx] = false;
            self.verify_loaded_session_hmac(sessions, idx, &[], false, true)?;
        }
        Ok(())
    }

    /// Verifies all non-authorization sessions (`n_auth..count`) and, if a
    /// `DECRYPT` session is present, decrypts the first `TPM2B` command
    /// parameter into `decrypt_buf` (`SessionProcess.c:1747-1771`).
    pub(crate) fn finish_command_sessions<'a>(
        &self,
        sessions: &mut ParsedSessions<'_>,
        params: &'a [u8],
        decrypt_buf: &'a mut [u8; MAX_COMMAND_SIZE],
    ) -> Result<&'a [u8], TpmRc> {
        self.verify_non_auth_sessions(sessions)?;

        let Some(dec_i) = sessions.decrypt_idx else {
            return Ok(params);
        };
        let dec_pos = Position::session((dec_i + 1) as u8);
        if params.len() < 2 {
            return Err(TpmRc::INSUFFICIENT.with(dec_pos));
        }
        let cipher_size = usize::from(u16::from_be_bytes([params[0], params[1]]));
        if 2 + cipher_size > params.len() || params.len() > decrypt_buf.len() {
            return Err(TpmRc::SIZE.with(dec_pos));
        }

        decrypt_buf[..params.len()].copy_from_slice(params);

        let auth = sessions.auths[dec_i];
        let session = self
            .state
            .sessions
            .get(auth.session_handle)
            .ok_or(TpmRc::FAILURE)?;

        // `SessionProcess.c:1751`: if the decrypt session is an authorization
        // session (`dec_i < n_auth`), concatenate the entity's `authValue` even
        // when the session is bound.
        let mut key = Zeroizing::new([0u8; 2 * TpmiAlgHash::MAX_DIGEST_BYTES]);
        let sk = session.session_key.as_slice();
        let mut key_len = sk.len();
        if key_len > key.len() {
            return Err(TpmRc::FAILURE);
        }
        key[..key_len].copy_from_slice(sk);
        if dec_i < sessions.n_auth {
            let mut entity_auth = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
            let auth_len =
                self.resolve_entity_auth_value(sessions.cmd_handles[dec_i], &mut entity_auth)?;
            if key_len + auth_len > key.len() {
                return Err(TpmRc::FAILURE);
            }
            key[key_len..key_len + auth_len].copy_from_slice(&entity_auth[..auth_len]);
            key_len += auth_len;
        }

        crypt_param_2b::<P::Crypto>(
            session,
            Direction::Decrypt,
            &key[..key_len],
            (auth.nonce.as_slice(), session.nonce_tpm.as_slice()),
            &mut decrypt_buf[2..2 + cipher_size],
        )?;

        Ok(&decrypt_buf[..params.len()])
    }
}

/// Marshals a zero-handle response parameter area and (when `sessions.tag` is
/// [`TpmiStCommandTag::Sessions`]) performs `nonceTPM` rotation, optional
/// response parameter encryption, response HMAC generation, session flushing,
/// and framing into `dst`.
pub(crate) fn marshal_response_with_sessions<P, R, const N: usize>(
    engine: &mut Engine<'_, P>,
    rsp: &R,
    sessions: &ParsedSessions<'_>,
    dst: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc>
where
    P: Platform,
    R: Response<Handle = (), MaxBuffer = [u8; N]>,
{
    let mut param_buf = Zeroizing::new([0u8; N]);
    let param_len = rsp.marshal(&mut param_buf);
    write_response_bytes(engine, None, &mut param_buf[..param_len], sessions, dst)
}

/// Marshals a single-handle response (`handle || params`, or
/// `handle || parameterSize || params || sessions` when `sessions.tag` is
/// [`TpmiStCommandTag::Sessions`]) into `dst`.
pub(crate) fn marshal_handle_response_with_sessions<P, R, const N: usize>(
    engine: &mut Engine<'_, P>,
    rsp: &R,
    sessions: &ParsedSessions<'_>,
    dst: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc>
where
    P: Platform,
    R: Response<Handle = Handle, MaxBuffer = [u8; N]>,
{
    let mut param_buf = Zeroizing::new([0u8; N]);
    let param_len = rsp.marshal(&mut param_buf);
    write_response_bytes(
        engine,
        Some(rsp.handle()),
        &mut param_buf[..param_len],
        sessions,
        dst,
    )
}

/// Marshals an empty response body (zero handles, zero parameters) along with
/// `parameterSize = 0` and session responses when `sessions.tag == Sessions`.
pub(crate) fn marshal_empty_response_with_sessions<P: Platform>(
    engine: &mut Engine<'_, P>,
    sessions: &ParsedSessions<'_>,
    dst: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    write_response_bytes(engine, None, &mut [], sessions, dst)
}

fn get_or_compute_rp_hash<C: Crypto>(
    cache: &mut [Option<TpmtHaBuf>; MAX_SESSIONS],
    cc: TpmCc,
    wire_params: &[u8],
    hash_alg: TpmiAlgHash,
) -> Result<TpmtHaBuf, TpmRc> {
    for cached in cache.iter().flatten() {
        if cached.hash_alg() == hash_alg {
            return Ok(cached.clone());
        }
    }

    let mut ctx = HashContext::<C>::new(hash_alg).map_err(|_| TpmRc::FAILURE)?;
    ctx.update(&0u32.to_be_bytes())
        .map_err(|_| TpmRc::FAILURE)?;
    ctx.update(&cc.code().to_be_bytes())
        .map_err(|_| TpmRc::FAILURE)?;
    ctx.update(wire_params).map_err(|_| TpmRc::FAILURE)?;
    let mut out = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    let digest = ctx.finalize(&mut out).map_err(|_| TpmRc::FAILURE)?.to_buf();

    for slot in cache {
        if slot.is_none() {
            *slot = Some(digest.clone());
            break;
        }
    }
    Ok(digest)
}

pub(crate) fn write_response_bytes<P: Platform>(
    engine: &mut Engine<'_, P>,
    handle: Option<Handle>,
    params: &mut [u8],
    sessions: &ParsedSessions<'_>,
    dst: &mut [u8; MAX_RESPONSE_BODY],
) -> Result<usize, TpmRc> {
    let mut offset = 0usize;
    if let Some(h) = handle {
        let handle_bytes = h.0.to_be_bytes();
        if offset + handle_bytes.len() > dst.len() {
            return Err(TpmRc::FAILURE);
        }
        dst[offset..offset + handle_bytes.len()].copy_from_slice(&handle_bytes);
        offset += handle_bytes.len();
    }

    if sessions.tag != TpmiStCommandTag::Sessions {
        if offset + params.len() > dst.len() {
            return Err(TpmRc::FAILURE);
        }
        dst[offset..offset + params.len()].copy_from_slice(params);
        return Ok(offset + params.len());
    }

    // 1. Rotate `nonceTPM` for every loaded session (`UpdateAllNonceTPM`,
    //    `SessionProcess.c:2155-2173`). Runs only on command success.
    for auth in sessions.as_slice() {
        if auth.session_handle == Handle::RS_PW {
            continue;
        }
        let nonce_len = engine
            .state
            .sessions
            .get(auth.session_handle)
            .ok_or(TpmRc::FAILURE)?
            .nonce_tpm
            .as_slice()
            .len();
        let mut new_nonce = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
        engine
            .state
            .rng
            .fill_bytes(&mut new_nonce[..nonce_len])
            .map_err(|_| TpmRc::FAILURE)?;
        let session = engine
            .state
            .sessions
            .get_mut(auth.session_handle)
            .ok_or(TpmRc::FAILURE)?;
        session.nonce_tpm = AuthBuf::from_slice(&new_nonce[..nonce_len]).ok_or(TpmRc::FAILURE)?;
    }

    // 2. Encrypt the first `TPM2B` response parameter in place AFTER `nonceTPM`
    //    rotation and BEFORE `rpHash` (`SessionProcess.c:2215-2247`, `CryptUtil.c:732-759`).
    if let Some(enc_i) = sessions.encrypt_idx {
        if params.len() < 2 {
            return Err(TpmRc::FAILURE);
        }
        let cipher_size = usize::from(u16::from_be_bytes([params[0], params[1]]));
        if 2 + cipher_size > params.len() {
            return Err(TpmRc::FAILURE);
        }

        let auth = sessions.auths[enc_i];
        let mut entity_auth = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
        let auth_len = if enc_i < sessions.n_auth {
            engine.resolve_entity_auth_value(sessions.cmd_handles[enc_i], &mut entity_auth)?
        } else {
            0
        };
        let session = engine
            .state
            .sessions
            .get(auth.session_handle)
            .ok_or(TpmRc::FAILURE)?;

        let mut key = Zeroizing::new([0u8; 2 * TpmiAlgHash::MAX_DIGEST_BYTES]);
        let sk = session.session_key.as_slice();
        let key_len = sk.len() + auth_len;
        if key_len > key.len() {
            return Err(TpmRc::FAILURE);
        }
        key[..sk.len()].copy_from_slice(sk);
        key[sk.len()..key_len].copy_from_slice(&entity_auth[..auth_len]);

        crypt_param_2b::<P::Crypto>(
            session,
            Direction::Encrypt,
            &key[..key_len],
            (session.nonce_tpm.as_slice(), auth.nonce.as_slice()),
            &mut params[2..2 + cipher_size],
        )?;
    }

    // 3. Write `parameterSize` and (possibly encrypted) response parameter bytes.
    let param_size_bytes = (params.len() as u32).to_be_bytes();
    if offset + 4 + params.len() > dst.len() {
        return Err(TpmRc::FAILURE);
    }
    dst[offset..offset + 4].copy_from_slice(&param_size_bytes);
    offset += 4;
    dst[offset..offset + params.len()].copy_from_slice(params);
    offset += params.len();

    let mut rp_hashes: [Option<TpmtHaBuf>; MAX_SESSIONS] = [None, None, None];

    // 4. Update audit session status and extend audit digest AFTER `nonceTPM`
    //    rotation and response parameter encryption, and BEFORE computing
    //    response session HMACs (`UpdateAuditSessionStatus`, `SessionProcess.c:1946-2008`).
    let mut audit_response_exclusive: Option<(usize, bool)> = None;
    if let Some(audit_i) = sessions.audit_idx {
        let audit_auth = sessions.auths[audit_i];
        let audit_handle = audit_auth.session_handle;
        let audit_reset = audit_auth
            .session_attributes
            .contains(TpmaSession::AUDIT_RESET);

        let (auth_hash, already_audit) = {
            let session = engine
                .state
                .sessions
                .get(audit_handle)
                .ok_or(TpmRc::FAILURE)?;
            (
                session.auth_hash(),
                matches!(session.kind, SessionKind::Audit { .. }),
            )
        };

        if !already_audit || audit_reset {
            // `InitAuditSession` (`SessionProcess.c:1852-1868`): promote/reset
            // to `SessionKind::Audit` with zero digest, clear `bound_entity`,
            // and make this session the sole exclusive audit session.
            let session = engine
                .state
                .sessions
                .get_mut(audit_handle)
                .ok_or(TpmRc::FAILURE)?;
            session.kind = SessionKind::Audit {
                digest: TpmtHaBuf::zeroed(auth_hash),
                exclusive: true,
            };
            session.bound_entity = None;
            engine.state.sessions.set_exclusive_audit(audit_handle)?;
        } else if engine.state.sessions.exclusive_audit() != Some(audit_handle) {
            // A non-exclusive audit session running without `auditReset` clears
            // any other session's exclusivity (`SessionProcess.c:1984-1985`).
            engine.state.sessions.clear_exclusive_audit();
        }

        let is_exclusive = engine.state.sessions.exclusive_audit() == Some(audit_handle);

        let cp_hash = sessions
            .cp_hashes
            .iter()
            .flatten()
            .find(|h| h.hash_alg() == auth_hash)
            .ok_or(TpmRc::FAILURE)?;
        let rp_hash =
            get_or_compute_rp_hash::<P::Crypto>(&mut rp_hashes, sessions.cc, params, auth_hash)?;

        // `UpdateAuditDigest`: `digest_new = H(authHash, digest_old || cpHash || rpHash)`.
        let session = engine
            .state
            .sessions
            .get_mut(audit_handle)
            .ok_or(TpmRc::FAILURE)?;
        let SessionKind::Audit { digest, .. } = &mut session.kind else {
            return Err(TpmRc::FAILURE);
        };
        let mut hctx = HashContext::<P::Crypto>::new(auth_hash).map_err(|_| TpmRc::FAILURE)?;
        hctx.update(digest.digest()).map_err(|_| TpmRc::FAILURE)?;
        hctx.update(cp_hash.digest()).map_err(|_| TpmRc::FAILURE)?;
        hctx.update(rp_hash.digest()).map_err(|_| TpmRc::FAILURE)?;
        let mut new_digest = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
        *digest = hctx
            .finalize(&mut new_digest)
            .map_err(|_| TpmRc::FAILURE)?
            .to_buf();

        audit_response_exclusive = Some((audit_i, is_exclusive));
        engine.command_had_audit_session = true;
    }

    // 5. Build each `TPMS_AUTH_RESPONSE` and flush non-continuing sessions
    //    (`BuildResponseSession`, `SessionProcess.c:2259-2300`).
    for (idx, auth) in sessions.as_slice().iter().enumerate() {
        let s_len = if auth.session_handle == Handle::RS_PW {
            // Password sessions always report `continueSession = 1` in responses.
            let auth_rsp = TpmsAuthResponse {
                nonce: Tpm2bNonce::default(),
                session_attributes: TpmaSession::CONTINUE_SESSION,
                hmac: Tpm2bData::default(),
            };
            let mut s_buf = [0u8; TpmsAuthResponse::MAX_SIZE];
            let len = auth_rsp.marshal(&mut s_buf);
            if offset + len > dst.len() {
                return Err(TpmRc::FAILURE);
            }
            dst[offset..offset + len].copy_from_slice(&s_buf[..len]);
            len
        } else {
            // Re-read post-command `authValue` if `includeAuth` is set so
            // commands like `HierarchyChangeAuth` and `Clear` compute the
            // response HMAC with the updated `authValue`.
            let mut entity_auth = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
            let auth_len = if sessions.include_auth[idx] {
                engine.resolve_entity_auth_value(sessions.cmd_handles[idx], &mut entity_auth)?
            } else {
                0
            };

            let session = engine
                .state
                .sessions
                .get(auth.session_handle)
                .ok_or(TpmRc::FAILURE)?;
            let auth_hash = session.auth_hash();
            // Part 2 §8.4: `auditReset` is always cleared in responses, and
            // `auditExclusive` reflects post-command exclusivity on the audit
            // session (`SessionProcess.c:1988-1995`).
            let mut rsp_attrs = auth.session_attributes.difference(TpmaSession::AUDIT_RESET);
            if let Some((audit_i, is_exclusive)) = audit_response_exclusive
                && idx == audit_i
            {
                if is_exclusive {
                    rsp_attrs.insert(TpmaSession::AUDIT_EXCLUSIVE);
                } else {
                    rsp_attrs.remove(TpmaSession::AUDIT_EXCLUSIVE);
                }
            }

            let mut key = Zeroizing::new([0u8; 2 * TpmiAlgHash::MAX_DIGEST_BYTES]);
            let sk = session.session_key.as_slice();
            let key_len = sk.len() + auth_len;
            if key_len > key.len() {
                return Err(TpmRc::FAILURE);
            }
            key[..sk.len()].copy_from_slice(sk);
            key[sk.len()..key_len].copy_from_slice(&entity_auth[..auth_len]);

            let mut mac_buf = Zeroizing::new([0u8; TpmiAlgHash::MAX_DIGEST_BYTES]);
            let mac_len = if key_len == 0 && auth.hmac.as_slice().is_empty() {
                0
            } else {
                let rp_hash = get_or_compute_rp_hash::<P::Crypto>(
                    &mut rp_hashes,
                    sessions.cc,
                    params,
                    auth_hash,
                )?;
                let mut ctx = HmacContext::<P::Crypto>::new(auth_hash, &key[..key_len])
                    .map_err(|_| TpmRc::FAILURE)?;
                ctx.update(rp_hash.digest()).map_err(|_| TpmRc::FAILURE)?;
                ctx.update(session.nonce_tpm.as_slice())
                    .map_err(|_| TpmRc::FAILURE)?;
                ctx.update(auth.nonce.as_slice())
                    .map_err(|_| TpmRc::FAILURE)?;
                ctx.update(&[rsp_attrs.0]).map_err(|_| TpmRc::FAILURE)?;
                let mac = ctx.finalize(&mut *mac_buf).map_err(|_| TpmRc::FAILURE)?;
                mac.digest().len()
            };

            let nonce = Tpm2bNonce::new(session.nonce_tpm.as_slice()).ok_or(TpmRc::FAILURE)?;
            let hmac = Tpm2bData::new(&mac_buf[..mac_len]).ok_or(TpmRc::FAILURE)?;
            let auth_rsp = TpmsAuthResponse {
                nonce,
                session_attributes: rsp_attrs,
                hmac,
            };
            let mut s_buf = [0u8; TpmsAuthResponse::MAX_SIZE];
            let len = auth_rsp.marshal(&mut s_buf);
            if offset + len > dst.len() {
                return Err(TpmRc::FAILURE);
            }
            dst[offset..offset + len].copy_from_slice(&s_buf[..len]);

            if !auth
                .session_attributes
                .contains(TpmaSession::CONTINUE_SESSION)
            {
                let _ = engine.state.sessions.remove_by_slot(auth.session_handle);
            } else {
                let now_ms = engine.state.time_ms;
                let epoch = engine.state.nv.persistent.time_epoch;
                if let Some(sess) = engine.state.sessions.get_mut(auth.session_handle)
                    && let SessionKind::Policy(policy) = &mut sess.kind
                {
                    // `SessionProcess.c:2117-2124` (`UpdateInternalSession`):
                    // rolling `nonceTPM` on a continuing policy session resets
                    // policy state and starts a new timing interval.
                    policy.reset();
                    policy.start_time = now_ms;
                    policy.epoch = epoch;
                }
            }
            len
        };
        offset += s_len;
    }

    Ok(offset)
}

#[cfg(test)]
mod tests {
    use tpm2::commands::responses;
    use tpm2::crypto::{
        Crypto, CryptoError, Drbg, Rng,
        backend::{Cmac, Ecc, Hash, Hmac, Mldsa, Mlkem, Random, Rsa, Symmetric},
    };
    use tpm2::errors::{Position, TpmRc};
    use tpm2::{
        Handle, Tpm2bAuth, Tpm2bDigest, Tpm2bNonce, TpmCc, TpmaSession, TpmiAlgHash,
        TpmiStCommandTag, TpmsAuthCommand,
    };

    use super::{
        MAX_HANDLES, ParsedSessions, marshal_empty_response_with_sessions,
        marshal_response_with_sessions, parse_sessions, verify_password_auth,
    };
    use crate::Engine;
    use crate::dispatch::MAX_RESPONSE_BODY;
    use crate::nv::ram_storage_mock::RamStorageMock;
    use crate::object::LoadedObject;
    use crate::platform::{FixedSlots, Platform};
    use crate::state::{PolicyState, Session, SessionKind, SessionStore, State};

    #[derive(Default)]
    struct DummyRng;
    impl Rng for DummyRng {
        fn fill_bytes(&mut self, _out: &mut [u8]) -> Result<(), CryptoError> {
            Ok(())
        }
        fn stir_bytes(&mut self, _data: &[u8]) -> Result<(), CryptoError> {
            Ok(())
        }
    }
    impl Drbg for DummyRng {
        fn from_seed(_seed: &[u8]) -> Result<Self, CryptoError> {
            Ok(Self)
        }
    }

    struct DummyCrypto;
    impl Random for DummyCrypto {
        type Rng = DummyRng;
        type Drbg = DummyRng;
    }
    impl Hash for DummyCrypto {
        type Sha1 = !;
        type Sha256 = !;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Hmac for DummyCrypto {
        type Sha1 = !;
        type Sha256 = !;
        type Sha384 = !;
        type Sha512 = !;
        type Sm3_256 = !;
        type Sha3_256 = !;
        type Sha3_384 = !;
        type Sha3_512 = !;
    }
    impl Cmac for DummyCrypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Symmetric for DummyCrypto {
        type Aes128 = !;
        type Aes192 = !;
        type Aes256 = !;
        type Sm4_128 = !;
        type Camellia128 = !;
        type Camellia192 = !;
        type Camellia256 = !;
    }
    impl Rsa for DummyCrypto {
        type Rsa1024 = !;
        type Rsa2048 = !;
        type Rsa3072 = !;
        type Rsa4096 = !;
    }
    impl Ecc for DummyCrypto {
        type NistP192 = !;
        type NistP224 = !;
        type NistP256 = !;
        type NistP384 = !;
        type NistP521 = !;
        type BNP256 = !;
        type BNP638 = !;
        type SM2P256 = !;
        type BpP256R1 = !;
        type BpP384R1 = !;
        type BpP512R1 = !;
        type Ed25519 = !;
        type Ed448 = !;
        type X25519 = !;
        type X448 = !;
    }
    impl Mldsa for DummyCrypto {
        type Mldsa44 = !;
        type Mldsa65 = !;
        type Mldsa87 = !;
    }
    impl Mlkem for DummyCrypto {
        type Mlkem512 = !;
        type Mlkem768 = !;
        type Mlkem1024 = !;
    }
    impl Crypto for DummyCrypto {
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            a == b
        }
    }

    #[derive(Default)]
    struct DummyPlatform;
    impl Platform for DummyPlatform {
        type Crypto = DummyCrypto;
        type IndexData = RamStorageMock<256>;
        type ObjectSlots = FixedSlots<LoadedObject<Self::Crypto>, 2>;
        type SessionSlots = FixedSlots<Session, 4>;
        type PcrState = ();

        fn reseed(&mut self, _rng: &mut DummyRng) -> Result<(), CryptoError> {
            Ok(())
        }
        fn time_ms(&self) -> u64 {
            0
        }
        fn self_test(&mut self, _full_test: bool) -> Result<(), CryptoError> {
            Ok(())
        }
    }

    #[test]
    fn verify_password_auth_rejects_non_pw_session_handle() {
        let non_pw = TpmsAuthCommand {
            session_handle: Handle(0x0200_0000),
            nonce: Tpm2bNonce::default(),
            session_attributes: TpmaSession(0),
            hmac: Tpm2bAuth::default(),
        };
        assert!(!verify_password_auth::<DummyCrypto>(&non_pw, &[]));
        assert!(!verify_password_auth::<DummyCrypto>(&non_pw, b"secret"));

        let pw = TpmsAuthCommand {
            session_handle: Handle::RS_PW,
            nonce: Tpm2bNonce::default(),
            session_attributes: TpmaSession(0),
            hmac: Tpm2bAuth::new(b"secret\0").unwrap(),
        };
        assert!(verify_password_auth::<DummyCrypto>(&pw, b"secret\0\0"));
        assert!(!verify_password_auth::<DummyCrypto>(&pw, b"wrong"));
    }

    const PW_MIN: [u8; 9] = [0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00];

    fn run_parse(body_bytes: &[u8], n_auth: usize) -> Result<usize, TpmRc> {
        let sessions = SessionStore::<FixedSlots<Session, 4>>::default();
        let mut cursor = body_bytes;
        parse_sessions(
            TpmCc::HierarchyChangeAuth,
            TpmiStCommandTag::Sessions,
            &mut cursor,
            &[],
            n_auth,
            &sessions,
        )
        .map(|s| s.count)
    }

    #[test]
    fn parse_sessions_auth_size_and_count_checks() {
        // Truncated 4-byte authorizationSize header -> bare INSUFFICIENT.
        for truncated in [&[][..], &[0x00], &[0x00, 0x00], &[0x00, 0x00, 0x00]] {
            assert_eq!(run_parse(truncated, 1), Err(TpmRc::INSUFFICIENT.to_rc()));
        }

        // authorizationSize < 9 (0..=8) -> AUTHSIZE.
        for bad_size in [0u32, 1, 4, 8] {
            let mut buf = [0u8; 16];
            buf[..4].copy_from_slice(&bad_size.to_be_bytes());
            assert_eq!(
                run_parse(&buf[..4 + bad_size as usize], 1),
                Err(TpmRc::AUTHSIZE),
                "bad_size={bad_size}"
            );
        }

        // authorizationSize larger than remaining buffer -> AUTHSIZE.
        let mut oversized = [0u8; 13];
        oversized[..4].copy_from_slice(&10u32.to_be_bytes());
        oversized[4..13].copy_from_slice(&PW_MIN);
        assert_eq!(run_parse(&oversized, 1), Err(TpmRc::AUTHSIZE));

        // More than 3 sessions -> AUTHSIZE across 0-, 1-, and 2-auth commands.
        let mut four_sessions = [0u8; 4 + 36];
        four_sessions[..4].copy_from_slice(&36u32.to_be_bytes());
        for i in 0..4 {
            four_sessions[4 + i * 9..4 + (i + 1) * 9].copy_from_slice(&PW_MIN);
        }
        for n_auth in 0..=2 {
            assert_eq!(
                run_parse(&four_sessions, n_auth),
                Err(TpmRc::AUTHSIZE),
                "n_auth={n_auth}"
            );
        }

        // Truncated second session entry inside authorizationSize -> INSUFFICIENT + S2.
        let mut trailing_byte = [0u8; 4 + 10];
        trailing_byte[..4].copy_from_slice(&10u32.to_be_bytes());
        trailing_byte[4..13].copy_from_slice(&PW_MIN);
        trailing_byte[13] = 0x40;
        assert_eq!(
            run_parse(&trailing_byte, 1),
            Err(TpmRc::INSUFFICIENT.with(Position::session(2)))
        );
    }

    #[test]
    fn parse_sessions_handles_attributes_and_nonces() {
        // Invalid handle types and out-of-range session indices -> VALUE + S1
        // (even if reserved bits or truncated hmac follow).
        for bad_handle in [
            0x8000_0000u32,
            0x4000_0001,
            0x0100_0000,
            0xFF00_0000,
            0x0200_0040,
            0x0200_FFFF,
            0x0300_0040,
            0x0300_FFFF,
        ] {
            let mut buf = [0u8; 4 + 9];
            buf[..4].copy_from_slice(&9u32.to_be_bytes());
            buf[4..8].copy_from_slice(&bad_handle.to_be_bytes());
            buf[10] = 0x08; // reserved bit
            buf[12] = 0x05; // truncated hmac
            assert_eq!(
                run_parse(&buf, 1),
                Err(TpmRc::VALUE.with(Position::session(1))),
                "bad_handle={bad_handle:#010x}"
            );
        }

        // Reserved TPMA_SESSION bits 3-4 -> RESERVED_BITS + S1 (preceding ATTRIBUTES/NONCE/REFERENCE_S0).
        for handle in [Handle::RS_PW.0, 0x0200_0000, 0x0300_0000] {
            for attr in [0x08u8, 0x10, 0x18, 0x28] {
                let mut buf = [0u8; 4 + 10];
                buf[..4].copy_from_slice(&10u32.to_be_bytes());
                buf[4..8].copy_from_slice(&handle.to_be_bytes());
                buf[8..11].copy_from_slice(&[0x00, 0x01, 0xAA]); // non-empty nonce
                buf[11] = attr;
                buf[12..14].copy_from_slice(&[0x00, 0x05]); // truncated hmac
                assert_eq!(
                    run_parse(&buf, 1),
                    Err(TpmRc::RESERVED_BITS.with(Position::session(1))),
                    "handle={handle:#010x} attr={attr:#04x}"
                );
            }
        }

        // Non-continueSession attributes on TPM_RS_PW -> ATTRIBUTES + S1 (preceding NONCE).
        for attr in [0x02u8, 0x04, 0x20, 0x40, 0x80] {
            let mut buf = [0u8; 4 + 10];
            buf[..4].copy_from_slice(&10u32.to_be_bytes());
            buf[4..8].copy_from_slice(&Handle::RS_PW.0.to_be_bytes());
            buf[8..11].copy_from_slice(&[0x00, 0x01, 0xFF]); // non-empty nonce
            buf[11] = attr;
            buf[12..14].copy_from_slice(&[0x00, 0x00]);
            assert_eq!(
                run_parse(&buf, 1),
                Err(TpmRc::ATTRIBUTES.with(Position::session(1))),
                "attr={attr:#04x}"
            );
        }

        // Non-empty nonce on TPM_RS_PW -> NONCE + S1.
        let mut bad_nonce = [0u8; 4 + 10];
        bad_nonce[..4].copy_from_slice(&10u32.to_be_bytes());
        bad_nonce[4..8].copy_from_slice(&Handle::RS_PW.0.to_be_bytes());
        bad_nonce[8..11].copy_from_slice(&[0x00, 0x01, 0xFF]);
        bad_nonce[11] = TpmaSession::CONTINUE_SESSION.bits();
        bad_nonce[12..14].copy_from_slice(&[0x00, 0x00]);
        assert_eq!(
            run_parse(&bad_nonce, 1),
            Err(TpmRc::NONCE.with(Position::session(1)))
        );

        // Unloaded HMAC and policy sessions in slots 1, 2, 3 -> REFERENCE_S0/S1/S2.
        for (handle, expected_s1, expected_s2, expected_s3) in [
            (
                0x0200_0000u32,
                TpmRc::REFERENCE_S0,
                TpmRc::REFERENCE_S1,
                TpmRc::REFERENCE_S2,
            ),
            (
                0x0300_0000u32,
                TpmRc::REFERENCE_S0,
                TpmRc::REFERENCE_S1,
                TpmRc::REFERENCE_S2,
            ),
        ] {
            let mut s = [0u8; 9];
            s[..4].copy_from_slice(&handle.to_be_bytes());

            let mut one = [0u8; 4 + 9];
            one[..4].copy_from_slice(&9u32.to_be_bytes());
            one[4..13].copy_from_slice(&s);
            assert_eq!(run_parse(&one, 1), Err(expected_s1));

            let mut two = [0u8; 4 + 18];
            two[..4].copy_from_slice(&18u32.to_be_bytes());
            two[4..13].copy_from_slice(&PW_MIN);
            two[13..22].copy_from_slice(&s);
            assert_eq!(run_parse(&two, 2), Err(expected_s2));

            let mut three = [0u8; 4 + 27];
            three[..4].copy_from_slice(&27u32.to_be_bytes());
            three[4..13].copy_from_slice(&PW_MIN);
            three[13..22].copy_from_slice(&PW_MIN);
            three[22..31].copy_from_slice(&s);
            assert_eq!(run_parse(&three, 2), Err(expected_s3));
        }

        // Loaded session referenced with mismatched MSO (policy handle for loaded HMAC) -> HANDLE + S1.
        let mut loaded_sessions = SessionStore::<FixedSlots<Session, 4>>::default();
        loaded_sessions
            .insert(Session::new(
                Handle(0x0200_0000),
                SessionKind::Hmac {
                    auth_hash: TpmiAlgHash::Sha256,
                },
            ))
            .unwrap();
        loaded_sessions
            .insert(Session::new(
                Handle(0x0300_0001),
                SessionKind::Policy(PolicyState::new(TpmiAlgHash::Sha256, 0, 0)),
            ))
            .unwrap();
        loaded_sessions
            .insert(Session::new(
                Handle(0x0300_0002),
                SessionKind::Trial(PolicyState::new(TpmiAlgHash::Sha256, 0, 0)),
            ))
            .unwrap();

        let mut mismatch_buf = [0u8; 4 + 9];
        mismatch_buf[..4].copy_from_slice(&9u32.to_be_bytes());
        mismatch_buf[4..8].copy_from_slice(&0x0300_0000u32.to_be_bytes());
        let mut mismatch_cursor = &mismatch_buf[..];
        assert_eq!(
            parse_sessions(
                TpmCc::HierarchyChangeAuth,
                TpmiStCommandTag::Sessions,
                &mut mismatch_cursor,
                &[],
                1,
                &loaded_sessions,
            )
            .err(),
            Some(TpmRc::HANDLE.with(Position::session(1)))
        );

        // Loaded policy session parses cleanly in an authorization slot (rejected
        // during `verify_auth_session` with `AUTH_TYPE`, not `REFERENCE_S0`) so
        // non-auth policy `DECRYPT`/`ENCRYPT` sessions remain usable.
        let mut policy_buf = [0u8; 4 + 9];
        policy_buf[..4].copy_from_slice(&9u32.to_be_bytes());
        policy_buf[4..8].copy_from_slice(&0x0300_0001u32.to_be_bytes());
        let mut policy_cursor = &policy_buf[..];
        let parsed_policy = parse_sessions(
            TpmCc::HierarchyChangeAuth,
            TpmiStCommandTag::Sessions,
            &mut policy_cursor,
            &[],
            1,
            &loaded_sessions,
        )
        .expect("loaded policy session should pass session-area parsing");
        assert_eq!(parsed_policy.as_slice().len(), 1);
        assert_eq!(
            parsed_policy.as_slice()[0].session_handle,
            Handle(0x0300_0001)
        );

        // Loaded policy session in a non-auth slot without DECRYPT|ENCRYPT|AUDIT -> ATTRIBUTES + S1.
        let mut policy_non_auth_cursor = &policy_buf[..];
        assert_eq!(
            parse_sessions(
                TpmCc::HierarchyChangeAuth,
                TpmiStCommandTag::Sessions,
                &mut policy_non_auth_cursor,
                &[],
                0,
                &loaded_sessions,
            )
            .err(),
            Some(TpmRc::ATTRIBUTES.with(Position::session(1)))
        );

        // Loaded trial session -> ATTRIBUTES + S1.
        let mut trial_buf = [0u8; 4 + 9];
        trial_buf[..4].copy_from_slice(&9u32.to_be_bytes());
        trial_buf[4..8].copy_from_slice(&0x0300_0002u32.to_be_bytes());
        let mut trial_cursor = &trial_buf[..];
        assert_eq!(
            parse_sessions(
                TpmCc::HierarchyChangeAuth,
                TpmiStCommandTag::Sessions,
                &mut trial_cursor,
                &[],
                1,
                &loaded_sessions,
            )
            .err(),
            Some(TpmRc::ATTRIBUTES.with(Position::session(1)))
        );

        // Duplicate loaded HMAC session -> HANDLE + S2.
        let mut dup_buf = [0u8; 4 + 18];
        dup_buf[..4].copy_from_slice(&18u32.to_be_bytes());
        dup_buf[4..8].copy_from_slice(&0x0200_0000u32.to_be_bytes());
        dup_buf[13..17].copy_from_slice(&0x0200_0000u32.to_be_bytes());
        let mut dup_cursor = &dup_buf[..];
        assert_eq!(
            parse_sessions(
                TpmCc::NVCertify,
                TpmiStCommandTag::Sessions,
                &mut dup_cursor,
                &[],
                2,
                &loaded_sessions,
            )
            .err(),
            Some(TpmRc::HANDLE.with(Position::session(2)))
        );

        // Extra TPM_RS_PW sessions -> ATTRIBUTES + S(n_auth + 1).
        let mut two_pw = [0u8; 4 + 18];
        two_pw[..4].copy_from_slice(&18u32.to_be_bytes());
        two_pw[4..13].copy_from_slice(&PW_MIN);
        two_pw[13..22].copy_from_slice(&PW_MIN);
        assert_eq!(
            run_parse(&two_pw, 0),
            Err(TpmRc::ATTRIBUTES.with(Position::session(1)))
        );
        assert_eq!(
            run_parse(&two_pw, 1),
            Err(TpmRc::ATTRIBUTES.with(Position::session(2)))
        );
        assert_eq!(run_parse(&two_pw, 2), Ok(2));

        // Valid single TPM_RS_PW with continueSession set and trailing parameter bytes preserved.
        let mut one_pw_plus_param = [0u8; 4 + 9 + 2];
        one_pw_plus_param[..4].copy_from_slice(&9u32.to_be_bytes());
        one_pw_plus_param[4..13].copy_from_slice(&PW_MIN);
        one_pw_plus_param[10] = TpmaSession::CONTINUE_SESSION.bits();
        one_pw_plus_param[13..15].copy_from_slice(&[0xDE, 0xAD]);
        let empty_sessions = SessionStore::<FixedSlots<Session, 4>>::default();
        let mut cursor = &one_pw_plus_param[..];
        let parsed = parse_sessions(
            TpmCc::HierarchyChangeAuth,
            TpmiStCommandTag::Sessions,
            &mut cursor,
            &[],
            1,
            &empty_sessions,
        )
        .unwrap();
        assert_eq!(parsed.count, 1);
        assert_eq!(cursor, &[0xDE, 0xAD]);

        // `TPM_ST_NO_SESSIONS` on a command requiring auth (`n_auth > 0`) returns AUTH_MISSING.
        let mut empty = &[][..];
        assert_eq!(
            parse_sessions(
                TpmCc::HierarchyChangeAuth,
                TpmiStCommandTag::NoSessions,
                &mut empty,
                &[],
                1,
                &empty_sessions,
            )
            .err()
            .unwrap(),
            TpmRc::AUTH_MISSING
        );
        assert_eq!(
            parse_sessions(
                TpmCc::GetRandom,
                TpmiStCommandTag::NoSessions,
                &mut empty,
                &[],
                0,
                &empty_sessions,
            )
            .unwrap()
            .count,
            0
        );

        // Fewer sessions than `n_auth` under `TPM_ST_SESSIONS` returns AUTH_MISSING.
        let mut one_pw = [0u8; 4 + 9];
        one_pw[..4].copy_from_slice(&9u32.to_be_bytes());
        one_pw[4..13].copy_from_slice(&PW_MIN);
        assert_eq!(run_parse(&one_pw, 2), Err(TpmRc::AUTH_MISSING));
    }

    #[test]
    fn marshal_with_sessions_frames_parameter_size_and_auth_responses() {
        let mut platform = DummyPlatform;
        let mut state = State::default();
        let mut engine = Engine::init(&mut platform, &mut state);

        let auth_entry = TpmsAuthCommand {
            session_handle: Handle::RS_PW,
            nonce: Tpm2bNonce::default(),
            session_attributes: TpmaSession(0),
            hmac: Tpm2bAuth::default(),
        };
        let no_sessions = ParsedSessions {
            cc: TpmCc::GetRandom,
            tag: TpmiStCommandTag::NoSessions,
            auths: [auth_entry; super::MAX_SESSIONS],
            count: 0,
            n_auth: 0,
            cmd_handles: [Handle::RH_NULL; MAX_HANDLES],
            cmd_handle_count: 0,
            raw_params: &[],
            decrypt_idx: None,
            encrypt_idx: None,
            audit_idx: None,
            include_auth: [false; super::MAX_SESSIONS],
            cp_hashes: [None, None, None],
        };
        let one_session = ParsedSessions {
            cc: TpmCc::GetRandom,
            tag: TpmiStCommandTag::Sessions,
            auths: [auth_entry; super::MAX_SESSIONS],
            count: 1,
            n_auth: 1,
            cmd_handles: [Handle::RH_NULL; MAX_HANDLES],
            cmd_handle_count: 0,
            raw_params: &[],
            decrypt_idx: None,
            encrypt_idx: None,
            audit_idx: None,
            include_auth: [false; super::MAX_SESSIONS],
            cp_hashes: [None, None, None],
        };

        let rsp = responses::GetRandom {
            random_bytes: Tpm2bDigest::new(&[0xDE, 0xAD, 0xBE, 0xEF]).unwrap(),
        };
        let mut dst = [0u8; MAX_RESPONSE_BODY];

        // NoSessions: bare parameter bytes (`size = 4` + 4 data bytes = 6 bytes).
        let len =
            marshal_response_with_sessions(&mut engine, &rsp, &no_sessions, &mut dst).unwrap();
        assert_eq!(&dst[..len], &[0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF]);

        // Sessions: 4-byte parameterSize (6) || 6 param bytes || 5-byte TPMS_AUTH_RESPONSE.
        let len =
            marshal_response_with_sessions(&mut engine, &rsp, &one_session, &mut dst).unwrap();
        assert_eq!(
            &dst[..len],
            &[
                0x00, 0x00, 0x00, 0x06, // parameterSize
                0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF, // randomBytes
                0x00, 0x00, 0x01, 0x00, 0x00, // TPMS_AUTH_RESPONSE (continueSession = 1)
            ]
        );

        // Empty response with NoSessions -> 0 bytes; with Sessions -> parameterSize(0) || authRsp.
        assert_eq!(
            marshal_empty_response_with_sessions(&mut engine, &no_sessions, &mut dst).unwrap(),
            0
        );
        let len =
            marshal_empty_response_with_sessions(&mut engine, &one_session, &mut dst).unwrap();
        assert_eq!(
            &dst[..len],
            &[
                0x00, 0x00, 0x00, 0x00, // parameterSize = 0
                0x00, 0x00, 0x01, 0x00, 0x00, // TPMS_AUTH_RESPONSE
            ]
        );
    }
}
