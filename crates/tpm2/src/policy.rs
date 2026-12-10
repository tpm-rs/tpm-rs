use crate::crypto::{Crypto, CryptoError, HashContext, hash};
use crate::{
    Marshal, Name, Tpm2bDigest, Tpm2bNonce, Tpm2bOperand, TpmCap, TpmCc, TpmEo, TpmaLocality,
    TpmiAlgHash, TpmlPcrSelection, TpmtHa, TpmtHaBuf, TpmtTkAuth,
};
use core::marker::PhantomData;

/// The policyDigest calculations (TPM 2.0 Part 1, Section 19.7; Part 3, Section 23).
///
/// The methods take the values that go into the digest, which aren't always
/// the command's parameters: e.g. [`PolicyDigest::policy_secret`] takes the
/// Name of `authHandle`, and [`PolicyDigest::policy_pcr`] needs the actual
/// PCR digest, even if the command is sent with an empty `pcrDigest`.
///
/// The TPM also checks some commands' arguments against its state (e.g.
/// `TPM2_PolicyOR` checks that the current digest is in `pHashList`). These
/// checks are not replicated here.
///
/// The digest is computed using the cryptography backend `C`.
pub struct PolicyDigest<C> {
    digest: TpmtHaBuf,
    _crypto: PhantomData<C>,
}

impl<C> Clone for PolicyDigest<C> {
    fn clone(&self) -> Self {
        PolicyDigest {
            digest: self.digest.clone(),
            _crypto: PhantomData,
        }
    }
}

impl<C> PolicyDigest<C> {
    /// Creates a new policyDigest for the hash algorithm `alg`, which is
    /// initially all zeros, like that of a new policy session.
    pub fn new(alg: TpmiAlgHash) -> Self {
        PolicyDigest {
            digest: TpmtHaBuf::zeroed(alg),
            _crypto: PhantomData,
        }
    }

    /// Returns the current policyDigest.
    pub fn tpmt_ha(&self) -> TpmtHa<'_> {
        self.digest.as_tpmt_ha()
    }

    /// Resets only the policyDigest to all zeros, as `TPM2_PolicyOR`,
    /// `TPM2_PolicyAuthorize` and `TPM2_PolicyAuthorizeNV` do.
    pub fn clear_digest(&mut self) {
        self.digest.digest_mut().fill(0);
    }
}

/// The `parts` of a `PolicyDigest::update` that hashes only the command code.
const NO_PARTS: [&[u8]; 0] = [];

impl<C: Crypto> PolicyDigest<C> {
    /// Updates the digest with a command code, as all policy assertions do.
    ///
    /// ```text
    /// policyDigest := H(policyDigest || code || parts[0] || parts[1] || ...)
    /// ```
    fn update(
        &mut self,
        code: TpmCc,
        parts: impl IntoIterator<Item = impl AsRef<[u8]>>,
    ) -> Result<(), CryptoError> {
        let mut stream = HashContext::<C>::new(self.tpmt_ha().hash_alg())?;
        stream.update(self.digest.digest())?;
        stream.update(&code.code().to_be_bytes())?;
        for part in parts {
            stream.update(part.as_ref())?;
        }
        stream.finalize(self.digest.digest_mut())?;
        Ok(())
    }

    /// Computes `H(parts[0] || parts[1] || ...)`, e.g. for an `args` hash.
    fn hash(&self, parts: &[&[u8]]) -> Result<TpmtHaBuf, CryptoError> {
        let mut out = TpmtHaBuf::zeroed(self.tpmt_ha().hash_alg());
        hash::<C>(self.tpmt_ha().hash_alg(), parts, out.digest_mut())?;
        Ok(out)
    }

    /// The update shared by `TPM2_PolicySigned`, `TPM2_PolicySecret`,
    /// `TPM2_PolicyTicket` and `TPM2_PolicyAuthorize` (`PolicyUpdate()` in
    /// Part 3, Section 23.2.3):
    ///
    /// ```text
    /// policyDigest := H(policyDigest || code || name)
    /// policyDigest := H(policyDigest || policyRef)
    /// ```
    ///
    /// The second update is done even if `policyRef` is empty.
    fn policy_update(
        &mut self,
        code: TpmCc,
        name: Name<'_>,
        policy_ref: &[u8],
    ) -> Result<(), CryptoError> {
        let mut name_buf = [0u8; Name::MAX_BYTES];
        self.update(code, [name.to_bytes(&mut name_buf)])?;
        self.digest = self.hash(&[self.digest.digest(), policy_ref])?;
        Ok(())
    }

    /// `TPM2_PolicySigned`, where `auth_object_name` is the Name of
    /// `authObject`.
    pub fn policy_signed(
        &mut self,
        auth_object_name: Name<'_>,
        policy_ref: Tpm2bNonce<'_>,
    ) -> Result<(), CryptoError> {
        self.policy_update(TpmCc::PolicySigned, auth_object_name, policy_ref.as_slice())
    }

    /// `TPM2_PolicySecret`, where `auth_name` is the Name of `authHandle`.
    pub fn policy_secret(
        &mut self,
        auth_name: Name<'_>,
        policy_ref: Tpm2bNonce<'_>,
    ) -> Result<(), CryptoError> {
        self.policy_update(TpmCc::PolicySecret, auth_name, policy_ref.as_slice())
    }

    /// `TPM2_PolicyTicket`, which has the same effect as the
    /// `TPM2_PolicySigned` or `TPM2_PolicySecret` that produced `ticket`.
    pub fn policy_ticket(
        &mut self,
        ticket: &TpmtTkAuth<'_>,
        auth_name: Name<'_>,
        policy_ref: Tpm2bNonce<'_>,
    ) -> Result<(), CryptoError> {
        let code = match ticket {
            TpmtTkAuth::Signed(..) => TpmCc::PolicySigned,
            TpmtTkAuth::Secret(..) => TpmCc::PolicySecret,
        };
        self.policy_update(code, auth_name, policy_ref.as_slice())
    }

    /// `TPM2_PolicyOR`:
    ///
    /// ```text
    /// policyDigest := H(0...0 || TPM_CC_PolicyOR || digests[0] || digests[1] || ...)
    /// ```
    pub fn policy_or(&mut self, digests: &[Tpm2bDigest<'_>]) -> Result<(), CryptoError> {
        self.clear_digest();
        self.update(TpmCc::PolicyOR, digests)
    }

    /// `TPM2_PolicyPCR`, where `pcr_digest` is the digest of the selected
    /// PCR values (`H(PCR[i] || PCR[j] || ...)`, using this policy's hash
    /// algorithm).
    pub fn policy_pcr(
        &mut self,
        pcr_digest: Tpm2bDigest<'_>,
        pcrs: &TpmlPcrSelection,
    ) -> Result<(), CryptoError> {
        let mut pcrs_buf = [0u8; TpmlPcrSelection::MAX_SIZE];
        let pcrs_size = pcrs.marshal(&mut pcrs_buf);
        self.update(
            TpmCc::PolicyPCR,
            [&pcrs_buf[..pcrs_size], pcr_digest.as_slice()],
        )
    }

    /// `TPM2_PolicyLocality`.
    pub fn policy_locality(&mut self, locality: TpmaLocality) -> Result<(), CryptoError> {
        self.update(TpmCc::PolicyLocality, [&[locality.0]])
    }

    /// `TPM2_PolicyNV`, where `nv_index_name` is the Name of `nvIndex`:
    ///
    /// ```text
    /// args         := H(operandB || offset || operation)
    /// policyDigest := H(policyDigest || TPM_CC_PolicyNV || args || nvIndexName)
    /// ```
    pub fn policy_nv(
        &mut self,
        operand_b: Tpm2bOperand<'_>,
        offset: u16,
        operation: TpmEo,
        nv_index_name: Name<'_>,
    ) -> Result<(), CryptoError> {
        let args = self.hash(&[
            operand_b.as_slice(),
            &offset.to_be_bytes(),
            &(operation as u16).to_be_bytes(),
        ])?;
        let mut name_buf = [0u8; Name::MAX_BYTES];
        self.update(
            TpmCc::PolicyNV,
            [args.digest(), nv_index_name.to_bytes(&mut name_buf)],
        )
    }

    /// `TPM2_PolicyCounterTimer`:
    ///
    /// ```text
    /// args         := H(operandB || offset || operation)
    /// policyDigest := H(policyDigest || TPM_CC_PolicyCounterTimer || args)
    /// ```
    pub fn policy_counter_timer(
        &mut self,
        operand_b: Tpm2bOperand<'_>,
        offset: u16,
        operation: TpmEo,
    ) -> Result<(), CryptoError> {
        let args = self.hash(&[
            operand_b.as_slice(),
            &offset.to_be_bytes(),
            &(operation as u16).to_be_bytes(),
        ])?;
        self.update(TpmCc::PolicyCounterTimer, [args.digest()])
    }

    /// `TPM2_PolicyCommandCode`.
    pub fn policy_command_code(&mut self, code: TpmCc) -> Result<(), CryptoError> {
        self.update(TpmCc::PolicyCommandCode, [&code.code().to_be_bytes()])
    }

    /// `TPM2_PolicyPhysicalPresence`.
    pub fn policy_physical_presence(&mut self) -> Result<(), CryptoError> {
        self.update(TpmCc::PolicyPhysicalPresence, NO_PARTS)
    }

    /// `TPM2_PolicyCpHash`. See `CommandData::cp_hash` in `tpm2-client`
    /// to compute `cp_hash_a`.
    pub fn policy_cp_hash(&mut self, cp_hash_a: Tpm2bDigest<'_>) -> Result<(), CryptoError> {
        self.update(TpmCc::PolicyCpHash, [cp_hash_a.as_slice()])
    }

    /// `TPM2_PolicyNameHash`.
    pub fn policy_name_hash(&mut self, name_hash: Tpm2bDigest<'_>) -> Result<(), CryptoError> {
        self.update(TpmCc::PolicyNameHash, [name_hash.as_slice()])
    }

    /// `TPM2_PolicyDuplicationSelect`. `object_name` is only included in the
    /// digest if `include_object` is set.
    pub fn policy_duplication_select(
        &mut self,
        object_name: Name<'_>,
        new_parent_name: Name<'_>,
        include_object: bool,
    ) -> Result<(), CryptoError> {
        let mut object_buf = [0u8; Name::MAX_BYTES];
        let object_name: &[u8] = if include_object {
            object_name.to_bytes(&mut object_buf)
        } else {
            &[]
        };
        let mut new_parent_buf = [0u8; Name::MAX_BYTES];
        self.update(
            TpmCc::PolicyDuplicationSelect,
            [
                object_name,
                new_parent_name.to_bytes(&mut new_parent_buf),
                &[u8::from(include_object)],
            ],
        )
    }

    /// `TPM2_PolicyAuthorize`, which resets the digest before updating it
    /// with the Name of the signing key.
    pub fn policy_authorize(
        &mut self,
        key_sign: Name<'_>,
        policy_ref: Tpm2bNonce<'_>,
    ) -> Result<(), CryptoError> {
        self.clear_digest();
        self.policy_update(TpmCc::PolicyAuthorize, key_sign, policy_ref.as_slice())
    }

    /// `TPM2_PolicyAuthValue`. A policy session then includes its
    /// authValue in the HMAC key (see `PolicySession::policy_auth_value`).
    ///
    /// This is also used for `TPM2_PolicyPassword`. A policy session then
    /// sends its authValue in place of the HMAC (see `PolicySession::policy_password`).
    pub fn policy_auth_value(&mut self) -> Result<(), CryptoError> {
        self.update(TpmCc::PolicyAuthValue, NO_PARTS)?;
        Ok(())
    }

    /// `TPM2_PolicyNvWritten`.
    pub fn policy_nv_written(&mut self, written_set: bool) -> Result<(), CryptoError> {
        self.update(TpmCc::PolicyNvWritten, [&[u8::from(written_set)]])
    }

    /// `TPM2_PolicyTemplate`.
    pub fn policy_template(&mut self, template_hash: Tpm2bDigest<'_>) -> Result<(), CryptoError> {
        self.update(TpmCc::PolicyTemplate, [template_hash.as_slice()])
    }

    /// `TPM2_PolicyAuthorizeNV`, where `nv_index_name` is the Name of
    /// `nvIndex`. This resets the digest before updating it.
    pub fn policy_authorize_nv(&mut self, nv_index_name: Name<'_>) -> Result<(), CryptoError> {
        self.clear_digest();
        let mut name_buf = [0u8; Name::MAX_BYTES];
        self.update(
            TpmCc::PolicyAuthorizeNV,
            [nv_index_name.to_bytes(&mut name_buf)],
        )
    }

    /// `TPM2_PolicyCapability`:
    ///
    /// ```text
    /// args         := H(operandB || offset || operation || capability || property)
    /// policyDigest := H(policyDigest || TPM_CC_PolicyCapability || args)
    /// ```
    pub fn policy_capability(
        &mut self,
        operand_b: Tpm2bOperand<'_>,
        offset: u16,
        operation: TpmEo,
        capability: TpmCap,
        property: u32,
    ) -> Result<(), CryptoError> {
        let args = self.hash(&[
            operand_b.as_slice(),
            &offset.to_be_bytes(),
            &(operation as u16).to_be_bytes(),
            &(capability as u32).to_be_bytes(),
            &property.to_be_bytes(),
        ])?;
        self.update(TpmCc::PolicyCapability, [args.digest()])
    }

    /// `TPM2_PolicyParameters`.
    pub fn policy_parameters(&mut self, p_hash: Tpm2bDigest<'_>) -> Result<(), CryptoError> {
        self.update(TpmCc::PolicyParameters, [p_hash.as_slice()])
    }
}
