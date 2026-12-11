use tpm2::crypto::{Crypto, CryptoError, HashContext, hash};
use tpm2::{EntityHandle, Name, TpmCc, TpmiAlgHash, TpmsAuthCommand, TpmsAuthResponse, TpmtHa};

/// Error occurring during session authorization validation.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum AuthError {
    /// Authorization response attributes, nonce, or HMAC were invalid.
    InvalidResponse,
    /// A cryptographic operation failed.
    Crypto(CryptoError),
}

impl core::fmt::Display for AuthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidResponse => write!(f, "invalid authorization response"),
            Self::Crypto(e) => write!(f, "cryptographic error: {e}"),
        }
    }
}

impl core::error::Error for AuthError {}

impl From<CryptoError> for AuthError {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

/// The parts of a command that sessions authorize.
#[derive(Clone, Copy)]
pub struct CommandData<'a> {
    /// The command code.
    pub code: TpmCc,
    /// The command's handle area, with each handle's Name (see
    /// [`tpm2::Command::handles`]).
    pub handles: &'a [EntityHandle<'a>],
    /// The marshaled command parameters.
    pub params: &'a [u8],
}

impl CommandData<'_> {
    /// Computes the command parameter hash:
    ///
    /// ```text
    /// cpHash := H(commandCode || Name(handle1) || ... || Name(handleN) || parameters)
    /// ```
    pub fn cp_hash<'o, C: Crypto>(
        &self,
        alg: TpmiAlgHash,
        out: &'o mut [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    ) -> Result<TpmtHa<'o>, CryptoError> {
        let mut stream = HashContext::<C>::new(alg)?;
        stream.update(&self.code.code().to_be_bytes())?;
        let mut name_buf = [0u8; Name::MAX_BYTES];
        for handle in self.handles {
            stream.update(handle.name().to_bytes(&mut name_buf))?;
        }
        stream.update(self.params)?;
        stream.finalize(out)
    }
}

/// The parts of a (successful) response that sessions authorize.
#[derive(Clone, Copy)]
pub struct ResponseData<'a> {
    /// The command code.
    pub code: TpmCc,
    /// The marshaled response parameters.
    pub params: &'a [u8],
}

impl ResponseData<'_> {
    /// Computes the response parameter hash:
    ///
    /// ```text
    /// rpHash := H(responseCode || commandCode || parameters)
    /// ```
    ///
    /// where `responseCode` is always `TPM_RC_SUCCESS`, as only successful
    /// responses have an authorization area.
    pub fn rp_hash<'o, C: Crypto>(
        &self,
        alg: TpmiAlgHash,
        out: &'o mut [u8; TpmiAlgHash::MAX_DIGEST_BYTES],
    ) -> Result<TpmtHa<'o>, CryptoError> {
        let parts: [&[u8]; 3] = [
            &0u32.to_be_bytes(),
            &self.code.code().to_be_bytes(),
            self.params,
        ];
        hash::<C>(alg, &parts, out)
    }
}

/// Trait for types representing TPM sessions.
pub trait Session {
    /// Computes the authorization for the command `cmd`.
    fn auth_command(&mut self, cmd: &CommandData) -> Result<TpmsAuthCommand<'_>, AuthError>;
    /// Validates the authorization response for the response `rsp`.
    fn validate_auth_response(
        &mut self,
        rsp: &ResponseData,
        auth: &TpmsAuthResponse,
    ) -> Result<(), AuthError>;
}

// Forward methods, so that a tuple of `&mut` sessions is an `AuthorizationArea`.
impl<S: Session + ?Sized> Session for &mut S {
    fn auth_command(&mut self, cmd: &CommandData) -> Result<TpmsAuthCommand<'_>, AuthError> {
        (**self).auth_command(cmd)
    }
    fn validate_auth_response(
        &mut self,
        rsp: &ResponseData,
        auth: &TpmsAuthResponse,
    ) -> Result<(), AuthError> {
        (**self).validate_auth_response(rsp, auth)
    }
}

impl Session for ! {
    fn auth_command(&mut self, _: &CommandData) -> Result<TpmsAuthCommand<'_>, AuthError> {
        match *self {}
    }
    fn validate_auth_response(
        &mut self,
        _: &ResponseData,
        _: &TpmsAuthResponse,
    ) -> Result<(), AuthError> {
        match *self {}
    }
}
