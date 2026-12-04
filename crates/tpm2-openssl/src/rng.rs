//! Random number generation: OpenSSL's system RNG (`RAND_bytes`), or a
//! deterministic NIST SP 800-90A AES-256 `CTR_DRBG` with `Block_Cipher_df`
//! (matching `tcgtpm`).

use openssl::symm::{Cipher, Crypter, Mode};
use tpm2::crypto::{CryptoError, CtrDrbg, CtrDrbgCipher, Rng, backend::Random};

use crate::OpensslBackend;

/// AES-256 single-block encryptor backed by OpenSSL's `AES-256-ECB`.
struct OpensslAes256(Crypter);

impl CtrDrbgCipher<32> for OpensslAes256 {
    fn new(key: &[u8; 32]) -> Result<Self, CryptoError> {
        let mut crypter = Crypter::new(Cipher::aes_256_ecb(), Mode::Encrypt, key, None)
            .map_err(|_| CryptoError::Internal)?;
        crypter.pad(false);
        Ok(Self(crypter))
    }

    fn encrypt_block(&mut self, block: &mut [u8; 16]) -> Result<(), CryptoError> {
        let mut out = [0u8; 32];
        let n = self
            .0
            .update(block, &mut out)
            .map_err(|_| CryptoError::Internal)?;
        if n != 16 {
            return Err(CryptoError::Internal);
        }
        block.copy_from_slice(&out[..16]);
        Ok(())
    }
}

/// Entropy source for [`OpensslRng::new_reference`], reproducing a C reference
/// TPM's `_plat__GetEntropy()` for deterministic differential testing.
pub trait ReferenceEntropySource: Send {
    /// (Re)initializes the entropy source (`_plat__GetEntropy(NULL, 0)`).
    fn init(&mut self);

    /// Fills `out` completely with entropy, or fails.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), CryptoError>;
}

/// Global TPM DRBG matching `CryptRand.c` (`drbgDefault` / `go.drbgState`),
/// driven by a caller-supplied [`ReferenceEntropySource`].
struct ReferenceDrbg {
    entropy: Box<dyn ReferenceEntropySource>,
    drbg: CtrDrbg<OpensslAes256>,
    reseed_counter: u64,
    magic: u32,
    last_value: [u32; 4],
}

impl ReferenceDrbg {
    const MAGIC: u32 = 0x4742_5244;
    const STATE_SIZE: usize = 76;
    const MAX_REQUESTS_PER_RESEED: u64 = 1 << 20;

    fn new(entropy: Box<dyn ReferenceEntropySource>) -> Self {
        let drbg = CtrDrbg::from_raw_state(&[0u8; 32], &[0u8; 16])
            .expect("AES-256 key schedule for zero key");
        Self {
            entropy,
            drbg,
            reseed_counter: 0,
            magic: 0,
            last_value: [0u32; 4],
        }
    }

    fn init(&mut self) {
        self.entropy.init();
    }

    fn startup(&mut self) -> Result<(), CryptoError> {
        let mut ent = [0u8; tpm2::crypto::CTR_DRBG_SEED_LEN];
        self.entropy.fill(&mut ent)?;
        if self.magic == Self::MAGIC {
            self.drbg.reseed_raw(&ent)?;
            self.reseed_counter = 1;
        } else {
            self.drbg = CtrDrbg::from_entropy(&ent)?;
            self.magic = Self::MAGIC;
            self.reseed_counter = 1;
            self.last_value = [0u32; 4];
        }
        Ok(())
    }

    fn stir(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        if self.magic != Self::MAGIC {
            return Err(CryptoError::Internal);
        }
        let mut ent = [0u8; tpm2::crypto::CTR_DRBG_SEED_LEN];
        self.entropy.fill(&mut ent)?;
        if !data.is_empty() {
            let df = CtrDrbg::<OpensslAes256>::derive(&[data], &tpm2::crypto::CTR_DRBG_DF_KEY)?;
            for (e, d) in ent.iter_mut().zip(df.iter()) {
                *e ^= *d;
            }
        }
        self.drbg.reseed_raw(&ent)?;
        self.reseed_counter = 1;
        Ok(())
    }

    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        if self.magic != Self::MAGIC {
            return Err(CryptoError::Internal);
        }
        if self.reseed_counter >= Self::MAX_REQUESTS_PER_RESEED {
            let mut ent = [0u8; tpm2::crypto::CTR_DRBG_SEED_LEN];
            self.entropy.fill(&mut ent)?;
            self.drbg.reseed_raw(&ent)?;
            self.reseed_counter = 1;
        }
        self.drbg.generate_request(out)?;
        self.reseed_counter += 1;
        Ok(())
    }

    fn save_state(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        if out.len() != Self::STATE_SIZE {
            return Err(CryptoError::Internal);
        }
        out[0..8].copy_from_slice(&self.reseed_counter.to_be_bytes());
        out[8..12].copy_from_slice(&self.magic.to_be_bytes());
        out[12..44].copy_from_slice(self.drbg.key());
        out[44..60].copy_from_slice(self.drbg.v());
        for (i, val) in self.last_value.iter().enumerate() {
            out[60 + i * 4..60 + (i + 1) * 4].copy_from_slice(&val.to_be_bytes());
        }
        Ok(())
    }

    fn load_state(&mut self, state: &[u8]) -> Result<(), CryptoError> {
        if state.len() != Self::STATE_SIZE {
            return Err(CryptoError::Internal);
        }
        let reseed_counter = u64::from_be_bytes(state[0..8].try_into().unwrap());
        let magic = u32::from_be_bytes(state[8..12].try_into().unwrap());
        let key: [u8; 32] = state[12..44].try_into().unwrap();
        let v: [u8; 16] = state[44..60].try_into().unwrap();
        let mut last_value = [0u32; 4];
        for (i, val) in last_value.iter_mut().enumerate() {
            let off = 60 + i * 4;
            *val = u32::from_be_bytes(state[off..off + 4].try_into().unwrap());
        }
        self.drbg = CtrDrbg::from_raw_state(&key, &v)?;
        self.reseed_counter = reseed_counter;
        self.magic = magic;
        self.last_value = last_value;
        Ok(())
    }
}

/// OpenSSL random number generator.
///
/// [`Default::default`] always returns OpenSSL's system RNG (`RAND_bytes`),
/// which ignores [`Rng::stir_bytes`]. [`Rng::from_seed`] and
/// [`Rng::instantiate_seeded`] return a deterministic SP 800-90A AES-256
/// `CTR_DRBG` with `Block_Cipher_df` (matching `tcgtpm`'s `CryptRand.c`).
pub struct OpensslRng(Kind);

enum Kind {
    RandBytes,
    Drbg(CtrDrbg<OpensslAes256>),
    Reference(ReferenceDrbg),
}

impl Default for OpensslRng {
    fn default() -> Self {
        Self(Kind::RandBytes)
    }
}

impl OpensslRng {
    /// Creates an uninstantiated global TPM DRBG backed by `entropy`
    /// (`CryptRand.c`'s `drbgDefault`), for deterministic differential testing.
    ///
    /// Call [`Rng::init`] and [`Rng::startup`] (or [`Rng::load_state`]) before
    /// drawing random bytes.
    pub fn new_reference(entropy: impl ReferenceEntropySource + 'static) -> Self {
        Self(Kind::Reference(ReferenceDrbg::new(Box::new(entropy))))
    }
}

impl Random for OpensslBackend {
    type Rng = OpensslRng;
}

impl Rng for OpensslRng {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(Kind::Drbg(CtrDrbg::from_seed(seed)?)))
    }

    fn instantiate_seeded(
        seed: &[u8],
        purpose: &[u8],
        name: &[u8],
        additional: &[u8],
    ) -> Result<Self, CryptoError> {
        Ok(Self(Kind::Drbg(CtrDrbg::instantiate_seeded(
            seed, purpose, name, additional,
        )?)))
    }

    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        match &mut self.0 {
            Kind::RandBytes => openssl::rand::rand_bytes(out).map_err(|_| CryptoError::Internal),
            Kind::Drbg(drbg) => drbg.fill_bytes(out),
            Kind::Reference(drbg) => drbg.fill_bytes(out),
        }
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        match &mut self.0 {
            Kind::RandBytes => Ok(()),
            Kind::Drbg(drbg) => drbg.stir_bytes(data),
            Kind::Reference(drbg) => drbg.stir(data),
        }
    }

    fn init(&mut self) -> Result<(), CryptoError> {
        if let Kind::Reference(drbg) = &mut self.0 {
            drbg.init();
        }
        Ok(())
    }

    fn startup(&mut self) -> Result<(), CryptoError> {
        if let Kind::Reference(drbg) = &mut self.0 {
            drbg.startup()?;
        }
        Ok(())
    }

    fn self_test(&mut self) -> Result<bool, CryptoError> {
        if matches!(self.0, Kind::Reference(_)) {
            return CtrDrbg::<OpensslAes256>::self_test_kat();
        }
        Ok(true)
    }

    const STATE_SIZE: usize = ReferenceDrbg::STATE_SIZE;

    fn save_state(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        match &self.0 {
            Kind::Reference(drbg) => drbg.save_state(out),
            Kind::RandBytes | Kind::Drbg(_) => {
                out.fill(0);
                Ok(())
            }
        }
    }

    fn load_state(&mut self, state: &[u8]) -> Result<(), CryptoError> {
        match &mut self.0 {
            Kind::Reference(drbg) => drbg.load_state(state),
            Kind::RandBytes | Kind::Drbg(_) => Ok(()),
        }
    }
}
