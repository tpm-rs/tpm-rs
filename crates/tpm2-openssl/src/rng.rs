//! Random number generation: OpenSSL's system RNG (`RAND_bytes`), OpenSSL 3's
//! native SP 800-90A AES-256 `CTR-DRBG` (`EVP_RAND`), and a reference
//! `CTR_DRBG` with `Block_Cipher_df` (matching `tcgtpm`) for differential
//! testing and [`Drbg::instantiate_seeded`].

use core::{
    ffi::{c_int, c_uint, c_void},
    ptr,
};

use openssl::hash::{Hasher, MessageDigest};
use openssl::symm::{Cipher, Crypter, Mode};
use openssl_sys::OSSL_PARAM;
use tpm2::crypto::{CryptoError, CtrDrbg, CtrDrbgCipher, Drbg, Rng, backend::Random};

use crate::{OpensslBackend, sys};

/// SP 800-90A AES-256 CTR_DRBG maximum bytes per generate request (64 KiB).
const MAX_GENERATE_LEN: usize = 65536;

/// Returns `SHA-384(input)` (48 bytes = AES-256 CTR_DRBG seedlen).
fn sha384(input: &[u8]) -> Result<[u8; 48], CryptoError> {
    let mut hasher = Hasher::new(MessageDigest::sha384()).map_err(|_| CryptoError::Internal)?;
    hasher.update(input).map_err(|_| CryptoError::Internal)?;
    let digest = hasher.finish().map_err(|_| CryptoError::Internal)?;
    let mut out = [0u8; 48];
    out.copy_from_slice(&digest);
    Ok(out)
}

const END_PARAM: OSSL_PARAM = OSSL_PARAM {
    key: ptr::null(),
    data_type: 0,
    data: ptr::null_mut(),
    data_size: 0,
    return_size: 0,
};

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

/// OpenSSL non-deterministic system RNG (`RAND_bytes`), or a reference global
/// TPM DRBG created via [`OpensslRng::new_reference`].
pub struct OpensslRng(RngKind);

enum RngKind {
    RandBytes,
    Reference(ReferenceDrbg),
}

impl Default for OpensslRng {
    fn default() -> Self {
        Self(RngKind::RandBytes)
    }
}

impl OpensslRng {
    /// Creates an uninstantiated global TPM DRBG backed by `entropy`
    /// (`CryptRand.c`'s `drbgDefault`), for deterministic differential testing.
    ///
    /// Call [`Rng::init`] and [`Rng::startup`] (or [`Rng::load_state`]) before
    /// drawing random bytes.
    pub fn new_reference(entropy: impl ReferenceEntropySource + 'static) -> Self {
        Self(RngKind::Reference(ReferenceDrbg::new(Box::new(entropy))))
    }
}

impl Rng for OpensslRng {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        match &mut self.0 {
            RngKind::RandBytes => openssl::rand::rand_bytes(out).map_err(|_| CryptoError::Internal),
            RngKind::Reference(drbg) => drbg.fill_bytes(out),
        }
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        match &mut self.0 {
            RngKind::RandBytes => Ok(()),
            RngKind::Reference(drbg) => drbg.stir(data),
        }
    }

    fn init(&mut self) -> Result<(), CryptoError> {
        if let RngKind::Reference(drbg) = &mut self.0 {
            drbg.init();
        }
        Ok(())
    }

    fn startup(&mut self) -> Result<(), CryptoError> {
        if let RngKind::Reference(drbg) = &mut self.0 {
            drbg.startup()?;
        }
        Ok(())
    }

    fn self_test(&mut self) -> Result<bool, CryptoError> {
        if matches!(self.0, RngKind::Reference(_)) {
            return CtrDrbg::<OpensslAes256>::self_test_kat();
        }
        Ok(true)
    }

    const STATE_SIZE: usize = ReferenceDrbg::STATE_SIZE;

    fn save_state(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        match &self.0 {
            RngKind::Reference(drbg) => drbg.save_state(out),
            RngKind::RandBytes => {
                out.fill(0);
                Ok(())
            }
        }
    }

    fn load_state(&mut self, state: &[u8]) -> Result<(), CryptoError> {
        match &mut self.0 {
            RngKind::Reference(drbg) => drbg.load_state(state),
            RngKind::RandBytes => Ok(()),
        }
    }
}

/// OpenSSL 3 native `EVP_RAND` AES-256 `CTR-DRBG`.
struct NativeDrbg {
    ctx: *mut sys::EVP_RAND_CTX,
    parent: *mut sys::EVP_RAND_CTX,
}

// SAFETY: `EVP_RAND_CTX` instances are owned exclusively by `NativeDrbg` and
// all operations require `&mut self`.
unsafe impl Send for NativeDrbg {}

impl Drop for NativeDrbg {
    fn drop(&mut self) {
        unsafe {
            sys::EVP_RAND_CTX_free(self.ctx);
            sys::EVP_RAND_CTX_free(self.parent);
        }
    }
}

impl NativeDrbg {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let mut entropy = sha384(seed)?;
        unsafe {
            let test_rand =
                sys::EVP_RAND_fetch(ptr::null_mut(), c"TEST-RAND".as_ptr(), ptr::null());
            if test_rand.is_null() {
                entropy.fill(0);
                return Err(CryptoError::Internal);
            }
            let parent = sys::EVP_RAND_CTX_new(test_rand, ptr::null_mut());
            sys::EVP_RAND_free(test_rand);
            if parent.is_null() {
                entropy.fill(0);
                return Err(CryptoError::Internal);
            }

            let mut strength: c_uint = 256;
            let mut max_request: usize = MAX_GENERATE_LEN;
            let parent_params = [
                OSSL_PARAM {
                    key: c"strength".as_ptr(),
                    data_type: sys::OSSL_PARAM_UNSIGNED_INTEGER,
                    data: (&raw mut strength).cast::<c_void>(),
                    data_size: size_of::<c_uint>(),
                    return_size: 0,
                },
                OSSL_PARAM {
                    key: c"max_request".as_ptr(),
                    data_type: sys::OSSL_PARAM_UNSIGNED_INTEGER,
                    data: (&raw mut max_request).cast::<c_void>(),
                    data_size: size_of::<usize>(),
                    return_size: 0,
                },
                OSSL_PARAM {
                    key: c"test_entropy".as_ptr(),
                    data_type: sys::OSSL_PARAM_OCTET_STRING,
                    data: entropy.as_mut_ptr().cast::<c_void>(),
                    data_size: entropy.len(),
                    return_size: 0,
                },
                END_PARAM,
            ];
            let ok =
                sys::EVP_RAND_instantiate(parent, 256, 0, ptr::null(), 0, parent_params.as_ptr());
            if ok != 1 {
                entropy.fill(0);
                sys::EVP_RAND_CTX_free(parent);
                return Err(CryptoError::Internal);
            }

            let ctr_drbg = sys::EVP_RAND_fetch(ptr::null_mut(), c"CTR-DRBG".as_ptr(), ptr::null());
            if ctr_drbg.is_null() {
                entropy.fill(0);
                sys::EVP_RAND_CTX_free(parent);
                return Err(CryptoError::Internal);
            }
            let ctx = sys::EVP_RAND_CTX_new(ctr_drbg, parent);
            sys::EVP_RAND_free(ctr_drbg);
            if ctx.is_null() {
                entropy.fill(0);
                sys::EVP_RAND_CTX_free(parent);
                return Err(CryptoError::Internal);
            }

            // Disable automatic time/request-based reseeding so output is
            // strictly deterministic.
            let cipher = c"AES-256-CTR";
            let mut use_df: c_int = 0;
            let mut reseed_requests: c_uint = 0;
            let mut reseed_time_interval: i64 = 0;
            let drbg_params = [
                OSSL_PARAM {
                    key: c"cipher".as_ptr(),
                    data_type: sys::OSSL_PARAM_UTF8_STRING,
                    data: cipher.as_ptr().cast_mut().cast::<c_void>(),
                    data_size: cipher.count_bytes(),
                    return_size: 0,
                },
                OSSL_PARAM {
                    key: c"use_derivation_function".as_ptr(),
                    data_type: sys::OSSL_PARAM_INTEGER,
                    data: (&raw mut use_df).cast::<c_void>(),
                    data_size: size_of::<c_int>(),
                    return_size: 0,
                },
                OSSL_PARAM {
                    key: c"reseed_requests".as_ptr(),
                    data_type: sys::OSSL_PARAM_UNSIGNED_INTEGER,
                    data: (&raw mut reseed_requests).cast::<c_void>(),
                    data_size: size_of::<c_uint>(),
                    return_size: 0,
                },
                OSSL_PARAM {
                    key: c"reseed_time_interval".as_ptr(),
                    data_type: sys::OSSL_PARAM_INTEGER,
                    data: (&raw mut reseed_time_interval).cast::<c_void>(),
                    data_size: size_of::<i64>(),
                    return_size: 0,
                },
                END_PARAM,
            ];
            let ok = sys::EVP_RAND_instantiate(ctx, 256, 0, ptr::null(), 0, drbg_params.as_ptr());
            entropy.fill(0);
            if ok != 1 {
                sys::EVP_RAND_CTX_free(ctx);
                sys::EVP_RAND_CTX_free(parent);
                return Err(CryptoError::Internal);
            }

            Ok(Self { ctx, parent })
        }
    }

    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        for chunk in out.chunks_mut(MAX_GENERATE_LEN) {
            let ok = unsafe {
                sys::EVP_RAND_generate(
                    self.ctx,
                    chunk.as_mut_ptr(),
                    chunk.len(),
                    256,
                    0,
                    ptr::null(),
                    0,
                )
            };
            if ok != 1 {
                return Err(CryptoError::Internal);
            }
        }
        Ok(())
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let mut entropy = sha384(data)?;
        let params = [
            OSSL_PARAM {
                key: c"test_entropy".as_ptr(),
                data_type: sys::OSSL_PARAM_OCTET_STRING,
                data: entropy.as_mut_ptr().cast::<c_void>(),
                data_size: entropy.len(),
                return_size: 0,
            },
            END_PARAM,
        ];
        let ok = unsafe {
            sys::EVP_RAND_CTX_set_params(self.parent, params.as_ptr()) == 1
                && sys::EVP_RAND_reseed(self.ctx, 0, ptr::null(), 0, ptr::null(), 0) == 1
        };
        entropy.fill(0);
        if !ok {
            return Err(CryptoError::Internal);
        }
        Ok(())
    }
}

/// OpenSSL deterministic SP 800-90A AES-256 `CTR-DRBG`.
///
/// [`Drbg::from_seed`] uses OpenSSL 3's native `EVP_RAND` `CTR-DRBG`, while
/// [`Drbg::instantiate_seeded`] uses [`CtrDrbg`] with `Block_Cipher_df` to
/// match `tcgtpm`'s `DRBG_InstantiateSeeded()`.
pub struct OpensslDrbg(DrbgKind);

enum DrbgKind {
    Native(NativeDrbg),
    Reference(CtrDrbg<OpensslAes256>),
}

impl Rng for OpensslDrbg {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        match &mut self.0 {
            DrbgKind::Native(drbg) => drbg.fill_bytes(out),
            DrbgKind::Reference(drbg) => drbg.fill_bytes(out),
        }
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        match &mut self.0 {
            DrbgKind::Native(drbg) => drbg.stir_bytes(data),
            DrbgKind::Reference(drbg) => drbg.stir_bytes(data),
        }
    }
}

impl Drbg for OpensslDrbg {
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(DrbgKind::Native(NativeDrbg::from_seed(seed)?)))
    }

    fn instantiate_seeded(
        seed: &[u8],
        purpose: &[u8],
        name: &[u8],
        additional: &[u8],
    ) -> Result<Self, CryptoError> {
        Ok(Self(DrbgKind::Reference(CtrDrbg::instantiate_seeded(
            seed, purpose, name, additional,
        )?)))
    }
}

impl Random for OpensslBackend {
    type Rng = OpensslRng;
    type Drbg = OpensslDrbg;
}
