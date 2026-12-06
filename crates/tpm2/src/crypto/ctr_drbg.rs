//! NIST SP 800-90A `CTR_DRBG` with the TCG reference implementation's
//! `Block_Cipher_df` derivation function (`CryptRand.c`).
//!
//! Sharing this implementation across crypto backends ensures that seeded DRBGs
//! ([`Drbg::from_seed`], [`Rng::stir_bytes`]) produce
//! identical byte streams — and identical Primary Objects — across backends and
//! in alignment with `tcgtpm` and `ibmswtpm2`.
//!
//! By default [`CtrDrbg`] is configured for AES-256 (`KEY_LEN = 32`,
//! `SEED_LEN = 48`, `DF_COUNT = 3`, `MAX_GENERATE_LEN = 65536`, and
//! `DF_KEY = [0x00, 0x01, ..., 0x1f]`), and all of these parameters can be
//! overridden via const generics and [`CtrDrbg::with_df_key`].

use super::{CryptoError, Drbg, Rng};

/// Default key length in bytes (AES-256).
pub const CTR_DRBG_KEY_LEN: usize = 32;

/// Default seed length for AES-256 `CTR_DRBG` (`keylen + outlen` = 32 + 16 = 48 bytes).
pub const CTR_DRBG_SEED_LEN: usize = 48;

/// Default number of 16-byte blocks in a seed (`CTR_DRBG_SEED_LEN / 16`).
pub const CTR_DRBG_DF_COUNT: usize = CTR_DRBG_SEED_LEN / 16;

/// Default maximum bytes per `CTR_DRBG_Generate` request (SP 800-90A Table 3:
/// $2^{19}$ bits = 65536 bytes, matching `CTR_DRBG_MAX_BYTES_PER_REQUEST`).
pub const CTR_DRBG_MAX_GENERATE_LEN: usize = 65536;

/// Default fixed 256-bit key used by `Block_Cipher_df` (`0x00, 0x01, ..., 0x1f`).
pub const CTR_DRBG_DF_KEY: [u8; CTR_DRBG_KEY_LEN] = default_df_key();

/// Builds the SP 800-90A `Block_Cipher_df` key `[0x00, 0x01, ..., (KEY_LEN - 1) as u8]`.
pub const fn default_df_key<const KEY_LEN: usize>() -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    let mut i = 0;
    while i < KEY_LEN {
        key[i] = i as u8;
        i += 1;
    }
    key
}

/// Single-block 128-bit cipher encryption primitive for [`CtrDrbg`].
pub trait CtrDrbgCipher<const KEY_LEN: usize = CTR_DRBG_KEY_LEN>: Sized {
    /// Expands a `KEY_LEN`-byte encryption key.
    fn new(key: &[u8; KEY_LEN]) -> Result<Self, CryptoError>;

    /// Encrypts a single 16-byte block in place.
    fn encrypt_block(&mut self, block: &mut [u8; 16]) -> Result<(), CryptoError>;
}

/// Incremental state for `CryptRand.c`'s `Block_Cipher_df` (`DF_STATE`).
struct DfState<E, const KEY_LEN: usize, const SEED_LEN: usize, const DF_COUNT: usize> {
    cipher: E,
    iv: [[u8; 16]; DF_COUNT],
    buf: [u8; 16],
    contents: usize,
}

impl<E: CtrDrbgCipher<KEY_LEN>, const KEY_LEN: usize, const SEED_LEN: usize, const DF_COUNT: usize>
    DfState<E, KEY_LEN, SEED_LEN, DF_COUNT>
{
    /// Initializes the derivation function state (`DfStart()`).
    fn start(input_len: usize, df_key: &[u8; KEY_LEN]) -> Result<Self, CryptoError> {
        let input_len = u32::try_from(input_len).map_err(|_| CryptoError::Unsupported)?;
        let mut state = Self {
            cipher: E::new(df_key)?,
            iv: [[0u8; 16]; DF_COUNT],
            buf: [0u8; 16],
            contents: 0,
        };
        for (i, slot) in state.iv.iter_mut().enumerate() {
            slot[3] = i as u8;
        }
        state.compute()?;
        state.iv[0][0..4].copy_from_slice(&input_len.to_be_bytes());
        state.iv[0][4..8].copy_from_slice(&(SEED_LEN as u32).to_be_bytes());
        state.contents = 4;
        Ok(state)
    }

    /// Processes the current 16-byte buffer into all `DF_COUNT` chaining values
    /// (`DfCompute()`).
    fn compute(&mut self) -> Result<(), CryptoError> {
        let mut temp = [0u8; 16];
        for slot in &mut self.iv {
            for (t, (&v, &b)) in temp.iter_mut().zip(slot.iter().zip(self.buf.iter())) {
                *t ^= v ^ b;
            }
            *slot = temp;
            self.cipher.encrypt_block(slot)?;
        }
        self.buf = [0u8; 16];
        self.contents = 0;
        Ok(())
    }

    /// Feeds `data` into the derivation function (`DfUpdate()`).
    fn update(&mut self, mut data: &[u8]) -> Result<(), CryptoError> {
        while !data.is_empty() {
            let to_fill = (16 - self.contents).min(data.len());
            self.buf[self.contents..self.contents + to_fill].copy_from_slice(&data[..to_fill]);
            data = &data[to_fill..];
            self.contents += to_fill;
            if self.contents == 16 {
                self.compute()?;
            }
        }
        Ok(())
    }

    /// Finalizes the derivation function and returns the `SEED_LEN`-byte seed (`DfEnd()`).
    fn finish(mut self) -> Result<[u8; SEED_LEN], CryptoError> {
        self.buf[self.contents] = 0x80;
        self.compute()?;
        let mut out = [0u8; SEED_LEN];
        for (chunk, slot) in out.as_chunks_mut::<16>().0.iter_mut().zip(self.iv.iter()) {
            *chunk = *slot;
        }
        Ok(out)
    }
}

/// Deterministic NIST SP 800-90A `CTR_DRBG` with `CryptRand.c`'s
/// `Block_Cipher_df` derivation function.
///
/// The const generics configure `KEY_LEN` (default `32`), `SEED_LEN` (default
/// `48`, must equal `KEY_LEN + 16`), `DF_COUNT` (default `3`, must equal
/// `SEED_LEN / 16`), and `MAX_GENERATE_LEN` (default `65536`). The derivation
/// function key defaults to [`default_df_key`] (`[0x00, 0x01, ...]`) and can be
/// overridden via [`Self::with_df_key`], [`Self::from_seed_with_df_key`], or
/// [`Self::instantiate_seeded_with_df_key`].
pub struct CtrDrbg<
    E,
    const KEY_LEN: usize = CTR_DRBG_KEY_LEN,
    const SEED_LEN: usize = CTR_DRBG_SEED_LEN,
    const DF_COUNT: usize = CTR_DRBG_DF_COUNT,
    const MAX_GENERATE_LEN: usize = CTR_DRBG_MAX_GENERATE_LEN,
> {
    cipher: E,
    key: [u8; KEY_LEN],
    v: [u8; 16],
    df_key: [u8; KEY_LEN],
}

impl<
    E: CtrDrbgCipher<KEY_LEN>,
    const KEY_LEN: usize,
    const SEED_LEN: usize,
    const DF_COUNT: usize,
    const MAX_GENERATE_LEN: usize,
> CtrDrbg<E, KEY_LEN, SEED_LEN, DF_COUNT, MAX_GENERATE_LEN>
{
    const VALID_PARAMS: () = {
        assert!(SEED_LEN == KEY_LEN + 16, "SEED_LEN must equal KEY_LEN + 16");
        assert!(
            DF_COUNT * 16 == SEED_LEN,
            "DF_COUNT must equal SEED_LEN / 16"
        );
        assert!(DF_COUNT > 0, "DF_COUNT must be positive");
        assert!(MAX_GENERATE_LEN > 0, "MAX_GENERATE_LEN must be positive");
    };

    /// Reconstructs a `CTR_DRBG` directly from a saved `(key, v)` working state.
    pub fn from_raw_state(key: &[u8; KEY_LEN], v: &[u8; 16]) -> Result<Self, CryptoError> {
        let () = Self::VALID_PARAMS;
        Ok(Self {
            cipher: E::new(key)?,
            key: *key,
            v: *v,
            df_key: default_df_key(),
        })
    }

    /// Returns the current `KEY_LEN`-byte cipher key.
    pub fn key(&self) -> &[u8; KEY_LEN] {
        &self.key
    }

    /// Returns the current 16-byte counter `V`.
    pub fn v(&self) -> &[u8; 16] {
        &self.v
    }

    /// Runs `CryptRand.c`'s `Block_Cipher_df` over the concatenation of `inputs`.
    pub fn derive(inputs: &[&[u8]], df_key: &[u8; KEY_LEN]) -> Result<[u8; SEED_LEN], CryptoError> {
        let () = Self::VALID_PARAMS;
        let total = inputs
            .iter()
            .try_fold(0usize, |acc, s| acc.checked_add(s.len()))
            .ok_or(CryptoError::Unsupported)?;
        let mut df = DfState::<E, KEY_LEN, SEED_LEN, DF_COUNT>::start(total, df_key)?;
        for input in inputs {
            df.update(input)?;
        }
        df.finish()
    }

    /// Instantiates a `CTR_DRBG` directly from a `SEED_LEN`-byte entropy input
    /// (without applying `Block_Cipher_df`).
    pub fn from_entropy(entropy: &[u8; SEED_LEN]) -> Result<Self, CryptoError> {
        let () = Self::VALID_PARAMS;
        Self::from_entropy_with_df_key(entropy, default_df_key())
    }

    /// Instantiates a `CTR_DRBG` directly from a `SEED_LEN`-byte entropy input
    /// with a custom `Block_Cipher_df` key for subsequent [`Self::stir_bytes`] calls.
    pub fn from_entropy_with_df_key(
        entropy: &[u8; SEED_LEN],
        df_key: [u8; KEY_LEN],
    ) -> Result<Self, CryptoError> {
        let () = Self::VALID_PARAMS;
        let zero_key = [0u8; KEY_LEN];
        let mut drbg = Self {
            cipher: E::new(&zero_key)?,
            key: zero_key,
            v: [0u8; 16],
            df_key,
        };
        drbg.update(entropy)?;
        Ok(drbg)
    }

    /// Overrides the `Block_Cipher_df` key used by subsequent [`Self::stir_bytes`] calls.
    pub fn with_df_key(mut self, df_key: [u8; KEY_LEN]) -> Self {
        self.df_key = df_key;
        self
    }

    /// Instantiates a `CTR_DRBG` by running `Block_Cipher_df` over the
    /// concatenation of `inputs` using `df_key`.
    fn from_inputs(inputs: &[&[u8]], df_key: [u8; KEY_LEN]) -> Result<Self, CryptoError> {
        let seed = Self::derive(inputs, &df_key)?;
        Self::from_entropy_with_df_key(&seed, df_key)
    }

    /// Instantiates a deterministic `CTR_DRBG` from `seed` via `Block_Cipher_df`.
    pub fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        Self::from_inputs(&[seed], default_df_key())
    }

    /// Instantiates a deterministic `CTR_DRBG` from `seed` via `Block_Cipher_df`
    /// with a custom `df_key`.
    pub fn from_seed_with_df_key(seed: &[u8], df_key: [u8; KEY_LEN]) -> Result<Self, CryptoError> {
        Self::from_inputs(&[seed], df_key)
    }

    /// Instantiates a deterministic `CTR_DRBG` for Primary Object creation
    /// matching `CryptRand.c`'s `DRBG_InstantiateSeeded()`.
    pub fn instantiate_seeded(
        seed: &[u8],
        purpose: &[u8],
        name: &[u8],
        additional: &[u8],
    ) -> Result<Self, CryptoError> {
        Self::from_inputs(&[seed, purpose, name, additional], default_df_key())
    }

    /// Like [`Self::instantiate_seeded`], with a custom `df_key`.
    pub fn instantiate_seeded_with_df_key(
        seed: &[u8],
        purpose: &[u8],
        name: &[u8],
        additional: &[u8],
        df_key: [u8; KEY_LEN],
    ) -> Result<Self, CryptoError> {
        Self::from_inputs(&[seed, purpose, name, additional], df_key)
    }

    /// Increments the 128-bit big-endian counter `V` modulo $2^{128}$
    /// (`IncrementIv()`).
    #[inline]
    fn inc_v(&mut self) {
        let next = u128::from_be_bytes(self.v).wrapping_add(1);
        self.v = next.to_be_bytes();
    }

    /// `CTR_DRBG_Update` (SP 800-90A §10.2.1.2 / `DRBG_Update()`).
    fn update(&mut self, provided_data: &[u8; SEED_LEN]) -> Result<(), CryptoError> {
        let mut temp = [0u8; SEED_LEN];
        for chunk in temp.as_chunks_mut::<16>().0 {
            self.inc_v();
            let mut block = self.v;
            self.cipher.encrypt_block(&mut block)?;
            *chunk = block;
        }
        for (t, p) in temp.iter_mut().zip(provided_data.iter()) {
            *t ^= *p;
        }
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&temp[..KEY_LEN]);
        self.cipher = E::new(&key)?;
        self.key = key;
        self.v.copy_from_slice(&temp[KEY_LEN..SEED_LEN]);
        Ok(())
    }

    /// Reseeds directly with a `SEED_LEN`-byte entropy input (`DRBG_Reseed()`).
    pub fn reseed_raw(&mut self, entropy: &[u8; SEED_LEN]) -> Result<(), CryptoError> {
        self.update(entropy)
    }

    /// Reseeds the DRBG with `Block_Cipher_df(data)` (`DRBG_AdditionalData()`).
    pub fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        let seed = Self::derive(&[data], &self.df_key)?;
        self.update(&seed)
    }

    /// Generates `out.len()` bytes (`DRBG_Generate()`), chunked at
    /// `MAX_GENERATE_LEN` bytes.
    pub fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        for chunk in out.chunks_mut(MAX_GENERATE_LEN) {
            for dst in chunk.chunks_mut(16) {
                self.inc_v();
                let mut block = self.v;
                self.cipher.encrypt_block(&mut block)?;
                dst.copy_from_slice(&block[..dst.len()]);
            }
            self.update(&[0u8; SEED_LEN])?;
        }
        Ok(())
    }

    /// Generates a single request matching `CryptRand.c`'s `DRBG_Generate()`,
    /// including updating the state even when `out` is empty.
    pub fn generate_request(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        if out.is_empty() {
            return self.update(&[0u8; SEED_LEN]);
        }
        self.fill_bytes(out)
    }
}

impl<E: CtrDrbgCipher<32>> CtrDrbg<E, 32, 48, 3, 65536> {
    /// Runs `CryptRand.c`'s NIST SP 800-90A AES-256 `DRBG_SelfTest()`
    /// known-answer test (`PRNG_TestVectors.h`).
    pub fn self_test_kat() -> Result<bool, CryptoError> {
        const INIT_ENTROPY: [u8; 48] = [
            0x0d, 0x15, 0xaa, 0x80, 0xb1, 0x6c, 0x3a, 0x10, 0x90, 0x6c, 0xfe, 0xdb, 0x79, 0x5d,
            0xae, 0x0b, 0x5b, 0x81, 0x04, 0x1c, 0x5c, 0x5b, 0xfa, 0xcb, 0x37, 0x3d, 0x44, 0x40,
            0xd9, 0x12, 0x0f, 0x7e, 0x3d, 0x6c, 0xf9, 0x09, 0x86, 0xcf, 0x52, 0xd8, 0x5d, 0x3e,
            0x94, 0x7d, 0x8c, 0x06, 0x1f, 0x91,
        ];
        const RESEED_ENTROPY: [u8; 48] = [
            0x6e, 0xe7, 0x93, 0xa3, 0x39, 0x55, 0xd7, 0x2a, 0xd1, 0x2f, 0xd8, 0x0a, 0x8a, 0x3f,
            0xcf, 0x95, 0xed, 0x3b, 0x4d, 0xac, 0x57, 0x95, 0xfe, 0x25, 0xcf, 0x86, 0x9f, 0x7c,
            0x27, 0x57, 0x3b, 0xbc, 0x56, 0xf1, 0xac, 0xae, 0x13, 0xa6, 0x50, 0x42, 0xb3, 0x40,
            0x09, 0x3c, 0x46, 0x4a, 0x7a, 0x22,
        ];
        const EXPECTED_INTERM: [u8; 16] = [
            0x28, 0xe0, 0xeb, 0xb8, 0x21, 0x01, 0x66, 0x50, 0x8c, 0x8f, 0x65, 0xf2, 0x20, 0x7b,
            0xd0, 0xa3,
        ];
        const EXPECTED_FINAL: [u8; 16] = [
            0x94, 0x6f, 0x51, 0x82, 0xd5, 0x45, 0x10, 0xb9, 0x46, 0x12, 0x48, 0xf5, 0x71, 0xca,
            0x06, 0xc9,
        ];

        let mut drbg = Self::from_entropy(&INIT_ENTROPY)?;
        let mut buf = [0u8; 16];
        drbg.fill_bytes(&mut buf)?;
        if buf != EXPECTED_INTERM {
            return Ok(false);
        }
        drbg.reseed_raw(&RESEED_ENTROPY)?;
        drbg.fill_bytes(&mut buf)?;
        Ok(buf == EXPECTED_FINAL)
    }
}

impl<
    E: CtrDrbgCipher<KEY_LEN>,
    const KEY_LEN: usize,
    const SEED_LEN: usize,
    const DF_COUNT: usize,
    const MAX_GENERATE_LEN: usize,
> Rng for CtrDrbg<E, KEY_LEN, SEED_LEN, DF_COUNT, MAX_GENERATE_LEN>
{
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        Self::fill_bytes(self, out)
    }

    fn stir_bytes(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        Self::stir_bytes(self, data)
    }
}

impl<
    E: CtrDrbgCipher<KEY_LEN>,
    const KEY_LEN: usize,
    const SEED_LEN: usize,
    const DF_COUNT: usize,
    const MAX_GENERATE_LEN: usize,
> Drbg for CtrDrbg<E, KEY_LEN, SEED_LEN, DF_COUNT, MAX_GENERATE_LEN>
{
    fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        Self::from_seed(seed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Simple deterministic stub cipher for verifying configurable const parameters.
    struct XorCipher<const K: usize>([u8; K]);

    impl<const K: usize> CtrDrbgCipher<K> for XorCipher<K> {
        fn new(key: &[u8; K]) -> Result<Self, CryptoError> {
            Ok(Self(*key))
        }

        fn encrypt_block(&mut self, block: &mut [u8; 16]) -> Result<(), CryptoError> {
            for (i, b) in block.iter_mut().enumerate() {
                *b ^= self.0[i % K].wrapping_add(i as u8);
            }
            Ok(())
        }
    }

    #[test]
    fn custom_parameters_and_df_key_work() {
        type CustomDrbg = CtrDrbg<XorCipher<16>, 16, 32, 2, 32>;
        let custom_key = [0xaa; 16];

        let mut a = CustomDrbg::from_seed_with_df_key(b"seed", custom_key).unwrap();
        let mut b = CustomDrbg::from_seed_with_df_key(b"seed", custom_key).unwrap();
        let mut c = CustomDrbg::from_seed(b"seed").unwrap();

        let (mut out_a, mut out_b, mut out_c) = ([0u8; 80], [0u8; 80], [0u8; 80]);
        a.fill_bytes(&mut out_a).unwrap();
        b.fill_bytes(&mut out_b).unwrap();
        c.fill_bytes(&mut out_c).unwrap();
        assert_eq!(out_a, out_b);
        assert_ne!(out_a, out_c);

        a.stir_bytes(b"extra").unwrap();
        b.stir_bytes(b"extra").unwrap();
        a.fill_bytes(&mut out_a).unwrap();
        b.fill_bytes(&mut out_b).unwrap();
        assert_eq!(out_a, out_b);
    }
}
