//! RSA (`RSA-1024`, `RSA-2048`, `RSA-3072`, `RSA-4096`) implementations backed
//! by BoringSSL's `RSA_*`, `EVP_PKEY_*` (for `RSAES-OAEP`), and `BN_*` APIs.

use core::{
    ffi::{c_int, c_uint},
    ptr,
};

use tpm2::{
    Alg, TpmiAlgHash, TpmtHa,
    crypto::{
        CryptoError, Rng,
        backend::{PrivateKey, Rsa, RsaKey},
    },
};

use crate::bssl_sys::{self, BIGNUM, BN_CTX, EVP_MD, EVP_PKEY_CTX, RSA};
use crate::{
    BoringSsl, BoringSslDrbg, BoringSslRng,
    util::{Bn, ErrorGuard, Owned, Secret, bn_ctx, check},
};

/// Validated RSA public key backed by BoringSSL `RSA`.
#[derive(Clone)]
pub struct BoringSslRsaPublicKey<const MOD_SIZE: usize> {
    rsa: Owned<RSA>,
    exponent: u32,
    modulus: [u8; MOD_SIZE],
}

/// Validated RSA private key backed by BoringSSL `RSA`.
#[derive(Clone)]
pub struct BoringSslRsaPrivateKey<const MOD_SIZE: usize, const PRIME_SIZE: usize> {
    rsa: Owned<RSA>,
    public: BoringSslRsaPublicKey<MOD_SIZE>,
    prime_p: Secret<[u8; PRIME_SIZE]>,
}

impl<const MOD_SIZE: usize> BoringSslRsaPublicKey<MOD_SIZE> {
    /// Encrypts `input` with `RSA_encrypt` and `padding`, writing the
    /// `MOD_SIZE`-byte ciphertext into `out`.
    fn encrypt(
        &self,
        padding: c_int,
        input: &[u8],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<(), CryptoError> {
        let _err = ErrorGuard::new();
        let mut out_len: usize = 0;
        // SAFETY: `self.rsa` is a validated `RSA` public key of size
        // `MOD_SIZE`, `out` has capacity `MOD_SIZE`, `input` is valid for
        // `input.len()` reads, and `out_len` is valid for writes.
        check(unsafe {
            bssl_sys::RSA_encrypt(
                self.rsa.as_ptr(),
                &raw mut out_len,
                out.as_mut_ptr(),
                MOD_SIZE,
                input.as_ptr(),
                input.len(),
                padding,
            )
        })?;
        if out_len != MOD_SIZE {
            return Err(CryptoError::Internal);
        }
        Ok(())
    }
}

impl<const MOD_SIZE: usize, const PRIME_SIZE: usize> BoringSslRsaPrivateKey<MOD_SIZE, PRIME_SIZE> {
    /// Decrypts `c` (`< n`) with `RSA_decrypt` and `padding`, writing the
    /// recovered message into `out[..len]` and returning `Ok(Some(len))`, or
    /// `Ok(None)` if decryption fails (i.e. the padding is invalid).
    fn decrypt(
        &self,
        padding: c_int,
        c: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<usize>, CryptoError> {
        let _err = ErrorGuard::new();
        let mut out_len: usize = 0;
        // SAFETY: `self.rsa` is a validated `RSA` private key of size
        // `MOD_SIZE`, `c` and `out` are `MOD_SIZE`-byte buffers, and `out_len`
        // is valid for writes.
        let ok = unsafe {
            bssl_sys::RSA_decrypt(
                self.rsa.as_ptr(),
                &raw mut out_len,
                out.as_mut_ptr(),
                MOD_SIZE,
                c.as_ptr(),
                MOD_SIZE,
                padding,
            )
        };
        if ok != 1 {
            return Ok(None);
        }
        if out_len > MOD_SIZE {
            return Err(CryptoError::Internal);
        }
        Ok(Some(out_len))
    }
}

fn hash_alg_to_md(alg: TpmiAlgHash) -> Result<*const EVP_MD, CryptoError> {
    // SAFETY: `EVP_sha*` return pointers to static immutable digest
    // descriptors valid for the lifetime of the process.
    unsafe {
        Ok(match Alg::from(alg) {
            Alg::SHA1 => bssl_sys::EVP_sha1(),
            Alg::SHA256 => bssl_sys::EVP_sha256(),
            Alg::SHA384 => bssl_sys::EVP_sha384(),
            Alg::SHA512 => bssl_sys::EVP_sha512(),
            _ => return Err(CryptoError::Unsupported),
        })
    }
}

/// Returns an `EVP_PKEY_CTX` for `RSAES-OAEP` encryption or decryption with
/// `rsa`, using `md` for both the OAEP digest and `MGF1`, and `label` as the
/// OAEP label `L` (no label if empty).
fn oaep_ctx(
    rsa: &Owned<RSA>,
    md: *const EVP_MD,
    label: &[u8],
    encrypt: bool,
) -> Result<Owned<EVP_PKEY_CTX>, CryptoError> {
    // SAFETY: `EVP_PKEY_new` takes no arguments and `Owned::new` checks NULL.
    let mut pkey = Owned::new(unsafe { bssl_sys::EVP_PKEY_new() })?;
    // SAFETY: `pkey` is uniquely owned and `rsa` is a valid `RSA` key whose
    // reference count is incremented by `EVP_PKEY_set1_RSA`.
    check(unsafe { bssl_sys::EVP_PKEY_set1_RSA(pkey.as_mut_ptr(), rsa.as_ptr()) })?;
    // `EVP_PKEY_CTX_new` takes its own reference to `pkey`.
    // SAFETY: `pkey` is valid, NULL `engine` uses the default implementation,
    // and `Owned::new` checks for a NULL return.
    let mut ctx =
        Owned::new(unsafe { bssl_sys::EVP_PKEY_CTX_new(pkey.as_mut_ptr(), ptr::null_mut()) })?;
    let c = ctx.as_mut_ptr();
    // SAFETY: `c` is a newly created, uniquely owned `EVP_PKEY_CTX` bound to an
    // RSA key, and `md` is a valid static `EVP_MD` descriptor.
    unsafe {
        check(if encrypt {
            bssl_sys::EVP_PKEY_encrypt_init(c)
        } else {
            bssl_sys::EVP_PKEY_decrypt_init(c)
        })?;
        check(bssl_sys::EVP_PKEY_CTX_set_rsa_padding(
            c,
            bssl_sys::RSA_PKCS1_OAEP_PADDING,
        ))?;
        check(bssl_sys::EVP_PKEY_CTX_set_rsa_oaep_md(c, md))?;
        check(bssl_sys::EVP_PKEY_CTX_set_rsa_mgf1_md(c, md))?;
    }
    if !label.is_empty() {
        // SAFETY: `label` is non-empty and valid for reads of `label.len()`
        // bytes; NULL is checked immediately below.
        let copy = unsafe { bssl_sys::OPENSSL_memdup(label.as_ptr().cast(), label.len()) };
        if copy.is_null() {
            return Err(CryptoError::Internal);
        }
        // On success, `EVP_PKEY_CTX_set0_rsa_oaep_label` takes ownership of `copy`.
        // SAFETY: `c` is an OAEP `EVP_PKEY_CTX` and `copy` is a live
        // `OPENSSL_malloc` buffer of `label.len()` bytes.
        if unsafe { bssl_sys::EVP_PKEY_CTX_set0_rsa_oaep_label(c, copy.cast(), label.len()) } != 1 {
            // SAFETY: Ownership was not transferred on error, so free `copy`.
            unsafe { bssl_sys::OPENSSL_free(copy) };
            return Err(CryptoError::Internal);
        }
    }
    Ok(ctx)
}

/// Returns whether `bn` is probably prime, with `checks` Miller-Rabin rounds
/// (after trial division).
fn is_prime(bn: *const BIGNUM, checks: c_int, ctx: *mut BN_CTX) -> Result<bool, CryptoError> {
    let mut is_prime: c_int = 0;
    // SAFETY: Caller passes valid `bn` and `ctx` handles, `is_prime` is valid
    // for writes, and a NULL `BN_GENCB` disables callbacks.
    check(unsafe {
        bssl_sys::BN_primality_test(&raw mut is_prime, bn, checks, ctx, 1, ptr::null_mut())
    })?;
    Ok(is_prime == 1)
}

/// Generates a random prime `p` of `PRIME_SIZE` bytes from `rng` such that
/// `p` has its top two bits set, `gcd(p - 1, e) == 1`, and if `other` is
/// `Some(q)`, `|p - q| > 2^(prime_bits - 100)`.
#[inline(never)]
fn generate_prime<const PRIME_SIZE: usize>(
    rng: &mut impl Rng,
    e: &Bn,
    other: Option<&Bn>,
    ctx: *mut BN_CTX,
) -> Result<Bn, CryptoError> {
    let prime_bits = (PRIME_SIZE * 8) as c_uint;
    let mut p = Bn::zero()?;
    let (mut pm1, mut gcd, mut diff) = (Bn::zero()?, Bn::zero()?, Bn::zero()?);
    let (pm1, gcd, diff) = (pm1.as_mut_ptr(), gcd.as_mut_ptr(), diff.as_mut_ptr());
    let mut buf = Secret([0u8; PRIME_SIZE]);
    for _ in 0..prime_bits * 16 {
        rng.fill_bytes(&mut buf.0)?;
        // Set top two bits (so p * q is guaranteed to have MOD_SIZE * 8 bits)
        // and bottom bit (odd), matching FIPS 186-5 Appendix A.1.3.
        buf.0[0] |= 0xc0;
        buf.0[PRIME_SIZE - 1] |= 0x01;
        // SAFETY: All `BIGNUM` handles and `ctx` are valid for this block,
        // `buf.0` has `PRIME_SIZE` readable bytes, and `BN_value_one()` returns
        // a static read-only `BIGNUM`.
        unsafe {
            if bssl_sys::BN_bin2bn(buf.0.as_ptr(), PRIME_SIZE, p.as_mut_ptr()).is_null() {
                return Err(CryptoError::Internal);
            }
            if let Some(q) = other {
                // `BN_num_bits` ignores the sign of `p - q`.
                check(bssl_sys::BN_sub(diff, p.as_const_ptr(), q.as_const_ptr()))?;
                if bssl_sys::BN_num_bits(diff) <= prime_bits - 100 {
                    continue;
                }
            }
            check(bssl_sys::BN_sub(
                pm1,
                p.as_const_ptr(),
                bssl_sys::BN_value_one(),
            ))?;
            check(bssl_sys::BN_gcd(gcd, pm1, e.as_const_ptr(), ctx))?;
            if bssl_sys::BN_is_one(gcd) != 1 {
                continue;
            }
        }
        if is_prime(
            p.as_const_ptr(),
            bssl_sys::BN_prime_checks_for_generation,
            ctx,
        )? {
            return Ok(p);
        }
    }
    Err(CryptoError::Internal)
}

impl<const MOD_SIZE: usize, const PRIME_SIZE: usize> BoringSslRsaPrivateKey<MOD_SIZE, PRIME_SIZE> {
    /// Returns the private key for `public` with the prime factors `p` and `q`
    /// (`n = p * q`), or `Ok(None)` if `e` isn't invertible.
    fn from_primes(
        public: BoringSslRsaPublicKey<MOD_SIZE>,
        p: &Bn,
        q: &Bn,
        ctx: *mut BN_CTX,
    ) -> Result<Option<Self>, CryptoError> {
        let mut prime_p = Secret([0u8; PRIME_SIZE]);
        p.to_be_padded(&mut prime_p.0)?;
        let (mut pm1, mut qm1, mut phi) = (Bn::zero()?, Bn::zero()?, Bn::zero()?);
        let (mut d, mut dmp1, mut dmq1, mut iqmp) =
            (Bn::zero()?, Bn::zero()?, Bn::zero()?, Bn::zero()?);
        let (p, q, pm1, qm1, phi) = (
            p.as_const_ptr(),
            q.as_const_ptr(),
            pm1.as_mut_ptr(),
            qm1.as_mut_ptr(),
            phi.as_mut_ptr(),
        );
        let (d, dmp1, dmq1, iqmp) = (
            d.as_mut_ptr(),
            dmp1.as_mut_ptr(),
            dmq1.as_mut_ptr(),
            iqmp.as_mut_ptr(),
        );
        // SAFETY: `public.rsa`, all `BIGNUM` handles, and `ctx` are live for
        // the duration of this block; `RSA_new_private_key` copies its inputs
        // and returns an owned `RSA` or NULL (checked by `Owned::from_ptr`).
        unsafe {
            let n = bssl_sys::RSA_get0_n(public.rsa.as_ptr());
            let e = bssl_sys::RSA_get0_e(public.rsa.as_ptr());
            let one = bssl_sys::BN_value_one();
            // `RSA_check_key` accepts `d = e^-1 mod (p - 1)(q - 1)`, and the
            // CRT values are the same as for `e^-1 mod lcm(p - 1, q - 1)`.
            check(bssl_sys::BN_sub(pm1, p, one))?;
            check(bssl_sys::BN_sub(qm1, q, one))?;
            check(bssl_sys::BN_mul(phi, pm1, qm1, ctx))?;
            if bssl_sys::BN_mod_inverse(d, e, phi, ctx).is_null() {
                return Ok(None);
            }
            check(bssl_sys::BN_nnmod(dmp1, d, pm1, ctx))?;
            check(bssl_sys::BN_nnmod(dmq1, d, qm1, ctx))?;
            if bssl_sys::BN_mod_inverse(iqmp, q, p, ctx).is_null() {
                return Ok(None);
            }
            let rsa = bssl_sys::RSA_new_private_key(n, e, d, p, q, dmp1, dmq1, iqmp);
            Ok(Owned::from_ptr(rsa).map(|rsa| Self {
                rsa,
                public,
                prime_p,
            }))
        }
    }
    fn load_public_inner(
        exponent: u32,
        modulus: &[u8; MOD_SIZE],
    ) -> Result<Option<BoringSslRsaPublicKey<MOD_SIZE>>, CryptoError> {
        const { assert!(MOD_SIZE == 2 * PRIME_SIZE && MOD_SIZE >= 128) };
        if exponent < 3 || exponent.is_multiple_of(2) {
            return Err(CryptoError::Unsupported);
        }
        if (modulus[0] & 0x80) == 0 || (modulus[MOD_SIZE - 1] & 0x01) == 0 {
            return Ok(None);
        }
        let n = Bn::from_be(modulus)?;
        let e = Bn::from_u32(exponent)?;
        // SAFETY: `n` and `e` are valid `BIGNUM`s, `RSA_new_public_key` copies
        // them, and `Owned::from_ptr` checks for NULL.
        let rsa = Owned::from_ptr(unsafe {
            bssl_sys::RSA_new_public_key(n.as_const_ptr(), e.as_const_ptr())
        });
        Ok(rsa.map(|rsa| BoringSslRsaPublicKey {
            rsa,
            exponent,
            modulus: *modulus,
        }))
    }

    #[inline(never)]
    fn generate_with(rng: &mut impl Rng, exponent: u32) -> Result<Self, CryptoError> {
        let _err = ErrorGuard::new();
        if exponent < 3 || exponent.is_multiple_of(2) {
            return Err(CryptoError::Unsupported);
        }
        let mut ctx = bn_ctx()?;
        let e = Bn::from_u32(exponent)?;
        let p = generate_prime::<PRIME_SIZE>(rng, &e, None, ctx.as_mut_ptr())?;
        let q = generate_prime::<PRIME_SIZE>(rng, &e, Some(&p), ctx.as_mut_ptr())?;
        let mut n = Bn::zero()?;
        // SAFETY: `n`, `p`, `q`, and `ctx` are all valid `Owned` allocations.
        check(unsafe {
            bssl_sys::BN_mul(
                n.as_mut_ptr(),
                p.as_const_ptr(),
                q.as_const_ptr(),
                ctx.as_mut_ptr(),
            )
        })?;
        // `p` and `q` have their top two bits set, so `n` has exactly `MOD_SIZE`
        // bytes, and `gcd(p - 1, e) == gcd(q - 1, e) == 1`, so `e` is invertible.
        let mut modulus = [0u8; MOD_SIZE];
        n.to_be_padded(&mut modulus)?;
        let public = Self::load_public_inner(exponent, &modulus)?.ok_or(CryptoError::Internal)?;
        Self::from_primes(public, &p, &q, ctx.as_mut_ptr())?.ok_or(CryptoError::Internal)
    }
}

impl<const MOD_SIZE: usize, const PRIME_SIZE: usize>
    PrivateKey<MOD_SIZE, PRIME_SIZE, BoringSsl, u32>
    for BoringSslRsaPrivateKey<MOD_SIZE, PRIME_SIZE>
{
    type PublicKey = BoringSslRsaPublicKey<MOD_SIZE>;

    #[inline(never)]
    fn generate(rng: &mut BoringSslRng, exponent: u32) -> Result<Self, CryptoError> {
        Self::generate_with(rng, exponent)
    }

    #[inline(never)]
    fn generate_deterministic(
        drbg: &mut BoringSslDrbg,
        exponent: u32,
    ) -> Result<Self, CryptoError> {
        Self::generate_with(drbg, exponent)
    }

    #[inline(never)]
    fn load(
        public: Self::PublicKey,
        prime_p: &[u8; PRIME_SIZE],
    ) -> Result<Option<Self>, CryptoError> {
        let _err = ErrorGuard::new();
        if (prime_p[0] & 0x80) == 0 || (prime_p[PRIME_SIZE - 1] & 0x01) == 0 {
            return Ok(None);
        }
        let mut ctx = bn_ctx()?;
        let ctx = ctx.as_mut_ptr();
        let (p, mut q, mut rem, mut sq) =
            (Bn::from_be(prime_p)?, Bn::zero()?, Bn::zero()?, Bn::zero()?);
        // SAFETY: `public.rsa`, `p`, `q`, `rem`, `sq`, and `ctx` are live
        // `Owned` allocations, and `p` is non-zero (top and low bits checked
        // above).
        unsafe {
            // `q = n / p` must be an odd `PRIME_SIZE`-byte integer.
            let n = bssl_sys::RSA_get0_n(public.rsa.as_ptr());
            check(bssl_sys::BN_div(
                q.as_mut_ptr(),
                rem.as_mut_ptr(),
                n,
                p.as_const_ptr(),
                ctx,
            ))?;
            if bssl_sys::BN_is_zero(rem.as_const_ptr()) != 1
                || bssl_sys::BN_num_bits(q.as_const_ptr()) != (PRIME_SIZE * 8) as c_uint
                || bssl_sys::BN_is_odd(q.as_const_ptr()) != 1
            {
                return Ok(None);
            }
            // TPM 2.0 Part 1 §43.1: `floor(log2(p^2)) == floor(log2(q^2)) == k - 1`.
            let mod_bits = (MOD_SIZE * 8) as c_uint;
            check(bssl_sys::BN_sqr(sq.as_mut_ptr(), p.as_const_ptr(), ctx))?;
            if bssl_sys::BN_num_bits(sq.as_const_ptr()) != mod_bits {
                return Ok(None);
            }
            check(bssl_sys::BN_sqr(sq.as_mut_ptr(), q.as_const_ptr(), ctx))?;
            if bssl_sys::BN_num_bits(sq.as_const_ptr()) != mod_bits {
                return Ok(None);
            }
        }
        // `RSA_new_private_key` doesn't check that `p` and `q` are prime, and
        // they aren't random, so use the stronger validation check.
        let checks = bssl_sys::BN_prime_checks_for_validation;
        if !is_prime(p.as_const_ptr(), checks, ctx)? || !is_prime(q.as_const_ptr(), checks, ctx)? {
            return Ok(None);
        }
        Self::from_primes(public, &p, &q, ctx)
    }

    fn store(&self, out: &mut [u8; PRIME_SIZE]) -> Result<(), CryptoError> {
        *out = self.prime_p.0;
        Ok(())
    }

    fn as_public(&self) -> &Self::PublicKey {
        &self.public
    }

    #[inline(never)]
    fn load_public(
        exponent: u32,
        modulus: &[u8; MOD_SIZE],
    ) -> Result<Option<Self::PublicKey>, CryptoError> {
        let _err = ErrorGuard::new();
        Self::load_public_inner(exponent, modulus)
    }

    fn store_public(public: &Self::PublicKey, out: &mut [u8; MOD_SIZE]) -> Result<(), CryptoError> {
        *out = public.modulus;
        Ok(())
    }
}

impl<const MOD_SIZE: usize, const PRIME_SIZE: usize> RsaKey<MOD_SIZE, PRIME_SIZE, BoringSsl>
    for BoringSslRsaPrivateKey<MOD_SIZE, PRIME_SIZE>
{
    fn exponent(public: &Self::PublicKey) -> u32 {
        public.exponent
    }

    #[inline(never)]
    fn raw_encrypt(
        public: &Self::PublicKey,
        m: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        if m >= &public.modulus {
            return Ok(None);
        }
        public.encrypt(bssl_sys::RSA_NO_PADDING, m, out).map(Some)
    }

    #[inline(never)]
    fn raw_decrypt(
        &self,
        _rng: &mut BoringSslRng,
        c: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        if c >= &self.public.modulus {
            return Ok(None);
        }
        // `c < n`, so raw decryption cannot fail.
        match self.decrypt(bssl_sys::RSA_NO_PADDING, c, out)? {
            Some(len) if len == MOD_SIZE => Ok(Some(())),
            _ => Err(CryptoError::Internal),
        }
    }

    #[inline(never)]
    fn oaep_encrypt(
        public: &Self::PublicKey,
        _rng: &mut BoringSslRng,
        hash: TpmiAlgHash,
        label: &[u8],
        m: &[u8],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        let _err = ErrorGuard::new();
        let md = hash_alg_to_md(hash)?;
        // `RSAES-OAEP` requires `mLen <= k - 2 * hLen - 2`.
        // SAFETY: `md` is a valid static `EVP_MD` descriptor from `hash_alg_to_md`.
        let h_len = unsafe { bssl_sys::EVP_MD_size(md) };
        if m.len() + 2 * h_len + 2 > MOD_SIZE {
            return Ok(None);
        }
        // The OAEP seed comes from BoringSSL's system RNG.
        let mut ctx = oaep_ctx(&public.rsa, md, label, true)?;
        let mut out_len: usize = MOD_SIZE;
        // SAFETY: `ctx` is an initialized OAEP encrypt context for a `MOD_SIZE`
        // RSA key, `out` has capacity `out_len = MOD_SIZE`, and `m` is valid
        // for `m.len()` reads.
        check(unsafe {
            bssl_sys::EVP_PKEY_encrypt(
                ctx.as_mut_ptr(),
                out.as_mut_ptr(),
                &raw mut out_len,
                m.as_ptr(),
                m.len(),
            )
        })?;
        if out_len != MOD_SIZE {
            return Err(CryptoError::Internal);
        }
        Ok(Some(()))
    }

    #[inline(never)]
    fn oaep_decrypt(
        &self,
        _rng: &mut BoringSslRng,
        hash: TpmiAlgHash,
        label: &[u8],
        c: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<usize>, CryptoError> {
        let _err = ErrorGuard::new();
        if c >= &self.public.modulus {
            return Ok(None);
        }
        let md = hash_alg_to_md(hash)?;
        let mut ctx = oaep_ctx(&self.rsa, md, label, false)?;
        let mut out_len: usize = MOD_SIZE;
        // SAFETY: `ctx` is an initialized OAEP decrypt context for a `MOD_SIZE`
        // RSA key, `out` has capacity `out_len = MOD_SIZE`, and `c` is valid
        // for `MOD_SIZE` reads.
        let ok = unsafe {
            bssl_sys::EVP_PKEY_decrypt(
                ctx.as_mut_ptr(),
                out.as_mut_ptr(),
                &raw mut out_len,
                c.as_ptr(),
                MOD_SIZE,
            )
        };
        // `c < n`, so only invalid padding can fail.
        if ok != 1 {
            return Ok(None);
        }
        if out_len > MOD_SIZE {
            return Err(CryptoError::Internal);
        }
        Ok(Some(out_len))
    }

    #[inline(never)]
    fn rsaes_encrypt(
        public: &Self::PublicKey,
        _rng: &mut BoringSslRng,
        m: &[u8],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        // `RSAES-PKCS1-v1_5` requires at least 11 bytes of padding.
        if m.len() > MOD_SIZE - 11 {
            return Ok(None);
        }
        // The padding comes from BoringSSL's system RNG.
        public
            .encrypt(bssl_sys::RSA_PKCS1_PADDING, m, out)
            .map(Some)
    }

    #[inline(never)]
    fn rsaes_decrypt(
        &self,
        _rng: &mut BoringSslRng,
        c: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<usize>, CryptoError> {
        if c >= &self.public.modulus {
            return Ok(None);
        }
        self.decrypt(bssl_sys::RSA_PKCS1_PADDING, c, out)
    }

    #[inline(never)]
    fn rsassa_sign(
        &self,
        _rng: &mut BoringSslRng,
        digest: TpmtHa<'_>,
        out: &mut [u8; MOD_SIZE],
    ) -> Result<(), CryptoError> {
        let _err = ErrorGuard::new();
        let bytes = digest.digest();
        let md = hash_alg_to_md(digest.hash_alg())?;
        // SAFETY: `md` is a valid static `EVP_MD` descriptor from `hash_alg_to_md`.
        let nid = unsafe { bssl_sys::EVP_MD_type(md) };
        let mut out_len: c_uint = 0;
        // SAFETY: `bytes` is valid for reads, `out` has capacity `MOD_SIZE`
        // matching `self.rsa`, `out_len` is valid for writes, and `self.rsa`
        // is a validated RSA private key.
        check(unsafe {
            bssl_sys::RSA_sign(
                nid,
                bytes.as_ptr(),
                bytes.len(),
                out.as_mut_ptr(),
                &raw mut out_len,
                self.rsa.as_ptr(),
            )
        })?;
        if out_len as usize != MOD_SIZE {
            return Err(CryptoError::Internal);
        }
        Ok(())
    }

    #[inline(never)]
    fn rsassa_verify(
        public: &Self::PublicKey,
        digest: TpmtHa<'_>,
        sig: &[u8; MOD_SIZE],
    ) -> Result<bool, CryptoError> {
        let _err = ErrorGuard::new();
        let bytes = digest.digest();
        let md = hash_alg_to_md(digest.hash_alg())?;
        // SAFETY: `md` is a valid static `EVP_MD` descriptor from `hash_alg_to_md`.
        let nid = unsafe { bssl_sys::EVP_MD_type(md) };
        // SAFETY: `bytes` and `sig` are valid for reads of their lengths and
        // `public.rsa` is a validated RSA public key.
        let ok = unsafe {
            bssl_sys::RSA_verify(
                nid,
                bytes.as_ptr(),
                bytes.len(),
                sig.as_ptr(),
                MOD_SIZE,
                public.rsa.as_ptr(),
            )
        };
        Ok(ok == 1)
    }

    #[inline(never)]
    fn rsapss_sign(
        &self,
        _rng: &mut BoringSslRng,
        digest: TpmtHa<'_>,
        out: &mut [u8; MOD_SIZE],
    ) -> Result<(), CryptoError> {
        let _err = ErrorGuard::new();
        let bytes = digest.digest();
        let md = hash_alg_to_md(digest.hash_alg())?;
        // The salt comes from BoringSSL's system RNG.
        // TPM 2.0 `PssEncode`: the largest salt length up to the digest
        // size (`emLen - hLen - 2` for small keys).
        let salt_len = bytes.len().min(MOD_SIZE - bytes.len() - 2);
        let mut out_len: usize = 0;
        // SAFETY: `self.rsa` is a validated RSA private key of size `MOD_SIZE`,
        // `out` has capacity `MOD_SIZE`, `out_len` is valid for writes,
        // `bytes` is valid for reads, and `md` is a valid static `EVP_MD`.
        check(unsafe {
            bssl_sys::RSA_sign_pss_mgf1(
                self.rsa.as_ptr(),
                &raw mut out_len,
                out.as_mut_ptr(),
                MOD_SIZE,
                bytes.as_ptr(),
                bytes.len(),
                md,
                md,
                salt_len as c_int,
            )
        })?;
        if out_len != MOD_SIZE {
            return Err(CryptoError::Internal);
        }
        Ok(())
    }

    #[inline(never)]
    fn rsapss_verify(
        public: &Self::PublicKey,
        digest: TpmtHa<'_>,
        sig: &[u8; MOD_SIZE],
    ) -> Result<bool, CryptoError> {
        let _err = ErrorGuard::new();
        let bytes = digest.digest();
        let md = hash_alg_to_md(digest.hash_alg())?;
        // TPM 2.0 `PssDecode`: accept any salt length.
        // SAFETY: `public.rsa` is a validated RSA public key of size
        // `MOD_SIZE`, `bytes` and `sig` are valid for reads of their lengths,
        // and `md` is a valid static `EVP_MD`.
        let ok = unsafe {
            bssl_sys::RSA_verify_pss_mgf1(
                public.rsa.as_ptr(),
                bytes.as_ptr(),
                bytes.len(),
                md,
                md,
                bssl_sys::RSA_PSS_SALTLEN_AUTO,
                sig.as_ptr(),
                MOD_SIZE,
            )
        };
        Ok(ok == 1)
    }
}

impl Rsa for BoringSsl {
    type Rsa1024 = BoringSslRsaPrivateKey<128, 64>;
    type Rsa2048 = BoringSslRsaPrivateKey<256, 128>;
    type Rsa3072 = BoringSslRsaPrivateKey<384, 192>;
    type Rsa4096 = BoringSslRsaPrivateKey<512, 256>;
}

#[cfg(all(test, not(docsrs)))]
mod tests {
    use super::*;

    #[test]
    fn failed_rsaes_decrypt_leaves_error_queue_clean() {
        let mut rng = BoringSslRng;
        let key = BoringSslRsaPrivateKey::<128, 64>::generate(&mut rng, 65537).unwrap();
        let bad_ct = [0u8; 128];
        let mut out = [0u8; 128];
        // SAFETY: Clearing the thread-local error queue before asserting.
        unsafe { bssl_sys::ERR_clear_error() };
        assert_eq!(key.rsaes_decrypt(&mut rng, &bad_ct, &mut out), Ok(None));
        // SAFETY: Peeking the thread-local error queue is always safe.
        assert_eq!(unsafe { bssl_sys::ERR_peek_error() }, 0);
    }
}
