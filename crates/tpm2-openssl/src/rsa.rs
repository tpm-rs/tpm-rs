use openssl::bn::{BigNum, BigNumContext, BigNumContextRef, BigNumRef};
use openssl::error::ErrorStack;
use openssl::md::{Md, MdRef};
use openssl::pkey::{PKey, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::{Padding, Rsa as OsRsa};
use openssl::sign::RsaPssSaltlen;
use tpm2::{
    Alg, TpmiAlgHash, TpmtHa,
    crypto::{
        CryptoError, Rng,
        backend::{PrivateKey, Rsa, RsaKey},
    },
};

use crate::OpensslBackend;
use crate::rng::{OpensslDrbg, OpensslRng};
use crate::sys::{RSA_PKCS1_NO_IMPLICIT_REJECT_PADDING, RSA_PSS_SALTLEN_AUTO};

/// Returns the OpenSSL digest for `alg`.
fn md(alg: TpmiAlgHash) -> Result<&'static MdRef, CryptoError> {
    match Alg::from(alg) {
        Alg::SHA1 => Ok(Md::sha1()),
        Alg::SHA256 => Ok(Md::sha256()),
        Alg::SHA384 => Ok(Md::sha384()),
        Alg::SHA512 => Ok(Md::sha512()),
        Alg::SM3_256 => Ok(Md::sm3()),
        Alg::SHA3_256 => Ok(Md::sha3_256()),
        Alg::SHA3_384 => Ok(Md::sha3_384()),
        Alg::SHA3_512 => Ok(Md::sha3_512()),
        _ => Err(CryptoError::Unsupported),
    }
}

/// Copies the result `res` of decrypting into `buf` to `out`, then zeroes
/// `buf`. Errors in `res` are `c >= n` or invalid padding.
fn decrypt_result<const MOD_SIZE: usize>(
    res: Result<usize, openssl::error::ErrorStack>,
    buf: &mut [u8],
    out: &mut [u8; MOD_SIZE],
) -> Result<Option<usize>, CryptoError> {
    let res = match res {
        Ok(len) if len <= MOD_SIZE => {
            out[..len].copy_from_slice(&buf[..len]);
            Ok(Some(len))
        }
        Ok(_) => Err(CryptoError::Internal),
        Err(_) => Ok(None),
    };
    buf.fill(0);
    res
}

/// Configures `pctx` (initialized for encryption or decryption) for
/// `RSAES-OAEP` with `hash` and `label`.
fn set_oaep<T>(pctx: &mut PkeyCtx<T>, hash: TpmiAlgHash, label: &[u8]) -> Result<(), CryptoError> {
    let md = md(hash)?;
    pctx.set_rsa_padding(Padding::PKCS1_OAEP)
        .map_err(|_| CryptoError::Internal)?;
    pctx.set_rsa_oaep_md(md)
        .map_err(|_| CryptoError::Internal)?;
    pctx.set_rsa_mgf1_md(md)
        .map_err(|_| CryptoError::Internal)?;
    if !label.is_empty() {
        pctx.set_rsa_oaep_label(label)
            .map_err(|_| CryptoError::Internal)?;
    }
    Ok(())
}

fn internal(_: ErrorStack) -> CryptoError {
    CryptoError::Internal
}

/// Generates a `PRIME_SIZE`-byte prime `p` with `gcd(e, p - 1) == 1` from
/// `rng`: random candidates with their top two bits (so `p * q` has its top bit
/// set) and low bit set are drawn until one passes OpenSSL's primality test
/// (trial division and the default number of Miller-Rabin rounds).
fn generate_prime<const PRIME_SIZE: usize>(
    rng: &mut impl Rng,
    e: &BigNumRef,
    ctx: &mut BigNumContextRef,
) -> Result<BigNum, CryptoError> {
    let one = BigNum::from_u32(1).map_err(internal)?;
    let (mut p1, mut gcd) = (
        BigNum::new().map_err(internal)?,
        BigNum::new().map_err(internal)?,
    );
    let mut bytes = [0u8; PRIME_SIZE];
    loop {
        rng.fill_bytes(&mut bytes)?;
        bytes[0] |= 0xc0;
        bytes[PRIME_SIZE - 1] |= 1;
        let p = BigNum::from_slice(&bytes).map_err(internal)?;
        if !p.is_prime_fasttest(0, ctx, true).map_err(internal)? {
            continue;
        }
        p1.checked_sub(&p, &one).map_err(internal)?;
        gcd.gcd(e, &p1, ctx).map_err(internal)?;
        if gcd == one {
            bytes.fill(0);
            return Ok(p);
        }
    }
}

/// Returns the RSA private key with primes `p` and `q` and public exponent `e`
/// (with `d = e^-1 mod lcm(p - 1, q - 1)`), or `None` if `e` or `q` isn't
/// invertible (mod `lcm(p - 1, q - 1)` and `p` respectively).
fn private_key_from_primes(
    p: BigNum,
    q: BigNum,
    e: BigNum,
    ctx: &mut BigNumContextRef,
) -> Result<Option<OsRsa<Private>>, CryptoError> {
    let one = BigNum::from_u32(1).map_err(internal)?;
    let new = || BigNum::new().map_err(internal);
    let (mut n, mut p1, mut q1, mut gcd, mut phi) = (new()?, new()?, new()?, new()?, new()?);
    let (mut lcm, mut d, mut dmp1, mut dmq1, mut iqmp) = (new()?, new()?, new()?, new()?, new()?);
    n.checked_mul(&p, &q, ctx).map_err(internal)?;
    p1.checked_sub(&p, &one).map_err(internal)?;
    q1.checked_sub(&q, &one).map_err(internal)?;
    gcd.gcd(&p1, &q1, ctx).map_err(internal)?;
    phi.checked_mul(&p1, &q1, ctx).map_err(internal)?;
    lcm.checked_div(&phi, &gcd, ctx).map_err(internal)?;
    if d.mod_inverse(&e, &lcm, ctx).is_err() || iqmp.mod_inverse(&q, &p, ctx).is_err() {
        return Ok(None);
    }
    dmp1.nnmod(&d, &p1, ctx).map_err(internal)?;
    dmq1.nnmod(&d, &q1, ctx).map_err(internal)?;
    let key = OsRsa::from_private_components(n, e, d, p, q, dmp1, dmq1, iqmp).map_err(internal)?;
    Ok(Some(key))
}
/// RSA private key with a `MOD_SIZE`-byte modulus (and `PRIME_SIZE`-byte primes).
pub struct OpensslRsaKey<const MOD_SIZE: usize, const PRIME_SIZE: usize> {
    pub priv_key: OsRsa<Private>,
    pub pub_key: OsRsa<Public>,
}

impl<const MOD_SIZE: usize, const PRIME_SIZE: usize> OpensslRsaKey<MOD_SIZE, PRIME_SIZE> {
    /// Signs `digest` with `RSASSA-PKCS1-v1_5` or (if `pss`) `RSASSA-PSS`.
    fn sign_digest(
        &self,
        pss: bool,
        digest: TpmtHa<'_>,
        out: &mut [u8; MOD_SIZE],
    ) -> Result<(), CryptoError> {
        let md = md(digest.hash_alg())?;
        let pkey = PKey::from_rsa(self.priv_key.clone()).map_err(|_| CryptoError::Internal)?;
        let mut pctx = PkeyCtx::new(&pkey).map_err(|_| CryptoError::Internal)?;
        pctx.sign_init().map_err(|_| CryptoError::Internal)?;
        if pss {
            // TPM 2.0 PssEncode: the largest salt up to the digest size.
            let Some(max_salt) = MOD_SIZE.checked_sub(md.size() + 2) else {
                return Err(CryptoError::Unsupported);
            };
            let salt_len = max_salt.min(md.size());
            pctx.set_rsa_padding(Padding::PKCS1_PSS)
                .map_err(|_| CryptoError::Internal)?;
            pctx.set_rsa_mgf1_md(md)
                .map_err(|_| CryptoError::Internal)?;
            pctx.set_rsa_pss_saltlen(RsaPssSaltlen::custom(salt_len as i32))
                .map_err(|_| CryptoError::Internal)?;
        } else {
            pctx.set_rsa_padding(Padding::PKCS1)
                .map_err(|_| CryptoError::Internal)?;
        }
        pctx.set_signature_md(md)
            .map_err(|_| CryptoError::Internal)?;
        let len = pctx
            .sign(digest.digest(), Some(out))
            .map_err(|_| CryptoError::Internal)?;
        if len != MOD_SIZE {
            return Err(CryptoError::Internal);
        }
        Ok(())
    }

    /// Verifies `sig` over `digest` under `public` with
    /// `RSASSA-PKCS1-v1_5` or (if `pss`) `RSASSA-PSS`.
    fn verify_digest(
        public: &OsRsa<Public>,
        pss: bool,
        digest: TpmtHa<'_>,
        sig: &[u8; MOD_SIZE],
    ) -> Result<bool, CryptoError> {
        let md = md(digest.hash_alg())?;
        let pkey = PKey::from_rsa(public.clone()).map_err(|_| CryptoError::Internal)?;
        let mut pctx = PkeyCtx::new(&pkey).map_err(|_| CryptoError::Internal)?;
        pctx.verify_init().map_err(|_| CryptoError::Internal)?;
        if pss {
            // TPM 2.0 PssDecode: accept any salt length.
            pctx.set_rsa_padding(Padding::PKCS1_PSS)
                .map_err(|_| CryptoError::Internal)?;
            pctx.set_rsa_mgf1_md(md)
                .map_err(|_| CryptoError::Internal)?;
            pctx.set_rsa_pss_saltlen(RsaPssSaltlen::custom(RSA_PSS_SALTLEN_AUTO))
                .map_err(|_| CryptoError::Internal)?;
        } else {
            pctx.set_rsa_padding(Padding::PKCS1)
                .map_err(|_| CryptoError::Internal)?;
        }
        pctx.set_signature_md(md)
            .map_err(|_| CryptoError::Internal)?;
        // Invalid signatures (including `sig >= n`) are errors.
        Ok(pctx.verify(digest.digest(), sig).unwrap_or(false))
    }
}

impl<const MOD_SIZE: usize, const PRIME_SIZE: usize>
    PrivateKey<MOD_SIZE, PRIME_SIZE, OpensslBackend, u32> for OpensslRsaKey<MOD_SIZE, PRIME_SIZE>
{
    type PublicKey = OsRsa<Public>;

    fn load_public(
        exponent: u32,
        modulus: &[u8; MOD_SIZE],
    ) -> Result<Option<Self::PublicKey>, CryptoError> {
        // Per TPM 2.0 Part 1, the modulus has its top bit set and is odd.
        if modulus[0] & 0x80 == 0 || modulus[MOD_SIZE - 1] & 1 == 0 {
            return Ok(None);
        }
        let n = BigNum::from_slice(modulus).map_err(|_| CryptoError::Internal)?;
        let e = BigNum::from_u32(exponent).map_err(|_| CryptoError::Internal)?;
        Ok(OsRsa::from_public_components(n, e).ok())
    }

    fn store_public(public: &Self::PublicKey, out: &mut [u8; MOD_SIZE]) -> Result<(), CryptoError> {
        let n_bytes = public.n().to_vec();
        if n_bytes.len() > MOD_SIZE {
            return Err(CryptoError::Internal);
        }
        out.fill(0);
        out[MOD_SIZE - n_bytes.len()..].copy_from_slice(&n_bytes);
        Ok(())
    }

    fn load(
        public: Self::PublicKey,
        prime_p: &[u8; PRIME_SIZE],
    ) -> Result<Option<Self>, CryptoError> {
        let mut ctx = BigNumContext::new().map_err(internal)?;
        let p = BigNum::from_slice(prime_p).map_err(internal)?;
        let one = BigNum::from_u32(1).map_err(internal)?;
        // Reject `p <= 1` (including `p == 0`, which would otherwise trigger an
        // OpenSSL `div by zero` error mapped to `CryptoError::Internal` and
        // sticky `TPM_RC_FAILURE`).
        if p <= one {
            return Ok(None);
        }
        let e = public.e().to_owned().map_err(internal)?;
        let (mut q, mut rem) = (
            BigNum::new().map_err(internal)?,
            BigNum::new().map_err(internal)?,
        );
        q.div_rem(&mut rem, public.n(), &p, &mut ctx)
            .map_err(internal)?;
        if rem.num_bits() != 0 || q <= one {
            return Ok(None);
        }
        // TPM 2.0 Part 1 §43.1: `floor(log2(p^2)) == floor(log2(q^2)) == k - 1`.
        let mod_bits = (MOD_SIZE * 8) as i32;
        let (mut p_sq, mut q_sq) = (
            BigNum::new().map_err(internal)?,
            BigNum::new().map_err(internal)?,
        );
        p_sq.checked_mul(&p, &p, &mut ctx).map_err(internal)?;
        q_sq.checked_mul(&q, &q, &mut ctx).map_err(internal)?;
        if p_sq.num_bits() != mod_bits || q_sq.num_bits() != mod_bits {
            return Ok(None);
        }
        let Some(priv_key) = private_key_from_primes(p, q, e, &mut ctx)? else {
            return Ok(None);
        };

        if !matches!(priv_key.check_key(), Ok(true)) {
            return Ok(None);
        }

        Ok(Some(Self {
            priv_key,
            pub_key: public,
        }))
    }

    fn generate(rng: &mut OpensslRng, exponent: u32) -> Result<Self, CryptoError> {
        Self::generate_with(rng, exponent)
    }

    fn generate_deterministic(drbg: &mut OpensslDrbg, exponent: u32) -> Result<Self, CryptoError> {
        Self::generate_with(drbg, exponent)
    }

    fn as_public(&self) -> &Self::PublicKey {
        &self.pub_key
    }

    fn store(&self, out: &mut [u8; PRIME_SIZE]) -> Result<(), CryptoError> {
        let p_bytes = self.priv_key.p().unwrap().to_vec();
        if p_bytes.len() > PRIME_SIZE {
            return Err(CryptoError::Internal);
        }
        out.fill(0);
        out[PRIME_SIZE - p_bytes.len()..].copy_from_slice(&p_bytes);
        Ok(())
    }
}

impl<const MOD_SIZE: usize, const PRIME_SIZE: usize> OpensslRsaKey<MOD_SIZE, PRIME_SIZE> {
    fn generate_with(rng: &mut impl Rng, exponent: u32) -> Result<Self, CryptoError> {
        let mut ctx = BigNumContext::new().map_err(internal)?;
        let e = BigNum::from_u32(exponent).map_err(internal)?;
        let p = generate_prime::<PRIME_SIZE>(rng, &e, &mut ctx)?;
        // FIPS 186-5, Appendix A.1.3: `|p - q| > 2^(nlen/2 - 100)`.
        let q = loop {
            let q = generate_prime::<PRIME_SIZE>(rng, &e, &mut ctx)?;
            let mut diff = BigNum::new().map_err(internal)?;
            diff.checked_sub(&p, &q).map_err(internal)?;
            if diff.num_bits() > (PRIME_SIZE * 8 - 100) as i32 {
                break q;
            }
        };
        let priv_key = private_key_from_primes(p, q, e, &mut ctx)?.ok_or(CryptoError::Internal)?;
        let n = priv_key.n().to_owned().map_err(internal)?;
        let e = priv_key.e().to_owned().map_err(internal)?;
        let pub_key = OsRsa::from_public_components(n, e).map_err(internal)?;
        Ok(Self { priv_key, pub_key })
    }
}

impl<const MOD_SIZE: usize, const PRIME_SIZE: usize> RsaKey<MOD_SIZE, PRIME_SIZE, OpensslBackend>
    for OpensslRsaKey<MOD_SIZE, PRIME_SIZE>
{
    fn exponent(public: &Self::PublicKey) -> u32 {
        let e_bytes = public.e().to_vec();
        let mut e = 0u32;
        for &b in &e_bytes {
            e = (e << 8) | (b as u32);
        }
        e
    }

    fn raw_encrypt(
        public: &Self::PublicKey,
        m: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        match public.public_encrypt(m, out, Padding::NONE) {
            Ok(len) if len == MOD_SIZE => Ok(Some(())),
            Ok(_) => Err(CryptoError::Internal),
            // `m >= n`
            Err(_) => Ok(None),
        }
    }

    fn raw_decrypt(
        &self,
        _rng: &mut OpensslRng,
        c: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        match self.priv_key.private_decrypt(c, out, Padding::NONE) {
            Ok(len) if len == MOD_SIZE => Ok(Some(())),
            Ok(_) => {
                out.fill(0);
                Err(CryptoError::Internal)
            }
            // `c >= n`
            Err(_) => Ok(None),
        }
    }

    fn oaep_encrypt(
        public: &Self::PublicKey,
        _rng: &mut OpensslRng,
        hash: TpmiAlgHash,
        label: &[u8],
        m: &[u8],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        if m.len() + 2 * md(hash)?.size() + 2 > MOD_SIZE {
            return Ok(None);
        }
        let pkey = PKey::from_rsa(public.clone()).map_err(|_| CryptoError::Internal)?;
        let mut pctx = PkeyCtx::new(&pkey).map_err(|_| CryptoError::Internal)?;
        pctx.encrypt_init().map_err(|_| CryptoError::Internal)?;
        set_oaep(&mut pctx, hash, label)?;
        let len = pctx
            .encrypt(m, Some(out))
            .map_err(|_| CryptoError::Internal)?;
        if len != MOD_SIZE {
            return Err(CryptoError::Internal);
        }
        Ok(Some(()))
    }

    fn oaep_decrypt(
        &self,
        _rng: &mut OpensslRng,
        hash: TpmiAlgHash,
        label: &[u8],
        c: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<usize>, CryptoError> {
        let pkey = PKey::from_rsa(self.priv_key.clone()).map_err(|_| CryptoError::Internal)?;
        let mut pctx = PkeyCtx::new(&pkey).map_err(|_| CryptoError::Internal)?;
        pctx.decrypt_init().map_err(|_| CryptoError::Internal)?;
        set_oaep(&mut pctx, hash, label)?;
        let mut buf = vec![0u8; MOD_SIZE];
        let res = pctx.decrypt(c, Some(&mut buf));
        decrypt_result(res, &mut buf, out)
    }

    fn rsaes_encrypt(
        public: &Self::PublicKey,
        _rng: &mut OpensslRng,
        m: &[u8],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        if m.len() > MOD_SIZE - 11 {
            return Ok(None);
        }
        let len = public
            .public_encrypt(m, out, Padding::PKCS1)
            .map_err(|_| CryptoError::Internal)?;
        if len != MOD_SIZE {
            return Err(CryptoError::Internal);
        }
        Ok(Some(()))
    }

    fn rsaes_decrypt(
        &self,
        _rng: &mut OpensslRng,
        c: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<usize>, CryptoError> {
        let mut buf = vec![0u8; MOD_SIZE];
        let res = self.priv_key.private_decrypt(
            c,
            &mut buf,
            Padding::from_raw(RSA_PKCS1_NO_IMPLICIT_REJECT_PADDING),
        );
        decrypt_result(res, &mut buf, out)
    }

    fn rsassa_sign(
        &self,
        _rng: &mut OpensslRng,
        digest: TpmtHa<'_>,
        out: &mut [u8; MOD_SIZE],
    ) -> Result<(), CryptoError> {
        self.sign_digest(false, digest, out)
    }

    fn rsassa_verify(
        public: &Self::PublicKey,
        digest: TpmtHa<'_>,
        sig: &[u8; MOD_SIZE],
    ) -> Result<bool, CryptoError> {
        Self::verify_digest(public, false, digest, sig)
    }

    fn rsapss_sign(
        &self,
        _rng: &mut OpensslRng,
        digest: TpmtHa<'_>,
        out: &mut [u8; MOD_SIZE],
    ) -> Result<(), CryptoError> {
        self.sign_digest(true, digest, out)
    }

    fn rsapss_verify(
        public: &Self::PublicKey,
        digest: TpmtHa<'_>,
        sig: &[u8; MOD_SIZE],
    ) -> Result<bool, CryptoError> {
        Self::verify_digest(public, true, digest, sig)
    }

    fn store_crt(&self, out: &mut [[u8; PRIME_SIZE]; 5]) -> Result<(), CryptoError> {
        let write_bn = |bn: &BigNumRef, dst: &mut [u8; PRIME_SIZE]| -> Result<(), CryptoError> {
            let bytes = bn.to_vec();
            if bytes.len() > PRIME_SIZE {
                return Err(CryptoError::Internal);
            }
            dst.fill(0);
            dst[PRIME_SIZE - bytes.len()..].copy_from_slice(&bytes);
            Ok(())
        };
        let p = self.priv_key.p().ok_or(CryptoError::Internal)?;
        let q = self.priv_key.q().ok_or(CryptoError::Internal)?;
        let dmp1 = self.priv_key.dmp1().ok_or(CryptoError::Internal)?;
        let dmq1 = self.priv_key.dmq1().ok_or(CryptoError::Internal)?;
        if p >= q {
            let iqmp = self.priv_key.iqmp().ok_or(CryptoError::Internal)?;
            write_bn(p, &mut out[0])?;
            write_bn(q, &mut out[1])?;
            write_bn(dmp1, &mut out[2])?;
            write_bn(dmq1, &mut out[3])?;
            write_bn(iqmp, &mut out[4])?;
        } else {
            let mut ctx = BigNumContext::new().map_err(internal)?;
            let mut qinv = BigNum::new().map_err(internal)?;
            qinv.mod_inverse(p, q, &mut ctx).map_err(internal)?;
            write_bn(q, &mut out[0])?;
            write_bn(p, &mut out[1])?;
            write_bn(dmq1, &mut out[2])?;
            write_bn(dmp1, &mut out[3])?;
            write_bn(&qinv, &mut out[4])?;
        }
        Ok(())
    }
}

impl Rsa for super::OpensslBackend {
    type Rsa1024 = OpensslRsaKey<128, 64>;
    type Rsa2048 = OpensslRsaKey<256, 128>;
    type Rsa3072 = OpensslRsaKey<384, 192>;
    type Rsa4096 = OpensslRsaKey<512, 256>;
}
