extern crate alloc;
use alloc::vec::Vec;

use rsa::{
    BoxedUint, Oaep, Pkcs1v15Encrypt, Pkcs1v15Sign, PrivateKey as RsaPrivateKey, Pss,
    PublicKey as RsaPublicKey,
    hazmat::{rsa_decrypt_and_check, rsa_encrypt},
    traits::{PrivateKeyParts, PublicKeyParts},
};
use sha2::digest::Digest as _;
use tpm2::{
    Alg, TpmiAlgHash, TpmtHa,
    crypto::{
        CryptoError,
        backend::{PrivateKey, Random, RsaKey},
    },
};
use zeroize::{Zeroize, Zeroizing};

use crate::RustCrypto;

/// RSA private key with a `MOD_SIZE`-byte modulus and `PRIME_SIZE`-byte primes.
pub struct RsaKeyPair<const MOD_SIZE: usize, const PRIME_SIZE: usize>(RsaPrivateKey);

macro_rules! with_digest {
    ($alg:expr, |$d:ident| $body:expr) => {
        match Alg::from($alg) {
            Alg::SHA1 => {
                type $d = sha1::Sha1;
                $body
            }
            Alg::SHA256 => {
                type $d = sha2::Sha256;
                $body
            }
            Alg::SHA384 => {
                type $d = sha2::Sha384;
                $body
            }
            Alg::SHA512 => {
                type $d = sha2::Sha512;
                $body
            }
            Alg::SM3_256 => {
                type $d = sm3::Sm3;
                $body
            }
            Alg::SHA3_256 => {
                type $d = sha3::Sha3_256;
                $body
            }
            Alg::SHA3_384 => {
                type $d = sha3::Sha3_384;
                $body
            }
            Alg::SHA3_512 => {
                type $d = sha3::Sha3_512;
                $body
            }
            _ => return Err(CryptoError::Unsupported),
        }
    };
}

/// DER `DigestInfo` prefix for `RSASSA-PKCS1-v1_5`, matching `MakeDerTag` in
/// the TPM 2.0 reference implementation.
fn digest_info_prefix(alg: TpmiAlgHash) -> Result<&'static [u8], CryptoError> {
    match Alg::from(alg) {
        Alg::SHA1 => Ok(&[
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
            0x14,
        ]),
        Alg::SHA256 => Ok(&[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ]),
        Alg::SHA384 => Ok(&[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ]),
        Alg::SHA512 => Ok(&[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ]),
        Alg::SM3_256 => Ok(&[
            0x30, 0x30, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01, 0x83, 0x11,
            0x05, 0x00, 0x04, 0x20,
        ]),
        Alg::SHA3_256 => Ok(&[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x08, 0x05, 0x00, 0x04, 0x20,
        ]),
        Alg::SHA3_384 => Ok(&[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x09, 0x05, 0x00, 0x04, 0x30,
        ]),
        Alg::SHA3_512 => Ok(&[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x0a, 0x05, 0x00, 0x04, 0x40,
        ]),
        _ => Err(CryptoError::Unsupported),
    }
}

/// Builds the `rsa` crate's OAEP padding for `D` and the TPM label `L` (`label_bytes`).
fn oaep<D: sha2::digest::Digest + sha2::digest::FixedOutputReset>(label_bytes: &[u8]) -> Oaep<D> {
    if label_bytes.is_empty() {
        Oaep::<D>::new()
    } else {
        Oaep::<D>::new_with_label(label_bytes)
    }
}

/// Writes the big-endian `value` into `out`, left-padded with zeros, using
/// fixed-width serialization so secret values' leading-zero count does not
/// affect control flow or memory access patterns.
fn write_be<const N: usize>(value: &BoxedUint, out: &mut [u8; N]) -> Result<(), CryptoError> {
    let mut bytes = value.to_be_bytes();
    let res = if bytes.len() <= N {
        out.fill(0);
        out[N - bytes.len()..].copy_from_slice(&bytes);
        Ok(())
    } else {
        let excess = bytes.len() - N;
        let overflow = bytes[..excess].iter().fold(0u8, |acc, &b| acc | b);
        if overflow != 0 {
            Err(CryptoError::Internal)
        } else {
            out.copy_from_slice(&bytes[excess..]);
            Ok(())
        }
    };
    bytes[..].zeroize();
    res
}

/// Copies an `rsa` crate ciphertext into `out`, mapping a too-long message to
/// `Ok(None)`.
fn write_ct<const N: usize>(
    ct: rsa::Result<Vec<u8>>,
    out: &mut [u8; N],
) -> Result<Option<()>, CryptoError> {
    match ct {
        Ok(ct) if ct.len() == N => {
            out.copy_from_slice(&ct);
            Ok(Some(()))
        }
        Ok(_) => Err(CryptoError::Internal),
        Err(rsa::Error::MessageTooLong) => Ok(None),
        Err(_) => Err(CryptoError::Internal),
    }
}

/// Copies an `rsa` crate plaintext into `out`, mapping a decryption error to
/// `Ok(None)`.
fn write_pt<const N: usize>(
    pt: rsa::Result<Vec<u8>>,
    out: &mut [u8; N],
) -> Result<Option<usize>, CryptoError> {
    let Ok(mut pt) = pt else {
        return Ok(None);
    };
    let res = match out.get_mut(..pt.len()) {
        Some(dst) => {
            dst.copy_from_slice(&pt);
            Ok(Some(pt.len()))
        }
        None => Err(CryptoError::Internal),
    };
    pt.as_mut_slice().zeroize();
    res
}

/// Copies an `rsa` crate signature into `out`.
fn write_sig<const N: usize>(
    sig: rsa::Result<Vec<u8>>,
    out: &mut [u8; N],
) -> Result<(), CryptoError> {
    let sig = sig.map_err(|_| CryptoError::Internal)?;
    if sig.len() != N {
        return Err(CryptoError::Internal);
    }
    out.copy_from_slice(&sig);
    Ok(())
}

/// Builds the `RSASSA-PKCS1-v1_5` padding for `digest`.
fn pkcs1v15_sign(digest: TpmtHa<'_>) -> Result<Pkcs1v15Sign, CryptoError> {
    Ok(Pkcs1v15Sign {
        hash_len: Some(digest.digest().len()),
        prefix: digest_info_prefix(digest.hash_alg())?.into(),
    })
}

/// Verifies that `prime` satisfies TPM 2.0 Part 1 §43.1: odd, full `PRIME_SIZE`
/// bit width, and `bits(prime^2) == MOD_SIZE * 8`.
fn prime_satisfies_part1_43_1<const MOD_SIZE: usize, const PRIME_SIZE: usize>(
    prime: &BoxedUint,
) -> bool {
    let mut p_bytes = Zeroizing::new([0u8; PRIME_SIZE]);
    if write_be(prime, &mut p_bytes).is_err() {
        return false;
    }
    if p_bytes[0] & 0x80 == 0 || p_bytes[PRIME_SIZE - 1] & 1 == 0 {
        return false;
    }
    let n_bits = (MOD_SIZE * 8) as u32;
    let mut p_padded = Zeroizing::new([0u8; MOD_SIZE]);
    p_padded[MOD_SIZE - PRIME_SIZE..].copy_from_slice(&*p_bytes);
    let Ok(p_wide) = BoxedUint::from_be_slice(&*p_padded, n_bits).map(Zeroizing::new) else {
        return false;
    };
    p_wide
        .checked_mul(&*p_wide)
        .into_option()
        .is_some_and(|sq| Zeroizing::new(sq).bit_width() == n_bits)
}

/// Generates an RSA key pair whose primes both satisfy TPM 2.0 Part 1 §43.1
/// (`bits(p^2) == bits(q^2) == bits(n)`), retrying if the underlying `rsa`
/// crate draws a prime smaller than `sqrt(2) * 2^(k/2 - 1)`.
fn generate_tpm_rsa<const MOD_SIZE: usize, const PRIME_SIZE: usize>(
    mut gen_once: impl FnMut() -> rsa::Result<RsaPrivateKey>,
) -> Result<RsaPrivateKey, CryptoError> {
    const MAX_ATTEMPTS: usize = 64;
    for _ in 0..MAX_ATTEMPTS {
        let key = gen_once().map_err(|_| CryptoError::Internal)?;
        let primes = key.primes();
        if primes.len() == 2
            && prime_satisfies_part1_43_1::<MOD_SIZE, PRIME_SIZE>(&primes[0])
            && prime_satisfies_part1_43_1::<MOD_SIZE, PRIME_SIZE>(&primes[1])
        {
            return Ok(key);
        }
    }
    Err(CryptoError::Internal)
}

impl<const MOD_SIZE: usize, const PRIME_SIZE: usize>
    PrivateKey<MOD_SIZE, PRIME_SIZE, RustCrypto, u32> for RsaKeyPair<MOD_SIZE, PRIME_SIZE>
{
    type PublicKey = RsaPublicKey;

    fn generate(rng: &mut <RustCrypto as Random>::Rng, exponent: u32) -> Result<Self, CryptoError> {
        generate_tpm_rsa::<MOD_SIZE, PRIME_SIZE>(|| {
            RsaPrivateKey::new_with_exp(&mut rng.0, MOD_SIZE * 8, BoxedUint::from(exponent))
        })
        .map(Self)
    }

    fn generate_deterministic(
        drbg: &mut <RustCrypto as Random>::Drbg,
        exponent: u32,
    ) -> Result<Self, CryptoError> {
        generate_tpm_rsa::<MOD_SIZE, PRIME_SIZE>(|| {
            RsaPrivateKey::new_with_exp(&mut drbg.0, MOD_SIZE * 8, BoxedUint::from(exponent))
        })
        .map(Self)
    }

    fn load_public(
        exponent: u32,
        modulus: &[u8; MOD_SIZE],
    ) -> Result<Option<Self::PublicKey>, CryptoError> {
        // Per TPM 2.0 Part 1, the modulus has its top bit set and is odd.
        if modulus[0] & 0x80 == 0 || modulus[MOD_SIZE - 1] & 1 == 0 {
            return Ok(None);
        }
        let Ok(n) = BoxedUint::from_be_slice(modulus, (MOD_SIZE * 8) as u32) else {
            return Ok(None);
        };
        let e = BoxedUint::from(exponent);
        Ok(RsaPublicKey::new(n, e).ok())
    }

    fn store_public(public: &Self::PublicKey, out: &mut [u8; MOD_SIZE]) -> Result<(), CryptoError> {
        write_be(public.n(), out)
    }

    fn load(
        public: Self::PublicKey,
        prime_p: &[u8; PRIME_SIZE],
    ) -> Result<Option<Self>, CryptoError> {
        // Per TPM 2.0 Part 1 §43.1, both primes must be odd, have full half-key
        // bit width, and satisfy `bits(P^2) == bits(N)` and `bits(Q^2) == bits(N)`.
        if prime_p[0] & 0x80 == 0 || prime_p[PRIME_SIZE - 1] & 1 == 0 {
            return Ok(None);
        }
        let n_bits = (MOD_SIZE * 8) as u32;
        let mut p_padded = Zeroizing::new([0u8; MOD_SIZE]);
        p_padded[MOD_SIZE - PRIME_SIZE..].copy_from_slice(prime_p);
        let Ok(p_wide) = BoxedUint::from_be_slice(&*p_padded, n_bits).map(Zeroizing::new) else {
            return Ok(None);
        };
        let Some(p_sq) = p_wide
            .checked_mul(&*p_wide)
            .into_option()
            .map(Zeroizing::new)
        else {
            return Ok(None);
        };
        if p_sq.bit_width() != n_bits {
            return Ok(None);
        }

        let p = BoxedUint::from_be_slice(prime_p, (PRIME_SIZE * 8) as u32)
            .map_err(|_| CryptoError::Internal)?;
        if p <= BoxedUint::one() {
            return Ok(None);
        }
        let Some(q) = public.n().checked_div(&p).into_option() else {
            return Ok(None);
        };
        if q <= BoxedUint::one()
            || q.checked_mul(&p).into_option().as_ref() != Some(public.n().as_ref())
        {
            return Ok(None);
        }
        let Some(q_sq) = q.checked_mul(&q).into_option().map(Zeroizing::new) else {
            return Ok(None);
        };
        if q_sq.bit_width() != n_bits {
            return Ok(None);
        }
        let e = public.e().clone();

        Ok(RsaPrivateKey::from_p_q(p, q, e).ok().map(Self))
    }

    fn store(&self, out: &mut [u8; PRIME_SIZE]) -> Result<(), CryptoError> {
        let primes = self.0.primes();
        if primes.is_empty() {
            return Err(CryptoError::Internal);
        }
        write_be(&primes[0], out)
    }

    fn as_public(&self) -> &Self::PublicKey {
        self.0.as_ref()
    }
}

impl<const MOD_SIZE: usize, const PRIME_SIZE: usize> RsaKey<MOD_SIZE, PRIME_SIZE, RustCrypto>
    for RsaKeyPair<MOD_SIZE, PRIME_SIZE>
{
    fn exponent(public: &Self::PublicKey) -> u32 {
        let bytes = public.e().to_le_bytes();
        let mut arr = [0u8; 4];
        for (i, &b) in bytes.iter().take(4).enumerate() {
            arr[i] = b;
        }
        u32::from_le_bytes(arr)
    }

    fn raw_encrypt(
        public: &Self::PublicKey,
        m: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        let m = Zeroizing::new(
            BoxedUint::from_be_slice(m, (MOD_SIZE * 8) as u32)
                .map_err(|_| CryptoError::Internal)?,
        );
        if &*m >= public.n().as_ref() {
            return Ok(None);
        }
        let c = rsa_encrypt(public, &m).map_err(|_| CryptoError::Internal)?;
        write_be(&c, out)?;
        Ok(Some(()))
    }

    fn raw_decrypt(
        &self,
        rng: &mut <RustCrypto as Random>::Rng,
        c: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        let Ok(c) = BoxedUint::from_be_slice(c, self.0.n_bits_precision()) else {
            return Ok(None);
        };
        if c >= self.0.n().as_ref() {
            return Ok(None);
        }
        let m = Zeroizing::new(
            rsa_decrypt_and_check(&self.0, Some(&mut rng.0), &c)
                .map_err(|_| CryptoError::Internal)?,
        );
        write_be(&m, out)?;
        Ok(Some(()))
    }

    fn oaep_encrypt(
        public: &Self::PublicKey,
        rng: &mut <RustCrypto as Random>::Rng,
        hash: TpmiAlgHash,
        label: &[u8],
        m: &[u8],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        let ct = with_digest!(hash, |D| public.encrypt(&mut rng.0, oaep::<D>(label), m));
        write_ct(ct, out)
    }

    fn oaep_decrypt(
        &self,
        rng: &mut <RustCrypto as Random>::Rng,
        hash: TpmiAlgHash,
        label: &[u8],
        c: &[u8; MOD_SIZE],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<usize>, CryptoError> {
        let pt = with_digest!(hash, |D| self.0.decrypt_blinded(
            &mut rng.0,
            oaep::<D>(label),
            c
        ));
        write_pt(pt, out)
    }

    fn rsaes_encrypt(
        public: &Self::PublicKey,
        rng: &mut <RustCrypto as Random>::Rng,
        m: &[u8],
        out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<()>, CryptoError> {
        let ct = public.encrypt(&mut rng.0, Pkcs1v15Encrypt, m);
        write_ct(ct, out)
    }

    fn rsaes_decrypt(
        &self,
        _rng: &mut <RustCrypto as Random>::Rng,
        _c: &[u8; MOD_SIZE],
        _out: &mut [u8; MOD_SIZE],
    ) -> Result<Option<usize>, CryptoError> {
        // `rsa` 0.10 uses Marvin-attack implicit rejection for
        // `Pkcs1v15Encrypt`, returning a synthetic plaintext instead of an
        // error on invalid padding. TPM 2.0 Part 3 (`TPM2_RSA_Decrypt`)
        // requires explicit `TPM_RC_VALUE` rejection, so report the scheme as
        // unsupported rather than returning silent garbage.
        Err(CryptoError::Unsupported)
    }

    fn rsassa_sign(
        &self,
        rng: &mut <RustCrypto as Random>::Rng,
        digest: TpmtHa<'_>,
        out: &mut [u8; MOD_SIZE],
    ) -> Result<(), CryptoError> {
        let sig = self
            .0
            .sign_with_rng(&mut rng.0, pkcs1v15_sign(digest)?, digest.digest());
        write_sig(sig, out)
    }

    fn rsassa_verify(
        public: &Self::PublicKey,
        digest: TpmtHa<'_>,
        sig: &[u8; MOD_SIZE],
    ) -> Result<bool, CryptoError> {
        let padding = pkcs1v15_sign(digest)?;
        Ok(public.verify(padding, digest.digest(), sig).is_ok())
    }

    fn rsapss_sign(
        &self,
        rng: &mut <RustCrypto as Random>::Rng,
        digest: TpmtHa<'_>,
        out: &mut [u8; MOD_SIZE],
    ) -> Result<(), CryptoError> {
        let hashed = digest.digest();
        // TPM 2.0 `PssEncode`: the largest salt up to the digest size.
        let em_len = (self.0.n().bit_width() as usize - 1).div_ceil(8);
        let max_salt = em_len.checked_sub(hashed.len() + 2);
        let salt_len = max_salt.ok_or(CryptoError::Unsupported)?.min(hashed.len());
        let sig = with_digest!(digest.hash_alg(), |D| {
            let padding = Pss::<D>::new_blinded_with_salt(salt_len);
            self.0.sign_with_rng(&mut rng.0, padding, hashed)
        });
        write_sig(sig, out)
    }

    fn rsapss_verify(
        public: &Self::PublicKey,
        digest: TpmtHa<'_>,
        sig: &[u8; MOD_SIZE],
    ) -> Result<bool, CryptoError> {
        if BoxedUint::from_be_slice_vartime(sig) >= public.n().as_ref() {
            return Ok(false);
        }
        let res = with_digest!(digest.hash_alg(), |D| {
            let padding = Pss {
                blinded: false,
                digest: D::new(),
                salt_len: None,
            };
            public.verify(padding, digest.digest(), sig)
        });
        Ok(res.is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_be_fixed_width_preserves_leading_zeros_and_rejects_overflow() {
        let mut input = [0u8; 64];
        input[63] = 0x42;
        let small = BoxedUint::from_be_slice(&input, 512).unwrap();
        let mut out = [0xffu8; 64];
        write_be(&small, &mut out).unwrap();
        assert_eq!(out, input);

        // Wider BoxedUint whose high bytes are zero still fits into a smaller
        // output array without relying on variable-time trimming.
        let mut out_narrow = [0xffu8; 32];
        write_be(&small, &mut out_narrow).unwrap();
        let mut expected_narrow = [0u8; 32];
        expected_narrow[31] = 0x42;
        assert_eq!(out_narrow, expected_narrow);

        // Non-zero high byte beyond `N` is rejected with `CryptoError::Internal`.
        let mut wide_input = [0u8; 64];
        wide_input[0] = 0x01;
        let wide = BoxedUint::from_be_slice(&wide_input, 512).unwrap();
        assert_eq!(write_be(&wide, &mut out_narrow), Err(CryptoError::Internal));
    }
}
