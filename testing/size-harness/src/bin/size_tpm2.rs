//! Freestanding binary-size harness for the `tpm2` crate.
//!
//! Links representative structure/command marshaling and `tpm2::crypto` runtime
//! dispatch over an opaque `black_box` stub backend so `bloaty` measures pure
//! `tpm2` Flash and RAM usage across `v184` and `v185` feature profiles.

#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![forbid(unreachable_pub)]

use core::ffi::CStr;
use core::hint::black_box;
use core::panic::PanicInfo;

use tpm2::commands::{
    CreatePrimary, Decapsulate, Encapsulate, GetCapability, GetRandom, SignDigest,
    StartAuthSession, Startup, VerifyDigestSignature, responses,
};
use tpm2::crypto::{
    self, CipherInput, CmacContext, Crypto, CryptoError, Direction, Drbg, EccCoordBuffer,
    EccPrivateKey, EccPublicKey, HashContext, HmacContext, Rng, RsaEncryptScheme, RsaModulusBuffer,
    RsaPrimeBuffer, RsaPrivateKey, RsaPublicKey, SignatureBuffer, SymmetricContext, SymmetricKey,
};
use tpm2::{
    AlgSym, EntityHandle, Handle, Marshal, Tpm2bDigest, Tpm2bEccParameter, Tpm2bPrivateKeyRsa,
    Tpm2bPublicKeyRsa, TpmEccCurve, TpmiAlgCipherMode, TpmiAlgHash, TpmiRsaKeyBits, TpmsEccPoint,
    TpmtEccScheme, TpmtPublic, TpmtSensitive, TpmtSigScheme, TpmtSignature, Unmarshal,
    UnmarshalCommand, UnmarshalResponse,
};
use tpm2_size_harness::{StubCrypto, StubRng};

#[cfg(feature = "v185")]
use tpm2::crypto::{
    MldsaPrivateKey, MldsaPubKeyBuffer, MldsaPublicKey, MldsaSeedBuffer, MlkemCiphertextBuffer,
    MlkemPrivateKey, MlkemPubKeyBuffer, MlkemPublicKey, MlkemSeedBuffer, MlkemSharedSecretBuffer,
};
#[cfg(feature = "v185")]
use tpm2::{
    Tpm2bKemCiphertext, Tpm2bPrivateKeyMldsa, Tpm2bPrivateKeyMlkem, Tpm2bPublicKeyMldsa,
    Tpm2bPublicKeyMlkem, TpmiMldsaParms, TpmiMlkemParms,
};

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[expect(unsafe_code, reason = "freestanding ELF entry point symbol")]
#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    let raw = black_box([0u8; 128]);
    let _ = black_box(measure_marshaling(&raw));
    let _ = black_box(measure_crypto(&raw));
    loop {
        core::hint::spin_loop();
    }
}

#[inline(never)]
fn roundtrip<'a, T>(raw: &'a [u8], dst: &mut T::MaxBuffer) -> usize
where
    T: Marshal + Unmarshal<'a>,
    T::MaxBuffer: AsRef<[u8]>,
{
    let mut src = black_box(raw);
    let Ok(val) = T::unmarshal(&mut src) else {
        return 0;
    };
    let written = val.marshal(dst);
    black_box(&dst.as_ref()[..written]).len()
}

#[inline(never)]
fn roundtrip_cmd<'a, C>(
    handles: &C::HandleArray<EntityHandle<'a>>,
    raw: &'a [u8],
    dst: &mut C::MaxBuffer,
) -> usize
where
    C: UnmarshalCommand<'a>,
    C::MaxBuffer: AsRef<[u8]>,
{
    let mut src = black_box(raw);
    let handles = black_box(handles);
    let Ok(cmd) = C::unmarshal(handles, &mut src) else {
        return 0;
    };
    let _ = black_box(cmd.handles());
    let written = cmd.marshal(dst);
    black_box(&dst.as_ref()[..written]).len()
}

#[inline(never)]
fn roundtrip_rsp<'a, R>(raw: &'a [u8], dst: &mut R::MaxBuffer) -> usize
where
    R: UnmarshalResponse<'a>,
    R::MaxBuffer: AsRef<[u8]>,
{
    let mut src = black_box(raw);
    let handle = black_box(R::Handle::default());
    let Ok(rsp) = R::unmarshal(handle, &mut src) else {
        return 0;
    };
    let _ = black_box(rsp.handle());
    let written = rsp.marshal(dst);
    black_box(&dst.as_ref()[..written]).len()
}

macro_rules! measure_type {
    ($ty:ty, $raw:expr) => {{
        let mut dst = [0u8; <$ty as Marshal>::MAX_SIZE];
        roundtrip::<$ty>($raw, &mut dst)
    }};
}

macro_rules! measure_cmd {
    ($ty:ty, $handles:expr, $raw:expr) => {{
        let mut dst = [0u8; <$ty as Marshal>::MAX_SIZE];
        roundtrip_cmd::<$ty>(&$handles, $raw, &mut dst)
    }};
}

macro_rules! measure_rsp {
    ($ty:ty, $raw:expr) => {{
        let mut dst = [0u8; <$ty as Marshal>::MAX_SIZE];
        roundtrip_rsp::<$ty>($raw, &mut dst)
    }};
}

#[inline(never)]
fn measure_marshaling(raw: &[u8]) -> usize {
    let obj = EntityHandle::Empty(Handle(0x8000_0000));
    let mut acc = 0usize;
    acc = acc.wrapping_add(measure_type!(TpmtPublic<'_>, raw));
    acc = acc.wrapping_add(measure_type!(TpmtSensitive<'_>, raw));
    acc = acc.wrapping_add(measure_type!(TpmtSignature<'_>, raw));
    acc = acc.wrapping_add(measure_cmd!(Startup, [], raw));
    acc = acc.wrapping_add(measure_cmd!(GetRandom, [], raw));
    acc = acc.wrapping_add(measure_rsp!(responses::GetRandom<'_>, raw));
    acc = acc.wrapping_add(measure_cmd!(GetCapability, [], raw));
    acc = acc.wrapping_add(measure_rsp!(responses::GetCapability<'_>, raw));
    acc = acc.wrapping_add(measure_cmd!(
        StartAuthSession<'_>,
        [EntityHandle::NULL, EntityHandle::NULL],
        raw
    ));
    acc = acc.wrapping_add(measure_rsp!(responses::StartAuthSession<'_>, raw));
    acc = acc.wrapping_add(measure_cmd!(CreatePrimary<'_>, [EntityHandle::OWNER], raw));
    acc = acc.wrapping_add(measure_rsp!(responses::CreatePrimary<'_>, raw));
    acc = acc.wrapping_add(measure_cmd!(SignDigest<'_>, [obj], raw));
    acc = acc.wrapping_add(measure_rsp!(responses::SignDigest<'_>, raw));
    acc = acc.wrapping_add(measure_cmd!(VerifyDigestSignature<'_>, [obj], raw));
    acc = acc.wrapping_add(measure_rsp!(responses::VerifyDigestSignature<'_>, raw));
    acc = acc.wrapping_add(measure_cmd!(Encapsulate<'_>, [obj], raw));
    acc = acc.wrapping_add(measure_rsp!(responses::Encapsulate<'_>, raw));
    acc = acc.wrapping_add(measure_cmd!(Decapsulate<'_>, [obj], raw));
    acc = acc.wrapping_add(measure_rsp!(responses::Decapsulate<'_>, raw));
    acc
}

const LABEL: &CStr = c"STORAGE";

#[inline(never)]
fn measure_crypto(raw: &[u8]) -> Result<(), CryptoError> {
    let mut rng = StubRng::from_seed(raw)?;
    let mut scratch = [0u8; TpmiAlgHash::MAX_DIGEST_BYTES];
    StubRng::default().fill_bytes(&mut scratch)?;
    rng.stir_bytes(raw)?;
    let _ = black_box(StubCrypto::ct_eq(raw, &scratch));

    let hash_alg = black_box(TpmiAlgHash::Sha256);
    let _ = black_box(crypto::hash::<StubCrypto>(hash_alg, &[raw], &mut scratch)?);
    let mut hctx = HashContext::<StubCrypto>::new(hash_alg)?;
    hctx.update(raw)?;
    let _ = black_box(hctx.finalize(&mut scratch)?);
    crypto::kdfe::<StubCrypto>(hash_alg, raw, LABEL, (raw, raw), &mut scratch)?;

    let _ = black_box(crypto::hmac::<StubCrypto>(
        hash_alg,
        raw,
        &[raw],
        &mut scratch,
    )?);
    let mut mctx = HmacContext::<StubCrypto>::new(hash_alg, raw)?;
    mctx.update(raw)?;
    let _ = black_box(mctx.finalize(&mut scratch)?);
    crypto::kdfa::<StubCrypto>(hash_alg, raw, LABEL, (raw, raw), &mut scratch)?;
    crypto::kdfa_xor::<StubCrypto>(hash_alg, raw, LABEL, (raw, raw), &mut scratch)?;

    let sym_alg = black_box(AlgSym::Aes128);
    let sym_mode = black_box(TpmiAlgCipherMode::Cfb);
    let mut iv = black_box([0u8; AlgSym::BLOCK_SIZE]);
    let mut block_buf = black_box([0u8; 2 * AlgSym::BLOCK_SIZE]);
    if let Some(sym_key) = SymmetricKey::new(sym_alg, &raw[..16]) {
        if let Some(inp) = CipherInput::new(sym_mode, &mut iv, &mut block_buf) {
            sym_key.crypt::<StubCrypto>(black_box(Direction::Encrypt), inp)?;
        }
        let sctx = SymmetricContext::<StubCrypto>::new(sym_key)?;
        if let Some(inp) = CipherInput::new(sym_mode, &mut iv, &mut block_buf) {
            sctx.crypt(black_box(Direction::Decrypt), inp)?;
        }
        let mut mac_out = [0u8; AlgSym::BLOCK_SIZE];
        sym_key.cmac::<StubCrypto>(&[raw], &mut mac_out)?;
        let mut cctx = CmacContext::<StubCrypto>::new(sym_key)?;
        cctx.update(raw)?;
        cctx.finalize(&mut mac_out)?;
        let _ = black_box(mac_out);
    }

    let mut sig_buf: SignatureBuffer = [0u8; _];
    let rsa_bits = black_box(TpmiRsaKeyBits::Rsa2048);
    let rsa_priv = RsaPrivateKey::<StubCrypto>::generate(&mut rng, rsa_bits, black_box(0))?;
    let mut rsa_mod: RsaModulusBuffer = [0u8; _];
    let mut rsa_prime: RsaPrimeBuffer = [0u8; _];
    let _ = black_box(rsa_priv.modulus(&mut rsa_mod)?);
    if let Some(rsa_pub) = RsaPublicKey::<StubCrypto>::load(
        rsa_bits,
        black_box(65537),
        black_box(Tpm2bPublicKeyRsa::default()),
    )? {
        let scheme = black_box(RsaEncryptScheme::Oaep {
            hash: hash_alg,
            label: Some(LABEL),
        });
        let _ = black_box(rsa_pub.encrypt(&mut rng, scheme, raw, &mut rsa_mod)?);
        let sig = rsa_priv.sign(
            &mut rng,
            black_box(TpmtSigScheme::Rsapss(hash_alg)),
            &scratch[..32],
            &mut sig_buf,
        )?;
        let _ = black_box(rsa_pub.verify(&scratch[..32], sig)?);
        let prime_2b = rsa_priv.prime_p(&mut rsa_prime)?;
        let _ = black_box(RsaPrivateKey::<StubCrypto>::load(rsa_pub, prime_2b)?);
    }
    let _ = black_box(rsa_priv.decrypt(
        &mut rng,
        black_box(RsaEncryptScheme::Raw),
        raw,
        &mut rsa_mod,
    )?);

    let ecc_curve = black_box(TpmEccCurve::NistP256);
    let ecc_scheme = black_box(Some(TpmtEccScheme::Ecdsa(hash_alg)));
    let ecc_priv = EccPrivateKey::<StubCrypto>::generate(&mut rng, ecc_curve, ecc_scheme)?;
    let mut coord_x: EccCoordBuffer = [0u8; _];
    let mut coord_y: EccCoordBuffer = [0u8; _];
    let empty_pt = TpmsEccPoint {
        x: Tpm2bEccParameter::default(),
        y: Tpm2bEccParameter::default(),
    };
    if let Some(ecc_pub) = EccPublicKey::<StubCrypto>::load(ecc_curve, ecc_scheme, empty_pt)? {
        let _ = black_box(ecc_pub.point(&mut coord_x, &mut coord_y)?);
        let _ = black_box(ecc_priv.ecdh(&ecc_pub, &mut coord_x, &mut coord_y)?);
        let sig = ecc_priv.sign(
            &mut rng,
            black_box(TpmtSigScheme::Ecdsa(hash_alg)),
            &scratch[..32],
            &mut sig_buf,
        )?;
        let _ = black_box(ecc_pub.verify(&scratch[..32], sig)?);
        #[cfg(feature = "v185")]
        {
            let msg_sig = ecc_priv.sign_message(&[raw], &mut sig_buf)?;
            let _ = black_box(ecc_pub.verify_message(&[raw], msg_sig)?);
        }
        let scalar = ecc_priv.scalar(&mut coord_x)?;
        let _ = black_box(EccPrivateKey::<StubCrypto>::load(ecc_pub, scalar)?);
    }

    #[cfg(feature = "v185")]
    measure_pqc(&mut rng, hash_alg, raw, &mut sig_buf)?;

    let _ = black_box(Tpm2bPrivateKeyRsa::default());
    let _ = black_box(Tpm2bDigest::default());
    Ok(())
}

#[cfg(feature = "v185")]
#[inline(never)]
fn measure_pqc(
    rng: &mut StubRng,
    hash_alg: TpmiAlgHash,
    raw: &[u8],
    sig_buf: &mut SignatureBuffer,
) -> Result<(), CryptoError> {
    let mldsa_parms = black_box(TpmiMldsaParms::Mldsa65);
    let mldsa_priv = MldsaPrivateKey::<StubCrypto>::generate(rng, mldsa_parms)?;
    let mut mldsa_pk_buf: MldsaPubKeyBuffer = [0u8; _];
    let mut mldsa_seed_buf: MldsaSeedBuffer = [0u8; _];
    let _ = black_box(mldsa_priv.public(&mut mldsa_pk_buf)?);
    let mldsa_seed: Tpm2bPrivateKeyMldsa<'_> = mldsa_priv.seed(&mut mldsa_seed_buf)?;
    let mu = black_box([0u8; 64]);
    let sig_mu = mldsa_priv.sign_mu(rng, &mu, sig_buf)?;
    let _ = black_box(sig_mu);
    let sig_ph = mldsa_priv.sign_prehash(rng, hash_alg, raw, &mu[..32], sig_buf)?;
    let _ = black_box(sig_ph);
    let sig_msg = mldsa_priv.sign_message(rng, raw, &[raw], sig_buf)?;
    if let Some(mldsa_pub) =
        MldsaPublicKey::<StubCrypto>::load(mldsa_parms, black_box(Tpm2bPublicKeyMldsa::default()))?
    {
        let _ = black_box(mldsa_pub.public(&mut mldsa_pk_buf)?);
        let _ = black_box(mldsa_pub.verify(raw, &mu, sig_msg)?);
        let _ = black_box(mldsa_pub.verify_message(raw, &[raw], sig_msg)?);
        let _ = black_box(MldsaPrivateKey::<StubCrypto>::load(mldsa_pub, mldsa_seed)?);
    }

    let mlkem_parms = black_box(TpmiMlkemParms::Mlkem768);
    let mlkem_priv = MlkemPrivateKey::<StubCrypto>::generate(rng, mlkem_parms)?;
    let mut mlkem_pk_buf: MlkemPubKeyBuffer = [0u8; _];
    let mut mlkem_ct_buf: MlkemCiphertextBuffer = [0u8; _];
    let mut mlkem_seed_buf: MlkemSeedBuffer = [0u8; _];
    let mut mlkem_ss_buf: MlkemSharedSecretBuffer = [0u8; _];
    let _ = black_box(mlkem_priv.public(&mut mlkem_pk_buf)?);
    let mlkem_seed: Tpm2bPrivateKeyMlkem<'_> = mlkem_priv.seed(&mut mlkem_seed_buf)?;
    let _ = black_box(
        mlkem_priv.decapsulate(black_box(Tpm2bKemCiphertext::default()), &mut mlkem_ss_buf)?,
    );
    if let Some(mlkem_pub) =
        MlkemPublicKey::<StubCrypto>::load(mlkem_parms, black_box(Tpm2bPublicKeyMlkem::default()))?
    {
        let _ = black_box(mlkem_pub.public(&mut mlkem_pk_buf)?);
        let _ = black_box(mlkem_pub.encapsulate(rng, &mut mlkem_ct_buf, &mut mlkem_ss_buf)?);
        let _ = black_box(MlkemPrivateKey::<StubCrypto>::load(mlkem_pub, mlkem_seed)?);
    }
    Ok(())
}
