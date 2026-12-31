#![cfg(feature = "sha256")]

use sha2::Digest as _;
use tpm2::crypto::backend::{Ecc, Hash, HashState, Hmac, Mldsa, Mlkem, Random, Rsa, Symmetric};
use tpm2::crypto::{Crypto, CryptoError, Drbg, Rng};
use tpm2::{Handle, Name, Tpm2bDigest, Tpm2bNonce, TpmCc, TpmiAlgHash, TpmtHa};

/// Minimal SHA-256 backend so `tpm2` tests do not pull `tpm2-rustcrypto`
/// (and therefore `tpm2/default`) into `--no-default-features` test runs.
struct Sha256Backend;

#[derive(Default)]
struct DummyRng;

impl Rng for DummyRng {
    fn fill_bytes(&mut self, _: &mut [u8]) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }

    fn stir_bytes(&mut self, _: &[u8]) -> Result<(), CryptoError> {
        Err(CryptoError::Unsupported)
    }
}

impl Drbg for DummyRng {
    fn from_seed(_: &[u8]) -> Result<Self, CryptoError> {
        Err(CryptoError::Unsupported)
    }
}

struct Sha256State(sha2::Sha256);

impl HashState<32> for Sha256State {
    fn init() -> Result<Self, CryptoError> {
        Ok(Self(sha2::Sha256::new()))
    }

    fn update(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        self.0.update(data);
        Ok(())
    }

    fn finalize(&mut self, out: &mut [u8; 32]) -> Result<(), CryptoError> {
        out.copy_from_slice(&self.0.finalize_reset());
        Ok(())
    }
}

impl Random for Sha256Backend {
    type Rng = DummyRng;
    type Drbg = DummyRng;
}

impl Hash for Sha256Backend {
    type Sha256 = Sha256State;
    type Sha384 = !;
    type Sha512 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}

impl Hmac for Sha256Backend {
    type Sha256 = !;
    type Sha384 = !;
    type Sha512 = !;
    type Sha3_256 = !;
    type Sha3_384 = !;
    type Sha3_512 = !;
}

impl Symmetric for Sha256Backend {
    type Aes128 = !;
    type Aes256 = !;
}

impl Rsa for Sha256Backend {
    type Rsa2048 = !;
    type Rsa3072 = !;
    type Rsa4096 = !;
}

impl Ecc for Sha256Backend {
    type NistP256 = !;
    type NistP384 = !;
    type NistP521 = !;
    type Ed25519 = !;
    type Ed448 = !;
    type X25519 = !;
    type X448 = !;
}

impl Mldsa for Sha256Backend {
    type Mldsa44 = !;
    type Mldsa65 = !;
    type Mldsa87 = !;
}

impl Mlkem for Sha256Backend {
    type Mlkem512 = !;
    type Mlkem768 = !;
    type Mlkem1024 = !;
}

impl Crypto for Sha256Backend {
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a == b
    }
}

/// The cryptography backend used to compute policy digests.
type CryptoBackend = Sha256Backend;

type PolicyDigest = tpm2::PolicyDigest<CryptoBackend>;

const ALG: TpmiAlgHash = TpmiAlgHash::Sha256;

/// Returns the bytes of a SHA-256 digest Name (`nameAlg || digest`), with a
/// digest of `byte` repeated.
fn name_bytes(byte: u8) -> [u8; 34] {
    let mut name = [byte; 34];
    name[..2].copy_from_slice(&0x000Bu16.to_be_bytes()); // TPM_ALG_SHA256
    name
}

/// Returns the digest Name whose bytes are `name` (see [`name_bytes`]).
fn digest_name(name: &[u8; 34]) -> Name<'_> {
    Name::Digest(TpmtHa::new(ALG, &name[2..]).unwrap())
}

/// Decodes a hex string (e.g. a known-answer value), at compile time.
const fn hex<const N: usize>(s: &str) -> [u8; N] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("invalid hex digit"),
        }
    }
    let s = s.as_bytes();
    assert!(s.len() == 2 * N, "wrong hex length");
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = (nibble(s[2 * i]) << 4) | nibble(s[2 * i + 1]);
        i += 1;
    }
    out
}

/// policyDigest after `TPM2_PolicyAuthValue` (or `TPM2_PolicyPassword`) on a
/// new SHA-256 session.
const POLICY_AUTH_VALUE: [u8; 32] =
    hex("8fcd2169ab92694e0c633f1ab772842b8241bbc20288981fc7ac1eddc1fddb0e");

#[test]
fn test_policy_digest_updates() {
    // A new policy has the zero digest.
    let mut policy: PolicyDigest = PolicyDigest::new(ALG);
    assert_eq!(policy.tpmt_ha().digest(), [0u8; 32]);

    // PolicyCommandCode extends the current digest.
    policy.policy_command_code(TpmCc::NVRead).unwrap();
    // H(0...0 || TPM_CC_PolicyCommandCode || TPM_CC_NV_Read)
    let expected = hex::<32>("47ce3032d8bad1f3089cb0c09088de43501491d460402b90cd1b7fc0b68ca92f");
    assert_eq!(policy.tpmt_ha().digest(), expected);

    // PolicyNV hashes its arguments first.
    let nv_name = name_bytes(0xAB);
    policy
        .policy_nv(
            tpm2::Tpm2bOperand::new(b"operand").unwrap(),
            3,
            tpm2::TpmEo::UnsignedLT,
            digest_name(&nv_name),
        )
        .unwrap();
    // H(previous || TPM_CC_PolicyNV || H("operand" || 0003 || TPM_EO_UNSIGNED_LT) || NAME_AB)
    let expected = hex::<32>("06acca7068f9c1bda89b4f4694ab18e4fc3feb0f3ce7f2b4da3bf15dff57a743");
    assert_eq!(policy.tpmt_ha().digest(), expected);

    // PolicyOR replaces the digest, regardless of its current value.
    let a = [0x01; 32];
    let b = [0x02; 32];
    policy
        .policy_or(&[Tpm2bDigest::new(&a).unwrap(), Tpm2bDigest::new(&b).unwrap()])
        .unwrap();
    // H(0...0 || TPM_CC_PolicyOR || 01... || 02...)
    let expected = hex::<32>("b7f2739ce512b4d913cf42f92ce548cec940017dd3149d7c38ab236ff8e50fc3");
    assert_eq!(policy.tpmt_ha().digest(), expected);

    // PolicyAuthorize also replaces the digest, and always does the second
    // (policyRef) update.
    let key_name = name_bytes(0xCD);
    policy
        .policy_authorize(digest_name(&key_name), Tpm2bNonce::default())
        .unwrap();
    // H(H(0...0 || TPM_CC_PolicyAuthorize || NAME_CD) || "")
    let expected = hex::<32>("426db94e38ac57935e7f2df9178a78fa12915a9dcc4999c6e642cde0d2d65d8e");
    assert_eq!(policy.tpmt_ha().digest(), expected);

    // PolicyAuthorizeNV also replaces the digest, without a policyRef update.
    policy.policy_authorize_nv(digest_name(&nv_name)).unwrap();
    // H(0...0 || TPM_CC_PolicyAuthorizeNV || NAME_AB)
    let expected = hex::<32>("f8cd518d4c207d489e67657f61bb9a656a658a3264b746c32c66122ee6a436fa");
    assert_eq!(policy.tpmt_ha().digest(), expected);

    // Resetting returns to the zero digest.
    policy.clear_digest();
    assert_eq!(policy.tpmt_ha().digest(), [0u8; 32]);
}

#[test]
fn test_policy_digest_commands() {
    // The digest after a single update of a new policy.
    fn digest_after(
        update: impl FnOnce(&mut PolicyDigest) -> Result<(), tpm2::crypto::CryptoError>,
    ) -> [u8; 32] {
        let mut policy: PolicyDigest = PolicyDigest::new(ALG);
        update(&mut policy).unwrap();
        policy.tpmt_ha().digest().try_into().unwrap()
    }
    let name_cd = name_bytes(0xCD);
    let owner = Name::Handle(Handle::RH_OWNER);
    let policy_ref = Tpm2bNonce::new(b"ref").unwrap();
    let operand = tpm2::Tpm2bOperand::new(b"operand").unwrap();
    let ticket_digest = Tpm2bDigest::new(&[0x88; 32]).unwrap();

    // Known-answer values, where `NAME_CD` is the Name of `name_cd`, and `0`
    // is the zero digest.

    // PolicyAuthValue and PolicyPassword share a function, and this is its output.
    assert_eq!(digest_after(|p| p.policy_auth_value()), POLICY_AUTH_VALUE);
    // The policy of the default EK templates (TPM 2.0 EK Credential Profile):
    // PolicySecret(TPM_RH_ENDORSEMENT) with an empty policyRef.
    assert_eq!(
        digest_after(
            |p| p.policy_secret(Name::Handle(Handle::RH_ENDORSEMENT), Tpm2bNonce::default())
        ),
        hex("837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa")
    );
    // H(H(0 || TPM_CC_PolicySigned || NAME_CD) || "ref")
    let signed = digest_after(|p| p.policy_signed(digest_name(&name_cd), policy_ref));
    assert_eq!(
        signed,
        hex("c0e49ba1aeb220d62a8ed39ff213c55d9444f61ae851af0b83aafed37cc7c7bf")
    );
    // PolicyTicket has the effect of the PolicySigned or PolicySecret that
    // produced the ticket.
    let ticket = tpm2::TpmtTkAuth::Signed(Handle::RH_OWNER, ticket_digest);
    assert_eq!(
        digest_after(|p| p.policy_ticket(&ticket, digest_name(&name_cd), policy_ref)),
        signed
    );
    let ticket = tpm2::TpmtTkAuth::Secret(Handle::RH_OWNER, ticket_digest);
    assert_eq!(
        digest_after(|p| p.policy_ticket(&ticket, owner, policy_ref)),
        digest_after(|p| p.policy_secret(owner, policy_ref))
    );

    // H(0 || TPM_CC_PolicyLocality || 03)
    assert_eq!(
        digest_after(|p| p.policy_locality(tpm2::TpmaLocality(
            tpm2::TpmaLocality::ZERO.0 | tpm2::TpmaLocality::ONE.0
        ))),
        hex("7794f6c3e3a87b98111a7b2e04429e241b7ab16235732336a971c170e375af3a")
    );
    // H(0 || TPM_CC_PolicyCounterTimer || H("operand" || 0008 || TPM_EO_SIGNED_GE))
    assert_eq!(
        digest_after(|p| p.policy_counter_timer(operand, 8, tpm2::TpmEo::SignedGE)),
        hex("8f83bc6f6028e45eaab8c1d693efea3360a3893ae2a3f7b5061dac969916df30")
    );
    // H(0 || TPM_CC_PolicyCpHash || 44...)
    assert_eq!(
        digest_after(|p| p.policy_cp_hash(Tpm2bDigest::new(&[0x44; 32]).unwrap())),
        hex("276f395538ce6020ff973fb0c08a7c16aef6cbaa0678d12fe4ed8e6aa604ddc7")
    );
    // H(0 || TPM_CC_PolicyNameHash || 55...)
    assert_eq!(
        digest_after(|p| p.policy_name_hash(Tpm2bDigest::new(&[0x55; 32]).unwrap())),
        hex("a3de237f516d3b1109fda40784b771edd477b5f5c7ee4fdbead252cf869bb407")
    );
    // PolicyDuplicationSelect only includes objectName if includeObject:
    // H(0 || TPM_CC_PolicyDuplicationSelect || NAME_22 || 00), and
    // H(0 || TPM_CC_PolicyDuplicationSelect || NAME_11 || NAME_22 || 01)
    let object_name = name_bytes(0x11);
    let parent_name = name_bytes(0x22);
    assert_eq!(
        digest_after(|p| p.policy_duplication_select(
            digest_name(&object_name),
            digest_name(&parent_name),
            false
        )),
        hex("820aae210e1deb8ce8335ab6cfee2818fea5e0cd43c9f1e55bf178d4604dadce")
    );
    assert_eq!(
        digest_after(|p| p.policy_duplication_select(
            digest_name(&object_name),
            digest_name(&parent_name),
            true
        )),
        hex("cb20b19c2f10e6a1658196c10f2c778cc19923891bb615d331cc2990bf3f56bf")
    );
    // PolicyPCR includes the marshaled TPML_PCR_SELECTION:
    // H(0 || TPM_CC_PolicyPCR || 00000000 (an empty list) || 33...)
    assert_eq!(
        digest_after(|p| p.policy_pcr(
            Tpm2bDigest::new(&[0x33; 32]).unwrap(),
            &tpm2::TpmlPcrSelection::default()
        )),
        hex("313b8586850cfaf6c2eb05fb105311ae5274b10923ebf1c4a0cf9aeb32e1f81c")
    );
    // H(0 || TPM_CC_PolicyNvWritten || 01)
    assert_eq!(
        digest_after(|p| p.policy_nv_written(true)),
        hex("f7887d158ae8d38be0ac5319f37a9e07618bf54885453c7a54ddb0c6a6193beb")
    );
    // H(0 || TPM_CC_PolicyTemplate || 66...)
    assert_eq!(
        digest_after(|p| p.policy_template(Tpm2bDigest::new(&[0x66; 32]).unwrap())),
        hex("0d5e747cf3aea1785cd62cba1133fe722eb81cf799b0872989756018f9190a36")
    );
    // H(0 || TPM_CC_PolicyCapability ||
    //   H("operand" || 0004 || TPM_EO_UNSIGNED_LT || TPM_CAP_PCRS || 00000007))
    assert_eq!(
        digest_after(|p| p.policy_capability(
            operand,
            4,
            tpm2::TpmEo::UnsignedLT,
            tpm2::TpmCap::PCRs,
            7
        )),
        hex("e7a2da48a7aea3a17d350366b9679fd5a7170f799d169fc8ddc9ee3d2330ef3b")
    );
    // H(0 || TPM_CC_PolicyParameters || 77...)
    assert_eq!(
        digest_after(|p| p.policy_parameters(Tpm2bDigest::new(&[0x77; 32]).unwrap())),
        hex("29c3527fbb395d8116a9fae87c8a872280ba4615160ded07debcd52333fe6323")
    );
}
