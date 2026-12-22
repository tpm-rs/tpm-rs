# Bug report: ibmswtpm2 (IBM software TPM)

The bugs of the C reference `ibmswtpm2` that the `bug-fix-*.patch` files in this directory fix for differential testing against `tpm-rs`. Security Severity is the security severity of the bug in the unpatched reference (— = no security impact).

## Contents

- [Summary](#summary)
- [Categories](#categories)
- [Bugs](#bugs)
  - [bind-entity-public-only](#bind-entity-public-only)
  - [object-change-auth-derived-object](#object-change-auth-derived-object)
  - [rsa-prime-range](#rsa-prime-range)
  - [activate-credential-sequence-object](#activate-credential-sequence-object)
  - [certify-sequence-object](#certify-sequence-object)
  - [expiration-absolute-value](#expiration-absolute-value)
  - [fw-svn-limited-hierarchy-handles](#fw-svn-limited-hierarchy-handles)
  - [nv-define-space2-external-nv](#nv-define-space2-external-nv)
  - [nv-public-index-unmarshal](#nv-public-index-unmarshal)
  - [persistent-copy-handle-alias](#persistent-copy-handle-alias)
  - [policy-capability-session-handle](#policy-capability-session-handle)
  - [policy-capability-transient-handle](#policy-capability-transient-handle)
  - [sequence-complete-ticket-error-state](#sequence-complete-ticket-error-state)
  - [svn-fw-limited-entity-hierarchy](#svn-fw-limited-entity-hierarchy)
  - [svn-fw-limited-load-external](#svn-fw-limited-load-external)
  - [act-preserve-signaled](#act-preserve-signaled)
  - [certify-creation-sequence-object](#certify-creation-sequence-object)
  - [command-tag-unmarshal](#command-tag-unmarshal)
  - [cmac-self-test](#cmac-self-test)
  - [ecc-point-coordinate-range](#ecc-point-coordinate-range)
  - [get-test-result-needs-test](#get-test-result-needs-test)
  - [nv-certify-null-sign-handle-digest](#nv-certify-null-sign-handle-digest)
  - [nv-undefine-defined-index](#nv-undefine-defined-index)
  - [persist-public-only-objects](#persist-public-only-objects)
  - [response-code-positions](#response-code-positions)
  - [rsa-key-bits-unmarshal](#rsa-key-bits-unmarshal)
  - [self-test-clear-untestable](#self-test-clear-untestable)
  - [sequence-object-hierarchy](#sequence-object-hierarchy)
  - [session-audit-attribute-dependency](#session-audit-attribute-dependency)
  - [set-algorithm-set-pp-command](#set-algorithm-set-pp-command)
  - [sm2-p256-kdf-hash](#sm2-p256-kdf-hash)
  - [svn-fw-limited-evict-control](#svn-fw-limited-evict-control)
  - [symmetric-unique](#symmetric-unique)
  - [template-size](#template-size)
  - [tk-verified-tags](#tk-verified-tags)
  - [tpm-st-unmarshal](#tpm-st-unmarshal)
  - [tpmu-name-size](#tpmu-name-size)
  - [camellia-key-bits-unmarshal](#camellia-key-bits-unmarshal)
  - [zgen-2phase-mqv-sm2](#zgen-2phase-mqv-sm2)
  - [ecc-decrypt-c1-point](#ecc-decrypt-c1-point)
  - [ecc-select-scheme-null](#ecc-select-scheme-null)
- [Locality problems (not patched)](#locality-problems-not-patched)
  - [pcr-extended-locality](#pcr-extended-locality)

## Summary

| Patch | Categories | Security Severity | Description |
|---|---|---|---|
| [bind-entity-public-only](bug-fix-bind-entity-public-only.patch) ([details](#bind-entity-public-only)) | `security`, `dos`, `spec` | medium | A bound HMAC session authorizing a public-only object hits an assertion in the bind check (failure mode) instead of TPM_RC_AUTH_UNAVAILABLE. |
| [object-change-auth-derived-object](bug-fix-object-change-auth-derived-object.patch) ([details](#object-change-auth-derived-object)) | `security`, `memory-safety`, `dos`, `spec` | medium | TPM2_ObjectChangeAuth of a derived object reads the Derivation Parent's KEYEDHASH scheme as a symmetric definition. |
| [rsa-prime-range](bug-fix-rsa-prime-range.patch) ([details](#rsa-prime-range)) | `security`, `dos`, `crypto`, `input-validation`, `spec` | medium | RSA key loading does not check the range of the computed prime Q, so a crafted key can put the TPM in failure mode. |
| [activate-credential-sequence-object](bug-fix-activate-credential-sequence-object.patch) ([details](#activate-credential-sequence-object)) | `security`, `spec` | low | ActivateCredential accepts a sequence object (with an empty Name) as activateHandle. |
| [certify-sequence-object](bug-fix-certify-sequence-object.patch) ([details](#certify-sequence-object)) | `security`, `attestation`, `spec` | low | Certify accepts a sequence object and signs an attestation with an empty certified Name. |
| [expiration-absolute-value](bug-fix-expiration-absolute-value.patch) ([details](#expiration-absolute-value)) | `ub`, `interop`, `spec` | low | The absolute value of expiration = INT32_MIN overflows, giving a wrong policy timeout and ticket. |
| [fw-svn-limited-hierarchy-handles](bug-fix-fw-svn-limited-hierarchy-handles.patch) ([details](#fw-svn-limited-hierarchy-handles)) | `spec`, `input-validation`, `fw-limited`, `functional`, `memory-safety` | low | TPMI_RH_HIERARCHY/TPMI_DH_PARENT reject the firmware-limited and SVN-limited handles, and TPM2_Hash/SequenceComplete/CertifyCreation ignore ticket computation errors. |
| [nv-define-space2-external-nv](bug-fix-nv-define-space2-external-nv.patch) ([details](#nv-define-space2-external-nv)) | `memory-safety`, `ub`, `functional`, `spec` | low | TPM2_NV_DefineSpace2 of an external NV Index defines an Index at an uninitialized handle, and external NV handles can never be loaded. |
| [nv-public-index-unmarshal](bug-fix-nv-public-index-unmarshal.patch) ([details](#nv-public-index-unmarshal)) | `security`, `state`, `input-validation`, `spec` | low | TPMS_NV_PUBLIC.nvIndex accepts external and permanent NV handles, so TPM2_NV_DefineSpace can define an index with a non-ordinary NV handle. |
| [persistent-copy-handle-alias](bug-fix-persistent-copy-handle-alias.patch) ([details](#persistent-copy-handle-alias)) | `security`, `spec` | low | A later transient handle that names the slot of a persistent object's per-command RAM copy resolves to that persistent object instead of failing with TPM_RC_REFERENCE_Hn. |
| [policy-capability-session-handle](bug-fix-policy-capability-session-handle.patch) ([details](#policy-capability-session-handle)) | `security`, `auth-bypass`, `spec` | low | TPM2_PolicyCapability(TPM_CAP_HANDLES) reports a saved session as loaded and a loaded session as saved. |
| [policy-capability-transient-handle](bug-fix-policy-capability-transient-handle.patch) ([details](#policy-capability-transient-handle)) | `security`, `auth-bypass`, `spec` | low | TPM2_PolicyCapability(TPM_CAP_HANDLES) reports a transient handle as existing whenever any object with a larger handle is loaded. |
| [sequence-complete-ticket-error-state](bug-fix-sequence-complete-ticket-error-state.patch) ([details](#sequence-complete-ticket-error-state)) | `security`, `dos`, `state`, `fw-limited`, `spec` | low | A TPM2_SequenceComplete that fails computing its ticket leaves the sequence loaded with a consumed hash state (latent upstream). |
| [svn-fw-limited-entity-hierarchy](bug-fix-svn-fw-limited-entity-hierarchy.patch) ([details](#svn-fw-limited-entity-hierarchy)) | `security`, `attestation`, `fw-limited`, `spec` | low | EntityGetHierarchy() reports the base hierarchy for objects in limited hierarchies, so their creation/auth tickets use the base proof (latent upstream). |
| [svn-fw-limited-load-external](bug-fix-svn-fw-limited-load-external.patch) ([details](#svn-fw-limited-load-external)) | `security`, `input-validation`, `fw-limited`, `spec` | low | TPM2_LoadExternal accepts a public-only object with firmwareLimited or svnLimited SET. |
| [act-preserve-signaled](bug-fix-act-preserve-signaled.patch) ([details](#act-preserve-signaled)) | `state`, `spec` | — | ACT preserveSignaled is cleared/merged by power loss instead of being CLEAR on TPM Reset/Restart and a copy of signaled on TPM Resume. |
| [certify-creation-sequence-object](bug-fix-certify-creation-sequence-object.patch) ([details](#certify-creation-sequence-object)) | `spec`, `rc-only` | — | CertifyCreation of a sequence object fails with TPM_RC_TICKET (or a signHandle error) instead of TPM_RC_TYPE on objectHandle. |
| [command-tag-unmarshal](bug-fix-command-tag-unmarshal.patch) ([details](#command-tag-unmarshal)) | `rc-only`, `spec` | — | A command tag that is not a TPM_ST constant is rejected with TPM_RC_VALUE instead of TPM_RC_BAD_TAG. |
| [cmac-self-test](bug-fix-cmac-self-test.patch) ([details](#cmac-self-test)) | `self-test`, `spec` | — | TPM2_MAC/TPM2_MAC_Start compute a CMAC with the block cipher of the key without testing it, leaving it untested. |
| [ecc-point-coordinate-range](bug-fix-ecc-point-coordinate-range.patch) ([details](#ecc-point-coordinate-range)) | `spec`, `input-validation`, `crypto` | — | BnIsPointOnCurve() checks only the curve equation modulo p, so ECC points with a coordinate not below p (x + p) are accepted as valid points. |
| [get-test-result-needs-test](bug-fix-get-test-result-needs-test.patch) ([details](#get-test-result-needs-test)) | `self-test`, `spec` | — | TPM2_GetTestResult always returns TPM_RC_SUCCESS instead of TPM_RC_NEEDS_TEST while algorithms remain untested. |
| [nv-certify-null-sign-handle-digest](bug-fix-nv-certify-null-sign-handle-digest.patch) ([details](#nv-certify-null-sign-handle-digest)) | `spec-185`, `functional`, `spec` | — | TPM2_NV_Certify with a NULL signHandle and size = offset = 0 returns an Empty Buffer digest (pre-185 rule) instead of a digest with inScheme's hash or TPM_RC_SCHEME. |
| [nv-undefine-defined-index](bug-fix-nv-undefine-defined-index.patch) ([details](#nv-undefine-defined-index)) | `input-validation`, `rc-only`, `spec` | — | TPM2_NV_UndefineSpace(Special) unmarshal nvIndex as TPMI_RH_NV_INDEX, accepting permanent NV handles and reporting a later error instead of TPM_RC_VALUE. |
| [persist-public-only-objects](bug-fix-persist-public-only-objects.patch) ([details](#persist-public-only-objects)) | `spec-185`, `spec` | — | TPM2_EvictControl rejects public-only objects with TPM_RC_ATTRIBUTES (pre-185 rule) although version 185 allows persisting them. |
| [response-code-positions](bug-fix-response-code-positions.patch) ([details](#response-code-positions)) | `spec`, `rc-only` | — | Seven command headers number handle/parameter response-code positions wrongly (handles as parameters, parameters off by one, a parameter as handle 2). |
| [rsa-key-bits-unmarshal](bug-fix-rsa-key-bits-unmarshal.patch) ([details](#rsa-key-bits-unmarshal)) | `input-validation`, `spec` | — | TPMI_RSA_KEY_BITS unmarshaling hard-codes 1024/2048/3072 instead of following the implemented RSA key sizes, so RSA-4096 keys are rejected. |
| [self-test-clear-untestable](bug-fix-self-test-clear-untestable.patch) ([details](#self-test-clear-untestable)) | `self-test`, `functional`, `spec` | — | Algorithms without a self test are cleared only from the local vector, so they stay on the toDoList forever after TPM2_SelfTest(fullTest = YES). |
| [sequence-object-hierarchy](bug-fix-sequence-object-hierarchy.patch) ([details](#sequence-object-hierarchy)) | `spec`, `functional` | — | Sequence objects get hierarchy 0 (not TPM_RH_NULL), so ContextSave reports an invalid hierarchy. |
| [session-audit-attribute-dependency](bug-fix-session-audit-attribute-dependency.patch) ([details](#session-audit-attribute-dependency)) | `spec`, `rc-only` | — | auditExclusive/auditReset without audit are ignored on HMAC/policy sessions instead of returning TPM_RC_ATTRIBUTES. |
| [set-algorithm-set-pp-command](bug-fix-set-algorithm-set-pp-command.patch) ([details](#set-algorithm-set-pp-command)) | `spec`, `functional` | — | TPM2_PP_Commands discards TPM2_SetAlgorithmSet although its TPMI_RH_PLATFORM handle makes it gatable with Physical Presence. |
| [sm2-p256-kdf-hash](bug-fix-sm2-p256-kdf-hash.patch) ([details](#sm2-p256-kdf-hash)) | `spec`, `functional` | — | TPM2_ECC_Parameters(TPM_ECC_SM2_P256) recommends KDF1_SP800_56A with SM3_256, a TPMI_ALG_HASH value the TPM does not implement, instead of TPM_ALG_NULL. |
| [svn-fw-limited-evict-control](bug-fix-svn-fw-limited-evict-control.patch) ([details](#svn-fw-limited-evict-control)) | `spec`, `rc-only`, `fw-limited` | — | TPM2_EvictControl rejects objects of limited hierarchies with TPM_RC_HIERARCHY instead of TPM_RC_ATTRIBUTES. |
| [symmetric-unique](bug-fix-symmetric-unique.patch) ([details](#symmetric-unique)) | `interop`, `crypto`, `spec` | — | unique of symmetric/keyed-hash parents is an HMAC instead of H_nameAlg(seedValue || key), giving non-interoperable Names and binding checks. |
| [template-size](bug-fix-template-size.patch) ([details](#template-size)) | `input-validation`, `spec` | — | TPM2B_TEMPLATE is bounded by the padded C sizeof(TPMT_PUBLIC) (356) instead of the unpadded 350 bytes, so oversized templates are accepted. |
| [tk-verified-tags](bug-fix-tk-verified-tags.patch) ([details](#tk-verified-tags)) | `spec-185`, `input-validation`, `spec` | — | TPMT_TK_VERIFIED unmarshaling rejects the version 185 tags TPM_ST_MESSAGE_VERIFIED/TPM_ST_DIGEST_VERIFIED with TPM_RC_TAG. |
| [tpm-st-unmarshal](bug-fix-tpm-st-unmarshal.patch) ([details](#tpm-st-unmarshal)) | `rc-only`, `spec` | — | TPM_ST unmarshaling rejects non-constant values with TPM_RC_VALUE, so tickets with a bad tag fail with TPM_RC_VALUE instead of TPM_RC_TAG. |
| [tpmu-name-size](bug-fix-tpmu-name-size.patch) ([details](#tpmu-name-size)) | `input-validation`, `spec` | — | Alignment padding of the TPM_HANDLE member makes sizeof(TPMU_NAME) 68, so 67/68-octet TPM2B_NAMEs are accepted instead of TPM_RC_SIZE. |
| [camellia-key-bits-unmarshal](bug-fix-camellia-key-bits-unmarshal.patch) ([details](#camellia-key-bits-unmarshal)) | `input-validation`, `spec` | — | TPMI_CAMELLIA_KEY_BITS unmarshaling hard-codes 128 instead of following the implemented Camellia key sizes, rejecting Camellia-256. |
| [zgen-2phase-mqv-sm2](bug-fix-zgen-2phase-mqv-sm2.patch) ([details](#zgen-2phase-mqv-sm2)) | `security`, `dos`, `crypto`, `spec` | low | TPM2_ZGen_2Phase: Full MQV never sets the curve order and the x coordinate of Q_e,B (division by zero puts the TPM into failure mode), the associated values mask the wrong bits and avfSM2() uses an f one too small, and a Z at infinity is TPM_RC_NO_RESULT instead of an Empty Point. |
| [ecc-decrypt-c1-point](bug-fix-ecc-decrypt-c1-point.patch) ([details](#ecc-decrypt-c1-point)) | `input-validation`, `spec` | — | TPM2_ECC_Decrypt does not check that C1 is on the curve of the key; it continues with C1 itself as [d]C1 and fails later with TPM_RC_VALUE instead of TPM_RC_ECC_POINT. |
| [ecc-select-scheme-null](bug-fix-ecc-select-scheme-null.patch) ([details](#ecc-select-scheme-null)) | `spec-185`, `rc-only`, `spec` | — | TPM2_ECC_Encrypt/TPM2_ECC_Decrypt with a TPM_ALG_NULL key kdf and inScheme fail with TPM_RC_SCHEME + inScheme (pre-185 CryptEccSelectScheme()) instead of version 185's bare TPM_RC_SCHEME after the other checks. |

## Categories

Categories form a tree; a child category implies its parent.

- `security`: the bug has a security impact (see the bug's **Security** paragraph).
  - `dos`: a caller can crash the TPM or put it into failure mode (denial of service).
  - `auth-bypass`: an operation succeeds without the authorization it requires.
  - `attestation`: tickets, signatures or proofs are produced over wrong or stale data.
- `memory-safety`: reads uninitialized or stale memory, or reinterprets memory as the wrong type.
- `ub`: undefined behavior in C (e.g. oversized shifts, signed overflow).
- `spec`: the behavior deviates from the TPM 2.0 Library specification (version 185).
  - `spec-185`: the reference implements a rule from before version 185 that version 185 changed.
  - `input-validation`: unmarshaling or validation accepts input it must reject (or vice versa).
  - `rc-only`: only the response code (or its handle/parameter number) is wrong.
- `functional`: a feature does not work.
  - `state`: TPM state is wrong across commands or startups.
  - `self-test`: self-test status or bookkeeping is wrong.
- `crypto`: a cryptographic computation or key validation is wrong.
- `interop`: produces values or blobs that differ from other implementations.
- `fw-limited`: concerns the firmware-limited / SVN-limited hierarchies.

## Bugs

### bind-entity-public-only

**Categories:** `security`, `dos`, `spec`.

**Severity:** medium

**Description:**

When a bound HMAC session authorizes a handle, `CheckAuthSession()` first decides whether the authorized entity is the bind entity (`IsSessionBindEntity()` -> `SessionComputeBoundEntity()`). That computation reads the entity's authValue with `EntityGetAuthValue()`. For an object whose sensitive area is not loaded (a public-only object loaded with TPM2_LoadExternal), `EntityGetAuthValue()` asserts `publicOnly == CLEAR`. The TPM therefore enters failure mode before it reaches the TPM_RC_AUTH_UNAVAILABLE check (`IsAuthValueAvailable()`) that the specification requires first.

A public-only object has no authValue, so it cannot be the bind entity. The patch makes `IsSessionBindEntity()` return FALSE for such an object, and the command then fails with TPM_RC_AUTH_UNAVAILABLE, as in tpm-rs.

**Security:**

Any caller can trigger this without knowing any authorization value. They load an arbitrary public area with TPM2_LoadExternal (no authorization, e.g. in the NULL hierarchy), start an HMAC session bound to any entity (StartAuthSession needs no authorization for the bind handle), and send any command that requires authorization of the public-only object using that session. The assertion fires before any HMAC is checked, and the TPM enters failure mode. It then refuses all commands except TPM2_GetTestResult/TPM2_GetCapability until it is reset (_TPM_Init). This is a denial of service against every user of the TPM, but it does not disclose or modify protected data. The severity is medium.

**Spec:** [TPM 2.0 (version 185), Part 3, "Authorization Checks"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L620-L627)

> After unmarshaling and validating the handles and the consistency of the
> authorization sessions, the authorizations shall be checked.
> Authorization checks only apply to handles if the handle in the command
> schematic has the "\@" decoration. Authorization checks must be performed
> in this order.
>
> 1.  The public and sensitive portions of the object shall be present on
>     the TPM (`TPM_RC_AUTH_UNAVAILABLE`).

---

### object-change-auth-derived-object

**Categories:** `security`, `memory-safety`, `dos`, `spec`.

**Severity:** medium

**Description:**

`TPM2_ObjectChangeAuth` (`src/ObjectCommands.c`) checks only that *parentHandle*'s Qualified Name matches the object's. It then re-protects the object's sensitive area under that parent with `SensitiveToPrivate()`. For a Derived Object, created by `TPM2_CreateLoaded` under a Derivation Parent, the "parent" is a KEYEDHASH key with *derivation* SET. A KEYEDHASH key has no symmetric definition. `Object_spt.c` (`GetIV2BSize()`, `ComputeProtectionKeyParms()`) reads `parameters.asymDetail.symmetric` from it anyway. For a KEYEDHASH key, that union member overlaps `keyedHashDetail.scheme`. This is a type confusion: the scheme selector is used as the symmetric algorithm, its hash/KDF fields as the key size and mode, and the resulting values drive the IV size, key derivation and symmetric encryption of the new private area. Even if that succeeds, the command returns an `outPrivate` for an object that, by Part 3, cannot be loaded and can only be re-derived. `TPM2_CreateLoaded` itself returns an Empty Buffer for *outPrivate* for this reason.

The specification gives no response code for this case. The patch returns `TPM_RC_TYPE + RC_ObjectChangeAuth_parentHandle`, the code this command already uses for a *parentHandle* that cannot be the object's parent, whenever the parent has *derivation* SET. This happens before any private area is produced.

**Security:**

The caller needs a Derived Object it controls: `TPM2_CreateLoaded` under any Derivation Parent it can use, then ADMIN authorization of the derived object, whose auth value it chose. This is available to an ordinary user, for example with a Derivation Parent made by `TPM2_CreatePrimary` in the NULL hierarchy. The type confusion feeds attacker-influenced selectors (the KEYEDHASH scheme, hash and KDF the caller picked for the Derivation Parent) into the symmetric-protection code as algorithm, key size and mode. Depending on the values, this can hit asserts (failure mode), produce out-of-spec IV/key sizes, or return a private blob for a non-loadable object, protected by a meaningless key. No secret disclosure has been demonstrated. Severity is medium because a DoS or memory-safety problem is reachable by an unprivileged caller.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_CreateLoaded", "General Description"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L3152-L3157)

> If *parentHandle* references a Derivation Parent or a Primary Seed, then
> *outPrivate* will be an Empty Buffer.
>
> ... Returning *outPrivate* would imply that the returned primary or
> derived object can be loaded, and it cannot. It can only be re-derived.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_ObjectChangeAuth", "General Description"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L3050-L3051)

> This command may not be used to change the authorization value for an NV
> Index or a Primary Object.

---

### rsa-prime-range

**Categories:** `security`, `dos`, `crypto`, `input-validation`, `spec`.

**Severity:** medium

**Description:**

When an RSA key with a sensitive area is loaded (`TPM2_LoadExternal`, `TPM2_Load` under a non-fixedTPM parent, `TPM2_Import`), the key validation (`CryptValidateKeys()`) checks only the *provided* prime P: it must be half the size of the modulus with its most significant bit SET, and it must divide N. `CryptRsaLoadPrivateExponent()` (`src/CryptRsa.c`) then computes the second prime Q = N / P and checks only that the remainder is zero. **Q's range is never checked.** Part 1 requires both "the provided and computed prime factors" to be in range, meaning each prime squared has as many significant bits as N. A crafted modulus with a P just above 2^(k/2-1) can give a Q that is one bit longer than half the modulus, and such a key is accepted. The private exponent is then expanded into the five-value CRT form (P, Q, dP, dQ, qInv), with the larger prime determining the element size. For RSA-2048 the packed size (5 × 129 = 645 bytes) exceeds the `TPM2B_PRIVATE_KEY_RSA` buffer (`RSA_MAX_PRIME` × 5 = 640). `PackExponent()`'s size assertion fires and the TPM enters failure mode. For RSA-1024, the key under a fixedTPM parent gets a 325-byte CRT sensitive value that `TPM2_Load` later rejects.

The patch squares both P and Q after the division and requires each square to have the same number of significant bits as N. Otherwise it returns `TPM_RC_BINDING`, the function's existing code for a key whose public and private parts do not fit together.

**Security:**

Any caller can trigger this. `TPM2_LoadExternal` of an RSA-2048 key with a sensitive area into `TPM_RH_NULL` needs no authorization, and the crafted key (P a 1024-bit factor with its top bit SET, Q a 1025-bit cofactor) is easy to build offline. The result is a failure-mode denial of service until the next `_TPM_Init`. No key material is disclosed and no authorization is bypassed, so the severity is medium. The cost to the attacker is minimal, which places it at the upper end of medium.

**Spec:** [TPM 2.0 (version 185), Part 1, "RSA", "Introduction"](../../../_agents/skills/tpm2-spec/resources/spec/part1.tcg.txt#L15962-L15977)

> When loading an RSA key, the TPM validates that its public and private
> portions are properly paired by dividing the public modulus by the
> single private prime and requiring that the remainder be zero. The TPM
> does not validate whether input values are primes.
>
> ...
>
> The TPM will also validate that the provided and computed prime factors
> are in an acceptable range. To be acceptable, the square of the prime is
> required to have the same number of significant bits as the public
> modulus.

**Spec:** [TPM 2.0 (version 185), Part 2, "TPM2B_PRIVATE_KEY_RSA"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L9778-L9781)

> All primes are required to have exactly half the number of
> significant bits as the public modulus, and the square of each prime is
> required to have the same number of significant bits as the public
> modulus.

---

### activate-credential-sequence-object

**Categories:** `security`, `spec`.

**Severity:** low

**Description:**

TPM2_ActivateCredential accepts a hash, HMAC or event sequence object as `activateHandle`, even though a sequence object has no parameters that the TPM validated. In this implementation `FindEmptyObjectSlot()` zeroes the whole OBJECT (a libtpms-added `MemorySet`), so the sequence object's Name is the Empty Buffer rather than stale data. The credential is released when the credential blob was made for an empty object Name, and the authorization of `activateHandle` is the caller-chosen authValue of the sequence.

The patch returns TPM_RC_TYPE + RC_ActivateCredential_activateHandle for a sequence object, after the `keyHandle` checks. This matches the TCG reference's version 185 ("Cannot activate credential of sequence object") and tpm-rs.

**Security:**

Any caller with USER-role authorization of `keyHandle` can activate a credential that was made for the empty Name, using a sequence object whose authValue it chose. A legitimate credential issuer computes `objectName` from a real public area, so it never binds a credential to an empty Name, and no stale Name from another object can be reused. The practical impact is therefore limited to the TPM performing an operation that the specification does not allow (associating a credential with an object it never validated). The severity is low.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_ActivateCredential", "General Description"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L2772-L2774)

> This command enables the association of a credential with an object in a
> way that ensures that the TPM has validated the parameters of the
> credentialed object.

---

### certify-sequence-object

**Categories:** `security`, `attestation`, `spec`.

**Severity:** low

**Description:**

TPM2_Certify accepts a hash, HMAC or event sequence object as `objectHandle`, although the specification allows only objects loaded with TPM2_Load() or TPM2_CreatePrimary(). In this implementation `FindEmptyObjectSlot()` zeroes the whole OBJECT (a libtpms-added `MemorySet`), so the TPM signs a TPMS_CERTIFY_INFO whose certified Name and Qualified Name are Empty Buffers.

The patch returns TPM_RC_TYPE + RC_Certify_objectHandle for a sequence object, after the `signHandle` and scheme checks. This matches the TCG reference's version 185 ("Cannot certify a sequence object") and tpm-rs.

**Security:**

Any caller with USER-role authorization of a signing key, plus a sequence object they created (whose authValue they chose), can get the TPM to sign an attestation of an object with an empty Name. That attestation does not identify any real object, and no stale Name from another object can leak into it, so a verifier gains no false claim about a specific key. The impact is limited to the TPM signing a TPM_ST_ATTEST_CERTIFY structure that the specification does not allow. The severity is low.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_Certify", "General Description"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L6143-L6152)

> The object may be any object that is loaded with `TPM2_Load()` or
> `TPM2_CreatePrimary()`. An object that only has its public area loaded
> cannot be certified.
>
> **Note:** The restriction occurs because the Name is used to identify the
> object being certified. If the TPM has not validated that the public
> area is associated with a matched sensitive area, then the public area
> may not represent a valid object and cannot be certified.

---

### expiration-absolute-value

**Categories:** `ub`, `interop`, `spec`.

**Severity:** low

**Description:**

`TPM2_PolicySigned` and `TPM2_PolicySecret` take an `INT32 expiration` in seconds. A negative value requests a ticket, and Part 3 uses the *absolute value* of *expiration* to compute the timeout. `ComputeAuthTimeout()` (`src/Policy_spt.c`) computes it as `expiration = -expiration` on the `INT32`. For `expiration = INT32_MIN` (0x80000000) that negation overflows, which is undefined behavior in C. In practice the value stays `INT32_MIN`, and the cast `(UINT64)expiration` sign-extends it. The policy timeout therefore becomes `(2^64 − 2^31) × 1000` (mod 2^64) milliseconds, plus the start time or the sub-second part of Time, instead of `2^31 × 1000`. The wrong value goes into the session's *policySession→timeout*, the returned *timeout*, and the HMAC of the returned `TPMT_TK_AUTH` ticket. As a result, the timeout and the ticket differ from those of other implementations, such as tpm-rs.

The patch removes the in-place negation and takes the absolute value in `UINT64` arithmetic (`(UINT64)0 − (UINT64)expiration` for negative values) in both branches (empty and non-empty *nonceTPM*). This yields 2^31 seconds for `INT32_MIN`, as the specification requires.

**Security:**

Any caller that can run `TPM2_PolicySigned`/`TPM2_PolicySecret` can trigger it, but the caller only affects its own authorization: it chooses *expiration*, and both the specified timeout (about 68 years) and the overflowed one are effectively "never expires". The ticket remains bound to the TPM's proof, so no authorization is bypassed. The practical impact is undefined behavior (a compiler may optimize it differently) and non-interoperable timeout and ticket values. Severity is low.

**Spec:** [TPM 2.0 (version 185), Part 3, "Policy Parameter Checks"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L8818-L8827)

> 2.  *expiration* - If this parameter is not zero, then:
>
> 3.  if *nonceTPM* is not an Empty Buffer, then the absolute value of
>     *expiration* is converted to milliseconds and added to
>     *policySession→startTime* to create the *timeout* value and proceed
>     to c).
>
> 4.  If *nonceTPM* is an Empty Buffer, then the absolute value of
>     *expiration* is converted to milliseconds and used as the *timeout*
>     value and proceed to c).

**Spec:** [TPM 2.0 (version 185), Part 3, Table "TPM2_PolicySecret Command"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L9328-L9332)

> INT32 | expiration | time when authorization will expire, measured in seconds from the time that *nonceTPM* was generated. If *expiration* is non-negative, a NULL Ticket is returned (see @sec:policy-ticket-creation).

---

### fw-svn-limited-hierarchy-handles

**Categories:** `spec`, `input-validation`, `fw-limited`, `functional`, `memory-safety`.

**Severity:** low

**Description:**

ibmswtpm2 implements firmware-limited and SVN-limited hierarchies internally (`Hierarchy.c`: `DecomposeHandle()`, `ValidateHierarchy()`, `HierarchyGetProof()`, which returns `TPM_RC_FW_LIMITED`/`TPM_RC_SVN_LIMITED` when the Firmware Secret or the Firmware SVN Secret for the SVN is not available). However, `TPMI_RH_HIERARCHY_Unmarshal()` and `TPMI_DH_PARENT_Unmarshal()` still reject `TPM_RH_FW_OWNER`/`TPM_RH_FW_ENDORSEMENT`/`TPM_RH_FW_PLATFORM`/`TPM_RH_FW_NULL` and the `SVN_*_FIRST..SVN_*_LAST` ranges with `TPM_RC_VALUE`. Part 2 lists all of these handles. As a result, nobody can create a primary key in a limited hierarchy, load an external object into one, or ask for a ticket in one, so the feature does not work. In addition, three commands ignore the return value of the ticket helpers. `TPM2_Hash` and `TPM2_SequenceComplete` drop the result of `TicketComputeHashCheck()`, so when the proof is unavailable they return `TPM_RC_SUCCESS` with a hash-check ticket that names the limited hierarchy but has an uncomputed (empty, from the zeroed output buffer) digest. `TPM2_CertifyCreation` drops the result of `TicketComputeCreation()` and then compares the caller's `creationTicket` against the digest of an uninitialized stack `TPMT_TK_CREATION`. These ticket problems are latent upstream, because the unmarshaling never lets a limited handle reach them.

The patch adds `IsLimitedHierarchyHandle()` to `Unmarshal.c`. It accepts the limited handles in the NULL-allowing (`+`) uses of `TPMI_RH_HIERARCHY` and `TPMI_DH_PARENT`, treating them like `TPM_RH_NULL`. The reference's only non-`+` use is `TPM2_HierarchyControl`'s *authHandle*, which Part 3 types as `TPMI_RH_BASE_HIERARCHY`, so that use keeps rejecting them. The patch also makes `TPM2_Hash`, `TPM2_SequenceComplete` and `TPM2_CertifyCreation` return the error from the ticket computation (`TPM_RC_FW_LIMITED`/`TPM_RC_SVN_LIMITED`), as the TCG reference (version 185) does.

**Security:**

Upstream, the limited handles are rejected at unmarshal, so the ticket paths are unreachable and the visible effect is functional: the firmware-limited and SVN-limited features cannot be used. The ticket bugs become reachable only once the handles are accepted. In that case any caller (no authorization is needed for `TPM2_Hash`, and a sequence's own auth is enough for `TPM2_SequenceComplete`) could get a "successful" ticket with an empty digest for a hierarchy whose proof is unavailable. Separately, `TPM2_CertifyCreation` would read uninitialized stack memory as the expected ticket digest. In practice that comparison fails, but it is undefined input to an attestation decision. Neither problem gives a forged ticket that later verifies: verification recomputes the HMAC, which fails again with the same proof error. Severity is low because the defect is latent upstream and has no demonstrated forgery.

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of (TPM_HANDLE) TPMI_RH_HIERARCHY Type"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L5985-L6016)

> TPM_RH_OWNER: Storage hierarchy. TPM_RH_PLATFORM: Platform hierarchy. TPM_RH_ENDORSEMENT: Endorsement hierarchy. TPM_RH_NULL: NULL hierarchy. TPM_RH_FW_OWNER: Firmware-limited Storage hierarchy. TPM_RH_FW_PLATFORM: Firmware-limited Platform hierarchy. TPM_RH_FW_ENDORSEMENT: Firmware-limited Endorsement hierarchy. TPM_RH_FW_NULL: Firmware-limited NULL hierarchy. {SVN_OWNER_FIRST:SVN_OWNER_LAST}: SVN-limited Storage hierarchies. {SVN_PLATFORM_FIRST:SVN_PLATFORM_LAST}: SVN-limited Platform hierarchies. {SVN_ENDORSEMENT_FIRST:SVN_ENDORSEMENT_LAST}: SVN-limited Endorsement hierarchies. {SVN_NULL_FIRST:SVN_NULL_LAST}: SVN-limited NULL hierarchies. #TPM_RC_VALUE: response code returned when the unmarshaling of this type fails

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of (TPM_HANDLE) TPMI_DH_PARENT Type"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L5768-L5802)

> {TRANSIENT_FIRST:TRANSIENT_LAST}: allowed range for transient objects. {PERSISTENT_FIRST:PERSISTENT_LAST}: allowed range for persistent objects. TPM_RH_OWNER: Storage hierarchy. ... TPM_RH_NULL: NULL hierarchy. TPM_RH_FW_OWNER: Firmware-limited Storage hierarchy. TPM_RH_FW_PLATFORM: Firmware-limited Platform hierarchy. TPM_RH_FW_ENDORSEMENT: Firmware-limited Endorsement hierarchy. TPM_RH_FW_NULL: Firmware-limited NULL hierarchy. {SVN_OWNER_FIRST:SVN_OWNER_LAST}: SVN-limited Storage hierarchies. ... {SVN_NULL_FIRST:SVN_NULL_LAST}: SVN-limited NULL hierarchies. #TPM_RC_VALUE

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of (UINT32) TPM_RC Constants (Actions)"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L2503-L2507)

> TPM_RC_FW_LIMITED | RC_FMT1 + 0x028 | the hierarchy is firmware-limited but the Firmware Secret is unavailable
>
> TPM_RC_SVN_LIMITED | RC_FMT1 + 0x029 | the hierarchy is SVN-limited but the Firmware SVN Secret associated with the given SVN is unavailable

---

### nv-define-space2-external-nv

**Categories:** `memory-safety`, `ub`, `functional`, `spec`.

**Severity:** low

**Description:**

With `EXTERNAL_NV YES` (the default profile), TPM2_NV_DefineSpace2 accepts a `TPM2B_NV_PUBLIC_2` whose `handleType` is `TPM_HT_EXTERNAL_NV` and converts its `TPMS_NV_PUBLIC_EXP_ATTR` to the legacy `TPMS_NV_PUBLIC` with `NvPublicFromNvPublic2()`. That function copies the attributes, `authPolicy`, `dataSize` and `nameAlg`, but not `nvIndex`, so `NvDefineSpace()` checks (`NvIndexIsDefined()`) and defines an Index whose handle is whatever the uninitialized stack variable `legacyPublic` holds; the external Index the caller named is not created. Even with the handle copied, the Index could not be used: `EntityGetLoadStatus()` rejects every `TPM_HT_EXTERNAL_NV` handle ("Not yet supported", `TPM_RC_VALUE`), so it could neither be read, written nor undefined. The patch compiles the external NV case out, so TPM2_NV_DefineSpace2 rejects the handle type like every other one it does not support (`TPM_RC_HANDLE` + `publicInfo`).

**Security:**

A caller with owner or platform authorization (needed to define any Index) gets an Index at an unpredictable handle derived from stack contents, consuming NV space under a handle it did not choose. The severity is low because the caller is already authorized to define Indexes.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_NV_DefineSpace2"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L16041-L16052)

> This command is identical to `TPM2_NV_DefineSpace()`, except that the *publicInfo* parameter is a `TPM2B_NV_PUBLIC_2`, allowing all types of NV indices that support DefineSpace to be defined. The following types of NV indices are supported by this command: `TPM_HT_NV_INDEX` (the legacy NV index type), `TPM_HT_EXTERNAL_NV`

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of TPMS_NV_PUBLIC_EXP_ATTR Structure"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L11824-L11835)

> nvIndex | TPMI_RH_NV_EXP_INDEX | the handle of the data area

---

### nv-public-index-unmarshal

**Categories:** `security`, `state`, `input-validation`, `spec`.

**Severity:** low

**Description:**

The `nvIndex` of the legacy `TPMS_NV_PUBLIC` is a `TPMI_RH_NV_LEGACY_INDEX`, whose only values are the ordinary NV Indexes `{NV_INDEX_FIRST:NV_INDEX_LAST}` (`TPM_HT_NV_INDEX`), with `TPM_RC_VALUE` for anything else. `TPMS_NV_PUBLIC_Unmarshal()` (`Unmarshal.c`) unmarshals the field as `TPMI_RH_NV_INDEX`, which also admits the external (`0x11xxxxxx`) and permanent (`0x12xxxxxx`) NV ranges, and the action code of `TPM2_NV_DefineSpace` does not check the handle type either. A caller with owner or platform authorization can therefore define an NV Index with an external NV handle (e.g. `0x11500000`) through the legacy `TPM2B_NV_PUBLIC`, instead of getting `TPM_RC_VALUE` for `publicInfo`; the TPM stores an index entry whose handle is not of type `TPM_HT_NV_INDEX`.

The patch returns `TPM_RC_VALUE` from `TPMS_NV_PUBLIC_Unmarshal()` when `nvIndex` is outside `{NV_INDEX_FIRST:NV_INDEX_LAST}`.

**Security:**

Defining an NV Index requires owner or platform authorization, so this is not reachable by an unprivileged caller. The risk is NV state that the rest of the TPM does not expect: the NV code iterates NV Indexes with `NvNextIndex()`, which only visits entries of type `TPM_HT_NV_INDEX`. An entry stored under an external NV handle is therefore skipped by every such walk, for example `NvFlushHierarchy()` (`TPM2_Clear`). It may stay in NV after `TPM2_Clear` and keep using NV space (an owner-induced, persistent NV space leak), and code that asserts `HandleGetType(handle) == TPM_HT_NV_INDEX` could put the TPM into failure mode if it reaches such an entry. This is based on reading the source, not on a test. Severity is low because owner/platform authorization is required and no confidentiality or authorization property is affected.

**Spec:** [TPM 2.0 (version 185), Part 2, "TPMS_NV_PUBLIC"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L11743-L11744)

> This is the legacy form of this structure, which only supports regular NV indices
> (`TPM_HT_NV_INDEX`).

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of TPMS_NV_PUBLIC Structure"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L11754-L11755)

> nvIndex | TPMI_RH_NV_LEGACY_INDEX | the handle of the data area

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of (TPM_HANDLE) TPMI_RH_NV_LEGACY_INDEX Type"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L6312-L6314)

> {NV_INDEX_FIRST:NV_INDEX_LAST} | range of NV Indexes with 32-bit attributes; #TPM_RC_VALUE | error returned if the handle is out of range

---

### persistent-copy-handle-alias

**Categories:** `security`, `spec`.

**Severity:** low

**Description:**

`EntityGetLoadStatus()` validates the command handles in order. For a persistent handle, `ObjectLoadEvict()` copies the object into the lowest free object slot for the duration of the command (marking the copy `attributes.evict`) and replaces the handle with that slot's transient handle. A later transient handle of the same command that happens to name that slot then passes `IsObjectPresent()` and silently refers to the persistent object, even though no object was loaded at that handle. For example, TPM2_Duplicate(0x81000200, 0x80000000) with no transient objects loaded uses the persistent key as both `objectHandle` and `newParentHandle`. The command should fail with TPM_RC_REFERENCE_H1.

The patch also rejects a transient handle whose slot only holds such a per-command copy (`attributes.evict` SET). An object loaded with TPM2_Load, TPM2_CreatePrimary or TPM2_ContextLoad never has that flag. The command then returns TPM_RC_REFERENCE_H0 + N, as tpm-rs does.

**Security:**

Any caller can trigger this, but the aliased handle refers to a persistent object, and any authorization required for that handle is checked against the persistent object's own authValue/policy. The caller therefore gains no access to an object they could not already use through its persistent handle. The risk is confusion: a client that names a transient handle it believes is loaded (for example after a resource manager or another client flushed it) gets the command executed on a persistent object instead of a TPM_RC_REFERENCE error. The command can then use the same key in two roles (e.g. duplicating or wrapping a key under itself) or operate on an unintended key. The severity is low because no authorization is bypassed and exploiting it requires a confused or misbehaving client.

**Spec:** [TPM 2.0 (version 185), Part 3, "Handle Area Validation"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L476-L481)

> 2.  For all handles in the handle area of the command, the TPM will
>     validate that the referenced entity is present in the TPM.
>
>     1.  If the handle references a transient object, the handle shall
>         reference a loaded object (`TPM_RC_REFERENCE_H0` + N where N is the
>         number of the handle in the command).

---

### policy-capability-session-handle

**Categories:** `security`, `auth-bypass`, `spec`.

**Severity:** low

**Description:**

For `TPM_CAP_HANDLES`, `TPM_HT_LOADED_SESSION` (0x02) handles name loaded sessions and `TPM_HT_SAVED_SESSION` (0x03) handles saved session contexts, as `TPM2_GetCapability` lists them. `SessionCapGetOneLoaded()` and `SessionCapGetOneSaved()`, which `TPM2_PolicyCapability` uses, only check that the session slot is in use (`gr.contextArray[slot] != 0`), not whether the session is loaded (`contextArray[slot] <= MAX_LOADED_SESSIONS`) or saved (`> MAX_LOADED_SESSIONS`) as `SessionCapGetLoaded()`/`SessionCapGetSaved()` do. A saved session therefore exists as a loaded one and a loaded session as a saved one.

**Security:** a policy that gates an authorization on a session being loaded (or saved) with `TPM2_PolicyCapability` is satisfied by a session in the other state (low).

The patch adds the check of the slot's state.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_GetCapability"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L14307-L14314)

> For this capability, use of `TPM_HT_LOADED_SESSION` and
> `TPM_HT_SAVED_SESSION` is allowed. Requesting handles with a handle
> type of `TPM_HT_LOADED_SESSION` will return handles for loaded
> sessions. [...] If saved sessions are requested, all returned values
> will have the `TPM_HT_HMAC_SESSION` handle type because the TPM does
> not track the session type of saved sessions.

**Spec:** [TPM 2.0 (version 185), Part 2, "TPM_HT"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L3865-L3876)

> TPM_HT_LOADED_SESSION | 0x02 | **Loaded Authorization Session** - loaded sessions of type `TPM_HT_HMAC_SESSION` or `TPM_HT_POLICY_SESSION`
>
> TPM_HT_SAVED_SESSION | 0x03 | **Saved Authorization Session** - [...] This type references saved authorization session contexts for which the TPM is maintaining tracking information.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_PolicyCapability"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L11252-L11253)

> If the requested TPM *property* does not exist, the TPM will return
> `TPM_RC_POLICY` unless the *operation* is `TPM_EO_NEQ`.

---

### policy-capability-transient-handle

**Categories:** `security`, `auth-bypass`, `spec`.

**Severity:** low

**Description:**

`TPM2_PolicyCapability` asserts a condition on one property of a capability; for `TPM_CAP_HANDLES` the property is a handle, which exists if the TPM has an entity under it, and a property that does not exist satisfies only `TPM_EO_NEQ`. For a transient handle the reference calls `ObjectCapGetOneLoaded()`, which loops over every object slot from the handle's slot to `MAX_LOADED_OBJECTS` and returns TRUE for the first occupied one. A transient handle whose object was flushed (or never loaded) therefore "exists" as long as any object with a larger handle is loaded, and the comparison is made against the queried handle value itself, so an assertion such as "handle 0x80000000 is loaded" (`TPM_EO_EQ` with that handle as operandB) holds although no such object exists.

**Security:** a policy that gates an authorization on a loaded transient object with `TPM2_PolicyCapability` is satisfied by loading any other object (low: the condition is under the caller's control anyway).

The patch checks only the handle's own slot.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_PolicyCapability"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L11252-L11265)

> If the requested TPM *property* does not exist, the TPM will return
> `TPM_RC_POLICY` unless the *operation* is `TPM_EO_NEQ`.
>
> TPM_CAP_HANDLES | TPM_HANDLE | TPM_HANDLE

---

### sequence-complete-ticket-error-state

**Categories:** `security`, `dos`, `state`, `fw-limited`, `spec`.

**Severity:** low

**Description:**

For a hash sequence, `TPM2_SequenceComplete` (`src/HashCommands.c`) runs in this order:
1. Adds the last `buffer` with `CryptDigestUpdate2B()`.
2. Ends the hash with `CryptHashEnd()`, which sets the state to `HASH_STATE_EMPTY`.
3. May set `ticketSafe`.
4. Only then computes the `TPMT_TK_HASHCHECK` ticket.

In upstream ibmswtpm2 this is latent, for two reasons. `TPMI_RH_HIERARCHY` unmarshaling rejects the firmware-limited/SVN-limited handles, so the ticket computation cannot fail. Also, the result of `TicketComputeHashCheck()` is ignored. Once `bug-fix-fw-svn-limited-hierarchy-handles` accepts the handles and returns the ticket error (`TPM_RC_SVN_LIMITED` for an SVN above the current firmware SVN, `TPM_RC_FW_LIMITED` when the Firmware Secret is unavailable), the command fails *after* the hash state has been consumed. The sequence object is **not** flushed, which contradicts Part 3: after an error, "the state of the TPM is unchanged". A later `TPM2_SequenceUpdate` or retried `TPM2_SequenceComplete` then calls `CryptDigestUpdate()` on the empty state, which calls `FAIL(FATAL_ERROR_INTERNAL)` and puts the TPM into failure mode.

The patch checks the hierarchy's proof with `HierarchyGetProof()` (and wipes the copy) **before** changing the sequence, under exactly the conditions in which a ticket would be computed: a non-NULL hierarchy, and either `ticketSafe` already SET or this is the first block and `TicketIsSafe()` accepts it. If the proof is unavailable, the command fails with the sequence intact.

**Security:**

Upstream, this cannot be triggered, because limited hierarchy handles fail to unmarshal and the ticket error is ignored. With the limited handles accepted, any caller could cause a failure-mode denial of service without authorization: start a hash sequence, complete it with an SVN-limited hierarchy whose SVN is too high, then reuse the handle. Severity is low because the bug is latent in upstream ibmswtpm2.

**Spec:** [TPM 2.0 (version 185), Part 3, "Response Codes"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L922-L926)

> The normal response for any command is `TPM_RC_SUCCESS`. Any other value
> indicates that the command did not complete and the state of the TPM is
> unchanged. An exception to this general rule is that the logic
> associated with dictionary attack protection is allowed to be modified
> when an authorization failure occurs.

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of (UINT32) TPM_RC Constants (Actions)"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L2503-L2507)

> TPM_RC_FW_LIMITED | RC_FMT1 + 0x028 | the hierarchy is firmware-limited but the Firmware Secret is unavailable
>
> TPM_RC_SVN_LIMITED | RC_FMT1 + 0x029 | the hierarchy is SVN-limited but the Firmware SVN Secret associated with the given SVN is unavailable

---

### svn-fw-limited-entity-hierarchy

**Categories:** `security`, `attestation`, `fw-limited`, `spec`.

**Severity:** low

**Description:**

`EntityGetHierarchy()` determines an object's hierarchy from its `ppsHierarchy`/`spsHierarchy`/`epsHierarchy` attributes, and those attributes only ever hold the *base* hierarchy. An object in a firmware-limited or SVN-limited hierarchy (a primary or external object of `TPM_RH_FW_*`/`SVN_*`, or any descendant of one) is therefore treated as belonging to `TPM_RH_OWNER`/`TPM_RH_PLATFORM`/`TPM_RH_ENDORSEMENT`. As a result, `TPM2_Create`'s creation ticket and the `TPM2_PolicySigned`/`TPM2_PolicySecret` auth tickets for such an object are labelled with the base hierarchy and HMACed with the base hierarchy's proof. `TPM2_VerifySignature`, which goes through `GetHierarchy()`, already uses the object's limited hierarchy. Part 2 says the ticket hierarchy is "the hierarchy containing *name*" or "the hierarchy of the object used to produce the ticket", and Part 1 says an object is in the limited hierarchy even without *firmwareLimited*/*svnLimited* SET. In upstream ibmswtpm2 the bug is latent: `TPMI_RH_HIERARCHY`/`TPMI_DH_PARENT` unmarshaling rejects the limited handles, so no object can be in a limited hierarchy unless `bug-fix-fw-svn-limited-hierarchy-handles` is also applied.

The patch makes `EntityGetHierarchy()` return `object->hierarchy` when it is firmware-limited or SVN-limited (`HierarchyIsFirmwareLimited()`/`HierarchyIsSvnLimited()`). Every other object keeps the attribute-based result.

**Security:**

Once limited hierarchies are reachable, tickets for limited objects would be protected only by the base hierarchy proof. Firmware-limited and SVN-limited hierarchies exist to protect against firmware that knows the base seeds and proofs. Such firmware (for example, an older vulnerable image) could forge creation tickets, which `TPM2_CertifyCreation` would then attest, and policy auth tickets for objects in the limited hierarchy. Such tickets would also stay valid across firmware/SVN changes that should invalidate them. Exploiting this requires access to the base proof (compromised firmware). Severity is low because upstream does not expose limited hierarchies at all, so the bug is latent.

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of TPMT_TK_CREATION Structure"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L7442-L7447)

> hierarchy | TPMI_RH_HIERARCHY+ | the hierarchy containing *name*
>
> digest | TPM2B_DIGEST | This shall be the HMAC produced using a proof value of *hierarchy*.

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of TPMT_TK_AUTH Structure"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L7638-L7643)

> hierarchy | TPMI_RH_HIERARCHY+ | the hierarchy of the object used to produce the ticket
>
> digest | TPM2B_DIGEST | This shall be the HMAC produced using a proof value of *hierarchy*.

**Spec:** [TPM 2.0 (version 185), Part 1, "EvictControl of objects in firmware-limited and SVN-limited hierarchies"](../../../_agents/skills/tpm2-spec/resources/spec/part1.tcg.txt#L15520-L15529)

> Objects in a firmware-limited or SVN-limited hierarchy (including objects
> without *firmwareLimited/svnLimited* SET), cannot be made persistent by
> `TPM2_EvictControl()`.
>
> ... An object can exist within a firmware-limited (or SVN-limited)
> hierarchy and not have *firmwareLimited* (or *svnLimited*) SET. In this
> case, the object is protected by the properties of its object hierarchy,
> the root of which is a *firmwareLimited* (or *svnLimited*) hierarchy
> handle.

**Spec:** [TPM 2.0 (version 185), Part 1, "Enrollment of SVN-Limited Objects"](../../../_agents/skills/tpm2-spec/resources/spec/part1.tcg.txt#L15751-L15754)

> As the use-case for SVN-limited objects involves protection from
> vulnerable firmware that has access to base hierarchy seeds and proof
> values, users should certify SVN-limited objects via a firmware-limited
> or SVN-limited AK.

---

### svn-fw-limited-load-external

**Categories:** `security`, `input-validation`, `fw-limited`, `spec`.

**Severity:** low

**Description:**

Part 2 requires the *firmwareLimited* (bit 8) and *svnLimited* (bit 9) attributes to be CLEAR for an External object, without any condition. This differs from *fixedTPM*, which must be CLEAR only when both the public and sensitive portions are loaded. `TPM2_LoadExternal` (`src/ObjectCommands.c`) checks object attributes only through `ObjectLoad()`, and `ObjectLoad()` runs `PublicAttributesValidation()` only when a sensitive area is supplied. In that case the limited attributes are rejected indirectly, because they require *fixedTPM*, which an external object with a sensitive area must not have. A **public-only** external object with *firmwareLimited* or *svnLimited* SET is not checked at all, so it loads successfully. The TPM then holds an object whose public area claims to exist only within a firmware-limited or SVN-limited hierarchy, although it was never created in one.

The patch rejects either attribute for every external object with `TPM_RC_ATTRIBUTES + RC_LoadExternal_inPublic`. The check runs after the existing hierarchy and sensitive-area checks and before the Name is computed and the object is loaded.

**Security:**

Any caller can trigger this, because `TPM2_LoadExternal` into `TPM_RH_NULL` needs no authorization. The attacker gets a loaded public key whose attributes (and therefore its Name) carry *firmwareLimited*/*svnLimited*. A relying party that trusts these attributes as proof of limited-hierarchy confinement could be misled, for example when the object appears in TPM-produced data such as a signature verification or certification. Only a public key is involved, so no secret is exposed. A careful verifier checks the qualified name or hierarchy, which still shows the object's real hierarchy. Severity is therefore low.

**Spec:** [TPM 2.0 (version 185), Part 2, "Bit[8] - firmwareLimited"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L4706-L4730)

> If SET, the object exists only within a firmware-limited hierarchy.
>
> If CLEAR, the object can exist outside a firmware-limited hierarchy.
>
> ... **Load** | may be SET or CLEAR. **Import** | shall be CLEAR. **External** | shall be CLEAR

**Spec:** [TPM 2.0 (version 185), Part 2, "Bit[9] - svnLimited"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L4732-L4756)

> If SET, the object exists only within an SVN-limited hierarchy.
>
> If CLEAR, the object can exist outside a SVN-limited hierarchy.
>
> ... **Load** | may be SET or CLEAR. **Import** | shall be CLEAR. **External** | shall be CLEAR

---

### act-preserve-signaled

**Categories:** `state`, `spec`.

**Severity:** —

**Description:**

`ActStartup()` decides `go.preservedSignaled` by power history instead of by
startup type: it clears it only when `g_powerWasLost` is set and otherwise ORs
`go.signaledACT` into it, whatever the startup type. After a `_TPM_Init` without
power loss, a TPM Reset or TPM Restart therefore keeps a stale `preserveSignaled`
(and a TPM Restart after `TPM2_Shutdown(TPM_SU_STATE)` even sets it from the saved
`signaled` bits), a TPM Resume keeps bits of ACTs that no longer signal, and a
TPM Resume after a power loss clears it although `signaled` itself is restored by
`_ActResume()`. `TPM2_GetCapability(TPM_CAP_ACT)` then reports a
`preserveSignaled` that does not tell software whether the last system reset may
have been caused by an ACT timeout, which is the purpose of the bit.

The patch sets `go.preservedSignaled = go.signaledACT` (the `signaled` state saved
by `TPM2_Shutdown(TPM_SU_STATE)`) on TPM Resume (`SU_RESUME`) and clears it on
every other startup, as Part 2 requires.

**Spec:** [TPM 2.0 (version 185), Part 2, "TPMA_ACT"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L5639-L5646)

> The *preservedSignaled* value indicates whether a system reset may have
> been initiated due to an ACT timeout. As there is no defined
> relationship between a specific ACT and a system reset,
> *preservedSignaled* behavior is the same for all ACT.
>
> On a TPM Reset or Restart, *preservedSignaled* is CLEAR for all ACT. On a TPM Resume,
> the state of each ACT *signaled* is copied to the corresponding
> *preservedSignaled.*

---

### certify-creation-sequence-object

**Categories:** `spec`, `rc-only`.

**Severity:** —

**Description:**

TPM2_CertifyCreation accepts a hash, HMAC or event sequence object as `objectHandle`, even though a sequence object has no creation data. In this implementation `FindEmptyObjectSlot()` zeroes the whole OBJECT (a libtpms-added `MemorySet`), so the sequence's Name is the Empty Buffer. No creation ticket is ever produced for an empty Name, so the recomputed ticket never matches and the command fails with TPM_RC_TICKET, or with a `signHandle`/scheme error first, because those checks run before the object is examined. Only the response code differs from the specification's intent.

The patch returns TPM_RC_TYPE + RC_CertifyCreation_objectHandle for a sequence object, before the `signHandle` and scheme checks. This matches the TCG reference's version 185 ("Cannot certify creation of a sequence object") and tpm-rs.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_CertifyCreation", "General Description"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L6228-L6231)

> This command is used to prove the association between an object and its
> creation data. The TPM will validate that the ticket was produced by the
> TPM and that the ticket validates the association between a loaded
> public area and the provided hash of the creation data (*creationHash*).

---

### command-tag-unmarshal

**Categories:** `rc-only`, `spec`.

**Severity:** —

**Description:**

The command header validation requires every command tag other than `TPM_ST_NO_SESSIONS` and `TPM_ST_SESSIONS` to be rejected with `TPM_RC_BAD_TAG` (the `TPMI_ST_COMMAND_TAG` error code). `TPMI_ST_COMMAND_TAG_Unmarshal()` (`Unmarshal.c`) first calls `TPM_ST_Unmarshal()`, which rejects every value that is not a `TPM_ST` constant with `TPM_RC_VALUE`, and only then checks for the two command tags. A command starting with a tag such as `0x1234` therefore gets `TPM_RC_VALUE` (`0x084`) instead of `TPM_RC_BAD_TAG` (`0x01E`), while a `TPM_ST` constant that is not a command tag (e.g. `TPM_ST_ATTEST_QUOTE`) correctly gets `TPM_RC_BAD_TAG`. Only the response code differs; this also matters for TPM 1.2 compatibility, which `TPM_RC_BAD_TAG` (equal to TPM 1.2's `TPM_BADTAG`) exists for.

The patch reads the tag as a plain `UINT16`, so every value other than the two command tags is `TPM_RC_BAD_TAG`.

**Spec:** [TPM 2.0 (version 185), Part 3, "Command Header Validation"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L388-L390)

> 1.  The TPM shall successfully unmarshal a `TPMI_ST_COMMAND_TAG` and
>     verify that it is either `TPM_ST_SESSIONS` or `TPM_ST_NO_SESSIONS`
>     (`TPM_RC_BAD_TAG`).

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of (TPM_ST) TPMI_ST_COMMAND_TAG Type"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L6641-L6645)

> TPM_ST_NO_SESSIONS; TPM_ST_SESSIONS; #TPM_RC_BAD_TAG

---

### cmac-self-test

**Categories:** `self-test`, `spec`.

**Severity:** —

**Description:**

`TPM2_MAC` and `TPM2_MAC_Start` with a SYMCIPHER signing key compute a CMAC
(`TPM_ALG_CMAC`) with the block cipher of the key. `CryptCmacStart()` and the
CMAC data/end functions use the key schedule of the block cipher directly
(`ENCRYPT()`), which bypasses the `TEST()` of `CryptSymmetricEncrypt()`, so on
a TPM where AES has not been tested yet (after `_TPM_Init`, before
`TPM2_SelfTest`) the command returns a MAC computed with untested AES, and AES
stays in the `toDoList` of `TPM2_IncrementalSelfTest` (and
`TPM2_GetTestResult` keeps reporting `TPM_RC_NEEDS_TEST`). The HMAC path tests
its hash in `CryptHashStart()` (`TPM_DO_SELF_TEST(hashAlg)`). The patch runs
`TPM_DO_SELF_TEST()` on the block cipher in `CryptCmacStart()`, i.e. when
`TPM2_MAC`/`TPM2_MAC_Start` start the CMAC (Camellia has no test vectors in the
reference and is never in `g_toTest`, so it is unaffected).

**Spec:** [TPM 2.0 (version 185), Part 1, "Self-Test Modes"](../../../_agents/skills/tpm2-spec/resources/spec/part1.tcg.txt#L2926-L2929)

> If a command requires use of an untested algorithm or functional module,
> the TPM performs the test and then completes the command actions.

---

### ecc-point-coordinate-range

**Categories:** `spec`, `input-validation`, `crypto`.

**Severity:** —

**Description:**

`BnIsPointOnCurve()` (`BnMath.c`), which validates every ECC point the TPM receives (public keys of `TPM2_LoadExternal`/`TPM2_Load`, `inPoint` of `TPM2_ECDH_ZGen`, `P1`/`(x2, y2)` of `TPM2_Commit`, ...), evaluates the curve equation modulo p but never checks that the coordinates are field elements. A coordinate `x + p` (or `y + p`) passes whenever the integer still fits the `TPM2B_ECC_PARAMETER` of the curve: for every point of BN P-638 (p is about 2^637.2 in 80 bytes) and for points with small coordinates of the curves whose p is not close to 2^(8n) (e.g. NIST P-224). The TPM then accepts and keeps a non-canonical encoding of the point, so the same public key has several Names.

The patch rejects a coordinate that is not below p, as `tpm-rs` does (`TPM_RC_ECC_POINT`/`TPM_RC_KEY` like any other point off the curve).

**Spec:** [TPM 2.0 (version 185), Part 1, "ECDH"](../../../_agents/skills/tpm2-spec/resources/spec/part1.tcg.txt#L2085-L2085)

> "(Cofactor) One-Pass Diffie-Hellman, C(1e, 1s, ECC CDH)" from SP 800-56A

**Spec:** NIST SP 800-56A Rev. 3, 5.6.2.3.3 "ECC Full Public-Key Validation Routine", step 2

> Verify that xQ and yQ are integers in the interval [0, p - 1] in the case that q is an odd prime p

---

### get-test-result-needs-test

**Categories:** `self-test`, `spec`.

**Severity:** —

**Description:**

`TPM2_GetTestResult` outside Failure mode always returns `testResult =
TPM_RC_SUCCESS` with empty `outData`: `CryptGetTestResult()` is a placeholder (its own comment
says the behavior "is NOT the correct behavior for a real TPM implementation").
After `_TPM_Init`, before any `TPM2_SelfTest`, or after `TPM2_IncrementalSelfTest`
of only some algorithms, software asking for the test status is told that all
testing is complete without failure, although `g_toTest` still has untested
algorithms (the same ones that `TPM2_IncrementalSelfTest` reports in its
`toDoList`), so it cannot use this command to decide whether a
`TPM2_SelfTest` is needed.

The self tests of this reference run synchronously (`TPM2_SelfTest` finishes all
tests before it returns and an untested algorithm is tested on first use), so
testing is never "in progress" and `TPM_RC_TESTING` cannot occur. The patch
returns `TPM_RC_NEEDS_TEST` while any bit of `g_toTest` is SET and
`TPM_RC_SUCCESS` otherwise; the Failure-mode path is unchanged.

Without bug-fix-self-test-clear-untestable, algorithms that have no test stay in
`g_toTest` after `TPM2_SelfTest(fullTest = YES)` in this reference, so with only
this patch `TPM2_GetTestResult` would keep reporting `TPM_RC_NEEDS_TEST`.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_GetTestResult"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L1734-L1741)

> If `TPM2_SelfTest()` has not been executed and a testable function has
> not been tested, *testResult* will be `TPM_RC_NEEDS_TEST`. If
> `TPM2_SelfTest()` has been received and the tests are not complete,
> *testResult* will be `TPM_RC_TESTING`.
>
> If testing of all functions is complete without functional failures,
> *testResult* will be `TPM_RC_SUCCESS`. If any test failed, *testResult*
> will be `TPM_RC_FAILURE`.

---

### nv-certify-null-sign-handle-digest

**Categories:** `spec-185`, `functional`, `spec`.

**Severity:** —

**Description:**

This reference implements the pre-185 rule. For `TPM2_NV_Certify` with
`signHandle = TPM_RH_NULL`, `CryptSelectSignScheme()` replaces `inScheme` with `TPM_ALG_NULL`, and
for `size = offset = 0` the digest of the Index data is then started with the hash
algorithm of that cleared scheme, i.e. `TPM_ALG_NULL`. The response is a
`TPM_ST_ATTEST_NV_DIGEST` attestation whose `nvDigest` is an Empty Buffer,
whatever scheme the caller asked for, and a caller passing a NULL scheme gets the
same Empty Buffer instead of an error. Versions 1.83 and earlier allowed this
Empty Buffer; version 185 requires the digest to be computed with the hash
algorithm of `inScheme` and `TPM_RC_SCHEME` when the scheme or its hash algorithm
is `TPM_ALG_NULL`. Without the fix, an unsigned digest attestation (used, e.g.,
to obtain the digest of an Index larger than `MAX_NV_BUFFER_SIZE` that the caller
then checks itself) never contains the digest.

The patch saves the caller's `inScheme` before the scheme selection and, in the
digest branch with a NULL `signHandle`, returns `TPM_RC_SCHEME` (+
`RC_NV_Certify_inScheme`) if that scheme or its `hashAlg` is `TPM_ALG_NULL` and
otherwise computes the digest with its `hashAlg`. The attestation stays unsigned
(NULL signature).

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_NV_Certify"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L15942-L15951)

> If *size* and *offset* are both zero (0), then *certifyInfo* in the
> response will contain a `TPMS_NV_DIGEST_CERTIFY_INFO`, otherwise, it
> will contain a `TPMS_NV_CERTIFY_INFO`. The digest in the
> `TPMS_NV_DIGEST_CERTIFY_INFO` is created using the hash algorithm of the
> selected signing scheme.
>
> If *size* and *offset* are both zero and *signHandle* is TPM_RH_NULL,
> the digest is computed using the hash algorithm provided in *inScheme*,
> unless the scheme or hash algorithm is TPM_ALG_NULL, in which case the
> TPM shall return TPM_RC_SCHEME.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_NV_Certify"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L15960-L15962)

> Versions 1.83 and earlier allowed TPM2_NV_Certify to set the digest in
> `TPMS_NV_DIGEST_CERTIFY_INFO` to an Empty Buffer if size and offset were zero
> and signHandle was TPM_RH_NULL.

---

### nv-undefine-defined-index

**Categories:** `input-validation`, `rc-only`, `spec`.

**Severity:** —

**Description:**

The `nvIndex` handle of `TPM2_NV_UndefineSpace` and `TPM2_NV_UndefineSpaceSpecial` is a `TPMI_RH_NV_DEFINED_INDEX`, which admits only the ordinary and external NV Index ranges and returns `TPM_RC_VALUE` for anything else, including the permanent NV handles (`0x12xxxxxx`). ibmswtpm2 defines `TPMI_RH_NV_DEFINED_INDEX_Unmarshal()` but its command dispatch table (`CommandDispatchData.h`) unmarshals `nvIndex` of both commands as `TPMI_RH_NV_INDEX`, which also accepts the permanent NV range. A permanent NV handle therefore passes handle unmarshaling and the command fails later with another response code: for example `TPM2_NV_UndefineSpaceSpecial(0x12E08E2C, 0x01000000)` returns the type error of the second handle, `TPM_RC_VALUE + TPM_RC_H + TPM_RC_2` (`0x284`), instead of `TPM_RC_VALUE + TPM_RC_H + TPM_RC_1` (`0x184`). Only the response code differs; the command still fails.

The patch adds a `TPMI_RH_NV_DEFINED_INDEX` handle dispatch entry and uses it for `nvIndex` of both commands, as the TCG reference does.

**Spec:** [TPM 2.0 (version 185), Part 3, Table "TPM2_NV_UndefineSpace Command"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L14989-L14989)

> TPMI_RH_NV_DEFINED_INDEX | nvIndex | the NV Index to remove from NV space

**Spec:** [TPM 2.0 (version 185), Part 3, Table "TPM2_NV_UndefineSpaceSpecial Command"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L15058-L15058)

> TPMI_RH_NV_DEFINED_INDEX | @nvIndex | Index to be deleted

**Spec:** [TPM 2.0 (version 185), Part 2, "TPMI_RH_NV_DEFINED_INDEX"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L6285-L6286)

> ... It does not apply to permanent NV Indexes,
> which are architecturally defined.

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of (TPM_HANDLE) TPMI_RH_NV_DEFINED_INDEX Type"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L6293-L6297)

> {NV_INDEX_FIRST:NV_INDEX_LAST} | range of NV Indexes with 32-bit attributes; {EXTERNAL_NV_FIRST:EXTERNAL_NV_LAST} | range of external NV Indexes; #TPM_RC_VALUE | error returned if the handle is out of range

---

### persist-public-only-objects

**Categories:** `spec-185`, `spec`.

**Severity:** —

**Description:**

This reference implements the pre-185 rule of `TPM2_EvictControl`: it refuses to
make a transient object persistent when `attributes.publicOnly` is SET (for
example the public-only object loaded by `TPM2_LoadExternal(hierarchy =
TPM_RH_OWNER)`) and returns `TPM_RC_ATTRIBUTES` + `RC_EvictControl_objectHandle`.
Older versions of the specification did not allow persisting public-only objects
(for NV space efficiency); version 185 removed that condition, so only objects in
the NULL, firmware-limited or SVN-limited hierarchies, and temporary or `stClear`
objects, are rejected. Without the fix, software written for version 185 cannot
persist an external public key (for example a verification key for
`TPM2_PolicyAuthorize` or `TPM2_VerifySignature`) and must reload it after every
TPM Reset.

The patch drops the `publicOnly` condition, so only temporary and `stClear`
objects are rejected, as in version 185. The persistent copy keeps
`attributes.publicOnly` (`NvAddEvictObject()` stores the whole `OBJECT`), so it
still has neither authValue nor authPolicy available. Found by differential
fuzzing.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_EvictControl"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L13748-L13761)

> If *objectHandle* references a Transient Object:
>
> 1.  The TPM shall return `TPM_RC_ATTRIBUTES` if
>
>     1.  it is in the hierarchy of `TPM_RH_NULL` or a firmware-limited or
>         SVN-limited hierarchy, or
>
>         Older versions of the specification did not allow an object to be persisted
>     when only the public portion of the object was loaded (for NV space efficiency).
>     Support for persisting public-only objects was added in version 185.
>
>     2.  the *stClear* is SET in the object or in an ancestor key.

---

### response-code-positions

**Categories:** `spec`, `rc-only`.

**Severity:** —

**Description:**

The response-code position constants (`RC_<Command>_<name>`) of seven command
headers do not follow the Part 3 command layout, where handles are numbered
`TPM_RC_H + n` and parameters `TPM_RC_P + n` counting only the parameters after
the handles: the only handle of `TPM2_ChangePPS`, `TPM2_ContextSave`,
`TPM2_NV_ReadPublic`, `TPM2_PolicyGetDigest` and `TPM2_SequenceUpdate` is defined
as parameter 1 (`TPM_RC_P + TPM_RC_1`); the first parameter of
`TPM2_HierarchyChangeAuth` (`newAuth`) and `TPM2_SequenceUpdate` (`buffer`) is
numbered 2; and the `startTimeout` parameter of `TPM2_ACT_SetTimeout` is defined as
handle 2 (`TPM_RC_H + TPM_RC_2`). Three of these constants are used by action
code, so the reported P/N fields are wrong: `TPM2_HierarchyChangeAuth` with an
oversized `newAuth` returns `TPM_RC_SIZE` for parameter 2 instead of parameter 1,
`TPM2_SequenceUpdate` on an object that is not a sequence returns `TPM_RC_MODE`
for parameter 1 instead of handle 1, and `TPM2_ACT_SetTimeout(startTimeout =
UINT32_MAX)` on an ACT that is not signaling returns `TPM_RC_VALUE` for handle 2
instead of parameter 1 (the other constants are latent: no code returns them
today). Software that uses the position to identify the offending handle or
parameter is misled, and the response codes differ from other implementations.

The patch redefines the constants: the handles as `TPM_RC_H + TPM_RC_1` and the
parameters as `TPM_RC_P + TPM_RC_1`.

**Spec:** [TPM 2.0 (version 185), Part 2, "Response Code Formats"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L2186-L2193)

> There are 64 errors with this format. The errors can be associated with
> a parameter, handle, or session. The error number for this format is in
> the low-order 6 bits (5:0). When an error is associated with a parameter,
> `TPM_RC_P` (0x040) is added and N is set to the parameter number.
>
> In the Reference Code, for a `RC_FMT1` response code, a
> constant of the form `RC_Command_parameterName` is the one based
> parameter number (`TPM_RC_n`) plus `TPM_RC_P`.

**Spec:** [TPM 2.0 (version 185), Part 2, "Response Code Formats"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L2204-L2209)

> For an error associated with a handle, a parameter number (1 to 7) is
> added to the N field. For an error associated with a session, a value of
> 8 plus the session number (1 to 7) is added to the N field. In other
> words, if P is clear, then a value of 0 to 7 in the N field will
> indicate a handle error, and a value of 8 - 15 will indicate a session
> error.

---

### rsa-key-bits-unmarshal

**Categories:** `input-validation`, `spec`.

**Severity:** —

**Description:**

`TPMI_RSA_KEY_BITS` admits exactly the RSA key sizes the TPM implements (`$RSA_KEY_SIZES_BITS`), with `TPM_RC_VALUE` for any other size. The hand-written `TPMI_RSA_KEY_BITS_Unmarshal()` (`Unmarshal.c`) hard-codes 1024, 2048 and 3072 regardless of the `RSA_1024`/`RSA_2048`/`RSA_3072`/`RSA_4096` profile switches. With `RSA_4096 = YES` (the upstream default and the profile used here) a 4096-bit key is rejected with `TPM_RC_VALUE` although it is implemented: `TPM2_TestParms`, `TPM2_CreatePrimary`/`TPM2_Create` and `TPM2_LoadExternal` of RSA-4096 keys fail. Conversely, with `RSA_3072 = NO` an RSA-3072 `keyBits` is accepted while unmarshaling: `TPM2_TestParms` reports RSA-3072 as supported, and `TPM2_LoadExternal` of a 3072-bit public key fails only later at the oversized modulus (`TPM_RC_SIZE`) instead of with `TPM_RC_VALUE` at `keyBits`.

The patch makes each `case` conditional on the matching `RSA_*` switch and adds the missing `case 4096`, as in the TCG reference's generated unmarshaler.

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of (RSA) (TPM_KEY_BITS) TPMI_RSA_KEY_BITS Type"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L9766-L9768)

> $RSA_KEY_SIZES_BITS | the number of bits in the supported key; #TPM_RC_VALUE | error when key size is not supported

---

### self-test-clear-untestable

**Categories:** `self-test`, `functional`, `spec`.

**Severity:** —

**Description:**

`TestAlgorithm()` handles an algorithm that has no self test (KEYEDHASH, XOR,
MGF1, ECDAA, SYMCIPHER, the KDFs, ...) and an algorithm that is not implemented by
clearing its bit only in the caller's `toTest` vector (`CLEAR_BIT(alg, *toTest)`),
not in the global `g_toTest`. `TPM2_SelfTest(fullTest = YES)` sets `g_toTest` to
every implemented algorithm, so afterwards these algorithms stay on the `toDoList`
of `TPM2_IncrementalSelfTest` forever: neither another `TPM2_SelfTest` nor a
`TPM2_IncrementalSelfTest` naming them removes them, although the TPM has nothing
left to test for them (right after `_TPM_Init` they are not listed at all). The
`toDoList` thus never becomes empty after a full self test, contrary to its
definition as the list of algorithms that have not been tested, and software that
waits for an empty `toDoList` never sees one.

The patch uses `CLEAR_BOTH(alg)` in both places, which clears the bit in the
caller's vector and in `g_toTest`, as the TCG reference (tcgtpm) does.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_SelfTest"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L1524-L1527)

> This command causes the TPM to perform a test of its capabilities. If
> the *fullTest* is YES, the TPM will test all functions. If *fullTest* =
> NO, the TPM will only test those functions that have not previously been
> tested.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_IncrementalSelfTest"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L1634-L1638)

> The TPM will return in *toDoList* a list of algorithms that are yet to
> be tested. This list is not the list of algorithms that are scheduled to
> be tested but the algorithms/functions that have not been tested. Only
> the algorithms on the *toTest* list are scheduled to be tested by this
> command.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_IncrementalSelfTest"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L1659-L1661)

> If *toDoList* is empty, then no additional tests are required and
> `TPM_RC_TESTING` will not be returned in subsequent commands and no
> additional delay will occur in a command due to testing.

---

### sequence-object-hierarchy

**Categories:** `spec`, `functional`.

**Severity:** —

**Description:**

`FindEmptyObjectSlot()` zeroes the whole OBJECT (a libtpms-added `MemorySet`, replacing the reference's clearing of the attributes only), which also removes the reference's `object->hierarchy = TPM_RH_NULL`. Objects without a parent, namely hash, HMAC and event sequence objects (see `ObjectCreateHashSequence()`), are therefore left with `hierarchy = 0`, which is not a valid hierarchy handle. TPM2_ContextSave of a sequence object then reports `hierarchy = 0` in the TPMS_CONTEXT instead of TPM_RH_NULL, although sequence objects are in the NULL hierarchy. The context blob's hierarchy field is wrong, and clients or resource managers that inspect it see an invalid value.

The patch sets `object->hierarchy = TPM_RH_NULL` after the `MemorySet`, as the TCG reference does, so TPM2_ContextSave reports TPM_RH_NULL.

**Spec:** [TPM 2.0 (version 185), Part 1, "Hierarchy"](../../../_agents/skills/tpm2-spec/resources/spec/part1.tcg.txt#L11593-L11597)

> The hierarchy parameter of the context indicates which of the hierarchy
> proof values are used in the creation of the protection values for the
> context. For objects, this value is determined by the hierarchy of the
> object and may be `TPM_RH_NULL` for a Temporary Object. Sequence objects
> and sessions are in the NULL hierarchy.

---

### session-audit-attribute-dependency

**Categories:** `spec`, `rc-only`.

**Severity:** —

**Description:**

`RetrieveSessionData()` rejects `auditExclusive`/`auditReset` without `audit` only
for a password session (`TPM_RS_PW`); on an HMAC or policy session whose `audit`
attribute is CLEAR the two bits are silently ignored. The command then continues
and fails later with another response code (e.g. a later session's unmarshaling
error, `TPM_RC_SYMMETRIC` or `TPM_RC_BAD_AUTH`), or succeeds, instead of being
rejected with `TPM_RC_ATTRIBUTES` for that session. Part 2 allows these bits only
when `audit` is SET and reserves them for a different meaning when `audit` is
CLEAR in future versions.

The patch adds the check to `RetrieveSessionData()` right after the
duplicate-handle check, before the decrypt/encrypt/audit checks, and returns
`TPM_RC_ATTRIBUTES` + the session index when `auditExclusive` or `auditReset` is
SET while `audit` is CLEAR. Found by differential fuzzing.

**Spec:** [TPM 2.0 (version 185), Part 2, "TPMA_SESSION"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L4981-L4988)

> In this version, if *audit* is CLEAR, *auditExclusive* must be CLEAR in
> the command and will be CLEAR in the response. In a future version,
> this bit may have a different meaning if *audit* is CLEAR. See
> "Exclusive Audit Session" clause in TPM 2.0 Part 1.
>
> In this version, if *audit* is CLEAR, *auditReset* must be clear in the
> command and will be CLEAR in the response. In a future version, this
> bit may have a different meaning if *audit* is CLEAR.

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of (UINT8) TPMA_SESSION Bits"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L5023-L5034)

> 1 | auditExclusive | **SET (1):** In a command, this setting indicates that
> the command should only be executed if the session is exclusive at the start of
> the command. In a response, it indicates that the session is exclusive. This
> setting is only allowed if the *audit* attribute is SET (TPM_RC_ATTRIBUTES).
> ...
> 2 | auditReset | **SET (1):** In a command, this setting indicates that the
> audit digest of the session should be initialized and the exclusive status of
> the session SET. This setting is only allowed if the *audit* attribute is SET
> (TPM_RC_ATTRIBUTES).

---

### set-algorithm-set-pp-command

**Categories:** `spec`, `functional`.

**Severity:** —

**Description:**

Part 1 allows any command with `TPM_RH_PLATFORM` in the Description column of one of its handles to be added to the list of commands that require Physical Presence, and Part 3, `TPM2_PP_Commands`, admits every command with a `TPMI_RH_PLATFORM` (or `TPMI_RH_PROVISION`, `TPMI_RH_CLEAR`, `TPMI_RH_HIERARCHY`) handle. `TPM2_SetAlgorithmSet` authorizes `authHandle`, a `TPMI_RH_PLATFORM` with the Description `TPM_RH_PLATFORM`, but its entry in the reference's command attribute table lacks `PP_COMMAND`, so `TPM2_PP_Commands` silently discards it from *setList*: the platform cannot make it require Physical Presence, and it never appears in `TPM_CAP_PP_COMMANDS`. The TCG reference version 185 gives it `PP_COMMAND`.

The patch adds `PP_COMMAND` to its attributes.

**Spec:** [TPM 2.0 (version 185), Part 1, "Physical Presence Authorization"](../../../_agents/skills/tpm2-spec/resources/spec/part1.tcg.txt#L5547-L5552)

> The TPM maintains a table of the commands that require that PP be
> asserted to authorize command execution. Only certain commands can be
> included in this table. If, in Part 3, the schematic for a
> command has `TPM_RH_PLATFORM` in the "Description" column for one of the
> handles, then that command can be added to the list of commands that
> require PP. Otherwise, it cannot.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_PP_Commands"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L13005-L13008)

> Only commands with handle types of `TPMI_RH_PLATFORM`,
> `TPMI_RH_PROVISION`, `TPMI_RH_CLEAR`, or `TPMI_RH_HIERARCHY` can be
> gated with Physical Presence. If any other command is in either list, it
> is discarded.

**Spec:** [TPM 2.0 (version 185), Part 3, Table "TPM2_SetAlgorithmSet Command"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L13123-L13123)

> TPMI_RH_PLATFORM | \@authHandle | TPM_RH_PLATFORM

---

### sm2-p256-kdf-hash

**Categories:** `spec`, `functional`.

**Severity:** —

**Description:**

The curve table `eccCurves` (`CryptEccData.c`) gives SM2 P-256 the recommended KDF `TPM_ALG_KDF1_SP800_56A` with `TPM_ALG_SM3_256`, and `TPM2_ECC_Parameters` returns it in `parameters.kdf` even though this profile does not implement SM3 (`ALG_SM3_256` is `NO`). The `TPMT_KDF_SCHEME` of the response then holds a `TPMI_ALG_HASH` value outside the interface type: the same TPM rejects that value (`TPM_RC_HASH`) wherever a caller passes it back, so the recommendation cannot be used. Without SM3 there is no implementable recommended KDF for the curve, and the field "may be `TPM_ALG_NULL`".

The patch keeps the SM3 entry only with `ALG_SM3_256` and reports `TPM_ALG_NULL` otherwise, as `tpm-rs` does (version 185 reports `TPM_ALG_NULL` for every curve).

**Spec:** [TPM 2.0 (version 185), Part 2, "TPMI_ALG_HASH"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L6367-L6378)

> `TPMI_ALG_HASH` is an interface type of all the hash algorithms
> implemented on a specific TPM. ... if the algorithm is not implemented in a
> specific TPM, that algorithm is not included in the interface type.

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of TPMS_ALGORITHM_DETAIL_ECC Structure"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L10002-L10003)

> kdf | TPMT_KDF_SCHEME+ | the default KDF and hash algorithm recommended for use in secret sharing operations (may be `TPM_ALG_NULL`)

---

### svn-fw-limited-evict-control

**Categories:** `spec`, `rc-only`, `fw-limited`.

**Severity:** —

**Description:**

`TPM2_EvictControl` (`src/ContextCommands.c`) correctly refuses to make persistent a transient object that is in a firmware-limited or SVN-limited hierarchy (`HierarchyIsFirmwareLimited()`/`HierarchyIsSvnLimited()` on `evictObject->hierarchy`). However, it reports this with `TPM_RC_HIERARCHY + RC_EvictControl_objectHandle`. Part 3 (version 185) lists this case under `TPM_RC_ATTRIBUTES`, together with objects of `TPM_RH_NULL` and objects with *stClear* SET in themselves or an ancestor. `TPM_RC_HIERARCHY` is meant for an object that is not in the proper hierarchy as determined by *auth*. The object is still rejected, so only the response code differs. The patch returns `TPM_RC_ATTRIBUTES + RC_EvictControl_objectHandle` instead. Upstream, this difference is latent: `TPMI_RH_HIERARCHY`/`TPMI_DH_PARENT` unmarshaling rejects the limited handles, so an object can be in a limited hierarchy only when `bug-fix-fw-svn-limited-hierarchy-handles` is also applied.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_EvictControl", "General Description"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L13748-L13761)

> If *objectHandle* references a Transient Object:
>
> 1.  The TPM shall return `TPM_RC_ATTRIBUTES` if
>
>     1.  it is in the hierarchy of `TPM_RH_NULL` or a firmware-limited or
>         SVN-limited hierarchy, or
>
>     ...
>
>     2.  the *stClear* is SET in the object or in an ancestor key.

**Spec:** [TPM 2.0 (version 185), Part 1, "EvictControl of objects in firmware-limited and SVN-limited hierarchies"](../../../_agents/skills/tpm2-spec/resources/spec/part1.tcg.txt#L15520-L15522)

> Objects in a firmware-limited or SVN-limited hierarchy (including objects
> without *firmwareLimited/svnLimited* SET), cannot be made persistent by
> `TPM2_EvictControl()`.

---

### symmetric-unique

**Categories:** `interop`, `crypto`, `spec`.

**Severity:** —

**Description:**

`CryptComputeSymmetricUnique()` computes `unique` of a `TPM_ALG_SYMCIPHER` or
`TPM_ALG_KEYEDHASH` object as `HMAC_nameAlg(seedValue, sensitive)` when the object
is a parent (`restricted` and `decrypt` SET: a symmetric storage key or a
derivation parent) and as the digest `H_nameAlg(seedValue || sensitive)` only for
the other objects. Part 1 defines a single formula, the digest, for every
keyed-hash and symmetric object. The `unique` (and hence the Name) of every
symmetric or keyed-hash parent created by `TPM2_Create`/`TPM2_CreatePrimary`/
`TPM2_CreateLoaded` therefore differs from the one a spec-conformant TPM or
software computes for the same sensitive values, and because the same function
checks the public/sensitive binding when a sensitive area is loaded, such a parent
built by external software per the specification (for `TPM2_LoadExternal` or
`TPM2_Import`) is rejected with `TPM_RC_BINDING`, while blobs created by this TPM
fail the same check on a conformant one.

The patch disables the HMAC branch (`if(0 && ...)`), so `unique` is
`H_nameAlg(obfuscate || key)` for every keyed-hash and symmetric object, parents
included.

**Spec:** [TPM 2.0 (version 185), Part 1, "TPM_ALG_KEYEDHASH"](../../../_agents/skills/tpm2-spec/resources/spec/part1.tcg.txt#L10662-L10682)

> #### TPM_ALG_KEYEDHASH
>
> This type is used for an HMAC key or data block. The computation for
> *unique* for a KeyedHash object is:
>
> $$ \mathit{unique} := \mathbf{H}_{\mathit{nameAlg}} (\mathit{obfuscate} \parallel \mathit{key}) $$ {#eq:keyedhash-sym}
>
> where
>
> $\mathbf{H}_{\mathit{nameAlg}}$ is the hash using *nameAlg* from the object
> template; $\mathit{obfuscate}$ is the contents of *seedValue.buffer* in the
> object's sensitive area; $\mathit{key}$ is the contents of sensitive.bits.buffer
> in the object's sensitive area; this will be either an HMAC key, a data blob, or
> a symmetric key.

**Spec:** [TPM 2.0 (version 185), Part 1, "TPM_ALG_SYMCIPHER"](../../../_agents/skills/tpm2-spec/resources/spec/part1.tcg.txt#L10684-L10687)

> #### TPM_ALG_SYMCIPHER
>
> This type is used for a symmetric block cipher key. The *unique* value
> is computed as shown in @eq:keyedhash-sym.

---

### template-size

**Categories:** `input-validation`, `spec`.

**Severity:** —

**Description:**

The maximum size of a `TPM2B_TEMPLATE` is `sizeof(TPMT_PUBLIC)`, which Part 2 defines as the octet-aligned size of the structure without padding. `TPM2B_TEMPLATE_Unmarshal()` (`Unmarshal.c`) passes the C `sizeof(TPMT_PUBLIC)` to `TPM2B_Unmarshal()` as the maximum size, and the C size includes the alignment padding caused by the 4-byte alignment of the `UINT32` members (`TPMA_OBJECT` and the `exponent` of `TPMS_RSA_PARMS`): 356 bytes instead of 350 with this profile (RSA-2048, 66-byte `authPolicy` for SHA-512). A `TPM2_CreateLoaded` whose `inPublic` template is 351 to 356 bytes long is therefore accepted by the unmarshaler and processed further (so it fails later with another response code, or not at all) instead of being rejected with `TPM_RC_SIZE` for `inPublic`. This is the same kind of padding issue as `tpmu-name-size`. There is no memory-safety impact: the C buffer of `TPM2B_TEMPLATE` has the padded size, so the extra bytes still fit.

The patch computes the unpadded size `TPMT_PUBLIC_PACKED_SIZE` from the members (`type`, `nameAlg`, `objectAttributes`, `authPolicy`, the larger of the packed `TPMS_RSA_PARMS` and `TPMS_ECC_PARMS`, and `TPMU_PUBLIC_ID`) and uses it as the bound.

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of TPM2B_TEMPLATE Structure"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L11079-L11082)

> size | UINT16 | size of publicArea; buffer[size]{:sizeof(TPMT_PUBLIC)} | BYTE | the public area

**Spec:** [TPM 2.0 (version 185), Part 2, "Data Alignment"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L1120-L1123)

> The data structures in this specification use octet alignment for all
> structures. When used in a table to indicate a maximum size, the
> sizeof() function returns the octet-aligned size of the structure, with
> no padding.

---

### tk-verified-tags

**Categories:** `spec-185`, `input-validation`, `spec`.

**Severity:** —

**Description:**

This reference was written before version 185 and unmarshals a `TPMT_TK_VERIFIED`
(the `checkTicket` of `TPM2_PolicyAuthorize`) only with `tag = TPM_ST_VERIFIED`;
any other tag fails with `TPM_RC_TAG`. Version 185 added
`TPM2_VerifySequenceComplete()` and `TPM2_VerifyDigestSignature()`, whose tickets
carry the new tags `TPM_ST_MESSAGE_VERIFIED` (0x8026) and `TPM_ST_DIGEST_VERIFIED`
(0x8027), and a tag-selected `metadata` field (`TPMU_TK_VERIFIED_META`, a
`TPMI_ALG_HASH` for `TPM_ST_DIGEST_VERIFIED`) between `hierarchy` and the HMAC.
A version 185 command carrying such a ticket (for example a NULL Verified Ticket
with one of the new tags) is rejected at unmarshaling with `TPM_RC_TAG`
(+ the parameter position) instead of being parsed and judged by
`TPM2_PolicyAuthorize`, so the response code differs from a version 185 TPM, and
a `TPM_ST_DIGEST_VERIFIED` ticket would be mis-parsed if its tag were accepted
without the metadata.

The patch accepts both new tags and, for `TPM_ST_DIGEST_VERIFIED`, unmarshals
(and discards) the `TPMI_ALG_HASH` metadata before the HMAC. No such ticket can be
valid on this TPM (it implements neither `TPM2_VerifySequenceComplete` nor
`TPM2_VerifyDigestSignature`), so `TPM2_PolicyAuthorize` still rejects it when it
checks the ticket.

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of TPMT_TK_VERIFIED Structure"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L7539-L7554)

> Table: Definition of TPMT_TK_VERIFIED Structure
>
> tag | TPM_ST | ticket structure tag
> #TPM_RC_TAG | | error returned when *tag* is not one of the values in @tbl:tpm-st-for-signatures
> hierarchy | TPMI_RH_HIERARCHY+ | the hierarchy containing *keyName*.
> \[tag\]metadata | TPMU_TK_VERIFIED_META | Additional (if any) metadata required in order to validate the ticket.

**Spec:** [TPM 2.0 (version 185), Part 2, Table "TPM_ST Values For Signature Verification Commands"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L7527-L7537)

> Table: TPM_ST Values For Signature Verification Commands
>
> `TPM_ST_VERIFIED`: `TPM2_VerifySignature()`; `TPM_ST_MESSAGE_VERIFIED`:
> `TPM2_VerifySequenceComplete()`; `TPM_ST_DIGEST_VERIFIED`:
> `TPM2_VerifyDigestSignature()`.

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of TPMU_TK_VERIFIED_META Union"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L7462-L7476)

> verified | TPMS_EMPTY | `TPM_ST_VERIFIED`; messageVerified | TPMS_EMPTY |
> `TPM_ST_MESSAGE_VERIFIED`; digestVerified | TPMI_ALG_HASH |
> `TPM_ST_DIGEST_VERIFIED` | The hash algorithm or XOF used to produce the digest
> that was verified

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_VerifySequenceComplete"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L7359-L7359)

> `TPM2_VerifySequenceComplete()` was added in version 185.

**Spec:** [TPM 2.0 (version 185), Part 3, "TPM2_VerifyDigestSignature"](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L7443-L7443)

> `TPM2_VerifyDigestSignature()` was added in version 185.

---

### tpm-st-unmarshal

**Categories:** `rc-only`, `spec`.

**Severity:** —

**Description:**

The `TPM_ST` constants table has no `#TPM_RC_VALUE` row, so unmarshaling a `TPM_ST` performs no value check; the structures that require a particular tag check it themselves and return `TPM_RC_TAG` (for example the tickets `TPMT_TK_CREATION` and `TPMT_TK_VERIFIED`). `TPM_ST_Unmarshal()` (`Unmarshal.c`) rejects every value that is not a `TPM_ST` constant with `TPM_RC_VALUE`, so a ticket with a tag such as `0x0303` in `TPM2_PolicyAuthorize` or `TPM2_CertifyCreation` fails with `TPM_RC_VALUE` (e.g. `TPM_RC_VALUE + TPM_RC_P + TPM_RC_4`, `0x4C4`) instead of `TPM_RC_TAG` (`0x4D7`). Only the response code differs; the ticket is still rejected.

The patch disables the value check in `TPM_ST_Unmarshal()`, so any `UINT16` unmarshals as a `TPM_ST`, as in the TCG reference; the tickets keep their own tag checks. Command tags are not affected (see `command-tag-unmarshal`), and `TPMI_ST_ATTEST` is output-only.

**Spec:** [TPM 2.0 (version 185), Part 2, "Parameter Unmarshaling Errors"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L1146-L1150)

> When an error is encountered while unmarshaling a command parameter, an
> error response code is returned and no command processing occurs. A
> table defining a data type may have response codes embedded in the table
> to indicate the error returned when the input value does not match the
> parameters of the table.

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of (UINT16) TPM_ST Constants"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L2790-L2911)

> TPM_ST_RSP_COMMAND | 0x00C4 | *tag* value for a response; used when there is an error in the tag. ... TPM_ST_FU_MANIFEST | 0x8029 | tag for a structure describing a Field Upgrade Policy

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of TPMT_TK_CREATION Structure"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L7438-L7440)

> tag {TPM_ST_CREATION} | TPM_ST | ticket structure tag; #TPM_RC_TAG | error returned when *tag* is not TPM_ST_CREATION

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of TPMT_TK_VERIFIED Structure"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L7544-L7547)

> tag | TPM_ST | ticket structure tag; #TPM_RC_TAG | error returned when *tag* is not one of the values in @tbl:tpm-st-for-signatures

---

### tpmu-name-size

**Categories:** `input-validation`, `spec`.

**Severity:** —

**Description:**

`TPM2B_NAME` is bounded by `sizeof(TPMU_NAME)`, and the largest `TPMU_NAME` member is a `TPMT_HA` of 66 octets (a 2-octet algorithm ID plus a SHA-512 digest), so a Name longer than 66 octets must be rejected with `TPM_RC_SIZE`. In `src/TpmTypes.h`, `TPMU_NAME` is a C union with a `TPM_HANDLE` (`UINT32`) member, whose 4-byte alignment pads the union from 66 to 68 bytes. `TPM2B_NAME` unmarshaling uses this padded C size, so 67- and 68-octet Names in command parameters (for example `objectName`/`newParentName` of `TPM2_PolicyDuplicationSelect`, `objectName` of `TPM2_MakeCredential`, or `keySign` of `TPM2_PolicyAuthorize`) are accepted and processed further instead of being rejected with `TPM_RC_SIZE`. There is no memory-safety impact: the C buffer has the padded size, so the extra bytes still fit.

The patch declares the `handle` member as `BYTE handle[sizeof(TPM_HANDLE)]` (same size, alignment 1), so `sizeof(TPMU_NAME)` is the 66 octets of `TPMT_HA`.

**Spec:** [TPM 2.0 (version 185), Part 2, "TPM2B_NAME"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L7200-L7204)

> The type of Name in the structure is determined by context and the
> *size* parameter. If *size* is four, then the Name is a handle. If
> *size* is zero, then no Name is present. Otherwise, the size shall be
> the size of a `TPM_ALG_ID` plus the size of the digest produced by the
> indicated hash algorithm.

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of TPM2B_NAME Structure"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L7211-L7214)

> size | UINT16 | size of the Name structure; name[size]{:sizeof(TPMU_NAME)} | BYTE | the Name structure

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of TPMU_NAME Union"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L7188-L7192)

> digest | TPMT_HA | when the Name is a digest; handle | TPM_HANDLE | when the Name is a handle

**Spec:** [TPM 2.0 (version 185), Part 2, "Data Alignment"](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L1120-L1123)

> The data structures in this specification use octet alignment for all
> structures. When used in a table to indicate a maximum size, the
> sizeof() function returns the octet-aligned size of the structure, with
> no padding.

---

### camellia-key-bits-unmarshal

**Categories:** `input-validation`, `spec`.

**Severity:** —

**Description:**

`TPMI_CAMELLIA_KEY_BITS` admits the Camellia key sizes the TPM implements (`$CAMELLIA_KEY_SIZES_BITS`, a subset of {128, 192, 256}), with `TPM_RC_VALUE` for any other size. The hand-written `TPMI_CAMELLIA_KEY_BITS_Unmarshal()` (`Unmarshal.c`) hard-codes 128 regardless of the `CAMELLIA_128`/`CAMELLIA_192`/`CAMELLIA_256` profile switches. With the upstream profile (`CAMELLIA_128 = YES`, `CAMELLIA_256 = YES`), every Camellia-256 symmetric definition is rejected with `TPM_RC_VALUE` while unmarshaling: `TPM2_TestParms` reports Camellia-256 as unsupported, and SYMCIPHER keys, storage keys and sessions with Camellia-256 cannot be created or started, although Camellia-256 is implemented (`TPM_CAP_ALGS` lists `TPM_ALG_CAMELLIA`, and the self-test and crypto code handle 256-bit keys).

The patch makes each `case` conditional on the matching `CAMELLIA_*` switch and adds the missing `case 192` and `case 256`, as in the TCG reference's generated unmarshaler.

**Spec:** [TPM 2.0 (version 185), Part 2, Table "Definition of TPMI_!ALG.S_KEY_BITS Types" (TPMI_CAMELLIA_KEY_BITS)](../../../_agents/skills/tpm2-spec/resources/spec/part2.tcg.txt#L8846-L8848)

> TPMI_CAMELLIA_KEY_BITS | {128, 192, 256}

---

### zgen-2phase-mqv-sm2

**Categories:** `security`, `dos`, `crypto`, `spec`.

**Severity:** low

**Description:**

`C_2_2_MQV()` declares the curve order `bnN` and the coordinate `bnXeB` with
`CRYPT_ECC_NUM()` but never sets them. `avf1()` therefore uses
`f = (SizeInBits(0) + 1) / 2 = 0`, and the following
`ModMult(bnTa, bnDsA, bnTa, bnN)` divides by zero (`FATAL_ERROR_DIVIDE_ZERO`):
every `TPM2_ZGen_2Phase` with `TPM_ALG_ECMQV` puts the TPM into failure mode
(denial of service by any user of an ECC decryption key). Even with `bnN` set,
`avf(Q_e,B)` would be the constant `2^f` instead of a function of the x
coordinate of `Q_e,B`. `avf1()` and `avfSm2()` reduce `x` modulo `2^f` with
`MaskBits()`, whose mask keeps `64 - (f mod 64)` bits of the last word instead of
`f mod 64` (80 instead of 112 bits for NIST P-224), so the associated value is
wrong whenever `f` is not a multiple of 64. `ComputeWForSM2()` returns
`MostSigBitNum(n) / 2 - 1`, but the most significant bit number is zero-based,
one less than `ceil(log2(n))`, so `avfSM2()` uses `f` one smaller than Part 1's
`ceil(ceil(log2(n)) / 2) - 1` and the SM2 Z value does not match a conformant
peer. Both key exchanges return `TPM_RC_NO_RESULT` when Z is the point at
infinity (which the caller can force for MQV with
`Q_s,B := -[avf(Q_e,B)^-1]Q_e,B`), where Part 3 requires an Empty Point.

The patch sets `bnN` to the curve order and `bnXeB` to the x coordinate of
`Q_e,B`, reduces `x` modulo `2^f` with a modular reduction (`MaskBits()` itself is
left alone: the random-number code uses it), computes `f` from the size of `n` in bits, and returns success with
the Empty Point (the caller initializes `outZ1` empty) for a Z at infinity.

**Security:** an authorized user of any ECC decryption key puts the TPM into
failure mode with one `TPM2_ZGen_2Phase(TPM_ALG_ECMQV)` (until the next
`_TPM_Init`).

**Spec:** [TPM 2.0 (version 185), Part 1, "Full MQV"](../../../_agents/skills/tpm2-spec/resources/spec/part1.tcg.txt#L17261-L17304)

> 1.  Set $\mathit{f} := \lceil \frac{\lceil {\mathit{log}}_2(n)\rceil}{2} \rceil$
>
> 2.  Set *x'* = 2*$^f$* + (*x* mod 2*$^f$* )
>
> ...
>
> 7.  set *t$_A$* $:=$ (*d$_{e,A}$* + *d$_{s,A}$* $·$ **avf**(*Q$_{e,A}$*)) (mod *n*)
>
> 8.  set *outZ1* $:=$ \[*h* $·$ *t$_A$*\] (*Q$_{e,B}$* + \[**avf**(*Q$_{e,B}$*)\](*Q$_{s,B}$*))

**Spec:** [TPM 2.0 (version 185), Part 1, "SM2 Key Exchange"](../../../_agents/skills/tpm2-spec/resources/spec/part1.tcg.txt#L17589-L17628)

> 1.  set $\mathit{f} := \lceil \frac{\lceil log_2(\mathit{n}) \rceil}{2} \rceil - 1$
>
> 2.  set *x'* $:=$ 2$^f$ + (*x* (mod 2$^f$))

**Spec:** [TPM 2.0 (version 185), Part 3, TPM2_ZGen_2Phase](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L4221-L4222)

> If a computation of either Z produces the point at infinity, then the
> corresponding Z value will be an Empty Point.

Part 1, "SM2 Key Exchange Protocol", step 6 reads "if Z is the point at infinity, return
failure". Part 3 defines the response of `TPM2_ZGen_2Phase` for every scheme it supports
(`TPM_ALG_ECDH`, `TPM_ALG_ECMQV` and `TPM_ALG_SM2`), while Part 1 describes the protocol
without a response code, so the Empty Point of Part 3 applies to SM2 as well.

**Spec:** [TPM 2.0 (version 185), Part 1, "SM2 Key Exchange Protocol"](../../../_agents/skills/tpm2-spec/resources/spec/part1.tcg.txt#L17630-L17672)

> 6.  if *Z* is the point at infinity, return failure

---

### ecc-decrypt-c1-point

**Categories:** `input-validation`, `spec`.

**Severity:** —

**Description:**

`TPM2_ECC_Decrypt` passes `C1` to `CryptEccDecrypt()`, which ignores the
result of `TpmEcc_PointMult(C1, C1, D, ...)`: for a `C1` that is not on the
curve the multiplication fails with `TPM_RC_ECC_POINT`, `C1` is left unchanged
and used as `P2 = (x2, y2)`, so the command fails with `TPM_RC_VALUE` at the
`C3` check (or, for a `C3` the caller computed over `C1`, returns a "plaintext"
unmasked with a value unrelated to the key). The decryption of
GB/T 32918.4-2016, which Part 1 implements, starts by verifying that `C1` is on
the curve. The patch checks `C1` after the scheme selection and returns
`TPM_RC_ECC_POINT + RC_ECC_Decrypt_C1`, as `TPM2_ECDH_ZGen` does for its input
point.

**Spec:** [TPM 2.0 (version 185), Part 1, "SM2 Encryption and Decryption"](../../../_agents/skills/tpm2-spec/resources/spec/part1.tcg.txt#L17674-L17680)

> These clauses describe the encryption and decryption process of GB/T
> 32918.4-2016 as implemented in the TPM.

---

### ecc-select-scheme-null

**Categories:** `spec-185`, `rc-only`, `spec`.

**Severity:** —

**Description:**

`CryptEccSelectScheme()` returns FALSE when both the key's `kdf` and `inScheme`
are `TPM_ALG_NULL`, so `TPM2_ECC_Encrypt`/`TPM2_ECC_Decrypt` fail with
`TPM_RC_SCHEME + RC_ECC_Encrypt_inScheme`/`RC_ECC_Decrypt_inScheme` before any
other check. Version 185 (`CryptoCommon_EccSelectScheme()`) selects the NULL
scheme and rejects it in `CryptoEcc_Encrypt()`/`CryptoEcc_Decrypt()` like every
other scheme but KDF2: a bare `TPM_RC_SCHEME`, after the check of `C1`. The
patch drops the `scheme != TPM_ALG_NULL` condition so that the reference
follows version 185.

**Spec:** [TPM 2.0 (version 185), Part 3, TPM2_ECC_Encrypt](../../../_agents/skills/tpm2-spec/resources/spec/part3.tcg.txt#L4303-L4306)

> If the default key scheme is `TPM_ALG_NULL`, an appropriate *inScheme*
> is required. If the default key scheme is not `TPM_ALG_NULL`, the key
> scheme and *inScheme* must be the same, and the scheme must be a valid
> encryption scheme.

### attest-obfuscate-hash

**Categories:** `crypto`, `privacy`, `spec`.

**Severity:** low

**Description:**

`FillInAttestInfo()` (`src/Attest_spt.c`) hard-codes `CONTEXT_INTEGRITY_HASH_ALG` for the `"OBFUSCATE"` `CryptKDFa()` call instead of using `signObject->publicArea.nameAlg` (falling back to `CONTEXT_INTEGRITY_HASH_ALG` only when `signHandle` is `TPM_RH_NULL`).

**Spec:** TPM 2.0 (version 185), Part 1, "Privacy Administrator"; Part 3, `SignAttestInfo`.

---

### authsize-rc

**Categories:** `input-validation`, `rc-only`, `spec`.

**Severity:** low

**Description:**

`ExecuteCommand()` (`src/ExecCommand.c`) returns `TPM_RC_SIZE` when `command.authSize < 9 || command.authSize > command.parameterSize`, and `ParseSessionBuffer()` (`src/SessionProcess.c`) returns `TPM_RCS_SIZE + TPM_RC_S + TPM_RC_4` when more than `MAX_SESSION_NUM` (3) sessions remain in `authSize`. Part 3, Section 5.5 (items 3 and 4.3) specifies `TPM_RC_AUTHSIZE`.

**Spec:** TPM 2.0 (version 185), Part 3, Section 5.5, "Session Area Validation".

---

### clear-preserve-clear-count

**Categories:** `security`, `state`, `spec`.

**Severity:** medium

**Description:**

`TPM2_Clear()` (`src/HierarchyCommands.c`) zeroes `gr.clearCount`, allowing `TPMA_OBJECT_ST_CLEAR` platform contexts saved before a TPM Restart to become loadable again after `TPM2_Clear`. Removing `gr.clearCount = 0` keeps saved `stClear` platform contexts invalid across `TPM2_Clear`.

**Spec:** TPM 2.0 (version 185), Part 1, "Clear Control"; Part 3, `TPM2_Clear`.

---

### clock-read-clear-orderly

**Categories:** `state`, `spec`.

**Severity:** low

**Description:**

`TPM2_ReadClock()` (`src/ClockCommands.c`) and unsigned `SignAttestInfo()` (`src/Attest_spt.c` with `signKey == NULL`) return Clock without calling `NvClearOrderly()`, permitting a subsequent `TPM2_Startup(STATE)` to retain stale orderly clock state.

**Spec:** TPM 2.0 (version 185), Part 1, Section 33.3.3, "Orderly State".

---

### ecc-parms-kdf

**Categories:** `input-validation`, `spec`.

**Severity:** low

**Description:**

`TPMS_ECC_PARMS_Unmarshal()` (`src/Unmarshal.c`) accepts non-HKDF KDF schemes via `TPMT_KDF_SCHEME_Unmarshal()` and fails later on `hashAlg` (`TPM_RC_HASH`), whereas `HKDF` is the only supported KDF for `TPMS_ECC_PARMS.kdf` (DHKEM) and unsupported KDFs fail with `TPM_RC_KDF`.

**Spec:** TPM 2.0 (version 185), Part 2, Table "Definition of TPMS_ECC_PARMS Structure".

---

### nv-clear-stclear-writedefine

**Categories:** `input-validation`, `spec`.

**Severity:** low

**Description:**

`NvDefineSpace()` (`src/NV_spt.c`) and `TPM2_NV_DefineSpace()` (`src/NVCommands.c`) reject `TPMA_NV_CLEAR_STCLEAR` together with `TPMA_NV_WRITEDEFINE` (`TPM_RCS_ATTRIBUTES`). The specification permits both attributes together, and `NvEntityStartup()` already unlocks `WRITELOCKED` when `TPMA_NV_WRITTEN` is cleared on `TPM2_Startup(CLEAR)`.

**Spec:** TPM 2.0 (version 185), Part 1, "TPMA_NV_CLEAR_STCLEAR"; Part 2, `TPMA_NV`.

---

### nv-read-unwritten-before-auth

**Categories:** `security`, `spec`.

**Severity:** medium

**Description:**

`CheckAuthSession()` (`src/SessionProcess.c`) checks the NV Index `authValue` and dictionary attack logic before `TPMA_NV_WRITTEN` on self-authorized `TPM2_NV_Read` and `TPM2_NV_Certify`, logging DA failures or returning `TPM_RC_AUTH_FAIL` instead of `TPM_RC_NV_UNINITIALIZED`.

**Spec:** TPM 2.0 (version 185), Part 3, Section 31.1, "NV Storage".

---

### user-with-auth-policy-fail

**Categories:** `input-validation`, `rc-only`, `spec`.

**Severity:** low

**Description:**

`CheckAuthSession()` (`src/SessionProcess.c`) returns `TPM_RC_AUTH_UNAVAILABLE` instead of `TPM_RC_POLICY_FAIL + S(n)` when authorizing a loaded non-sequence object (`publicOnly == CLEAR`) whose `userWithAuth` attribute is CLEAR with a password or HMAC session in `AUTH_USER` role.

**Spec:** TPM 2.0 (version 185), Part 3, Section 5.6, item 7.1.

### nv-public2-permanent-nv

**Categories:** `input-validation`, `nv`, `rc-only`, `spec`.

**Severity:** low

**Description:**

`TPMU_NV_PUBLIC_2_Unmarshal()` (`Unmarshal.c`) dispatches `TPM_HT_PERMANENT_NV` to `TPMS_NV_PUBLIC_Unmarshal()`, which validates `nvIndex` against `TPMI_RH_NV_LEGACY_INDEX` (`0x01000000..=0x01FFFFFF`) instead of `TPM_HT_PERMANENT_NV` (`0x12000000..=0x12FFFFFF`). As a result it accepts ordinary NV handles and rejects permanent NV handles with `TPM_RC_VALUE`.

**Spec:** TPM 2.0 (version 185), Part 2, Section 13.7, Table "Definition of TPMT_NV_PUBLIC_2 Structure".

---

## Locality problems (not patched)

The differential tests run every command at locality 0: the harness entry point `difftest_run_command()` (`harness-difftest-entry-points.patch`) has no locality parameter and always calls `_rpc__Send_Command(0, ...)`, `testing::tpm::Tpm` mirrors only locality-0 commands to the reference, and the fuzzer has no locality step. Problems that need a command at another locality can therefore not be reached by the differential tests, and this directory ships no patch for them. They are listed here for the record; `tpm-rs` behaves as described in the specification, which its own (unmirrored, `Tpm::new_unmirrored`) E2E tests check.

The `platform-pcr-attributes.patch` of this directory is not a locality fix: it aligns the PCR attributes of PCRs 16-23 with `tpm-rs` (a platform choice), which are also visible at locality 0 (`TPM_CAP_PCR_PROPERTIES`, the PCR auth/policy attributes), so it stays.

### pcr-extended-locality

Not patched (previously `bug-fix-pcr-extended-locality.patch`, `src/PCR.c` `PCRIsResetAllowed`/`PCRIsExtendAllowed`); `tpm-rs` test: `e2e::platform_signals::extended_locality_cannot_extend_or_reset_pcrs`.

**Categories:** `security`, `ub`, `spec`.

**Severity:** high

**Description:**

`PCRIsResetAllowed()` and `PCRIsExtendAllowed()` (`src/PCR.c`) turn the command locality into a bit with `localityBits << commandLocality` and test it against the PCR's 5-bit reset/extend locality bitmap (localities 0-4). For an extended locality (32-255) the shift amount is at least the width of the promoted `int`, which is C undefined behavior. With the usual x86 code generation the shift count is taken modulo 32 and the result is truncated to the `UINT8` `localityBits`, so localities 32-36, 64-68, 96-100, ... alias localities 0-4 (e.g. locality 67 acts as locality 3 and locality 68 as locality 4). TPM2_PCR_Extend, TPM2_PCR_Event and TPM2_PCR_Reset sent from such an extended locality are then accepted on PCRs whose attributes restrict them to localities 2-4: the D-RTM PCRs 17-22 can be extended, and PCRs 20-22 (reset localities 2 and 4) can be reset. The `DRTM_PCR` check, which forbids PCR_Reset at locality 4, compares `commandLocality == 4` and so does not stop an extended locality that aliases locality 4. Other compilers or optimizations may produce different results.

An extended locality is a single integer, not a member of the 0-4 bitmap, so both functions should return FALSE for any locality above 4 and the commands should fail with TPM_RC_LOCALITY, as they do in `tpm-rs`.

**Security:**

To trigger this, the caller must be able to send commands at an extended locality. The platform asserts the locality (hardware or interface signaling), so software at locality 0 cannot choose it. On a platform that defines extended localities, though, any software that is given such a locality (for example a TEE or management engine assigned locality 32+) can extend or reset the D-RTM PCRs. Those PCRs are meant to be changed only by the D-RTM sequence or by localities 2-4. As a result the attacker can forge or replay a D-RTM measurement chain, and sealed data, PolicyPCR-protected keys and remote attestation that trust PCRs 17-22 would accept it. The severity is high because this breaks the locality-based integrity of the D-RTM PCRs. The behavior also depends on undefined behavior, so it can change with the compiler. It is mitigated on platforms that never assert extended localities (most PC-client systems).

**Spec:** [TPM 2.0 (version 185), Part 1, "Locality"](../../../_agents/skills/tpm2-spec/resources/spec/part1.tcg.txt#L12447-L12460)

> The locality value is represented as a byte and locality values have two
> separate representations. Localities 0 through 4 are represented as bits
> in the byte with 0000 0001$_{2}$ representing locality 0 and
> 0001 0000$_{2}$ representing locality 4. This representation
> allows multiple localities to be represented in a single byte as long as
> the localities are in the range of 0-4. This representation of locality
> is compatible with previous families of this specification.
>
> A second representation is for localities above 4. These are called
> *extended localities*. For extended localities, the locality byte is an
> integer value representing the locality. Because of the format for
> localities 0-4, the first extended locality is 32. The range of extended
> localities is 32-255. The locality value may indicate only one extended
> locality at a time.
