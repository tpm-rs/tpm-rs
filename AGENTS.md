# tpm-rs Architecture & Guidelines

## High-Level Architecture

`tpm-rs` is a Rust implementation of a TPM 2.0 stack split into modular crates.

### Workspace Crates
- **`tpm2`** *(not in `default-members`)*: `#![no_std]` core types, constants, errors, command/response structs (`Command: Message`, `UnmarshalMessage`), wire marshalling (`Marshal`/`Unmarshal`), `Connection` trait, platform traits (`tpm2::platform`), and static crypto traits/dispatch (`tpm2::crypto`). Its default features enable **all** algorithms (so running `--workspace` widens `tpm2-engine` and fails to compile); check/lint/test it alone (`-p tpm2`). Includes `tpm2::crypto::CtrDrbg<E: CtrDrbgCipher>`, a shared `#![no_std]` SP 800-90A `CTR_DRBG` (defaulting to AES-256) with `CryptRand.c`'s `Block_Cipher_df`.
- **`tpm2-engine`**: `#![no_std]` TPM 2.0 execution engine (`Engine<'a, P: Platform>`) implementing `tpm2::Connection`, command handlers, sessions, NV storage (`IndexState`), self-tests, ACTs, and byte-exact TCG reference context serialization. Algorithm, command (`cc-*`), and profile settings are opt-in Cargo features; SHA-512 is an optional default feature (`sha512`).
- **Cryptographic Backends** *(all implement `tpm2::crypto::Crypto` and use `tpm2::crypto::CtrDrbg` for seeded RNGs and `Rng::instantiate_seeded`, aligning with `tcgtpm` and `ibmswtpm2`)*:
  - **`tpm2-openssl`**: OpenSSL backend (`OpensslBackend`, `OpensslRng`, requires `std`). Default backend for `tpm2-platform-linux`, `tpm2-simulator`, and `testing`.
  - **`tpm2-rustcrypto`**: Pure-Rust `#![no_std]` backend (`RustCrypto`, `RustCryptoRng`; opt-in `rsa` feature adds `alloc`).
  - **`tpm2-boringssl`** *(not in `default-members`)*: BoringSSL `#![no_std]` (no `alloc`) backend (`BoringSsl`, `BoringSslRng`). Requires building BoringSSL first (`crates/tpm2-boringssl/boringssl.py build`).
- **`tpm2-platforms/linux`** (crate `tpm2-platform-linux`): Linux `Platform` (`LinuxPlatform`), virtual clock, and opt-in `reference-rng` feature (`ReferenceEntropy`, `GlibcRand`, `VirtualClock`, `reference_rng()`), which uses pure-Rust `OpensslRng::new_reference` (on `CtrDrbg`) for deterministic differential testing.
- **`tpm2-simulator`**: In-process `Simulator` (`tpm2::Connection` + `PlatformConnection`) and MSSIM TCP server binary (`src/main.rs`).
- **`tpm2-client`**: Client library for talking to a TPM 2.0 device or simulator.
- **`tpm2-tcp`**: TCP transport implementing `tpm2::Connection` (MSSIM protocol).
- **`xtask`**: Workspace maintenance tasks.
- **`testing`**: Black-box E2E (`tests/e2e/`) and Go parity (`tests/go/`) test suite via `testing::tpm::Tpm` (uses `openssl` + `reference-rng` and virtual time — always use `_common::sleep`, never `std::thread::sleep`). With a `target-*` feature (`target-tcgtpm`, `target-tcgtpm-v185`, `target-ibmswtpm2`), mirrors every command and platform signal to the C reference TPM and asserts byte-for-byte parity (see `differential.md`).
- **`testing/crypto`** (crate `testing-crypto`): Shared cryptographic test vector suite (`openssl`, `rustcrypto`, `boringssl`), `tcgtpm` seeded `CTR_DRBG` vector checks, and cross-backend interop tests (`openssl_rustcrypto`, `boringssl_rustcrypto`).
- **`testing/fuzz`** *(standalone workspace, excluded from root)*: Differential `cargo fuzz` harness (`diff_conversation`); see `testing/fuzz/README.md`.

## Test & Check Commands

Always use `--release` for full test runs (debug builds are significantly slower and should only be used for debugging a single test). Every `Makefile` test target uses `--release`. Note: `cargo` is at `$HOME/.cargo/bin/cargo`.

### Full Verification
```bash
# Full test suite (workspace, tpm2, reference-rng, no-SHA-512, backends,
# differential targets, in-process reference, optional features, vTPM profile)
make test

# Formatting, clippy (workspace, tpm2, all differential targets, all optional
# features, reference-rng, vTPM profile, no-SHA-512), and rustdoc
make lint
```

### Formatting, Linting & Docs
```bash
cargo check
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets -p tpm2 -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p tpm2
```

### Core & Profile Tests
```bash
# Default workspace members (`make test-workspace`)
cargo test --release

# `tpm2` alone with all algorithm features (`make test-tpm2`)
cargo test --release -p tpm2

# C reference RNG tests (`make test-reference-rng`)
cargo test --release -p tpm2-platform-linux --features reference-rng

# TPM without SHA-512 (`make test-no-sha512`)
cargo test --release -p tpm2-engine --no-default-features --features dev_crypto_openssl
cargo test --release -p tpm2-platform-linux --no-default-features --features openssl,reference-rng

# Optional algorithm/command/setting features (`make test-features`)
make test-features

# vTPM profile (`make test-vtpm`)
cargo test --release -p tpm2-engine --features nv-memory-size-32k,context-hash-sha256,rsa-sensitive-prime-only,fixed-size-context
```

### Cryptographic Backend Tests
Do **not** enable `boringssl` and `openssl` together in `testing-crypto` (both link `libcrypto`).
```bash
# OpenSSL + RustCrypto suites, `openssl_rustcrypto` interop, and `tpm2-engine` on RustCrypto
make test-backends

# OpenSSL + RustCrypto backend & interop tests
cargo test --release -p testing-crypto

# BoringSSL backend & `boringssl_rustcrypto` interop tests
crates/tpm2-boringssl/boringssl.py build
cargo test --release -p testing-crypto --no-default-features --features boringssl,rustcrypto
cargo clippy --release -p tpm2-boringssl --all-targets -- -D warnings

# `tpm2-engine` with RustCrypto backend
cargo test --release -p tpm2-engine --no-default-features --features dev_crypto_rustcrypto,sha512
```

### Differential & In-Process Reference Tests
```bash
# All three C reference targets (`tcgtpm`, `tcgtpm-v185`, `ibmswtpm2`)
make test-differential

# Single target (`tcgtpm` has no SHA-512, so it uses `--no-default-features`)
cargo test --release -p testing --no-default-features --features target-tcgtpm
cargo test --release -p testing --features target-tcgtpm-v185   # needs TPM-Internal access
cargo test --release -p testing --features target-ibmswtpm2

# Reproduce a failing differential test with the seed it printed
# TPM_REFERENCE_SEED=<pid>:<realtime_ms> cargo test --release -p testing --features target-<name> <test> -- --exact

# In-process reference tests (`make test-inproc`)
cargo test --release -p testing --no-default-features --features target-tcgtpm,fuzz-inproc --lib inproc
cargo test --release -p testing --no-default-features --features target-tcgtpm,fuzz-inproc --test e2e reset_determinism
cargo clippy --all-targets -p testing --no-default-features --features target-tcgtpm,fuzz-inproc -- -D warnings
```

### Fuzzing & Go E2E Tests
```bash
# Fuzz crate (own workspace; unit tests need REFERENCE_BIN of target-tcgtpm)
(cd testing/fuzz && cargo test --release --lib && cargo test --release --bin gen_dict --bin trace2conv --bin to_test)
(cd testing/fuzz && cargo clippy --all-targets -- -D warnings && cargo clippy --all-targets --features inproc -- -D warnings)
cargo fuzz build --fuzz-dir testing/fuzz
cargo fuzz build --fuzz-dir testing/fuzz -O -s none --features inproc diff_conversation

# Go E2E tests (run only when explicitly requested)
./_agents/skills/go-tests/run-go-tests.sh --release
```

## Coding Style
- **Idiomatic Rust**: Follow the [Google Rust Style Guide](https://google.github.io/styleguide/rustguide.html).
- **No Unsafe Code**: Core and pure-Rust crates (`tpm2`, `tpm2-engine`, `tpm2-rustcrypto`, `tpm2-platform-linux`, `tpm2-client`, `tpm2-simulator`, `tpm2-tcp`, `xtask`) must include `#![forbid(unsafe_code)]`. `unsafe` is confined to C FFI crates/modules: `tpm2-openssl`, `tpm2-boringssl`, and `testing` (`differential` -> `src/differential/inproc.rs`).
- **`#![no_std]` Core Crates**: `tpm2` and `tpm2-engine` are `#![no_std]` with no `alloc` or `libc` dependencies, and `tpm2-engine` links no C code.
- **Documentation & Tests**: Write clear doc comments on public APIs and thorough unit/edge-case tests.

---
**Note:** Keep `AGENTS.md` concise and update it when workspace crates, architecture, or test/check commands change.
