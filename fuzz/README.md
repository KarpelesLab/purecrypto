# Fuzz tests

Coverage-guided fuzz targets for the network and file-format parsers in
the `purecrypto` crate. Built with [`cargo-fuzz`] + [libFuzzer].

The parent crate's stable-Rust PR CI does **not** run this directory.
Fuzzing requires nightly Rust; see `.github/workflows/fuzz.yml` for the
weekly-cron + manual-dispatch CI job that does run the targets. That job
runs each target for a few minutes and keeps the corpus libFuzzer grows
in the Actions cache (`fuzz/corpus/<target>`, one entry per target), so
coverage accumulates across weeks; it is a smoke budget, not a campaign.

[`cargo-fuzz`]: https://github.com/rust-fuzz/cargo-fuzz
[libFuzzer]: https://llvm.org/docs/LibFuzzer.html

## Running a single target

```bash
# One-time install:
cargo +nightly install cargo-fuzz

# 60-second run:
cd /path/to/purecrypto
cargo +nightly fuzz run x509_certificate -- -max_total_time=60
```

When libFuzzer finds an interesting input, it saves it in
`fuzz/corpus/x509_certificate/<hash>` for future re-seeding. A crash
input goes to `fuzz/artifacts/x509_certificate/crash-<hash>`.

## Running every target (smoke)

```bash
for t in $(cargo +nightly fuzz list); do
    echo "=== $t ==="
    cargo +nightly fuzz run "$t" -- -max_total_time=30 || break
done
```

## Reproducing a crash

```bash
cargo +nightly fuzz run x509_certificate fuzz/artifacts/x509_certificate/crash-XXXX
```

## Adding a new target

1. Add `[[bin]]` entry to `fuzz/Cargo.toml`.
2. Create `fuzz_targets/<name>.rs` following the skeleton:
   ```rust
   #![no_main]
   use libfuzzer_sys::fuzz_target;
   fuzz_target!(|data: &[u8]| {
       let _ = purecrypto::module::ParseTarget::from_bytes(data);
   });
   ```
3. Add the target name to the matrix in `.github/workflows/fuzz.yml`.
4. (Optional) Drop a few hand-picked seed inputs in
   `fuzz/corpus/<name>/`. libFuzzer will seed itself with random bytes
   otherwise, but a real seed corpus speeds up coverage convergence
   significantly.

## What's intentionally not fuzzed

- **AEAD decrypt** — the math is shape-oblivious; framing is covered by
  the TLS/DTLS/QUIC record targets.
- **Raw-bytes key constructors** (`X25519StaticSecret::from_bytes`,
  `Ed25519PublicKey::from_bytes`, …) — length-checked at the boundary.
- **Signature verification math** — differential testing against known
  vectors is the right tool. The *decoding* layers are covered: DER ECDSA
  via `ecdsa_sig_der`, the LMS / XMSS signature parsers via `lms_parse` /
  `xmss_parse`, ML-DSA's `z` / hint unpacking via `mldsa_verify`, both
  halves of a composite ML-DSA signature via `composite_mldsa`, Falcon's
  key and Golomb-Rice `s2` decoders via `falcon_verify`, and SLH-DSA's
  fixed-layout verifier via `slhdsa_verify`.
- **Pure crypto primitives** (cipher cores, hash cores, bignum ops) —
  handle any input by design. The exceptions are the places where a
  primitive *parses*: `hasher_from_state` covers the exported hasher-state
  importers, `pairing_points` the BLS12-381 / BN254 / BLS12-377 point, GT,
  scalar and BLS key / signature decoders, and `ec_explicit_params` the
  validation of attacker-chosen curve parameters (`ec-custom`).

## Targets that drive more than a parser

Most targets hand the input to one decoder. These do more, and their
module docs describe the input layout:

- `tls12_reneg_feed` completes a real TLS 1.2 handshake between two
  in-process connections on every iteration, derives the record keys from
  the `KeyLog` sink, and then interprets the input as a script: start a
  renegotiation, send data, forward / rewrite / inject / drop records. It
  is the only target that reaches the RFC 5746 state machine. It runs a
  few hundred iterations per second, not tens of thousands.
- `hasher_from_state` and `ec_explicit_params` can start from a genuine
  value built in the harness (an exported state, a pinned explicit curve)
  and apply fuzz-chosen patches to it, so the later validation stages are
  reachable without a seed corpus.
- `tls_import_established` and `quic_import_established` apply an edit list
  to a genuine exported connection, import it, and then run it (records or
  datagrams captured from the real client, writes, timers, key updates,
  close), because a bad carried limit or counter only bites in use.
- `x509_certificate` and `x509_csr` also wrap the input as the extension
  values of an otherwise well-formed certificate / request, so the
  extension decoders run on every input.

## Feature coverage

`fuzz/Cargo.toml` enables every opt-in feature that adds `#[cfg]` arms to
a parser a target already drives (`legacy-ec`, `ec-custom`,
`legacy-ciphers`, `dsa`, `legacy-hashes`, …). When a new feature gates
code inside an existing parser, add it there: otherwise the target keeps
building and silently skips the new arms.

## Triage convention

A new crash is a real bug until proven otherwise. Workflow:

1. Reproduce locally — `cargo +nightly fuzz run <target> <crash-input>`.
2. If the parser should have rejected the input gracefully, fix it in
   `src/` (separate `fix(...)` commit) and add the input as a named
   regression seed under `fuzz/corpus/<target>/regression-<short-desc>`.
3. If the crash is a `debug_assert!` over an invariant the parser
   *does* guarantee, mark the assert with a comment and leave the seed
   in the corpus.
