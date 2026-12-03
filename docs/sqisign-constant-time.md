# SQIsign: constant-time rework

The crate requires every algorithm to be constant time in secret data.
SQIsign (`src/sqisign/`, feature `sqisign`) is a port of the round-3
reference implementation, which is constant time only in its `gf`, `ec`,
`hd` and lattice-reduction code and treats its quaternion layer as variable
time. This page tracks the work to close the gap, step by step, so the
state is recorded in the repository rather than in a review thread. The
module documentation ("Side channels" in `src/sqisign/mod.rs`) states what
holds today.

Hard constraint for every step: **outputs do not change**. The 3 × 100
official KAT vectors stay byte-exact
(`cargo test --release --features sqisign,cipher --lib sqisign -- --include-ignored`).
In particular, the number of PRNG bytes drawn must stay what the reference
draws, which constrains how bounds can be fixed (see G below).

## Measuring

The Valgrind harness (`tests/ct_valgrind.rs`; see
[validation.md](validation.md#machine-code-validation-valgrind-memcheck))
has two SQIsign cases:

- `sqisign_lvl1_field_ladders` (default, in CI): `GF(p²)` arithmetic and the
  ladders on secret scalars. Must stay at **0 errors**.
- `sqisign_lvl1_full` (**opt-in**, outside the default run and CI): level-I
  key generation from a secret seed, then signing with a classified private
  key and secret randomness; only the public key and the signature are
  declassified. It runs only when a filter names it exactly:

  ```sh
  valgrind --tool=memcheck --error-exitcode=1 --track-origins=yes \
    --leak-check=no --errors-for-leak-kinds=none --num-callers=40 \
    --error-limit=no --expensive-definedness-checks=yes \
    <ct_valgrind binary> sqisign_lvl1_full
  ```

  (the flags of `.github/workflows/ct-valgrind.yml`; build the binary as that
  workflow does, release profile with `CT_FEATURES`).

**The measure is distinct source sites**, i.e. the innermost SQIsign
`file:line` plus the error kind, not Valgrind's context count. About 50,000
of the ~57,000 contexts are a single line, the modular exponentiation in
`MontCtx::pow`, which Valgrind cannot unwind out of, so every hit gets a new
garbage stack. Site counts move by a few when unrelated edits shift lines or
change inlining; compare file by file.

## Plan and progress

| step | scope | status | sites (full case) |
|---|---|---|---|
| 1 | opt-in `sqisign_lvl1_full` harness case + baseline inventory | done | 383 (baseline) |
| 2 | leaks in the code the module claims constant time (curve, theta, pairings/dlog, LLL); declassify degenerate-input verdicts and the published curves | done | 363 |
| 3 | big-integer layer: public bounds (A), compare/bitsize (D), `Ibz::mul`/loop-bound leftovers (H), Montgomery context and modexp (E), and the PRNG-draw-length decision (G) | to do | |
| 4 | big-integer CT algorithms: division (B), gcd/xgcd/invmod (C), primality/Jacobi/Legendre/sqrt (F) | to do | |
| 5 | quaternion, Qlapoty and id2iso control flow; verdict declassification with written key-independence arguments; then make `sqisign_lvl1_full` a default CI case and add levels III and V | to do | |

### Step 2 results

Fixed (each output-identical, KATs byte-exact):

- `Ibz::mul` skipped a row for a zero multiplier limb, a branch on the
  operand's value; the lattice reduction multiplies secret values through it.
  The shortcut is gone (the row adds nothing, so the result is unchanged).
- `select_basis` (Minkowski selection in the LLL package): LLVM lowered
  `ct_select32` on a 0/1 comparison result into `cmp; je` despite the opaque
  mask. The comparison results now pass through `ct_is_nonzero01`
  (`black_box`); the disassembly shows only `setcc`.
- `fp2_dlog_2e` (Tate-pairing dlog): no early return in the recursion, and
  the result is copied at the fixed `NWORDS_ORDER` width instead of the
  secret-length `to_digits` copy.
- Degenerate-input checks on secret points in the bi-ladder
  (`xdblmul`, `ec_biscalar_mul`), `ec_theta_to_montgomery` and the theta
  chain (gluing, special-case evaluation, splitting) are masks accumulated
  while the work runs in full; only the final verdict is declassified, once
  per operation (`ct::declassify_value`, with the justification at the
  site: these cases never occur for well-formed inputs, and failure aborts).
  `ec_is_two_torsion` lost its early return.
- The published curves `E_pk`, `E_aux` and `E_chall` are normalised and
  declassified by `ec_normalize_published_curve` before their torsion-basis
  hint searches (whose loop counts are the published hints). `E_com` is not.
- The bi-ladder's `A = 0` doubling choice (it also runs on a not-yet-published
  model of the auxiliary curve) is a masked select of both doublings.

Result: the files the module claims constant time (`fp.rs`, `fp2.rs`,
`ec.rs`, `hd.rs`, `biext.rs`, `lll.rs`) have **no** direct site left and no
big-integer site reached from them (154 such contexts at baseline, 0 now,
not counting the `MontCtx::pow` unwinding artifact).
`sqisign_lvl1_field_ladders` is still at 0 errors.

## Remaining inventory (after step 2)

363 sites: 339 in the big-integer layer (`ibz.rs`), 24 in the layers above.

### Big-integer layer (`ibz.rs`), by root cause

| cat | what | step |
|---|---|---|
| A | bounds derived from values: `bitlen` set from `bitsize()` in `probab_prime` (`copy_bits`), `xgcd`, `sqrt_floor`, `invmat`, `set_from_hex`; every later loop count / slice length on that value (`add`, `sub`, `neg`, `cneg`, `normalise`, `copy_bits`, `to_digits`, `is_zero`, `is_one`, `is_positive`, `abs_limbs`, shifts, `mul` bounds). Fix: bounds as pure functions of public bounds, or full `IBZ_NLIMBS` loops with masks | 3 |
| B | division: `mp_divmod` (incl. the `__udivti3` software division), `div`, `modulo`, `mod_digit`. Fix: fixed-width CT long division (`ct_div128_by64` exists) | 4 |
| C | gcd, xgcd, Lehmer (`lehmer_step`, `strip`), `invmod`. Fix: safegcd (Bernstein–Yang) over a fixed iteration count; `invmod_2e` already CT for powers of two | 4 |
| D | `cmp`, `mp_compare`, `bitsize`, `two_adic` early-exit scans. Fix: full-width masked versions (`bitsize_ct` exists) | 3 |
| E | `MontCtx` (`new`, `mul`, `add`, `sub`, `pow`, `to_mont`, `to_ibz`, `eq`): exponent-length loop, conditional final subtraction, `mp_divmod` for `R mod n` | 3 |
| F | primality and residuosity: `bpsw`, `strong_lucas`, `mr_round`, `probab_prime`, `find_jacobi_minus_one`, `jacobi_small`, `legendre`, `sqrt_floor` | 4 |
| G | `rand_interval` with a secret bound: the number of PRNG bytes drawn depends on the bound's bit length (seen via `bpsw`'s extra Miller–Rabin rounds in `quat_ideal_small_equivalent_coprime_enumeration`), so the PRNG stream position becomes secret (also `prng.rs:38`). **Needs a decision**: squeeze the maximum length and keep the offset secret (KAT-compatible), or fix a public bound (changes KATs) | 3 |

### Quaternion, ideal, Qlapoty, id2iso and protocol layers

| site | leak | fix | step |
|---|---|---|---|
| `ideal.rs` `quat_ideal_create_o0_pow_two` (181, 182, 193) | parity case split on the secret generator | CT select between the cases | 5 |
| `ideal.rs` `quat_random_ideal_o0_given_prime_norm` (243, 253) | rejection on Legendre symbol and `tmp & 3`; `if bit & 1` | declassify the per-draw verdict (fresh randomness, key-independent) with a CT body; CT select | 5 |
| `ideal.rs` `quat_ideal_create_o0_inert` (470, 475, 476) | parity / `two_adic` case split | CT select | 5 |
| `ideal.rs` `quat_lattice_sample_from_ball` (585) | rejection whose acceptance rate depends on the secret lattice | analysis, or a fixed-trial sampler with CT selection | 5 |
| `ideal.rs` `quat_ideal_small_equivalent_coprime_enumeration` (720, 721, 728) | `found`, primality/coprimality test, early return | declassify the per-trial verdict with a written argument; CT body | 5 |
| `quat.rs` `ibz_vec_4_scalar_div` (369), `quat_lattice_contains` (781) | `&&` short circuit on `is_zero` | combine masks | 5 |
| `quat.rs` `ibz_cornacchia_prime` (844) | `p ≡ 1 mod 4` early return on a searched candidate | declassify the verdict, or CT Cornacchia | 5 |
| `qlapoty.rs` `quat_qlapoty_loop_two` (392, 413), `quat_qlapoty_normeq` (460) | parity split; rejection on `z & 3` and primality with a target derived from the secret response | CT select; verdict argument + CT body | 5 |
| `id2iso.rs` `id2iso_kernel_dlogs_to_ideal_even` (150) | branch on the parity of a dlog-derived secret | CT select | 5 |
| `sign.rs` `sig_ibz_to_bytes` (49) | secret-length copy (`to_digits`) when serialising the secret key | fixed-width copy | 3 or 5 |
| `sign.rs` `secret_key_is_well_formed` (96), `secret_key_from_bytes` (138), `sign` range guard on `deg_odd` | early `return false` chains on secret values | masks, declassify only the final import / corrupted-key verdict | 5 |

Callers to audit once the big-integer layer is constant time (their
data-dependent control flow is currently visible only through `ibz`):
`quat_represent_integer`, `quat_alg_normalize` / `quat_alg_make_primitive`,
`quat_ideal_intersect_o0`, `ibz_vec_2_gaussian_euclidean_division`, and the
Qlapoty functions (`loop_one`, `loop_two`, `gen_to_dim2_lattice`,
`get_short_basis`, `initialize_bounds`).

### Rejection and search loops

| loop | classification |
|---|---|
| keygen outer retry (prime-norm ideal → small equivalent → isogeny evaluation) | key-independent (fresh candidate per attempt): declassify each attempt's verdict |
| prime-norm sampling (`ideal.rs:243`) | key-independent: declassify |
| small-equivalent enumeration (`ideal.rs:720–728`) | plausibly key-independent (fresh coefficients; success density set by public bounds): declassify with an argument, CT body |
| extra Miller–Rabin rounds (G) | key- / ephemeral-dependent stream length: must be fixed |
| ball sampling (`ideal.rs:585`) | acceptance rate depends on the secret lattice: needs analysis |
| Qlapoty searches, `represent_integer`, Cornacchia | target derived from the secret response: per-loop analysis |
| torsion-basis hint searches | **done** (step 2): run on declassified published curves |
| sign-level guards | corrupted-key verdicts: declassify |

## Rules for declassification

Only verdicts and values that are public by specification are declassified,
each with a comment at the site saying why, and each listed in
[validation.md](validation.md#declassification-points). In particular:

- an abort verdict is declassified only after the work it guards has run in
  full, and only if failure means malformed input (negligible probability
  for honest inputs) or a retry with fresh, independent randomness;
- a curve is declassified only once normalised, and only if its coefficient
  is in the public key or the signature or is recomputed by the verifier
  from them; the commitment curve `E_com` is published only through the
  challenge hash and is not declassified.
