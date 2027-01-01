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
draws, which constrains how bounds can be fixed (see G in the step-3
results).

## Measuring

The Valgrind harness (`tests/ct_valgrind.rs`; see
[validation.md](validation.md#machine-code-validation-valgrind-memcheck))
has four SQIsign cases, all at **0 errors**:

- `sqisign_lvl1_field_ladders` (default): `GF(p²)` arithmetic and the
  ladders on secret scalars.
- `sqisign_lvl1_full` (default, every CI job since step 6): level-I key
  generation from a secret seed, then signing with a classified private
  key and secret randomness; only the public key and the signature are
  declassified.
- `sqisign_lvl3_full`, `sqisign_lvl5_full` (opt-in, run by a CI step of
  their own on the x86_64 and aarch64 jobs): the same at levels III and V.
  An opt-in case runs only when a filter names it exactly:

  ```sh
  valgrind --tool=memcheck --error-exitcode=1 --track-origins=yes \
    --leak-check=no --errors-for-leak-kinds=none --num-callers=40 \
    --error-limit=no --expensive-definedness-checks=yes \
    <ct_valgrind binary> sqisign_lvl3_full sqisign_lvl5_full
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
| 3 | big-integer layer: public bounds (A), compare/bitsize (D), `Ibz::mul`/loop-bound leftovers (H), Montgomery context and modexp (E), and the PRNG-draw-length decision (G) | done | 202 |
| 4 | big-integer CT algorithms: division (B), gcd/xgcd/invmod (C), primality/Jacobi/Legendre/sqrt (F) | done | 81 |
| 5 | quaternion, ideal, Qlapoty and id2iso: constant-time bodies; declassified search and degenerate-input verdicts with written arguments | done | 0 |
| 6 | make `sqisign_lvl1_full` a default CI case; add levels III and V; the 32-bit and Arm targets | done | 0 (all levels, x86_64 and i686) |

**The plan is complete.** What is left is the declassified residual listed
under "What remains" below.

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

### Step 3 results

Fixed (each output-identical, KATs byte-exact; unit tests compare every
rewritten routine with the reference's):

- **D**: `cmp`, `mp_compare`, `bitsize` (keeping the reference's sign and
  carry semantics), `two_adic`, `is_zero`, `is_one` run over every limb of
  the public bound, with masks instead of early exits.
- **E**: `MontCtx` takes its width from the modulus's public bound,
  computes `R` and `R²` by masked modular doublings (no division), ends
  every operation with a masked reduction, and `pow` is a fixed 4-bit
  window over the exponent's public bound with a masked table scan. The
  `ibz.rs:476` unwinding hotspot (≈ 50,000 contexts) is gone.
- **G, decided: KAT-compatible.** `PrngDomain::fill_secret_len` reads a
  draw whose length is secret and advances the stream by exactly that
  length, in constant time. After the first such read the domain keeps its
  SHAKE reader at the smallest reachable (public) position; the true
  position is that plus a secret offset bounded by the public sum of the
  draws' length ranges, and a 4 KiB window holds the bytes at the true
  position. A secret-length draw takes the longest possible draw from the
  window and then shifts the window by the secret length in masked
  log-steps. A refill squeezes every chunk of the reachable range from a
  copy of the reader and folds it in with masks, so its cost grows with
  the public spread, never with the offset. `Ibz::rand_interval_secret_bound`
  draws the reference's bytes given the secret reference bound and a
  public upper bound. It serves the extra Miller–Rabin witnesses
  (`probab_prime` no longer tightens the candidate; it only passes the
  tightened bound on for the draw), the response sampler
  (`quat_lattice_bound_parallelogram` keeps public bounds on the box and
  `U`) and `quat_represent_integer`. The KAT-incompatible alternative
  (public draw lengths) was not needed.
- **A**: found by asking memcheck which operations turn public bounds into
  a secret one (a quiet `GET_VBITS` probe on every bound-producing routine;
  a debugging patch, not committed). Besides the G sites: `xgcd` gives its
  coefficients the inputs' bound instead of their bit sizes;
  `quat_ideal_create_o0_inert` splits the norm at its 2-adic valuation
  with `ct_shift`/`ct_shl` under the norm's bound; `quat_qlapoty_loop_two`
  takes its loop bound with `sqrt_floor_bounded`; `to_digits` (the
  secret-key serialisation copy in `sig_ibz_to_bytes` and the scalar
  exports) visits every limb of the bound through a mask. The new
  `Ibz::sqrt_floor_bounded` finds the bit size by a masked scan and the
  Newton start by a constant-time shift, and returns the root under a
  public bound plus the reference's (secret) bound; `sqrt_floor` keeps the
  reference semantics on top of it.
- **H**: `Ibz::mul`, `add`, `sub` and the shifts were already value-free
  given public bounds; their remaining sites come from bounds that are
  secret inside the Lehmer gcd code (step 4).
- **F, fell out**: BPSW computes `d = (n − 1) / 2^s` with a constant-time
  shift, and the strong Lucas chain runs uniformly over the public bound of
  `d`, starting from `k = 0` (where doubling is the identity), with a
  masked step per bit.
- **Protocol layer (step-2 leftovers)**: the private-key import check
  computes every condition as a mask on every key and declassifies one
  verdict. The signer's range guard on the response norm and its three
  coprimality checks are declassified verdicts (never true, or true with
  negligible probability, for a well-formed key; failure aborts). See
  [validation.md](validation.md#declassification-points).

Constant-time code pays for the bound, not the value, so public bounds
have to be close to the values. Two were tightened, neither changing any
output:

- `quat_ideal_small_equivalent_coprime_enumeration` applies the bound the
  reference gives a found norm (`2·bound + pbits + 2`) before the
  primality test rather than right after it. When the norm fits, nothing
  changes; when it does not, the reference itself truncates the norm it
  then uses. Without this the test ran at the division's bound (≈ 900 bits
  at level I for a ≈ 170-bit value).
- `quat_represent_integer` bounds its radicands by the target's bound minus
  `p`'s bit size, which needs the target to be at least `p`. The signer's
  range guard on the response norm now uses `2^(RESPONSE_BITS−1)`, the
  bound the ball sampler already enforces (so the guard decides as
  before). That keeps the auxiliary norm, and so the target, large enough;
  a unit test checks `cofactor · 2^(RESPONSE_BITS−1) > p` at every level.

Result: **202 sites** (363 after step 2), 1,448 contexts (≈ 57,000 before).
`sqisign_lvl1_field_ladders` is still at 0 errors.

| file | after step 2 | after step 3 |
|---|---|---|
| `ibz.rs` | 339 | 136 |
| `ideal.rs` | 12 | 29 |
| `quat.rs` | 3 | 18 |
| `qlapoty.rs` | 3 | 17 |
| `id2iso.rs` | 1 | 2 |
| `sign.rs` | 4 | 0 |
| `prng.rs` | 1 | 0 |

The layers above grew because their verdict branches used to be reported
inside the big-integer compare and zero tests, which exited early. Now
that those are constant time, the branch on the returned verdict is
reported where it is taken. No new leak was introduced there.

Cost (100 key generations + 100 signatures, release, Zen 5): level I
5.6 → 6.6 s, level III 16.9 → 20.7 s, level V 38.2 → 47.5 s (+18 % to
+24 %). Almost all of it is primality testing at the candidates' public
width instead of their bit size.

### Step 4 results

Fixed (each output-identical, KATs byte-exact; the reference's routines
are kept in a test-only `reference` module of `ibz.rs` and unit tests
compare every rewritten routine with them):

- **B, division**: `div` and `modulo` divide `|a|` by `|b|` over the limb
  counts of the two bounds (Knuth's algorithm D): the divisor is
  normalised by a constant-time shift of its secret bit size, each
  quotient digit comes from a Möller–Granlund 2-by-1 division with a
  reciprocal from the bit-serial `ct_div128_by64`, the at-most-two
  corrections are masked add-backs, and signs are applied with masks.
  `modulo` returns `b`'s bound: the reference's is one bit larger exactly
  when `a < 0` and `b ∤ a`, a secret predicate, while the value lies in
  `[0, |b|)` either way. The KATs are byte-exact both with this bound and
  with the reference's looser `b.bitlen + 1` on every remainder (which
  only made levels III and V about an order of magnitude slower), so the
  bound acts as a size, not as part of a value.
- **C, gcd / xgcd / invmod**: Bernstein–Yang divsteps over the inputs'
  public bound, in the signed-62 form of `crate::bignum::safegcd`
  generalised to a runtime width and a secret modulus, with the original
  divstep and the Theorem 11.2 iteration bound plus a round of margin.
  The gcd removes the common power of two by constant-time shifts and
  runs the divsteps on the odd input. The extended Euclidean
  coefficients the reference returns are pinned down by a closed form:
  for `X ≥ Y ≥ 0`, `Y = 0` gives `(X, 1, 0)`; otherwise, with `X' = X/g`
  and `Y' = Y/g`, `s` is the representative of `X'⁻¹ mod Y'` in
  `(−Y'/2, Y'/2]` and `t = (1 − s·X')/Y'`. Equivalently, with whichever of
  `Y'`, `X'` is odd as the modulus (`Y'` when both are), the other's
  coefficient is the symmetric representative of its inverse, and the
  cofactor follows by an exact division. One constant-time inversion
  modulo an odd number, a product and one exact division give the
  reference's values and bounds; the unit tests check every pair of small
  values under several bounds and thousands of random and structured
  pairs. `gcd(0, 0)` keeps the inputs' bound (the reference's is 1; every
  caller treats a zero gcd as an error).
- **F, primality, Jacobi, square roots**:
  - `legendre` runs binary (Stein) Jacobi steps for the public bound sum;
    `mod_digit` (trial division, the non-residue search) reduces with a
    multiply-by-reciprocal estimate instead of `u128 %` (`__umodti3`);
    `find_jacobi_minus_one` tests every base and selects the first hit;
    `sqrt_m1_mod_verified` computes in full and returns `(root, ok)`.
  - `bpsw`: every stage runs in constant time and ends with one
    declassified verdict where the reference returns early: the small
    cases and the trial division by every prime up to 509 (decided only
    for `n < 2`, an even `n`, a small factor or a prime up to 509), the
    Miller–Rabin rounds, and the strong Lucas test. Miller–Rabin is one
    binary ladder over the public bound of `n − 1`: after position `i` the
    accumulator is `x^⌊(n−1)/2^i⌋`, which is `x^d` at `i = s` and the
    squaring chain below, so the verdict is read off positions `1..s` with
    masks (base 2 doubles instead of multiplying). The Lucas test
    declassifies the perfect-square verdict, computes all 128 Selfridge
    candidates' symbols (`(n mod |D| / |D|)` with reciprocity, on one limb)
    and selects the first `−1` with masks (a run of 128 `+1` has
    probability about `2⁻⁵⁵` and is declassified to continue the
    reference's search), then reads its verdict off the Lucas chain over
    the public bound of `n + 1` the same way. A failed stage discards the
    candidate in every caller, so what the stage verdicts show beyond the
    final one concerns discarded candidates. The extra rounds still draw
    the reference's bytes.
  - `sqrt_floor_bounded` runs `bits(cap) + 4` constant-time Newton steps
    (from `2^⌈b/2⌉ ≤ 2·√a` the relative error obeys `ε' ≤ ε²/2`) and keeps
    the root through a mask once a step stops decreasing.
  - `sqrt_mod_p` is called with the fixed prime norms, so `p` and the
    2-adic valuation `s` of `p − 1` are public. Its Tonelli–Shanks root is
    `a^((q+1)/2)·c^k` for the unique `k ∈ [0, 2^(s−1))` that squares to
    `a`; `k` is found bit by bit on a fixed `O(s²)` schedule with masked
    multiplications. The non-residue draws stay the reference's, each
    draw's verdict declassified (a fresh uniform draw is a non-residue
    with probability exactly 1/2 whatever the secret is).

Result: **81 sites** (202 after step 3), 183 contexts (1,448).
`sqisign_lvl1_field_ladders` is still at 0 errors.

| file | after step 3 | after step 4 |
|---|---|---|
| `ibz.rs` | 136 | 13 |
| `ideal.rs` | 29 | 28 |
| `quat.rs` | 18 | 19 |
| `qlapoty.rs` | 17 | 19 |
| `id2iso.rs` | 2 | 2 |

The 13 left in `ibz.rs` are the arithmetic and comparisons of
`quat_qlapoty_loop_one` on its square roots, whose bounds are the
reference's secret ones (closed in step 5), and one verdict of `is_one`
branched on by its caller (`quat_ideal_create_o0_odd`), reported inside
the inlined helper. As in step 3, a few verdict branches surface in the
callers now that the routine below them no longer branches
(`ibz_cornacchia_prime` on the `sqrt(−1)` verdict, `quat_qlapoty_loop_one`).

Cost (100 key generations + 100 signatures per level, release, user CPU
time, the step-3 build and this one measured back to back on a shared,
loaded Zen 5): level I 7.1 → 9.0 s (+28 %), level III 22.3 → 31.4 s
(+40 %), level V 53.3 → 69.1 s (+30 %). In a profile of one level-III
key generation and signature, gcd takes 15 % of the time, modular
inversion 11 % and primality testing 26 %: the first two run at the
inputs' public bounds, often far above the values, and the extra
Miller–Rabin rounds use a binary ladder (a squaring and a multiplication
per bit) instead of the 4-bit window.

### Step 5 results

Rewritten (each output-identical, KATs byte-exact; the reference's
routines are kept in test-only `reference` modules of `quat.rs`,
`ideal.rs` and `qlapoty.rs`, and unit tests compare the two):

- **Masks and selects**: `Ibz` gained `one_mask`, `odd_mask` and
  `ct_select` (both operands sign-extended to the larger public bound,
  then a limb-wise masked select), and `ct_mask` turns a comparison into a
  mask behind an optimisation barrier. The zero tests of vectors
  (`ibz_vec_2/4_zero_mask`), the exactness flags of the scalar divisions
  and of `quat_lattice_contains`, `quat_alg_make_primitive`'s zero-content
  case (divide by one), `ibz_mat_2x2_inv_with_det_as_denom` (the adjugate
  cleared by a mask) and `ibz_mat_2x2_normalize` (the first decisive entry
  found with masks, the flip a select) no longer branch.
- **Where the reference's bound follows a secret case split**, the selected
  value carries the larger of the two bounds. The value is the same; the
  bound only sizes later arithmetic, and every truncation downstream is
  either an explicit `set_bound` (which gives the same value whatever the
  incoming bound) or cannot cut a value that fits the smaller bound. The
  KATs confirm it.
- **Gaussian gcd**: the reference's nearest-rounding Euclid in `Z[i]` (the
  unit of the result matters downstream) runs its first division and then
  `B + 8` masked steps for the public bound `B` of `b`'s coordinates (a
  zero remainder divides by one and keeps its state). Every step at least
  halves the norm, so `2B` would be a proof; `B` steps are half the cost and
  run out only for an average shrink below 2 bits per step against a
  measured 3.15 ± 1.5 per step, more than 10 standard deviations for the
  bounds in use (the KAT maximum is under 40 % of the budget). If it ever
  ran out, a declassified check finishes with the reference's loop.
- **Cornacchia** runs in full on every candidate it is called for (only
  after a public primality verdict) and declassifies one verdict;
  `p ≤ 2` is a declassified degenerate case.
- **`quat_ideal_create_o0_inert_odd`**: the fix-up for a `j`-part norm `s`
  sharing a factor with the norm is computed in every case and selected.
  The reference's loop `q ← q / gcd(q, s)` becomes one gcd:
  `q = norm / gcd(norm, s^(2^t) mod norm)` with `2^t` above every prime
  exponent of the odd norm. The final "still not coprime" verdict is
  declassified (never true in the KATs; the reference then silently keeps
  the old ideal).
- **`quat_ideal_create_o0_odd`**: the `±i → 1` unit fix is a select.
- **`quat_ideal_create_o0_pow_two`** takes a norm `2^k` whose `k` may be
  secret: both generator fix-ups and the `norm = 1` special ideal are
  selects; only "not cyclic at 2" (never reached) is declassified. This
  serves `id2iso_kernel_dlogs_to_ideal_even`, whose case split on the
  parity of a secret content (norm `2^f` or `2^(f−1)`) is now a select, and
  `quat_ideal_create_o0_inert`, whose reduction modulo `2^val` is computed
  and selected. The latter's 2-part reduction loop is entered through a
  declassified verdict: it strips a factor `O0·(1 + i)` of norm 2, which an
  ideal of minimal norm in its class (the callers pass a shortest-vector
  generator) cannot have; it ran zero times in the 900 KAT calls. A
  fixed-count masked loop would cost `bitlen(norm)` quaternion reductions
  per call for a loop that does not run.
- **`quat_ideal_shortest_equivalent`**: the `2x > N` normalisation is a
  select.
- **Qlapoty bounds initialisation**: the ceiling, the minimum and the
  interval test are masks, and the search for factors 5 runs its full
  public cap (`5^f < bits(n)^4`) masked; `f` itself is declassified (almost
  always 0: 30 nonzero values in 900 runs, never above 2), because it sets
  how many Gaussian squarings follow and the sizes of everything after,
  which a constant-time version could only absorb by computing
  `(2 ± i)^(2^(cap−1))`, far beyond the integer width. The interval verdict
  `big_interval` is a mask; `quat_qlapoty_loop_one` computes both of its
  gcds and selects.
- **G residual, decided**: `quat_qlapoty_loop_one`'s coefficients are
  drawn with `rand_interval_secret_bound` below square roots computed by
  `sqrt_floor_bounded` with public caps, and carry those public bounds. The
  reference's secret bounds only size the Gaussian clean-up loop's
  truncations (`size_k = 2·bound(k)`), and those never cut a value: each
  step replaces `k` by `k·γ/γ̄` (exact, since `γ | k̄`), of the same norm, so
  the coordinates stay below `√absq₁`, within either bound. The fixed
  small coefficients all get the bound 4 for the same reason. A unit test
  forces the drawing branch (taken in 4 of the 900 Qlapoty runs of the KATs) with wide
  synthetic intervals on real data and checks the values and the stream
  position against the reference.
- **Search loops** (the classes are listed in
  [validation.md](validation.md#declassification-points)): the per-trial verdicts of
  the prime-norm sampler, the small-equivalent enumeration, the ball
  sampler, the representation search, the auxiliary generator's
  re-randomisation and both Qlapoty loops are declassified, one per
  decision the reference's draws or iteration count depend on, after a
  constant-time body. `quat_qlapoty_loop_two` computes every `λ`'s target
  and checks it with one combined pre-check verdict instead of the
  reference's early `gcd(λ, 4n) ≠ 1` exit, which would reveal exactly
  which small primes divide `n`; that costs about 2 % (extra modular
  inversions).
- **Degenerate verdicts** (never true for a well-formed key; failure aborts
  or restarts key generation with fresh randomness): zero norms and
  shortest vectors, zero denominators, Qlapoty's "norm too low" and
  `λ > bound`, a zero side of the ball sampler's box (the sampler keeps the
  reference's loop for it), a zero representation, the representation
  counter running out, which test the coprime enumeration applies.

Result: **0 sites** (81 after step 4) in `sqisign_lvl1_full`, 0 contexts
(183); the same public key and signature digests as before.
`sqisign_lvl1_field_ladders` and the rest of the default suite are still at
0 errors.

| file | after step 4 | after step 5 |
|---|---|---|
| `ideal.rs` | 28 | 0 |
| `quat.rs` | 19 | 0 |
| `qlapoty.rs` | 19 | 0 |
| `ibz.rs` | 13 | 0 |
| `id2iso.rs` | 2 | 0 |

The memcheck run covers one key generation and one signature, so it does
not reach the rarely taken branches (Qlapoty's drawn coefficients, `f > 0`,
the inert fix-up, the degenerate fallbacks); those are built from the same
masked primitives and covered by the unit tests against the reference.

Cost (100 key generations + 100 signatures per level, release, user CPU
time, the step-4 build and this one measured back to back on a shared Zen 5
whose load varied a lot; the cleaner of two interleaved runs): level I
8.5 → 9.7 s (+14 %), level III 32.1 → 36.8 s (+15 %), level V 66.6 →
75.6 s (+14 %). Instruction counts (Callgrind, the first KAT vector's key
generation, signature and verification): +12.9 %, +9.9 % and +5.9 %. Most
of it is the Gaussian gcd (about 6 % of the instructions at level III,
against 1 % before: a fixed `B + 8` steps where the values typically need
a third of that), then the second Qlapoty loop's extra modular inversions
(about 2 %). With steps 3 and 4 that is roughly 1.7–2× the original
cost.

### Step 6 results

- `sqisign_lvl1_full` left `OPT_IN_CASES` and runs in every matrix job
  (x86_64 and aarch64, each with detected and forced-portable dispatch and
  table-free; i686; armv7). New `sqisign_lvl3_full` and
  `sqisign_lvl5_full` (one key generation and one signature each, seeds
  830 and 840) run in a separate CI step on the x86_64 and aarch64
  default jobs only.
- Two machine-code findings, both compiler-introduced and both fixed with
  optimisation barriers (outputs unchanged, KATs byte-exact):
  - **x86_64, level V only**: LLVM split `MontCtx::sub` (the masked
    modular subtraction in every Miller–Rabin and Lucas step) into two
    paths on the secret borrow, `test; jne`. The level-I and level-III
    instances of the same generic code were not split; the larger
    `IBZ_NLIMBS` changed the cost model. The mask now comes from `ct_nz`
    (a `black_box` barrier). The word-stage masks of `mp_shl_ct` /
    `mp_shift_ct` (secret shift counts) got the same barrier
    proactively.
  - **i686, every level**: in the lattice reduction's Lehmer-Gauss step,
    `ct_shift_i64c` shifts both parts of a complex number by one secret
    amount; LLVM SLP-vectorised the pair into one SSE2 `psllq` with the
    count in an XMM register. The instruction's timing does not depend on
    the count, but memcheck requires a vector shift's count to be defined
    and reports "Use of uninitialised value of size 1". Each amount now
    passes through its own barrier (`shl64_secret`), so the two are no
    longer provably equal and the shifts stay scalar (`shld`/`shl`); the
    same applies to the `x`/`y` pair of `lg_gaussian_inner`'s rounding.
    `lll.rs` was already claimed constant time; the default case
    (`sqisign_lvl1_field_ladders`) never reached it.
- Memcheck wall times on the development machine (Zen 5, shared and
  heavily loaded, so upper bounds), with the CI flags: x86_64 level I
  10 s, level III 35 s, level V 55–83 s; i686 level I 72–90 s, level III
  240–284 s, level V 583 s. CI runners are slower, and the 32-bit memcheck
  step already takes about 20 minutes (i686) and 11 minutes (armv7) of a
  45-minute job timeout, so levels III and V stay off the 32-bit jobs:
  they are the same generic code as level I with wider integers, and the
  32-bit-specific lowering (multi-word arithmetic, vectorised shifts) is
  exercised by level I there. The level-V finding shows a level can still
  compile differently, so levels III and V were run on i686 locally for
  this step: 0 errors at all three levels after the fixes (the only
  reports were two startup-time contexts inside the development machine's
  unsymbolised 32-bit glibc, `getenv` and `pthread_getattr_np`, before
  any case runs; the CI image's debug glibc does not produce them).
- **Arm was not run locally** (no Arm Valgrind or emulator on the
  development machine). The harness was cross-built for aarch64 (linked)
  and type-checked for armv7; the CI jobs are the first memcheck runs of
  the full flow on Arm. What could differ there: LLVM cost models that
  split other masked operations (the level-V `MontCtx::sub` kind; caught
  on x86_64 only by chance of the limb count), and on armv7 the AArch32
  flags-thunk false positive seen in CSIDH (a public early-exit loop
  right after secret arithmetic, `orrs` then `bne`). Variable shifts by
  secret amounts are not an issue there: memcheck propagates rather than
  checks the amount of scalar shifts and of NEON per-lane shifts, and
  the SSE `psllq` form above is x86-only.

## What remains

No site is left in the full key generation + signing runs at levels I,
III and V on x86_64, nor at levels I, III and V on i686. The residual of the
constant-time claim, all declassified with the argument at the site and in
[validation.md](validation.md#declassification-points):

- **Search verdicts** (one per trial): the prime-norm sampler, the
  small-equivalent enumeration, the ball sampler, the representation
  search, the auxiliary generator's re-randomisation, both Qlapoty loops
  (including `f`, the number of factors 5 removed, and the combined
  pre-check per `λ`), the shortest-equivalent coprimality verdict. Making
  a search run a fixed number of trials would multiply the cost many
  times (the representation search averages 500–1,000 draws, the
  enumeration 100–200 trials, Qlapoty's second loop 300–2,700 values of
  `λ`), and the first `λ` that works is inherently data-dependent. Their
  argument (the number of rejections depends on ephemeral values only
  through prime or coprime densities near them) is **heuristic**, not a
  proof. A reviewer may want to look at the ball sampler, whose acceptance
  rate is the share of lattice points of the (secret, per-signature)
  product lattice in the box, and at `quat_qlapoty_loop_two`, whose number
  of steps is a deterministic function of the translated ideal.
- **Verdicts that rest on measurement** (step 5): the Gaussian gcd's
  `B + 8` step budget (more than 10 standard deviations above the
  measured shrink rate) and the entry verdict of
  `quat_ideal_create_o0_inert`'s 2-part reduction loop (never runs for a
  minimal-norm ideal: a minimality argument, zero runs in 900 KAT calls).
  Both fall back to the reference's variable-time code if the assumption
  ever fails, so the output is unaffected; the fallback itself would then
  show in the timing.
- **Degenerate-input and fresh-randomness verdicts** (never true for a
  well-formed key, or a rejection with a public acceptance rate), the
  primality stages' verdicts on discarded candidates, the 128-Selfridge
  exhaustion (≈ 2⁻⁵⁵) and the per-draw non-residue verdict of the square
  root (probability exactly 1/2). These are public by construction rather
  than residual leaks.
- **Coverage**: one key generation and one signature per level do not
  reach the rarely taken branches (Qlapoty's drawn coefficients, `f > 0`,
  the inert fix-up, the degenerate fallbacks); they are built from the
  same masked primitives and covered by unit tests against the
  reference's routines. Levels III and V are not run under memcheck on
  the 32-bit targets (time).

## Rules for declassification

Every declassified value has a comment at the site saying why and is listed
in [validation.md](validation.md#declassification-points). In particular:

- an abort verdict is declassified only after the work it guards has run in
  full, and only if failure means malformed input (negligible probability
  for honest inputs) or a retry with fresh, independent randomness;
- a curve is declassified only once normalised, and only if its coefficient
  is in the public key or the signature or is recomputed by the verifier
  from them; the commitment curve `E_com` is published only through the
  challenge hash and is not declassified;
- the finished signature is declassified, and then verified under the
  key's own public part before `sign` releases it; one that does not verify
  is zeroed and signing fails;
- a search's per-trial verdict is declassified only where the reference's
  random draws or iteration count depend on it, after the trial's body has
  run in constant time, and only if a rejected trial is discarded; the site
  says what the number of trials depends on. These verdicts are not public
  by specification: they are the documented residual of the constant-time
  claim, listed as their own class.
