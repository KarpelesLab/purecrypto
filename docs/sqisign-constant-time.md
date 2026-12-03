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
| 3 | big-integer layer: public bounds (A), compare/bitsize (D), `Ibz::mul`/loop-bound leftovers (H), Montgomery context and modexp (E), and the PRNG-draw-length decision (G) | done | 202 |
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

## Remaining inventory (after step 3)

202 sites: 136 in the big-integer layer (`ibz.rs`), 66 in the layers above.

### Big-integer layer (`ibz.rs`)

Grouped by the first big-integer routine on the stack that is not a
generic helper. The counts are approximate: this grouping keys sites slightly
differently from the table above and sums to 131 of the 136.

| cat | sites | what | step |
|---|---|---|---|
| C | 65 | gcd, xgcd, `invmod` (Lehmer: `lehmer_step`, `mp_lehmer_inner`, `mp_lehmer_combine`, `mul_small_signed`, `strip`), including the add/sub/mul/`set_bound` sites on the coefficients, whose bounds follow the secret Lehmer steps. Fix: safegcd (Bernstein–Yang) over a fixed iteration count | 4 |
| B | 29 | division: `mp_divmod` (incl. the `__udivti3` software division), `div`, `modulo` (incl. its sign-dependent bound), the normalisation in `abs_limbs`. Fix: fixed-width CT long division (`ct_div128_by64` exists) | 4 |
| F | 33 | `bpsw` (small-value cases, trial division with `mod_digit`), `mr_round` (squaring loop over `s`), `strong_lucas` (Selfridge search via `jacobi_small`, final squaring loop), `legendre`, `find_jacobi_minus_one`, `sqrt_m1_mod_verified`, the Newton loop of `sqrt_floor_bounded`, Tonelli–Shanks | 4 |
| A | 4 | bounds still secret outside B, C and F: the square roots in `quat_qlapoty_loop_one` (see below) | 5 |

Categories D, E, G (except below) and H are closed.

**G residual**: `quat_qlapoty_loop_one` draws its two coefficients below
square roots that carry the reference's (secret) bounds, so those draws
have secret lengths too. They are rare: the search usually takes the
fixed small coefficients (3 draws in the 100 level-I KAT signatures). So
the KATs cannot show that giving the coefficients public bounds keeps the
later `set_bound(2·bound(k))` truncations identical. This is left for the
Qlapoty work of step 5. The draw itself can use
`rand_interval_secret_bound` with `sqrt_floor_bounded`; the open question
is which bounds the coefficients carry afterwards.

### Quaternion, ideal, Qlapoty, id2iso and protocol layers

Each is a branch on a secret value or on a verdict computed from one.

| site | leak | fix | step |
|---|---|---|---|
| `ideal.rs` `quat_ideal_create_o0_pow_two` (170, 181, 182, 193) | parity case split on the secret generator | CT select between the cases | 5 |
| `ideal.rs` `quat_random_ideal_o0_given_prime_norm` (243, 253) | rejection on Legendre symbol and `tmp & 3`; `if bit & 1` | declassify the per-draw verdict (fresh randomness, key-independent) with a CT body; CT select | 5 |
| `ideal.rs` `quat_ideal_create_o0_inert` (470, 474–476), `quat_ideal_create_o0_inert_odd` (91, 109), `quat_ideal_create_o0_odd` (149) | parity / 2-adic case split, the 2-power reduction loop, `is_one` tests of norms | CT select; a loop over the public bound with masks | 5 |
| `ideal.rs` `quat_lattice_sample_from_ball` (559, 571, 583) | box-is-zero tests; rejection whose acceptance rate depends on the secret lattice | analysis, or a fixed-trial sampler with CT selection | 5 |
| `ideal.rs` `quat_ideal_small_equivalent_coprime_enumeration` (725, 726, 733) | `found`, primality/coprimality test, early return | declassify the per-trial verdict with a written argument; CT body | 5 |
| `ideal.rs` `quat_ideal_shortest_equivalent` (609, 634, 642, 661, 666), `quat_ideal_intersect_o0` (312), `quat_response_element` (796, 805), `quat_random_ideal_o0_given_arbitrary_odd_norm` (289) | degenerate-norm and coprimality verdicts, the `2x > N` normalisation | declassify the structural verdicts (abort on malformed input); CT select for the normalisation | 5 |
| `quat.rs` `ibz_cornacchia_prime` (838–853), `quat_represent_integer` (919, 929) | `p ≡ 1 mod 4` early return, `sqrt(−1)` failure, the search's zero and verdict tests | declassify per-candidate verdicts with an argument, or CT Cornacchia | 5 |
| `quat.rs` `ibz_vec_4_scalar_div` (369), `quat_lattice_contains` (781), `ibz_vec_2_is_zero`, `ibz_vec_4_is_zero`, `ibz_mat_2x2_normalize`, `ibz_mat_2x2_inv_with_det_as_denom`, `ibz_vec_2_gaussian_gcd`, `quat_alg_make_primitive` | `&&` short circuits and branches on zero and sign tests | combine masks; CT selects | 5 |
| `qlapoty.rs` `quat_qlapoty_initialize_bounds` (133–156), `quat_qlapoty_loop_one` (219–325), `quat_qlapoty_loop_two` (362–413), `quat_qlapoty_normeq` (460) | case splits on secret bounds and parities; rejections with targets derived from the secret response; the G residual above | CT selects; verdict arguments + CT bodies | 5 |
| `id2iso.rs` `id2iso_kernel_dlogs_to_ideal_even` (150), `dim2id2iso_ideal_to_isogeny_qlapoty` (224) | branch on the parity of a dlog-derived secret; retry verdict | CT select; declassify the verdict | 5 |

Callers to audit once the big-integer layer is constant time (their
data-dependent control flow is partly visible only through `ibz`):
`quat_alg_normalize` / `quat_alg_make_primitive`,
`ibz_vec_2_gaussian_euclidean_division`, and the Qlapoty functions
(`gen_to_dim2_lattice`, `get_short_basis`).

### Rejection and search loops

| loop | classification |
|---|---|
| keygen outer retry (prime-norm ideal → small equivalent → isogeny evaluation) | key-independent (fresh candidate per attempt): declassify each attempt's verdict |
| prime-norm sampling (`ideal.rs:243`) | key-independent: declassify |
| small-equivalent enumeration (`ideal.rs:720–728`) | plausibly key-independent (fresh coefficients; success density set by public bounds): declassify with an argument, CT body |
| extra Miller–Rabin rounds (G) | **done** (step 3): stream length handled in constant time; the per-round verdicts are part of F |
| ball sampling (`ideal.rs:585`) | acceptance rate depends on the secret lattice: needs analysis |
| Qlapoty searches, `represent_integer`, Cornacchia | target derived from the secret response: per-loop analysis |
| torsion-basis hint searches | **done** (step 2): run on declassified published curves |
| sign-level guards | **done** (step 3): one declassified verdict each |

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
