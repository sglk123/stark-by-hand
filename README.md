# STARKs by hand: proving 50 − 20 = 30 without revealing anything

Alice has a balance of 50 and sends 20. She wants everybody to be convinced that her new
balance is 30, and nobody to learn the numbers 50, 20 or 30.

This repository does that twice:

1. **By hand**, in this README, with small numbers you can check on paper: hash
   commitments, extension with random values, the quotient, sampling, and FRI folding.
2. **For real**, in [`src/lib.rs`](src/lib.rs): a 553-column zero-knowledge circuit on
   [Plonky3](https://github.com/Plonky3/Plonky3) that proves the same statement.

```
$ cargo run --release --example transfer
secret   b = 50, x = 20, and three blinding values
public   B_old = [1206568018, 223084128, ...]
         A     = [68369946, 142884869, ...]
         B_new = [1589591803, 86287845, ...]
table    64 rows x 553 columns, 130 conjectured bits
prove    84.1 KB in 119ms
verify   accepted in 9.5ms
verify   rejected against a wrong B_old
```

The hand-worked part uses a **simplified protocol**. It keeps the ideas and drops several
things a real STARK does. [Section 10](#10-what-is-simplified) lists every one of them. Read it
before you rely on anything here.

## Contents

1. [What we prove](#1-what-we-prove)
2. [Commitments and the root of trust](#2-commitments-and-the-root-of-trust)
3. [Hiding the numbers: extend with random values](#3-hiding-the-numbers-extend-with-random-values)
4. [The quotient Q](#4-the-quotient-q)
5. [Commit first, sample after](#5-commit-first-sample-after)
6. [Why "is it a short formula?" is the real question](#6-why-is-it-a-short-formula-is-the-real-question)
7. [FRI: folding until a constant is left](#7-fri-folding-until-a-constant-is-left)
8. [Folding leaks: why a random column is needed](#8-folding-leaks-why-a-random-column-is-needed)
9. [Multiplication, cubes, and how a hash fits in](#9-multiplication-cubes-and-how-a-hash-fits-in)
10. [What is simplified](#10-what-is-simplified)
11. [The real circuit](#11-the-real-circuit)

## 1. What we prove

Three secret numbers: old balance `b = 50`, amount `x = 20`, new balance `c = 30`.

| Rule | Statement | What breaks without it |
|---|---|---|
| R1–R3 | `B_old = H(b, r_old)`, `A = H(x, r_amt)`, `B_new = H(c, r_new)` | The proof could be about numbers that have nothing to do with the chain |
| R4 | `b − x = c` | Alice commits to `c = 150` and mints 120 |
| R5 | `x ≥ 0` and `c ≥ 0` | Alice sends 1000 from a balance of 50 and "owes" the rest |

`B_old`, `A` and `B_new` are public. Everything else stays in Alice's wallet.

The three hashes alone do **not** prove the subtraction. Alice can honestly hash 150 and
publish that as `B_new`. Only R4 catches her.

## 2. Commitments and the root of trust

`H(v, r)` is a hash of the value together with a random blinding value `r`. It does two jobs:

- **Binding.** Alice cannot later claim a different `v` for the same commitment.
- **Hiding.** Without `r`, nobody can test guesses for `v`.

The proof says "*if* the old commitment holds 50, the new one holds 30". Why trust the old
commitment? Because of a chain:

```
deposit 50          (the amount is public at this moment)   <- root of trust
   | first commitment B1
transfer 1: proof that B1 -> B2 is correct
   |
transfer 2: proof that B2 -> B3 is correct
```

The start is public and every later step carries a proof. The verifier also reads `B_old`
from the chain himself; Alice does not supply it.

## 3. Hiding the numbers: extend with random values

Take one number, `b = 50`. Put it in row 1 of a column. Fill rows 2 and 3 with **random**
numbers, say 59 and 72. Three values determine exactly one formula with three terms
(`n` is the row number):

```
b = 50 + 9(n−1) + 2(n−1)(n−2)
```

At `n = 1` both extra terms vanish and 50 is left. Use the formula to compute as many
further rows as you like. Do the same for `c` and `x`, each with its own random numbers:

```
c = 30 + 15(n−1) + 4(n−1)(n−2)
x = 20 +  4(n−1) + 1(n−1)(n−2)
```

| row | b | c | x | |
|---|---|---|---|---|
| 1 | 50 | 30 | 20 | secret, never shown |
| 2 | 59 | 45 | 24 | random |
| 3 | 72 | 68 | 30 | random |
| 4 | 89 | 99 | 38 | computed from the formula |
| 5 | 110 | 138 | 48 | computed from the formula |

**The counting rule.** A formula with `k + 1` terms is fixed by `k + 1` values. With `k`
random numbers in a column, seeing up to `k` of its values tells you nothing about row 1.
See `k + 1` and you can solve for it. Everything about zero knowledge in this document is
this rule, applied carefully.

## 4. The quotient Q

Subtract the three formulas:

```
b − c − x = (50 − 30 − 20) − 10(n−1) − 3(n−1)(n−2)
          =        0        − 10(n−1) − 3(n−1)(n−2)
          = (n−1) × [ −10 − 3(n−2) ]
```

Because row 1 satisfies the rule, the leading term is 0 and `(n−1)` factors out. What is
left in the brackets is called the quotient:

```
Q = −10 − 3(n−2)
```

| row | b | c | x | b − c − x | Q |
|---|---|---|---|---|---|
| 1 | 50 | 30 | 20 | **0** | — |
| 2 | 59 | 45 | 24 | −10 | −10 |
| 3 | 72 | 68 | 30 | −26 | −13 |
| 4 | 89 | 99 | 38 | −48 | −16 |
| 5 | 110 | 138 | 48 | −76 | −19 |

Q drops by 3 each row. It is a formula with two terms.

**Now Alice cheats** and sets `c = 150` in row 1. Her random numbers stay the same, so the
whole column moves up by 120:

| row | b | c | x | b − c − x | the Q she needs |
|---|---|---|---|---|---|
| 1 | 50 | **150** | 20 | **−120** | — |
| 2 | 59 | 165 | 24 | −130 | −130 |
| 3 | 72 | 188 | 30 | −146 | −73 |
| 4 | 89 | 219 | 38 | −168 | −56 |
| 5 | 110 | 258 | 48 | −196 | −49 |

The −120 from row 1 shows up in every row. To make the equation hold she has to divide it by
`n − 1`, a different number each time, and Q stops being a two-term formula.

This gives the equivalence the whole proof rests on:

> **Row 1 satisfies the rule ⟺ a short Q exists with `b − c − x = (n−1) × Q` on every row.**

The verifier never looks at row 1. Substituting `n = 1` on the right gives `0 × Q = 0`
whatever Q is, so the equation on all rows forces `b − c − x = 0` on row 1.

## 5. Commit first, sample after

Alice may not choose which rows get checked, and she may not change the table after learning
which rows they are. The order enforces both:

```
1. Alice computes the extended rows of b, c, x, Q
2. She puts them in a Merkle tree and publishes the root        <- the table is now fixed
3. The row to check is computed as a hash of the root           <- nobody chooses it
4. She opens that row, with its Merkle path
```

Row 1 is never put in the tree. If row 4 is sampled, the verifier:

- recomputes the row number from the root,
- checks the Merkle path,
- checks `89 − 99 − 38 = (4−1) × (−16)`.

## 6. Why "is it a short formula?" is the real question

The check in section 5 is not enough. A cheating Alice can fill every row with numbers that
balance, for example `b = 10, c = 3, x = 1, Q = 2` on row 4: `10 − 3 − 1 = 3 × 2`. Each row
passes and none has anything to do with row 1.

What stops this is the requirement that **every column is the values of a short formula**:

- If the columns are short formulas and row 1 is wrong, the equation can hold on **very few
  rows**. Here is why. Left side minus right side is itself a formula with at most 3 terms.
  If it were 0 on 3 rows it would be 0 everywhere (3 values fix the formula). On row 1 it is
  `−120 − 0`, not 0. So it is 0 on at most 2 rows.
- Example: Alice picks the short `Q = −56 + 7(n−4)` to match rows 4 and 5.

| row | left: b − c − x | right: (n−1) × Q | |
|---|---|---|---|
| 4 | −168 | 3 × (−56) = −168 | match |
| 5 | −196 | 4 × (−49) = −196 | match |
| 6 | −230 | 5 × (−42) = −210 | no |
| 7 | −270 | 6 × (−35) = −210 | no |

So Alice is stuck between two checks:

| Her Q | Equation on a sampled row | Short formula |
|---|---|---|
| Forced row by row | holds | **fails** |
| Short | **fails** on almost every row | holds |

The second check, "this column comes from a short formula", is called a **low-degree test**.
The verifier cannot simply ask for the formula: `b`'s formula at `n = 1` is 50. FRI is a way
to run the test while seeing only a few values.

## 7. FRI: folding until a constant is left

### The idea

The number of terms a column may have is public (it follows from how many random numbers
the protocol uses). FRI halves the number of terms again and again:

```
at most N terms  ->  fold log2(N) times  ->  must be a constant
```

A column with too many terms does not reach a constant. The verifier never counts terms. He
only checks that a fixed number of folds ends in a single number.

### One fold, on the formula (what Alice does)

Write Q in powers of `n`. From section 4, `Q = −10 − 3(n−2) = −4 − 3n`.

Take a longer example to see the pattern, `5 + 2n + 3n² + 4n³`. Group neighbours:

```
(5 + 2n) + n² × (3 + 4n)
```

Replace the `n` **inside each bracket** by a random number `r`, here `r = 10`:

```
(5 + 20) + n² × (3 + 40)  =  25 + 43n²
```

Four coefficients became two. Rename `n²` as the new variable and the result is an ordinary
two-term formula, ready for the next fold.

### One fold, on the values (what the verifier does)

The verifier has no formula, only values. He asks for a pair of rows `n` and `−n`. Negative
rows are just more extended rows: put `n = −2` into the formula.

Take `Q = −10 + 2n − n²` (what you get with three random numbers per column) and the pair
`2` and `−2`:

| | −10 | 2n | −n² | value |
|---|---|---|---|---|
| row 2 | −10 | 4 | −4 | **−10** |
| row −2 | −10 | −4 | −4 | **−18** |
| sum | −20 | 0 | −8 | −28 |
| difference | 0 | 8 | 0 | 8 |

- **Sum ÷ 2** keeps the even powers: `−14`, which is `−10 − n²` at `n = 2`.
- **Difference ÷ 2** keeps the odd powers: `4`, which is `2n` at `n = 2`.
- **÷ n** removes this row's own `n` from the odd part: `4 ÷ 2 = 2`.
- **× r** puts the random number in its place: `2 × 10 = 20`.
- **Add:** `−14 + 20 = 6`.

Alice's folded formula is `(−10 + 2×10) − n² = 10 − n²`, and at `n = 2` that is 6. The
verifier got the same number from two values, without the formula.

### Folding to the end

| | formula (Alice) | values (verifier, sampled row 2) |
|---|---|---|
| start | −10 + 2n − n² | −10 and −18 |
| fold 1, r = 10 | 10 − n² | −14 + (4 ÷ 2) × 10 = **6** |
| fold 2, r = 2 | 8 | 10 + (−4 ÷ 4) × 2 = **8** |

For the second fold the pair is `n² = 4` and `n² = −4`, with values 6 and 14.

### The protocol

Every folded column is committed before the next random number exists:

```
commit Q            -> root 1 -> r1 = 10
commit folded col   -> root 2 -> r2 = 2
write the constant 8 into the proof
                    -> only now: which row is sampled
```

For the sampled row the verifier, at each layer, opens the pair, folds it himself, and
checks that his result is the value committed in the next layer. At the last layer he
checks it against the constant.

A column that is not short folds to different numbers on different pairs. With the forced Q
of section 4 (two terms allowed, one fold, `r = 5`):

| pair | honest Q | folds to | forced Q | folds to |
|---|---|---|---|---|
| 2, −2 | −10, 2 | **−19** | −130, 42 | −259 |
| 3, −3 | −13, 5 | **−19** | −73, 35 | −109 |
| 4, −4 | −16, 8 | **−19** | −56, 32 | −67 |
| 5, −5 | −19, 11 | **−19** | −49, 31 | −49 |

Alice has to write one constant before the pair is chosen. Whatever she writes, three of the
four pairs expose her.

**Why a random `r`.** With a fixed combination she could arrange for the errors in the two
halves to cancel. `r` is derived from a root she has already published.

## 8. Folding leaks: why a random column is needed

Run FRI directly on `b = 50 + 9(n−1) + 2(n−1)(n−2) = 45 + 3n + 2n²`, sample row 4, `r = 10`.

| The verifier gets | Value | He computes |
|---|---|---|
| b at rows 4 and −4 | 89, 65 | difference ÷ 2 ÷ 4 = **3**; sum ÷ 2 = 77 |
| (folds it himself) | 77 + 10 × 3 = 107 | |
| the partner in the next layer | 43 | (107 − 43) ÷ 2 ÷ 16 = **2**; (107 + 43) ÷ 2 = 75 |

He now knows the coefficient of `n` is 3, the coefficient of `n²` is 2, and
`constant + 10 × 3 = 75`, so the constant is 45. Then `b(1) = 45 + 3 + 2 = `**`50`**.

Folding uses only the column's own coefficients and a **public** `r`, so every value opened
in every layer is one more equation about the column. Three unknowns, three equations.

The fix: never fold a secret column directly. Alice commits one extra column that is random
from top to bottom, and FRI runs on the **sum**.

```
Q        = −4 − 3n
random   =  6 + 2n          (Alice's choice, never revealed)
combined =  2 −  n
```

For sampled row 4 the verifier receives `Q = −16` and `random = 14` (that one row only),
adds them to get `−2`, receives the partner value `6` of the combined column, and folds:
`2 + 5 × (−1) = −3`.

He learns the combined formula, which is "something random plus Q". He holds a single value
of Q and a single value of the random column, so he cannot split the sum. The counting rule
holds again.

Two kinds of randomness appear here and they do different jobs:

| | Known to | Job |
|---|---|---|
| Random rows, random column | Alice only | **hide** the secrets |
| `r` for folding, coefficients for combining columns | everybody | stop Alice from **preparing** values that cancel |

## 9. Multiplication, cubes, and how a hash fits in

The quotient trick works for any rule built from `+`, `−` and `×`. Prove `a = b × c` with
`a = 50, b = 2, c = 25`, one random number per column:

```
a = 50 + 7(n−1)      b = 2 + 1(n−1)      c = 25 + 3(n−1)

b × c     = 50 + 31(n−1) + 3(n−1)²          <- only 2 × 25 carries no (n−1)
a − b × c = (50 − 50) − 24(n−1) − 3(n−1)²
          = (n−1) × [ −24 − 3(n−1) ]
```

| row | a | b | c | a − b×c | Q |
|---|---|---|---|---|---|
| 1 | 50 | 2 | 25 | **0** | — |
| 2 | 57 | 3 | 28 | −27 | −27 |
| 3 | 64 | 4 | 31 | −60 | −30 |
| 4 | 71 | 5 | 34 | −99 | −33 |

The product of two formulas is a formula again, and its only term without `(n−1)` is the
product of the two secrets. That is why `+`, `−`, `×` are allowed and nothing else is:
`1 ÷ (2 + (n−1))` is not a formula with finitely many terms, and a comparison is not a
formula at all.

Three consequences for circuit design:

- **Higher degree, longer Q.** Subtraction gave a Q shorter than the columns. A product makes
  it longer, a cube longer still. The logic is unchanged; the cost goes up.
- **Split high degrees.** To prove `out = in⁹`, add a column `mid` and write two rules,
  `mid = in³` and `out = mid³`. One more column, degree 3 where it was 9.
- **Fill in the answer, then check it.** Division: put the quotient in a column and check it
  with a multiplication. "Less than 2²⁹": put 29 bits in 29 columns, check
  `bit × (bit − 1) = 0` for each, and check that they add up to the value.

A hash is the second point applied 28 times. Poseidon2 is add-a-constant, cube, mix, round
after round. Every round's result gets its own columns (164 in total) and one degree-3 rule:

```
this round's cells − mix( (previous cells + constants)³ ) = 0
```

All rules are then combined into one with random coefficients, and one Q covers them all.

## 10. What is simplified

The walkthrough is faithful to the ideas. It is **not** the protocol Plonky3 runs.

| In this README | In a real STARK |
|---|---|
| Ordinary integers, rows 1, 2, 3, … and −2, −3, … | A finite field. Row numbers are a specially chosen set (powers of a root of unity, shifted), so that squaring a pair `n, −n` lands on another pair. That is what allows more than one fold; integers cannot do it, which is why the second-layer partners above were computed from the formula |
| The secret is one row; the rest are random | The table has 64 identical rows interleaved with 64 random rows, and the divisor is one bracket per real row |
| The rule is checked on the sampled rows | The rule is checked at **one random point outside the table**, drawn from a set of about 2¹²⁴. FRI then also proves that the claimed values at that point are consistent with the committed columns |
| Q is one column | Q is split into chunks, and each chunk gets its own random mask |
| FRI on one column plus one random column | All columns are combined with random coefficients; four random columns |
| "Almost every pair exposes her" | A quantified error probability per query. See below |
| One fold per committed layer | Up to three folds per committed layer |

Things this repository does **not** claim:

- **Security level.** `Params::conjectured_128()` gives 6 × 19 + 16 = 130 bits under the
  usual conjecture about FRI. Provable soundness is lower, and no analysis of the composed
  non-interactive proof is given here.
- **Zero knowledge, formally.** The circuit uses Plonky3's `HidingFriPcs`. Its minimum table
  height is `2 × (extension_degree × opening_points + num_queries)`, which the code attributes
  to ePrint 2024/1037. With one real row, this circuit sits right at that minimum (64 rows).
  Whether the bound is tight enough for tables this short is something I have not verified,
  and I have seen another project use a stricter formula. Treat the hiding of this demo as
  **unaudited**.
- **A complete payment.** Only the sender's side is proven. Crediting the receiver, telling
  the receiver the amount, and authorizing the spend are out of scope.
- **Production readiness.** Not audited. Do not use it to protect real funds.

## 11. The real circuit

[`src/lib.rs`](src/lib.rs) is meant to be read from top to bottom.

```
col:  0 ---- 163 | 164 --- 327 | 328 --- 491 | 492 | 493 | 494 | 495 - 523 | 524 - 552
      H(b||r_old) | H(x||r_amt) | H(c||r_new) |  b  |  x  |  c  | bits of x | bits of c
```

| Rule | In `Air::eval` | Written by |
|---|---|---|
| R1 each 164-column segment is a correct Poseidon2 | `self.p2.eval(&mut sub)` | Plonky3 |
| R2 the hash inputs are `b`, `x`, `c` | `assert_eq(p.inputs[0], value)` … | us |
| R3 the hash outputs are the public commitments | `assert_eq(out[j], public[..])` | us |
| R4 `b = c + x` | `assert_eq(b, c + x)` | us |
| R5 `x` and `c` fit in 29 bits | `assert_bool(bit)`, `assert_eq(value, sum)` | us |

The table holds **values only**. The rules live in `eval`, which prover and verifier both
run. Q is computed and committed by the library; it is not one of the 553 columns.

How the parameters map to the walkthrough:

| | Walkthrough | `Params::conjectured_128()` |
|---|---|---|
| Real rows | 1 | 64 (the same row repeated) |
| Random rows per column | 2 or 3 | 64 |
| Terms per column, at most | 3 or 4 | 128 |
| Committed rows | a handful | 128 × 64 = 8192 |
| Folds to reach a constant | 1 or 2 | 7 |
| Sampled rows | 1 | 19 |

### Tests

```
cargo test --release
```

[`tests/circuit.rs`](tests/circuit.rs) has one test per rule. Each builds a table that breaks
exactly that rule and checks that the constraints reject it:

| Test | The lie |
|---|---|
| `r1_wrong_hash_intermediate_value_is_caught` | one cell inside a hash is changed |
| `r2_hashing_a_different_number_is_caught` | the hashes cover 50 and 30, the arithmetic uses 51 and 31 |
| `r3_wrong_public_commitment_is_caught` | an honest table, checked against another commitment |
| `r4_minting_money_is_caught` | new balance 150, honestly hashed and in range |
| `r5_overspending_is_caught` | balance 20, amount 50 |

Each test was also checked the other way round: deleting the corresponding rule from `eval`
makes that test, and only that test, fail.

## References

- [Plonky3](https://github.com/Plonky3/Plonky3), pinned at commit `0d803737`.
- E. Ben-Sasson, I. Bentov, Y. Horesh, M. Riabzev. *Fast Reed–Solomon Interactive Oracle
  Proofs of Proximity* (FRI), 2018.
- E. Ben-Sasson, D. Carmon, Y. Ishai, S. Kopparty, S. Saraf. *Proximity Gaps for
  Reed–Solomon Codes*, 2020.
- [ePrint 2024/1037](https://eprint.iacr.org/2024/1037), the note Plonky3's hiding mode cites
  for its masking.

## License

MIT
