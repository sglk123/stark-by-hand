//! A minimal zero-knowledge transfer circuit. Read this file top to bottom.
//!
//! The statement (Alice holds 50 and sends 20):
//!
//!   "I know b, x, r_old, r_amt, r_new such that
//!        B_old = H(b     || r_old)     commitment to the old balance
//!        A     = H(x     || r_amt)     commitment to the amount
//!        B_new = H(b - x || r_new)     commitment to the new balance
//!    and neither x nor b - x is negative."
//!
//! B_old, A and B_new are public. b, x and the three blinding values never leave the wallet.
//!
//! Design choices that keep the circuit small:
//!   * all three hashes sit in ONE row, so no row selectors and no "next row" constraints;
//!   * amounts are limited to 29 bits, so c + x cannot wrap around the field and the
//!     balance rule is a single equation;
//!   * zero knowledge needs a minimum number of rows, so the same row is repeated.

#![allow(deprecated)] // p3-poseidon2-air is deprecated upstream but still the reference Poseidon2 AIR.

use core::borrow::Borrow;
use std::sync::OnceLock;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS,
    KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_16, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_16_INTERNAL, KoalaBear,
    Poseidon2KoalaBear, default_koalabear_poseidon2_16, default_koalabear_poseidon2_24,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_poseidon2_air::{Poseidon2Air, Poseidon2Cols, RoundConstants, generate_trace_rows, num_cols};
use p3_symmetric::{PaddingFreeSponge, Permutation, TruncatedPermutation};
use p3_uni_stark::{Proof, StarkConfig, SubAirBuilder};
use rand::SeedableRng;
use rand::rngs::StdRng;

// ===========================================================================================
// Field and Poseidon2 parameters
// ===========================================================================================

/// KoalaBear: p = 2^31 - 2^24 + 1. Every table cell is one element of this field.
pub type F = KoalaBear;
/// Degree-4 extension, used for the verifier's random challenges.
pub type EF = BinomialExtensionField<F, 4>;
/// A hash output: 8 field elements (about 248 bits).
pub type Digest = [F; 8];

/// Poseidon2 state width: 16 cells.
const W: usize = 16;
/// The S-box is x^3.
const SBOX_DEG: u64 = 3;
/// No extra columns for the S-box (degree 3 is low enough to constrain directly).
const SBOX_REG: usize = 0;
const HF: usize = KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS;
const PR: usize = KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_16;

type LL = GenericPoseidon2LinearLayersKoalaBear;
type P2Air = Poseidon2Air<F, LL, W, SBOX_DEG, SBOX_REG, HF, PR>;
type P2Cols<T> = Poseidon2Cols<T, W, SBOX_DEG, SBOX_REG, HF, PR>;

/// Columns used by one Poseidon2 permutation: every intermediate value of every round (164).
pub const NP: usize = num_cols::<W, SBOX_DEG, SBOX_REG, HF, PR>();

fn round_constants() -> RoundConstants<F, W, HF, PR> {
    RoundConstants::new(
        KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
        KOALABEAR_POSEIDON2_RC_16_INTERNAL,
        KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    )
}

fn perm16() -> &'static Poseidon2KoalaBear<16> {
    static P: OnceLock<Poseidon2KoalaBear<16>> = OnceLock::new();
    P.get_or_init(default_koalabear_poseidon2_16)
}

// ===========================================================================================
// Step 0: the hash (wallet and circuit must use the same definition)
// ===========================================================================================

/// Domain separation tag, stored in the last input cell.
const TAG: u32 = 1;

/// Amounts have at most 29 bits. Two 29-bit numbers add up to less than 2^30 < p,
/// so `c + x` never wraps around the field.
pub const AMOUNT_BITS: usize = 29;

/// The 16 input cells: [value, blinding x 8, 0 x 6, TAG].
pub fn hash_input(v: u64, r: &Digest) -> [F; 16] {
    let mut s = [F::ZERO; 16];
    s[0] = F::from_u64(v);
    s[1..9].copy_from_slice(r);
    s[15] = F::from_u32(TAG);
    s
}

/// H(v || r): run the Poseidon2 permutation and keep the first 8 cells.
///
/// The permutation itself is invertible. Dropping 8 of the 16 output cells is what makes
/// the function one-way.
pub fn hash(v: u64, r: &Digest) -> Digest {
    let mut s = hash_input(v, r);
    perm16().permute_mut(&mut s);
    core::array::from_fn(|i| s[i])
}

/// New balance c = b - x, computed in the FIELD. If x > b this wraps around to p - (x - b),
/// a huge number that the range check will reject.
pub fn new_balance(b: u64, x: u64) -> u64 {
    (F::from_u64(b) - F::from_u64(x)).as_canonical_u64()
}

// ===========================================================================================
// Step 1: the witness = everything Alice keeps secret
// ===========================================================================================

pub struct Witness {
    /// Old balance (50).
    pub b: u64,
    /// Amount (20).
    pub x: u64,
    /// Blinding value of the old balance commitment.
    pub r_old: Digest,
    /// Blinding value of the amount commitment.
    pub r_amt: Digest,
    /// Blinding value of the new balance commitment.
    pub r_new: Digest,
}

// ===========================================================================================
// Step 2: the public inputs = the 24 numbers everybody sees
// ===========================================================================================

/// [ B_old (8) | A (8) | B_new (8) ]
pub fn public_inputs(w: &Witness) -> Vec<F> {
    public_inputs_with_c(w, new_balance(w.b, w.x))
}

/// Same, but with a new balance chosen by the caller. Only a cheating prover needs this.
pub fn public_inputs_with_c(w: &Witness, c: u64) -> Vec<F> {
    let mut p = Vec::with_capacity(24);
    p.extend(hash(w.b, &w.r_old));
    p.extend(hash(w.x, &w.r_amt));
    p.extend(hash(c, &w.r_new));
    p
}

// ===========================================================================================
// Step 3: column layout (a Plonky3 row is a flat array; the names are ours)
// ===========================================================================================
//
//  col:  0 ---- 163 | 164 --- 327 | 328 --- 491 | 492 | 493 | 494 | 495 - 523 | 524 - 552
//        H(b||r_old) | H(x||r_amt) | H(c||r_new) |  b  |  x  |  c  | bits of x | bits of c
//        (164 columns each = all intermediate values of one Poseidon2)

/// Column offsets. Public so that the tests can tamper with individual cells.
pub mod cols {
    use super::{AMOUNT_BITS, NP};

    /// First hash: H(b || r_old).
    pub const H_OLD: usize = 0;
    /// Second hash: H(x || r_amt).
    pub const H_AMT: usize = NP;
    /// Third hash: H(c || r_new).
    pub const H_NEW: usize = 2 * NP;
    /// Old balance b.
    pub const B: usize = 3 * NP;
    /// Amount x.
    pub const X: usize = B + 1;
    /// New balance c.
    pub const C: usize = X + 1;
    /// The 29 bits of x.
    pub const X_BITS: usize = C + 1;
    /// The 29 bits of c.
    pub const C_BITS: usize = X_BITS + AMOUNT_BITS;
    /// Total width: 553 columns.
    pub const WIDTH: usize = C_BITS + AMOUNT_BITS;
}
use cols::*;

// ===========================================================================================
// Step 4: the circuit = table shape (BaseAir) + constraints (Air::eval)
// ===========================================================================================

pub struct TransferAir {
    /// Plonky3's ready-made Poseidon2 constraints.
    p2: P2Air,
}

impl TransferAir {
    pub fn new() -> Self {
        Self { p2: P2Air::new(round_constants()) }
    }
}

impl Default for TransferAir {
    fn default() -> Self {
        Self::new()
    }
}

impl BaseAir<F> for TransferAir {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_public_values(&self) -> usize {
        24
    }
    /// Highest constraint degree: 3, from the Poseidon2 S-box.
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
    /// No constraint looks at the next row.
    fn main_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for TransferAir {
    /// Every constraint means "this expression is 0 on every row".
    /// Only +, - and * are allowed, so that an expression over polynomials stays a polynomial.
    fn eval(&self, builder: &mut AB) {
        // ---- R1: each 164-column segment is one correct Poseidon2 permutation ----
        for start in [H_OLD, H_AMT, H_NEW] {
            let mut sub = SubAirBuilder::<AB, P2Air, AB::Var>::new(builder, start..start + NP);
            self.p2.eval(&mut sub);
        }

        let main = builder.main();
        let row: Vec<AB::Var> = main.current_slice().to_vec();
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&p| p.into()).collect();

        let (b, x, c) = (row[B], row[X], row[C]);

        let p2_cols = |start: usize| -> &P2Cols<AB::Var> { row[start..start + NP].borrow() };
        let (old, amt, new) = (p2_cols(H_OLD), p2_cols(H_AMT), p2_cols(H_NEW));

        // ---- R2: the hash inputs are our secrets, shaped [value, blinding x 8, 0 x 6, TAG] ----
        for (p, value) in [(old, b), (amt, x), (new, c)] {
            builder.assert_eq(p.inputs[0], value);
            for i in 9..15 {
                builder.assert_zero(p.inputs[i]);
            }
            builder.assert_eq(p.inputs[15], AB::Expr::from(F::from_u32(TAG)));
            // inputs[1..9] is the blinding value: unconstrained on purpose.
        }

        // ---- R3: the hash outputs are the public commitments ----
        for (p, offset) in [(old, 0), (amt, 8), (new, 16)] {
            let out = p.ending_full_rounds[HF - 1].post;
            for j in 0..8 {
                builder.assert_eq(out[j], public[offset + j].clone());
            }
        }

        // ---- R4: the balance rule, b = c + x ----
        builder.assert_eq(b, c + x);

        // ---- R5: x and c each fit in 29 bits, so neither is "negative" ----
        for (value, bits_start) in [(x, X_BITS), (c, C_BITS)] {
            let mut sum = AB::Expr::ZERO;
            for j in 0..AMOUNT_BITS {
                let bit = row[bits_start + j];
                builder.assert_bool(bit); // bit * (bit - 1) = 0
                sum += bit * F::from_u32(1 << j);
            }
            builder.assert_eq(value, sum);
        }
    }
}

// ===========================================================================================
// Step 5: fill the table (done in Alice's wallet)
// ===========================================================================================

/// Compute one row, then repeat it `height` times.
pub fn build_trace(w: &Witness, height: usize) -> RowMajorMatrix<F> {
    build_trace_with_c(w, new_balance(w.b, w.x), height)
}

/// Same, but with a new balance chosen by the caller. Only a cheating prover needs this:
/// the tests use it to show which constraint catches which lie.
pub fn build_trace_with_c(w: &Witness, c: u64, height: usize) -> RowMajorMatrix<F> {
    // All intermediate values of one Poseidon2 permutation (164 numbers).
    let p2_row = |input: [F; 16]| -> Vec<F> {
        generate_trace_rows::<F, LL, W, SBOX_DEG, SBOX_REG, HF, PR>(vec![input], &round_constants(), 0)
            .values
    };

    let mut one_row = Vec::with_capacity(WIDTH);
    one_row.extend(p2_row(hash_input(w.b, &w.r_old)));
    one_row.extend(p2_row(hash_input(w.x, &w.r_amt)));
    one_row.extend(p2_row(hash_input(c, &w.r_new)));
    one_row.push(F::from_u64(w.b));
    one_row.push(F::from_u64(w.x));
    one_row.push(F::from_u64(c));
    for v in [w.x, c] {
        for j in 0..AMOUNT_BITS {
            one_row.push(F::from_u64((v >> j) & 1));
        }
    }
    assert_eq!(one_row.len(), WIDTH);

    let mut values = Vec::with_capacity(height * WIDTH);
    for _ in 0..height {
        values.extend_from_slice(&one_row);
    }
    RowMajorMatrix::new(values, WIDTH)
}

// ===========================================================================================
// Step 6: STARK configuration (zero knowledge: salted Merkle leaves + random codewords)
// ===========================================================================================

type Perm16 = Poseidon2KoalaBear<16>;
type Perm24 = Poseidon2KoalaBear<24>;
type MerkleHash = PaddingFreeSponge<Perm24, 24, 16, 8>;
type MerkleCompress = TruncatedPermutation<Perm16, 2, 8, 16>;
type ValMmcs = MerkleTreeHidingMmcs<
    <F as Field>::Packing,
    <F as Field>::Packing,
    MerkleHash,
    MerkleCompress,
    StdRng,
    2,
    8,
    4,
>;
type ChallengeMmcs = ExtensionMmcs<F, EF, ValMmcs>;
type Challenger = DuplexChallenger<F, Perm24, 24, 16>;
type Dft = Radix2DitParallel<F>;
/// `HidingFriPcs` is what makes the proof zero knowledge. `TwoAdicFriPcs` would not hide anything.
type Pcs = HidingFriPcs<F, Dft, ValMmcs, ChallengeMmcs, StdRng>;
pub type Config = StarkConfig<Pcs, EF, Challenger>;
pub type TransferProof = Proof<Config>;

/// Number of all-random columns added to the FRI batch.
const NUM_RANDOM_CODEWORDS: usize = 4;

/// The FRI knobs.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    /// The table is extended by a factor 2^log_blowup before it is committed.
    pub log_blowup: usize,
    /// How many rows the verifier samples.
    pub num_queries: usize,
    /// Proof-of-work bits the prover must grind before the rows are sampled.
    pub query_pow_bits: usize,
    /// At most 2^max_log_arity values are folded into one per committed FRI layer.
    pub max_log_arity: usize,
    /// Folding stops when 2^log_final_poly_len coefficients are left (0 = a constant).
    pub log_final_poly_len: usize,
}

impl Params {
    /// About 100 bits of CONJECTURED soundness: 6 * 14 + 16.
    pub fn conjectured_100() -> Self {
        Self { log_blowup: 6, num_queries: 14, query_pow_bits: 16, max_log_arity: 3, log_final_poly_len: 0 }
    }

    /// About 128 bits of CONJECTURED soundness: 6 * 19 + 16 = 130.
    pub fn conjectured_128() -> Self {
        Self { log_blowup: 6, num_queries: 19, query_pow_bits: 16, max_log_arity: 3, log_final_poly_len: 0 }
    }

    /// Conjectured soundness in bits: log_blowup * num_queries + query_pow_bits.
    /// Proven soundness is lower. See the README.
    pub fn conjectured_bits(&self) -> usize {
        self.log_blowup * self.num_queries + self.query_pow_bits
    }

    /// Plonky3's `HidingFriPcs` adds as many random rows as the table has rows, and refuses to
    /// run unless rows >= 2 * (extension_degree * opening_points + num_queries).
    /// We count two opening points. Whether this bound is tight enough for very short tables
    /// is an open question: see "What is simplified" in the README.
    pub fn zk_min_height(&self) -> usize {
        (2 * (4 * 2 + self.num_queries)).next_power_of_two()
    }
}

pub fn make_config(p: &Params) -> Config {
    let perm16 = default_koalabear_poseidon2_16();
    let perm24 = default_koalabear_poseidon2_24();
    let hash = MerkleHash::new(perm24.clone());
    let compress = MerkleCompress::new(perm16);
    // Salts and masks must come from a CSPRNG seeded by the OS.
    let val_mmcs = ValMmcs::new(hash, compress, 0, StdRng::from_rng(&mut rand::rng()));
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri = FriParameters {
        log_blowup: p.log_blowup,
        log_final_poly_len: p.log_final_poly_len,
        max_log_arity: p.max_log_arity,
        num_queries: p.num_queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: p.query_pow_bits,
        mmcs: challenge_mmcs,
    };
    let pcs = Pcs::new(
        Dft::default(),
        val_mmcs,
        fri,
        NUM_RANDOM_CODEWORDS,
        StdRng::from_rng(&mut rand::rng()),
    );
    Config::new(pcs, Challenger::new(perm24))
}

// ===========================================================================================
// Step 7: prove and verify
// ===========================================================================================

/// Alice's wallet: (circuit, filled table, public inputs) -> proof.
pub fn prove(
    config: &Config,
    air: &TransferAir,
    trace: RowMajorMatrix<F>,
    public: &[F],
) -> TransferProof {
    p3_uni_stark::prove(config, air, trace, public).expect("prove failed")
}

/// The verifier: (circuit, proof, public inputs) -> accept / reject. Note: no table.
pub fn verify(config: &Config, air: &TransferAir, proof: &TransferProof, public: &[F]) -> bool {
    p3_uni_stark::verify(config, air, proof, public).is_ok()
}

pub fn proof_bytes(proof: &TransferProof) -> Vec<u8> {
    postcard::to_allocvec(proof).expect("serialize")
}

/// Deterministic helper for tests and the example: a digest derived from a seed.
/// NOT for production blinding values, which must be random.
pub fn digest_from(seed: u64) -> Digest {
    let mut s = [F::ZERO; 16];
    s[0] = F::from_u64(seed);
    s[15] = F::from_u32(99);
    perm16().permute_mut(&mut s);
    core::array::from_fn(|i| s[i])
}
