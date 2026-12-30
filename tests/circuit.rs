//! One test per rule: the honest table passes, and each lie is caught by the rule that
//! exists to catch it.
//!
//! The tamper tests use `check_all_constraints`, which evaluates the constraints directly on
//! the table. That is the right tool for the question "is this rule in the circuit?".

use p3_air::check_all_constraints;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use stark_by_hand::cols::*;
use stark_by_hand::*;

const ROWS: usize = 4;

fn witness(b: u64, x: u64) -> Witness {
    Witness { b, x, r_old: digest_from(1), r_amt: digest_from(2), r_new: digest_from(3) }
}

fn violated(trace: &RowMajorMatrix<F>, public: &[F]) -> bool {
    !check_all_constraints(&TransferAir::new(), trace, public, None).failures.is_empty()
}

/// Overwrite one column on every row.
fn set_col(trace: &mut RowMajorMatrix<F>, col: usize, value: F) {
    for row in 0..ROWS {
        trace.values[row * WIDTH + col] = value;
    }
}

fn set_bits(trace: &mut RowMajorMatrix<F>, bits_start: usize, value: u64) {
    for j in 0..AMOUNT_BITS {
        set_col(trace, bits_start + j, F::from_u64((value >> j) & 1));
    }
}

#[test]
fn honest_table_satisfies_every_constraint() {
    let w = witness(50, 20);
    assert!(!violated(&build_trace(&w, ROWS), &public_inputs(&w)));
}

/// R1. One intermediate value inside a hash is changed.
#[test]
fn r1_wrong_hash_intermediate_value_is_caught() {
    let w = witness(50, 20);
    let mut trace = build_trace(&w, ROWS);
    let col = H_OLD + 40; // somewhere in the middle of the first permutation
    let old = trace.values[col];
    set_col(&mut trace, col, old + F::ONE);
    assert!(violated(&trace, &public_inputs(&w)));
}

/// R2. The hashes are computed over 50 and 30, but the arithmetic columns say 51 and 31.
/// The balance rule (51 = 31 + 20) and the range checks still hold, so only the
/// "hash input = our value" rule can catch this.
#[test]
fn r2_hashing_a_different_number_is_caught() {
    let w = witness(50, 20);
    let mut trace = build_trace(&w, ROWS);
    set_col(&mut trace, B, F::from_u64(51));
    set_col(&mut trace, C, F::from_u64(31));
    set_bits(&mut trace, C_BITS, 31);
    assert!(violated(&trace, &public_inputs(&w)));
}

/// R3. The table is honest, but it is checked against somebody else's commitment.
#[test]
fn r3_wrong_public_commitment_is_caught() {
    let w = witness(50, 20);
    let mut public = public_inputs(&w);
    public[0..8].copy_from_slice(&hash(80, &w.r_old));
    assert!(violated(&build_trace(&w, ROWS), &public));
}

/// R4. Alice claims a new balance of 150 instead of 30. She really does hash 150, so all three
/// commitments open correctly and 150 passes the range check. Only the balance rule fails.
#[test]
fn r4_minting_money_is_caught() {
    let w = witness(50, 20);
    assert!(violated(&build_trace_with_c(&w, 150, ROWS), &public_inputs_with_c(&w, 150)));
}

/// R5. Balance 20, amount 50. In the field, 20 - 50 is a number close to p, and the balance
/// rule b = c + x holds. It does not fit in 29 bits, so the range check fails.
#[test]
fn r5_overspending_is_caught() {
    let w = witness(20, 50);
    assert!(violated(&build_trace(&w, ROWS), &public_inputs(&w)));
}

/// End to end, with small FRI parameters to keep the test fast.
#[test]
fn proof_verifies_and_is_bound_to_the_public_inputs() {
    let params = Params { log_blowup: 2, num_queries: 16, query_pow_bits: 0, max_log_arity: 1, log_final_poly_len: 0 };
    let w = witness(50, 20);
    let public = public_inputs(&w);
    let air = TransferAir::new();
    let config = make_config(&params);

    let proof = prove(&config, &air, build_trace(&w, params.zk_min_height()), &public);
    assert!(verify(&config, &air, &proof, &public));

    let mut wrong = public.clone();
    wrong[0..8].copy_from_slice(&hash(80, &w.r_old));
    assert!(!verify(&config, &air, &proof, &wrong));
}
