//! cargo run --release --example transfer
use std::time::Instant;

use p3_field::PrimeField32;
use stark_by_hand::*;

fn show(d: &[F]) -> String {
    format!("[{}, {}, ...]", d[0].as_canonical_u32(), d[1].as_canonical_u32())
}

fn main() {
    // Alice's secrets. In a real wallet the three blinding values are random.
    let w = Witness { b: 50, x: 20, r_old: digest_from(1), r_amt: digest_from(2), r_new: digest_from(3) };
    println!("secret   b = {}, x = {}, and three blinding values", w.b, w.x);

    let public = public_inputs(&w);
    println!("public   B_old = {}", show(&public[0..8]));
    println!("         A     = {}", show(&public[8..16]));
    println!("         B_new = {}", show(&public[16..24]));

    let params = Params::conjectured_128();
    let height = params.zk_min_height();
    let trace = build_trace(&w, height);
    println!(
        "table    {} rows x {} columns, {} conjectured bits",
        height,
        cols::WIDTH,
        params.conjectured_bits()
    );

    let air = TransferAir::new();
    let config = make_config(&params);

    let t = Instant::now();
    let proof = prove(&config, &air, trace, &public);
    println!("prove    {:.1} KB in {:?}", proof_bytes(&proof).len() as f64 / 1024.0, t.elapsed());

    // The verifier has the circuit, the proof and the public inputs. No table.
    let t = Instant::now();
    let ok = verify(&config, &air, &proof, &public);
    println!("verify   {} in {:?}", if ok { "accepted" } else { "REJECTED" }, t.elapsed());

    // Same proof, checked against a different old-balance commitment.
    let mut wrong = public.clone();
    wrong[0..8].copy_from_slice(&hash(80, &w.r_old));
    let ok = verify(&config, &air, &proof, &wrong);
    println!("verify   {} against a wrong B_old", if ok { "ACCEPTED (bug)" } else { "rejected" });
}
