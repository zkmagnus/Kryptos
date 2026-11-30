use ff::Field;
use halo2_proofs::dev::MockProver;
use kryptos_mlkem_poseidon_research::shake_baseline::{shake_metrics, ShakeCircuit};
use pasta_curves::pallas::Base as Fp;

#[test]
fn constrained_shake_prf_matches_standard_and_rejects_changed_output() {
    let circuit = ShakeCircuit::new([0x42; 32], 0);
    let public = circuit.public_instances();
    MockProver::run(17, &circuit, vec![public.clone()])
        .unwrap()
        .assert_satisfied();
    let mut wrong = public;
    wrong[15] += Fp::ONE;
    assert!(MockProver::run(17, &circuit, vec![wrong])
        .unwrap()
        .verify()
        .is_err());
}

#[test]
fn boundary_seed_and_nonce_match_standard() {
    let circuit = ShakeCircuit::new([0xff; 32], 255);
    MockProver::run(17, &circuit, vec![circuit.public_instances()])
        .unwrap()
        .assert_satisfied();
}

#[test]
fn metrics_describe_complete_prf_baseline() {
    let metrics = shake_metrics(0).unwrap();
    assert_eq!(metrics.output_bytes, 128);
    assert_eq!(metrics.advice_columns, 4);
    assert_eq!(metrics.lookups, 0);
    assert_eq!(metrics.k, 17);
    assert!(metrics.rows > 110_000 && metrics.rows < 130_000);
}
