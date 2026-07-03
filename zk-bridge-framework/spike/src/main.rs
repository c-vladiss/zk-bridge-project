//! Phase-0 feasibility spike — HyperNova + Groth16 EVM decider, stack sanity.
//!
//! Reproduces Sonobe's `hypernova::decider_eth` reference flow over a trivial
//! cubic step circuit (`x³ + x + 5`) on the BN254/Grumpkin cycle with
//! KZG/Pedersen commitments, under our pinned dependency set.
//!
//! Answers the Phase-0 gate question: does the Groth16 on-chain decider produce
//! a proof that **verifies** under our deps? It does — but only after patching a
//! point-at-infinity bug in the vendored `r1cs-std` fork's short-Weierstrass
//! `joint_scalar_mul_be` (see `vendor/r1cs-std`), which the CycleFold Pedersen
//! commitment exercises on sparse witnesses. A clean run prints
//! `✅ DECIDER VERIFIED`.
//!
//! Run:  `cd spike && cargo run --release`

use std::marker::PhantomData;
use std::time::Instant;

use ark_bn254::{Bn254, Fr, G1Projective as G1};
use ark_ff::PrimeField;
use ark_groth16::{prepare_verifying_key, Groth16};
use ark_grumpkin::Projective as G2;
use ark_r1cs_std::{alloc::AllocVar, eq::EqGadget, fields::fp::FpVar};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_serialize::CanonicalSerialize;

use folding_schemes::{
    commitment::{kzg::KZG, pedersen::Pedersen},
    folding::{
        hypernova::{decider_eth::Decider as DeciderEth, HyperNova},
        nova::PreprocessorParam,
        traits::CommittedInstanceOps,
    },
    frontend::FCircuit,
    transcript::poseidon::poseidon_canonical_config,
    Decider as DeciderTrait, Error, FoldingScheme,
};

/// Trivial step relation `z_{i+1} = z_i³ + z_i + 5` (one-element state).
#[derive(Clone, Copy, Debug)]
struct CubicFCircuit<F: PrimeField> {
    _f: PhantomData<F>,
}

impl<F: PrimeField> FCircuit<F> for CubicFCircuit<F> {
    type Params = ();
    type ExternalInputs = ();
    type ExternalInputsVar = ();

    fn new(_params: Self::Params) -> Result<Self, Error> {
        Ok(Self { _f: PhantomData })
    }

    fn state_len(&self) -> usize {
        1
    }

    fn generate_step_constraints(
        &self,
        cs: ConstraintSystemRef<F>,
        _i: usize,
        z_i: Vec<FpVar<F>>,
        _ext: Self::ExternalInputsVar,
    ) -> Result<Vec<FpVar<F>>, SynthesisError> {
        let five = FpVar::<F>::new_constant(cs.clone(), F::from(5u32))?;
        let z = z_i[0].clone();
        Ok(vec![&z * &z * &z + &z + &five])
    }
}

// ── Standalone Groth16 sanity circuit: prove knowledge of `x` s.t. `x² = y` ───
//
// Phase-0 splitter. The decider's public inputs were proven byte-identical
// between prover and verifier, yet the pairing check fails. That points below
// Sonobe, into the proving system. This minimal circuit exercises the *exact*
// vendored Groth16 generator → prover → verifier under our patched r1cs-std.
//   self-test fails  → vendored Groth16 / r1cs-std stack is itself broken.
//   self-test passes → fault is specific to the DeciderEthCircuit.
#[derive(Clone)]
struct SquareCircuit {
    x: Fr,
    y: Fr,
}

impl ConstraintSynthesizer<Fr> for SquareCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let x = FpVar::new_witness(cs.clone(), || Ok(self.x))?;
        let y = FpVar::new_input(cs.clone(), || Ok(self.y))?;
        (&x * &x).enforce_equal(&y)?;
        Ok(())
    }
}

/// Returns `Ok(true)` iff the vendored Groth16 stack produces a proof that
/// verifies for the trivial `x² = y` statement (one public input `y`).
fn groth16_selftest(rng: &mut impl rand::Rng) -> Result<bool, Error> {
    let x = Fr::from(3u64);
    let y = x * x; // 9 — the single public input
    let circuit = SquareCircuit { x, y };

    let pk = Groth16::<Bn254>::generate_random_parameters_with_reduction(circuit.clone(), rng)
        .map_err(|e| Error::Other(e.to_string()))?;
    let pvk = prepare_verifying_key(&pk.vk);
    let proof = Groth16::<Bn254>::create_random_proof_with_reduction(circuit, &pk, rng)
        .map_err(|e| Error::Other(e.to_string()))?;
    Groth16::<Bn254>::verify_proof(&pvk, &proof, &[y]).map_err(|e| Error::Other(e.to_string()))
}

// ── HyperNova / decider instantiation (BN254/Grumpkin, KZG/Pedersen) ──────────

const MU: usize = 1;
const NU: usize = 1;

type HN = HyperNova<G1, G2, CubicFCircuit<Fr>, KZG<'static, Bn254>, Pedersen<G2>, MU, NU, false>;
type D = DeciderEth<
    G1,
    G2,
    CubicFCircuit<Fr>,
    KZG<'static, Bn254>,
    Pedersen<G2>,
    Groth16<Bn254>,
    HN,
    MU,
    NU,
>;

macro_rules! phase {
    ($label:expr, $body:expr) => {{
        let __t = Instant::now();
        let __r = $body;
        println!("[phase] {:<22} {:>10.3?}", $label, __t.elapsed());
        __r
    }};
}

fn main() -> Result<(), Error> {
    let total = Instant::now();
    let mut rng = rand::rngs::OsRng;

    // ── Phase-0 splitter: is the vendored Groth16 stack sound at all? ─────────
    let selftest = phase!("groth16_selftest", groth16_selftest(&mut rng))?;
    if selftest {
        println!("[diag]  Groth16 self-test (x²=y)  OK  → proving stack sound; decider fault is DeciderEthCircuit-specific");
    } else {
        println!("[diag]  Groth16 self-test (x²=y)  FAILED  → vendored Groth16 / r1cs-std stack is broken under our deps");
        println!("\n❌ GROTH16 SELF-TEST FAILED — root cause is below Sonobe; skipping the (now-redundant) decider run");
        return Ok(());
    }

    let poseidon_config = poseidon_canonical_config::<Fr>();
    let f_circuit = CubicFCircuit::<Fr>::new(())?;
    let z_0 = vec![Fr::from(3u32)];

    let prep_param = PreprocessorParam::new(poseidon_config, f_circuit);
    let hn_params = phase!("hypernova_preprocess", HN::preprocess(&mut rng, &prep_param))?;

    let mut hypernova = phase!("hypernova_init", HN::init(&hn_params, f_circuit, z_0.clone()))?;

    phase!("fold_2_steps", {
        hypernova.prove_step(&mut rng, (), Some((vec![], vec![])))?;
        hypernova.prove_step(&mut rng, (), Some((vec![], vec![])))?;
        Result::<(), Error>::Ok(())
    })?;

    // ── Diagnostic: verify the IVC (folding) proof on its own, BEFORE the
    // Groth16 decider. This splits the question:
    //   IVC ok + decider fails  → bug is in the Groth16 decider wrap.
    //   IVC also fails           → bug is in the folding itself (r1cs-std).
    let hn_vp = hn_params.1.clone();
    let ivc_proof = hypernova.ivc_proof();
    match HN::verify(hn_vp, ivc_proof) {
        Ok(()) => println!("[diag]  IVC (folding) proof verify   OK"),
        Err(e) => println!("[diag]  IVC (folding) proof verify   FAILED: {e:?}"),
    }

    let (decider_pp, decider_vp) = phase!(
        "decider_preprocess",
        D::preprocess(&mut rng, (hn_params, f_circuit.state_len()))
    )?;

    let proof = phase!("decider_prove", D::prove(rng, decider_pp, hypernova.clone()))?;

    let mut proof_bytes = Vec::new();
    proof.serialize_compressed(&mut proof_bytes).unwrap();
    println!("[info]  decider proof size  {} bytes", proof_bytes.len());

    let verified = match phase!(
        "decider_verify",
        D::verify(
            decider_vp,
            hypernova.i,
            hypernova.z_0.clone(),
            hypernova.z_i.clone(),
            &hypernova.U_i.get_commitments(),
            &hypernova.u_i.get_commitments(),
            &proof,
        )
    ) {
        Ok(v) => v,
        Err(e) => {
            println!("[diag]  decider verify errored: {e:?}");
            false
        }
    };

    println!("[phase] {:<22} {:>10.3?}", "TOTAL", total.elapsed());

    if verified {
        println!("\n✅ DECIDER VERIFIED — HyperNova/BN254 stack is sound under our deps");
    } else {
        println!("\n❌ DECIDER FAILED — see [diag] lines above to localise the fault");
    }
    Ok(())
}
