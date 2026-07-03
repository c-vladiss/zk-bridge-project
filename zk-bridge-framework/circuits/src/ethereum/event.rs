use ark_bn254::Fr;
use ark_crypto_primitives::sponge::{
    constraints::CryptographicSpongeVar,
    poseidon::{constraints::PoseidonSpongeVar, PoseidonConfig, PoseidonSponge},
    Absorb, CryptographicSponge,
};
use ark_ff::PrimeField;
use ark_r1cs_std::{
    alloc::{AllocVar, AllocationMode},
    boolean::Boolean,
    convert::ToBitsGadget,
    eq::EqGadget,
    fields::fp::FpVar,
};
use ark_relations::gr1cs::{ConstraintSystemRef, Namespace, SynthesisError};
use std::borrow::Borrow;

use framework::circuit::EventCircuit;
use framework::types::Witness;
use framework::BridgeError;

// ── Public inputs ─────────────────────────────────────────────────────────────

/// Public inputs exposed by `EthEventCircuit` to the on-chain verifier.
///
/// The order of these fields *is* the on-chain ABI — `BridgeDest.sol`
/// reads them positionally out of the decider's `pubSignals[]`. Reordering
/// or inserting a field is a protocol break.
///
/// Index | Field           | Solidity check
/// ------|-----------------|-----------------------------------------------
///   0   | nullifier       | == bytes32 `nullifier` arg, registered for replay
///   1   | dest_chain_id   | == `BridgeDest.destChainId`
///   2   | amount_lo       | reassembled with amount_hi into the mint amount
///   3   | amount_hi       | reassembled with amount_lo into the mint amount
///   4   | recipient       | cast to address for `wrappedETH.mint`
///   5   | token           | informational (native ETH = address(0))
///   6   | block_number    | informational (event's source block)
///   7   | chain_root      | == chainPubSignals[2], binds the event to the chain
///
/// In the co-fold accumulator these eight fields are surfaced through the
/// unified step circuit's final state vector `z_N`: `chain_root` is `z_N[2]`
/// (shared with the chain portion) and the other seven occupy `z_N[3..10]`,
/// in the order they appear below (minus `chain_root`).
#[derive(Clone, Debug)]
pub struct EthEventPublicInputs {
    pub nullifier:       [u8; 32],
    pub dest_chain_id:   [u8; 32],
    pub amount_lo:       [u8; 32],
    pub amount_hi:       [u8; 32],
    pub recipient:       [u8; 32],
    pub token:           [u8; 32],
    pub block_number:    [u8; 32],
    pub chain_root:      [u8; 32],
}

/// Number of 32-byte field elements emitted by [`EthEventCircuit::serialize_public_inputs`].
/// Kept in lockstep with the field count on [`EthEventPublicInputs`].
pub const ETH_EVENT_PUBLIC_INPUTS_LEN: usize = 8;

// ── WitnessVar ──────────────────────────────────────────────────────────────

/// In-circuit (allocated) view of [`framework::Witness`].
///
/// Each named [`Witness`] field becomes an `FpVar<Fr>` (read from its 32-byte
/// little-endian encoding via `Fr::from_le_bytes_mod_order`). `tx_hash` is
/// split into two 16-byte halves (`tx_hash_lo`/`tx_hash_hi`) so each fits in
/// BN254 `Fr` — matching `EthereumEventDecoder::split_tx_hash` and the
/// off-circuit nullifier preimage exactly.
#[derive(Clone, Debug)]
pub struct WitnessVar {
    pub source_chain_id: FpVar<Fr>,
    pub dest_chain_id:   FpVar<Fr>,
    pub block_number:    FpVar<Fr>,
    pub tx_hash_lo:      FpVar<Fr>,
    pub tx_hash_hi:      FpVar<Fr>,
    pub log_index:       FpVar<Fr>,
    pub nonce:           FpVar<Fr>,
    pub amount_lo:       FpVar<Fr>,
    pub amount_hi:       FpVar<Fr>,
    pub recipient:       FpVar<Fr>,
    pub token:           FpVar<Fr>,
    pub nullifier:       FpVar<Fr>,
    pub chain_root:      FpVar<Fr>,
}

/// Read a 32-byte little-endian slot as a BN254 field element.
fn read_fe(bytes: &[u8; 32]) -> Fr {
    Fr::from_le_bytes_mod_order(bytes)
}

/// Split the 32-byte tx_hash into two 16-byte halves, each padded to a full
/// 32-byte slot. Mirrors `EthereumEventDecoder::split_tx_hash`.
fn split_tx_hash(tx_hash: &[u8; 32]) -> (Fr, Fr) {
    let mut lo = [0u8; 32];
    let mut hi = [0u8; 32];
    lo[..16].copy_from_slice(&tx_hash[..16]);
    hi[..16].copy_from_slice(&tx_hash[16..]);
    (read_fe(&lo), read_fe(&hi))
}

impl AllocVar<Witness, Fr> for WitnessVar {
    fn new_variable<T: Borrow<Witness>>(
        cs: impl Into<Namespace<Fr>>,
        f: impl FnOnce() -> Result<T, SynthesisError>,
        mode: AllocationMode,
    ) -> Result<Self, SynthesisError> {
        let ns = cs.into();
        let cs = ns.cs();
        let binding = f();
        // For setup (shape-only) the witness may be unavailable; default to
        // all-zero field elements so the constraint structure is recorded.
        let w = binding
            .as_ref()
            .map(|w| w.borrow().clone())
            .unwrap_or_default();

        let (tx_lo, tx_hi) = split_tx_hash(&w.tx_hash);
        let alloc = |v: Fr| FpVar::new_variable(cs.clone(), || Ok(v), mode);

        Ok(Self {
            source_chain_id: alloc(read_fe(&w.source_chain_id))?,
            dest_chain_id:   alloc(read_fe(&w.dest_chain_id))?,
            block_number:    alloc(read_fe(&w.block_number))?,
            tx_hash_lo:      alloc(tx_lo)?,
            tx_hash_hi:      alloc(tx_hi)?,
            log_index:       alloc(read_fe(&w.log_index))?,
            nonce:           alloc(read_fe(&w.nonce))?,
            amount_lo:       alloc(read_fe(&w.amount_lo))?,
            amount_hi:       alloc(read_fe(&w.amount_hi))?,
            recipient:       alloc(read_fe(&w.recipient))?,
            token:           alloc(read_fe(&w.token))?,
            nullifier:       alloc(read_fe(&w.nullifier))?,
            chain_root:      alloc(read_fe(&w.chain_root))?,
        })
    }
}

// ── EthEventCircuit ───────────────────────────────────────────────────────────

/// Event relation (π_event) for Ethereum bridge transfers, co-folded as the
/// final step of the unified accumulator step circuit.
///
/// Implements [`EventCircuit`] using [`framework::Witness`] as the witness
/// type. The relation runs natively over the BN254 scalar field — the same
/// field as the chain step circuit — so it is fused into the single CCS
/// Sonobe folds and applied as the final fold step, with no separate event
/// proof or prover.
///
/// # What the circuit proves
///
/// Given a [`Witness`] w, the relation constrains:
///   1. nullifier = Poseidon(source_chain_id, dest_chain_id,
///                           tx_hash_lo, tx_hash_hi, log_index, nonce)
///   2. amount_lo, amount_hi ∈ [0, 2^64)  (bit-decomposition range checks)
///   3. w.chain_root == z_i[2]  (binds the event to the accumulator's root)
///
/// and projects the eight `EthEventPublicInputs` fields into the output state
/// vector for the decider to surface.
#[derive(Clone, Debug)]
pub struct EthEventCircuit {
    pub poseidon_config: PoseidonConfig<Fr>,
}

impl EthEventCircuit {
    pub fn new(poseidon_config: PoseidonConfig<Fr>) -> Self {
        Self { poseidon_config }
    }

    /// Compute the Poseidon nullifier natively (off-circuit).
    ///
    /// Inputs absorbed in order:
    ///   source_chain_id, dest_chain_id, tx_hash_lo, tx_hash_hi, log_index, nonce
    ///
    /// This must match the in-circuit nullifier constraint exactly.
    /// [`EthereumEventDecoder::to_witness`] calls this to populate
    /// `Witness::nullifier` before proof generation.
    pub fn compute_nullifier(
        &self,
        source_chain_id: Fr,
        dest_chain_id:   Fr,
        tx_hash_lo:      Fr,
        tx_hash_hi:      Fr,
        log_index:       Fr,
        nonce:           Fr,
    ) -> Fr
    where
        Fr: Absorb,
    {
        let mut sponge = PoseidonSponge::new(&self.poseidon_config);
        sponge.absorb(&source_chain_id);
        sponge.absorb(&dest_chain_id);
        sponge.absorb(&tx_hash_lo);
        sponge.absorb(&tx_hash_hi);
        sponge.absorb(&log_index);
        sponge.absorb(&nonce);
        sponge.squeeze_field_elements(1)[0]
    }
}

// ── EventCircuit impl ─────────────────────────────────────────────────────────

impl EventCircuit for EthEventCircuit {
    type Field = Fr;
    /// The canonical witness type from `framework` — shared with
    /// [`EthereumEventDecoder`]. Using the framework type directly
    /// means a field-order mismatch between decoder and circuit is
    /// a compile error, not a silent wrong-statement proof.
    type EventWitness = Witness;
    type EventWitnessVar = WitnessVar;
    type PublicInputs = EthEventPublicInputs;

    /// Seven event public fields occupy fresh state slots (nullifier,
    /// dest_chain_id, amount_lo, amount_hi, recipient, token, block_number);
    /// `chain_root` reuses the chain's `z_i[2]`, so it is not counted.
    fn extra_state_len(&self) -> usize {
        ETH_EVENT_PUBLIC_INPUTS_LEN - 1
    }

    /// In-circuit event relation + state projection (co-fold final step).
    ///
    /// `z_i` is the unified accumulator state at the event step; only its
    /// chain portion (`z_i[0..3] = [block_number, header_hash, chain_root]`)
    /// is meaningful here — the event slots `z_i[3..]` are still zero. The
    /// relation:
    ///
    ///   1. constrains the Poseidon nullifier preimage (same order as
    ///      [`EthEventCircuit::compute_nullifier`]);
    ///   2. range-checks the two `u64` amount limbs;
    ///   3. binds `witness.chain_root` to the accumulator's `chain_root`
    ///      (`z_i[2]`).
    ///
    /// and returns the event-step output state `z_{i+1}` (len 10): the chain
    /// portion of `z_i` unchanged, followed by the seven event public fields
    /// (`chain_root` is already `z_i[2]`).
    fn event_constraints(
        &self,
        cs: ConstraintSystemRef<Fr>,
        z_i: &[FpVar<Fr>],
        witness: &WitnessVar,
    ) -> Result<Vec<FpVar<Fr>>, SynthesisError> {
        // ── Constraint 1: Poseidon nullifier ──────────────────────────────────
        // Preimage order MUST match `EthEventCircuit::compute_nullifier`.
        let mut sponge = PoseidonSpongeVar::new(cs.clone(), &self.poseidon_config);
        sponge.absorb(&witness.source_chain_id)?;
        sponge.absorb(&witness.dest_chain_id)?;
        sponge.absorb(&witness.tx_hash_lo)?;
        sponge.absorb(&witness.tx_hash_hi)?;
        sponge.absorb(&witness.log_index)?;
        sponge.absorb(&witness.nonce)?;
        let computed = sponge.squeeze_field_elements(1)?;
        computed[0].enforce_equal(&witness.nullifier)?;

        // ── Constraint 2: u64 range checks on amount limbs ────────────────────
        range_check_u64(&witness.amount_lo)?;
        range_check_u64(&witness.amount_hi)?;

        // ── Constraint 3: chain_root binding ──────────────────────────────────
        // The event's `chain_root` must equal the accumulator's folded
        // `chain_root` (the last element of the chain portion of z_i). This is
        // what makes the event↔chain link cryptographic rather than a
        // destination-side cross-check.
        witness.chain_root.enforce_equal(&z_i[2])?;

        // ── Output state projection ───────────────────────────────────────────
        // Chain portion unchanged (the event step does not advance the chain),
        // then the seven event public fields. Order matches the
        // `EthEventPublicInputs` index table (minus `chain_root`, which is
        // z_i[2]).
        Ok(vec![
            z_i[0].clone(),
            z_i[1].clone(),
            z_i[2].clone(),
            witness.nullifier.clone(),
            witness.dest_chain_id.clone(),
            witness.amount_lo.clone(),
            witness.amount_hi.clone(),
            witness.recipient.clone(),
            witness.token.clone(),
            witness.block_number.clone(),
        ])
    }

    fn public_inputs(
        &self,
        witness: &Self::EventWitness,
    ) -> Result<Self::PublicInputs, BridgeError> {
        Ok(EthEventPublicInputs {
            nullifier:     witness.nullifier,
            dest_chain_id: witness.dest_chain_id,
            amount_lo:     witness.amount_lo,
            amount_hi:     witness.amount_hi,
            recipient:     witness.recipient,
            token:         witness.token,
            block_number:  witness.block_number,
            chain_root:    witness.chain_root,
        })
    }

    /// Serialise public inputs in the order the on-chain verifier and
    /// [`EVMProofEncoder`] expect them — see the doc comment on
    /// [`EthEventPublicInputs`] for the index table. 8 × 32 = 256 bytes.
    fn serialize_public_inputs(inputs: &Self::PublicInputs) -> Vec<u8> {
        let mut out = Vec::with_capacity(ETH_EVENT_PUBLIC_INPUTS_LEN * 32);
        out.extend_from_slice(&inputs.nullifier);
        out.extend_from_slice(&inputs.dest_chain_id);
        out.extend_from_slice(&inputs.amount_lo);
        out.extend_from_slice(&inputs.amount_hi);
        out.extend_from_slice(&inputs.recipient);
        out.extend_from_slice(&inputs.token);
        out.extend_from_slice(&inputs.block_number);
        out.extend_from_slice(&inputs.chain_root);
        out
    }
}

/// Enforce `0 <= x < 2^64` by bit-decomposing and constraining the high bits
/// to zero. BN254 Fr is ~254 bits, so `to_bits_le` returns ~254 booleans;
/// bits at indices ≥ 64 must all be `false`.
fn range_check_u64(x: &FpVar<Fr>) -> Result<(), SynthesisError> {
    let bits = x.to_bits_le()?;
    let zero = Boolean::constant(false);
    for bit in bits.iter().skip(64) {
        bit.enforce_equal(&zero)?;
    }
    Ok(())
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ethereum::decoder::EthereumEventDecoder;
    use crate::ethereum::poseidon_config;
    use ark_relations::gr1cs::ConstraintSystem;
    use framework::codec::EventDecoder;
    use framework::types::BridgeEvent;

    fn sample_witness(chain_root: [u8; 32]) -> Witness {
        let circuit = EthEventCircuit::new(poseidon_config());
        let decoder = EthereumEventDecoder::new(11155111, circuit);
        let event = BridgeEvent {
            source_chain_id: 11155111,
            dest_chain_id:   560048,
            block_number:    6_000_010,
            tx_hash:         [0x42; 32],
            log_index:       3,
            sender:          [0xAA; 32],
            recipient:       [0xBB; 32],
            token:           [0; 32],
            amount:          (3u128 << 64) | 7u128, // amount_hi = 3, amount_lo = 7
            nonce:           1,
        };
        decoder.to_witness(&event, chain_root).unwrap()
    }

    /// Allocate `z_i` and a `WitnessVar`, run `event_constraints`, and report
    /// whether the resulting R1CS is satisfied. `z_i[2]` is set to the
    /// witness's `chain_root` so the binding holds in the positive case.
    fn run_event_constraints(witness: &Witness) -> bool {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let circuit = EthEventCircuit::new(poseidon_config());

        // z_i: chain portion [bn, hh, cr] then 7 zero event slots.
        let chain_root_fe = read_fe(&witness.chain_root);
        let mut z_i = vec![
            FpVar::new_witness(cs.clone(), || Ok(Fr::from(101u64))).unwrap(),
            FpVar::new_witness(cs.clone(), || Ok(Fr::from(0xABCDu64))).unwrap(),
            FpVar::new_witness(cs.clone(), || Ok(chain_root_fe)).unwrap(),
        ];
        for _ in 0..7 {
            z_i.push(FpVar::new_witness(cs.clone(), || Ok(Fr::from(0u64))).unwrap());
        }

        let wvar = WitnessVar::new_witness(cs.clone(), || Ok(witness.clone())).unwrap();
        circuit
            .event_constraints(cs.clone(), &z_i, &wvar)
            .expect("event_constraints");
        cs.is_satisfied().unwrap()
    }

    #[test]
    fn event_constraints_satisfied_for_real_witness() {
        let w = sample_witness([0xCD; 32]);
        assert!(run_event_constraints(&w), "real witness should satisfy relation");
    }

    #[test]
    fn event_constraints_reject_tampered_nullifier() {
        let mut w = sample_witness([0xCD; 32]);
        w.nullifier[0] ^= 0x01;
        assert!(!run_event_constraints(&w), "tampered nullifier must not satisfy");
    }

    #[test]
    fn event_constraints_reject_amount_lo_above_u64() {
        let mut w = sample_witness([0xCD; 32]);
        w.amount_lo = [0u8; 32];
        w.amount_lo[8] = 1; // 2^64, one above the allowed range
        assert!(!run_event_constraints(&w), "out-of-range amount_lo must not satisfy");
    }

    #[test]
    fn event_constraints_reject_chain_root_mismatch() {
        // Witness anchored at one chain_root, but the accumulator z_i[2] is
        // a different value (run_event_constraints sets z_i[2] from the
        // witness, so tamper the witness's chain_root *after* — here we flip
        // it and rebuild z_i to a different root by using a fresh witness).
        let w_good = sample_witness([0xCD; 32]);
        let cs = ConstraintSystem::<Fr>::new_ref();
        let circuit = EthEventCircuit::new(poseidon_config());
        // z_i[2] = some root that differs from the witness chain_root.
        let mut z_i = vec![
            FpVar::new_witness(cs.clone(), || Ok(Fr::from(101u64))).unwrap(),
            FpVar::new_witness(cs.clone(), || Ok(Fr::from(0xABCDu64))).unwrap(),
            FpVar::new_witness(cs.clone(), || Ok(Fr::from(0x9999u64))).unwrap(),
        ];
        for _ in 0..7 {
            z_i.push(FpVar::new_witness(cs.clone(), || Ok(Fr::from(0u64))).unwrap());
        }
        let wvar = WitnessVar::new_witness(cs.clone(), || Ok(w_good)).unwrap();
        circuit.event_constraints(cs.clone(), &z_i, &wvar).expect("event_constraints");
        assert!(!cs.is_satisfied().unwrap(), "chain_root mismatch must not satisfy");
    }
}
