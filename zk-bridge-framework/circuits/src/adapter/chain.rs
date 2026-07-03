use std::borrow::Borrow;

use ark_r1cs_std::{
    alloc::{AllocVar, AllocationMode},
    boolean::Boolean,
    fields::fp::FpVar,
};
use ark_relations::gr1cs::{ConstraintSystemRef, Namespace, SynthesisError};
use folding_schemes::{frontend::FCircuit, Error};

use framework::circuit::{ChainCircuit, EventCircuit};

/// Unified step circuit: fuses the chain step relation and the event-inclusion
/// relation into the **single** CCS Sonobe's HyperNova folds.
///
/// This is the seam between the framework's `ChainCircuit` / `EventCircuit`
/// traits and the folding-scheme backend's `FCircuit`. Developers implement
/// the two framework traits separately for ergonomics; the adapter is what
/// unifies them into one step circuit so the whole accumulator (block-header
/// steps **and** the final event step) is one CCS with one decider.
///
/// ## State layout
///
/// `z = [ chain state … , event fields … ]`, length
/// `chain.state_len() + event.extra_state_len()`. For the Ethereum bridge:
/// `[block_number, header_hash, chain_root, nullifier, dest_chain_id,
/// amount_lo, amount_hi, recipient, token, block_number_evt]` (len 10).
/// `chain_root` is `z[2]` and doubles as the event's `chain_root` public
/// input.
///
/// ## Per-step dispatch
///
/// Every step synthesises **both** relations (the CCS is uniform across
/// steps) and *selects* the output by the `is_event` flag carried in the
/// external inputs:
///
/// * **header step** (`is_event = false`): the chain relation advances
///   `z[0..3]`; the event slots `z[3..]` pass through unchanged.
/// * **event step** (`is_event = true`): the chain portion is held fixed and
///   the event relation fills `z[3..]` with the event public fields, binding
///   `chain_root` to the accumulator's `z[2]`.
///
/// Because both branches are always enforced, the concrete prover feeds a
/// self-consistent *dummy* input to the inactive branch each step (a valid
/// header transition on the event step; a valid dummy event witness on header
/// steps). The dummy's output is discarded by the select, but its constraints
/// must hold — there is no conditional enforcement.
#[derive(Clone, Debug)]
pub struct ChainFCircuit<C: ChainCircuit, E: EventCircuit<Field = C::Field>> {
    chain: C,
    event: E,
    /// Cached unified state length: `chain.state_len() + event.extra_state_len()`.
    state_len: usize,
}

impl<C, E> ChainFCircuit<C, E>
where
    C: ChainCircuit,
    E: EventCircuit<Field = C::Field>,
{
    pub fn new(chain: C, event: E) -> Self {
        let state_len = chain.state_len() + event.extra_state_len();
        Self { chain, event, state_len }
    }

    pub fn chain(&self) -> &C {
        &self.chain
    }

    pub fn event(&self) -> &E {
        &self.event
    }
}

// ── Unified external inputs ───────────────────────────────────────────────────

/// External inputs for one unified step: a chain-header input, an event
/// witness, and the `is_event` selector. Exactly one of the two payloads is
/// "real" per step; the other is a self-consistent dummy (see
/// [`ChainFCircuit`]).
#[derive(Clone, Debug)]
pub struct UnifiedExternalInputs<C: ChainCircuit, E: EventCircuit> {
    pub header: C::StepInput,
    pub event: E::EventWitness,
    pub is_event: bool,
}

impl<C: ChainCircuit, E: EventCircuit> Default for UnifiedExternalInputs<C, E> {
    fn default() -> Self {
        Self {
            header: C::StepInput::default(),
            event: E::EventWitness::default(),
            is_event: false,
        }
    }
}

/// In-circuit form of [`UnifiedExternalInputs`].
#[derive(Clone, Debug)]
pub struct UnifiedExternalInputsVar<C: ChainCircuit, E: EventCircuit<Field = C::Field>> {
    pub header: C::StepInputVar,
    pub event: E::EventWitnessVar,
    pub is_event: Boolean<C::Field>,
}

impl<C, E> AllocVar<UnifiedExternalInputs<C, E>, C::Field> for UnifiedExternalInputsVar<C, E>
where
    C: ChainCircuit,
    E: EventCircuit<Field = C::Field>,
{
    fn new_variable<T: Borrow<UnifiedExternalInputs<C, E>>>(
        cs: impl Into<Namespace<C::Field>>,
        f: impl FnOnce() -> Result<T, SynthesisError>,
        mode: AllocationMode,
    ) -> Result<Self, SynthesisError> {
        let ns = cs.into();
        let cs = ns.cs();
        let owned = f();
        let value = owned
            .as_ref()
            .map(|v| v.borrow().clone())
            .unwrap_or_default();

        let header = C::StepInputVar::new_variable(cs.clone(), || Ok(value.header.clone()), mode)?;
        let event = E::EventWitnessVar::new_variable(cs.clone(), || Ok(value.event.clone()), mode)?;
        let is_event = Boolean::new_variable(cs.clone(), || Ok(value.is_event), mode)?;
        Ok(Self { header, event, is_event })
    }
}

// ── FCircuit impl ─────────────────────────────────────────────────────────────

impl<C, E> FCircuit<C::Field> for ChainFCircuit<C, E>
where
    C: ChainCircuit,
    E: EventCircuit<Field = C::Field>,
{
    type Params = (C, E);
    type ExternalInputs = UnifiedExternalInputs<C, E>;
    type ExternalInputsVar = UnifiedExternalInputsVar<C, E>;

    fn new((chain, event): Self::Params) -> Result<Self, Error> {
        Ok(Self::new(chain, event))
    }

    fn state_len(&self) -> usize {
        self.state_len
    }

    fn generate_step_constraints(
        &self,
        cs: ConstraintSystemRef<C::Field>,
        _i: usize,
        z_i: Vec<FpVar<C::Field>>,
        ext: Self::ExternalInputsVar,
    ) -> Result<Vec<FpVar<C::Field>>, SynthesisError> {
        let chain_len = self.chain.state_len();

        // ── Chain branch ──────────────────────────────────────────────────────
        // Advances the chain portion z_i[0..chain_len]. Always fed a valid
        // header input (real on header steps, a dummy valid transition on the
        // event step), so its constraints always hold.
        let chain_out = self
            .chain
            .step_constraints(cs.clone(), &z_i[..chain_len], &ext.header)?;

        // ── Event branch ──────────────────────────────────────────────────────
        // Produces the full unified output state (chain portion unchanged +
        // event fields) and binds chain_root to z_i. Always fed a valid event
        // witness (real on the event step, a self-consistent dummy on header
        // steps), so its constraints always hold.
        let event_out = self.event.event_constraints(cs.clone(), &z_i, &ext.event)?;

        // ── Header path ───────────────────────────────────────────────────────
        // Advanced chain portion followed by the unchanged event slots.
        let mut header_path = chain_out;
        header_path.extend_from_slice(&z_i[chain_len..]);

        debug_assert_eq!(event_out.len(), self.state_len);
        debug_assert_eq!(header_path.len(), self.state_len);

        // ── Select the output by the step type ────────────────────────────────
        let mut z_out = Vec::with_capacity(self.state_len);
        for k in 0..self.state_len {
            z_out.push(ext.is_event.select(&event_out[k], &header_path[k])?);
        }
        Ok(z_out)
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────
//
// Fast (no proving) R1CS-level tests of the unified step circuit: they exercise
// the per-step branch dispatch and the in-circuit `chain_root` binding directly
// via `generate_step_constraints` + `cs.is_satisfied()`. The heavy end-to-end
// folding/decider tests live in `crate::ethereum::prover`.

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::Fr;
    use ark_ff::{BigInteger, PrimeField};
    use ark_r1cs_std::prelude::GR1CSVar;
    use ark_relations::gr1cs::ConstraintSystem;
    use framework::codec::EventDecoder;
    use framework::types::{BridgeEvent, Witness};

    use crate::ethereum::chain::{BlockHeaderCircuit, GenesisHeader};
    use crate::ethereum::decoder::EthereumEventDecoder;
    use crate::ethereum::event::EthEventCircuit;
    use crate::ethereum::poseidon_config;

    type UFC = ChainFCircuit<BlockHeaderCircuit<Fr>, EthEventCircuit>;

    fn fr_le(f: Fr) -> [u8; 32] {
        let b = f.into_bigint().to_bytes_le();
        let mut out = [0u8; 32];
        let n = b.len().min(32);
        out[..n].copy_from_slice(&b[..n]);
        out
    }

    /// A unified circuit anchored at a fixed genesis, plus its initial unified
    /// state `z_0` (chain genesis + 7 zeroed event slots), and the inner
    /// circuits for building step inputs.
    fn fixture() -> (UFC, Vec<Fr>, BlockHeaderCircuit<Fr>, EthEventCircuit) {
        let config = poseidon_config();
        let genesis = GenesisHeader {
            block_number: Fr::from(99u64),
            header_hash:  Fr::from(0xABCDu64),
            chain_root:   Fr::from(0u64),
        };
        let chain = BlockHeaderCircuit::new(config.clone(), genesis.clone());
        let event = EthEventCircuit::new(config);
        let fc = ChainFCircuit::new(chain.clone(), event.clone());

        let mut z = vec![genesis.block_number, genesis.header_hash, genesis.chain_root];
        z.resize(fc.state_len(), Fr::from(0u64));
        (fc, z, chain, event)
    }

    /// Self-consistent dummy event witness anchored at `chain_root` — the
    /// inactive branch on a header step (its output is discarded by the select,
    /// but its constraints must still hold).
    fn dummy_event(event: &EthEventCircuit, chain_root: [u8; 32]) -> Witness {
        let z = Fr::from(0u64);
        Witness {
            nullifier: fr_le(event.compute_nullifier(z, z, z, z, z, z)),
            chain_root,
            ..Default::default()
        }
    }

    fn sample_event(block_number: u64) -> BridgeEvent {
        BridgeEvent {
            source_chain_id: 11_155_111,
            dest_chain_id:   560_048,
            block_number,
            tx_hash:         [0x7E; 32],
            log_index:       3,
            sender:          [0xAA; 32],
            recipient:       [0xBB; 32],
            token:           [0u8; 32],
            amount:          (3u128 << 64) | 7u128,
            nonce:           1,
        }
    }

    fn run(fc: &UFC, z: &[Fr], ext: UnifiedExternalInputs<BlockHeaderCircuit<Fr>, EthEventCircuit>)
        -> (bool, Vec<Fr>)
    {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let z_vars: Vec<FpVar<Fr>> = z
            .iter()
            .map(|v| FpVar::new_witness(cs.clone(), || Ok(*v)).unwrap())
            .collect();
        let ext_var =
            UnifiedExternalInputsVar::new_witness(cs.clone(), || Ok(ext)).unwrap();
        let z_out = fc
            .generate_step_constraints(cs.clone(), 0, z_vars, ext_var)
            .expect("generate_step_constraints");
        let satisfied = cs.is_satisfied().unwrap();
        let out: Vec<Fr> = z_out.iter().map(|v| v.value().unwrap()).collect();
        (satisfied, out)
    }

    /// **Header step** (`is_event = false`): advances the chain portion and
    /// passes the event slots through unchanged.
    #[test]
    fn header_step_advances_chain_and_passes_through_event_slots() {
        let (fc, z, chain, event) = fixture();
        let header = chain.build_step_input(&z[..3], &[0x11u8; 32]);
        let ext = UnifiedExternalInputs {
            header: header.clone(),
            event: dummy_event(&event, fr_le(z[2])),
            is_event: false,
        };
        let (ok, out) = run(&fc, &z, ext);
        assert!(ok, "valid header step must satisfy");
        assert_eq!(out[0], header.new_block_number);
        assert_eq!(out[1], header.new_header_hash);
        assert_eq!(out[2], header.new_chain_root);
        for slot in out.iter().take(fc.state_len()).skip(3) {
            assert_eq!(*slot, Fr::from(0u64), "event slots must pass through as zero");
        }
    }

    /// **Event step** (`is_event = true`): holds the chain portion fixed, fills
    /// the event slots, and the `chain_root` binding holds when the witness is
    /// anchored at `z_i[2]`.
    #[test]
    fn event_step_fills_slots_and_binds_chain_root() {
        let (fc, z, chain, event) = fixture();
        let decoder = EthereumEventDecoder::new(11_155_111, event.clone());
        let witness = decoder.to_witness(&sample_event(99), fr_le(z[2])).unwrap();
        let ext = UnifiedExternalInputs {
            header: chain.build_step_input(&z[..3], &[0u8; 32]),
            event: witness.clone(),
            is_event: true,
        };
        let (ok, out) = run(&fc, &z, ext);
        assert!(ok, "valid event step must satisfy");
        // Chain portion unchanged.
        assert_eq!(out[0], z[0]);
        assert_eq!(out[2], z[2]);
        // Event fields projected into z[3..].
        assert_eq!(fr_le(out[3]), witness.nullifier);
        assert_eq!(fr_le(out[4]), witness.dest_chain_id);
        assert_eq!(fr_le(out[9]), witness.block_number);
    }

    /// **Soundness:** an event witness anchored at the wrong `chain_root` must
    /// violate the in-circuit binding against `z_i[2]`.
    #[test]
    fn event_step_rejects_wrong_chain_root() {
        let (fc, z, chain, event) = fixture();
        let decoder = EthereumEventDecoder::new(11_155_111, event.clone());
        // z[2] is the genesis chain_root (0); anchor the witness elsewhere.
        let wrong_root = fr_le(Fr::from(0x9999u64));
        let witness = decoder.to_witness(&sample_event(99), wrong_root).unwrap();
        let ext = UnifiedExternalInputs {
            header: chain.build_step_input(&z[..3], &[0u8; 32]),
            event: witness,
            is_event: true,
        };
        let (ok, _) = run(&fc, &z, ext);
        assert!(!ok, "wrong chain_root must violate the binding");
    }
}
