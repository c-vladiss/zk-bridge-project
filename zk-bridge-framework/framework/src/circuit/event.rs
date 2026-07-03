use crate::BridgeError;
use ark_r1cs_std::{alloc::AllocVar, fields::fp::FpVar};
use ark_relations::gr1cs::{ConstraintSystemRef, SynthesisError};
use std::fmt::Debug;

/// Defines the event-inclusion relation that is folded — as the final step
/// of the unified step circuit — into the chain accumulator.
///
/// Implementors define what constitutes a valid bridge transfer event for a
/// specific source chain. The relation binds the event to the accumulator's
/// `chain_root` in-circuit and exposes the public inputs the destination
/// verifier checks (at minimum nullifier, dest_chain_id, amount), so the
/// event↔chain binding needs no separate contract-side cross-check.
pub trait EventCircuit: Clone + Send + Sync + Debug {
    /// The field this relation operates over.
    ///
    /// Must equal the chain step circuit's `Field`: HyperNova folds instances
    /// of a single CCS, so the adapter fuses the chain step and the event step
    /// into one circuit over one field.
    type Field: ark_ff::PrimeField;

    /// The private witness for this event — the full event data.
    ///
    /// `Default` is the all-zero / empty witness the co-fold adapter folds on
    /// the inactive branch (and for shape-only setup); `Debug` is required by
    /// the folding-scheme `FCircuit` external-inputs surface.
    type EventWitness: Clone + Send + Sync + Debug + Default;

    /// In-circuit (allocated) form of [`Self::EventWitness`].
    ///
    /// The co-fold adapter receives only allocated variables inside the
    /// folding-scheme step circuit, so the witness reaches
    /// [`Self::event_constraints`] as this `AllocVar` form (not the native
    /// witness). Sonobe allocates it from [`Self::EventWitness`] before the
    /// step is synthesised.
    type EventWitnessVar: Clone + Debug + AllocVar<Self::EventWitness, Self::Field>;

    /// The public inputs exposed to the on-chain verifier.
    /// Must include at minimum nullifier, dest_chain_id, amount.
    type PublicInputs: Clone + Send + Sync;

    /// Constraints for the event step, applied as the final fold step of the
    /// unified step circuit.
    ///
    /// Encodes the Poseidon nullifier, the amount-limb range checks, and the
    /// `chain_root` binding against the accumulator's folded state, and
    /// produces the **event-step output state vector** `z_{i+1}` the adapter
    /// folds. The binding is in-circuit: the relation constrains the witness's
    /// `chain_root` to equal the accumulator's `chain_root` (the last element
    /// of the chain portion of `z_i`), so the event↔chain link is
    /// cryptographic rather than a destination-side cross-check.
    ///
    /// The returned vector carries the chain portion of `z_i` unchanged
    /// (the event step does not advance the chain) followed by the event
    /// public fields, in the canonical order the decider surfaces to
    /// `BridgeDest.sol`. Mirrors the off-circuit derivations in
    /// [`EventDecoder`](crate::codec::EventDecoder) so the two cannot drift.
    fn event_constraints(
        &self,
        cs: ConstraintSystemRef<Self::Field>,
        z_i: &[FpVar<Self::Field>],
        witness: &Self::EventWitnessVar,
    ) -> Result<Vec<FpVar<Self::Field>>, SynthesisError>;

    /// Number of additional state-vector slots the event step contributes
    /// beyond the chain portion.
    ///
    /// The unified accumulator state is `[chain state … , event fields …]`.
    /// `chain_root` (the last chain-state element, per the
    /// [`ChainProver`](crate::prover::ChainProver) convention) doubles as one
    /// of the event public inputs, so it is *not* counted here — this is the
    /// count of event public fields that occupy fresh slots. The unified step
    /// circuit's `state_len` is `chain.state_len() + extra_state_len()`, and
    /// [`Self::event_constraints`] must return a vector of exactly that length.
    fn extra_state_len(&self) -> usize;

    /// Extract the public inputs from a witness.
    fn public_inputs(
        &self,
        witness: &Self::EventWitness,
    ) -> Result<Self::PublicInputs, BridgeError>;

    /// Serialize public inputs to bytes for on-chain submission.
    fn serialize_public_inputs(inputs: &Self::PublicInputs) -> Vec<u8>;
}
