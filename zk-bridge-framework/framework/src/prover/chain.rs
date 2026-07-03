use crate::circuit::ChainCircuit;
use crate::types::{RawProof, Witness};
use crate::BridgeError;

/// Folds a sequence of block headers — and a final event step — into a
/// single accumulator, then wraps the whole accumulator in one decider.
///
/// The framework treats proof bytes as opaque: the underlying folding
/// system (HyperNova, Nova, …) is the implementor's choice. Public inputs
/// travel alongside the bytes in [`RawProof`] so the encoder can ABI-encode
/// them for the destination chain without re-deriving them.
///
/// A single prover folds **both** relations into one accumulator: the chain
/// step circuit handles block-header transitions; the same unified circuit
/// applies the event-inclusion constraints at its final step. There is no
/// separate event prover and no separate event proof.
pub trait ChainProver<C: ChainCircuit>: Send + Sync {
    /// Fold one additional block header step into the accumulator.
    fn prover_step(&mut self, input: C::StepInput) -> Result<(), BridgeError>;

    /// Fold the event-inclusion relation into the same accumulator as the
    /// final step, binding it to the accumulator's current `chain_root`.
    ///
    /// Call this once, after all block headers have been folded via
    /// [`Self::prover_step`] up to the event's block. The unified step
    /// circuit applies the event constraints (Poseidon nullifier, amount-limb
    /// range checks, `chain_root` binding) at this final step;
    /// [`Self::finalize`] then produces one proof attesting to both the chain
    /// and the event.
    ///
    /// `witness` carries the `chain_root` the relayer read from
    /// [`Self::state`] after the last header fold; the in-circuit constraint
    /// rejects any witness whose `chain_root` does not match the accumulated
    /// value, so the event↔chain binding is cryptographic, not a contract-side
    /// cross-check.
    fn fold_event(&mut self, witness: Witness) -> Result<(), BridgeError>;

    /// Finalize the accumulator into a single verifiable proof.
    ///
    /// Takes `&mut self` because the decider typically consumes or mutates
    /// the folding-scheme instance. Returns a [`RawProof`] whose
    /// `public_inputs` follow the implementation's canonical layout: the
    /// fold-step count, the initial state `z_0`, the final state `z_N`, and
    /// the event public inputs the decider surfaces — in that order. The
    /// encoder splits them into the destination's calldata fields.
    fn finalize(&mut self) -> Result<RawProof, BridgeError>;

    /// The current folding step index.
    fn current_step(&self) -> usize;

    /// Current accumulator state `z_i`.
    ///
    /// The pipeline reads `chain_root` from the **last** element of this
    /// vector after folding headers, then hands it to
    /// [`crate::codec::EventDecoder::to_witness`] so the event step can bind
    /// itself to the accumulated chain state. Implementations must place
    /// `chain_root` last in their state layout.
    fn state(&self) -> Vec<C::Field>;
}
