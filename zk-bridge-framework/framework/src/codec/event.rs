use crate::relayer::source::RawEvent;
use crate::types::{BridgeEvent, Witness};
use crate::BridgeError;

/// Converts a raw source-chain event into the canonical types the
/// proving pipeline operates on.
///
/// # Two responsibilities
///
/// 1. **`decode`** — parse the chain's wire format (`RawEvent`) into a
///    [`BridgeEvent`]. This step is pure data normalisation: no field
///    arithmetic, no ZK-specific types.
///
/// 2. **`to_witness`** — convert a [`BridgeEvent`] into the named
///    field-element [`Witness`] the [`EventCircuit`] constrains.
///    This step couples the decoder to the circuit's public-input
///    layout — which is why both live in the `circuits/` crate, not
///    in `relayer/`.
///
/// # Implementing for a new source chain
///
/// A Tier 1 developer adds a new source chain by implementing this
/// trait alongside the corresponding [`ChainCircuit`]. The relayer
/// pipeline calls both through the trait interface and never needs
/// to know which chain it is talking to.
///
pub trait EventDecoder: Send + Sync {
    /// Parse a raw source-chain event into a chain-agnostic [`BridgeEvent`].
    ///
    /// Implementations should validate that the event was emitted by
    /// the expected bridge contract address and that all required fields
    /// are present before returning `Ok`.
    fn decode(&self, raw: RawEvent) -> Result<BridgeEvent, BridgeError>;

    /// Compute the Poseidon nullifier for an event without needing
    /// any chain-accumulator state.
    ///
    /// Derived from
    /// `(source_chain_id, dest_chain_id, tx_hash, log_index, nonce)`
    /// using the same parameters as the in-circuit nullifier constraint.
    ///
    /// The relayer calls this *before* running the chain prover so it
    /// can short-circuit on already-relayed events via
    /// [`crate::verifier::DestinationChainSubmitter::is_nullifier_used`].
    fn compute_nullifier(&self, event: &BridgeEvent) -> Result<[u8; 32], BridgeError>;

    /// Convert a [`BridgeEvent`] into the [`Witness`] the event circuit
    /// expects as public inputs.
    ///
    /// The field order of the returned [`Witness`] must match the
    /// public-input declaration in the corresponding [`EventCircuit`]
    /// exactly. This is enforced structurally by the named fields on
    /// [`Witness`] rather than by a positional `Vec`.
    ///
    /// `chain_root` is the final accumulator state from
    /// [`crate::prover::ChainProver::finalize`] — it binds π_event to
    /// π_chain and must be present before the event proof can be built.
    /// The implementation is also responsible for computing the Poseidon
    /// nullifier (see [`Self::compute_nullifier`]) and placing it in
    /// `Witness::nullifier`.
    fn to_witness(
        &self,
        event: &BridgeEvent,
        chain_root: [u8; 32],
    ) -> Result<Witness, BridgeError>;
}