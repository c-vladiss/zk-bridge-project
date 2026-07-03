use crate::circuit::ChainCircuit;
use crate::relayer::source::RawHeader;
use crate::BridgeError;

/// Bridges a freshly-fetched [`RawHeader`] (relayer layer) and the
/// current accumulator state into the next [`ChainCircuit::StepInput`]
/// (circuit layer).
///
/// This is the **one** seam per source chain that the generic
/// [`crate::relayer::RelayPipeline`] needs in order to fold real RPC
/// headers without knowing anything about the chain's wire format.
///
/// # Why this is a separate trait
///
/// `ChainCircuit` is intentionally circuit-only — it knows nothing about
/// RPC types like [`RawHeader`]. Putting `build_input` on `ChainCircuit`
/// would force every circuit consumer (tests, off-chain analysis, future
/// alternate backends) to drag in the relayer-layer types. Keeping the
/// mapping in its own trait lets each layer stay minimal.
///
/// # Implementing for a new source chain
///
/// A Tier-1 developer adds an implementation alongside their
/// [`ChainCircuit`]: turn the chain-specific fields of the `RawHeader`
/// (state root, validator-set commitment, whatever the circuit folds)
/// plus the previous accumulator state `z_i` into the named-field
/// `StepInput` the circuit expects. The implementation is responsible
/// for any required Poseidon commitments so that the resulting input
/// passes `ChainCircuit::validate_input` and `step_native` without
/// further massaging.
pub trait ChainInputBuilder<CC: ChainCircuit>: Send + Sync {
    /// Build the next folding-step input from the current accumulator
    /// state and a freshly-fetched block header.
    fn build_input(
        &self,
        z_i: &[CC::Field],
        header: &RawHeader,
    ) -> Result<CC::StepInput, BridgeError>;
}
