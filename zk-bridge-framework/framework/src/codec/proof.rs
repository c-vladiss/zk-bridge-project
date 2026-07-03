use crate::relayer::pipeline::RelayBundle;
use crate::types::{BridgeEvent, RawProof};
use crate::BridgeError;

/// Encodes raw prover output into the wire format a destination chain can
/// verify.
///
/// # Why this exists
///
/// [`ChainProver`](crate::prover::ChainProver) produces a single opaque
/// `RawProof`. Different destination chains expect different serialisations:
/// - EVM contracts expect ABI-encoded calldata with BN254 curve points as
///   `uint256` pairs.
/// - CosmWasm contracts expect a JSON or protobuf message.
/// - Solana programs expect a borsh-serialised instruction.
///
/// `ProofEncoder` is the single place where destination-chain wire-format
/// knowledge lives. Everything upstream of it (circuits, prover, pipeline) is
/// destination-agnostic.
///
/// # Relationship to `RelayBundle`
///
/// `ProofEncoder::encode` produces a [`RelayBundle`] — it does not introduce a
/// new type. The nullifier in the bundle is derived from the [`BridgeEvent`]
/// fields (not from proof bytes) so a malicious encoder cannot alter it
/// without invalidating the proof.
///
/// # Implementing for a new destination chain
///
/// A deployer targeting a non-EVM destination implements this trait alongside
/// [`DestinationChainSubmitter`](crate::verifier::DestinationChainSubmitter).
/// The pipeline calls both through the trait interface.
pub trait ProofEncoder: Send + Sync {
    /// Encode the single decider proof into a [`RelayBundle`] ready for
    /// submission to the destination chain.
    ///
    /// # Arguments
    ///
    /// * `proof` — the single `RawProof` from
    ///   [`ChainProver::finalize`](crate::prover::ChainProver::finalize),
    ///   covering both the chain steps and the final event step. Its
    ///   `public_inputs` carry the fold-step count, `z_0`, `z_N`, and the
    ///   event public inputs together, so they cannot drift apart.
    /// * `event_data` — the [`BridgeEvent`] that was proven. Used to derive
    ///   the nullifier and destination routing metadata.
    ///
    /// # Nullifier derivation
    ///
    /// The implementation computes the nullifier as
    ///   `Poseidon(source_chain_id, dest_chain_id, tx_hash, log_index, nonce)`
    /// using the same parameters as the event step, and places the resulting
    /// 32 bytes in [`RelayBundle::nullifier`].
    ///
    /// Computing the nullifier here (from `event_data`) rather than extracting
    /// it from the proof's public inputs is a deliberate security choice: the
    /// on-chain verifier independently checks the nullifier against the proof's
    /// public inputs, so any mismatch between the encoder's nullifier and the
    /// circuit's nullifier causes the on-chain check to fail. A malicious
    /// encoder cannot forge a valid nullifier without also forging the proof.
    fn encode(
        &self,
        proof: RawProof,
        event_data: &BridgeEvent,
    ) -> Result<RelayBundle, BridgeError>;
}
