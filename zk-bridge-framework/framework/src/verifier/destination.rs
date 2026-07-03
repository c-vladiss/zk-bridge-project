use crate::relayer::pipeline::RelayBundle;
use crate::BridgeError;
use async_trait::async_trait;

/// Submits a proven relay bundle to a destination chain and confirms the
/// transaction.
///
/// This trait only *submits* and reads the replay registry. Destination-side
/// **verification** is on-chain — the generated decider verifier contract
/// called by `BridgeDest.sol` — not a Rust trait. The submitter holds the only
/// wallet in the framework, and only to pay gas: the destination contract
/// accepts submissions from any address.
#[async_trait]
pub trait DestinationChainSubmitter: Send + Sync {
    /// Submit the single decider proof bundle to the on-chain verifier
    /// contract. Returns the transaction hash as bytes on success.
    async fn submit(&self, bundle: &RelayBundle) -> Result<Vec<u8>, BridgeError>;

    /// Check whether a nullifier has already been consumed — used by the
    /// pipeline to skip already-relayed events before any proving work.
    async fn is_nullifier_used(&self, nullifier: &[u8]) -> Result<bool, BridgeError>;
}
