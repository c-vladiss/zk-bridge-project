use crate::BridgeError;
use async_trait::async_trait;

/// A block header as seen by the relayer
/// chain-agnostic, opaque bytes interpreted by the circuit.
#[derive(Clone, Debug)]
pub struct RawHeader {
    pub block_number: u64,
    pub parent_hash: Vec<u8>,
    pub state_root: Vec<u8>,
    pub raw: Vec<u8>,
}

/// A raw transfer event as seen by the relayer
/// chain agnostic, opaque bytes interpreted by the event circuit.
#[derive(Clone, Debug)]
pub struct RawEvent {
    pub msg_id: Vec<u8>,
    pub block_number: u64,
    pub data: Vec<u8>,
}

/// Fetches block headers and transfer events from a source chain.
///
/// Read-only: an implementation holds no signing key, so any party with RPC
/// access can run the relayer. This is one of only two async traits in the
/// framework (the other is
/// [`DestinationChainSubmitter`](crate::verifier::DestinationChainSubmitter)).
#[async_trait]
pub trait SourceChainReader: Send + Sync {
    /// Fetch a single block header by number.
    async fn fetch_header(
        &self,
        block_number: u64,
    ) -> Result<RawHeader, BridgeError>;

    /// Block number of the current chain tip.
    ///
    /// Production deployments should prefer the chain's finalised
    /// block (post-reorg) rather than the latest. The trait leaves
    /// that policy to the implementor — for an EVM source, "latest"
    /// vs "finalized" is a one-line change in the alloy tag.
    async fn latest_block_number(&self) -> Result<u64, BridgeError>;

    /// Fetch all the bridge transfer events in a block range.
    async fn fetch_events(
        &self,
        from_block: u64,
        to_block: u64,
    ) -> Result<Vec<RawEvent>, BridgeError>;

    /// The chain ID of this source - used in nullifier construction.
    fn chain_id(&self) -> u64;
}