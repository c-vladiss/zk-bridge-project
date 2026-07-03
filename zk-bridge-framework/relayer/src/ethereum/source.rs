
use alloy_primitives::Address;
use alloy_provider::{Provider, ProviderBuilder, RootProvider};
use alloy_rpc_types::{BlockNumberOrTag, Filter};
use alloy_sol_types::sol;
use alloy_transport_http::Http;
use framework::relayer::source::{RawEvent, RawHeader, SourceChainReader};
use framework::BridgeError;
use reqwest::Client;

// ── Canonical bridge event ────────────────────────────────────────────────────
//
// Mirror of the `TokenLocked` event in `contracts/src/BridgeSource.sol`.
// The `sol!` macro generates `TokenLocked::SIGNATURE_HASH` at compile time
// from the canonical signature string, so the Rust-side topic filter and
// the Solidity-side event definition cannot drift apart without a build
// failure.

sol! {
    #[allow(missing_docs)]
    event TokenLocked(
        address sender,
        bytes32 recipient,
        address token,
        uint128 amount,
        uint64 destChainId,
        uint64 nonce
    );
}
 
// ── EthereumSource ────────────────────────────────────────────────────────────
 
/// [`SourceChainReader`] implementation for Ethereum-compatible chains.
///
/// Connects to a JSON-RPC endpoint (Sepolia testnet for the prototype)
/// and watches `BridgeSource.sol` for `TokenLocked` events. Returns
/// chain-agnostic [`RawHeader`] and [`RawEvent`] values — all
/// chain-specific parsing is handled downstream by [`EthereumEventDecoder`].
///
/// # Permissionless design
///
/// This struct holds no signing key. It is read-only: it fetches data
/// from the source chain but never submits transactions. Any party
/// running this process with access to a Sepolia RPC endpoint can
/// act as a relayer for any pending transfer.
///
/// # RPC transport
///
/// Uses `alloy-rs` with an HTTP provider. WebSocket support can be
/// added later for event streaming without polling.
pub struct EthereumSource {
    /// alloy HTTP provider connected to the source chain RPC.
    provider: RootProvider<Http<Client>>,
    /// Address of BridgeSource.sol on the source chain.
    bridge_address: Address,
    /// EIP-155 chain ID of the source chain ( Sepolia = 11155111 )
    chain_id: u64,
}

impl EthereumSource {
    /// Construct a new [`EthereumSource`].
    ///
    /// # Arguments
    ///
    /// * `rpc_url`       — HTTP RPC endpoint (e.g. Alchemy/Infura Sepolia URL).
    /// * `bridge_address` — deployed address of `BridgeSource.sol`.
    /// * `chain_id`      — EIP-155 chain ID; used in nullifier derivation.
    pub async fn new(
        rpc_url: &str,
        bridge_address: Address,
        chain_id: u64,
    ) -> Result<Self, BridgeError> {
        let url = rpc_url.parse().map_err(|e| {
            BridgeError::SourceChain(format!("invalid RPC URL: {e}"))
        })?;

        let provider = ProviderBuilder::new().on_http(url);
        Ok(Self { provider, bridge_address, chain_id})
    }

    /// Convert an alloy `Block` into a [`RawHeader`].
    ///
    /// We carry only the fields the [`BlockHeaderCircuit`] needs:
    /// block number, parent hash, and state root. The full RLP-encoded
    /// header is included as `raw` for any implementation that needs it.
    fn block_to_raw_header(
        block: &alloy_rpc_types::Block,
    ) -> Result<RawHeader, BridgeError> {
        let number = block.header.number;
        let parent_hash = block.header.parent_hash.as_slice().to_vec();
        let state_root = block.header.state_root.as_slice().to_vec();

        // Minimal RLP encoding: just concatenate the three circuit inputs.
        // A production implementation would use a full RLP encoder here.
        let mut raw = Vec::with_capacity(8 + 32 + 32);
        raw.extend_from_slice(&number.to_be_bytes());
        raw.extend_from_slice(&parent_hash);
        raw.extend_from_slice(&state_root);
 
        Ok(RawHeader { block_number: number, parent_hash, state_root, raw })
    }

    /// Convert an alloy `Log` into a [`RawEvent`].
    ///
    /// `msg_id` is `abi.encodePacked(tx_hash, log_index)` — 36 bytes.
    /// `data`   is the raw ABI-encoded log data (192 bytes from BridgeSource.sol).
    /// `block_number` is taken from the log's block number field.
    fn log_to_raw_event(
        log: &alloy_rpc_types::Log,
    ) -> Result<RawEvent, BridgeError> {
        let tx_hash = log.transaction_hash.unwrap_or(alloy_primitives::B256::ZERO);
        let log_index = log.log_index.unwrap_or(0) as u32;
        let block_number = log.block_number.unwrap_or(0);

        // msg_id = tx_hash (32 bytes) ++ log_index (4 bytes big-endian)
        let mut msg_id = Vec::with_capacity(36);
        msg_id.extend_from_slice(tx_hash.as_slice());
        msg_id.extend_from_slice(&log_index.to_be_bytes());

        Ok(RawEvent {
            msg_id,
            block_number,
            data: log.data().data.to_vec(),
        })
    }
}

#[async_trait::async_trait]
impl SourceChainReader for EthereumSource {
    /// Fetch a single block header by number from the RPC endpoint.
    ///
    /// Returns a [`RawHeader`] containing block_number, parent_hash,
    /// state_root, and a minimal raw encoding for the circuit.
    async fn fetch_header(
        &self,
        block_number: u64,
    ) -> Result<RawHeader, BridgeError> {
        let block = self.provider.get_block_by_number(
            BlockNumberOrTag::Number(block_number),
            alloy_rpc_types::BlockTransactionsKind::Hashes,
        ).await.map_err(|e| BridgeError::SourceChain(format!("RPC error fetching block {block_number}: {e}")))?
            .ok_or_else(|| BridgeError::SourceChain(format!("block {block_number} not found")))?;

        Self::block_to_raw_header(&block)
    }

    /// Block number of the current chain tip via `eth_blockNumber`.
    ///
    /// Uses the `Latest` tag — a production relayer should switch to
    /// `Finalized` to avoid acting on a state the source chain may reorg.
    async fn latest_block_number(&self) -> Result<u64, BridgeError> {
        self.provider
            .get_block_number()
            .await
            .map_err(|e| BridgeError::SourceChain(format!("RPC error fetching latest block: {e}")))
    }

    /// Fetch all `TokenLocked` events emitted by `BridgeSource.sol`
    /// in the given block range.
    ///
    /// Filters by the bridge contract address and the canonical event
    /// signature. The topic hash comes from the `sol!`-generated
    /// `TokenLocked::SIGNATURE_HASH`, so it stays in lockstep with the
    /// Solidity event definition.
    async fn fetch_events(
        &self,
        from_block: u64,
        to_block: u64,
    ) -> Result<Vec<RawEvent>, BridgeError> {
        use alloy_sol_types::SolEvent;

        let filter = Filter::new()
            .address(self.bridge_address)
            .event_signature(TokenLocked::SIGNATURE_HASH)
            .from_block(from_block)
            .to_block(to_block);

        let logs = self
            .provider
            .get_logs(&filter)
            .await
            .map_err(|e| BridgeError::SourceChain(format!("RPC error fetching logs [{from_block}..{to_block}]: {e}")))?;

        logs.iter().map(Self::log_to_raw_event).collect()
    }
 
    /// The EIP-155 chain ID of this source chain.
    /// Used by [`EthereumEventDecoder`] in nullifier derivation.
    fn chain_id(&self) -> u64 {
        self.chain_id
    }
}