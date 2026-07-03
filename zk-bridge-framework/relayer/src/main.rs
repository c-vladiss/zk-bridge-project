mod ethereum;

use std::str::FromStr;

use alloy_primitives::{Address, B256};
use anyhow::Context;
use circuits::ethereum::{
    chain::{BlockHeaderCircuit, EthereumChainInputBuilder, GenesisHeader},
    decoder::EthereumEventDecoder,
    event::EthEventCircuit,
    poseidon_config,
    prover::SonobeChainProver,
};
use ethereum::{EVMProofEncoder, EthereumDestination, EthereumSource};
use framework::codec::EventDecoder;
use framework::relayer::{source::SourceChainReader, RelayOutcome, RelayPipeline};
use tracing::{error, info, warn};

// ── Configuration ─────────────────────────────────────────────────────────────

/// Runtime configuration loaded from environment variables.
///
/// A production deployment would use a config file or a secrets manager.
/// For the testnet prototype, environment variables are sufficient and
/// keep the private key out of source control.
struct Config {
    /// Source-chain JSON-RPC endpoint URL.
    source_rpc:        String,
    /// Destination-chain JSON-RPC endpoint URL.
    dest_rpc:          String,
    /// EIP-155 chain ID of the source chain (e.g. 11155111 for Sepolia).
    /// Folded into the nullifier and the chain accumulator.
    source_chain_id:   u64,
    /// EIP-155 chain ID of the destination chain (e.g. 560048 for Hoodi).
    dest_chain_id:     u64,
    /// Deployed address of `BridgeSource.sol` on the source chain.
    bridge_source:     Address,
    /// Deployed address of `BridgeDest.sol` on the destination chain.
    bridge_dest:       Address,
    /// Hex secret key (with or without `0x`) the relayer signs destination-chain
    /// `submit` transactions with. The operator's EOA pays the dest-chain gas.
    private_key:       String,
    /// Block number to start watching from.
    start_block:       u64,
    /// How many blocks to process per relay cycle.
    block_batch:       u64,
    /// Seconds between polling cycles.
    poll_interval:     u64,
    /// IVC genesis block number — the anchor `z_0[0]` baked into the
    /// chain circuit and the deployed `BridgeDest` immutables.
    genesis_block_number: u64,
    /// IVC genesis `header_hash`, little-endian 32 bytes. Reduced into
    /// the BN254 scalar field; must match `BridgeDest.genesisHeaderHash`.
    genesis_header_hash_le: [u8; 32],
    /// IVC genesis `chain_root`, little-endian 32 bytes. Reduced into
    /// the BN254 scalar field; must match `BridgeDest.genesisChainRoot`.
    genesis_chain_root_le:  [u8; 32],
}

/// Parse a 32-byte hex value from env (with or without `0x`) and convert
/// big-endian → little-endian so that the integer the operator typed
/// equals the field element the circuit folds. Defaults to all-zero when
/// unset (matches the `Deploy.s.sol` placeholder genesis used locally).
fn parse_b256_le_env(var: &str) -> anyhow::Result<[u8; 32]> {
    match std::env::var(var) {
        Ok(s) => {
            let b = B256::from_str(s.trim())
                .with_context(|| format!("invalid {var} hex (expected 32-byte 0x…)"))?;
            let mut le = b.0;
            le.reverse();
            Ok(le)
        }
        Err(_) => Ok([0u8; 32]),
    }
}

impl Config {
    fn from_env() -> anyhow::Result<Self> {
        Ok(Self {
            source_rpc:      std::env::var("SOURCE_RPC_URL")
                .context("SOURCE_RPC_URL not set")?,
            dest_rpc:        std::env::var("DEST_RPC_URL")
                .context("DEST_RPC_URL not set")?,
            source_chain_id: std::env::var("SOURCE_CHAIN_ID")
                .context("SOURCE_CHAIN_ID not set")?
                .parse()
                .context("invalid SOURCE_CHAIN_ID")?,
            dest_chain_id:   std::env::var("DEST_CHAIN_ID")
                .context("DEST_CHAIN_ID not set")?
                .parse()
                .context("invalid DEST_CHAIN_ID")?,
            bridge_source:   std::env::var("BRIDGE_SOURCE_ADDRESS")
                .context("BRIDGE_SOURCE_ADDRESS not set")?
                .parse()
                .context("invalid BRIDGE_SOURCE_ADDRESS")?,
            bridge_dest:     std::env::var("BRIDGE_DEST_ADDRESS")
                .context("BRIDGE_DEST_ADDRESS not set")?
                .parse()
                .context("invalid BRIDGE_DEST_ADDRESS")?,
            private_key:     std::env::var("PRIVATE_KEY")
                .context("PRIVATE_KEY not set (relayer signs dest-chain submit txs)")?,
            start_block:     std::env::var("START_BLOCK")
                .unwrap_or_else(|_| "0".into())
                .parse()
                .context("invalid START_BLOCK")?,
            block_batch:     std::env::var("BLOCK_BATCH")
                // to_block = current + BLOCK_BATCH is an INCLUSIVE span, so the
                // eth_getLogs request covers BLOCK_BATCH+1 blocks. Default 9 →
                // a 10-block window, the max on a free RPC tier. Raise on paid.
                .unwrap_or_else(|_| "9".into())
                .parse()
                .context("invalid BLOCK_BATCH")?,
            poll_interval:   std::env::var("POLL_INTERVAL_SECS")
                .unwrap_or_else(|_| "6".into())  // ~half an Ethereum slot
                .parse()
                .context("invalid POLL_INTERVAL_SECS")?,
            genesis_block_number: std::env::var("GENESIS_BLOCK_NUMBER")
                .unwrap_or_else(|_| "0".into())
                .parse()
                .context("invalid GENESIS_BLOCK_NUMBER")?,
            genesis_header_hash_le: parse_b256_le_env("GENESIS_HEADER_HASH")?,
            genesis_chain_root_le:  parse_b256_le_env("GENESIS_CHAIN_ROOT")?,
        })
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Initialise tracing. Keep the relayer's own logs at info, but pin
    // everything else (notably arkworks) to error.
    //
    // WHY this is not `info` globally / not `from_default_env()`:
    // `ark-relations`' ConstraintSystem captures a `ConstraintTrace` (a snapshot
    // of the current tracing span stack) for EVERY constraint, but only while a
    // subscriber has those spans enabled. Synthesising the augmented Nova circuit
    // emits hundreds of thousands of constraints, so an info/debug-level
    // subscriber makes the prover's `load`/`preprocess` accumulate one stored
    // trace per constraint — unbounded heap growth that OOMs the box at boot
    // (this is why the relayer died at ~150 GB while the `load_only` test, which
    // installs no subscriber, stayed at ~5 GB). Pinning the default to `error`
    // keeps the arkworks constraint spans disabled.
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("error,relayer=info"))
        .init();

    let config = Config::from_env().context("failed to load config")?;

    info!("starting zk-bridge relayer");
    info!(
        source_rpc = %config.source_rpc,
        source_chain_id = config.source_chain_id,
        "connecting to source chain"
    );
    info!(
        dest_rpc = %config.dest_rpc,
        dest_chain_id = config.dest_chain_id,
        "connecting to destination chain"
    );

    // ── Construct components ──────────────────────────────────────────────────

    let source = EthereumSource::new(
        &config.source_rpc,
        config.bridge_source,
        config.source_chain_id,
    )
    .await
    .context("failed to create EthereumSource")?;

    let destination = EthereumDestination::new(
        &config.dest_rpc,
        &config.private_key,
        config.bridge_dest,
        config.dest_chain_id,
    )
    .await
    .context("failed to create EthereumDestination")?;

    // Poseidon parameters come from circuits::ethereum so the off-circuit
    // nullifier in the decoder matches the in-circuit constraint exactly.
    let event_circuit = EthEventCircuit::new(poseidon_config());
    let decoder       = EthereumEventDecoder::new(config.source_chain_id, event_circuit.clone());

    // ── Provers and pipeline ─────────────────────────────────────────────────
    //
    // The chain prover is persistent across the loop. `setup` runs Sonobe
    // Nova + DeciderEth preprocessing — expensive (minutes, GBs of RAM)
    // — but pays off because each subsequent `prover_step` is cheap and
    // `finalize` compresses the accumulator into a constant-size proof,
    // regardless of how many blocks have been folded.
    //
    // The chain circuit is cloned into an `EthereumChainInputBuilder`
    // so the pipeline can turn fetched `RawHeader`s into
    // `BlockHeaderInputs` without naming any arkworks type here.
    let genesis = GenesisHeader::from_le_bytes(
        config.genesis_block_number,
        config.genesis_header_hash_le,
        config.genesis_chain_root_le,
    );
    let chain_circuit = BlockHeaderCircuit::new(poseidon_config(), genesis);
    let input_builder = EthereumChainInputBuilder::new(chain_circuit.clone());

    // One unified prover folds both relations: block-header steps and the
    // final co-folded event step. There is no separate event prover.
    //
    // Prefer LOADING the baked one-time params from `PARAMS_DIR` (the matched
    // pair of the deployed verifier) over re-running `setup`: a fresh setup
    // draws new randomness → a different verifying key → proofs the deployed
    // `NovaDecider` would reject. Live setup is only a dev/demo fallback.
    let params_dir = std::env::var("PARAMS_DIR").ok().map(std::path::PathBuf::from);
    let chain_prover = match params_dir.as_deref() {
        Some(dir) if SonobeChainProver::params_present(dir) => {
            info!(params_dir = %dir.display(), "loading baked proving params");
            SonobeChainProver::load(chain_circuit, event_circuit.clone(), dir)
                .context("SonobeChainProver load from PARAMS_DIR failed")?
        }
        _ => {
            warn!(
                genesis_block = config.genesis_block_number,
                "PARAMS_DIR unset or incomplete — running live Sonobe + decider \
                 preprocessing (minutes, GBs of RAM). NOTE: a fresh setup yields a \
                 NEW verifying key; proofs will NOT verify against an already-deployed \
                 NovaDecider. Bake params via scripts/gen-params.sh for production."
            );
            SonobeChainProver::setup(chain_circuit, event_circuit.clone())
                .context("SonobeChainProver setup failed")?
        }
    };

    let encoder = EVMProofEncoder;

    // The pipeline owns every chain-specific component and exposes a
    // single `relay_event` covering the full
    // fold → finalize → prove → encode → submit flow. Nothing here knows
    // this is EVM ↔ EVM; substitute different trait impls and the same
    // pipeline drives any other source/destination pair.
    // `EC` (the event circuit) is a phantom type parameter of the pipeline —
    // the co-folded event relation lives inside the single `chain_prover`, so
    // it is not passed by value and must be named here.
    let mut pipeline = RelayPipeline::<_, EthEventCircuit, _, _, _, _, _, _>::new(
        chain_prover,
        source,
        destination,
        decoder,
        encoder,
        input_builder,
        config.genesis_block_number,
    );

    info!(
        genesis = config.genesis_block_number,
        "chain prover initialised at genesis"
    );

    // ── Main relay loop ───────────────────────────────────────────────────────

    // Clamp the event-scan cursor so we never look at blocks the prover
    // can't fold from (anything ≤ genesis would require folding backwards,
    // which the IVC doesn't support).
    let mut current_block = config.start_block.max(config.genesis_block_number + 1);

    loop {
        // Get the latest block on the source chain.
        let latest = match pipeline.source.latest_block_number().await {
            Ok(n) => n,
            Err(e) => {
                warn!("failed to fetch latest block: {e}");
                tokio::time::sleep(std::time::Duration::from_secs(config.poll_interval)).await;
                continue;
            }
        };

        if current_block >= latest {
            info!(current = current_block, latest, "caught up — waiting for new blocks");
            tokio::time::sleep(std::time::Duration::from_secs(config.poll_interval)).await;
            continue;
        }

        let to_block = (current_block + config.block_batch).min(latest);
        info!(from = current_block, to = to_block, "scanning block range");

        let raw_events = match pipeline.source.fetch_events(current_block, to_block).await {
            Ok(evs) => evs,
            Err(e) => {
                error!("fetch_events failed: {e}");
                tokio::time::sleep(std::time::Duration::from_secs(config.poll_interval)).await;
                continue;
            }
        };

        if raw_events.is_empty() {
            info!(from = current_block, to = to_block, "no bridge events found");
            current_block = to_block + 1;
            continue;
        }

        info!(count = raw_events.len(), "found bridge events — proving");

        for raw_event in raw_events {
            let block_num = raw_event.block_number;

            // Decode raw event → BridgeEvent.
            let event = match pipeline.decoder.decode(raw_event) {
                Ok(e)  => e,
                Err(e) => { error!("decode failed: {e}"); continue; }
            };

            // Replay check, folding, proving, encoding and submission all
            // live inside `relay_event`.
            match pipeline.relay_event(&event).await {
                Ok(RelayOutcome::AlreadyRelayed) => {
                    info!(block = block_num, "nullifier already used — skipped");
                }
                Ok(RelayOutcome::Submitted(tx_hash)) => {
                    let tx_hex = alloy_primitives::hex::encode_prefixed(&tx_hash);
                    info!(
                        block = block_num,
                        dest_chain = event.dest_chain_id,
                        nonce = event.nonce,
                        tx_hash = %tx_hex,
                        "relay submitted",
                    );
                }
                Err(e) => error!(block = block_num, "relay failed: {e}"),
            }
        }

        current_block = to_block + 1;
        tokio::time::sleep(std::time::Duration::from_secs(config.poll_interval)).await;
    }
}