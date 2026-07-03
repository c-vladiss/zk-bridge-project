//! Generic chain-agnostic relay pipeline.
//!
//! [`RelayPipeline`] is parameterised over every chain-specific seam in
//! the framework: the eight trait impls a deployment pins for its
//! source/destination pair. The same orchestration code drives
//! Sepolia → Hoodi, Cosmos → Solana, Solana → EVM, or any other pair an
//! implementor wires up; only the trait impls change.
//!
//! Each end-user binary (typically `relayer/src/main.rs`) picks the
//! implementations once and `RelayPipeline` composes them. The pipeline
//! file itself contains no chain-specific code.

use std::marker::PhantomData;

use ark_ff::{BigInteger, PrimeField};

use crate::circuit::{ChainCircuit, EventCircuit};
use crate::codec::{EventDecoder, ProofEncoder};
use crate::prover::ChainProver;
use crate::relayer::input_builder::ChainInputBuilder;
use crate::relayer::source::SourceChainReader;
use crate::types::{BridgeEvent, Witness};
use crate::verifier::DestinationChainSubmitter;
use crate::BridgeError;

/// A proven relay bundle ready for submission to the destination chain.
///
/// Produced by [`ProofEncoder::encode`] and consumed by
/// [`DestinationChainSubmitter::submit`]. Carries the single decider proof,
/// the destination-shaped public inputs, and the Poseidon nullifier.
#[derive(Clone, Debug)]
pub struct RelayBundle {
    /// Single decider proof covering the chain steps **and** the final event
    /// step — opaque bytes.
    pub proof: Vec<u8>,
    /// Concatenated public inputs in the destination's calldata order,
    /// 32-byte field elements big-endian.
    pub public_inputs: Vec<u8>,
    /// Poseidon nullifier — the destination uses it to prevent replay.
    pub nullifier: Vec<u8>,
}

/// Outcome of relaying one event.
#[derive(Debug)]
pub enum RelayOutcome {
    /// Bundle submitted on the destination chain. Payload is the raw
    /// transaction-hash bytes returned by the [`DestinationChainSubmitter`].
    Submitted(Vec<u8>),
    /// Nullifier was already recorded on-chain — nothing to do. Returned
    /// in place of submitting so a polling relayer skips already-relayed
    /// events for free.
    AlreadyRelayed,
}

/// Chain-agnostic relay orchestrator.
///
/// Generic over every framework seam:
///
/// - `CC` — the source chain's [`ChainCircuit`]
/// - `EC` — the [`EventCircuit`] (must carry [`Witness`] so the decoder and
///   the unified prover compose)
/// - `CP` — the [`ChainProver`] over `CC` (folds chain steps **and** the
///   final event step)
/// - `SC` — the [`SourceChainReader`] RPC adapter
/// - `DV` — the [`DestinationChainSubmitter`] RPC adapter
/// - `ED` — the source-side [`EventDecoder`]
/// - `PE` — the destination-side [`ProofEncoder`]
/// - `IB` — the source-side [`ChainInputBuilder`]
///
/// Nothing inside this struct knows or cares which chains it is bridging
/// between.
pub struct RelayPipeline<CC, EC, CP, SC, DV, ED, PE, IB>
where
    CC: ChainCircuit,
    EC: EventCircuit<EventWitness = Witness>,
    CP: ChainProver<CC>,
    SC: SourceChainReader,
    DV: DestinationChainSubmitter,
    ED: EventDecoder,
    PE: ProofEncoder,
    IB: ChainInputBuilder<CC>,
{
    pub chain_prover:  CP,
    pub source:        SC,
    pub destination:   DV,
    pub decoder:       ED,
    pub encoder:       PE,
    pub input_builder: IB,
    /// Block number the chain accumulator currently covers. Starts at
    /// the circuit's genesis block number; advances by 1 per successful
    /// `prover_step`.
    pub folded_height: u64,
    _cc: PhantomData<CC>,
    _ec: PhantomData<EC>,
}

impl<CC, EC, CP, SC, DV, ED, PE, IB>
    RelayPipeline<CC, EC, CP, SC, DV, ED, PE, IB>
where
    CC: ChainCircuit,
    EC: EventCircuit<EventWitness = Witness>,
    CP: ChainProver<CC>,
    SC: SourceChainReader,
    DV: DestinationChainSubmitter,
    ED: EventDecoder,
    PE: ProofEncoder,
    IB: ChainInputBuilder<CC>,
{
    /// Construct a pipeline anchored at the chain prover's genesis.
    ///
    /// `genesis_block_number` must equal `z_0[block_number]` baked into
    /// the [`ChainCircuit`] passed to `chain_prover` at setup time;
    /// otherwise `fold_to` will try to advance from the wrong height.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_prover: CP,
        source: SC,
        destination: DV,
        decoder: ED,
        encoder: PE,
        input_builder: IB,
        genesis_block_number: u64,
    ) -> Self {
        Self {
            chain_prover,
            source,
            destination,
            decoder,
            encoder,
            input_builder,
            folded_height: genesis_block_number,
            _cc: PhantomData,
            _ec: PhantomData,
        }
    }

    /// Fold every block from `folded_height + 1` up to `target_block`.
    /// No-op if `folded_height >= target_block`.
    ///
    /// Each step costs one `fetch_header` + one `prover_step`; the
    /// strict +1 / parent_hash chaining that [`ChainCircuit`] enforces
    /// means we can never skip a block.
    pub async fn fold_to(&mut self, target_block: u64) -> Result<(), BridgeError> {
        while self.folded_height < target_block {
            let next   = self.folded_height + 1;
            let header = self.source.fetch_header(next).await?;
            let z_i    = self.chain_prover.state();
            let input  = self.input_builder.build_input(&z_i, &header)?;
            self.chain_prover.prover_step(input)?;
            self.folded_height = next;
        }
        Ok(())
    }

    /// End-to-end relay of one decoded [`BridgeEvent`]:
    ///
    /// 1. compute the nullifier; return [`RelayOutcome::AlreadyRelayed`]
    ///    if the destination has already consumed it
    /// 2. fold the accumulator up to the event's block
    /// 3. read `chain_root` from the accumulator state
    /// 4. build the [`Witness`] anchored at that `chain_root`
    /// 5. co-fold the event as the accumulator's final step
    /// 6. finalize the single decider proof
    /// 7. encode the [`RelayBundle`] and submit it
    ///
    /// The replay check runs *before* the expensive proving, so a
    /// polling relayer skips already-relayed events for the cost of one
    /// hash and one `eth_call`.
    pub async fn relay_event(
        &mut self,
        event: &BridgeEvent,
    ) -> Result<RelayOutcome, BridgeError> {
        // (1) Replay short-circuit.
        let nullifier = self.decoder.compute_nullifier(event)?;
        if self.destination.is_nullifier_used(&nullifier).await? {
            return Ok(RelayOutcome::AlreadyRelayed);
        }

        // (2) Fold up to (and including) the event's block.
        self.fold_to(event.block_number).await?;

        // (3) Read `chain_root` from the accumulator state. By the framework
        //     convention on `ChainProver::state`, it is the last element of z.
        let z_i = self.chain_prover.state();
        let chain_root_field = z_i.last().ok_or_else(|| {
            BridgeError::Pipeline("chain prover exposes no state".into())
        })?;
        let chain_root = field_to_le_bytes32(chain_root_field);

        // (4) + (5) Build the witness and co-fold the event as the final step.
        let witness = self.decoder.to_witness(event, chain_root)?;
        self.chain_prover.fold_event(witness)?;

        // (6) Finalize the whole accumulator into one proof.
        let raw = self.chain_prover.finalize()?;

        // (7) Encode the canonical RelayBundle and submit.
        let bundle = self.encoder.encode(raw, event)?;
        let tx_hash = self.destination.submit(&bundle).await?;
        Ok(RelayOutcome::Submitted(tx_hash))
    }
}

/// Serialise a field element to a 32-byte little-endian array — the encoding
/// the [`Witness`] fields use. BN254's scalar field fits in 32 bytes; the
/// copy is clamped defensively for fields with a different byte length.
fn field_to_le_bytes32<F: PrimeField>(f: &F) -> [u8; 32] {
    let mut out = [0u8; 32];
    let le = f.into_bigint().to_bytes_le();
    let n = le.len().min(32);
    out[..n].copy_from_slice(&le[..n]);
    out
}
