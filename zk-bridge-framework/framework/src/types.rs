/// Normalised, chain-agnostic transfer record.
///
/// Produced by [`EventDecoder::decode`] from a raw source-chain event.
/// All address-like and hash-like fields are 32-byte arrays so the type
/// is equally valid for EVM (20-byte addresses zero-padded), Cosmos
/// (bech32 hashed to 32 bytes), and Solana (32-byte pubkeys).
///
/// This is the single source of truth for nullifier derivation: the
/// nullifier is computed from these fields — not from proof bytes —
/// so a malicious encoder cannot alter it without invalidating the proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeEvent {
    /// Chain ID of the source chain (EIP-155 for EVM, custom for others).
    /// Included in nullifier — prevents cross-chain replay.
    pub source_chain_id: u64,
 
    /// Chain ID of the destination chain.
    /// Included in nullifier — prevents same-proof replay on a different dest.
    pub dest_chain_id: u64,
 
    /// Block number on the source chain in which the lock event was emitted.
    /// Must fall within the range covered by pi_chain.
    pub block_number: u64,
 
    /// Transaction hash that emitted the lock event (32 bytes).
    pub tx_hash: [u8; 32],
 
    /// Index of the log entry within the transaction.
    /// Together with tx_hash, uniquely identifies the event on-chain.
    pub log_index: u32,
 
    /// Sender address on the source chain (32 bytes, zero-padded if needed).
    pub sender: [u8; 32],
 
    /// Recipient address on the destination chain (32 bytes).
    pub recipient: [u8; 32],
 
    /// Token identifier on the source chain (32 bytes).
    /// For EVM: the ERC-20 contract address, zero-padded.
    pub token: [u8; 32],
 
    /// Transfer amount in the token's smallest unit.
    /// u128 covers all practical ERC-20 supplies (2^128 − 1).
    pub amount: u128,
 
    /// Sequence number issued by BridgeSource.sol.
    /// Strictly monotonic per sender — provides ordering and uniqueness.
    pub nonce: u64,
}

/// Named field-element representation of a [`BridgeEvent`].
///
/// Produced by [`EventDecoder::to_witness`] and consumed directly by
/// [`EventCircuit`]. Each field is a 32-byte little-endian encoding of
/// a field element — the circuit calls `Fp::from_le_bytes_mod_order`
/// on each slot.
///
/// Fields are named (not a `Vec`) so that a layout mismatch between
/// the decoder and the circuit is a compile error, not a silent
/// wrong-statement proof.
///
/// `amount` is split into `amount_lo` (low 64 bits) and `amount_hi`
/// (high 64 bits) because a 128-bit value does not fit in a single
/// field element on the BN254 scalar field (≈ 2^254).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Witness {
    pub source_chain_id: [u8; 32],
    pub dest_chain_id:   [u8; 32],
    pub block_number:    [u8; 32],
    pub tx_hash:         [u8; 32],
    pub log_index:       [u8; 32],
    pub sender:          [u8; 32],
    pub recipient:       [u8; 32],
    pub token:           [u8; 32],
    pub amount_lo:       [u8; 32], // low  64 bits of amount
    pub amount_hi:       [u8; 32], // high 64 bits of amount
    pub nonce:           [u8; 32],
    /// Poseidon nullifier — precomputed off-circuit, constrained in-circuit.
    /// Derived from (source_chain_id, dest_chain_id, tx_hash, log_index, nonce).
    pub nullifier:       [u8; 32],
    /// Chain accumulator state the event was proven against — the final
    /// `chain_root` from `ChainProver`. Bound on-chain to π_chain's
    /// public inputs so π_event cannot reference a state the chain
    /// proof never visited.
    pub chain_root:      [u8; 32],
}

impl Witness {
    /// Return the witness fields as an ordered slice for use as
    /// public inputs. Order must match the circuit's public input
    /// declaration exactly.
    pub fn as_public_inputs(&self) -> Vec<[u8; 32]> {
        vec![
            self.source_chain_id,
            self.dest_chain_id,
            self.block_number,
            self.tx_hash,
            self.log_index,
            self.sender,
            self.recipient,
            self.token,
            self.amount_lo,
            self.amount_hi,
            self.nonce,
            self.nullifier,
            self.chain_root,
        ]
    }
}

/// Opaque output of the chain prover (`ChainProver::finalize`).
///
/// The framework treats proof bytes as an opaque blob — it does not
/// parse the proof's curve points or commitments. [`ProofEncoder`] is
/// responsible for interpreting and serialising these bytes into the
/// wire format the destination chain expects.
///
/// `public_inputs` are the field elements the on-chain verifier checks
/// against. They are kept separate from `proof_bytes` because the
/// destination contract typically accepts them as a separate calldata
/// argument rather than embedded in the proof blob.
#[derive(Clone, Debug)]
pub struct RawProof {
    /// Serialised proof — the single Sonobe HyperNova/Groth16 decider output
    /// covering the chain steps and the final event step.
    pub proof_bytes: Vec<u8>,

    /// Public inputs as 32-byte field elements (little-endian): the fold-step
    /// count, the initial state z_0, the final state z_N, and the event public
    /// inputs the decider surfaces — in that order.
    pub public_inputs: Vec<[u8; 32]>,
}