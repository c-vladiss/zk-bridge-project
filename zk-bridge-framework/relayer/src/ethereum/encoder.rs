use framework::codec::proof::ProofEncoder;
use framework::relayer::pipeline::RelayBundle;
use framework::types::{BridgeEvent, RawProof};
use framework::BridgeError;

// ── Co-fold wire layout ───────────────────────────────────────────────────────
//
// The co-fold prover emits a SINGLE decider proof covering the chain steps and
// the final event step. `RawProof::public_inputs` is laid out by
// `SonobeChainProver::build_public_inputs` as:
//
//     [ i , z_0(UNIFIED_STATE_LEN) , z_N(UNIFIED_STATE_LEN) ]
//
// where the unified state is
//     z = [block_number, header_hash, chain_root,
//          nullifier, dest_chain_id, amount_lo, amount_hi,
//          recipient, token, block_number_evt]
// so `chain_root` is `z[2]` and the seven event public fields are `z[3..10]`.
//
// `BridgeDest.sol` reads `z_N` out of the decider's public inputs: it checks
// the genesis (`z_0`) against its immutables and the event fields against the
// transfer it is minting (`chain_root`, `z_N[2]`, is bound to the event
// in-circuit). The calldata split is pinned (Phase 5) by the generated
// `NovaDecider.verifyOpaqueNovaProofWithInputs(steps, z0, zN, proof[25])`
// verifier: this encoder packs the public-input vector big-endian and passes
// the 25-word decider proof through; the destination reshapes both into the
// structured calldata.

/// Full unified state length (chain portion + seven event slots).
pub const UNIFIED_STATE_LEN: usize = 10;

/// Public-input arity emitted by the co-fold prover: `i ++ z_0 ++ z_N`.
pub const PUBLIC_INPUTS_LEN: usize = 1 + 2 * UNIFIED_STATE_LEN;

/// Number of `uint256` words in the Nova-CycleFold decider proof (the
/// `uint256[25]` argument of the generated verifier). Must match
/// `circuits::ethereum::prover::EVM_PROOF_WORDS`.
pub const EVM_PROOF_WORDS: usize = 25;

/// Decider proof byte length on the wire (each word 32 bytes BE).
pub const PROOF_BYTES_LEN: usize = EVM_PROOF_WORDS * 32;

/// Index of the event `nullifier` within the public-input vector: it lives at
/// `z_N[3]`, i.e. after `i` (1) and `z_0` (`UNIFIED_STATE_LEN`), plus the three
/// chain slots `[block_number, header_hash, chain_root]`.
pub const NULLIFIER_INDEX: usize = 1 + UNIFIED_STATE_LEN + 3;

/// Concatenated public-inputs byte length on the wire (each limb 32 bytes BE).
pub const PUBLIC_INPUTS_BYTES_LEN: usize = PUBLIC_INPUTS_LEN * 32;

// ── EVMProofEncoder ───────────────────────────────────────────────────────────

/// [`ProofEncoder`] implementation for EVM-compatible destination chains.
///
/// Encodes the single co-fold [`RawProof`] into the canonical [`RelayBundle`]
/// `BridgeDest.sol` consumes. The destination's
/// [`EthereumDestination::submit`](super::destination::EthereumDestination)
/// is the only place that turns these bytes back into structured calldata.
///
/// # Wire layout produced
///
/// - `bundle.proof`         — [`PROOF_BYTES_LEN`] bytes, the 25-word
///                            Nova-CycleFold decider proof (verbatim, BE).
/// - `bundle.public_inputs` — [`PUBLIC_INPUTS_BYTES_LEN`] bytes,
///                            `i ++ z_0 ++ z_N`, each limb 32 bytes big-endian.
/// - `bundle.nullifier`     — `z_N`'s `nullifier` field flipped to big-endian.
pub struct EVMProofEncoder;

impl EVMProofEncoder {
    /// Reverse a 32-byte little-endian field element into big-endian for
    /// Solidity `uint256` / `bytes32` compatibility.
    fn le_to_be(le: &[u8; 32]) -> [u8; 32] {
        let mut be = *le;
        be.reverse();
        be
    }
}

impl ProofEncoder for EVMProofEncoder {
    /// Encode the single decider proof into a [`RelayBundle`].
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::Codec`] when:
    /// - `event_data.dest_chain_id == 0`
    /// - `proof.public_inputs` does not have the canonical [`PUBLIC_INPUTS_LEN`] arity
    fn encode(
        &self,
        proof: RawProof,
        event_data: &BridgeEvent,
    ) -> Result<RelayBundle, BridgeError> {
        if event_data.dest_chain_id == 0 {
            return Err(BridgeError::Codec(
                "dest_chain_id is zero — refusing to encode bundle".into(),
            ));
        }
        if proof.public_inputs.len() != PUBLIC_INPUTS_LEN {
            return Err(BridgeError::Codec(format!(
                "co-fold proof must expose {PUBLIC_INPUTS_LEN} public inputs \
                 (i ++ z_0 ++ z_N), got {}",
                proof.public_inputs.len(),
            )));
        }
        if proof.proof_bytes.len() != PROOF_BYTES_LEN {
            return Err(BridgeError::Codec(format!(
                "co-fold decider proof must be {PROOF_BYTES_LEN} bytes \
                 ({EVM_PROOF_WORDS} words), got {}",
                proof.proof_bytes.len(),
            )));
        }

        // Pack the full public-input vector, each limb LE→BE.
        let mut public_inputs = Vec::with_capacity(PUBLIC_INPUTS_BYTES_LEN);
        for fe in proof.public_inputs.iter() {
            public_inputs.extend_from_slice(&Self::le_to_be(fe));
        }

        // Nullifier = z_N's nullifier slot, flipped to big-endian. This is the
        // value the circuit proved; the on-chain verifier checks it against the
        // proof's public inputs, so a malicious encoder cannot forge it without
        // also forging the proof.
        let nullifier = Self::le_to_be(&proof.public_inputs[NULLIFIER_INDEX]);

        Ok(RelayBundle {
            proof: proof.proof_bytes,
            public_inputs,
            nullifier: nullifier.to_vec(),
        })
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Mock co-fold proof: opaque bytes + `PUBLIC_INPUTS_LEN` limbs, with the
    /// nullifier slot set to a recognisable value.
    fn mock_raw_proof(nullifier_byte: u8) -> RawProof {
        let mut public_inputs: Vec<[u8; 32]> = (0..PUBLIC_INPUTS_LEN)
            .map(|i| {
                let mut x = [0u8; 32];
                x[0] = 0x10 + i as u8;
                x
            })
            .collect();
        public_inputs[NULLIFIER_INDEX] = {
            let mut n = [0u8; 32];
            n[0] = nullifier_byte;
            n
        };
        RawProof {
            // 25-word decider proof; recognisable first byte per word.
            proof_bytes: (0..EVM_PROOF_WORDS)
                .flat_map(|w| {
                    let mut word = [0u8; 32];
                    word[31] = 0xA0 + w as u8;
                    word
                })
                .collect(),
            public_inputs,
        }
    }

    fn mock_event() -> BridgeEvent {
        BridgeEvent {
            source_chain_id: 11155111,
            dest_chain_id:   560048,
            block_number:    1000,
            tx_hash:         [0x01; 32],
            log_index:       0,
            sender:          [0x02; 32],
            recipient:       [0x03; 32],
            token:           [0x04; 32],
            amount:          500_000,
            nonce:           1,
        }
    }

    #[test]
    fn test_encode_produces_canonical_bundle() {
        let bundle = EVMProofEncoder
            .encode(mock_raw_proof(0xFF), &mock_event())
            .unwrap();

        assert_eq!(bundle.proof.len(), PROOF_BYTES_LEN);
        assert_eq!(bundle.proof[31], 0xA0); // first proof word, last byte
        assert_eq!(bundle.public_inputs.len(), PUBLIC_INPUTS_BYTES_LEN);
        assert_eq!(bundle.nullifier.len(), 32);
        // Nullifier LE byte 0 = 0xFF → BE byte 31 = 0xFF.
        assert_eq!(bundle.nullifier[31], 0xFF);
        assert_eq!(bundle.nullifier[0], 0x00);
    }

    #[test]
    fn test_encode_rejects_zero_dest_chain() {
        let mut event_data = mock_event();
        event_data.dest_chain_id = 0;
        assert!(EVMProofEncoder
            .encode(mock_raw_proof(0), &event_data)
            .is_err());
    }

    #[test]
    fn test_encode_rejects_wrong_pubsignals_arity() {
        let mut proof = mock_raw_proof(0);
        proof.public_inputs.pop();
        assert!(EVMProofEncoder.encode(proof, &mock_event()).is_err());
    }

    #[test]
    fn test_le_to_be_conversion() {
        let mut le = [0u8; 32];
        le[0] = 0x01;
        let be = EVMProofEncoder::le_to_be(&le);
        assert_eq!(be[31], 0x01);
        assert_eq!(be[0], 0x00);
    }
}
