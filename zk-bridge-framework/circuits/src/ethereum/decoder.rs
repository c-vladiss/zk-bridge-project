use ark_bn254::Fr;
use ark_ff::PrimeField;
use framework::codec::event::EventDecoder;
use framework::relayer::source::RawEvent;
use framework::types::{BridgeEvent, Witness};
use framework::BridgeError;

use crate::ethereum::event::EthEventCircuit;

// ── Wire format constants ─────────────────────────────────────────────────────

/// Expected byte length of a raw EVM log data payload from BridgeSource.sol.
///
/// Layout (ABI-encoded, all fields 32-byte padded):
///   [0..32]   sender          (address, left-padded)
///   [32..64]  recipient       (bytes32)
///   [64..96]  token           (address, left-padded)
///   [96..128] amount          (uint128)
///   [128..160] dest_chain_id  (uint64)
///   [160..192] nonce          (uint64)
///
/// msg_id from RawEvent.msg_id is the ABI-encoded (tx_hash ++ log_index).
const EVM_LOG_DATA_LEN: usize = 192;

// ── EthereumEventDecoder ──────────────────────────────────────────────────────

/// Decodes raw Ethereum bridge events into the canonical types the
/// proving pipeline operates on.
///
/// # Source contract
///
/// Expects events emitted by `BridgeSource.sol` on Sepolia. The raw
/// event data is ABI-encoded with the layout defined by `EVM_LOG_DATA_LEN`.
///
/// # Nullifier
///
/// The Poseidon nullifier is computed in [`to_witness`] using the same
/// [`EthEventCircuit::compute_nullifier`] function that the in-circuit
/// constraint calls. This guarantees the off-circuit nullifier in
/// `Witness::nullifier` matches what the circuit proves, so the
/// on-chain verifier's nullifier check cannot be forged by a malicious
/// encoder.
pub struct EthereumEventDecoder {
    /// Source chain ID (Sepolia = 11155111).
    pub source_chain_id: u64,
    /// Circuit instance — used to compute the Poseidon nullifier.
    pub circuit: EthEventCircuit,
}

impl EthereumEventDecoder {
    pub fn new(source_chain_id: u64, circuit: EthEventCircuit) -> Self {
        Self { source_chain_id, circuit }
    }

    // ── Internal helpers ──────────────────────────────────────────────────────

    /// Read a `u64` from bytes `[offset..offset+32]` of a 32-byte ABI word.
    /// ABI encoding is big-endian, value is in the last 8 bytes.
    fn read_u64(data: &[u8], offset: usize) -> u64 {
        let word = &data[offset..offset + 32];
        u64::from_be_bytes(word[24..32].try_into().unwrap())
    }

    /// Read a `u128` from bytes `[offset..offset+32]` of a 32-byte ABI word.
    /// Value is in the last 16 bytes.
    fn read_u128(data: &[u8], offset: usize) -> u128 {
        let word = &data[offset..offset + 32];
        u128::from_be_bytes(word[16..32].try_into().unwrap())
    }

    /// Read a 32-byte field as `[u8; 32]` (address or hash).
    fn read_bytes32(data: &[u8], offset: usize) -> [u8; 32] {
        data[offset..offset + 32].try_into().unwrap()
    }

    /// Parse `RawEvent::msg_id` into (tx_hash: [u8;32], log_index: u32).
    ///
    /// `msg_id` is ABI-encoded as `abi.encodePacked(tx_hash, log_index)`:
    ///   bytes [0..32]  — tx_hash
    ///   bytes [32..36] — log_index as big-endian u32
    fn parse_msg_id(msg_id: &[u8]) -> Result<([u8; 32], u32), BridgeError> {
        if msg_id.len() < 36 {
            return Err(BridgeError::Codec(format!(
                "msg_id too short: {} bytes, expected >= 36",
                msg_id.len()
            )));
        }
        let tx_hash: [u8; 32] = msg_id[0..32].try_into().unwrap();
        let log_index = u32::from_be_bytes(msg_id[32..36].try_into().unwrap());
        Ok((tx_hash, log_index))
    }

    /// Convert a `u64` to a 32-byte little-endian field element encoding.
    fn u64_to_field_bytes(v: u64) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&v.to_le_bytes());
        out
    }

    /// Convert a `u32` to a 32-byte little-endian field element encoding.
    fn u32_to_field_bytes(v: u32) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..4].copy_from_slice(&v.to_le_bytes());
        out
    }

    /// Convert a `u64` to an `Fr` field element.
    fn u64_to_fr(v: u64) -> Fr {
        Fr::from(v)
    }

    /// Interpret a `[u8; 32]` as a little-endian `Fr` field element.
    /// Values larger than the field modulus are reduced mod p.
    fn bytes32_to_fr(b: &[u8; 32]) -> Fr {
        Fr::from_le_bytes_mod_order(b)
    }

    /// Split a 32-byte transaction hash into two 16-byte halves padded
    /// into 32-byte slots. Each half fits comfortably in BN254 Fr
    /// (modulus ≈ 2^254), so the resulting field elements never wrap.
    fn split_tx_hash(tx_hash: [u8; 32]) -> ([u8; 32], [u8; 32]) {
        let mut lo = [0u8; 32];
        let mut hi = [0u8; 32];
        lo[..16].copy_from_slice(&tx_hash[..16]);
        hi[..16].copy_from_slice(&tx_hash[16..]);
        (lo, hi)
    }
}

// ── EventDecoder impl ─────────────────────────────────────────────────────────

impl EventDecoder for EthereumEventDecoder {
    /// Parse a raw EVM log into a [`BridgeEvent`].
    ///
    /// Validates that:
    /// - `raw.data` is exactly [`EVM_LOG_DATA_LEN`] bytes
    /// - `raw.msg_id` is at least 36 bytes (tx_hash ++ log_index)
    ///
    /// Does not validate the emitting contract address — that is the
    /// responsibility of [`EthereumSource`], which filters by the
    /// `BridgeSource.sol` address before returning events.
    fn decode(&self, raw: RawEvent) -> Result<BridgeEvent, BridgeError> {
        if raw.data.len() != EVM_LOG_DATA_LEN {
            return Err(BridgeError::Codec(format!(
                "unexpected EVM log data length: {} bytes, expected {}",
                raw.data.len(),
                EVM_LOG_DATA_LEN,
            )));
        }

        let (tx_hash, log_index) = Self::parse_msg_id(&raw.msg_id)?;

        let sender       = Self::read_bytes32(&raw.data, 0);
        let recipient    = Self::read_bytes32(&raw.data, 32);
        let token        = Self::read_bytes32(&raw.data, 64);
        let amount       = Self::read_u128(&raw.data, 96);
        let dest_chain_id = Self::read_u64(&raw.data, 128);
        let nonce        = Self::read_u64(&raw.data, 160);

        Ok(BridgeEvent {
            source_chain_id: self.source_chain_id,
            dest_chain_id,
            block_number: raw.block_number,
            tx_hash,
            log_index,
            sender,
            recipient,
            token,
            amount,
            nonce,
        })
    }

    /// Poseidon nullifier from the canonical
    /// `(source_chain_id, dest_chain_id, tx_hash_lo, tx_hash_hi, log_index, nonce)`
    /// inputs, using the same parameters as the in-circuit constraint.
    ///
    /// Returned as a 32-byte little-endian field element — the encoder
    /// flips it to big-endian for `bytes32` on the EVM side.
    fn compute_nullifier(&self, event: &BridgeEvent) -> Result<[u8; 32], BridgeError> {
        let (tx_hash_lo_bytes, tx_hash_hi_bytes) = Self::split_tx_hash(event.tx_hash);

        let nullifier_fr = self.circuit.compute_nullifier(
            Self::u64_to_fr(event.source_chain_id),
            Self::u64_to_fr(event.dest_chain_id),
            Self::bytes32_to_fr(&tx_hash_lo_bytes),
            Self::bytes32_to_fr(&tx_hash_hi_bytes),
            Fr::from(event.log_index),
            Self::u64_to_fr(event.nonce),
        );

        use ark_ff::BigInteger;
        let nullifier_bytes = nullifier_fr.into_bigint().to_bytes_le();
        let mut nullifier = [0u8; 32];
        let copy_len = nullifier_bytes.len().min(32);
        nullifier[..copy_len].copy_from_slice(&nullifier_bytes[..copy_len]);
        Ok(nullifier)
    }

    /// Convert a [`BridgeEvent`] into the named [`Witness`] the event
    /// circuit constrains.
    ///
    /// All fields are encoded as 32-byte little-endian field elements.
    /// `amount` is split into `amount_lo` (low 64 bits) and `amount_hi`
    /// (high 64 bits) because u128 does not fit in a single BN254 Fr.
    ///
    /// `chain_root` is the final state of `ChainProver` — it must be
    /// the same value the destination contract will see at
    /// `chainPubSignals[2]`. The relayer obtains it from
    /// [`crate::ChainProver::finalize`] before this call.
    fn to_witness(
        &self,
        event: &BridgeEvent,
        chain_root: [u8; 32],
    ) -> Result<Witness, BridgeError> {
        let amount_lo = event.amount as u64;
        let amount_hi = (event.amount >> 64) as u64;
        let nullifier = self.compute_nullifier(event)?;

        Ok(Witness {
            source_chain_id: Self::u64_to_field_bytes(event.source_chain_id),
            dest_chain_id:   Self::u64_to_field_bytes(event.dest_chain_id),
            block_number:    Self::u64_to_field_bytes(event.block_number),
            tx_hash:         event.tx_hash,
            log_index:       Self::u32_to_field_bytes(event.log_index),
            sender:          event.sender,
            recipient:       event.recipient,
            token:           event.token,
            amount_lo:       Self::u64_to_field_bytes(amount_lo),
            amount_hi:       Self::u64_to_field_bytes(amount_hi),
            nonce:           Self::u64_to_field_bytes(event.nonce),
            nullifier,
            chain_root,
        })
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ethereum::poseidon_config;

    fn test_decoder() -> EthereumEventDecoder {
        let circuit = EthEventCircuit::new(poseidon_config());
        EthereumEventDecoder::new(11155111, circuit)
    }

    /// Build a minimal valid ABI-encoded EVM log payload.
    fn mock_log_data(amount: u128, dest_chain_id: u64, nonce: u64) -> Vec<u8> {
        let mut data = vec![0u8; EVM_LOG_DATA_LEN];
        // sender: address at [12..32] of first word
        data[31] = 0xAB;
        // recipient [32..64]
        data[63] = 0xCD;
        // token [64..96]
        data[95] = 0xEF;
        // amount [96..128] — u128 in last 16 bytes
        let amount_bytes = amount.to_be_bytes();
        data[112..128].copy_from_slice(&amount_bytes);
        // dest_chain_id [128..160] — u64 in last 8 bytes
        let dc_bytes = dest_chain_id.to_be_bytes();
        data[152..160].copy_from_slice(&dc_bytes);
        // nonce [160..192] — u64 in last 8 bytes
        let nonce_bytes = nonce.to_be_bytes();
        data[184..192].copy_from_slice(&nonce_bytes);
        data
    }

    fn mock_msg_id() -> Vec<u8> {
        let mut id = vec![0u8; 36];
        // tx_hash: all 0x01
        id[0..32].fill(0x01);
        // log_index: 0
        id
    }

    #[test]
    fn test_decode_roundtrip() {
        let decoder = test_decoder();
        let raw = RawEvent {
            msg_id: mock_msg_id(),
            block_number: 1000,
            data: mock_log_data(500_000, 17000, 1),
        };
        let event = decoder.decode(raw).unwrap();
        assert_eq!(event.source_chain_id, 11155111);
        assert_eq!(event.dest_chain_id, 17000);
        assert_eq!(event.block_number, 1000);
        assert_eq!(event.amount, 500_000);
        assert_eq!(event.nonce, 1);
    }

    #[test]
    fn test_witness_nullifier_deterministic() {
        let decoder = test_decoder();
        let raw = RawEvent {
            msg_id: mock_msg_id(),
            block_number: 1000,
            data: mock_log_data(500_000, 17000, 1),
        };
        let event = decoder.decode(raw).unwrap();
        let chain_root = [0xAA; 32];
        let w1 = decoder.to_witness(&event, chain_root).unwrap();
        let w2 = decoder.to_witness(&event, chain_root).unwrap();
        // Same event must always produce the same nullifier
        assert_eq!(w1.nullifier, w2.nullifier);
        // Nullifier must be non-zero
        assert_ne!(w1.nullifier, [0u8; 32]);
        // chain_root must be carried through
        assert_eq!(w1.chain_root, chain_root);
    }

    #[test]
    fn test_compute_nullifier_matches_witness() {
        let decoder = test_decoder();
        let raw = RawEvent {
            msg_id: mock_msg_id(),
            block_number: 1000,
            data: mock_log_data(500_000, 17000, 1),
        };
        let event = decoder.decode(raw).unwrap();
        let nullifier = decoder.compute_nullifier(&event).unwrap();
        let witness = decoder.to_witness(&event, [0u8; 32]).unwrap();
        // Standalone nullifier must agree with the witness — otherwise the
        // relayer's replay check would reference a different value than
        // the one the circuit proves.
        assert_eq!(nullifier, witness.nullifier);
    }

    #[test]
    fn test_decode_rejects_short_data() {
        let decoder = test_decoder();
        let raw = RawEvent {
            msg_id: mock_msg_id(),
            block_number: 1,
            data: vec![0u8; 100], // too short
        };
        assert!(decoder.decode(raw).is_err());
    }

    #[test]
    fn test_decode_rejects_short_msg_id() {
        let decoder = test_decoder();
        let raw = RawEvent {
            msg_id: vec![0u8; 10], // too short
            block_number: 1,
            data: mock_log_data(1, 1, 1),
        };
        assert!(decoder.decode(raw).is_err());
    }
}