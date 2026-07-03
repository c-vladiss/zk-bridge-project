pub mod chain;
pub mod event;
pub mod decoder;
pub mod prover;

pub use chain::BlockHeaderCircuit;
pub use chain::BlockHeaderInputs;
pub use chain::GenesisHeader;
pub use event::EthEventCircuit;
pub use event::EthEventPublicInputs;
pub use decoder::EthereumEventDecoder;
pub use prover::SonobeChainProver;

use ark_bn254::Fr;
use ark_crypto_primitives::sponge::poseidon::{find_poseidon_ark_and_mds, PoseidonConfig};

// ── Poseidon parameters ───────────────────────────────────────────────────────
//
// Single source of truth for the Poseidon hash parameters used by the
// Ethereum chain/event circuits and by `EthereumEventDecoder` when it
// computes the off-circuit nullifier.
//
// If two call sites disagreed on these magic numbers, the off-circuit
// nullifier in `Witness::nullifier` would not match the in-circuit
// constraint and the on-chain verifier would silently reject every proof.
//
//   full_rounds = 8, partial_rounds = 31, alpha = 17, rate = 2, capacity = 1
//   prime_bits  = 254 (BN254 Fr modulus), security ≈ 128 bits

const POSEIDON_FULL_ROUNDS: usize = 8;
const POSEIDON_PARTIAL_ROUNDS: usize = 31;
const POSEIDON_ALPHA: u64 = 17;
const POSEIDON_RATE: usize = 2;
const POSEIDON_CAPACITY: usize = 1;
const POSEIDON_PRIME_BITS: u64 = 254;

/// Canonical Poseidon configuration for the Ethereum bridge circuits.
///
/// Used by `BlockHeaderCircuit`, `EthEventCircuit`, and
/// `EthereumEventDecoder`. Constructed by deriving the ark/MDS matrix
/// from a fixed seed so every call returns identical parameters.
pub fn poseidon_config() -> PoseidonConfig<Fr> {
    let (ark, mds) = find_poseidon_ark_and_mds::<Fr>(
        POSEIDON_PRIME_BITS,
        POSEIDON_RATE,
        POSEIDON_FULL_ROUNDS as u64,
        POSEIDON_PARTIAL_ROUNDS as u64,
        0,
    );
    PoseidonConfig::new(
        POSEIDON_FULL_ROUNDS,
        POSEIDON_PARTIAL_ROUNDS,
        POSEIDON_ALPHA,
        mds,
        ark,
        POSEIDON_RATE,
        POSEIDON_CAPACITY,
    )
}