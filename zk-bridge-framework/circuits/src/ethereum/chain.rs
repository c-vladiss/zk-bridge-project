use ark_crypto_primitives::sponge::{
    poseidon::{
        constraints::PoseidonSpongeVar,
        PoseidonConfig, PoseidonSponge,
    },
    constraints::CryptographicSpongeVar,
    Absorb, CryptographicSponge,
};
use ark_ff::PrimeField;
use ark_r1cs_std::{fields::fp::FpVar, prelude::*};
use ark_relations::gr1cs::{ConstraintSystemRef, SynthesisError};
use framework::{
    circuit::ChainCircuit,
    relayer::{input_builder::ChainInputBuilder, source::RawHeader},
    BridgeError,
};

// ── GenesisHeader ─────────────────────────────────────────────────────────────

/// Anchor commitment for the chain accumulator.
///
/// Pins `BlockHeaderCircuit::initial_state` to a specific starting
/// state instead of the all-zero default. Without this, a relayer
/// could fold any well-formed pseudo-chain beginning at block 1 and
/// the destination would accept it — the IVC has no notion of "the
/// real Ethereum chain", only "a chain whose folding constraints hold".
///
/// The deployer chooses a `GenesisHeader` once at circuit build time
/// (typically the block at which `BridgeSource.sol` was deployed —
/// anything earlier is irrelevant). The same values are configured on
/// `BridgeDest.sol`'s immutables, so the on-chain verifier checks that
/// `chainPubSignals[z0…]` matches the deployer's choice.
///
/// Changing the genesis requires regenerating the verifier and
/// redeploying `BridgeDest` — that's deliberate.
#[derive(Clone, Debug)]
pub struct GenesisHeader<F: PrimeField> {
    pub block_number: F,
    pub header_hash:  F,
    pub chain_root:   F,
}

impl<F: PrimeField> Default for GenesisHeader<F> {
    fn default() -> Self {
        Self {
            block_number: F::zero(),
            header_hash:  F::zero(),
            chain_root:   F::zero(),
        }
    }
}

impl<F: PrimeField> GenesisHeader<F> {
    /// Build a `GenesisHeader<Fr>` from raw Ethereum-flavoured bytes
    /// the relayer would obtain from its source RPC.
    ///
    /// - `block_number` is the genesis block number.
    /// - `header_hash`  is the commitment Poseidon(bn, parent, state_root)
    ///                  the deployer pre-computed for the genesis block.
    /// - `chain_root`   is the initial chain accumulator — typically
    ///                  `Poseidon(F::zero(), header_hash)` so the
    ///                  recursive `chain_root` recurrence holds at step 1.
    pub fn from_le_bytes(
        block_number: u64,
        header_hash:  [u8; 32],
        chain_root:   [u8; 32],
    ) -> Self {
        Self {
            block_number: F::from(block_number),
            header_hash:  F::from_le_bytes_mod_order(&header_hash),
            chain_root:   F::from_le_bytes_mod_order(&chain_root),
        }
    }
}

// ── BlockHeaderCircuit ────────────────────────────────────────────────────────

/// Ethereum block header folding circuit.
///
/// Implements ChainCircuit — passed to ChainFCircuit adapter
/// before being handed to Sonobe. Never implements FCircuit directly.
///
/// State vector z = [block_number, header_hash, chain_root]
///   z[0]  block_number  — strictly incrementing
///   z[1]  header_hash   — Poseidon(block_number, parent_hash, state_root)
///   z[2]  chain_root    — Poseidon(prev_chain_root, header_hash)
///
/// `genesis` pins z_0. The first folded step then constrains
/// `block_number = genesis.block_number + 1` and
/// `parent_hash = genesis.header_hash` — so an IVC built against this
/// circuit can only attest to chains whose ancestry includes the
/// deployer-chosen anchor.
#[derive(Debug)]
pub struct BlockHeaderCircuit<F: PrimeField> {
    pub poseidon_config: PoseidonConfig<F>,
    pub genesis: GenesisHeader<F>,
}

impl<F: PrimeField> BlockHeaderCircuit<F> {
    pub fn new(poseidon_config: PoseidonConfig<F>, genesis: GenesisHeader<F>) -> Self {
        Self { poseidon_config, genesis }
    }
}

impl<F: PrimeField + Absorb> BlockHeaderCircuit<F> {
    /// Build the next folding-step input from the current accumulator
    /// state `z_i` and the new block's `state_root`.
    ///
    /// Computes the Poseidon `header_hash` and `chain_root` exactly as
    /// [`ChainCircuit::step_native`] expects, so the result always
    /// satisfies [`ChainCircuit::validate_input`]. The relayer calls this
    /// to turn a fetched block header into a fold step — `parent_hash` is
    /// taken from `z_i[1]` (the previous Poseidon header hash), not the
    /// block's real Ethereum parent hash, matching Constraint 2.
    ///
    /// `state_root_bytes` is the block's raw state root (little-endian
    /// reduced into the field); taking bytes here keeps the relayer free
    /// of any direct arkworks dependency.
    pub fn build_step_input(&self, z_i: &[F], state_root_bytes: &[u8]) -> BlockHeaderInputs<F> {
        let new_block_number = z_i[0] + F::one();
        let parent_hash = z_i[1];
        let state_root = F::from_le_bytes_mod_order(state_root_bytes);

        let mut header_sponge = PoseidonSponge::new(&self.poseidon_config);
        header_sponge.absorb(&new_block_number);
        header_sponge.absorb(&parent_hash);
        header_sponge.absorb(&state_root);
        let new_header_hash: F = header_sponge.squeeze_field_elements(1)[0];

        let mut root_sponge = PoseidonSponge::new(&self.poseidon_config);
        root_sponge.absorb(&z_i[2]);
        root_sponge.absorb(&new_header_hash);
        let new_chain_root: F = root_sponge.squeeze_field_elements(1)[0];

        BlockHeaderInputs {
            new_block_number,
            parent_hash,
            state_root,
            new_header_hash,
            new_chain_root,
        }
    }
}

impl<F: PrimeField> Clone for BlockHeaderCircuit<F> {
    fn clone(&self) -> Self {
        Self {
            poseidon_config: self.poseidon_config.clone(),
            genesis: self.genesis.clone(),
        }
    }
}

// ── BlockHeaderInputs ─────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct BlockHeaderInputs<F: PrimeField> {
    pub new_block_number: F,
    pub parent_hash: F,
    pub state_root: F,
    /// Poseidon(new_block_number, parent_hash, state_root)
    /// Computed by step_native, verified in-circuit via Constraint 3
    pub new_header_hash: F,
    /// Poseidon(prev_chain_root, new_header_hash)
    /// Computed by step_native, verified in-circuit via Constraint 4
    pub new_chain_root: F,
}

impl<F: PrimeField> Default for BlockHeaderInputs<F> {
    fn default() -> Self {
        Self {
            new_block_number: F::zero(),
            parent_hash: F::zero(),
            state_root: F::zero(),
            new_header_hash: F::zero(),
            new_chain_root: F::zero(),
        }
    }
}

// ── BlockHeaderInputsVar ──────────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct BlockHeaderInputsVar<F: PrimeField> {
    pub new_block_number: FpVar<F>,
    pub parent_hash: FpVar<F>,
    pub state_root: FpVar<F>,
    pub new_header_hash: FpVar<F>,
    pub new_chain_root: FpVar<F>,
}

impl<F: PrimeField> Default for BlockHeaderInputsVar<F> {
    fn default() -> Self {
        Self {
            new_block_number: FpVar::zero(),
            parent_hash: FpVar::zero(),
            state_root: FpVar::zero(),
            new_header_hash: FpVar::zero(),
            new_chain_root: FpVar::zero(),
        }
    }
}

impl<F: PrimeField> AllocVar<BlockHeaderInputs<F>, F> for BlockHeaderInputsVar<F> {
    fn new_variable<T: std::borrow::Borrow<BlockHeaderInputs<F>>>(
        cs: impl Into<ark_relations::gr1cs::Namespace<F>>,
        f: impl FnOnce() -> Result<T, SynthesisError>,
        mode: AllocationMode,
    ) -> Result<Self, SynthesisError> {
        let ns = cs.into();
        let cs = ns.cs();
        let owned = f()?;
        let val = owned.borrow();
        Ok(Self {
            new_block_number: FpVar::new_variable(
                cs.clone(), || Ok(val.new_block_number), mode)?,
            parent_hash: FpVar::new_variable(
                cs.clone(), || Ok(val.parent_hash), mode)?,
            state_root: FpVar::new_variable(
                cs.clone(), || Ok(val.state_root), mode)?,
            new_header_hash: FpVar::new_variable(
                cs.clone(), || Ok(val.new_header_hash), mode)?,
            new_chain_root: FpVar::new_variable(
                cs, || Ok(val.new_chain_root), mode)?,
        })
    }
}

// ── ChainCircuit impl ─────────────────────────────────────────────────────────

impl<F: PrimeField + Absorb> ChainCircuit for BlockHeaderCircuit<F> {
    type Field = F;
    type StepInput = BlockHeaderInputs<F>;
    type StepInputVar = BlockHeaderInputsVar<F>;

    fn state_len(&self) -> usize { 3 }

    fn initial_state(&self) -> Vec<F> {
        vec![
            self.genesis.block_number,
            self.genesis.header_hash,
            self.genesis.chain_root,
        ]
    }

    fn validate_input(
        &self,
        z_i: &[F],
        input: &Self::StepInput,
    ) -> Result<(), BridgeError> {
        if z_i.len() != self.state_len() {
            return Err(BridgeError::Circuit(format!(
                "expected state length {}, got {}",
                self.state_len(),
                z_i.len(),
            )));
        }
        if input.new_block_number == F::zero() {
            return Err(BridgeError::Circuit(
                "block number zero is not a valid step input".into(),
            ));
        }

        // Block number must strictly succeed the previous one.
        let expected_number = z_i[0] + F::one();
        if input.new_block_number != expected_number {
            return Err(BridgeError::Circuit(
                "new_block_number is not prev + 1".into(),
            ));
        }

        // Parent hash must match the previously folded header hash.
        if input.parent_hash != z_i[1] {
            return Err(BridgeError::Circuit(
                "parent_hash does not match previous header_hash in z_i".into(),
            ));
        }

        // new_header_hash = Poseidon(block_number, parent_hash, state_root)
        let mut sponge = PoseidonSponge::new(&self.poseidon_config);
        sponge.absorb(&input.new_block_number);
        sponge.absorb(&input.parent_hash);
        sponge.absorb(&input.state_root);
        let expected_header_hash: F = sponge.squeeze_field_elements(1)[0];
        if expected_header_hash != input.new_header_hash {
            return Err(BridgeError::Circuit(
                "new_header_hash does not match Poseidon(bn, parent, state_root)".into(),
            ));
        }

        // new_chain_root = Poseidon(prev_chain_root, new_header_hash)
        let mut sponge2 = PoseidonSponge::new(&self.poseidon_config);
        sponge2.absorb(&z_i[2]);
        sponge2.absorb(&input.new_header_hash);
        let expected_chain_root: F = sponge2.squeeze_field_elements(1)[0];
        if expected_chain_root != input.new_chain_root {
            return Err(BridgeError::Circuit(
                "new_chain_root does not match Poseidon(prev_chain_root, header_hash)".into(),
            ));
        }

        Ok(())
    }

    fn step_native(
        &self,
        z_i: &[F],
        ext: &BlockHeaderInputs<F>,
    ) -> Result<Vec<F>, BridgeError> {
        // header_hash = Poseidon(block_number, parent_hash, state_root)
        let mut sponge = PoseidonSponge::new(&self.poseidon_config);
        sponge.absorb(&ext.new_block_number);
        sponge.absorb(&ext.parent_hash);
        sponge.absorb(&ext.state_root);
        let header_hash: F = sponge.squeeze_field_elements(1)[0];

        if header_hash != ext.new_header_hash {
            return Err(BridgeError::Circuit(
                "new_header_hash mismatch — check relayer input construction".into(),
            ));
        }

        // chain_root = Poseidon(prev_chain_root, header_hash)
        let mut sponge2 = PoseidonSponge::new(&self.poseidon_config);
        sponge2.absorb(&z_i[2]);
        sponge2.absorb(&header_hash);
        let chain_root: F = sponge2.squeeze_field_elements(1)[0];

        if chain_root != ext.new_chain_root {
            return Err(BridgeError::Circuit(
                "new_chain_root mismatch — check relayer input construction".into(),
            ));
        }

        Ok(vec![ext.new_block_number, header_hash, chain_root])
    }

    fn step_constraints(
        &self,
        cs: ConstraintSystemRef<F>,
        z_i: &[FpVar<F>],
        ext: &BlockHeaderInputsVar<F>,
    ) -> Result<Vec<FpVar<F>>, SynthesisError> {
        // Constraint 1: block number = prev + 1
        let expected_number = &z_i[0] + FpVar::constant(F::one());
        ext.new_block_number.enforce_equal(&expected_number)?;

        // Constraint 2: parent hash = prev header hash
        ext.parent_hash.enforce_equal(&z_i[1])?;

        // Constraint 3: header_hash = Poseidon(block_num, parent_hash, state_root)
        let mut header_sponge = PoseidonSpongeVar::new(cs.clone(), &self.poseidon_config);
        header_sponge.absorb(&ext.new_block_number)?;
        header_sponge.absorb(&ext.parent_hash)?;
        header_sponge.absorb(&ext.state_root)?;
        let computed_header_hash = header_sponge.squeeze_field_elements(1)?;
        computed_header_hash[0].enforce_equal(&ext.new_header_hash)?;

        // Constraint 4: chain_root = Poseidon(prev_chain_root, header_hash)
        let mut root_sponge = PoseidonSpongeVar::new(cs, &self.poseidon_config);
        root_sponge.absorb(&z_i[2])?;
        root_sponge.absorb(&ext.new_header_hash)?;
        let computed_chain_root = root_sponge.squeeze_field_elements(1)?;
        computed_chain_root[0].enforce_equal(&ext.new_chain_root)?;

        Ok(vec![
            ext.new_block_number.clone(),
            ext.new_header_hash.clone(),
            ext.new_chain_root.clone(),
        ])
    }
}

// ── EthereumChainInputBuilder ─────────────────────────────────────────────────

/// Ethereum-source implementation of
/// [`framework::relayer::ChainInputBuilder`].
///
/// Pure delegation to [`BlockHeaderCircuit::build_step_input`] — feeds
/// the block's raw `state_root` bytes (the only real per-block input
/// the circuit constrains) into the Poseidon `header_hash` /
/// `chain_root` recurrence. The relayer pipeline never names BN254 or
/// any arkworks type; it just hands this builder a `&RawHeader` and the
/// current accumulator state.
#[derive(Clone)]
pub struct EthereumChainInputBuilder<F: PrimeField + Absorb> {
    pub circuit: BlockHeaderCircuit<F>,
}

impl<F: PrimeField + Absorb> EthereumChainInputBuilder<F> {
    pub fn new(circuit: BlockHeaderCircuit<F>) -> Self {
        Self { circuit }
    }
}

impl<F: PrimeField + Absorb> ChainInputBuilder<BlockHeaderCircuit<F>>
    for EthereumChainInputBuilder<F>
{
    fn build_input(
        &self,
        z_i: &[F],
        header: &RawHeader,
    ) -> Result<BlockHeaderInputs<F>, BridgeError> {
        Ok(self.circuit.build_step_input(z_i, &header.state_root))
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ethereum::poseidon_config;
    use ark_bn254::Fr as BnFr;
    use ark_relations::gr1cs::ConstraintSystem;

    /// Build a circuit anchored at a fixed genesis and return the
    /// corresponding `z_i = [block_number, header_hash, chain_root]` so
    /// the four constraints have something concrete to chain off.
    fn sample_circuit_and_state() -> (BlockHeaderCircuit<BnFr>, Vec<BnFr>) {
        let config = poseidon_config();
        let genesis = GenesisHeader {
            block_number: BnFr::from(99u64),
            header_hash:  BnFr::from(0xABCDu64),
            chain_root:   BnFr::from(0u64),
        };
        let z = vec![genesis.block_number, genesis.header_hash, genesis.chain_root];
        let circuit = BlockHeaderCircuit::new(config, genesis);
        (circuit, z)
    }

    /// Allocate `z_i` and `input` into a fresh `ConstraintSystem`, run
    /// `step_constraints`, and report whether the resulting R1CS is
    /// satisfied. Shared between the positive case (which expects
    /// `true`) and each negative case (which tampers with one field and
    /// expects `false`).
    fn run_step_constraints(
        circuit: &BlockHeaderCircuit<BnFr>,
        z_i: &[BnFr],
        input: &BlockHeaderInputs<BnFr>,
    ) -> bool {
        let cs = ConstraintSystem::<BnFr>::new_ref();
        let z_vars: Vec<FpVar<BnFr>> = z_i
            .iter()
            .map(|v| FpVar::new_witness(cs.clone(), || Ok(*v)).unwrap())
            .collect();
        let input_var =
            BlockHeaderInputsVar::<BnFr>::new_witness(cs.clone(), || Ok(input.clone()))
                .unwrap();
        circuit
            .step_constraints(cs.clone(), &z_vars, &input_var)
            .expect("step_constraints");
        cs.is_satisfied().unwrap()
    }

    /// **Positive:** a valid `BlockHeaderInputs` (built by `build_step_input`
    /// — i.e. native and in-circuit see the same Poseidon outputs) must
    /// satisfy all four constraints.
    #[test]
    fn step_constraints_satisfied_for_valid_input() {
        let (circuit, z) = sample_circuit_and_state();
        let state_root = [0x11u8; 32];
        let input = circuit.build_step_input(&z, &state_root);
        assert!(
            run_step_constraints(&circuit, &z, &input),
            "valid input must satisfy R1CS"
        );
    }

    /// **Constraint 1:** `new_block_number == prev + 1`. Bumping by 2
    /// breaks this directly (and Constraint 3, since the Poseidon
    /// header_hash now disagrees) — `cs.is_satisfied` must return false.
    #[test]
    fn step_constraints_reject_block_number_off_by_one() {
        let (circuit, z) = sample_circuit_and_state();
        let state_root = [0x11u8; 32];
        let mut input = circuit.build_step_input(&z, &state_root);
        input.new_block_number = z[0] + BnFr::from(2u64);
        assert!(
            !run_step_constraints(&circuit, &z, &input),
            "off-by-one block number must violate Constraint 1"
        );
    }

    /// **Constraint 2:** `parent_hash == prev header_hash (z[1])`. The
    /// circuit's "parent_hash" is the previous Poseidon commitment, not
    /// the real Ethereum parent hash; any other value fails.
    #[test]
    fn step_constraints_reject_wrong_parent_hash() {
        let (circuit, z) = sample_circuit_and_state();
        let state_root = [0x11u8; 32];
        let mut input = circuit.build_step_input(&z, &state_root);
        input.parent_hash = BnFr::from(0xDEADu64);
        assert!(
            !run_step_constraints(&circuit, &z, &input),
            "wrong parent_hash must violate Constraint 2"
        );
    }

    /// **Constraint 3:** `new_header_hash == Poseidon(bn, parent, state_root)`.
    /// Replacing it with an arbitrary value breaks the in-circuit
    /// Poseidon equality check.
    #[test]
    fn step_constraints_reject_wrong_header_hash() {
        let (circuit, z) = sample_circuit_and_state();
        let state_root = [0x11u8; 32];
        let mut input = circuit.build_step_input(&z, &state_root);
        input.new_header_hash = BnFr::from(0xDEADu64);
        assert!(
            !run_step_constraints(&circuit, &z, &input),
            "wrong header_hash must violate Constraint 3"
        );
    }

    /// **Constraint 4:** `new_chain_root == Poseidon(prev_chain_root, new_header_hash)`.
    /// Tampering with chain_root alone fails the accumulator recurrence.
    /// This is what the destination contract ultimately binds π_event to.
    #[test]
    fn step_constraints_reject_wrong_chain_root() {
        let (circuit, z) = sample_circuit_and_state();
        let state_root = [0x11u8; 32];
        let mut input = circuit.build_step_input(&z, &state_root);
        input.new_chain_root = BnFr::from(0xDEADu64);
        assert!(
            !run_step_constraints(&circuit, &z, &input),
            "wrong chain_root must violate Constraint 4"
        );
    }
}