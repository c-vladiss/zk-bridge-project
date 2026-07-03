use crate::BridgeError;

/// A chain state transition that can be folded by an IVC folding scheme.
///
/// Implementors define what constitutes a valid block header
/// transition for a specific source chain. The framework wraps
/// this in ChainFCircuit to produce a Sonobe-compatible FCircuit
/// without the developer ever touching arkworks directly.
///
/// # Implementing a new source chain
///
/// 1. Define your StepInput (the fields of one block header)
/// 2. Define your StepInputVar (the in-circuit FpVar version)
/// 3. Implement step_native — native field arithmetic
/// 4. Implement step_constraints — same logic, in R1CS
/// 5. Wrap with ChainFCircuit and hand to ChainProver
///
/// See circuits/src/ethereum/chain.rs for the reference implementation.
pub trait ChainCircuit: Clone + Send + Sync + std::fmt::Debug {
    /// The field this circuit operates over.
    /// For Ethereum: ark_bn254::Fr (EVM pairing-friendly)
    type Field: ark_ff::PrimeField;

    /// Native (out-of-circuit) input for one folding step.
    /// Constructed by the relayer from a raw RPC block header.
    type StepInput: Clone + Send + Sync + Default + std::fmt::Debug;

    /// In-circuit version of StepInput — FpVar wrappers.
    /// Must implement AllocVar so Sonobe can allocate witnesses.
    type StepInputVar: Clone
        + std::fmt::Debug
        + ark_r1cs_std::alloc::AllocVar<Self::StepInput, Self::Field>;

    /// Number of field elements in the state vector z.
    fn state_len(&self) -> usize;

    /// The initial state z_0 for this chain.
    /// For Ethereum: [genesis_block_number, genesis_header_hash, initial_root]
    /// Encoded as field elements.
    fn initial_state(&self) -> Vec<Self::Field>;

    /// Validate a step input against the current state before passing it
    /// to the prover. Called by `ChainProver` before each folding step.
    ///
    /// Implementors should reject any input that `step_native` would also
    /// reject — checks that depend on the previous state (e.g. `chain_root`
    /// derivation) are why `z_i` is passed in.
    fn validate_input(
        &self,
        z_i: &[Self::Field],
        input: &Self::StepInput,
    ) -> Result<(), BridgeError>;

    /// Native computation of the next state — no constraints.
    /// Called by the prover to compute witness values.
    /// Must mirror step_constraints exactly.
    fn step_native(
        &self,
        z_i: &[Self::Field],
        input: &Self::StepInput,
    ) -> Result<Vec<Self::Field>, BridgeError>;

    /// In-circuit constraints for the next state.
    /// Must mirror step_native exactly — same logic, in R1CS.
    fn step_constraints(
        &self,
        cs: ark_relations::gr1cs::ConstraintSystemRef<Self::Field>,
        z_i: &[ark_r1cs_std::fields::fp::FpVar<Self::Field>],
        input: &Self::StepInputVar,
    ) -> Result<Vec<ark_r1cs_std::fields::fp::FpVar<Self::Field>>, ark_relations::gr1cs::SynthesisError>;
}