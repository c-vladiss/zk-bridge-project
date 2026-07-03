//! Concrete `ChainProver` over Sonobe's Nova folding scheme (co-fold).
//!
//! Wires the **unified step circuit** ([`ChainFCircuit`] over
//! [`BlockHeaderCircuit`] + [`EthEventCircuit`]) into Nova + the Groth16
//! EVM decider on the BN254 / Grumpkin curve cycle. `setup` runs the
//! (expensive) Nova and Decider preprocessing once, `prover_step` folds
//! one block header, `fold_event` folds the final event step into the *same*
//! accumulator, and `finalize` runs the single Groth16 decider and returns the
//! compressed proof + public inputs in framework `RawProof` form.
//!
//! ## Folding scheme: Nova (not HyperNova)
//!
//! The thesis target is HyperNova multi-folding over CCS, but Sonobe ships an
//! on-chain (Solidity) decider verifier **only for the Nova CycleFold decider**
//! — there is no HyperNova Solidity generator in any release. Since the bridge
//! needs an EVM-verifiable proof and the co-fold design is folding-scheme
//! agnostic (the unified step circuit, `fold_event`, state layout, and the
//! universal-KZG-SRS + one-Groth16-decider trusted-setup story are identical),
//! the deployable prototype folds with **Nova**. Migrating to HyperNova/CCS is
//! future work (and unavoidable anyway for non-EVM targets like Solana, which
//! need a hand-written verifier regardless).
//!
//! ## Co-fold model
//!
//! There is no separate event prover and no separate event proof. The unified
//! circuit's state vector is
//! `z = [block_number, header_hash, chain_root, nullifier, dest_chain_id,
//! amount_lo, amount_hi, recipient, token, block_number_evt]` (len 10). Block
//! headers fold the chain portion `z[0..3]`; the final event step fills the
//! event slots `z[3..10]` and binds `chain_root` (`z[2]`) in-circuit. Because
//! the step relation is uniform across steps, every step also evaluates the
//! *other* branch against a self-consistent dummy input (discarded by the
//! in-circuit select); this prover constructs those dummies.
//!
//! ## Public inputs layout
//!
//! `RawProof::public_inputs` is `[i, z_0 (10), z_N (10)]` — the fold-step
//! count followed by the initial and final unified state vectors, each a
//! 32-byte little-endian field element (21 total). The decider surfaces
//! `z_N`, which carries both the chain `chain_root` (`z_N[2]`) and the seven
//! event public fields (`z_N[3..10]`), so the encoder reads every value
//! `BridgeDest.sol` checks straight out of the single proof.
//!
//! ## Proof bytes layout
//!
//! `RawProof::proof_bytes` is the [`EVM_PROOF_WORDS`]-word (`= 25`) Nova-CycleFold
//! decider proof in the exact `uint256[25]` big-endian wire form the generated
//! `NovaDecider` Solidity verifier consumes (≈800 bytes), produced by reusing
//! Sonobe's `prepare_calldata_for_nova_cyclefold_verifier`. The deployable
//! Solidity verifier itself is emitted by
//! [`SonobeChainProver::render_solidity_verifier`].

use ark_bn254::{Bn254, Fr as BnFr, G1Projective as G1};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::Groth16;
use ark_grumpkin::Projective as G2;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::rand::rngs::OsRng;

use std::path::Path;

use folding_schemes::{
    commitment::{kzg::KZG, pedersen::Pedersen, CommitmentScheme},
    folding::nova::{decider_eth::Decider as DeciderEth, Nova, PreprocessorParam},
    frontend::FCircuit,
    Decider as DeciderTrait, FoldingScheme,
};
use solidity_verifiers::{
    calldata::{prepare_calldata_for_nova_cyclefold_verifier, NovaVerificationMode},
    get_decider_template_for_cyclefold_decider, NovaCycleFoldVerifierKey,
};

use framework::circuit::ChainCircuit;
use framework::prover::ChainProver;
use framework::types::{RawProof, Witness};
use framework::BridgeError;

use crate::adapter::chain::{ChainFCircuit, UnifiedExternalInputs};
use crate::ethereum::chain::BlockHeaderCircuit;
use crate::ethereum::event::EthEventCircuit;

// ── Wire-format constants ─────────────────────────────────────────────────────

/// Length of the chain portion of the unified state: `[bn, hh, cr]`.
pub const CHAIN_STATE_LEN: usize = 3;

/// Full unified state length: chain portion + the seven event slots.
pub const UNIFIED_STATE_LEN: usize = 10;

/// Number of `uint256` words in the Nova-CycleFold decider proof consumed by
/// the generated `NovaDecider.verifyOpaqueNovaProofWithInputs(...)` Solidity
/// verifier: `U_i.cmW(2), U_i.cmE(2), u_i.cmW(2), cmT(2), r(1), pA(2), pB(4),
/// pC(2), challenge_W/E + eval_W/E(4), kzg_proof_W(2), kzg_proof_E(2)`.
pub const EVM_PROOF_WORDS: usize = 25;

// ── Type aliases for the BN254/Grumpkin instantiation ─────────────────────────

/// Unified step circuit at `F = ark_bn254::Fr`.
pub type UnifiedFC = ChainFCircuit<BlockHeaderCircuit<BnFr>, EthEventCircuit>;

/// Sonobe Nova folding scheme over BN254 / Grumpkin, KZG / Pedersen
/// commitments, no zero-knowledge IVC.
///
/// Nova (folding relaxed R1CS via NIFS) is used rather than HyperNova because
/// Sonobe ships an on-chain (Solidity) decider verifier only for the Nova
/// CycleFold decider — see the module docs. The co-fold design is identical
/// either way; only the folding scheme changes.
pub type ChainNova = Nova<G1, G2, UnifiedFC, KZG<'static, Bn254>, Pedersen<G2>, false>;

/// EVM-targeted Groth16 decider over the same parameters.
pub type ChainDecider = DeciderEth<
    G1,
    G2,
    UnifiedFC,
    KZG<'static, Bn254>,
    Pedersen<G2>,
    Groth16<Bn254>,
    ChainNova,
>;

type DeciderProverParam =
    <ChainDecider as DeciderTrait<G1, G2, UnifiedFC, ChainNova>>::ProverParam;
type DeciderVerifierParam =
    <ChainDecider as DeciderTrait<G1, G2, UnifiedFC, ChainNova>>::VerifierParam;
type DeciderProof = <ChainDecider as DeciderTrait<G1, G2, UnifiedFC, ChainNova>>::Proof;

/// Nova preprocessing output: the `(ProverParam, VerifierParam)` pair returned
/// by `ChainNova::preprocess`. `init` borrows it to start the folding scheme,
/// and the decider preprocessing consumes a clone.
type NovaParams = (
    <ChainNova as FoldingScheme<G1, G2, UnifiedFC>>::ProverParam,
    <ChainNova as FoldingScheme<G1, G2, UnifiedFC>>::VerifierParam,
);

/// Commitment-scheme verifier params on each curve of the cycle. Nova's
/// `VerifierParams` is intentionally NOT `CanonicalDeserialize` (it carries the
/// R1CS, which is re-derived from the circuit), so on [`load`](SonobeChainProver::load)
/// we deserialise just these two CS verifier params and rebuild `VerifierParams`
/// via a `preprocess` that reuses the (deserialised) CS params — skipping the
/// expensive SRS / Pedersen-basis generation.
type Cs1VerifierParams = <KZG<'static, Bn254> as CommitmentScheme<G1, false>>::VerifierParams;
type Cs2VerifierParams = <Pedersen<G2> as CommitmentScheme<G2, false>>::VerifierParams;

/// Filenames of the serialized one-time setup-ceremony parameters, written by
/// [`SonobeChainProver::save_params`] and read by [`SonobeChainProver::load`].
const NOVA_PP_FILE: &str = "nova_pp.bin"; // ProverParams (poseidon_config + cs_pp + cf_cs_pp)
const CS_VP_FILE: &str = "cs_vp.bin"; // KZG (C1) verifier params
const CF_CS_VP_FILE: &str = "cf_cs_vp.bin"; // Pedersen (C2) verifier params
const DECIDER_PP_FILE: &str = "decider_pp.bin";
const DECIDER_VP_FILE: &str = "decider_vp.bin";

// ── SonobeChainProver ─────────────────────────────────────────────────────────

/// Concrete `ChainProver` driven by Sonobe Nova + the Groth16 EVM decider.
///
/// Constructed via [`SonobeChainProver::setup`], which runs the Nova and
/// Decider preprocessing — both expensive (seconds to minutes); in production
/// a deployment performs setup once and serialises the params.
pub struct SonobeChainProver {
    nova: ChainNova,
    decider_pp: DeciderProverParam,
    /// Retained for native decider verification (tests) and on-chain verifier
    /// generation ([`render_solidity_verifier`](Self::render_solidity_verifier)).
    decider_vp: DeciderVerifierParam,
    /// Kept to build the inactive-branch dummy header transition each step.
    chain: BlockHeaderCircuit<BnFr>,
    /// Precomputed self-consistent dummy nullifier `Poseidon(0,0,0,0,0,0)`,
    /// so the dummy event witness folded on header steps satisfies the event
    /// relation (its output is discarded by the unified circuit's select).
    dummy_nullifier: [u8; 32],
    step: usize,
}

impl SonobeChainProver {
    /// Run Nova + Decider preprocessing and initialise the folding scheme
    /// at the unified genesis state.
    ///
    /// This is the **one-time setup ceremony**: its `decider_pp` is what proves
    /// and its `decider_vp` is what [`render_solidity_verifier`](Self::render_solidity_verifier)
    /// turns into the deployed verifier. Re-running it draws fresh randomness
    /// and yields a *different* verifying key, so a deployed relayer must
    /// [`load`](Self::load) the saved params instead of calling `setup` again.
    pub fn setup(
        chain: BlockHeaderCircuit<BnFr>,
        event: EthEventCircuit,
    ) -> Result<Self, BridgeError> {
        let (nova_params, decider_pp, decider_vp) = Self::generate_params(&chain, &event)?;
        Self::from_params(chain, event, nova_params, decider_pp, decider_vp)
    }

    /// Run the expensive Nova + Decider preprocessing and return the raw
    /// parameters, without building a prover. Used by the param-generation step
    /// so the params can be serialised ([`save_params`](Self::save_params)) and
    /// the matching verifier rendered, once.
    pub fn generate_params(
        chain: &BlockHeaderCircuit<BnFr>,
        event: &EthEventCircuit,
    ) -> Result<(NovaParams, DeciderProverParam, DeciderVerifierParam), BridgeError> {
        let poseidon_config = chain.poseidon_config.clone();
        let f_circuit = UnifiedFC::new(chain.clone(), event.clone());
        let mut rng = OsRng;

        let prep_param = PreprocessorParam::new(poseidon_config, f_circuit.clone());
        let nova_params = ChainNova::preprocess(&mut rng, &prep_param)
            .map_err(|e| BridgeError::Proving(format!("Nova preprocess: {e}")))?;

        let (decider_pp, decider_vp) =
            ChainDecider::preprocess(&mut rng, (nova_params.clone(), f_circuit.state_len()))
                .map_err(|e| BridgeError::Proving(format!("Decider preprocess: {e}")))?;

        Ok((nova_params, decider_pp, decider_vp))
    }

    /// Build a prover from already-computed parameters (cheap: only `init`,
    /// which seeds the folding scheme at the unified genesis state). Shared by
    /// [`setup`](Self::setup) and [`load`](Self::load).
    fn from_params(
        chain: BlockHeaderCircuit<BnFr>,
        event: EthEventCircuit,
        nova_params: NovaParams,
        decider_pp: DeciderProverParam,
        decider_vp: DeciderVerifierParam,
    ) -> Result<Self, BridgeError> {
        let f_circuit = UnifiedFC::new(chain.clone(), event.clone());

        // Unified initial state: chain genesis + zeroed event slots.
        let mut z_0 = chain.initial_state();
        z_0.resize(f_circuit.state_len(), BnFr::from(0u64));

        let nova = ChainNova::init(&nova_params, f_circuit, z_0)
            .map_err(|e| BridgeError::Proving(format!("Nova init: {e}")))?;

        // Dummy nullifier = Poseidon over an all-zero preimage.
        let z = BnFr::from(0u64);
        let dummy_nullifier_fr = event.compute_nullifier(z, z, z, z, z, z);

        Ok(Self {
            nova,
            decider_pp,
            decider_vp,
            chain,
            dummy_nullifier: Self::fr_to_le_bytes(dummy_nullifier_fr),
            step: 0,
        })
    }

    /// Serialise the one-time setup-ceremony parameters into `dir` (created if
    /// absent). These are the matched pair of the deployed `NovaDecider`
    /// verifier; the relayer image bakes them in and [`load`](Self::load)s them
    /// at boot instead of re-running [`setup`](Self::setup).
    ///
    /// Stores the Nova `ProverParams` (which round-trips) plus the two
    /// commitment-scheme *verifier* params (the only fields of the
    /// non-deserialisable `VerifierParams` not already inside `ProverParams`),
    /// plus the decider prover/verifier params.
    pub fn save_params(
        dir: &Path,
        nova_params: &NovaParams,
        decider_pp: &DeciderProverParam,
        decider_vp: &DeciderVerifierParam,
    ) -> Result<(), BridgeError> {
        std::fs::create_dir_all(dir)
            .map_err(|e| BridgeError::Proving(format!("create params dir: {e}")))?;
        let (nova_pp, nova_vp) = nova_params;
        Self::write_canonical(&dir.join(NOVA_PP_FILE), nova_pp)?;
        Self::write_canonical(&dir.join(CS_VP_FILE), &nova_vp.cs_vp)?;
        Self::write_canonical(&dir.join(CF_CS_VP_FILE), &nova_vp.cf_cs_vp)?;
        Self::write_canonical(&dir.join(DECIDER_PP_FILE), decider_pp)?;
        Self::write_canonical(&dir.join(DECIDER_VP_FILE), decider_vp)?;
        Ok(())
    }

    /// Reconstruct a prover from parameters previously written by
    /// [`save_params`](Self::save_params) into `dir`. Far cheaper than
    /// [`setup`](Self::setup): it deserialises the params and re-runs
    /// `preprocess` *reusing* the loaded commitment-scheme params, so the
    /// expensive KZG-SRS / Pedersen-basis generation is skipped (only the R1CS
    /// is re-derived). The `chain`/`event` circuits must match the ones the
    /// params were generated from (same genesis, same Poseidon config).
    pub fn load(
        chain: BlockHeaderCircuit<BnFr>,
        event: EthEventCircuit,
        dir: &Path,
    ) -> Result<Self, BridgeError> {
        let nova_params = Self::reload_nova_params(&chain, &event, dir)?;
        let decider_pp: DeciderProverParam = Self::read_canonical(&dir.join(DECIDER_PP_FILE))?;
        let decider_vp: DeciderVerifierParam = Self::read_canonical(&dir.join(DECIDER_VP_FILE))?;

        Self::from_params(chain, event, nova_params, decider_pp, decider_vp)
    }

    /// Rebuild the Nova `(ProverParam, VerifierParam)` pair from the saved files
    /// in `dir` by re-running `preprocess` with the loaded commitment-scheme
    /// params *supplied* — this reuses them instead of regenerating, so the
    /// expensive SRS / Pedersen-basis generation is skipped and only the R1CS is
    /// re-derived. Shared by [`load`](Self::load) and the `load_params_pp_hash`
    /// diagnostic, so both exercise the exact same reconstruction path.
    fn reload_nova_params(
        chain: &BlockHeaderCircuit<BnFr>,
        event: &EthEventCircuit,
        dir: &Path,
    ) -> Result<NovaParams, BridgeError> {
        let nova_pp: <ChainNova as FoldingScheme<G1, G2, UnifiedFC>>::ProverParam =
            Self::read_canonical(&dir.join(NOVA_PP_FILE))?;
        let cs_vp: Cs1VerifierParams = Self::read_canonical(&dir.join(CS_VP_FILE))?;
        let cf_cs_vp: Cs2VerifierParams = Self::read_canonical(&dir.join(CF_CS_VP_FILE))?;

        let f_circuit = UnifiedFC::new(chain.clone(), event.clone());
        let prep_param = PreprocessorParam::<G1, G2, UnifiedFC, KZG<'static, Bn254>, Pedersen<G2>, false> {
            // NOT `nova_pp.poseidon_config`: Sonobe's `ProverParams`
            // (de)serialization drops `poseidon_config` and `deserialize`
            // hardcodes `poseidon_canonical_config()` (see
            // folding/nova/mod.rs). Using that default would re-derive the
            // augmented R1CS under the wrong Poseidon round constants
            // (different constraint count → divergent `pp_hash` → the decider's
            // `public_inputs[0]` no longer matches `decider_vp`). The authoritative
            // config is the circuit's own — the same source `generate_params` uses.
            poseidon_config: chain.poseidon_config.clone(),
            F: f_circuit,
            cs_pp: Some(nova_pp.cs_pp.clone()),
            cs_vp: Some(cs_vp),
            cf_cs_pp: Some(nova_pp.cf_cs_pp.clone()),
            cf_cs_vp: Some(cf_cs_vp),
        };
        ChainNova::preprocess(&mut OsRng, &prep_param)
            .map_err(|e| BridgeError::Proving(format!("Nova preprocess (from loaded params): {e}")))
    }

    /// True iff `dir` holds a complete saved param set (all files).
    pub fn params_present(dir: &Path) -> bool {
        [NOVA_PP_FILE, CS_VP_FILE, CF_CS_VP_FILE, DECIDER_PP_FILE, DECIDER_VP_FILE]
            .iter()
            .all(|f| dir.join(f).is_file())
    }

    fn write_canonical<T: CanonicalSerialize>(path: &Path, value: &T) -> Result<(), BridgeError> {
        let mut bytes = Vec::new();
        value
            .serialize_compressed(&mut bytes)
            .map_err(|e| BridgeError::Proving(format!("serialize {}: {e}", path.display())))?;
        std::fs::write(path, bytes)
            .map_err(|e| BridgeError::Proving(format!("write {}: {e}", path.display())))
    }

    fn read_canonical<T: CanonicalDeserialize>(path: &Path) -> Result<T, BridgeError> {
        let bytes = std::fs::read(path)
            .map_err(|e| BridgeError::Proving(format!("read {}: {e}", path.display())))?;
        T::deserialize_compressed(&bytes[..])
            .map_err(|e| BridgeError::Proving(format!("deserialize {}: {e}", path.display())))
    }

    /// Serialise a single field element as 32 bytes little-endian.
    fn fr_to_le_bytes(f: BnFr) -> [u8; 32] {
        let bytes = f.into_bigint().to_bytes_le();
        let mut out = [0u8; 32];
        let n = bytes.len().min(32);
        out[..n].copy_from_slice(&bytes[..n]);
        out
    }

    /// A self-consistent dummy event witness anchored at `chain_root`.
    ///
    /// Used on header steps to satisfy the event branch (whose output is then
    /// discarded by the unified circuit's select). All fields are zero except
    /// the precomputed `nullifier = Poseidon(0…)` and the supplied
    /// `chain_root`, so the nullifier check, the `u64` range checks, and the
    /// `chain_root == z_i[2]` binding all hold.
    fn dummy_event_witness(&self, chain_root: [u8; 32]) -> Witness {
        Witness {
            nullifier: self.dummy_nullifier,
            chain_root,
            ..Witness::default()
        }
    }

    /// Build the `[i, z_0, z_N]` public-inputs vector. `i` is Nova's IVC
    /// counter; `z_0`/`z_N` are the full unified state vectors (len 10 each).
    fn build_public_inputs(&self) -> Vec<[u8; 32]> {
        let mut out =
            Vec::with_capacity(1 + self.nova.z_0.len() + self.nova.z_i.len());
        out.push(Self::fr_to_le_bytes(self.nova.i));
        for fe in self.nova.z_0.iter().chain(self.nova.z_i.iter()) {
            out.push(Self::fr_to_le_bytes(*fe));
        }
        out
    }

    /// Extract the [`EVM_PROOF_WORDS`]-word Nova-CycleFold decider proof that
    /// the generated `NovaDecider` Solidity verifier consumes, as a flat
    /// `EVM_PROOF_WORDS * 32`-byte buffer (each word big-endian).
    ///
    /// Built by reusing Sonobe's own `prepare_calldata_for_nova_cyclefold_verifier`
    /// in `Opaque` mode — whose layout is
    /// `selector(4) ++ [i, z_0(z_len), z_i(z_len), proof(25)]` (each a 32-byte
    /// word) — and slicing off the trailing proof words. Reusing the upstream
    /// encoder guarantees the wire bytes match `verifyOpaqueNovaProof`'s
    /// expectations exactly; the relayer only reshapes these 25 words into the
    /// `uint256[25]` calldata argument.
    fn evm_proof_bytes(&self, proof: &DeciderProof) -> Result<Vec<u8>, BridgeError> {
        let calldata = prepare_calldata_for_nova_cyclefold_verifier(
            NovaVerificationMode::Opaque,
            self.nova.i,
            self.nova.z_0.clone(),
            self.nova.z_i.clone(),
            &self.nova.U_i,
            &self.nova.u_i,
            proof,
        )
        .map_err(|e| BridgeError::Proving(format!("prepare decider calldata: {e}")))?;

        // Skip the 4-byte selector and the leading public-input words
        // `[i, z_0, z_i]` (1 + 2*z_len), keeping only the proof words.
        let public_words = 1 + 2 * UNIFIED_STATE_LEN;
        let start = 4 + public_words * 32;
        let end = start + EVM_PROOF_WORDS * 32;
        calldata
            .get(start..end)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| {
                BridgeError::Proving(format!(
                    "decider calldata too short: {} bytes, need {end}",
                    calldata.len(),
                ))
            })
    }

    /// Render the Solidity source of the Nova-CycleFold Groth16 decider
    /// verifier for this prover's parameters.
    ///
    /// Emits a self-contained `NovaDecider` contract (GPL-3 SPDX + pragma +
    /// inlined KZG10 and Groth16 verifiers) whose
    /// `verifyOpaqueNovaProofWithInputs(steps, uint256[10] z0, uint256[10] zN,
    /// uint256[25] proof)` entry point `BridgeDest.sol` calls. The state length
    /// is pinned to [`UNIFIED_STATE_LEN`], so the generated `z0`/`zN` arrays are
    /// the full unified state vectors — this is what fixes the on-chain
    /// public-input (`z_N`) layout the bridge contract reads.
    pub fn render_solidity_verifier(&self) -> String {
        let vk = NovaCycleFoldVerifierKey::from((self.decider_vp.clone(), UNIFIED_STATE_LEN));
        get_decider_template_for_cyclefold_decider(vk)
    }
}

// ── ChainProver impl ──────────────────────────────────────────────────────────

impl ChainProver<BlockHeaderCircuit<BnFr>> for SonobeChainProver {
    fn prover_step(
        &mut self,
        input: <BlockHeaderCircuit<BnFr> as ChainCircuit>::StepInput,
    ) -> Result<(), BridgeError> {
        // Inactive branch: a dummy event witness anchored at the current
        // accumulator chain_root (z_i[2]).
        let chain_root = Self::fr_to_le_bytes(self.nova.z_i[2]);
        let ext = UnifiedExternalInputs {
            header: input,
            event: self.dummy_event_witness(chain_root),
            is_event: false,
        };

        // Nova does not multi-fold, so the "other instances" argument is None.
        self.nova
            .prove_step(OsRng, ext, None)
            .map_err(|e| BridgeError::Proving(format!("Nova prove_step: {e}")))?;
        self.step += 1;
        Ok(())
    }

    fn fold_event(&mut self, witness: Witness) -> Result<(), BridgeError> {
        // Inactive branch: a valid dummy header transition from the current
        // chain portion (its advanced output is discarded by the select).
        let dummy_header = self
            .chain
            .build_step_input(&self.nova.z_i[..CHAIN_STATE_LEN], &[0u8; 32]);
        let ext = UnifiedExternalInputs {
            header: dummy_header,
            event: witness,
            is_event: true,
        };

        self.nova
            .prove_step(OsRng, ext, None)
            .map_err(|e| BridgeError::Proving(format!("Nova fold_event: {e}")))?;
        self.step += 1;
        Ok(())
    }

    fn finalize(&mut self) -> Result<RawProof, BridgeError> {
        let rng = OsRng;
        let proof = ChainDecider::prove(rng, self.decider_pp.clone(), self.nova.clone())
            .map_err(|e| BridgeError::Proving(format!("Decider prove: {e}")))?;

        // Emit the proof in the exact `uint256[25]` wire form the generated
        // `NovaDecider` Solidity verifier consumes (BE words), not arkworks'
        // compressed serialization — the relayer reshapes these straight into
        // calldata. This is the ~800-byte single decider proof.
        let proof_bytes = self.evm_proof_bytes(&proof)?;

        Ok(RawProof {
            proof_bytes,
            public_inputs: self.build_public_inputs(),
        })
    }

    fn current_step(&self) -> usize {
        self.step
    }

    fn state(&self) -> Vec<BnFr> {
        // The framework convention is "chain_root is the last element of the
        // state". Expose only the chain portion so that holds — the event
        // slots are an internal co-fold detail.
        self.nova.z_i[..CHAIN_STATE_LEN].to_vec()
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ethereum::chain::GenesisHeader;
    use crate::ethereum::decoder::EthereumEventDecoder;
    use crate::ethereum::poseidon_config;
    use ark_crypto_primitives::sponge::{
        poseidon::PoseidonSponge, Absorb, CryptographicSponge,
    };
    use framework::codec::EventDecoder;
    use framework::types::BridgeEvent;

    fn fresh_genesis() -> GenesisHeader<BnFr> {
        GenesisHeader {
            block_number: BnFr::from(99u64),
            header_hash:  BnFr::from(0xABCDu64),
            chain_root:   BnFr::from(0u64),
        }
    }

    fn poseidon_config_bn254() -> ark_crypto_primitives::sponge::poseidon::PoseidonConfig<BnFr> {
        poseidon_config()
    }

    /// Compute one synthetic header step input rooted in the previous z_i.
    fn next_input(
        prev_z: &[BnFr],
        state_root: BnFr,
        config: &ark_crypto_primitives::sponge::poseidon::PoseidonConfig<BnFr>,
    ) -> crate::ethereum::chain::BlockHeaderInputs<BnFr>
    where
        BnFr: Absorb,
    {
        let new_block_number = prev_z[0] + BnFr::from(1u64);
        let parent_hash = prev_z[1];

        let mut h = PoseidonSponge::new(config);
        h.absorb(&new_block_number);
        h.absorb(&parent_hash);
        h.absorb(&state_root);
        let new_header_hash: BnFr = h.squeeze_field_elements(1)[0];

        let mut r = PoseidonSponge::new(config);
        r.absorb(&prev_z[2]);
        r.absorb(&new_header_hash);
        let new_chain_root: BnFr = r.squeeze_field_elements(1)[0];

        crate::ethereum::chain::BlockHeaderInputs {
            new_block_number,
            parent_hash,
            state_root,
            new_header_hash,
            new_chain_root,
        }
    }

    /// Smoke test: setup + two header folds. Heavy (Nova preprocessing:
    /// GBs of RAM, well over a minute). Run with:
    /// `cargo test -p circuits --release -- --ignored fold_two_blocks`.
    #[test]
    #[ignore]
    fn fold_two_blocks() {
        let config = poseidon_config_bn254();
        let genesis = fresh_genesis();
        let chain = BlockHeaderCircuit::new(config.clone(), genesis.clone());
        let event = EthEventCircuit::new(config.clone());

        let mut prover = SonobeChainProver::setup(chain, event).expect("setup");
        assert_eq!(prover.current_step(), 0);

        let z0 = vec![genesis.block_number, genesis.header_hash, genesis.chain_root];
        let input1 = next_input(&z0, BnFr::from(0x1111u64), &config);
        prover.prover_step(input1.clone()).expect("fold step 1");
        assert_eq!(prover.current_step(), 1);

        let z1 = vec![input1.new_block_number, input1.new_header_hash, input1.new_chain_root];
        let input2 = next_input(&z1, BnFr::from(0x2222u64), &config);
        prover.prover_step(input2.clone()).expect("fold step 2");
        assert_eq!(prover.current_step(), 2);

        let state = prover.state();
        assert_eq!(state.len(), CHAIN_STATE_LEN);
        assert_eq!(state[0], input2.new_block_number);
        assert_eq!(state[1], input2.new_header_hash);
        assert_eq!(state[2], input2.new_chain_root);
    }

    /// Unified co-fold end-to-end test.
    ///
    /// 1. fold two synthetic block headers
    /// 2. read `chain_root` from the accumulator state
    /// 3. build a `BridgeEvent` + `Witness` anchored at that `chain_root`
    /// 4. `fold_event` the event as the accumulator's final step
    /// 5. `finalize` → one Groth16 decider proof
    /// 6. natively verify the single decider proof (mirrors what
    ///    `BridgeDest.submit` checks on-chain)
    /// 7. assert the event public fields surfaced in `z_N`
    ///
    /// Heavy: Nova preprocessing + decider prove take minutes and several
    /// GB of RAM. Run with:
    /// `cargo test -p circuits --release -- --ignored end_to_end_co_fold`.
    #[test]
    #[ignore]
    fn end_to_end_co_fold() {
        use folding_schemes::folding::traits::CommittedInstanceOps;

        let config = poseidon_config_bn254();
        let genesis = fresh_genesis();
        let chain = BlockHeaderCircuit::new(config.clone(), genesis.clone());
        let event_circuit = EthEventCircuit::new(config.clone());
        let decoder = EthereumEventDecoder::new(11_155_111, event_circuit.clone());

        let mut prover =
            SonobeChainProver::setup(chain, event_circuit).expect("chain setup");

        // ── Fold two synthetic blocks (genesis @ 99 → ends at block 101). ──
        let z0 = vec![genesis.block_number, genesis.header_hash, genesis.chain_root];
        let input1 = next_input(&z0, BnFr::from(1u64), &config);
        prover.prover_step(input1.clone()).expect("fold 1");
        let z1 = vec![input1.new_block_number, input1.new_header_hash, input1.new_chain_root];
        let input2 = next_input(&z1, BnFr::from(2u64), &config);
        prover.prover_step(input2.clone()).expect("fold 2");

        // ── Read chain_root from the accumulator (last chain-state element). ──
        let chain_root = fr_to_le(prover.state().last().copied().unwrap());

        // ── Build the event + witness, then co-fold it as the final step. ──
        let event = BridgeEvent {
            source_chain_id: 11_155_111,
            dest_chain_id:   560_048,
            block_number:    101,
            tx_hash:         [0x7E; 32],
            log_index:       3,
            sender:          [0xAA; 32],
            recipient:       [0xBB; 32],
            token:           [0u8; 32],
            amount:          (3u128 << 64) | 7u128,
            nonce:           1,
        };
        let witness = decoder.to_witness(&event, chain_root).expect("to_witness");
        prover.fold_event(witness.clone()).expect("fold_event");

        // ── Finalize the single decider proof. ──
        let raw = prover.finalize().expect("finalize");
        assert!(!raw.proof_bytes.is_empty(), "decider produced empty proof");
        assert_eq!(raw.public_inputs.len(), 1 + 2 * UNIFIED_STATE_LEN);

        // ── Natively verify the single decider proof. ──
        // `finalize` discards the typed proof (it keeps only wire bytes), so
        // re-run the decider prover here to obtain a typed proof for the
        // native `verify`. The relayer never pays this in production — it
        // submits the wire bytes straight to the Solidity verifier.
        let rng = OsRng;
        let typed_proof =
            ChainDecider::prove(rng, prover.decider_pp.clone(), prover.nova.clone())
                .expect("decider prove (for verify)");
        let verified = ChainDecider::verify(
            prover.decider_vp.clone(),
            prover.nova.i,
            prover.nova.z_0.clone(),
            prover.nova.z_i.clone(),
            &prover.nova.U_i.get_commitments(),
            &prover.nova.u_i.get_commitments(),
            &typed_proof,
        )
        .expect("decider verify call");
        assert!(verified, "co-fold decider proof failed to verify");

        // ── Event public fields surfaced in z_N (z_N[3..10]). ──
        let z_n = &prover.nova.z_i;
        assert_eq!(fr_to_le(z_n[2]), witness.chain_root, "chain_root surfaced at z_N[2]");
        assert_eq!(fr_to_le(z_n[3]), witness.nullifier, "nullifier surfaced at z_N[3]");
        assert_eq!(fr_to_le(z_n[4]), witness.dest_chain_id, "dest_chain_id at z_N[4]");
    }

    /// **Phase 5 artifact export.** Generates the deployable Nova-CycleFold
    /// Solidity decider verifier and a real sample proof + public inputs, so
    /// on-chain (Foundry) development and the relayer integration run against
    /// genuine artifacts rather than mocks.
    ///
    /// Writes, relative to the `circuits` crate (`CARGO_MANIFEST_DIR`):
    ///   - `../contracts/src/NovaDecider.sol`  — the rendered verifier
    ///   - `../artifacts/sample_proof.hex`      — 25-word decider proof (BE)
    ///   - `../artifacts/sample_public_inputs.hex` — `i ++ z_0 ++ z_N` (BE)
    ///   - `../artifacts/sample_calldata.hex`   — full `verifyNovaProof` calldata
    ///
    /// Heavy (full Nova setup + decider prove). Run on the VM with:
    /// `cargo test -p circuits --release -- --ignored --nocapture export_verifier_artifacts`.
    #[test]
    #[ignore]
    fn export_verifier_artifacts() {
        use solidity_verifiers::calldata::{
            prepare_calldata_for_nova_cyclefold_verifier, NovaVerificationMode,
        };
        use std::path::PathBuf;

        let config = poseidon_config_bn254();
        let genesis = fresh_genesis();
        let chain = BlockHeaderCircuit::new(config.clone(), genesis.clone());
        let event_circuit = EthEventCircuit::new(config.clone());
        let decoder = EthereumEventDecoder::new(11_155_111, event_circuit.clone());

        // Generate the one-time params, SAVE them to the bake dir (params/), then
        // build the prover from them — so a single run emits the verifier, the
        // sample artifacts, AND the serialized params the relayer image loads.
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let params_dir = manifest.join("../params");
        let (nova_params, decider_pp, decider_vp) =
            SonobeChainProver::generate_params(&chain, &event_circuit).expect("generate_params");
        SonobeChainProver::save_params(&params_dir, &nova_params, &decider_pp, &decider_vp)
            .expect("save_params");
        let mut prover =
            SonobeChainProver::from_params(chain, event_circuit, nova_params, decider_pp, decider_vp)
                .expect("from_params");

        // ── Fold two synthetic headers + the event (mirrors end_to_end_co_fold). ──
        let z0 = vec![genesis.block_number, genesis.header_hash, genesis.chain_root];
        let in1 = next_input(&z0, BnFr::from(1u64), &config);
        prover.prover_step(in1.clone()).expect("fold 1");
        let z1 = vec![in1.new_block_number, in1.new_header_hash, in1.new_chain_root];
        let in2 = next_input(&z1, BnFr::from(2u64), &config);
        prover.prover_step(in2).expect("fold 2");
        let chain_root = fr_to_le(prover.state().last().copied().unwrap());
        let witness = decoder.to_witness(&evt(101, 1), chain_root).expect("witness");
        prover.fold_event(witness).expect("fold_event");

        // ── Render + write the Solidity verifier. ──
        let contracts = manifest.join("../contracts/src");
        let artifacts = manifest.join("../artifacts");
        std::fs::create_dir_all(&artifacts).expect("mkdir artifacts");
        let verifier_sol = prover.render_solidity_verifier();
        std::fs::write(contracts.join("NovaDecider.sol"), &verifier_sol)
            .expect("write NovaDecider.sol");
        eprintln!("[artifact] NovaDecider.sol  {} bytes", verifier_sol.len());

        // ── Prove once + export the proof, public inputs, and full calldata. ──
        let proof = ChainDecider::prove(OsRng, prover.decider_pp.clone(), prover.nova.clone())
            .expect("decider prove");
        let proof_bytes = prover.evm_proof_bytes(&proof).expect("evm proof bytes");
        assert_eq!(proof_bytes.len(), EVM_PROOF_WORDS * 32, "proof must be 25 words");

        let mut public_inputs = Vec::with_capacity(PUBLIC_INPUTS_BYTES);
        for fe in prover.build_public_inputs() {
            let mut be = fe;
            be.reverse(); // LE → BE, matching the relayer's EVMProofEncoder
            public_inputs.extend_from_slice(&be);
        }

        let calldata = prepare_calldata_for_nova_cyclefold_verifier(
            NovaVerificationMode::Explicit,
            prover.nova.i,
            prover.nova.z_0.clone(),
            prover.nova.z_i.clone(),
            &prover.nova.U_i,
            &prover.nova.u_i,
            &proof,
        )
        .expect("prepare calldata");

        std::fs::write(artifacts.join("sample_proof.hex"), hex(&proof_bytes))
            .expect("write proof");
        std::fs::write(artifacts.join("sample_public_inputs.hex"), hex(&public_inputs))
            .expect("write public inputs");
        std::fs::write(artifacts.join("sample_calldata.hex"), hex(&calldata))
            .expect("write calldata");
        eprintln!(
            "[artifact] proof {} B, public_inputs {} B, calldata {} B",
            proof_bytes.len(),
            public_inputs.len(),
            calldata.len(),
        );
        for f in ["nova_pp.bin", "cs_vp.bin", "cf_cs_vp.bin", "decider_pp.bin", "decider_vp.bin"] {
            let p = params_dir.join(f);
            let n = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            eprintln!("[artifact] params/{f}  {n} B");
        }
    }

    /// **FAST bisection** of the `pp_hash` divergence proven by
    /// `load_params_pp_hash`. Skips the decider entirely (no multi-GB Groth16
    /// setup, no folding): one `ChainNova::preprocess` (CS generated fresh) +
    /// one `reload_nova_params` (CS reused), then a per-component compare of
    /// everything `pp_hash` absorbs — the R1CS/cf-R1CS *shapes* AND their full
    /// serialized matrices, plus both CS verifier params and the Poseidon
    /// config. Localizes which input differs across the reconstruction so we
    /// know whether the fault is a non-deterministic R1CS (→ decider mismatch,
    /// no hash-pinning shortcut) or an absorbed param (→ fixable in `load`).
    /// Run: `cargo test -p circuits --release -- --ignored --test-threads=1 --nocapture pp_hash_bisect`.
    #[test]
    #[ignore]
    fn pp_hash_bisect() {
        let config = poseidon_config_bn254();
        let genesis = fresh_genesis();
        let chain = BlockHeaderCircuit::new(config.clone(), genesis);
        let event = EthEventCircuit::new(config);

        // Original Nova params via the generate path (CS generated fresh). NO decider.
        let f_circuit = UnifiedFC::new(chain.clone(), event.clone());
        let prep = PreprocessorParam::new(chain.poseidon_config.clone(), f_circuit);
        let (pp, vp) = ChainNova::preprocess(&mut OsRng, &prep).expect("preprocess");

        // Persist only the three Nova files `reload` needs, then reconstruct via
        // the exact same path `load` uses.
        let dir = std::env::temp_dir().join(format!("zkbridge-bisect-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        SonobeChainProver::write_canonical(&dir.join(NOVA_PP_FILE), &pp).expect("write nova_pp");
        SonobeChainProver::write_canonical(&dir.join(CS_VP_FILE), &vp.cs_vp).expect("write cs_vp");
        SonobeChainProver::write_canonical(&dir.join(CF_CS_VP_FILE), &vp.cf_cs_vp)
            .expect("write cf_cs_vp");
        let (_re_pp, re_vp) =
            SonobeChainProver::reload_nova_params(&chain, &event, &dir).expect("reload");

        fn ser<T: CanonicalSerialize>(v: &T) -> Vec<u8> {
            let mut b = Vec::new();
            v.serialize_uncompressed(&mut b).expect("serialize_uncompressed");
            b
        }

        eprintln!(
            "[bisect] r1cs    orig (rows {}, cols {})  reload (rows {}, cols {})",
            vp.r1cs.A.n_rows, vp.r1cs.A.n_cols, re_vp.r1cs.A.n_rows, re_vp.r1cs.A.n_cols,
        );
        eprintln!(
            "[bisect] cf_r1cs orig (rows {}, cols {})  reload (rows {}, cols {})",
            vp.cf_r1cs.A.n_rows, vp.cf_r1cs.A.n_cols, re_vp.cf_r1cs.A.n_rows, re_vp.cf_r1cs.A.n_cols,
        );
        eprintln!("[bisect] r1cs    matrices equal: {}", ser(&vp.r1cs) == ser(&re_vp.r1cs));
        eprintln!("[bisect] cf_r1cs matrices equal: {}", ser(&vp.cf_r1cs) == ser(&re_vp.cf_r1cs));
        eprintln!("[bisect] cs_vp     equal: {}", ser(&vp.cs_vp) == ser(&re_vp.cs_vp));
        eprintln!("[bisect] cf_cs_vp  equal: {}", ser(&vp.cf_cs_vp) == ser(&re_vp.cf_cs_vp));
        eprintln!(
            "[bisect] poseidon  equal: {}",
            vp.poseidon_config.full_rounds == re_vp.poseidon_config.full_rounds
                && vp.poseidon_config.partial_rounds == re_vp.poseidon_config.partial_rounds
                && ser(&vp.poseidon_config.ark) == ser(&re_vp.poseidon_config.ark)
                && ser(&vp.poseidon_config.mds) == ser(&re_vp.poseidon_config.mds),
        );
        eprintln!("[bisect] orig   pp_hash {}", vp.pp_hash().expect("orig pp_hash"));
        eprintln!("[bisect] reload pp_hash {}", re_vp.pp_hash().expect("reload pp_hash"));

        std::fs::remove_dir_all(&dir).ok();
    }

    /// **CHEAP load-path diagnostic** for the parked `load_params_roundtrip`
    /// failure (`SNARKVerificationFail`). Does NO folding and NO decider prove,
    /// so it costs only the setup preprocessing (≈ one full `generate_params`
    /// plus one cheap CS-reusing reconstruction) — not the multi-minute decider
    /// proofs. It isolates the two leading suspects in one VM run:
    ///
    ///  1. **Lossy serialization.** For every saved param file, deserialize →
    ///     re-serialize and byte-compare against what `save_params` wrote. Any
    ///     mismatch means a param does not round-trip through disk.
    ///  2. **`pp_hash` divergence.** Recompute the Nova public-parameter hash
    ///     from the params as reconstructed by [`load`](SonobeChainProver::load)'s
    ///     own [`reload_nova_params`](SonobeChainProver::reload_nova_params) path,
    ///     and assert it equals the original generated `pp_hash`. `pp_hash` is the
    ///     Groth16 decider's `public_inputs[0]`, so if it diverges (e.g. a
    ///     re-derived R1CS differs) the decider proof verifies against the wrong
    ///     instance and fails. This is the leading hypothesis.
    ///
    /// Run on the VM:
    /// `cargo test -p circuits --release -- --ignored --test-threads=1 load_params_pp_hash`.
    #[test]
    #[ignore]
    fn load_params_pp_hash() {
        let config = poseidon_config_bn254();
        let genesis = fresh_genesis();
        let chain = BlockHeaderCircuit::new(config.clone(), genesis);
        let event_circuit = EthEventCircuit::new(config);

        let dir = std::env::temp_dir().join(format!("zkbridge-pphash-{}", std::process::id()));

        // Generate once and capture the ORIGINAL Nova verifier params' pp_hash.
        let (np, pp, vp) =
            SonobeChainProver::generate_params(&chain, &event_circuit).expect("generate_params");
        let pp_hash_original = np.1.pp_hash().expect("original pp_hash");
        SonobeChainProver::save_params(&dir, &np, &pp, &vp).expect("save_params");
        drop((np, pp, vp));

        // (1) Per-file serialize → deserialize → re-serialize byte-equality. A
        // lossy round-trip on ANY param would silently corrupt the loaded prover.
        fn assert_roundtrips<T: CanonicalSerialize + CanonicalDeserialize>(path: &Path) {
            let on_disk = std::fs::read(path).expect("read param file");
            let value = T::deserialize_compressed(&on_disk[..]).expect("deserialize param");
            let mut re = Vec::with_capacity(on_disk.len());
            value.serialize_compressed(&mut re).expect("re-serialize param");
            assert_eq!(
                on_disk,
                re,
                "param file does not round-trip byte-for-byte: {}",
                path.display()
            );
            eprintln!("[pp_hash] round-trip OK ({} B): {}", on_disk.len(), path.display());
        }
        type NovaPp = <ChainNova as FoldingScheme<G1, G2, UnifiedFC>>::ProverParam;
        assert_roundtrips::<NovaPp>(&dir.join(NOVA_PP_FILE));
        assert_roundtrips::<Cs1VerifierParams>(&dir.join(CS_VP_FILE));
        assert_roundtrips::<Cs2VerifierParams>(&dir.join(CF_CS_VP_FILE));
        assert_roundtrips::<DeciderProverParam>(&dir.join(DECIDER_PP_FILE));
        assert_roundtrips::<DeciderVerifierParam>(&dir.join(DECIDER_VP_FILE));

        // (2) Reconstruct via the SAME path `load` uses and compare pp_hash.
        let (_re_pp, re_vp) =
            SonobeChainProver::reload_nova_params(&chain, &event_circuit, &dir)
                .expect("reload_nova_params");
        let pp_hash_reloaded = re_vp.pp_hash().expect("reloaded pp_hash");

        eprintln!("[pp_hash] original = {pp_hash_original}");
        eprintln!("[pp_hash] reloaded = {pp_hash_reloaded}");
        assert_eq!(
            pp_hash_original, pp_hash_reloaded,
            "reconstructed Nova pp_hash diverges from the generated one — \
             the decider's public_inputs[0] won't match the deployed verifier"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// **Param save/load round-trip + prove.** Generates params, serialises them
    /// to a temp dir, loads a *fresh* prover from the bytes (no re-preprocessing),
    /// folds a header + event, and natively verifies — proving that a relayer
    /// booting from baked params produces proofs that verify against the same
    /// (deployed) verifier. Heavy; run on the VM:
    /// `cargo test -p circuits --release -- --ignored --test-threads=1 load_params_roundtrip`.
    #[test]
    #[ignore]
    fn load_params_roundtrip() {
        let config = poseidon_config_bn254();
        let genesis = fresh_genesis();
        let chain = BlockHeaderCircuit::new(config.clone(), genesis.clone());
        let event_circuit = EthEventCircuit::new(config.clone());
        let decoder = EthereumEventDecoder::new(11_155_111, event_circuit.clone());

        let dir = std::env::temp_dir().join(format!("zkbridge-params-{}", std::process::id()));

        // Generate once, save, then build a prover by LOADING (not setup).
        let (np, pp, vp) =
            SonobeChainProver::generate_params(&chain, &event_circuit).expect("generate_params");
        SonobeChainProver::save_params(&dir, &np, &pp, &vp).expect("save_params");
        assert!(SonobeChainProver::params_present(&dir), "params files must exist");
        drop((np, pp, vp));

        let mut prover = SonobeChainProver::load(chain, event_circuit, &dir)
            .expect("load prover from saved params");

        // Fold a header + the event, finalize, and verify — end to end.
        let z0 = vec![genesis.block_number, genesis.header_hash, genesis.chain_root];
        let input1 = next_input(&z0, BnFr::from(1u64), &config);
        prover.prover_step(input1).expect("fold 1");
        let cr = fr_to_le(prover.state().last().copied().unwrap());
        let witness = decoder.to_witness(&evt(100, 1), cr).expect("witness");
        prover.fold_event(witness).expect("fold_event");

        let raw = prover.finalize().expect("finalize");
        assert_eq!(raw.proof_bytes.len(), EVM_PROOF_WORDS * 32, "loaded prover proof size");
        assert!(verify_current(&prover), "proof from a LOADED prover must verify");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Public-inputs byte length: `(1 + 2 * UNIFIED_STATE_LEN)` words × 32.
    const PUBLIC_INPUTS_BYTES: usize = (1 + 2 * UNIFIED_STATE_LEN) * 32;

    /// Lowercase hex (no `0x`) for artifact files.
    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    /// Re-prove + natively verify the current accumulator. Re-proving (rather
    /// than reusing `finalize`'s bytes) gives a typed proof for `verify`; the
    /// relayer never pays this in production.
    fn verify_current(prover: &SonobeChainProver) -> bool {
        use folding_schemes::folding::traits::CommittedInstanceOps;
        let rng = OsRng;
        let proof =
            ChainDecider::prove(rng, prover.decider_pp.clone(), prover.nova.clone())
                .expect("decider prove");
        ChainDecider::verify(
            prover.decider_vp.clone(),
            prover.nova.i,
            prover.nova.z_0.clone(),
            prover.nova.z_i.clone(),
            &prover.nova.U_i.get_commitments(),
            &prover.nova.u_i.get_commitments(),
            &proof,
        )
        .expect("decider verify call")
    }

    fn evt(block_number: u64, nonce: u64) -> BridgeEvent {
        BridgeEvent {
            source_chain_id: 11_155_111,
            dest_chain_id:   560_048,
            block_number,
            tx_hash:         [0x7E; 32],
            log_index:       3,
            sender:          [0xAA; 32],
            recipient:       [0xBB; 32],
            token:           [0u8; 32],
            amount:          (3u128 << 64) | 7u128,
            nonce,
        }
    }

    /// **Multi-event:** two transfers relayed through ONE continuous
    /// accumulator. Each does `prover_step`(s) → `fold_event` → verify; the
    /// second resumes from where the first left off (the accumulator is never
    /// re-folded from genesis) and its `z_N` event slots overwrite the first's.
    ///
    /// Heavy (two decider proofs). Run with:
    /// `cargo test -p circuits --release -- --ignored multi_event_sequential`.
    #[test]
    #[ignore]
    fn multi_event_sequential() {
        let config = poseidon_config_bn254();
        let genesis = fresh_genesis(); // block 99
        let chain = BlockHeaderCircuit::new(config.clone(), genesis.clone());
        let event_circuit = EthEventCircuit::new(config.clone());
        let decoder = EthereumEventDecoder::new(11_155_111, event_circuit.clone());
        let mut prover = SonobeChainProver::setup(chain, event_circuit).expect("setup");

        // ── Transfer #1: fold one header (→ block 100), then the event. ──
        let z0 = vec![genesis.block_number, genesis.header_hash, genesis.chain_root];
        let in1 = next_input(&z0, BnFr::from(1u64), &config);
        prover.prover_step(in1).expect("fold header 1");
        let cr1 = fr_to_le(prover.state().last().copied().unwrap());
        let w1 = decoder.to_witness(&evt(100, 1), cr1).expect("witness 1");
        prover.fold_event(w1.clone()).expect("fold_event 1");
        assert!(verify_current(&prover), "transfer #1 proof must verify");
        assert_eq!(fr_to_le(prover.nova.z_i[3]), w1.nullifier, "z_N carries event #1 nullifier");

        // ── Transfer #2: resume from the accumulator, fold one more header
        //    (→ block 101), then the second event. ──
        let s = prover.state(); // chain unchanged by the event step: [100, hh, cr]
        let in2 = next_input(&s, BnFr::from(2u64), &config);
        prover.prover_step(in2).expect("fold header 2");
        let cr2 = fr_to_le(prover.state().last().copied().unwrap());
        assert_ne!(cr2, cr1, "chain_root advanced for transfer #2");
        let w2 = decoder.to_witness(&evt(101, 2), cr2).expect("witness 2");
        prover.fold_event(w2.clone()).expect("fold_event 2");
        assert!(verify_current(&prover), "transfer #2 proof must verify");
        assert_eq!(fr_to_le(prover.nova.z_i[3]), w2.nullifier, "z_N now carries event #2 nullifier");
        assert_ne!(w2.nullifier, w1.nullifier, "distinct nonce → distinct nullifier");
    }

    /// **Benchmark harness:** fold `COFOLD_N` (env, default 8) headers + one
    /// event, then prove + verify the single decider, printing `[bench]` phase
    /// timings and the proof size. Intended for the cloud VM — large `N` is far
    /// too heavy for a laptop. Run with:
    /// `COFOLD_N=32 cargo test -p circuits --release -- --ignored --nocapture n_fold_timing_harness`.
    #[test]
    #[ignore]
    fn n_fold_timing_harness() {
        use ark_serialize::CanonicalSerialize;
        use folding_schemes::folding::traits::CommittedInstanceOps;
        use std::time::Instant;

        let n: u64 = std::env::var("COFOLD_N")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(8);

        let config = poseidon_config_bn254();
        let genesis = fresh_genesis();
        let chain = BlockHeaderCircuit::new(config.clone(), genesis.clone());
        let event_circuit = EthEventCircuit::new(config.clone());
        let decoder = EthereumEventDecoder::new(11_155_111, event_circuit.clone());

        let t0 = Instant::now();
        let mut prover = SonobeChainProver::setup(chain, event_circuit).expect("setup");
        eprintln!("[bench] setup            {:?}", t0.elapsed());

        let t_fold = Instant::now();
        let mut state = vec![genesis.block_number, genesis.header_hash, genesis.chain_root];
        for i in 0..n {
            let input = next_input(&state, BnFr::from(i + 1), &config);
            prover.prover_step(input.clone()).expect("fold header");
            state = vec![input.new_block_number, input.new_header_hash, input.new_chain_root];
        }
        eprintln!("[bench] fold {n} headers   {:?}", t_fold.elapsed());

        let cr = fr_to_le(prover.state().last().copied().unwrap());
        let t_ev = Instant::now();
        prover
            .fold_event(decoder.to_witness(&evt(99 + n, 1), cr).expect("witness"))
            .expect("fold_event");
        eprintln!("[bench] fold_event       {:?}", t_ev.elapsed());

        let t_dec = Instant::now();
        let rng = OsRng;
        let proof = ChainDecider::prove(rng, prover.decider_pp.clone(), prover.nova.clone())
            .expect("decider prove");
        eprintln!("[bench] decider prove    {:?}", t_dec.elapsed());

        let mut bytes = Vec::new();
        proof.serialize_compressed(&mut bytes).expect("serialize");
        eprintln!("[bench] proof size       {} bytes", bytes.len());

        let verified = ChainDecider::verify(
            prover.decider_vp.clone(),
            prover.nova.i,
            prover.nova.z_0.clone(),
            prover.nova.z_i.clone(),
            &prover.nova.U_i.get_commitments(),
            &prover.nova.u_i.get_commitments(),
            &proof,
        )
        .expect("decider verify call");
        assert!(verified, "co-fold proof must verify");
        eprintln!("[bench] TOTAL ({n} folds) {:?}", t0.elapsed());
    }

    /// Local helper (test-only) mirroring `SonobeChainProver::fr_to_le_bytes`.
    fn fr_to_le(f: BnFr) -> [u8; 32] {
        let bytes = f.into_bigint().to_bytes_le();
        let mut out = [0u8; 32];
        let n = bytes.len().min(32);
        out[..n].copy_from_slice(&bytes[..n]);
        out
    }
}
