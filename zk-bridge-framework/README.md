# zk-bridge-framework

A modular framework for building zero-knowledge cross-chain bridges between
arbitrary blockchain pairs. The framework is chain-agnostic at the trait
level: a developer adds a new source or destination chain by implementing
six trait interfaces, leaving the proving pipeline, the canonical wire
format, and the on-chain replay-protection machinery untouched.

The framework is realised in four Cargo crates and one Foundry project:

| Layer                 | Path           | Role                                                                                                                                                       |
| --------------------- | -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Trait core            | `framework/`   | Canonical types, async/sync traits, pipeline orchestrator                                                                                                  |
| Per-chain ZK          | `circuits/`    | Concrete `ChainCircuit` / `EventCircuit` implementations                                                                                                   |
| Off-chain runtime     | `relayer/`     | RPC source, destination submitter, ABI encoder, polling main loop                                                                                          |
| On-chain              | `contracts/`   | `BridgeSource.sol`, `BridgeDest.sol`, `WrappedETH.sol` (Foundry)                                                                                           |
| Cryptographic backend | (external dep) | Sonobe Nova-CycleFold folding over BN254/Grumpkin with KZG commitments + final event step + Groth16/BN254 decider, hidden behind the prover trait surface |

Cross-crate dependencies are strictly downward: `circuits` and `relayer`
depend on `framework`; `framework` depends on nothing else in the
repository; `contracts` is standalone (consumed only by the relayer over
ABI). This direction is what lets a developer swap a chain backend
without touching the other layers.

---

> **Status — working prototype, deployed on testnet.** The `framework`,
> `circuits`, and `relayer` crates fold source-chain block headers **and** a
> co-folded event-inclusion step into one Sonobe **Nova-CycleFold** accumulator
> over the **BN254/Grumpkin** cycle with **KZG** commitments, then wrap the whole
> accumulator in a **single Groth16/BN254 decider** that **verifies end-to-end**
> (`circuits::end_to_end_co_fold`). `SonobeChainProver::render_solidity_verifier`
> emits the matching **`NovaDecider`** Solidity verifier, which **pins the
> on-chain calldata layout** (the unified IVC state surfaces via the verifier's
> `verifyOpaqueNovaProofWithInputs(steps, z0, zN, proof[25])` entry point);
> `BridgeDest.sol`, the ABI encoder, and the relayer `submit` path are all
> finalised against it. The bridge has been deployed and exercised on a
> **Sepolia → Hoodi** testnet pair.
>
> Its headline property is **no per-circuit trusted setup**: the IVC's KZG
> commitments and the Groth16 decider both draw on one _universal_ BN254
> Powers-of-Tau, so adding or extending a chain circuit needs no new ceremony.
> Because the prover trait is proof-system agnostic, a transparent
> **IPA-over-Pasta** IVC remains an admissible alternative backend, trading the
> cheap EVM decider for full transparency. Folding with **Nova** rather than
> HyperNova is a deliberate deployability choice: Sonobe ships an on-chain
> (Solidity) decider verifier only for the Nova-CycleFold decider, so Nova is
> what makes the bridge verifiable on the EVM today; a HyperNova/CCS backend is
> noted as future work (§8.5 neighbours) but is not part of the shipped system.

## 1. Cryptographic protocol

The framework folds the chain and the event into **one** Nova-CycleFold
accumulator and wraps it in a single decider:

```text
   block_{i-1}  block_i          event e
        │          │                │
        ▼          ▼                ▼
    ┌──────┐   ┌──────┐     ┌──────────────┐
    │ Fold │─► │ Fold │─►…─►│ Fold (event) │   one Nova-CycleFold accumulator
    └──────┘   └──────┘     └──────────────┘   (chain steps + final event step)
                                   │
                                   ▼
                         ┌───────────────────┐
                         │  Groth16 decider  │ ── single proof ──►
                         └───────────────────┘
                                   │
                                   ▼
                    destination verifies (proof, nullifier)
```

The construction folds two relations into one accumulator:

- **chain relation** — an incrementally verifiable computation (IVC) over
  source-chain block headers, folded with Nova over the BN254/Grumpkin cycle with
  KZG commitments (a transparent IPA-over-Pasta backend is an admissible alternative). After folding `N` headers the accumulator attests to a final
  state vector `z_N`. The IVC is anchored at a deployer-configured `z_0`
  (the _genesis_) so it cannot attest to a synthetic chain that does not
  descend from the anchor.
- **event relation** — a per-transfer relation that a specific lock event
  appears in the chain the accumulator attests to. It is folded into the same
  accumulator as a **final event step** referencing the accumulator's final `chain_root`, so
  the event↔chain binding is enforced _in-circuit_ rather than by an external
  check. It exposes the canonical `BridgeEvent` fields as public inputs.

A **single Groth16/BN254 decider** then compresses the whole accumulator
into one proof, cheap to verify on the EVM via the pairing precompiles.

The destination contract verifies that one proof, checks the genesis anchor
equals its configured `z_0` and that `dest_chain_id` matches, confirms the
Poseidon-derived nullifier has not been consumed, and mints wrapped tokens to
the recipient. The event↔chain `chain_root` binding is enforced _inside_ the
co-folded event relation, so no separate cross-proof check is needed.

### 1.1 Replay safety

Each transfer carries a Poseidon-derived **nullifier**

```text
nullifier = Poseidon(source_chain_id, dest_chain_id,
                     tx_hash_lo, tx_hash_hi, log_index, nonce)
```

computed identically off-circuit (by `EventDecoder::compute_nullifier`)
and in-circuit (as a constraint inside `EthEventCircuit`). The
destination contract records every consumed nullifier in a `mapping`.
Including `(source_chain_id, dest_chain_id)` in the preimage prevents
cross-chain replay; including `(tx_hash, log_index, nonce)` makes
collision economically infeasible.

The nullifier is _derived from the `BridgeEvent` fields_, not from the
proof bytes. A malicious `ProofEncoder` cannot alter the nullifier
without invalidating the proof — the in-circuit constraint produces the
canonical value and exposes it as a public input.

### 1.2 Curve and proving-system choices

The framework's trait surface is proving-system agnostic — implementors
choose what backs `ChainProver`. The reference design
selects its primitives to **eliminate the per-circuit trusted setup**:
every relation is committed with KZG drawn from one universal BN254
Powers-of-Tau — the same ceremony the decider reuses — so there is no
per-circuit setup anywhere in the pipeline. (A transparent IPA-over-Pasta
IVC, which removes even the universal setup at the folding layer, is a
supported alternative backend but is incompatible with Sonobe's cheap
EVM decider.)

| Component        | Choice                          | Rationale                                                                                                                                                                                |
| ---------------- | ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| IVC commitment   | KZG over BN254 (Grumpkin cycle) | No per-circuit trusted setup; one universal Powers-of-Tau shared with the decider; required by Sonobe's on-chain decider (transparent IPA-over-Pasta is a supported alternative backend) |
| Folding scheme   | Nova-CycleFold (via Sonobe)     | Folds the chain steps **and** a final event step into one accumulator; no per-step SNARK overhead. Nova (not HyperNova) is what Sonobe ships an on-chain Solidity decider for            |
| Circuit frontend | arkworks R1CS                   | Both the chain step and the event are R1CS relations in one unified step circuit, folded by Nova                                                                                        |
| Curve cycling    | CycleFold                       | Minimises non-native arithmetic when alternating BN254/Grumpkin across folding steps                                                                                                     |
| On-chain decider | Groth16 over BN254              | One decider wraps the whole accumulator; EVM pairing precompiles (≈948k gas as deployed with `z_len = 10`; Sonobe's ~280k headline is `z_len = 1` — see §9.2); a _universal_ Powers-of-Tau, not a per-circuit setup |
| In-circuit hash  | Poseidon                        | 50–100× fewer constraints than SHA-256 in PLONKish; used for header chaining and nullifiers                                                                                              |

The KZG-to-Groth16 pipeline is the single most significant trust-related
choice. The IVC's KZG commitments and the Groth16 decider both draw on one
universal BN254 Powers-of-Tau ceremony, reused across all circuits up to the
supported constraint bound and sound if a single participant discarded their
contribution honestly — there is no _per-circuit_ setup. A transparent
IPA-over-Pasta IVC would remove even this universal exposure at the folding
layer, at the cost of Sonobe's cheap on-chain decider; the framework's
agnostic prover trait admits it as an alternative backend. The framework's `Witness` type carries 32-byte
field elements as opaque little-endian byte arrays, and the encoder is
the one place that knows the byte-order convention for the destination
chain.

---

## 2. The framework crate

`framework/` is the chain-agnostic core. It defines the core traits and the
canonical types they exchange. Every concrete impl lives in `circuits/`
or `relayer/`.

### 2.1 Canonical types (`framework/src/types.rs`)

```rust
pub struct BridgeEvent {
    pub source_chain_id: u64,
    pub dest_chain_id:   u64,
    pub block_number:    u64,
    pub tx_hash:         [u8; 32],
    pub log_index:       u32,
    pub sender:          [u8; 32],   // 32-byte to support non-EVM senders
    pub recipient:       [u8; 32],   // 32-byte to support non-EVM recipients
    pub token:           [u8; 32],   // 0..0 for native asset
    pub amount:          u128,       // u64 lo + u64 hi inside the circuit
    pub nonce:           u64,        // per-sender, monotonic
}
```

`BridgeEvent` is the normalised, chain-agnostic transfer record. Address
and hash fields are 32-byte arrays so the same type fits EVM
(20-byte addresses, zero-padded), Cosmos (bech32 hashed to 32 bytes),
and Solana (32-byte public keys) without changing the canonical type.

```rust
pub struct Witness {
    pub source_chain_id: [u8; 32],
    pub dest_chain_id:   [u8; 32],
    pub block_number:    [u8; 32],
    pub tx_hash:         [u8; 32],
    pub log_index:       [u8; 32],
    pub sender:          [u8; 32],
    pub recipient:       [u8; 32],
    pub token:           [u8; 32],
    pub amount_lo:       [u8; 32],   // low 64 bits of amount
    pub amount_hi:       [u8; 32],   // high 64 bits of amount
    pub nonce:           [u8; 32],
    pub nullifier:       [u8; 32],   // Poseidon, constrained in-circuit
    pub chain_root:      [u8; 32],   // anchors the event to the chain accumulator
}
```

`Witness` is the field-element view consumed by `EventCircuit`. Each
field is a 32-byte little-endian encoding of a field element. The named
struct (rather than a `Vec<[u8; 32]>`) makes field-order mismatches
between decoder and circuit a _compile error_, not a silently wrong
proof.

`amount` is split into `amount_lo` / `amount_hi` because a `u128` does
not fit cleanly with range-decomposition headroom in a single
~254-bit field element. `tx_hash` similarly enters Poseidon as two
16-byte halves padded to 32-byte slots so each half is well below the
field modulus.

```rust
pub struct RawProof {
    pub proof_bytes:   Vec<u8>,         // CanonicalSerialized prover output
    pub public_inputs: Vec<[u8; 32]>,   // 32-byte LE field elements
}
```

`RawProof` is the opaque output of a `ChainProver`.
The framework does not parse proof bytes — that responsibility belongs
to `ProofEncoder`, which knows the destination chain's calldata
convention.

```rust
#[derive(Debug, Error)]
pub enum BridgeError {
    Circuit(String),       // circuit construction / native step mismatch
    Proving(String),       // prover backend failure
    Verification(String),  // on-chain or off-chain verification failure
    SourceChain(String),   // source RPC / parsing failure
    Destination(String),   // destination RPC / submission failure
    Pipeline(String),      // pipeline orchestration failure
    Codec(String),         // decoder / encoder failure
}
```

A single error type with case-specific variants — used throughout the
framework. Each variant carries a `String` for the underlying cause.

### 2.2 Circuit traits

#### `ChainCircuit` (`framework/src/circuit/chain.rs`)

Defines what a "valid block-header transition" looks like for a specific
source chain. Implementors provide:

```rust
pub trait ChainCircuit: Clone + Send + Sync + Debug {
    type Field: ark_ff::PrimeField;
    type StepInput: Clone + Send + Sync + Default + Debug;
    type StepInputVar: Clone + Debug
        + ark_r1cs_std::alloc::AllocVar<Self::StepInput, Self::Field>;

    fn state_len(&self) -> usize;
    fn initial_state(&self) -> Vec<Self::Field>;
    fn validate_input(
        &self,
        z_i: &[Self::Field],
        input: &Self::StepInput,
    ) -> Result<(), BridgeError>;
    fn step_native(
        &self,
        z_i: &[Self::Field],
        input: &Self::StepInput,
    ) -> Result<Vec<Self::Field>, BridgeError>;
    fn step_constraints(
        &self,
        cs: ConstraintSystemRef<Self::Field>,
        z_i: &[FpVar<Self::Field>],
        input: &Self::StepInputVar,
    ) -> Result<Vec<FpVar<Self::Field>>, SynthesisError>;
}
```

The contract:

- `initial_state()` is the deployer-anchored `z_0`. The destination
  contract holds a copy of `z_0` as immutable state and rejects any
  proof whose `chainPubSignals[0..k]` does not match.
- `validate_input(z_i, input)` is called _before_ every fold step.
  It is the chain-agnostic place where an implementor pre-checks
  invariants — block numbers are strictly increasing, parent-hash
  agreement, locally re-computed commitments match — and returns
  `BridgeError::Circuit` on the first mismatch, so the prover does
  not waste time on inputs that will fail in-circuit.
- `step_native` and `step_constraints` must mirror each other exactly.
  The native path is what the prover uses to compute witness values;
  the constraint path is what the SNARK proves. Any divergence between
  them is a silent wrong-statement-proof bug, which is why both
  are required by the trait.

#### `EventCircuit` (`framework/src/circuit/event.rs`)

Defines the **event-inclusion relation** that is folded — as the final
step of the unified step circuit — into the chain accumulator:

```rust
pub trait EventCircuit: Clone + Send + Sync + Debug {
    type Field: ark_ff::PrimeField;
    type EventWitness: Clone + Send + Sync + Debug + Default;
    /// In-circuit (allocated) form of the witness. The co-fold adapter only
    /// ever sees allocated variables inside the folding step, so the witness
    /// reaches `event_constraints` as this `AllocVar` form.
    type EventWitnessVar: Clone + Debug + AllocVar<Self::EventWitness, Self::Field>;
    type PublicInputs: Clone + Send + Sync;

    /// Constraints for the event step + state projection. Binds the event to
    /// the accumulator's `chain_root` (`z_i[2]`) in-circuit — so no external
    /// cross-proof check is needed on the destination — and returns the
    /// event-step output state `z_{i+1}`: the chain portion of `z_i` unchanged,
    /// followed by the event public fields.
    fn event_constraints(
        &self,
        cs: ConstraintSystemRef<Self::Field>,
        z_i: &[FpVar<Self::Field>],
        witness: &Self::EventWitnessVar,
    ) -> Result<Vec<FpVar<Self::Field>>, SynthesisError>;

    /// Number of fresh state slots the event step contributes beyond the
    /// chain portion (`chain_root` is shared, so it is not counted). The
    /// unified `state_len` is `chain.state_len() + extra_state_len()`.
    fn extra_state_len(&self) -> usize;

    fn public_inputs(
        &self,
        witness: &Self::EventWitness,
    ) -> Result<Self::PublicInputs, BridgeError>;

    fn serialize_public_inputs(inputs: &Self::PublicInputs) -> Vec<u8>;
}
```

`event_constraints` is the relation the unified step circuit applies at its
final fold step, after the chain steps. It receives the accumulator state `z_i`
so it can bind `chain_root` and project the event fields into the output state
the decider surfaces (see §3.3). `public_inputs` projects the full `Witness`
down to the subset the on-chain verifier checks (nullifier, dest chain,
amount, recipient, etc.); `serialize_public_inputs` is the _single source
of truth_ for the public-input byte order. Concrete circuits use the
canonical `Witness` type as `EventWitness` (and a matching `WitnessVar` as
`EventWitnessVar`), which structurally enforces field-layout consistency
between decoder and circuit.

### 2.3 Prover trait

A single prover folds **both** relations into one accumulator and wraps it
in one decider:

```rust
pub trait ChainProver<C: ChainCircuit>: Send + Sync {
    fn prover_step(&mut self, input: C::StepInput) -> Result<(), BridgeError>;
    fn fold_event(&mut self, witness: Witness) -> Result<(), BridgeError>;
    fn finalize(&mut self) -> Result<RawProof, BridgeError>;
    fn current_step(&self) -> usize;
}
```

`ChainProver` is stateful: `prover_step` folds one block header into the
running accumulator; `fold_event` runs the **final event step** of the unified
circuit (built from the canonical `Witness`), folding it into the _same_
accumulator and binding it to the current `chain_root`; `finalize` runs the single Groth16 decider
over the whole accumulator and returns one `RawProof`.

There is no separate event prover and no separate event proof: the encoder
receives a single `RawProof` carrying the proof bytes and the combined
(chain + event) public inputs together, so they cannot drift apart.

### 2.4 Codec traits

```rust
pub trait EventDecoder: Send + Sync {
    fn decode(&self, raw: RawEvent) -> Result<BridgeEvent, BridgeError>;
    fn compute_nullifier(&self, event: &BridgeEvent) -> Result<[u8; 32], BridgeError>;
    fn to_witness(
        &self,
        event: &BridgeEvent,
        chain_root: [u8; 32],
    ) -> Result<Witness, BridgeError>;
}

pub trait ProofEncoder: Send + Sync {
    fn encode(
        &self,
        proof: RawProof,
        event_data: &BridgeEvent,
    ) -> Result<RelayBundle, BridgeError>;
}
```

`EventDecoder` is the wire-format-aware piece on the source side: it
parses raw log bytes into a `BridgeEvent`, computes the Poseidon
nullifier, and builds the full `Witness`. The nullifier computation is
split from `to_witness` because the relayer needs to check
`is_nullifier_used` _before_ running the chain prover — and the
nullifier does not depend on `chain_root`.

`ProofEncoder` is the wire-format-aware piece on the destination side:
it consumes the single `RawProof` and the `BridgeEvent`, produces a
`RelayBundle` in exactly the byte layout the destination chain's
`submit` calldata expects. For an EVM destination, this means
ABI-encoding the decider's Groth16 proof, the public-signal array,
and the `bytes32` nullifier; for a CosmWasm destination, a JSON or
protobuf message; for a Solana destination, a borsh-serialised
instruction. Every chain-specific calldata quirk lives in exactly one
file.

### 2.5 Source-reader / destination-submitter traits

```rust
#[async_trait]
pub trait SourceChainReader: Send + Sync {
    async fn fetch_header(&self, block_number: u64) -> Result<RawHeader, BridgeError>;
    async fn latest_block_number(&self) -> Result<u64, BridgeError>;
    async fn fetch_events(
        &self,
        from_block: u64,
        to_block: u64,
    ) -> Result<Vec<RawEvent>, BridgeError>;
    fn chain_id(&self) -> u64;
}

#[async_trait]
pub trait DestinationChainSubmitter: Send + Sync {
    async fn submit(&self, bundle: &RelayBundle) -> Result<Vec<u8>, BridgeError>;
    async fn is_nullifier_used(&self, nullifier: &[u8]) -> Result<bool, BridgeError>;
}
```

These are the only async traits in the framework — they wrap RPC
clients. `SourceChainReader` is read-only; an `EthereumSource` holds no
signing key and any party with access to a source-chain RPC can run
the relayer. `DestinationChainSubmitter` is the only component that holds
a wallet, and only to pay gas — the destination contract accepts
submissions from any address, so the wallet has no privileged role.
Destination-side **verification** is not a Rust trait at all: it is
realised on-chain by `BridgeDest.sol` calling the generated verifier
contracts (see §5.2). `DestinationChainSubmitter` only _submits_.

`RawHeader` and `RawEvent` are chain-agnostic envelopes:

```rust
pub struct RawHeader {
    pub block_number: u64,
    pub parent_hash:  Vec<u8>,
    pub state_root:   Vec<u8>,
    pub raw:          Vec<u8>,    // chain-native encoding (RLP, CBOR, …)
}

pub struct RawEvent {
    pub msg_id:       Vec<u8>,    // chain-native unique log identifier
    pub block_number: u64,
    pub data:         Vec<u8>,    // chain-native event payload
}
```

The decoder is responsible for interpreting `msg_id` and `data`.

### 2.6 The pipeline (`framework/src/relayer/pipeline.rs`)

```rust
pub struct RelayBundle {
    pub proof:         Vec<u8>,
    pub public_inputs: Vec<u8>,
    pub nullifier:     Vec<u8>,
}

pub struct RelayPipeline<CC, EC, CP, SC, DV>
where
    CC: ChainCircuit,
    EC: EventCircuit,
    CP: ChainProver<CC>,
    SC: SourceChainReader,
    DV: DestinationChainSubmitter,
{ /* … */ }

impl /* … */ {
    pub async fn relay(
        &mut self,
        from_block: u64,
        to_block:   u64,
    ) -> Result<RelayBundle, BridgeError>;
}
```

The pipeline composes the trait instances into a single generic struct.
It takes one type parameter per seam, so each end-user binary picks its
concrete chain backends once and the rest of the code is type-safe by
construction. `relay(from, to)` is the entry point that drives one full
cycle: fetch headers → fold chain → fetch events → co-fold event →
finalize → encode → submit.

---

## 3. The circuits crate

`circuits/` is the canonical concrete reference implementation. It
provides Ethereum-specific implementations of `ChainCircuit` and
`EventCircuit`, the Sonobe `FCircuit` adapter, the wire-format decoder,
and a single source-of-truth Poseidon configuration.

### 3.1 `BlockHeaderCircuit`

```rust
pub struct BlockHeaderCircuit<F: PrimeField> {
    pub poseidon_config: PoseidonConfig<F>,
    pub genesis:         GenesisHeader<F>,
}
```

Implements `ChainCircuit` with a 3-element state vector

```text
z = [block_number, header_hash, chain_root]
    z[0]  strictly incrementing
    z[1]  Poseidon(block_number, parent_hash, state_root)
    z[2]  Poseidon(prev_chain_root, header_hash)
```

and four per-step constraints:

| #   | Constraint                                                               |
| --- | ------------------------------------------------------------------------ |
| 1   | `new_block_number == prev_block_number + 1`                              |
| 2   | `parent_hash == prev_header_hash`                                        |
| 3   | `new_header_hash == Poseidon(new_block_number, parent_hash, state_root)` |
| 4   | `new_chain_root == Poseidon(prev_chain_root, new_header_hash)`           |

`header_hash` is a circuit-internal commitment, _not_ the keccak256
of the RLP-encoded Ethereum header. The framework chooses Poseidon
because keccak over a full Ethereum header in-circuit would dominate
the constraint count for no security gain at this layer — what matters
is that `header_hash` is bound to `(block_number, parent_hash,
state_root)` in a way the destination can recognise, and that the
`chain_root` recurrence makes the whole sequence tamper-evident.

`chain_root` is a Merkle-style accumulator: each step folds the new
`header_hash` into the previous `chain_root`. After folding `N` blocks,
`chain_root` is a single field element that commits to the entire
sequence `(header_hash_0, …, header_hash_N)`. This is what the event
relation binds against.

#### Genesis anchor

```rust
pub struct GenesisHeader<F: PrimeField> {
    pub block_number: F,
    pub header_hash:  F,
    pub chain_root:   F,
}
```

`initial_state()` returns `[genesis.block_number, genesis.header_hash,
genesis.chain_root]`. Without an anchor, the IVC proves only "I folded
_a_ chain"; with one, it proves "I folded _the_ chain anchored at
`z_0`". The destination contract carries the same triple as
immutable state and rejects proofs that do not start from it. Changing
the genesis requires regenerating the verifier and redeploying
`BridgeDest` — that's deliberate.

For a Sepolia → Hoodi deployment, the genesis is typically the block at
which `BridgeSource.sol` was itself deployed: events earlier than that
are irrelevant, so folding only needs to start from there.

### 3.2 `ChainFCircuit` adapter

```rust
pub struct ChainFCircuit<C: ChainCircuit> { /* … */ }
impl<C: ChainCircuit> folding_schemes::frontend::FCircuit<C::Field>
    for ChainFCircuit<C> { /* … */ }
```

This is the seam between the framework's `ChainCircuit` trait and the
folding-scheme backend's circuit trait. Developers implement
`ChainCircuit`; the framework handles the integration. The adapter
forwards `state_len` and `generate_step_constraints` to the inner
`ChainCircuit::step_constraints`, lifting the chain-agnostic trait into
whatever shape the proving backend requires.

Because a Nova accumulator folds instances of a **single** relaxed-R1CS
relation, the chain and event relations are fused into **one** step circuit here:
`generate_step_constraints` carries a step-type selector and dispatches to
`ChainCircuit::step_constraints` on header steps and to
`EventCircuit::event_constraints` on the final event step. The two framework
traits stay separate for developer ergonomics; the adapter is what unifies them
into the one step relation Sonobe folds — there is no second, heterogeneous
circuit.

The backend is **Sonobe's Nova-CycleFold** folding scheme: `ChainFCircuit`
implements Sonobe's `FCircuit`, and Sonobe folds the resulting relaxed-R1CS step
relation over the BN254/Grumpkin cycle via NIFS with KZG commitments. The chain
step circuit keeps the arkworks constraint-system surface the `ChainCircuit`
trait already exposes. A HyperNova/CCS backend would change only the _folding
scheme_, not the trait surface; it is noted as future work and is not part of the
shipped system, because Sonobe generates an on-chain Solidity decider only for
the Nova-CycleFold decider.

### 3.3 `EthEventCircuit` and the co-folded event relation

```rust
pub struct EthEventCircuit {
    pub poseidon_config: PoseidonConfig<BnFr>,   // BN254 scalar field
}

impl EventCircuit for EthEventCircuit {
    type Field        = BnFr;
    type EventWitness = framework::Witness;
    type PublicInputs = EthEventPublicInputs;
}
```

`EthEventCircuit` is the _framework-trait_ view: it knows the public-input
projection, the off-circuit Poseidon nullifier computation, and the
`event_constraints` relation. That relation is expressed over the **same
BN254 scalar field as the chain steps** (an arkworks constraint synthesizer,
`EthEventSynth`), so it is fused into the **single step circuit** Sonobe folds
and applied as the **final fold step** — natively, over one step relation, with no
non-native recursion and no separate event circuit. There is no
separate event proof and no separate event prover: the chain prover's
`fold_event` runs that final step and the single decider attests to the whole
accumulator.

```rust
pub struct EthEventSynth {
    pub poseidon_config: PoseidonConfig<BnFr>,
    pub witness: Option<Witness>,   // None = shape only, Some = real assignment
}
```

`None` lets the same relation serve setup/preprocessing (structure only) and
folding (real assignments).

The relation encodes three constraint families:

1. **Poseidon nullifier.** An in-circuit Poseidon sponge absorbs
   `(source_chain_id, dest_chain_id, tx_hash_lo, tx_hash_hi, log_index, nonce)`
   in exactly the same order as `EthEventCircuit::compute_nullifier`, and
   constrains the squeezed value to equal the `nullifier` public input.
   Off-circuit and in-circuit Poseidon parameters come from the single
   `poseidon_config()` source of truth, so the two cannot drift.
2. **u64 limb range checks.** `amount_lo` and `amount_hi` are bit-decomposed
   and all bits at indices ≥ 64 are constrained to zero. Without this, a
   malicious prover could overstate the destination mint by setting
   `amount_hi` beyond 2^64−1.
3. **chain_root binding + public-input projection.** The event step binds its
   `chain_root` to the accumulator's folded `chain_root` _in-circuit_, and
   exposes the eight `EthEventPublicInputs` fields (`nullifier,
dest_chain_id, amount_lo, amount_hi, recipient, token, block_number,
chain_root`) as public IO in the canonical order Solidity expects in
   `pubSignals[]`.

It does _not_ verify Merkle inclusion of the event into a specific block.
That responsibility is delegated to the chain relation via the `chain_root`
the event step binds against: the relayer folds the chain up to the block
containing the event, then runs the final event step against the resulting
`chain_root` — so the event↔chain binding is an in-circuit constraint, not a
destination-side check.

> **Surfacing the event's public inputs (decided).** The eight event fields
> must appear among the **final decider's** public inputs so `BridgeDest.sol`
> can read them. This is done by **state-vector carry**: the unified step
> circuit's state is `z = [block_number, header_hash, chain_root, nullifier,
dest_chain_id, amount_lo, amount_hi, recipient, token, block_number_evt]`
> (len 10). `chain_root` is `z[2]`; the other seven event fields occupy
> `z[3..10]`, filled by `event_constraints` on the final fold step. Sonobe's
> decider already surfaces `z_0` and `z_N`, so the event fields reach the
> on-chain calldata through `z_N` with no extra plumbing — the alternative
> (exposing per-instance folded IO) was rejected as non-standard for Sonobe's
> `decider_eth`. This is now **pinned**: the generated `NovaDecider` verifier
> takes `verifyOpaqueNovaProofWithInputs(steps, uint256[10] z0, uint256[10] zN,
uint256[25] proof)`, so `BridgeDest.sol` reads the event fields straight out
> of `zN` at the indices below.

#### Unified state layout (`z`) and on-chain reads

The unified state vector `z` (len 10) _is_ the on-chain ABI — `BridgeDest.sol`
reads each event field positionally out of `zN` (= `z_N`). Reordering or
inserting a field is a protocol break. The chain portion is `z[0..3]`; the
event step fills `z[3..10]` and binds `chain_root` (`z[2]`).

| `zN` index | Field              | On-chain check                                                         |
| ---------- | ------------------ | ---------------------------------------------------------------------- |
| 0          | `block_number`     | (chain head) informational                                             |
| 1          | `header_hash`      | (chain head) informational                                             |
| 2          | `chain_root`       | bound to the accumulator's `chain_root` in-circuit (no on-chain check) |
| 3          | `nullifier`        | `== bytes32 nullifier` arg; recorded in replay registry                |
| 4          | `dest_chain_id`    | `== BridgeDest.destChainId`                                            |
| 5          | `amount_lo`        | range-checked `≤ 2^64−1`; combined with hi into mint amount            |
| 6          | `amount_hi`        | range-checked `≤ 2^64−1`                                               |
| 7          | `recipient`        | cast to `address` for `wrappedETH.mint`                                |
| 8          | `token`            | informational (native = `0x0…0`)                                       |
| 9          | `block_number_evt` | informational (source block at which lock was emitted)                 |

`UNIFIED_STATE_LEN = 10` is an exported `const` (in `circuits` and the relayer
encoder) in lockstep with this layout. The genesis anchor checks `z0[0..3]`
against the deployer-configured `(blockNumber, headerHash, chainRoot)`.

### 3.4 `EthereumEventDecoder`

```rust
pub struct EthereumEventDecoder {
    pub source_chain_id: u64,
    pub circuit:         EthEventCircuit,
}
```

Implements `EventDecoder` for EVM-flavoured source chains. The wire
format it expects, mirroring `BridgeSource.sol`:

- `RawEvent::msg_id` — 36 bytes: `tx_hash (32) || log_index (4 BE)`
- `RawEvent::data` — exactly 192 bytes (= `EVM_LOG_DATA_LEN`),
  six 32-byte ABI words in this order:

| Offset       | Field         | Solidity type |
| ------------ | ------------- | ------------- |
| `[0..32]`    | `sender`      | `address`     |
| `[32..64]`   | `recipient`   | `bytes32`     |
| `[64..96]`   | `token`       | `address`     |
| `[96..128]`  | `amount`      | `uint128`     |
| `[128..160]` | `destChainId` | `uint64`      |
| `[160..192]` | `nonce`       | `uint64`      |

`decode` returns a `BridgeEvent`. `to_witness(event, chain_root)`
produces the full `Witness`, including the Poseidon nullifier (which it
delegates to `EthEventCircuit::compute_nullifier`, so off-circuit and
in-circuit nullifiers cannot drift). `compute_nullifier(event)` is the
standalone variant the relayer uses for replay checks before folding.

### 3.5 Canonical Poseidon configuration

```rust
pub fn poseidon_config() -> PoseidonConfig<BnFr> { /* … */ }
```

Single source of truth for the BN254 Poseidon parameters
(full rounds 8, partial rounds 31, α 5, rate 2, capacity 1; MDS
matrix derived from a fixed seed). Used by `BlockHeaderCircuit`,
`EthEventCircuit`, `EthEventSynth`, and `EthereumEventDecoder`.
Two call sites disagreeing on these numbers would silently produce
mismatched nullifiers — keeping them in one function eliminates that
hazard.

Both the chain accumulator (folded by Sonobe Nova) and the event
relation (co-folded into the same accumulator) operate on the BN254 scalar field, so a
single Poseidon config covers the entire reference implementation.

---

## 4. Adding a new source chain — the recipe

A "Tier-1" developer (someone targeting a new source chain) does the
following:

1. **Define a `StepInput` and `StepInputVar`.** These describe one
   block-header transition's native fields and their in-circuit
   `FpVar` counterparts. Implement `AllocVar<StepInput, F>` for the
   var.
2. **Implement `ChainCircuit`.** Choose a `state_len` and what
   commitments live in it (block number, parent hash, accumulator
   root). Write `step_native` and `step_constraints` so they compute
   the same function. Write `validate_input` to catch malformed
   inputs early. Pin a `GenesisHeader` for the deployment.
3. **Implement `EventDecoder`.** Define your chain's lock-event wire
   format and parse it into the canonical `BridgeEvent`. Make
   `compute_nullifier` and `to_witness` route through the canonical
   formula — re-use `EthEventCircuit::compute_nullifier` or the
   equivalent for your chain.
4. **Implement `SourceChainReader`.** Wrap your chain's RPC client. The
   trait is async; `EthereumSource` (using `alloy`) is the reference
   implementation.
5. **Build the prover.** Wrap your `ChainCircuit` in the framework's
   FCircuit adapter, hand it to a `ChainProver` impl over the folding
   scheme of your choice. The reference implementation uses **Nova**
   over the BN254/Grumpkin cycle; because `ChainProver` is generic over any
   `ChainCircuit`, the same prover backend is reused for a new chain rather than
   reimplemented.

That is the complete recipe. The pipeline, the encoder, the event
circuit, the destination, and the nullifier formula are all reused
unchanged. Adding a new _destination_ chain is the mirror process:
implement `EventCircuit` + `ProofEncoder` + `DestinationChainSubmitter`
for the target.

---

## 5. The contracts

`contracts/` is a Foundry project containing three Solidity files. They
are the canonical on-chain shape; non-EVM destinations use the same
_concepts_ expressed in their native runtime.

### 5.1 `BridgeSource.sol`

```solidity
event TokenLocked(
    address sender,
    bytes32 recipient,
    address token,
    uint128 amount,
    uint64  destChainId,
    uint64  nonce
);

function lock(bytes32 recipient, uint64 destChainId) external payable;
```

All six event fields are non-indexed so the log `data` is exactly
192 bytes = the canonical `EVM_LOG_DATA_LEN`. The relayer's
`EthereumSource` filters logs by `TokenLocked::SIGNATURE_HASH`
(derived at compile time via `alloy_sol_types::sol!`), so the Rust
filter and the Solidity signature cannot drift.

`lock` enforces:

- `msg.value > 0`
- `msg.value <= type(uint128).max` (matches the canonical u128 type)
- `recipient != bytes32(0)`
- `destChainId != 0`

and increments a per-sender `uint64 nonce`. The contract holds no
admin role, no upgrade path, no token allowlist — it just locks ETH
and emits.

### 5.2 `BridgeDest.sol`

The destination is the only contract with real verification logic.
Its `submit` shape is the canonical wire format the relayer + encoder
target; its `IDeciderVerifier` interface matches the **Sonobe-generated
`NovaDecider`** verifier for the co-folded accumulator (chain + event), so that
decider contract drops in unchanged. (The decider is a Groth16/BN254 SNARK,
so one pairing-based verification — ≈948k gas as deployed (§9.2) — covers _both_
relations.) The
verifier and this interface are emitted by
`SonobeChainProver::render_solidity_verifier` (see `contracts/src/NovaDecider.sol`),
which is what pins the layout below.

```solidity
interface IDeciderVerifier {
    // Sonobe-generated Nova-CycleFold/Groth16 decider over the co-folded
    // accumulator (chain + event). The 25-word `proof` packs the folded
    // commitments, the decider's Groth16 elements, and the KZG opening data,
    // in the exact order Sonobe's prepare_calldata_for_nova_cyclefold_verifier
    // emits. `initial_state`/`final_state` are the unified state vectors z₀/z_N
    // (len 10), so the event fields ride in `final_state` (see §3.3).
    function verifyOpaqueNovaProofWithInputs(
        uint256 steps,
        uint256[10] calldata initial_state,
        uint256[10] calldata final_state,
        uint256[25] calldata proof
    ) external view returns (bool);
}

constructor(
    address _decider,             // the single Nova-CycleFold decider verifier
    uint64  _destChainId,
    uint256 _genesisBlockNumber,
    uint256 _genesisHeaderHash,
    uint256 _genesisChainRoot
);

function submit(
    uint256                 steps,
    uint256[10]  calldata   z0,        // z₀ (unified genesis; event slots zero)
    uint256[10]  calldata   zN,        // z_N (chain head + event public fields)
    uint256[25]  calldata   proof,     // single Nova-CycleFold decider proof
    bytes32                 nullifier
) external;

function isNullifierUsed(bytes32 nullifier) external view returns (bool);
```

#### `z0` / `zN` layout

Both are `uint256[10]` unified state vectors (see §3.3). The contract reads
each slot by named constant (`Z_BLOCK_NUMBER = 0`, …, `Z_BLOCK_NUMBER_EVT = 9`).
The chain portion is `z[0..3]`; the genesis anchor checks `z0[0..3]` against the
configured `(blockNumber, headerHash, chainRoot)`; the event public fields are
read from `zN[3..10]`.

#### `proof` layout

The 25-word `uint256[25]` proof is exactly what Sonobe's
`prepare_calldata_for_nova_cyclefold_verifier` emits: the running/incoming
folded commitments (`U_i.cmW`, `U_i.cmE`, `u_i.cmW`), the folding `cmT`/`r`, the
decider's Groth16 `(pA, pB, pC)`, and the KZG challenges/evaluations/proofs. The
destination contract never interprets it — it forwards the array verbatim to the
decider. The relayer produces these 25 BE words in `SonobeChainProver::finalize`
(≈800 bytes) and `EthereumDestination` reshapes them into the `uint256[25]`
calldata argument; the encoder enforces the length (`PROOF_BYTES_LEN`).

#### Checks performed by `submit`

In this order — cheap calldata checks first, expensive proof
verification last, so a bad submission reverts before any pairing
work:

1. **Genesis anchor** — `z0[0..3] == (genesisBlockNumber, genesisHeaderHash,
genesisChainRoot)`. Three separate `require`s so the revert reason
   pinpoints which field disagrees.
2. **Destination chain binding** — `zN[Z_DEST_CHAIN_ID] ==
uint256(destChainId)`. The event must be addressed to this
   contract's chain.
3. **Nullifier consistency** — `bytes32(zN[Z_NULLIFIER]) ==
nullifier`. The bytes32 argument must equal the proven value. The
   proof itself is what makes the nullifier unforgeable; this check
   exists only so the registry entry matches the proof.
4. **Replay prevention** — `!nullifiers[nullifier]`.
5. **Amount limb range** — both `amount_lo` and `amount_hi` must be
   `≤ 2^64 − 1` (also enforced in-circuit).
6. **Proof verification** — `decider.verifyOpaqueNovaProofWithInputs(steps, z0, zN, proof)` — one call covers chain + event. The event↔chain `chain_root` binding is enforced _inside_ the proof, so no separate cross-proof check is needed.

If all pass: the nullifier is recorded, `amount = (amount_hi << 64) |
amount_lo` is reassembled into a `uint128`, and `wrappedETH.mint(
recipient, amount)` is called. A `TransferCompleted(recipient, amount,
nullifier)` event is emitted.

### 5.3 `WrappedETH.sol`

An OpenZeppelin ERC-20 deployed _by_ `BridgeDest` from inside its
constructor. The bridge address is set immutably to `msg.sender` at
construction time — no admin role, no setter, no upgradeability,
nothing to compromise post-deployment. Only the bridge can mint and
burn; burn is the entry point for the reverse direction (Hoodi → Sepolia)
once the framework gains symmetric support.

---

## 6. The relayer

`relayer/` is the off-chain runtime. It is a single binary that
implements the EVM concrete impls of every framework trait and drives
the polling main loop.

### 6.1 `EthereumSource` (`relayer/src/ethereum/source.rs`)

Implements `SourceChainReader` against any EVM JSON-RPC. Built on `alloy`.

- `fetch_header(n)` calls `eth_getBlockByNumber`.
- `latest_block_number()` calls `eth_blockNumber`. (A production
  deployment should swap this for `BlockNumberOrTag::Finalized` to be
  reorg-safe.)
- `fetch_events(from, to)` filters logs by `bridge_address` and
  `TokenLocked::SIGNATURE_HASH`, parses each into a `RawEvent` with
  `msg_id = tx_hash || log_index`.

Read-only. Holds no signing key. Any party with RPC access can run it.

### 6.2 `EthereumDestination` (`relayer/src/ethereum/destination.rs`)

Implements `DestinationChainSubmitter`. Reshapes a `RelayBundle` into the
`sol!`-generated `submitCall` (`steps`, `z0[10]`, `zN[10]`, `proof[25]`,
`nullifier`) — the single source of truth for the destination ABI — by
splitting the bundle's big-endian public-input words into `steps`/`z0`/`zN` and
its proof bytes into the 25 proof words. Sends the transaction; awaits one
confirmation; returns the transaction hash. `is_nullifier_used(nullifier)` is a
read-only `eth_call`.

### 6.3 `EVMProofEncoder` (`relayer/src/ethereum/encoder.rs`)

Implements `ProofEncoder` for the EVM destination. Validates that:

- `event_data.dest_chain_id != 0`
- `proof.public_inputs.len() == PUBLIC_INPUTS_LEN`
  (21 = `i` + z₀(10) + z_N(10))
- `proof.proof_bytes.len() == PROOF_BYTES_LEN`
  (800 = `EVM_PROOF_WORDS` (25) × 32 BE)

then packs `proof.public_inputs` (each limb LE→BE reversed) and passes the
25-word decider proof through verbatim into a `RelayBundle`, extracting the
nullifier from the `z_N` nullifier slot (also LE→BE reversed for `bytes32`
compatibility). `EthereumDestination` is the one place that reshapes the bundle
bytes into the structured `submit` calldata.

The single `sol!` block at the top of `destination.rs` is the _only_ place
the destination's `submit` ABI lives in Rust; the encoder shares the wire
constants (`UNIFIED_STATE_LEN`, `EVM_PROOF_WORDS`, `PUBLIC_INPUTS_LEN`) with it,
so a schema drift between encoder and submitter is a Rust compile error.

### 6.4 Main loop (`relayer/src/main.rs`)

```text
loop {
    latest = source.latest_block_number()
    while current_block < latest {
        events = source.fetch_events(current_block, current_block + batch)
        for event in events:
            bridge_event   = decoder.decode(event)
            nullifier      = decoder.compute_nullifier(&bridge_event)
            if destination.is_nullifier_used(&nullifier): skip
            chain_prover.prover_step(...)    // fold up to event.block_number
            chain_root     = parse_chain_root(&chain_prover.state())
            witness        = decoder.to_witness(&bridge_event, chain_root)
            chain_prover.fold_event(witness) // fold the final event step
            raw            = chain_prover.finalize()  // single decider proof
            bundle         = encoder.encode(raw, &bridge_event)
            destination.submit(&bundle)
        current_block += batch
    }
    sleep(poll_interval)
}
```

The replay-check via `is_nullifier_used` happens _before_ the expensive
chain prover runs — the relayer skips already-relayed events for free.

### 6.5 Configuration

All runtime configuration is environment-variable driven; the binary
itself contains no hardcoded chain IDs or addresses. The example
deployment (Sepolia → Hoodi) is set in `.env`, with `.env.example`
documenting every variable:

| Variable                | Meaning                                                 |
| ----------------------- | ------------------------------------------------------- |
| `SOURCE_RPC_URL`        | HTTP RPC endpoint for the source chain                  |
| `DEST_RPC_URL`          | HTTP RPC endpoint for the destination chain             |
| `SOURCE_CHAIN_ID`       | EIP-155 chain id of source (e.g. 11155111 = Sepolia)    |
| `DEST_CHAIN_ID`         | EIP-155 chain id of destination (e.g. 560048 = Hoodi)   |
| `BRIDGE_SOURCE_ADDRESS` | deployed `BridgeSource.sol` address                     |
| `BRIDGE_DEST_ADDRESS`   | deployed `BridgeDest.sol` address                       |
| `START_BLOCK`           | block to begin scanning from (default `0`)              |
| `BLOCK_BATCH`           | blocks per scan cycle (default `100`)                   |
| `POLL_INTERVAL_SECS`    | seconds between cycles (default `12`, one Sepolia slot) |

Foundry-side variables (`SEPOLIA_RPC_URL`, `HOODI_RPC_URL`,
`PRIVATE_KEY`, `ETHERSCAN_API_KEY`) are kept as separate aliases for
the deploy scripts.

---

## 7. End-to-end flow for a single transfer

A user wants to bridge `1 ETH` from Sepolia to Hoodi. The full
lifecycle:

1. **Lock on source.** User calls
   `BridgeSource.lock{value: 1 ether}(recipient, 560048)` on Sepolia.
   The contract increments the user's nonce, emits
   `TokenLocked(user, recipient, 0x0…0, 1e18, 560048, nonce)`.
2. **Relayer detects the event.** The next polling cycle calls
   `fetch_events(from, to)`, finds the log, parses it via
   `EthereumEventDecoder::decode` into a `BridgeEvent`.
3. **Replay-skip check.** Relayer computes
   `nullifier = Poseidon(11155111, 560048, tx_hash_lo, tx_hash_hi,
log_index, nonce)` and calls
   `destination.is_nullifier_used(&nullifier)`. If `true`, skip.
4. **Fold the chain.** Relayer folds Sepolia block headers from
   `genesis.block_number + 1` up to (and including) the event's block
   via `chain_prover.prover_step(...)`. The accumulator's `chain_root`
   is read from `chain_prover.state()` — no proof is produced yet.
5. **Witness construction.** Relayer calls
   `decoder.to_witness(&bridge_event, chain_root)` to build the
   13-field `Witness` (including the same nullifier from step 3 and
   the `chain_root` from step 4).
6. **Fold the event step + finalize.** Relayer calls
   `chain_prover.fold_event(witness)`, which runs the unified circuit's final
   event step — binding it to the accumulator's `chain_root` — and folds it into
   the same accumulator, then `chain_prover.finalize()` runs the single Groth16
   decider over the whole accumulator. The result is one `RawProof` whose
   `proof_bytes` is the 25-word Nova-CycleFold decider proof (≈800 bytes) and
   whose `public_inputs` carry `i ++ z₀ ++ z_N` (21 limbs); the event public
   fields ride in `z_N[3..10]`.
7. **Encode + submit.** `EVMProofEncoder::encode(raw, &bridge_event)`
   validates arity + lengths, produces a `RelayBundle`.
   `EthereumDestination::submit(&bundle)` ABI-encodes the `submitCall`,
   broadcasts the transaction on Hoodi, waits for one confirmation.
8. **On-chain verification.** `BridgeDest.submit` runs the checks from
   section 5.2: genesis equality, dest-chain binding, nullifier
   consistency, replay, amount range, then verifies the single decider
   proof (which covers chain + event, with the `chain_root` binding
   enforced in-circuit).
9. **Mint.** `nullifiers[nullifier] = true`. `amount = (hi << 64) |
lo` reassembled. `wrappedETH.mint(recipient, amount)` deposits
   1e18 wETH to the recipient on Hoodi. `TransferCompleted` event
   emitted.

The user has 1 wETH on Hoodi. The 1 ETH remains locked on Sepolia.
The reverse direction (burn-and-unlock) is the mirror flow with the
roles of `BridgeSource` and `BridgeDest` swapped — the framework's
abstractions are symmetric.

**Multiple events in one block.** Steps 4–9 run once per _event_, not per block.
The chain fold (step 4) is **shared**: `fold_to` is incremental and stateful, so
the first event in a block folds the headers up to it and every later event in
the same block reuses that accumulator (the second `fold_to` is a no-op). Each
event is then co-folded as its _own_ final step (`fold_event`) and finalised into
its own proof, nullifier, submission, and mint — so proving is **sequential, one
decider run per event**. Correctness across same-block events rests on three
invariants the pipeline guarantees: the event branch leaves the chain portion
`z[0..3]` unchanged (so every event reads the same `chain_root`); `finalize`
immediately follows its `fold_event` (so `z_N` carries _that_ event's fields);
and nullifier uniqueness prevents any double-mint. See §9.2 for the cost
implications and how batching could amortise them.

---

## 8. Security model

### 8.1 What the framework trusts

- **The deployer's choice of genesis.** Whoever deploys `BridgeDest`
  picks the `(genesisBlockNumber, genesisHeaderHash, genesisChainRoot)`
  triple. The framework cannot tell whether this matches a real
  block on the source chain or some attacker-chosen anchor; that is
  a deployment-time configuration question.
- **The decider verifier contract.** The Solidity address of the single
  `IDeciderVerifier` is a constructor argument to `BridgeDest`. It is
  presumed to be the genuine verifier generated from the SRS used by the
  relayer's prover. Mismatch is a deployment error, not something the
  framework defends against.
- **The Poseidon parameters.** Off-circuit and in-circuit nullifier
  computation must use the same parameters. The framework's
  `poseidon_config()` is the single source of truth.
- **The universal BN254 Powers-of-Tau.** The IVC's KZG commitments and the
  Groth16 decider both draw on one universal BN254 ceremony; there is **no
  per-circuit setup**, so extending the framework with a new chain circuit needs
  no new ceremony. It is sound if at least one participant discarded their
  contribution honestly. (A transparent IPA-over-Pasta IVC backend removes even
  this exposure at the folding layer but forgoes the cheap on-chain decider.)

### 8.2 What the framework proves

- **Chain validity.** Every folded block satisfies the four
  constraints in section 3.1: monotonic block number, parent-hash
  continuity, Poseidon-bound header hash, recursive chain_root.
- **Event inclusion.** The event-inclusion constraints run as the final step
  of the same accumulator and are bound _in-circuit_ to the chain's folded `chain_root`,
  so soundness requires a satisfying witness for **both** the chain
  relation and the event relation. An event against a fabricated chain
  state has no satisfying assignment and cannot produce a valid decider proof.
- **Nullifier uniqueness.** Each `(source_chain_id, dest_chain_id,
tx_hash, log_index, nonce)` quintuple produces exactly one
  nullifier under Poseidon. Collisions are infeasible.

### 8.3 What the framework does not do

- **Light-client verification of the source chain.** The framework's
  `header_hash` is a circuit-internal commitment, not the keccak256
  of an RLP-encoded Ethereum header. The relayer is trusted to feed
  honest `(parent_hash, state_root)` pairs into the folding circuit.
  Strengthening this requires either in-circuit keccak (expensive)
  or external attestations (e.g. a sync-committee BLS signature),
  both of which can be added later without changing the trait
  surface. Note that the Poseidon `header_hash` is purely an
  in-circuit **hashing-efficiency** choice (a few hundred constraints
  vs. tens of thousands for keccak/SHA-256) and is **orthogonal** to
  consensus: it does not — and cannot — attest that validators signed
  the header. The two concerns are independent; §8.5 sketches the
  layered design that adds consensus verification while _keeping_
  Poseidon for the application-layer accumulator.
- **Censorship resistance.** A malicious relayer can refuse to
  process an event. Any honest party with RPC access can run the
  relayer and submit, since the destination contract accepts
  submissions from any address.
- **Finality.** The relayer currently watches `latest`, not
  `finalized`. Production deployments should configure
  `SourceChainReader::latest_block_number` to return finalised blocks to
  be reorg-safe.

### 8.4 Threat model summary

| Adversary                       | Can they steal?     | Why / why not                                                                                                                                   |
| ------------------------------- | ------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| Malicious relayer               | No                  | Forging proofs requires breaking the SNARK; mismatched bundles revert on-chain                                                                  |
| Malicious encoder               | No                  | Nullifier comes from the proven public input; encoder mistakes revert                                                                           |
| RPC endpoint operator           | Partial             | Can censor by refusing to serve logs/headers; users can switch providers                                                                        |
| Source-chain reorg              | Yes, until finality | Mitigated by `latest_block_number` → finalized                                                                                                  |
| Compromised universal BN254 SRS | Yes                 | Both the IVC's KZG commitments and the Groth16 decider depend on the universal Powers-of-Tau (no per-circuit setup); out-of-scope for framework |
| Compromised verifier deployment | Yes                 | Same as any contract upgrade attack; the framework keeps the verifier immutable                                                                 |

### 8.5 Toward source-chain consensus verification (future work)

The header-authenticity gap in §8.3 is the principal difference between this
prototype and a fully trust-minimised bridge. Closing it is **not** a matter of
changing the hash function. Poseidon is an in-circuit _hashing-efficiency_
choice and is orthogonal to consensus: Ethereum's validators sign the **real**
header in its **native** encoding, so a Poseidon commitment of a header proves
nothing about whether it was signed. Consensus must therefore be checked against
the native primitives, and Poseidon is retained only for the parts under the
framework's own control.

The production design is **layered**:

1. **Consensus layer (native — the trust boundary).** In-circuit, verify the
   beacon-chain sync-committee **BLS12-381** aggregate signature over the
   **SHA-256 / SSZ**-Merkleized header (plus the sync-committee handoff), and —
   for the event itself — a **keccak** Merkle-Patricia proof that the log sits
   in the verified block's receipts root. This is effectively an in-circuit
   Ethereum light client (cf. zkBridge [Xie–Zhang et al., CCS 2022], Succinct
   Telepathy / SP1-Helios, Polyhedra zkBridge).
2. **Application layer (Poseidon — unchanged).** Once a header is proven
   canonical, commit it with Poseidon and fold it into the existing `chain_root`
   accumulator; the nullifier, `u64` range checks, and `chain_root` binding stay
   Poseidon-cheap. A single in-circuit equality ties the SHA-256-verified bytes
   to their Poseidon commitment, bridging the two layers.

Folding fits this well: each header's (expensive) consensus step folds into the
accumulator, and the Groth16 decider still yields a **constant-size** on-chain
proof regardless of how many headers or sync-periods were verified. The honest
caveat is that folding amortises _verification_, not _proving_ — the prover
still pays the BLS / SHA-256 / keccak cost per step, which is why real systems
verify the sync committee once per (~daily) rotation and then prove
execution-state inclusion against the verified state root. Crucially, this layer
lives entirely inside the chain circuit and needs **no change to the framework
trait surface** (§2) — exactly the extensibility the abstraction was designed
for.

---

## 9. Build and test

The Foundry dependencies (`openzeppelin-contracts`, `forge-std`) are tracked as
git submodules under `contracts/lib/`, so clone recursively — otherwise
`forge build` will fail with missing imports:

```sh
git clone --recursive https://github.com/c-vladiss/zk-bridge-project.git
# already cloned without --recursive?
git submodule update --init --recursive
```

```sh
# Rust workspace (framework + circuits + relayer)
cargo build --workspace --release

# Rust unit tests (excluding heavy folding-scheme integration tests)
cargo test --workspace

# Heavy IVC tests (require several GB of RAM, minutes of compute)
cargo test -p circuits --release -- --ignored

# Foundry build + tests for the contracts
cd contracts
forge build
forge test

# Run the relayer against a configured .env
RUST_LOG=info cargo run -p relayer --release
```

The workspace expects Rust 1.85+ for edition 2024 (`framework` and
`relayer` both pin to 2024; `circuits` stays on 2021 for arkworks
compatibility).

### 9.1 Benchmarking the heavy proofs

The folding-scheme integration tests dominate the resource budget:
Nova and Decider _preprocessing_ for the BN254/Grumpkin cycle need tens of GB
of RAM and minutes of compute. They are `#[ignore]`d out of the default
`cargo test` budget and exercised on a dedicated machine (a GCP VM,
12 vCPU / ~252 GB RAM, is what these figures were captured on).

`scripts/bench-e2e.sh` instruments the end-to-end composition test and
writes reusable measurements to `bench-results/` (git-ignored):

```sh
# one command: pre-build (compile excluded), run, sample, summarise
./scripts/bench-e2e.sh            # sample every 1s
./scripts/bench-e2e.sh 2          # sample every 2s

# watch live in another pane
htop                              # F4 -> filter "circuits-"
```

It needs GNU `time` (`sudo apt-get install -y time` on Debian/Ubuntu)
and produces:

| Artifact         | Content                                                             |
| ---------------- | ------------------------------------------------------------------- |
| `*.time.log`     | GNU `time -v`: peak RSS, wall clock, CPU% (authoritative summary)   |
| `*.csv`          | `elapsed_s,rss_mb,cpu_pct` sampled over the whole run (RSS curve)   |
| `[phase]` stdout | Per-phase timing from in-test `Instant` markers (via `--nocapture`) |

The `[phase]` markers in `end_to_end_chain_event_composition` break the
run into `chain_setup`, `event_setup`, `fold_2_blocks`, `chain_finalize`,
`chain_decider_prove`, `chain_decider_verify`, `event_prove`,
`event_verify`, and `TOTAL` — pinpointing which phase owns the RSS peak
(typically `chain_setup` / `chain_finalize` preprocessing). Capture them
alongside the curve with `./scripts/bench-e2e.sh 2>&1 | tee
bench-results/run-$(date +%F).out`.

### 9.2 Cost model and future optimisations

A ZK bridge deliberately moves work **off-chain**: the relayer performs heavy
proving so the destination chain runs a single succinct, constant-size
verification instead of re-executing or re-validating the source chain. Paying
for expensive off-chain proving is justified _precisely because_ it buys cheap,
constant-cost on-chain verification — the property that makes the bridge viable
on an expensive L1. The cost splits as follows.

**Off-chain (prover):**

- **One-time setup ceremony** — heavy, but amortised over the relayer's entire
  lifetime (§11.2); never on the per-transfer path.
- **Chain folding** — one `prover_step` per block, a cheap Nova fold into a
  constant-size accumulator, and **shared** across every event in that block.
  Scales with the number of _blocks_.
- **Per event** — one `fold_event` step plus one Groth16 **decider prove**, the
  dominant off-chain cost (seconds–minutes, GBs of RAM). Scales with the number
  of _events_ (proving is sequential, one decider run apiece — §7).

**On-chain (verifier):**

- **One `submit` per event** — a single Groth16 pairing-based verification
  (`verifyOpaqueNovaProofWithInputs`) plus a nullifier write and
  `wrappedETH.mint`. The proof is constant-size (~800 B) and the per-event gas is
  constant, regardless of how many blocks were folded.
- **Measured cost.** The deployed verifier carries `z_len = 10` public state
  words, so the Groth16 verifier processes ~56 public-input scalar
  multiplications and measures **≈948k gas** for `verifyOpaqueNovaProofWithInputs`
  (≈918k for the inner `verifyNovaProof`). Sonobe's headline **≈280k** figure —
  quoted in §1 and §5 — is for `z_len = 1`; the wider public-input vector is the
  entire difference. The deployed prototype's honest number is ~948k.

**Levers (each trades off-chain proving against on-chain gas):**

1. **Shrink the public-input footprint (on-chain ↓, off-chain ↑ slightly).** Hash
   the seven event fields (and possibly the chain triple) into a single Poseidon
   commitment carried in `z_N`, cutting `z_len` from 10 toward ~2–4. `BridgeDest`
   then takes the event fields as calldata and checks `Poseidon(fields) ==
z_N[slot]`. This converts a handful of expensive on-chain EC scalar-muls into
   one cheap in-circuit Poseidon plus one cheap on-chain hash — directly
   attacking the ~948k → ~280k gap. The headline number is recoverable; it is a
   circuit/ABI redesign, not a limitation of the scheme.
2. **Batch multiple events per proof (on-chain ↓ per event, off-chain ↑).**
   Surface N events via an event-tree (Merkle/Poseidon) root in `z_N`;
   `BridgeDest` verifies **one** proof and mints N transfers, each with a Merkle
   proof supplied in calldata. This amortises the single ~948k verification
   across N events, at the cost of a larger circuit, more calldata, and a relayer
   that batches rather than streams. Worthwhile when blocks routinely carry many
   bridge events.
3. **Amortise consensus verification by folding (off-chain ↑, on-chain flat).**
   The §8.5 light-client layer folds each header's BLS / SHA-256 verification into
   the same accumulator; the on-chain cost stays one constant-size verification
   no matter how many headers or sync-periods were proven. Folding amortises
   _verification_, not _proving_.
4. **Faster proving (off-chain throughput, on-chain unchanged).** The dominant
   prover cost is multi-scalar multiplication, which is embarrassingly parallel:
   GPU MSM or distributing proofs across workers raises event throughput without
   touching on-chain gas.

The recurring shape is that **every lever trades more off-chain proving for less
on-chain gas, or the reverse.** For an L1 destination, where calldata and
execution gas are the binding economic constraint, spending more off-chain to
shrink the on-chain footprint is almost always the correct trade — which is the
core economic argument for the ZK-bridge design over a re-execution or
multi-sig bridge.

---

## 10. Layout reference

```
zk-bridge-framework/
├── framework/                          # chain-agnostic traits + types
│   └── src/
│       ├── circuit/
│       │   ├── chain.rs                # ChainCircuit trait
│       │   └── event.rs                # EventCircuit trait
│       ├── codec/
│       │   ├── event.rs                # EventDecoder trait
│       │   └── proof.rs                # ProofEncoder trait
│       ├── prover/
│       │   └── chain.rs                # ChainProver trait (folds chain + event)
│       ├── relayer/
│       │   ├── pipeline.rs             # RelayPipeline + RelayBundle
│       │   └── source.rs               # SourceChainReader trait + Raw* types
│       ├── verifier/
│       │   └── destination.rs          # DestinationChainSubmitter trait
│       ├── error.rs                    # BridgeError enum
│       ├── lib.rs
│       └── types.rs                    # BridgeEvent, Witness, RawProof
│
├── circuits/                           # Ethereum reference implementation
│   └── src/
│       ├── adapter/
│       │   └── chain.rs                # ChainFCircuit (folding adapter)
│       ├── ethereum/
│       │   ├── chain.rs                # BlockHeaderCircuit + GenesisHeader
│       │   ├── decoder.rs              # EthereumEventDecoder
│       │   ├── event.rs                # EthEventCircuit + EthEventPublicInputs + event-step constraints
│       │   ├── prover.rs               # SonobeChainProver — folds chain + event; render_solidity_verifier
│       │   └── mod.rs                  # canonical poseidon_config()
│       └── lib.rs
│
├── relayer/                            # off-chain runtime
│   └── src/
│       ├── ethereum/
│       │   ├── destination.rs          # EthereumDestination
│       │   ├── encoder.rs              # EVMProofEncoder + canonical sol! ABI
│       │   ├── source.rs               # EthereumSource
│       │   └── mod.rs
│       └── main.rs                     # Config + polling loop
│
├── contracts/                          # Foundry project
│   ├── src/
│   │   ├── BridgeSource.sol            # canonical TokenLocked emitter
│   │   ├── BridgeDest.sol              # decider verification + replay + mint
│   │   ├── NovaDecider.sol             # generated Nova-CycleFold decider verifier (render_solidity_verifier)
│   │   └── WrappedETH.sol              # bridge-minted ERC-20
│   ├── test/
│   │   ├── BridgeSource.t.sol
│   │   └── BridgeDest.t.sol
│   └── script/
│       └── Deploy.s.sol
│
├── scripts/
│   ├── bench-e2e.sh                    # resource/time instrumentation for heavy e2e
│   └── gen-params.sh                   # one-time param/verifier generation (bake into image)
├── params/                             # baked proving-param bundle (matched to the deployed verifier)
├── Dockerfile                          # multi-stage relayer build (builder → slim runtime)
├── docker-compose.yml                  # local run of the relayer image
├── .dockerignore
├── .github/workflows/ci.yml            # CI: rust + contracts tests, image → GHCR
├── .env / .env.example                 # runtime configuration
├── Cargo.toml                          # workspace root
└── README.md                           # this file
```

Every concrete chain implementation lives under a chain-named module
(`circuits/src/ethereum/`, `relayer/src/ethereum/`). Adding a Cosmos
or Solana backend means a new sibling module — `circuits/src/cosmos/`,
`relayer/src/cosmos/` — implementing the same trait surface. The
framework crate and the public-input layouts stay unchanged.

---

## 11. Containerisation & CI/CD pipeline

The relayer ships as a container; the build, test, and image publication are
automated.

### 11.1 Image (`Dockerfile`)

A two-stage build:

- **`builder`** (`rust:1.95-slim-bookworm`) compiles the workspace `relayer`
  binary in release mode against the vendored arkworks patch set
  (`vendor/ark-groth16`, `vendor/r1cs-std`) and the Sonobe git deps. BuildKit
  cache mounts keep the cargo registry and `target/` warm across rebuilds.
- **`runtime`** (`debian:bookworm-slim`) carries only the binary, `ca-certificates`
  (TLS to the RPC endpoints), and the baked proving-parameter bundle. Runs as a
  non-root user. All config is env-driven (§6.5) — no chain IDs, addresses, or
  secrets are baked in.

```sh
docker build -t zk-bridge-relayer .          # or: docker compose build
docker compose up                            # run with settings from .env
```

### 11.2 Proving parameters (`params/`, baked in)

The prover params and the on-chain `NovaDecider` verifier are a **single setup
ceremony's output** — `SonobeChainProver::setup` produces both the `decider_pp`
that _makes_ proofs and the `decider_vp` that _renders_ the verifier. Re-running
setup with fresh randomness yields a different verifying key, so proofs would no
longer verify against the deployed contract.

The image therefore **bakes the params in** (the safe choice): they are
version-locked to the binary, with no runtime bucket/auth/network dependency at
deploy time. The bundle is produced **once** by `scripts/gen-params.sh` (run on a
machine with enough RAM — the GCP VM): one setup emits `params/*.bin` (the
serialized params), `contracts/src/NovaDecider.sol` (deploy this), and a sample
proof — all matched.

At boot the relayer **loads** the baked params (`SonobeChainProver::load` when
`PARAMS_DIR` is set and complete) and never re-runs the ceremony. Nova's
`VerifierParams` isn't `CanonicalDeserialize`, so `load` stores the
`ProverParams` plus the two commitment-scheme verifier params and rebuilds the
rest by re-running `preprocess` with those supplied — skipping the expensive
SRS / Pedersen-basis generation. If `PARAMS_DIR` is unset/incomplete the relayer
falls back to a live `setup()` (dev/demo only — a fresh ceremony yields a new
verifying key that won't match an already-deployed verifier; the binary logs a
warning).

### 11.3 CI (`.github/workflows/ci.yml`)

| Job         | When                                            | Does                                                                                              |
| ----------- | ----------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `rust`      | every push to `main` / PR / dispatch            | `cargo build --release` + `cargo test --workspace` (heavy IVC tests are `#[ignore]`d)             |
| `contracts` | every push to `main` / PR / dispatch            | `forge build` + `forge test` (incl. the real-proof integration test when `artifacts/` is present) |
| `docker`    | **version tags (`v*`) or manual dispatch only** | builds the relayer image and pushes it to **GHCR** (`ghcr.io/<owner>/zk-bridge-relayer`)          |

`rust` and `contracts` run on every push and PR, so day-to-day pushes stay fast.
The `docker` job recompiles the whole arkworks/Sonobe stack, so it is **not** run
on every push — it is gated to version tags or a manual run (`needs: [rust,
contracts]`, so it only builds once both pass):

```sh
# publish a tagged image (GHCR also gets a clean `0.1` version tag)
git tag v0.1 && git push --tags
# …or trigger on demand: Actions tab → CI → "Run workflow"
```

The `docker` job authenticates to GHCR with the workflow's built-in
`GITHUB_TOKEN` (no extra secrets) and uses the GitHub Actions layer cache
(`type=gha`), so the first tagged build is slow but subsequent ones are fast.
Running that published image is covered in §11.4 — note in particular that the
CI image carries **no real proving params** (they are gitignored, so the CI
checkout has none) and must be supplied at run time.

> **Repo note:** `contracts/lib/` (forge-std + OpenZeppelin) are pinned git
> submodules and `Cargo.lock` is committed, so builds are reproducible. The
> `contracts` job checks out with `submodules: recursive` before `forge build`;
> a local clone needs `--recursive` (or `git submodule update --init
> --recursive`) — see §9. The arkworks/Sonobe forks under `vendor/` are committed
> in-tree (they are patched, not upstream), so the Rust build needs no extra
> fetch.

### 11.4 Running the relayer (deployment & secrets)

Two facts shape how the image is run:

- **Params are not in the CI image.** `params/*.bin` are gitignored, so the
  GHCR image built by CI bakes only the `params/` placeholder — its
  `params_present()` check fails and the relayer would fall back to a _fresh_
  `setup()` (a new verifying key the deployed `NovaDecider` rejects). Real params
  must come from the one ceremony (`scripts/gen-params.sh`, §11.2) and be
  supplied at run time.
- **Config is entirely env-driven.** Nothing chain-specific or secret is baked
  in (see the `Dockerfile` tail / §6.5). The relayer reads everything —
  RPC URLs, chain IDs, contract addresses, genesis, and the signing
  `PRIVATE_KEY` — from the environment.

**Path A — build on the VM (bakes the real params; simplest end-to-end).** After
`gen-params.sh` has populated `params/` on the VM, the build context contains the
real bundle (it is _not_ in `.dockerignore`), so a local build version-locks
params + verifier into one self-contained image:

```sh
# on the VM, in the repo root, after gen-params.sh and a populated .env
docker compose build            # bakes ./params into the image
docker compose up -d            # runs with settings from .env (restart: unless-stopped)
docker compose logs -f
```

**Path B — run the CI/GHCR image + mount params at run time (keeps the image
generic).** Pull the published image and mount the real params over the default
`PARAMS_DIR` path:

```sh
docker pull ghcr.io/c-vladiss/zk-bridge-relayer:v0.1     # or :main
docker run -d --name zk-bridge-relayer \
  --env-file ./.env \
  -v "$PWD/params:/opt/zk-bridge/params:ro" \
  ghcr.io/c-vladiss/zk-bridge-relayer:v0.1
```

The container runs as uid 10001, so the mounted `params/` must be world-readable
(`chmod -R a+rX params`). If the GHCR package is private, `docker login ghcr.io`
first with a GitHub PAT (scope `read:packages`), or make the package public.

**Runtime `.env`** (filled in _after_ the contracts are deployed — §5, step 4 of
the deploy roadmap): `SOURCE_RPC_URL`, `DEST_RPC_URL`, `SOURCE_CHAIN_ID`,
`DEST_CHAIN_ID`, `BRIDGE_SOURCE_ADDRESS`, `BRIDGE_DEST_ADDRESS`, the `GENESIS_*`
triple (must match the deployed `BridgeDest` immutables), and `PRIVATE_KEY` (the
operator EOA that signs and pays destination-chain gas). See `.env.example`.

**Where the secrets live — and why not GitHub Actions secrets.** GitHub Actions
**secrets are a _build-time_ mechanism**: they are only readable by workflow runs,
and this project's CI needs just the built-in `GITHUB_TOKEN` to push to GHCR (no
manual secrets). They are **not** how a running container gets its `PRIVATE_KEY`:
the relayer is a long-lived process on the VM, not an Actions job (which is
time-capped), so its runtime secrets come from the **VM-local `.env`** (gitignored,
never committed) passed via `--env-file`, or a secrets manager (e.g. GCP Secret
Manager). Putting `PRIVATE_KEY` in GitHub _Actions_ secrets only makes sense if
you add a _deploy workflow_ that injects it into the VM (e.g. over SSH) and starts
the container — a valid but heavier pattern; the VM `.env` is the simpler default
for a single-operator prototype. In all cases the key reaches the process as the
`PRIVATE_KEY` env var; the only question is what writes it there.

Simple relayer run:
set -a
source .env
set +a
PARAMS_DIR=params cargo run -p relayer --release
