# zk-bridge-project

A zero-knowledge cross-chain bridge that proves a source-chain lock event to a
destination chain with a single succinct proof — no multisig, no trusted relayer
committee. Source-chain block headers **and** the lock event are folded into one
**Nova-CycleFold** accumulator (Sonobe, over the BN254/Grumpkin cycle with KZG
commitments) and compressed by a **single Groth16/BN254 decider** that the
destination contract verifies on-chain before minting wrapped tokens.

The bridge has been deployed and exercised end-to-end on a **Sepolia → Hoodi**
testnet pair.

## Repository layout

| Path                   | What it is                                                                                     |
| ---------------------- | ---------------------------------------------------------------------------------------------- |
| [`zk-bridge-framework/`](zk-bridge-framework/README.md) | The bridge itself: a chain-agnostic Rust framework (folding pipeline, relayer) + Foundry contracts. **Start here** — its README is the full technical spec. |
| [`zk-bridge-web-demo/`](zk-bridge-web-demo/)  | A Next.js web UI that drives a transfer through the deployed bridge (lock → prove → mint).      |

## Getting started

The Foundry dependencies are pinned git submodules, so clone recursively:

```sh
git clone --recursive https://github.com/c-vladiss/zk-bridge-project.git
# already cloned without --recursive?
git submodule update --init --recursive
```

Then follow the build-and-test instructions in
[`zk-bridge-framework/README.md`](zk-bridge-framework/README.md#9-build-and-test).

## License

Licensed under the [Apache License 2.0](LICENSE). The framework's own code is
original work; third-party components carry their own licenses — the arkworks
forks under `zk-bridge-framework/vendor/` (MIT/Apache-2.0) and the Foundry
submodules (OpenZeppelin, forge-std) retain theirs.
