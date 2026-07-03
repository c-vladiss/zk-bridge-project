# Proving-parameter bundle (baked into the relayer image)

This directory holds the **one-time setup ceremony output** that the relayer
image bakes in. It is the *matched pair* of the deployed on-chain verifier:

- the serialized Nova + Decider prover parameters the relayer proves with, and
- `NovaDecider.sol` + sample artifacts the deployed verifier was generated from.

**Why baked, not fetched:** the prover params and the on-chain `NovaDecider`
verifier come from a *single* `SonobeChainProver::setup` run (same `decider_pp`
produces proofs, same `decider_vp` renders the verifier). Re-running setup with
fresh randomness yields a *different* verifying key — proofs would no longer
verify against the deployed contract. So the params must be generated **once**
and shipped unchanged; baking them into the image version-locks them to the
binary with no runtime bucket/auth dependency.

## Files (generated)

`scripts/gen-params.sh` populates this dir with the five serialized params:

| File | Contents |
| ---- | -------- |
| `nova_pp.bin`    | Nova `ProverParams` (poseidon config + KZG `cs_pp` + Pedersen `cf_cs_pp`) |
| `cs_vp.bin`      | KZG (C1) verifier params |
| `cf_cs_vp.bin`   | Pedersen (C2) verifier params |
| `decider_pp.bin` | Decider prover param (Groth16 PK + KZG PP) |
| `decider_vp.bin` | Decider verifier param |

The relayer loads them via `SonobeChainProver::load` when `PARAMS_DIR` points
here and all files are present; otherwise it falls back to a live `setup()`
(dev/demo only — that produces a *different* verifying key, so it won't match an
already-deployed verifier). `VerifierParams` itself is not serialised (it isn't
`CanonicalDeserialize`); `load` rebuilds it cheaply by re-running `preprocess`
with the loaded commitment-scheme params supplied, skipping SRS generation.

> **Status:** load/save implemented. This `README.md` is the only committed file
> here; the `*.bin` blobs are generated (and `.gitignore`d) — run
> `scripts/gen-params.sh` once on a machine with enough RAM, then bake.

Do **not** commit the `*.bin` blobs to git — publish them as a release asset or
generate them into this dir at image-build time on the VM.
