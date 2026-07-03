# Results data tracker — zk-bridge (Ch6)

Living doc for the dissertation Results chapter. **Confirmed** = measured/verified
already; **Pending** = will come from the runs in progress. Drop these into the
Ch6 table / paragraph / conclusion as they land.

Thesis targets (to reconcile against): **~30 min proving · ~800 B proof · ~290k gas.**
Stack: Nova (CycleFold) IVC over BN254/Grumpkin, single Groth16 decider, KZG.
Unified state length `z_len = 10`: `z = [block_number, header_hash, chain_root,
nullifier, dest_chain_id, amount_lo, amount_hi, recipient, token, block_evt]`.

---

## 1. Live deployment record (Sepolia → Hoodi, 2026-06-04)

| Item | Value |
|---|---|
| Source chain | Sepolia (11155111) |
| Dest chain | Hoodi (560048) |
| `BridgeSource` (Sepolia) | `0x95E2a0AcE4F42db37582d145dF25418295CF3DE0` (reused across ceremonies — params-independent) |
| `NovaDecider` (Hoodi) | `0x4B3320D48a713C851D1Aa771d791D23166dcAaa0` (redeployed from regen ceremony, commit `9ac8caa`) |
| `BridgeDest` (Hoodi) | `0xce72dE4608d861E7aD23b8d3b20D8aA60bAD4AE5` |
| `WrappedETH` (Hoodi) | `0x9DC24b66dE19A7c9bF04b13bc9b5Bcd9f2A44f06` |
| Operator EOA | `0x50040e2AD94730f2C0eB1a902ea57Fc63Ba3b8DD` |
| Genesis (z₀ chain part) | block 10990210, header_hash = 0, chain_root = 0 |
| Lock tx (Sepolia) | `0x61a665ad8b5f4d44c02f3f35d0f7c0928a871ed4fb7dcb0bfb1810468caf3f82` |
| Lock block / amount | 10990222 / 0.001 ETH → recipient = operator EOA |
| Folds for this transfer | 10990222 − 10990210 = **12** block-header folds + 1 event co-fold (quick smoke) |

> **Ceremony note (2026-06-04 redeploy):** the previously-deployed verifier
> (`0x5Bb6…`) was misaligned with the VM's current `params/*.bin` (alignment
> view-call reverted `KZG: …challenge W failed`). NovaDecider + BridgeDest (+ a
> fresh WrappedETH) were redeployed from one regenerated `gen-params.sh` ceremony;
> the alignment view-call against `0x4B33…` now returns `true`. See
> `docs/redeploy-and-smoke-runbook.md`.

Genesis note (for the methodology paragraph): the chain circuit builds a *synthetic
Poseidon header chain* (`parent_hash = prev z[1]`, `header_hash =
Poseidon(bn, parent, real_state_root)`), so the genesis hash/root seed is 0 and
genesis can be any block below the lock. The deployed `NovaDecider` is
genesis-agnostic (genesis enters as z₀ at proving time), so one verifier serves
any EVM bridge instance.

---

## 2. Confirmed measurements

### 2.1 Proof / calldata size (constant, independent of fold count)
| Quantity | Value |
|---|---|
| Decider proof | **800 B** (25 × uint256) |
| Public inputs (`i ++ z₀ ++ z_N`) | 672 B (21 × uint256) |
| Full `submit` calldata | 1476 B |

→ Matches the ~800 B thesis target exactly.

### 2.2 On-chain gas (Foundry gas-report, real EVM, real proof)
| Function | Gas |
|---|---|
| `verifyNovaProof` (inner Groth16) | ~917,797 |
| `verifyOpaqueNovaProofWithInputs` (decider verify) | ~945,292 (clean) / ~1,069,982 ext-call w/ calldata |
| `submit` (verify + nullifier + wETH mint) | ~1,064,053 |
| `isNullifierUsed` (replay check) | 2,854 |

→ **~3.3× the ~290k thesis target.** Reconciliation (Ch6 paragraph): the ~290k
Sonobe figure is for `z_len = 1`; our `z_len = 10` makes the generated
`Groth16Verifier.verifyProof` take `uint[56]` public signals, each costing an EC
scalar-multiplication in the pairing-check accumulation. Honest framing: report
the measured number; identify the optimization (hash the 7 event fields into
fewer carried state slots → shrinks pubSignals, the decider circuit, *and* gas).

### 2.3 Deployed contract sizes (EIP-170 limit 24,576 B)
| Contract | Runtime B | Margin |
|---|---|---|
| NovaDecider | 18,027 | 6,549 |
| Groth16Verifier (embedded) | 6,730 | — |
| BridgeDest | 4,513 | 20,063 |
| WrappedETH | 4,379 | 20,197 |
| BridgeSource | 1,802 | 22,774 |

### 2.4 One-time setup artifact (params) sizes
| File | Size | Role |
|---|---|---|
| `decider_pp.bin` | 2,150,054,680 B (~2.15 GB) | Groth16 decider proving key |
| `nova_pp.bin` | 4,259,920 B (~4.26 MB) | Nova prover params (poseidon + cs_pp + cf_cs_pp) |
| `cf_cs_vp.bin` | 65,576 B | CycleFold Pedersen verifier params |
| `decider_vp.bin` | 2,280 B | decider verifier key |
| `cs_vp.bin` | 192 B | KZG verifier params |

### 2.5 Memory cost model (the headline qualitative finding)
Measured peak RSS (VmHWM) on the live VM, **2026-06-04 smoke run**:
**16,248 MB (~15.9 GB)** — whole process, across param-load + 12 folds + decider + submit.

- **Folding / IVC steps:** ~5 GB stabilized (live observation) — constant-size
  accumulator, ~80k-constraint step circuit; folding N blocks does **not** grow
  memory (the 12-fold and 151-fold runs share the same decider peak).
- **Decider (`decider_eth`):** the bottleneck — proves a circuit embedding the
  full IVC verifier (millions of R1CS constraints); FFT domains + MSM tables +
  proving key resident → drives the ~16 GB peak. Modest; fits a commodity
  high-memory box, no 96/198 GB machine required.
- **Superseded:** earlier notes of ~85 GB stabilized / >94 GB load-path peak
  (OOM-killed a 96 GB machine) were an artifact of a **since-fixed Sonobe bug** —
  discard them. Post-fix the real peak is ~16 GB.
- Narrative: *per-block work is cheap and incremental; the succinct-proof step is
  the memory peak — but a bounded, commodity-scale one.* The real cost model of
  fold-then-compress.

### 2.6 Prior proving-time data points (local, release — to be superseded by §3/§4)
- Clean cubic decider: ~108 s.
- Co-fold e2e (2 folds + event, z_len = 10): 161 s (Nova) / 188 s (HyperNova).
- (The ~30 min target is for many-block runs — the §4 sweep will characterize this.)

---

## 3. Live smoke-test result (Sepolia → Hoodi, 2026-06-04, 12 folds) ✅ e2e SUCCESS

Measured from the relayer log timestamps + the Hoodi receipt. Genesis 10990210,
lock @ 10990222 (0.001 ETH) → 12 block-header folds + 1 event co-fold, single
decider proof, submitted and **verified on-chain**.

| Metric | Value | Notes |
|---|---|---|
| Param-load wall-time | **1042.6 s (~17 min 23 s)** | `loading baked proving params`→`chain prover initialised`; deserialize 2.15 GB `decider_pp` + rebuild `VerifierParams`. Deployment startup cost. |
| Proving e2e (12 folds + event + decider + submit) | **123.7 s (~2 min 4 s)** | `found bridge events — proving`→`relay submitted`. Combined — the fold-vs-decider split is characterized offline in §4.1 (no per-step logging on the live run; it caused an OOM). |
| Submit tx (Hoodi) | `0xd23c25de…cf028bd` | `status = true` |
| **Real on-chain submit gas** | **1,064,137** | **vs §2.2 Foundry 1,064,053 — 0.008 % apart.** Real-chain validation of the gas figure. |
| Submit tx fee | 0.00111719 ETH (Hoodi) | gasUsed × effectiveGasPrice (1.05 gwei) |
| wETH minted | **1e15 wei = 0.001 ETH** (correct amount) | Mint succeeded; see recipient caveat below. |
| Peak RSS (VmHWM) | **16,248 MB (~15.9 GB)** | whole-process peak across param-load + 12 folds + decider. Supersedes the discarded §2.5 ~85 GB. |

**Recipient-encoding caveat (harness, not bridge):** the lock encoded `recipient`
as a big-endian left-padded address, but the decoder reads it as a *little-endian*
field element (`Fr::from_le_bytes_mod_order`, decoder.rs:115). The address was
therefore reduced mod the BN254 scalar field, so wETH minted to the artifact
`0xec2ae664…ffffffc` instead of the operator EOA. The *amount* and the *proof* are
correct. Fix for subsequent locks: LE-encode the address in the low 20 bytes —
for the operator EOA, `recipient = 0xddb8a33bc67fa52e901aebc0f23047d92a0e0450…0`.
(Worth a one-line "recipient ergonomics" note in Future Work.)

→ Headline: a real Sepolia→Hoodi transfer folds 12 headers + 1 event into a single
800 B decider proof, verified on Hoodi for ~1.06 M gas — matching the Foundry
estimate to 0.01 %.

### 3.1 Second transfer — recipient fix + gas-independent-of-folds (151 folds)
| Metric | 12-fold run | 151-fold run |
|---|---|---|
| Submit tx (Hoodi) | `0xd23c25de…` | `0x612b5b14…3f4dab72` |
| Submit gas | 1,064,137 | **1,046,881** |
| wETH recipient | `0xec2ae664…` (BE bug) | **operator EOA** ✅ `balanceOf = 1e15` |
| Folds | 12 | 151 |
| Proving wall-time (`found→submitted`) | 123.68 s | 181.46 s |

- **Live proving-time model:** from the two points, marginal cost
  = (181.46 − 123.68)/(151 − 12) = **0.42 s/fold**, constant overhead (event
  co-fold + decider + submit) ≈ **118.7 s** → **T(N) ≈ 118.7 + 0.42·N s**. Linear
  in fold count, decider-dominated constant — matches the §4.1 expected shape, now
  from live on-chain runs. (Two points fix the line; §4.1's sweep adds the R² /
  confirms linearity.)
- **Gas is O(1) in fold count:** 151 folds verifies for ~the same gas as 12; the
  ~17 k delta is calldata zero/nonzero-byte variation in the differing public
  inputs, not the IVC length. The succinct proof collapses any number of folds to
  one constant-cost on-chain verify — the core value proposition, demonstrated live.
- **Recipient encoding fixed:** LE field-element encoding of the address in the
  low 20 bytes (`recipient = 0xddb8a3…0450…0` for the operator EOA) → wETH minted
  to the EOA. (First run used BE padding → unspendable artifact; see caveat above.)

### 3.2 Compute environment / cost
- **VM used:** GCP `n2-custom-12-196608-ext` — **12 vCPU / 192 GB RAM**, Intel
  Cascade Lake, `europe-west4-a`, 100 GB PD. On-demand ≈ **$1.7–2.0/hr** (the
  `-ext` extended memory above the 8 GB/vCPU ratio is the dominant term; confirm
  the exact rate from the GCP pricing calculator for europe-west4).
- **Marginal compute cost per proof** = proving_s/3600 × $/hr (≈$1.8/hr):
  12-fold ≈ **$0.06**, 151-fold ≈ **$0.09**. One-time param-load (1042.6 s) ≈ $0.52,
  amortized over the relayer's lifetime.
- **Right-sizing conclusion (Ch6):** the 192 GB was driven by a now-fixed Sonobe
  bug (~10× RAM) + the per-step-logging OOM. Measured idle ~7 GB, peak ~16 GB
  (§2.5) → a **~32 GB instance with 2× headroom suffices** — e.g. `n2-highmem-4`
  (4 vCPU/32 GB, ≈$0.26/hr) or `n2-standard-8` (8 vCPU/32 GB, ≈$0.40/hr): a **~4–7×
  cost reduction**. vCPU count trades proving *latency* (MSM parallelism), not
  feasibility — so the bridge prover runs on commodity hardware, not a 192 GB box.

---

## 4. Pending — from the benchmark sweep (run after smoke test, same VM)

### 4.1 Scaling curve — `n_fold_timing_harness`
```
for N in 1 2 4 8 16 32 64; do
  COFOLD_N=$N cargo test -p circuits --release -- --ignored --nocapture \
    --exact ethereum::prover::tests::n_fold_timing_harness | tee bench-results/nfold-$N.log
done
```
Prints per phase: `setup`, `fold N headers`, `fold_event`, `decider prove`,
`proof size`, `TOTAL`. Build the table:

| N (folds) | setup s | fold s | fold_event s | decider s | TOTAL s | proof B |
|---|---|---|---|---|---|---|
| 1 |  |  |  |  |  |  |
| 2 |  |  |  |  |  |  |
| 4 |  |  |  |  |  |  |
| 8 |  |  |  |  |  |  |
| 16 |  |  |  |  |  |  |
| 32 |  |  |  |  |  |  |
| 64 |  |  |  |  |  |  |

Expected shape (state for the conclusion): fold time ~linear in N; setup + decider
~constant; proof size constant at 800 B.

### 4.2 Memory profile — `bench-e2e.sh`
```
sudo apt-get install -y time
./scripts/bench-e2e.sh 1   # -> bench-results/*.time.log (peak RSS/wall/CPU) + *.csv (RSS curve)
```
- [ ] Peak RSS, wall clock, CPU% (authoritative GNU `time -v`).
- [ ] RSS-over-time curve (CSV → annotated figure).
- Rigor: repeat ×3–5 → report **mean ± spread** (single runs are weak for an examiner).

Pull to laptop:
```
gcloud compute scp --recurse zk-bridge-vm:~/zk-bridge-project/zk-bridge-framework/bench-results ./bench-results --zone=europe-west4-a
```

---

## 5. Ch6 edits checklist (what to actually change)
- [ ] Results **table** ← §2 (size, gas, contract sizes, params) + §3 (live times, real gas) + §4 (scaling, memory).
- [ ] Adjust the **gas paragraph** ← §2.2 reconciliation (measured ~945k–1.06M vs ~290k; z_len=10 / uint[56] cause; optimization path).
- [ ] **Conclusion** additions ← §2.5 memory cost model + the live Sepolia→Hoodi e2e success (tx hashes) + the scaling shape from §4.1.
