# Redeploy + live smoke-test runbook (Sepolia → Hoodi)

Operational record for re-anchoring the on-chain verifier to a fresh proving
ceremony and running the live relayer under monitoring, so the Ch6 Results
numbers (RESULTS.md §3/§4) come from a self-consistent setup.

## Why this was needed

The deployed `NovaDecider` on Hoodi embeds the verifying key rendered from one
`gen-params.sh` ceremony. The VM's `params/*.bin` had drifted to a **different**
ceremony — proven by the alignment view-call reverting with
`KZG: verifying proof for challenge W failed`. A relayer loading the new params
would produce proofs the deployed verifier rejects. Fix: regenerate one matched
set on the VM and redeploy the verifier (and, because addresses are immutable,
`BridgeDest` + its auto-created `WrappedETH`) from it.

## The one invariant

`params/*.bin` (relayer proves with) · `contracts/src/NovaDecider.sol` (deployed
verifier) · `artifacts/sample_*.hex` (alignment proof) **must all come from the
same `gen-params.sh` run.** Run it once; commit the `.sol` + artifacts
immediately; do **not** regenerate params afterward.

Contract address coupling (current sources):
- `BridgeDest.decider` is `immutable` → new verifier ⇒ redeploy `BridgeDest`.
- `BridgeDest` constructor does `new WrappedETH()` and `WrappedETH.bridge` is
  `immutable`/`onlyBridge` → redeploying `BridgeDest` **always** mints a fresh
  wETH; the old one cannot be reused.
- `BridgeSource` is params-independent → redeploy optional (done here for a clean
  nonce/event history; a fresh lock is needed anyway).
- `genesisBlockNumber/HeaderHash/ChainRoot` are `immutable` on `BridgeDest` and
  `submit` reverts unless `z0[0..3]` match → genesis is fixed at deploy time;
  fold count = `lock_block − genesisBlockNumber`.

## Roles

- **VM (operator):** `gen-params.sh`, git commit/push, scp `.env`, start relayer.
- **Laptop (Claude):** pull, deploy 3 contracts, set genesis, verify, lock,
  finalize `.env`, document results here.

---

## Procedure

### A. On the VM
- [ ] `./scripts/gen-params.sh`  → regenerates `params/*.bin` (stay on VM, gitignored),
      `contracts/src/NovaDecider.sol`, `artifacts/sample_*.hex`. Ensure it
      **overwrites** any stashed older verifier/artifacts.
- [ ] `git add contracts/src/NovaDecider.sol artifacts/sample_*.hex && git commit -m "regen ceremony" && git push`
      (params excluded by `.gitignore`).

### B. On the laptop (Claude) — quick smoke
- [ ] `git pull`
- [ ] Deploy verifier (no constructor args):
      `forge create contracts/src/NovaDecider.sol:NovaDecider --rpc-url "$DEST_RPC_URL" --private-key "$PRIVATE_KEY" --broadcast`
      → set `.env DECIDER_VERIFIER_ADDRESS` (replaces the wrong `0x95E2…`).
- [ ] Genesis for smoke: `GENESIS_BLOCK_NUMBER=<Sepolia tip>`, `GENESIS_HEADER_HASH=0`,
      `GENESIS_CHAIN_ROOT=0`, `START_BLOCK=<tip+1>`.
- [ ] `forge script contracts/script/Deploy.s.sol:DeployDest --rpc-url "$DEST_RPC_URL" --private-key "$PRIVATE_KEY" --broadcast`
      → set `.env BRIDGE_DEST_ADDRESS`; record new `WrappedETH`.
- [ ] `forge script contracts/script/Deploy.s.sol:DeploySource --rpc-url "$SOURCE_RPC_URL" --private-key "$PRIVATE_KEY" --broadcast`
      → set `.env BRIDGE_SOURCE_ADDRESS`.
- [ ] Alignment must now pass:
      `cast call <NEW_DECIDER> --data "0x$(tr -d '\n' < artifacts/sample_calldata.hex)" --rpc-url "$DEST_RPC_URL"` → `0x..01`.
- [ ] Lock: `cast send <NEW_SOURCE> 'lock(bytes32,uint64)' <recipient_b32> "$DEST_CHAIN_ID" --value 0.01ether --rpc-url "$SOURCE_RPC_URL" --private-key "$PRIVATE_KEY"`.

### C. On the VM — run under monitoring
- [ ] scp the finalized `.env`.
- [ ] Start relayer, tee to a log:
      `mkdir -p logs && cargo run --release -p relayer 2>&1 | tee logs/relayer-$(date +%Y%m%d-%H%M%S).log`
- [ ] In another pane: `./scripts/watch-relayer.sh` (samples /proc → `logs/relayer-watch-*.csv`).

### D. Larger N run (after smoke succeeds)
- [ ] Redeploy `BridgeDest` (+ wETH) with `genesis = lock_block − N`, or set genesis now
      and wait until Sepolia tip reaches `genesis+N` before locking. Repeat C.

---

## Monitoring → RESULTS.md mapping

No in-process logging (it caused an OOM by allocating a tracing event on the fold
hot-path while the 2 GB decider buffers were resident). Everything is external:

- **Phase wall-times** (from the teed `.log`, existing INFO lines + default timestamps):
  ```
  grep -nE "loading baked proving params|chain prover initialised|found bridge events|relay submitted" logs/relayer-*.log
  ```
  param-load = t(chain prover initialised) − t(loading baked proving params);
  proving e2e = t(relay submitted) − t(found bridge events).
- **Peak/curve RSS + CPU** (`watch-relayer.sh` CSV): `peak_rss_mb` column is the
  kernel's `VmHWM` — exact even at coarse sampling. Supersedes the discarded §2.5
  ~85 GB figure (that was the pre-fix Sonobe bug).
- **On-chain gas:** `cast receipt <submit_tx> --rpc-url "$DEST_RPC_URL"` →
  `gasUsed × effectiveGasPrice`. Compare to §2.2 Foundry estimate.
- **wETH mint:** `cast call <NEW_WRAPPEDETH> 'balanceOf(address)(uint256)' <recipient> --rpc-url "$DEST_RPC_URL"`.
- **Compute cost:** total wall-clock × GCP instance $/hr.

---

## §4 benchmark sweep — ready-to-run on the VM

Run these independently of the live relayer (the relayer can be stopped). Each
harness run does a **fresh full `setup`** (Nova + Decider preprocessing, ~minutes,
~16 GB), so the N-sweep is ~30–60 min total. Output labels are stderr
`[bench] …` lines (prover.rs:1091–1130); env var `COFOLD_N` (default 8).

### 4.1 fold-scaling sweep + table

```bash
mkdir -p bench-results
for N in 1 2 4 8 16 32 64; do
  echo "=== COFOLD_N=$N ==="
  COFOLD_N=$N cargo test -p circuits --release -- --ignored --nocapture \
    --exact ethereum::prover::tests::n_fold_timing_harness 2>&1 \
    | tee bench-results/nfold-$N.log
done

# parse all logs -> markdown table (handles s / ms / µs / ns)
python3 - <<'PY'
import glob, re
def secs(s):
    m = re.match(r'([\d.]+)(ns|µs|us|ms|s)$', s.strip())
    if not m: return None
    return float(m.group(1)) * {'ns':1e-9,'µs':1e-6,'us':1e-6,'ms':1e-3,'s':1}[m.group(2)]
def S(x):
    v = secs(x) if x else None
    return f'{v:.2f}' if v is not None else (x or '')
rows=[]
for f in sorted(glob.glob('bench-results/nfold-*.log'),
                key=lambda p:int(re.search(r'nfold-(\d+)',p).group(1))):
    t={}
    for line in open(f, encoding='utf-8', errors='replace'):
        if '[bench]' not in line: continue
        for pat,key in [(r'setup\s+(\S+)','setup'),
                        (r'fold \d+ headers\s+(\S+)','fold'),
                        (r'fold_event\s+(\S+)','fold_event'),
                        (r'decider prove\s+(\S+)','decider'),
                        (r'proof size\s+(\d+)','proof')]:
            m=re.search(pat,line)
            if m: t[key]=m.group(1)
        m=re.search(r'TOTAL \((\d+) folds\)\s+(\S+)', line)
        if m: t['N'],t['total']=m.group(1),m.group(2)
    if 'N' in t: rows.append(t)
print('| N | setup s | fold s | fold_event s | decider s | TOTAL s | proof B |')
print('|---|---|---|---|---|---|---|')
for t in rows:
    print(f"| {t['N']} | {S(t.get('setup'))} | {S(t.get('fold'))} | "
          f"{S(t.get('fold_event'))} | {S(t.get('decider'))} | {S(t.get('total'))} | {t.get('proof','')} |")
PY
```

### 4.2 memory profile (×3 for mean ± spread)

```bash
command -v /usr/bin/time >/dev/null || sudo apt-get install -y time
for i in 1 2 3; do ./scripts/bench-e2e.sh 1; done   # -> bench-results/*.time.log + *.csv

# aggregate peak RSS + wall across the runs
python3 - <<'PY'
import glob, re, statistics as st
rss=[]; wall=[]
for f in glob.glob('bench-results/*.time.log'):
    txt=open(f).read()
    if (m:=re.search(r'Maximum resident set size \(kbytes\): (\d+)', txt)): rss.append(int(m.group(1))/1024)
    if (m:=re.search(r'Elapsed \(wall clock\).*?: ([\d:.]+)', txt)):
        p=[float(x) for x in m.group(1).split(':')]; wall.append(sum(v*60**i for i,v in enumerate(reversed(p))))
def ms(a): return (st.mean(a), st.pstdev(a)) if a else (0,0)
rm,rs=ms(rss); wm,ws=ms(wall)
print(f'runs={len(rss)}  peak RSS {rm:.0f} ± {rs:.0f} MB   wall {wm:.1f} ± {ws:.1f} s')
PY
```

Pull artifacts to the laptop: `gcloud compute scp --recurse zk-bridge-vm:~/zk-bridge-project/zk-bridge-framework/bench-results ./bench-results --zone=europe-west4-a`. Paste the two tables back and I'll drop them into RESULTS §4.

---

## Live record (fill in as executed)

| Item | Value |
|---|---|
| Ceremony regenerated (VM) commit | `9ac8caa` "new artifacts and decider contract" |
| New `NovaDecider` (Hoodi) | `0x4B3320D48a713C851D1Aa771d791D23166dcAaa0` |
| New `BridgeDest` (Hoodi) | `0xce72dE4608d861E7aD23b8d3b20D8aA60bAD4AE5` |
| New `WrappedETH` (Hoodi) | `0x9DC24b66dE19A7c9bF04b13bc9b5Bcd9f2A44f06` |
| `BridgeSource` (Sepolia) | `0x95E2a0AcE4F42db37582d145dF25418295CF3DE0` (reused — params-independent) |
| Smoke genesis (block / hash / root) | 10990210 / 0 / 0 |
| Smoke lock tx / block / amount | `0x61a665ad8b5f4d44c02f3f35d0f7c0928a871ed4fb7dcb0bfb1810468caf3f82` / 10990222 / 0.001 ETH |
| Fold count (lock − genesis) | **12** |
| Alignment view-call result | `0x..01` — new verifier accepts new ceremony ✅ |
| Param-load wall-time | **1042.6 s (~17 min 23 s)** |
| Proving e2e wall-time (12 folds+event+decider+submit) | **123.7 s (~2 min 4 s)** |
| Submit tx (Hoodi) / gas | `0xd23c25de…cf028bd` / **1,064,137** (Foundry est. 1,064,053) ✅ |
| wETH mint | 0.001 ETH minted — correct amount; recipient encoding caveat (see below) |
| Peak RSS (VmHWM) | _pending — `watch-relayer.sh` CSV_ |

**Recipient encoding (fix for future locks):** the decoder reads the lock's
`recipient` bytes32 as a *little-endian* field element (`Fr::from_le_bytes_mod_order`).
Encode the destination address LE in the low 20 bytes, not big-endian left-padded.
For the operator EOA `0x50040e2A…b8DD`:
`recipient = 0xddb8a33bc67fa52e901aebc0f23047d92a0e0450000000000000000000000000`.
(The first smoke lock used BE padding, so 0.001 wETH minted to the field-reduction
artifact `0xec2ae664…ffffffc` — proof/amount correct, recipient unspendable.)
