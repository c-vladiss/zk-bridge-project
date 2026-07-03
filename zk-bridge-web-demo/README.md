# ZK Bridge — Web Interface

A Next.js SPA for interacting with the ZK Proof Framework for Trustless Cross-Chain Communication.
Bridges ETH from **Ethereum Sepolia** → **Hoodi** testnet. The transfer is proved off-chain with a
**Nova IVC** fold (BN254) and finalized with a **Groth16 decider** verified on-chain.

## Architecture

```
BridgeSource.sol  →  Rust Relayer  →  Nova fold + Groth16 decider  →  NovaDecider.sol  →  BridgeDest.sol
  (Sepolia)          (off-chain)            (off-chain proof)             (Hoodi)              (Hoodi)
```

The web app handles the user-facing portion only: lock ETH on Sepolia (`BridgeSource.lock`) and track
the transfer until the relayer's decider proof is verified by `NovaDecider.sol` and funds are released
by `BridgeDest.sol` (which mints wrapped ETH and emits `TransferCompleted`). The browser never builds or
verifies a proof — it observes the source lock and polls the destination for completion.

## Tech Stack

- **Next.js 14** (App Router, TypeScript)
- **ethers.js v6** (MetaMask wallet + contract interaction)
- **Tailwind CSS** (Space Grotesk + JetBrains Mono)
- **Next.js API Route** (`/api/rpc`) — proxies JSON-RPC to dest chain, keeping RPC API key server-side

## Local Development

```bash
cp .env.local.example .env.local
# Fill in your contract addresses and RPC URL

npm install
npm run dev
# → http://localhost:3000
```

## Update Contract ABIs

The fragments in `lib/abis.ts` match the deployed contracts in
`zk-bridge-framework/contracts/src`. For reference, the interface the app relies on is:

```solidity
// BridgeSource.sol
function lock(bytes32 recipient, uint64 destChainId) external payable;
event TokenLocked(                          // every field is NON-indexed
  address sender, bytes32 recipient, address token,
  uint128 amount, uint64 destChainId, uint64 nonce
);

// BridgeDest.sol
event TransferCompleted(                    // keyed by nullifier, NOT nonce
  address indexed recipient, uint128 amount, bytes32 indexed nullifier
);
```

Pull the full ABIs from the Foundry artifacts after `forge build`:

```bash
cat zk-bridge-framework/contracts/out/BridgeSource.sol/BridgeSource.json | jq '.abi'
cat zk-bridge-framework/contracts/out/BridgeDest.sol/BridgeDest.json     | jq '.abi'
```

## Demo behavior (read before reading the UI as "live")

The pipeline and status card show four states — **Locked → Relayed → Proving → Released** — but only
the first and last are real:

- **Locked** — real: confirmed from the source-chain `lock` transaction receipt.
- **Relayed / Proving** — **simulated**: advanced purely on timers in `hooks/useBridge.ts`
  (`RELAYED_AFTER_MS = 15s`, `PROVING_AFTER_MS = 35s`). They are *not* tied to the relayer's actual
  progress and will appear even if the relayer is offline.
- **Released** — real: polled from the destination `TransferCompleted` event via `/api/rpc`.

This is intentional UX smoothing for a thesis demo, but it means the middle two states must not be
read as evidence the proof was generated.

## Deploy to Vercel

1. Push to GitHub
2. Import the repo in Vercel
3. Add environment variables in **Vercel Dashboard → Project → Settings → Environment Variables**:

| Variable | Visibility | Value |
|---|---|---|
| `NEXT_PUBLIC_BRIDGE_SOURCE_ADDRESS` | Client | `0x...` |
| `NEXT_PUBLIC_BRIDGE_DEST_ADDRESS`   | Client | `0x...` |
| `NEXT_PUBLIC_SOURCE_CHAIN_ID`       | Client | `11155111` |
| `NEXT_PUBLIC_DEST_CHAIN_ID`         | Client | `560048` |
| `NEXT_PUBLIC_SOURCE_EXPLORER`       | Client | `https://sepolia.etherscan.io/tx/` |
| `NEXT_PUBLIC_DEST_EXPLORER`         | Client | `https://hoodi.etherscan.io/tx/` |
| `DEST_RPC_URL`                      | **Server only** | `https://...infura.io/v3/KEY` |

4. Vercel auto-deploys on every push to `main`.

## Known issues

**Resolved** (the app now completes a real transfer against the deployed contracts):

- ✅ **ABIs match the deployed contracts.** `lock()` now sends `(bytes32 recipient, uint64 destChainId)`;
  the nonce is read from `TokenLocked`.
- ✅ **Recipient encoding (the `RESULTS.md §3` bug).** The relayer decodes the recipient as a
  *little-endian* BN254 field element, so the address must be byte-reversed into the low limbs, **not**
  big-endian zero-padded. `lib/utils.ts → addressToBridgeBytes32` does this; using `zeroPadValue` mints
  wETH to a garbage address. Verified by replicating the `from_le_bytes_mod_order` → `uint160`
  round-trip against the operator EOA.
- ✅ **Completion detection.** Polling filters `TransferCompleted` by the indexed `recipient` and
  matches `amount`, bounded below by the dest-chain block height captured at lock time
  (`Transfer.destFromBlock`) so an earlier same-recipient/amount transfer can't be mis-matched.
- ✅ **History rows track status.** A shared `advance()` helper updates `activeXfer` and the history row
  together for every transition, including the simulated bumps.
- ✅ **`/api/rpc` method allowlist.** The proxy now rejects anything outside a read-only method set.

**Still open:**

1. **`/api/rpc` has no rate limiting.** The allowlist blocks arbitrary methods, but a public deployment
   can still have its provider quota drained via the allowed read methods. Add IP rate limiting
   (Vercel KV / Upstash) and domain-restrict the key before deploying publicly — see `SECURITY.md`.
2. **ETH amount goes through a JS float** (`BridgeForm` `parseFloat` → `parseEther(string)`). Fine for
   demo values, but lossy for high-precision inputs; prefer threading the raw string to `parseEther`.
3. **Completion match is recipient + amount, not the nullifier.** Two simultaneous in-flight transfers
   to the same recipient for the same amount could be matched to the wrong `TransferCompleted` log.
   Acceptable for a single-user demo; a production build would track/claim nullifiers.
4. **Minor:** `tsconfig.tsbuildinfo` is committed and should be git-ignored.

## Security Notes

See `SECURITY.md` for a full breakdown. Short version:

- `NEXT_PUBLIC_*` variables are bundled into client-side JS and visible to anyone — fine for addresses
  and chain IDs (which are public on-chain), but never put API keys here.
- `DEST_RPC_URL` has no prefix and stays server-side only, accessed via the `/api/rpc` proxy.
- GitHub Secrets are for GitHub Actions CI/CD pipelines, not for Vercel runtime.
  Vercel has its own environment variable system — use that.
- Restrict your Infura/Alchemy key to your Vercel deployment domain for extra safety.
