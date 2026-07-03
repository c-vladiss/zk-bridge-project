# Security Notes — ZK Bridge Web Demo

This is a **testnet demonstration front-end** for a Master's thesis prototype. It is not
audited and not intended to custody mainnet funds. The notes below cover the security
model of the *web app only* (the on-chain and relayer security model lives in the
`zk-bridge-framework` README).

## Environment variables

| Variable | Visibility | Notes |
|---|---|---|
| `NEXT_PUBLIC_*` | **Client** | Inlined into the browser bundle at build time. Only safe for public data: chain IDs, contract addresses, explorer URLs. |
| `DEST_RPC_URL` | **Server only** | No `NEXT_PUBLIC_` prefix, so it stays on the server and is reached only through the `/api/rpc` route. May contain a provider API key. |

Rules:

- **Never** put an API key behind a `NEXT_PUBLIC_` name — it would ship to every visitor.
- `.env.local` is git-ignored and must never be committed. Only `.env.local.example`
  (placeholder values) is tracked.
- On Vercel, set these in **Project → Settings → Environment Variables**, *not* via
  GitHub Secrets. GitHub Secrets are build-time only and feed GitHub Actions, not the
  Vercel runtime.

## The `/api/rpc` proxy

`app/api/rpc/route.ts` forwards JSON-RPC POST bodies to `DEST_RPC_URL`. This keeps the
provider key off the client, **but the route itself is unauthenticated and accepts any
JSON-RPC method.** Treat it as a public, key-bearing endpoint:

- Anyone who can reach the deployment can issue requests that consume your provider
  quota (the key is hidden, the *capacity* is not).
- Mitigations for a public deployment:
  - Restrict the provider key to your deployment domain (Alchemy/Infura allowlist).
  - Allowlist read-only methods in the route (e.g. `eth_call`, `eth_getLogs`,
    `eth_blockNumber`, `eth_chainId`) and reject everything else.
  - Add rate limiting (Vercel KV / Upstash) keyed by IP.
- A leaked key should be **rotated** at the provider, not just removed from the file.

## Wallet / transaction safety

- The app never holds private keys. All signing happens in the user's wallet (MetaMask).
- The app submits exactly one user-facing transaction: `lock(...)` on the source chain.
  The destination release is performed by the off-chain relayer, not by the browser.
- Recipient input is validated with `ethers.isAddress` before locking. Always confirm
  the recipient and amount in the wallet prompt — the UI cannot reverse a confirmed lock.

## What this demo does *not* protect against

- Phishing clones of the UI (verify the contract addresses against the thesis deployment).
- A compromised or malicious RPC endpoint returning false `TransferCompleted` logs — the
  UI trusts the dest RPC for completion status; it does not re-verify the proof client-side.
- Front-running / MEV on the source-chain lock (out of scope for a testnet demo).
