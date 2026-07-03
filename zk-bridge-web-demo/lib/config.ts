// lib/config.ts
// All NEXT_PUBLIC_ vars are bundled into the client JS — fine for chain IDs,
// contract addresses (public on-chain), and explorer URLs.
// The RPC API key is kept server-side via the /api/rpc proxy route.

export const CONFIG = {
  // ── Source chain (Sepolia) ──────────────────────────────
  sourceChainId:   parseInt(process.env.NEXT_PUBLIC_SOURCE_CHAIN_ID   ?? '11155111'),
  sourceChainName: process.env.NEXT_PUBLIC_SOURCE_CHAIN_NAME           ?? 'Sepolia',
  bridgeSourceAddr: process.env.NEXT_PUBLIC_BRIDGE_SOURCE_ADDRESS      ?? '',
  sourceExplorer:  process.env.NEXT_PUBLIC_SOURCE_EXPLORER             ?? 'https://sepolia.etherscan.io/tx/',

  // ── Destination chain (Hoodi) ───────────────────────────
  destChainId:   parseInt(process.env.NEXT_PUBLIC_DEST_CHAIN_ID   ?? '560048'),
  destChainName: process.env.NEXT_PUBLIC_DEST_CHAIN_NAME           ?? 'Hoodi',
  bridgeDestAddr: process.env.NEXT_PUBLIC_BRIDGE_DEST_ADDRESS      ?? '',
  destExplorer:  process.env.NEXT_PUBLIC_DEST_EXPLORER             ?? 'https://hoodi.etherscan.io/tx/',

  // RPC for the dest chain is proxied through /api/rpc (server-side key, never in bundle)
  destRpcProxy: '/api/rpc',

  // ── Polling ─────────────────────────────────────────────
  // 10s cadence; each tick sweeps forward in ≤10-block getLogs windows
  // (Alchemy free-tier limit). See queryRelease in hooks/useBridge.ts.
  pollMs: 10_000,
} as const;
