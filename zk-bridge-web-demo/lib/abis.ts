// lib/abis.ts
// Human-readable ABI fragments (ethers v6 accepts these directly).
// These match the deployed contracts in zk-bridge-framework/contracts/src.
//
// Notes for anyone touching the polling logic:
//   - TokenLocked fields are all NON-indexed; parseLog still decodes them.
//   - TransferCompleted is keyed by `nullifier` (a circuit-computed Poseidon
//     commitment the browser cannot reproduce). The front-end therefore matches
//     completion by the indexed `recipient` + `amount`, not by nullifier/nonce.

export const BRIDGE_SOURCE_ABI = [
  'function lock(bytes32 recipient, uint64 destChainId) external payable',
  'event TokenLocked(address sender, bytes32 recipient, address token, uint128 amount, uint64 destChainId, uint64 nonce)',
] as const;

export const BRIDGE_DEST_ABI = [
  'event TransferCompleted(address indexed recipient, uint128 amount, bytes32 indexed nullifier)',
] as const;
