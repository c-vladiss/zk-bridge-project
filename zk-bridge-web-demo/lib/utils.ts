// lib/utils.ts

import { getAddress, getBytes, hexlify } from 'ethers';

/**
 * Encode an EVM address into the `bytes32 recipient` that `BridgeSource.lock`
 * expects.
 *
 * ⚠️ This is NOT a standard left-zero-padded address. The relayer's event
 * decoder reads the recipient field as a *little-endian* BN254 field element
 * (`Fr::from_le_bytes_mod_order`, circuits/src/ethereum/event.rs), and
 * `BridgeDest` recovers the address with `address(uint160(zN[recipient]))`.
 * For the round-trip to land on the intended address, the 20 address bytes
 * must be placed **little-endian in the low limbs** — i.e. byte-reversed into
 * the leftmost 20 bytes of the word, with the trailing 12 bytes zero.
 *
 * Using `zeroPadValue(addr, 32)` (big-endian) instead mints wETH to a garbage
 * address reduced mod the scalar field — see zk-bridge-framework/RESULTS.md §3
 * (first live transfer minted to `0xad24…ffffff` before this fix).
 */
export function addressToBridgeBytes32(address: string): string {
  const bytes = getBytes(getAddress(address)); // 20 bytes, big-endian
  const out = new Uint8Array(32);              // zero-filled
  for (let i = 0; i < 20; i++) out[i] = bytes[19 - i]; // LE: reverse into [0..19]
  return hexlify(out);
}

export function shortAddr(addr: string): string {
  if (!addr) return '—';
  return addr.slice(0, 6) + '…' + addr.slice(-4);
}

export function shortTx(hash: string): string {
  if (!hash) return '—';
  return hash.slice(0, 10) + '…' + hash.slice(-6);
}

export function timeAgo(ts: number): string {
  const d = Math.floor((Date.now() - ts) / 1000);
  if (d < 60)   return `${d}s ago`;
  if (d < 3600) return `${Math.floor(d / 60)}m ago`;
  return `${Math.floor(d / 3600)}h ago`;
}

export function toHex(n: number): string {
  return '0x' + n.toString(16);
}
