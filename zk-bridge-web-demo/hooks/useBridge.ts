'use client';
// hooks/useBridge.ts

import { useState, useRef, useCallback, useEffect } from 'react';
import { Contract, JsonRpcProvider, parseEther, isAddress } from 'ethers';
import type { JsonRpcSigner } from 'ethers';
import { CONFIG } from '@/lib/config';
import { BRIDGE_SOURCE_ABI, BRIDGE_DEST_ABI } from '@/lib/abis';
import { addressToBridgeBytes32 } from '@/lib/utils';
import type { Transfer, TransferStatus, AlertState } from '@/lib/types';

const HISTORY_KEY = 'zkbr_hist';

function loadHistory(): Transfer[] {
  if (typeof window === 'undefined') return [];
  try { return JSON.parse(localStorage.getItem(HISTORY_KEY) ?? '[]'); } catch { return []; }
}

function saveHistory(h: Transfer[]) {
  try { localStorage.setItem(HISTORY_KEY, JSON.stringify(h)); } catch { /* quota */ }
}

// Optimistic status advancement timing (ms after lock confirms)
const RELAYED_AFTER_MS = 15_000;
const PROVING_AFTER_MS = 35_000;

// eth_getLogs scan windowing. Alchemy's free tier caps a single getLogs call to
// a 10-block range, so we sweep forward from the lock-time dest block in
// ≤10-block windows, advancing a cursor so blocks are never re-scanned or
// skipped. MAX_WINDOWS_PER_TICK bounds the work (and request burst) per poll;
// at ~12s dest block time this always keeps up with the chain head.
const LOG_WINDOW = 10;
const MAX_WINDOWS_PER_TICK = 6;

export function useBridge() {
  const [history,    setHistory]    = useState<Transfer[]>([]);
  const [activeXfer, setActiveXfer] = useState<Transfer | null>(null);
  const [alert,      setAlert]      = useState<AlertState | null>(null);
  const [locking,    setLocking]    = useState(false);

  const pollRef    = useRef<ReturnType<typeof setInterval> | null>(null);
  const xferRef    = useRef<Transfer | null>(null);          // mutable ref for poll closure
  const destRef    = useRef<JsonRpcProvider | null>(null);
  const scanRef    = useRef<number | null>(null);            // next block to scan from

  // Keep ref in sync with state
  useEffect(() => { xferRef.current = activeXfer; }, [activeXfer]);

  // Load history from localStorage on mount
  useEffect(() => { setHistory(loadHistory()); }, []);

  // ── Helpers ────────────────────────────────────────────────
  const flash = useCallback((message: string, type: AlertState['type']) => {
    setAlert({ message, type });
  }, []);

  const clearAlert = useCallback(() => setAlert(null), []);

  const addToHistory = useCallback((xfer: Transfer) => {
    setHistory(prev => {
      const next = [xfer, ...prev].slice(0, 30);
      saveHistory(next);
      return next;
    });
  }, []);

  const syncHistoryItem = useCallback((xfer: Transfer) => {
    setHistory(prev => {
      const next = prev.map(h => h.sourceTxHash === xfer.sourceTxHash ? { ...xfer } : h);
      saveHistory(next);
      return next;
    });
  }, []);

  // Advance the active transfer's status and keep its history row in sync.
  const advance = useCallback((status: TransferStatus, extra?: Partial<Transfer>) => {
    const prev = xferRef.current;
    if (!prev) return;
    const next = { ...prev, status, ...extra };
    xferRef.current = next;
    setActiveXfer(next);
    syncHistoryItem(next);
  }, [syncHistoryItem]);

  // ── Dest chain provider (proxied — never exposes API key) ──
  // ethers v6 needs an absolute URL (a relative "/api/rpc" throws
  // "unsupported protocol"), so resolve it against the page origin. We also pin
  // the network statically: the chain id is known, so this skips the eth_chainId
  // detection round-trip (and its "failed to detect network" retries).
  function getDestProvider(): JsonRpcProvider {
    if (!destRef.current) {
      const origin = typeof window !== 'undefined' ? window.location.origin : '';
      const url    = origin + CONFIG.destRpcProxy;
      destRef.current = new JsonRpcProvider(url, CONFIG.destChainId, { staticNetwork: true });
    }
    return destRef.current;
  }

  // ── Poll for TransferCompleted event ───────────────────────
  // The dest event is keyed by a circuit-computed `nullifier` the browser can't
  // reproduce, so we match on the indexed `recipient` + `amount`. The scan is
  // bounded below by the dest-chain height at lock time (`destFromBlock`) so an
  // earlier transfer with the same recipient/amount can't be mis-matched.
  const queryRelease = useCallback(async () => {
    const xfer = xferRef.current;
    if (!xfer || xfer.status === 'released') return;
    if (!CONFIG.bridgeDestAddr) return;

    try {
      const dp = getDestProvider();
      const dc = new Contract(CONFIG.bridgeDestAddr, BRIDGE_DEST_ABI, dp);

      const filter  = dc.filters.TransferCompleted(xfer.recipient);
      const wantWei = parseEther(xfer.amount.toString());
      const latest  = await dp.getBlockNumber();

      // Lazily anchor the scan cursor at the lock-time dest height (clamped to
      // a recent window if that height is unknown).
      if (scanRef.current == null) {
        scanRef.current = xfer.destFromBlock ?? Math.max(0, latest - LOG_WINDOW);
      }

      // Sweep forward in ≤10-block windows (free-tier getLogs limit), bounded
      // per tick. The cursor persists across ticks so we never re-scan blocks.
      let start = scanRef.current;
      for (let w = 0; w < MAX_WINDOWS_PER_TICK && start <= latest; w++) {
        const end    = Math.min(start + LOG_WINDOW - 1, latest);
        const events = await dc.queryFilter(filter, start, end);
        const hit    = events.find(ev => 'args' in ev && ev.args?.amount === wantWei);

        if (hit) {
          advance('released', { destTxHash: hit.transactionHash });
          flash('✓ Transfer complete — funds released on ' + CONFIG.destChainName + '.', 'ok');
          if (pollRef.current) clearInterval(pollRef.current);
          return;
        }

        start = end + 1;
        scanRef.current = start;   // persist progress (no gaps, no re-scans)
      }
    } catch (e: unknown) {
      if (e instanceof Error) console.warn('Poll error:', e.message);
    }
  }, [advance, flash]);

  // ── Optimistic status bumps ────────────────────────────────
  const beginPolling = useCallback(() => {
    if (pollRef.current) clearInterval(pollRef.current);

    setTimeout(() => {
      if (xferRef.current?.status === 'locked') {
        advance('relayed');
      }
    }, RELAYED_AFTER_MS);

    setTimeout(() => {
      if (xferRef.current?.status === 'relayed') {
        advance('proving');
      }
    }, PROVING_AFTER_MS);

    pollRef.current = setInterval(queryRelease, CONFIG.pollMs);
  }, [queryRelease, advance]);

  // ── Lock transaction ────────────────────────────────────────
  const lock = useCallback(async (
    signer: JsonRpcSigner,
    amountEth: number,
    recipient: string,
  ) => {
    clearAlert();

    if (!CONFIG.bridgeSourceAddr) {
      flash('Set NEXT_PUBLIC_BRIDGE_SOURCE_ADDRESS in your environment.', 'err');
      return;
    }
    if (!isAddress(recipient)) {
      flash('Recipient is not a valid Ethereum address.', 'warn');
      return;
    }
    if (amountEth <= 0) {
      flash('Enter a valid ETH amount.', 'warn');
      return;
    }

    setLocking(true);
    flash('Waiting for signature…', 'info');

    try {
      const contract = new Contract(CONFIG.bridgeSourceAddr, BRIDGE_SOURCE_ABI, signer);
      const value    = parseEther(amountEth.toString());

      // Contract takes the recipient as bytes32 (little-endian field-element
      // encoding of the address — see addressToBridgeBytes32) plus the EIP-155
      // destination chain id.
      const recipient32 = addressToBridgeBytes32(recipient);
      const tx = await contract.lock(recipient32, CONFIG.destChainId, { value });
      flash('Transaction submitted — confirming…', 'info');

      const receipt = await tx.wait(1);
      clearAlert();

      // Extract nonce from the TokenLocked event (fields are non-indexed but
      // parseLog still decodes them). Display-only — completion is matched by
      // recipient + amount, not by nonce.
      let nonce: string | null = null;
      try {
        for (const log of receipt.logs) {
          try {
            const parsed = contract.interface.parseLog(log);
            if (parsed?.name === 'TokenLocked') {
              nonce = parsed.args.nonce.toString();
              break;
            }
          } catch { /* skip unrelated logs */ }
        }
      } catch { /* nonce stays null */ }

      // Record the dest-chain height now so the completion scan has a tight
      // lower bound (source and dest are different chains, so the source block
      // number is not usable here).
      let destFromBlock: number | null = null;
      try { destFromBlock = await getDestProvider().getBlockNumber(); } catch { /* fall back to -5000 */ }

      const xfer: Transfer = {
        sourceTxHash: receipt.hash,
        nonce,
        amount:    amountEth,
        recipient,
        status:    'locked',
        t0:        Date.now(),
        destTxHash: null,
        destFromBlock,
      };

      setActiveXfer(xfer);
      xferRef.current = xfer;
      scanRef.current = destFromBlock;   // anchor the completion scan at lock-time height
      addToHistory({ ...xfer });
      beginPolling();

    } catch (e: unknown) {
      const err = e as { code?: number; reason?: string; message?: string };
      const msg = err.code === 4001
        ? 'Transaction rejected.'
        : err.reason ?? err.message ?? 'Transaction failed.';
      flash(msg, 'err');
    } finally {
      setLocking(false);
    }
  }, [clearAlert, flash, addToHistory, beginPolling]);

  // Cleanup on unmount
  useEffect(() => {
    return () => { if (pollRef.current) clearInterval(pollRef.current); };
  }, []);

  return {
    activeXfer,
    history,
    alert,
    locking,
    lock,
    clearAlert,
  };
}
