'use client';
// hooks/useWallet.ts

import { useState, useEffect, useCallback } from 'react';
import { BrowserProvider, JsonRpcSigner } from 'ethers';
import { CONFIG } from '@/lib/config';
import { toHex } from '@/lib/utils';

export type WalletState =
  | { status: 'disconnected' }
  | { status: 'connecting' }
  | { status: 'connected'; account: string; chainId: number; signer: JsonRpcSigner };

export function useWallet() {
  const [wallet, setWallet] = useState<WalletState>({ status: 'disconnected' });

  // ── Connect ──────────────────────────────────────────────
  const connect = useCallback(async () => {
    if (!window.ethereum) {
      alert('MetaMask not detected. Please install MetaMask to use ZK Bridge.');
      return;
    }
    setWallet({ status: 'connecting' });
    try {
      const provider = new BrowserProvider(window.ethereum);
      await provider.send('eth_requestAccounts', []);
      const signer  = await provider.getSigner();
      const account = await signer.getAddress();
      const network = await provider.getNetwork();
      setWallet({ status: 'connected', account, chainId: Number(network.chainId), signer });
    } catch (e: unknown) {
      console.error('Wallet connect error:', e);
      setWallet({ status: 'disconnected' });
    }
  }, []);

  // ── Switch to source chain ───────────────────────────────
  const switchToSource = useCallback(async () => {
    if (!window.ethereum) return;
    try {
      await window.ethereum.request({
        method: 'wallet_switchEthereumChain',
        params: [{ chainId: toHex(CONFIG.sourceChainId) }],
      });
    } catch (e: unknown) {
      console.error('Network switch error:', e);
    }
  }, []);

  // ── Listen for MetaMask events ───────────────────────────
  useEffect(() => {
    if (!window.ethereum) return;

    const onAccountsChanged = (raw: unknown) => {
      const accounts = raw as string[];
      if (!accounts.length) {
        setWallet({ status: 'disconnected' });
        return;
      }
      // Re-connect to refresh signer
      connect();
    };

    const onChainChanged = () => {
      // Easiest / safest: just re-connect on chain change
      connect();
    };

    window.ethereum.on('accountsChanged', onAccountsChanged);
    window.ethereum.on('chainChanged', onChainChanged);

    return () => {
      window.ethereum?.removeListener('accountsChanged', onAccountsChanged);
      window.ethereum?.removeListener('chainChanged', onChainChanged);
    };
  }, [connect]);

  // ── Auto-reconnect if MetaMask already authorised ────────
  useEffect(() => {
    if (!window.ethereum) return;
    window.ethereum
      .request({ method: 'eth_accounts' })
      .then((raw) => {
        const accounts = raw as string[];
        if (accounts.length > 0) connect();
      })
      .catch(() => {});
  }, [connect]);

  const isOnSource =
    wallet.status === 'connected' && wallet.chainId === CONFIG.sourceChainId;

  return { wallet, connect, switchToSource, isOnSource };
}
