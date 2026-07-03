'use client';
// components/BridgeForm.tsx

import { useState } from 'react';
import type { JsonRpcSigner } from 'ethers';
import { CONFIG } from '@/lib/config';

interface BridgeFormProps {
  signer:     JsonRpcSigner | null;
  onLock:     (amount: number, recipient: string) => Promise<void>;
  locking:    boolean;
  account:    string | null;
  isOnSource: boolean;
  onSwitch:   () => void;
}

export function BridgeForm({
  signer, onLock, locking, account, isOnSource, onSwitch,
}: BridgeFormProps) {
  const [amount,    setAmount]    = useState('');
  const [recipient, setRecipient] = useState('');

  const handleSubmit = async () => {
    if (!signer) return;
    await onLock(parseFloat(amount), recipient.trim());
  };

  const useMyAddress = () => {
    if (account) setRecipient(account);
  };

  const canSubmit = !!signer && isOnSource && !locking && !!amount && !!recipient;

  return (
    <div className="bg-card border border-[rgba(107,91,214,0.14)] rounded-2xl p-6 mb-5">
      <p className="font-mono text-[0.62rem] uppercase tracking-widest text-lo mb-5">
        New transfer
      </p>

      {/* Network warning */}
      {account && !isOnSource && (
        <div className="flex items-center justify-between gap-4
                        bg-[rgba(240,165,0,0.1)] border border-[rgba(240,165,0,0.28)]
                        rounded-xl px-4 py-2.5 mb-5">
          <span className="text-amber text-[0.8rem]">
            Switch to {CONFIG.sourceChainName} to initiate a transfer
          </span>
          <button
            onClick={onSwitch}
            className="flex-shrink-0 font-mono text-[0.72rem] px-2.5 py-1 rounded-md
                       bg-[rgba(240,165,0,0.18)] border border-[rgba(240,165,0,0.38)]
                       text-amber hover:bg-[rgba(240,165,0,0.28)] transition-colors"
          >
            Switch
          </button>
        </div>
      )}

      {/* Chain pills */}
      <div className="flex items-center gap-2.5 mb-5">
        <ChainPill color="#6B5BD6" name={CONFIG.sourceChainName} chainId={CONFIG.sourceChainId} />
        <span className="text-violet text-base">→</span>
        <ChainPill color="#0ECFAD" name={CONFIG.destChainName}   chainId={CONFIG.destChainId} />
      </div>

      {/* Amount */}
      <div className="mb-3.5">
        <label className="block font-mono text-[0.68rem] text-muted mb-1.5 tracking-wide">
          Amount
        </label>
        <div className="relative">
          <input
            type="number"
            step="0.001"
            min="0.001"
            placeholder="0.05"
            value={amount}
            onChange={e => setAmount(e.target.value)}
            className="w-full bg-raised border border-[rgba(107,91,214,0.14)] rounded-xl
                       px-3.5 py-2.5 pr-14 font-mono text-[0.85rem] text-hi outline-none
                       focus:border-[rgba(107,91,214,0.45)] focus:shadow-[0_0_0_3px_rgba(107,91,214,0.12)]
                       placeholder:text-lo transition-all"
          />
          <span className="absolute right-3.5 top-1/2 -translate-y-1/2
                           font-mono text-[0.72rem] text-muted pointer-events-none">
            ETH
          </span>
        </div>
      </div>

      {/* Recipient */}
      <div className="mb-5">
        <label className="block font-mono text-[0.68rem] text-muted mb-1.5 tracking-wide">
          Recipient on {CONFIG.destChainName}
        </label>
        <input
          type="text"
          placeholder="0x…"
          value={recipient}
          onChange={e => setRecipient(e.target.value)}
          className="w-full bg-raised border border-[rgba(107,91,214,0.14)] rounded-xl
                     px-3.5 py-2.5 font-mono text-[0.85rem] text-hi outline-none
                     focus:border-[rgba(107,91,214,0.45)] focus:shadow-[0_0_0_3px_rgba(107,91,214,0.12)]
                     placeholder:text-lo transition-all mb-1.5"
        />
        {account && (
          <button
            onClick={useMyAddress}
            className="font-mono text-[0.65rem] text-violet hover:underline"
          >
            ↑ Use my address
          </button>
        )}
      </div>

      {/* Lock button */}
      {!account ? (
        <p className="text-center font-mono text-[0.75rem] text-lo py-2">
          Connect your wallet to bridge
        </p>
      ) : (
        <button
          onClick={handleSubmit}
          disabled={!canSubmit}
          className="w-full py-3.5 rounded-xl font-disp font-semibold text-[0.9rem]
                     text-white bg-violet flex items-center justify-center gap-2
                     transition-all duration-200
                     hover:bg-[#5A4BBD] hover:shadow-[0_0_28px_rgba(107,91,214,0.35)] hover:-translate-y-px
                     active:translate-y-0
                     disabled:opacity-40 disabled:cursor-not-allowed disabled:hover:translate-y-0
                     disabled:hover:shadow-none disabled:hover:bg-violet"
        >
          {locking && <Spinner />}
          {locking ? 'Processing…' : 'Lock & Bridge'}
        </button>
      )}
    </div>
  );
}

function ChainPill({ color, name, chainId }: { color: string; name: string; chainId: number }) {
  return (
    <div className="flex-1 flex items-center gap-2 bg-raised
                    border border-[rgba(107,91,214,0.14)] rounded-xl px-3 py-2.5">
      <span className="w-2 h-2 rounded-full flex-shrink-0" style={{ background: color }} />
      <span className="font-disp font-semibold text-[0.85rem] text-hi">{name}</span>
      <span className="font-mono text-[0.65rem] text-lo ml-auto">{chainId}</span>
    </div>
  );
}

function Spinner() {
  return (
    <svg className="w-4 h-4 animate-spin" viewBox="0 0 24 24" fill="none">
      <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
      <path className="opacity-75" fill="currentColor"
        d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
    </svg>
  );
}
