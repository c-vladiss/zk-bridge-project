'use client';
// components/Nav.tsx

import { shortAddr } from '@/lib/utils';
import type { WalletState } from '@/hooks/useWallet';

interface NavProps {
  wallet:  WalletState;
  onConnect: () => void;
}

export function Nav({ wallet, onConnect }: NavProps) {
  const connected = wallet.status === 'connected';
  const label     = connected ? shortAddr(wallet.account) : 'Connect Wallet';

  const handleClick = () => {
    if (connected) {
      navigator.clipboard.writeText(wallet.account).catch(() => {});
    } else {
      onConnect();
    }
  };

  return (
    <nav className="sticky top-0 z-50 flex items-center justify-between
                    px-8 py-4 border-b border-[rgba(107,91,214,0.14)]
                    bg-[rgba(7,11,20,0.85)] backdrop-blur-md">

      {/* Brand */}
      <div className="flex items-center gap-2.5">
        <div className="w-8 h-8 rounded-lg flex items-center justify-center text-sm
                        bg-gradient-to-br from-violet to-[#4535B8]">
          ⬡
        </div>
        <span className="font-disp font-bold text-hi tracking-tight">ZK Bridge</span>
        <span className="font-mono text-[0.6rem] uppercase tracking-widest
                         text-amber bg-[rgba(240,165,0,0.12)]
                         border border-[rgba(240,165,0,0.28)] px-1.5 py-0.5 rounded">
          Testnet
        </span>
      </div>

      {/* Wallet button */}
      <button
        onClick={handleClick}
        title={connected ? 'Click to copy address' : 'Connect MetaMask'}
        className={`
          flex items-center gap-2 px-3.5 py-2 rounded-lg
          font-mono text-xs border transition-all duration-200
          ${connected
            ? 'border-[rgba(14,207,173,0.4)] text-teal bg-[rgba(14,207,173,0.07)] hover:bg-[rgba(14,207,173,0.12)]'
            : 'border-[rgba(107,91,214,0.14)] text-muted bg-raised hover:border-[rgba(107,91,214,0.45)] hover:text-mid'
          }
        `}
      >
        {/* Status dot */}
        <span className={`
          w-1.5 h-1.5 rounded-full flex-shrink-0 transition-all duration-200
          ${connected ? 'bg-teal shadow-[0_0_6px_#0ECFAD]' : 'bg-lo'}
        `} />
        {wallet.status === 'connecting' ? 'Connecting…' : label}
      </button>
    </nav>
  );
}
