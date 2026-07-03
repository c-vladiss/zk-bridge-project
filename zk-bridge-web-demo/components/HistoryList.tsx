'use client';
// components/HistoryList.tsx

import { shortAddr, timeAgo } from '@/lib/utils';
import type { Transfer, TransferStatus } from '@/lib/types';

interface HistoryListProps {
  history: Transfer[];
}

const BADGE: Record<TransferStatus, { label: string; cls: string }> = {
  locked:   { label: 'Locked',   cls: 'bg-[rgba(107,91,214,0.12)] border-[rgba(107,91,214,0.35)] text-[#A99DF0]' },
  relayed:  { label: 'Relayed',  cls: 'bg-[rgba(107,91,214,0.12)] border-[rgba(107,91,214,0.35)] text-[#A99DF0]' },
  proving:  { label: 'Proving',  cls: 'bg-[rgba(240,165,0,0.1)]   border-[rgba(240,165,0,0.3)]   text-amber' },
  released: { label: 'Released', cls: 'bg-[rgba(14,207,173,0.1)]  border-[rgba(14,207,173,0.3)]  text-teal' },
};

export function HistoryList({ history }: HistoryListProps) {
  return (
    <div className="bg-card border border-[rgba(107,91,214,0.14)] rounded-2xl p-6">
      <p className="font-mono text-[0.62rem] uppercase tracking-widest text-lo mb-4">
        Transfer history
      </p>

      {history.length === 0 ? (
        <p className="text-center font-mono text-[0.72rem] text-lo py-6">
          No transfers yet — initiate one above.
        </p>
      ) : (
        <div className="flex flex-col gap-2">
          {history.map((xfer, i) => {
            const badge = BADGE[xfer.status];
            return (
              <div
                key={xfer.sourceTxHash ?? i}
                className="flex items-center justify-between gap-4
                           bg-raised border border-[rgba(107,91,214,0.14)]
                           rounded-xl px-4 py-3
                           hover:border-[rgba(107,91,214,0.35)] transition-colors"
              >
                <div>
                  <div className="font-disp font-semibold text-[0.9rem] text-hi">
                    {xfer.amount} ETH
                  </div>
                  <div className="font-mono text-[0.62rem] text-lo mt-0.5">
                    → {shortAddr(xfer.recipient)} · {timeAgo(xfer.t0)}
                  </div>
                </div>
                <span className={`font-mono text-[0.65rem] px-2 py-1 rounded-md border flex-shrink-0 ${badge.cls}`}>
                  {badge.label}
                </span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
