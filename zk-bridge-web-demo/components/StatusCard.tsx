'use client';
// components/StatusCard.tsx

import { CONFIG } from '@/lib/config';
import { shortAddr, shortTx } from '@/lib/utils';
import type { Transfer, TransferStatus } from '@/lib/types';

const STEPS: { id: TransferStatus; label: string; icon: string }[] = [
  { id: 'locked',   label: 'Locked',   icon: '🔒' },
  { id: 'relayed',  label: 'Relayed',  icon: '📡' },
  { id: 'proving',  label: 'Proving',  icon: 'π'  },
  { id: 'released', label: 'Released', icon: '✓'  },
];

const ORDER = STEPS.map(s => s.id);

interface StatusCardProps {
  xfer: Transfer;
}

export function StatusCard({ xfer }: StatusCardProps) {
  const curIdx = ORDER.indexOf(xfer.status);

  return (
    <div className="bg-card border border-[rgba(107,91,214,0.14)] rounded-2xl p-6 mb-5">
      <p className="font-mono text-[0.62rem] uppercase tracking-widest text-lo mb-6">
        Transfer status
      </p>

      {/* Step indicators */}
      <div className="flex items-start mb-6">
        {STEPS.map((step, i) => {
          const isDone   = i < curIdx;
          const isActive = i === curIdx;
          const isLast   = i === STEPS.length - 1;

          return (
            <div key={step.id} className="flex-1 flex flex-col items-center relative">
              {/* Connector line */}
              {!isLast && (
                <div className={`
                  absolute top-[15px] left-1/2 w-full h-0.5 z-0 transition-all duration-500
                  ${isDone   ? 'bg-teal' : ''}
                  ${isActive ? 'bg-gradient-to-r from-violet to-[rgba(107,91,214,0.14)]' : ''}
                  ${!isDone && !isActive ? 'bg-[rgba(107,91,214,0.14)]' : ''}
                `} />
              )}

              {/* Icon */}
              <div className={`
                relative z-10 w-7 h-7 rounded-full border-2 flex items-center justify-center
                font-mono text-[0.75rem] transition-all duration-300
                ${isDone   ? 'bg-[rgba(14,207,173,0.12)]  border-teal   text-teal' : ''}
                ${isActive ? 'bg-[rgba(107,91,214,0.15)] border-violet text-violet animate-pulse-ring' : ''}
                ${!isDone && !isActive ? 'bg-raised border-[rgba(107,91,214,0.14)] text-lo' : ''}
              `}>
                {isDone ? '✓' : step.icon}
              </div>

              {/* Label */}
              <span className={`
                mt-2 font-mono text-[0.62rem] text-center transition-colors duration-300
                ${isDone   ? 'text-teal'   : ''}
                ${isActive ? 'text-violet' : ''}
                ${!isDone && !isActive ? 'text-lo' : ''}
              `}>
                {step.label}
              </span>
            </div>
          );
        })}
      </div>

      {/* Details table */}
      <div className="border-t border-[rgba(107,91,214,0.14)] pt-4 flex flex-col gap-1.5">
        <DetailRow label="Source tx">
          {xfer.sourceTxHash
            ? <a href={CONFIG.sourceExplorer + xfer.sourceTxHash}
                 target="_blank" rel="noopener noreferrer"
                 className="text-violet hover:underline">
                {shortTx(xfer.sourceTxHash)}
              </a>
            : '—'}
        </DetailRow>
        <DetailRow label="Nonce">
          {xfer.nonce ?? '—'}
        </DetailRow>
        <DetailRow label="Amount">
          {xfer.amount} ETH
        </DetailRow>
        <DetailRow label="Recipient">
          {shortAddr(xfer.recipient)}
        </DetailRow>
        <DetailRow label="Dest tx">
          {xfer.destTxHash
            ? <a href={CONFIG.destExplorer + xfer.destTxHash}
                 target="_blank" rel="noopener noreferrer"
                 className="text-violet hover:underline">
                {shortTx(xfer.destTxHash)}
              </a>
            : <span className="text-lo">Awaiting proof…</span>}
        </DetailRow>
      </div>
    </div>
  );
}

function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex justify-between items-center text-sm">
      <span className="font-mono text-[0.68rem] text-lo">{label}</span>
      <span className="font-mono text-[0.72rem] text-muted text-right">{children}</span>
    </div>
  );
}
