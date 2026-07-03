'use client';
// components/Alert.tsx

import type { AlertState } from '@/lib/types';

const STYLES: Record<AlertState['type'], string> = {
  err:  'bg-[rgba(224,90,90,0.1)]   border-[rgba(224,90,90,0.3)]   text-red',
  warn: 'bg-[rgba(240,165,0,0.1)]   border-[rgba(240,165,0,0.3)]   text-amber',
  info: 'bg-[rgba(107,91,214,0.1)]  border-[rgba(107,91,214,0.35)] text-[#A99DF0]',
  ok:   'bg-[rgba(14,207,173,0.1)]  border-[rgba(14,207,173,0.3)]  text-teal',
};

interface AlertProps {
  alert:    AlertState | null;
  onDismiss: () => void;
}

export function Alert({ alert, onDismiss }: AlertProps) {
  if (!alert) return null;

  return (
    <div className={`
      flex items-start justify-between gap-3
      border rounded-xl px-4 py-3 mb-4
      font-mono text-[0.78rem] leading-relaxed
      ${STYLES[alert.type]}
    `}>
      <span>{alert.message}</span>
      <button
        onClick={onDismiss}
        className="opacity-50 hover:opacity-100 transition-opacity flex-shrink-0 leading-none"
        aria-label="Dismiss"
      >
        ✕
      </button>
    </div>
  );
}
