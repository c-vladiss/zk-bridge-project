'use client';
// components/Pipeline.tsx

import type { TransferStatus } from '@/lib/types';

interface PipelineProps {
  status: TransferStatus | null;
}

type NodeState = '' | 'active' | 'done';

interface PipelineConfig {
  pf1: string;
  pf2: string;
  pp1: boolean;
  pp2: boolean;
  src: NodeState;
  prv: NodeState;
  dst: NodeState;
}

const STATE_MAP: Record<string, PipelineConfig> = {
  idle:     { pf1: '0%',   pf2: '0%',   pp1: false, pp2: false, src: '',       prv: '',       dst: '' },
  locked:   { pf1: '20%',  pf2: '0%',   pp1: true,  pp2: false, src: 'active', prv: '',       dst: '' },
  relayed:  { pf1: '60%',  pf2: '0%',   pp1: true,  pp2: false, src: 'done',   prv: '',       dst: '' },
  proving:  { pf1: '100%', pf2: '20%',  pp1: false, pp2: true,  src: 'done',   prv: 'active', dst: '' },
  released: { pf1: '100%', pf2: '100%', pp1: false, pp2: false, src: 'done',   prv: 'done',   dst: 'done' },
};

function NodeRing({ state, label, sub, icon }: {
  state: NodeState;
  label: string;
  sub:   string;
  icon:  string;
}) {
  const ringCls = [
    'w-12 h-12 rounded-full border-2 flex items-center justify-center text-base',
    'transition-all duration-500',
    state === 'active' ? 'border-violet bg-[rgba(107,91,214,0.15)] shadow-[0_0_0_4px_rgba(107,91,214,0.18),0_0_18px_rgba(107,91,214,0.3)] animate-pulse-ring' : '',
    state === 'done'   ? 'border-teal   bg-[rgba(14,207,173,0.12)]  shadow-[0_0_0_4px_rgba(14,207,173,0.14),0_0_18px_rgba(14,207,173,0.28)]' : '',
    state === ''       ? 'border-[rgba(107,91,214,0.14)] bg-raised' : '',
  ].join(' ');

  return (
    <div className="flex flex-col items-center gap-1.5 w-20 flex-shrink-0">
      <div className={ringCls}>{icon}</div>
      <div className="font-disp font-semibold text-[0.78rem] text-hi text-center">{label}</div>
      <div className="font-mono text-[0.58rem] text-lo text-center -mt-1">{sub}</div>
    </div>
  );
}

function Track({ fill, particle }: { fill: string; particle: boolean }) {
  return (
    <div className="flex-1 relative mt-[22px] h-0.5 overflow-visible">
      {/* rail */}
      <div className="absolute inset-0 bg-[rgba(107,91,214,0.14)] rounded-sm" />
      {/* fill */}
      <div
        className="absolute left-0 top-0 h-full rounded-sm
                   bg-gradient-to-r from-violet to-teal transition-all duration-[1200ms] ease-[cubic-bezier(0.4,0,0.2,1)]"
        style={{ width: fill }}
      />
      {/* particle */}
      {particle && (
        <div
          className="absolute top-1/2 -translate-y-1/2 w-2.5 h-2.5 rounded-full
                     bg-violet shadow-[0_0_14px_#6B5BD6,0_0_4px_white]"
          style={{ animation: 'particle-travel 2.2s ease-in-out infinite', left: '-4px' }}
        />
      )}
    </div>
  );
}

export function Pipeline({ status }: PipelineProps) {
  const cfg = STATE_MAP[status ?? 'idle'] ?? STATE_MAP.idle;

  return (
    <div className="relative bg-card border border-[rgba(107,91,214,0.14)] rounded-2xl
                    px-7 py-6 mb-5 overflow-hidden">
      {/* scanline texture */}
      <div
        className="absolute inset-0 pointer-events-none opacity-100"
        style={{
          background: 'repeating-linear-gradient(0deg,rgba(107,91,214,0.012) 0px,rgba(107,91,214,0.012) 1px,transparent 1px,transparent 8px)',
        }}
      />

      <p className="font-mono text-[0.62rem] uppercase tracking-widest text-lo mb-5">
        Proof pipeline
      </p>

      <div className="flex items-start">
        <NodeRing state={cfg.src} icon="⬡" label="Sepolia" sub="BridgeSource.sol" />
        <Track fill={cfg.pf1} particle={cfg.pp1} />
        <NodeRing state={cfg.prv} icon="π" label="ZK Prover" sub="Groth16 / BN254" />
        <Track fill={cfg.pf2} particle={cfg.pp2} />
        <NodeRing state={cfg.dst} icon="⬡" label="Hoodi" sub="BridgeDest.sol" />
      </div>

      <p className="font-mono text-[0.63rem] text-lo text-center mt-4">
        {'lock(w) → '}
        <span className="text-violet">F(w, h) → π</span>
        {' → BridgeVerifier → release(π)'}
      </p>
    </div>
  );
}
