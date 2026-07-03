'use client';
// app/page.tsx

import { Nav }         from '@/components/Nav';
import { Pipeline }    from '@/components/Pipeline';
import { BridgeForm }  from '@/components/BridgeForm';
import { StatusCard }  from '@/components/StatusCard';
import { HistoryList } from '@/components/HistoryList';
import { Alert }       from '@/components/Alert';

import { useWallet }   from '@/hooks/useWallet';
import { useBridge }   from '@/hooks/useBridge';

export default function Page() {
  const { wallet, connect, switchToSource, isOnSource } = useWallet();
  const { activeXfer, history, alert, locking, lock, clearAlert } = useBridge();

  const account = wallet.status === 'connected' ? wallet.account : null;
  const signer  = wallet.status === 'connected' ? wallet.signer  : null;

  const handleLock = async (amount: number, recipient: string) => {
    if (!signer) return;
    await lock(signer, amount, recipient);
  };

  return (
    <>
      <Nav wallet={wallet} onConnect={connect} />

      <main className="max-w-xl mx-auto px-4 sm:px-6 py-10 pb-20">

        <Alert alert={alert} onDismiss={clearAlert} />

        <Pipeline status={activeXfer?.status ?? null} />

        <BridgeForm
          signer={signer}
          onLock={handleLock}
          locking={locking}
          account={account}
          isOnSource={isOnSource}
          onSwitch={switchToSource}
        />

        {activeXfer && <StatusCard xfer={activeXfer} />}

        <HistoryList history={history} />

      </main>

      <footer className="text-center pb-8 font-mono text-[0.62rem] text-lo tracking-wide">
        ZK Bridge &nbsp;·&nbsp; ISM ASE Prototype &nbsp;·&nbsp;
        Nova IVC + Groth16 decider &nbsp;·&nbsp; Sepolia → Hoodi
      </footer>
    </>
  );
}
