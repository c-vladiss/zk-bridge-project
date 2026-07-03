// lib/types.ts

export type TransferStatus = 'locked' | 'relayed' | 'proving' | 'released';

export interface Transfer {
  sourceTxHash:  string;
  nonce:         string | null;
  amount:        number;        // in ETH
  recipient:     string;
  status:        TransferStatus;
  t0:            number;        // Date.now() when lock confirmed
  destTxHash:    string | null;
  destFromBlock: number | null; // dest-chain block height at lock time; lower
                                // bound for the TransferCompleted log scan
}

export type AlertType = 'err' | 'warn' | 'info' | 'ok';

export interface AlertState {
  message: string;
  type:    AlertType;
} 

// Extend window for MetaMask
declare global {
  interface Window {
    ethereum?: {
      request:    (args: { method: string; params?: unknown[] }) => Promise<unknown>;
      on:         (event: string, handler: (...args: unknown[]) => void) => void;
      removeListener: (event: string, handler: (...args: unknown[]) => void) => void;
      isMetaMask?: boolean;
    };
  }
}
