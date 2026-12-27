import type { Send } from './types';
import type { DecryptSendsArgs, DecryptVaultCoreArgs, DecryptVaultCoreResult } from './vault-decrypt';

type WorkerSuccess<T> = { id: number; ok: true; result: T };
type WorkerFailure = { id: number; ok: false; error: string };
type WorkerResponse<T> = WorkerSuccess<T> | WorkerFailure;

// deep117840 E4: lock/logout terminates the decrypt worker so no
// decrypted material or key copies linger in it past the lock.
// In-flight jobs reject with this error; callers must treat it as
// "session ended", not as a decrypt failure (no main-thread
// fallback with the captured keys, no error toast).
export class VaultWorkerTerminatedError extends Error {
  constructor() {
    super('Decrypt worker terminated');
    this.name = 'VaultWorkerTerminatedError';
  }
}

export function isVaultWorkerTerminatedError(error: unknown): boolean {
  return error instanceof VaultWorkerTerminatedError;
}

let worker: Worker | null = null;
let nextJobId = 1;
const pending = new Map<number, { resolve: (value: any) => void; reject: (error: Error) => void }>();
// deep19440: same bound as the KDF worker (kdf.ts) — a hung decrypt
// worker must not hang vault unlock/sync forever.
const VAULT_WORKER_TIMEOUT_MS = 180_000;

function getWorker(): Worker | null {
  if (typeof Worker === 'undefined') return null;
  if (worker) return worker;
  worker = new Worker(new URL('../workers/vault-decrypt.worker.ts', import.meta.url), { type: 'module' });
  worker.addEventListener('message', (event: MessageEvent<WorkerResponse<unknown>>) => {
    const message = event.data;
    const job = pending.get(message.id);
    if (!job) return;
    pending.delete(message.id);
    if (message.ok) {
      job.resolve(message.result);
      return;
    }
    job.reject(new Error(message.error || 'Decrypt failed'));
  });
  const onWorkerError = () => {
    for (const [, job] of pending) {
      job.reject(new Error('Decrypt worker failed'));
    }
    pending.clear();
    worker = null;
  };
  worker.addEventListener('error', onWorkerError);
  // deep19440: an unserializable reply fires messageerror, not error;
  // route it through the same rejection path so jobs never hang.
  worker.addEventListener('messageerror', onWorkerError);
  return worker;
}

function postJob<T>(payload: { kind: 'vault-core'; payload: DecryptVaultCoreArgs } | { kind: 'sends'; payload: DecryptSendsArgs }): Promise<T> {
  const instance = getWorker();
  if (!instance) {
    return Promise.reject(new Error('Decrypt worker unavailable'));
  }
  const id = nextJobId++;
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      if (!pending.has(id)) return;
      try { instance.terminate(); } catch { /* already gone */ }
      if (worker === instance) worker = null;
      // Terminating strands every other pending job until its own
      // timer; reject them all now (their wrappers clear timers).
      const stranded = [...pending.values()];
      pending.clear();
      for (const job of stranded) job.reject(new Error('Decrypt worker timed out'));
    }, VAULT_WORKER_TIMEOUT_MS);
    pending.set(id, {
      resolve: (value) => { clearTimeout(timer); resolve(value); },
      reject: (error) => { clearTimeout(timer); reject(error); },
    });
    instance.postMessage({ id, ...payload });
  });
}

export function terminateVaultWorker(): void {
  const instance = worker;
  worker = null;
  if (instance) {
    try { instance.terminate(); } catch { /* already gone */ }
  }
  // Reject in-flight jobs now instead of stranding them until
  // their timeouts; their wrappers clear the timers.
  const stranded = [...pending.values()];
  pending.clear();
  for (const job of stranded) job.reject(new VaultWorkerTerminatedError());
}

export function decryptVaultCoreInWorker(args: DecryptVaultCoreArgs): Promise<DecryptVaultCoreResult> {
  return postJob<DecryptVaultCoreResult>({ kind: 'vault-core', payload: args });
}

export function decryptSendsInWorker(args: DecryptSendsArgs): Promise<Send[]> {
  return postJob<Send[]>({ kind: 'sends', payload: args });
}
