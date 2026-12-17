import { decryptSends, decryptVaultCore, type DecryptSendsArgs, type DecryptVaultCoreArgs } from '@/lib/vault-decrypt';

type WorkerRequest =
  | { id: number; kind: 'vault-core'; payload: DecryptVaultCoreArgs }
  | { id: number; kind: 'sends'; payload: DecryptSendsArgs };

self.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  // A dedicated worker only accepts messages from the document that spawned
  // it; reject anything whose origin does not match this worker's origin.
  if (event.origin && event.origin !== self.location.origin) return;
  const request = event.data;
  if (!request || typeof request !== 'object' || typeof request.id !== 'number') return;
  try {
    if (request.kind === 'vault-core') {
      const result = await decryptVaultCore(request.payload);
      self.postMessage({ id: request.id, ok: true, result });
      return;
    }
    const result = await decryptSends(request.payload);
    self.postMessage({ id: request.id, ok: true, result });
  } catch (error) {
    self.postMessage({
      id: request.id,
      ok: false,
      error: error instanceof Error ? error.message : 'Decrypt failed',
    });
  }
};
