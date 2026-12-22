import { argon2id as argon2idWasm } from 'hash-wasm';

// Argon2id in a dedicated worker: the main thread stays free for the
// service-worker precache, rendering and input while the KDF runs, and
// the work lands on another core on multi-core desktops.
type KdfJob = {
  id: number;
  password: string;
  salt: Uint8Array;
  parallelism: number;
  iterations: number;
  memorySize: number;
};

self.addEventListener('message', async (event: MessageEvent<KdfJob>) => {
  // Dedicated worker: only the creating page can post here, and its
  // messages arrive with an empty origin. Reject anything that does
  // carry a foreign origin instead of trusting it blindly.
  if (event.origin !== '' && event.origin !== self.location.origin) return;
  const job = event.data;
  try {
    const result = await argon2idWasm({
      password: job.password,
      salt: job.salt,
      parallelism: job.parallelism,
      iterations: job.iterations,
      memorySize: job.memorySize,
      hashLength: 32,
      outputType: 'binary',
    });
    (self as unknown as Worker).postMessage({ id: job.id, ok: true, result });
  } catch (error) {
    (self as unknown as Worker).postMessage({
      id: job.id,
      ok: false,
      error: error instanceof Error ? error.message : String(error),
    });
  }
});
