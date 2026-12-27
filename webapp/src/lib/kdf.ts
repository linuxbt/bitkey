import { argon2idAsync } from '@noble/hashes/argon2.js';
import { argon2id as argon2idWasm } from 'hash-wasm';
import { validateKdfConfig, type KdfConfig } from '../../../shared/kdf';
import { requireWebCrypto, toBufferSource } from './crypto';

// KDF worker: Argon2id (t=6, 256MiB, p=4) is single-threaded in both the
// WASM and pure-JS builds. On the main thread it competed with the
// service-worker precache and rendering after a hard refresh (21s to the
// TOTP prompt on an older desktop). In a worker it runs on another core
// and the page stays responsive. Fallbacks keep login working everywhere:
// worker -> main-thread WASM -> noble pure JS. Same parameters and output
// on every path (verified byte-identical).
// deep122640 E2: lock/logout terminates the KDF worker so no
// password material or derived-key work lingers in it past the
// lock. In-flight jobs reject with this error; deriveMasterKey
// must treat it as "session ended", not as a worker failure —
// falling back to the main thread would keep deriving with the
// captured password after the lock.
export class KdfWorkerTerminatedError extends Error {
  constructor() {
    super('KDF worker terminated');
    this.name = 'KdfWorkerTerminatedError';
  }
}

export function isKdfWorkerTerminatedError(error: unknown): boolean {
  return error instanceof KdfWorkerTerminatedError;
}

let kdfWorker: Worker | null = null;
let kdfWorkerBroken = false;
let nextJobId = 1;
const pending = new Map<number, { resolve: (v: Uint8Array) => void; reject: (e: Error) => void }>();
// deep1320: a hung worker must not hang login forever; generous
// bound (slow devices take tens of seconds), then fall back to the
// main-thread paths in deriveMasterKey.
const KDF_WORKER_TIMEOUT_MS = 180_000;

function getKdfWorker(): Worker | null {
  if (kdfWorkerBroken || typeof Worker === 'undefined') return null;
  if (kdfWorker) return kdfWorker;
  try {
    kdfWorker = new Worker(new URL('../workers/kdf.worker.ts', import.meta.url), { type: 'module' });
  } catch {
    kdfWorkerBroken = true;
    return null;
  }
  kdfWorker.addEventListener('message', (event: MessageEvent<{ id: number; ok: boolean; result?: Uint8Array; error?: string }>) => {
    const job = pending.get(event.data.id);
    if (!job) return;
    pending.delete(event.data.id);
    if (event.data.ok && event.data.result) {
      const result = new Uint8Array(event.data.result);
      if (result.length === 32) job.resolve(result);
      else job.reject(new Error('KDF worker returned an invalid result length'));
    } else job.reject(new Error(event.data.error || 'KDF worker failed'));
  });
  const failWorker = () => {
    for (const [, job] of pending) job.reject(new Error('KDF worker failed'));
    pending.clear();
    kdfWorker = null;
    kdfWorkerBroken = true;
  };
  kdfWorker.addEventListener('error', failWorker);
  // deep43440 F9: a message that cannot be deserialized fires
  // messageerror, not error — without this the pending jobs hang
  // until the 180s timeout instead of falling back at once.
  kdfWorker.addEventListener('messageerror', failWorker);
  return kdfWorker;
}

function deriveInWorker(password: string, salt: Uint8Array, kdf: KdfConfig): Promise<Uint8Array> {
  const worker = getKdfWorker();
  if (!worker) return Promise.reject(new Error('KDF worker unavailable'));
  const id = nextJobId++;
  return new Promise<Uint8Array>((resolve, reject) => {
    const timer = setTimeout(() => {
      if (!pending.has(id)) return;
      try { worker.terminate(); } catch { /* already gone */ }
      if (kdfWorker === worker) kdfWorker = null;
      kdfWorkerBroken = true;
      // deep2160: terminating the worker strands every other
      // pending job until its own timer; reject them all now
      // (their reject wrappers clear their timers).
      const stranded = [...pending.values()];
      pending.clear();
      for (const job of stranded) job.reject(new Error('KDF worker timed out'));
    }, KDF_WORKER_TIMEOUT_MS);
    pending.set(id, {
      resolve: (value) => { clearTimeout(timer); resolve(value); },
      reject: (error) => { clearTimeout(timer); reject(error); },
    });
    try {
      worker.postMessage({
        id,
        password,
        salt,
        parallelism: kdf.kdfParallelism!,
        iterations: kdf.kdfIterations,
        memorySize: kdf.kdfMemory! * 1024,
      });
    } catch (error) {
      // deep43440 F9: a synchronous postMessage failure (dead
      // worker, uncloneable payload) must clear the pending entry
      // and its timer, not strand both until the timeout.
      pending.delete(id);
      clearTimeout(timer);
      reject(error instanceof Error ? error : new Error('KDF worker failed'));
    }
  });
}

// Compile the WASM module and spin up the worker while the user is still
// typing, so neither cost lands inside the login wait. Tiny parameters:
// this only warms the module cache, it derives nothing real.
let warmedUp = false;
export function warmUpKdf(): void {
  if (warmedUp) return;
  warmedUp = true;
  const tiny: KdfConfig = { kdfType: 1, kdfIterations: 1, kdfMemory: 1, kdfParallelism: 1 };
  deriveInWorker('warmup', new Uint8Array(16), tiny).catch((error) => {
    // Locked/logged out mid-warmup: do not fall back to the main
    // thread behind the lock screen.
    if (isKdfWorkerTerminatedError(error)) return;
    argon2idWasm({
      password: 'warmup', salt: new Uint8Array(16), parallelism: 1,
      iterations: 1, memorySize: 1024, hashLength: 32, outputType: 'binary',
    }).catch(() => undefined);
  });
}

// deep122640 E2: terminate the worker (if any) and reject every
// in-flight job with KdfWorkerTerminatedError instead of stranding
// them until their timeouts. This is not a worker failure: the
// broken flag stays clear so the next login respawns a fresh
// worker, and warmedUp resets so a later warmUpKdf() re-warms it.
export function terminateKdfWorker(): void {
  const instance = kdfWorker;
  kdfWorker = null;
  warmedUp = false;
  if (instance) {
    try { instance.terminate(); } catch { /* already gone */ }
  }
  const stranded = [...pending.values()];
  pending.clear();
  for (const job of stranded) job.reject(new KdfWorkerTerminatedError());
}

export async function deriveMasterKey(email: string, password: string, kdf: KdfConfig): Promise<Uint8Array> {
  assertValidKdfConfig(kdf);
  const salt = new TextEncoder().encode(email.trim().toLowerCase());
  // Bitwarden hashes the normalized email salt before Argon2id (version 0x13).
  const hashedSalt = new Uint8Array(await requireWebCrypto().subtle.digest('SHA-256', toBufferSource(salt)));
  const started = performance.now();
  try {
    const result = await deriveInWorker(password, hashedSalt, kdf);
    console.info(`[kdf] worker-wasm ${Math.round(performance.now() - started)}ms`);
    return result;
  } catch (error) {
    // deep122640 E2: terminated by lock/logout — never fall back
    // to deriving on the main thread with the captured password.
    if (isKdfWorkerTerminatedError(error)) throw error;
    // Worker unavailable (old browser, CSP): main-thread WASM next.
  }
  try {
    const result = await argon2idWasm({
      password,
      salt: hashedSalt,
      parallelism: kdf.kdfParallelism!,
      iterations: kdf.kdfIterations,
      memorySize: kdf.kdfMemory! * 1024,
      hashLength: 32,
      outputType: 'binary',
    });
    console.info(`[kdf] main-wasm ${Math.round(performance.now() - started)}ms`);
    return result;
  } catch {
    const result = await argon2idAsync(new TextEncoder().encode(password), hashedSalt, {
      t: kdf.kdfIterations, m: kdf.kdfMemory! * 1024, p: kdf.kdfParallelism!, dkLen: 32,
      maxmem: kdf.kdfMemory! * 1024 * 1024 + 1024 * 1024, asyncTick: 50,
    });
    console.info(`[kdf] noble-js ${Math.round(performance.now() - started)}ms`);
    return result;
  }
}

export function assertValidKdfConfig(kdf: KdfConfig): void {
  const error = validateKdfConfig(kdf);
  if (error) throw new Error(error);
}

// Warm up off the critical path: compile WASM + start the worker while
// the login form is being filled in, not after submit.
if (typeof window !== 'undefined') {
  const schedule = (window as unknown as { requestIdleCallback?: (cb: () => void) => void }).requestIdleCallback;
  if (schedule) schedule(() => warmUpKdf());
  else setTimeout(() => warmUpKdf(), 0);
}
