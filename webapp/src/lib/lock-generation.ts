// Lock generation counter.
//
// Bumped every time the vault is locked or the session ends (manual lock,
// cross-tab lock/logout, session timeout, forced logout on 401). Async work
// that started while unlocked — a notification upsert decrypting a cipher, an
// export building a plaintext file — captures the generation at start and
// re-checks it before landing its result. If the generation moved, the vault
// was locked in between and the result must be dropped: decrypted data must
// not resurrect into memory (or the IndexedDB snapshot) after lock, and a
// plaintext download must not land on the lock screen.
//
// A module-level counter (not React state) so hooks and lib code can capture
// and check it without prop drilling; it carries no secrets.

let lockGeneration = 0;

export function getLockGeneration(): number {
  return lockGeneration;
}

export function bumpLockGeneration(): number {
  lockGeneration += 1;
  return lockGeneration;
}

export function isLockGenerationCurrent(generation: number): boolean {
  return generation === lockGeneration;
}
