// Opaque invite identifier: SHA-256 of the code. The code itself is a
// bearer credential, so list responses and audit logs carry only this
// hash (it correlates create/register/delete without revealing the code).
export function isStoredInviteHash(value: string): boolean {
  return /^[0-9a-f]{64}$/.test(value);
}

// deep13440: real invite codes are always 40 hex chars, so a
// 64-hex submitted value can only be the stored hash itself
// (leaked via list/audit correlation). The legacy plaintext arm
// of the invite lookups must never match it: bind '' instead,
// leaving only the hash arm, which hashes the hash and misses.
// Legacy 40-char plaintext invites are unaffected.
export function legacyInvitePlaintextArm(code: string): string {
  return isStoredInviteHash(code) ? '' : code;
}

export async function inviteId(code: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(code));
  return Array.from(new Uint8Array(digest)).map(v => v.toString(16).padStart(2, '0')).join('');
}
