import type { Env } from '../types';

const AAD_PREFIX = new TextEncoder().encode('bitkey.instance-backup.v3\0');

async function backupKey(env: Pick<Env, 'BACKUP_ENCRYPTION_KEY'>): Promise<CryptoKey> {
  const encoded = env.BACKUP_ENCRYPTION_KEY || '';
  if (!/^[A-Za-z0-9+/]{43}=$/.test(encoded)) {
    throw new Error('BACKUP_ENCRYPTION_KEY must be a base64-encoded random 32-byte key');
  }
  const bytes = Uint8Array.from(atob(encoded), c => c.charCodeAt(0));
  if (bytes.length !== 32 || btoa(String.fromCharCode(...bytes)) !== encoded) {
    throw new Error('Invalid BACKUP_ENCRYPTION_KEY');
  }
  return crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

function authenticatedMetadata(manifest: Uint8Array): Uint8Array<ArrayBuffer> {
  const aad = new Uint8Array(AAD_PREFIX.length + manifest.length);
  aad.set(AAD_PREFIX); aad.set(manifest, AAD_PREFIX.length);
  return aad;
}

export async function encryptBackupDatabase(bytes: Uint8Array, manifest: Uint8Array, env: Pick<Env, 'BACKUP_ENCRYPTION_KEY'>): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: authenticatedMetadata(manifest) }, await backupKey(env), new Uint8Array(bytes)));
  const result = new Uint8Array(iv.length + encrypted.length);
  result.set(iv); result.set(encrypted, iv.length);
  return result;
}

export async function decryptBackupDatabase(bytes: Uint8Array, manifest: Uint8Array, env: Pick<Env, 'BACKUP_ENCRYPTION_KEY'>): Promise<Uint8Array> {
  if (bytes.length < 28) throw new Error('Invalid encrypted backup database');
  const key = await backupKey(env);
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(bytes.slice(0, 12)), additionalData: authenticatedMetadata(manifest) }, key, new Uint8Array(bytes.slice(12))));
  } catch {
    throw new Error('Backup authentication failed: wrong key or modified archive');
  }
}
