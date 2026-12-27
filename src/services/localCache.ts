/**
 * Ciphertext-only local persistence layer using IndexedDB.
 *
 * SECURITY INVARIANT:
 *   - NEVER stores plaintext credentials, categories, master passwords, recovery phrases, or raw DEKs.
 *   - Persists ONLY AES-256-GCM encrypted records, wrapped key envelopes, and non-sensitive UI preferences.
 */
import type { EncryptedDbRecord, VaultKeyBundle } from '../security/securityTypes';

const DB_NAME = 'loxvlt_encrypted_cache_v1';
const DB_VERSION = 1;

const STORE_VAULT = 'vault_bundle';
const STORE_CREDENTIALS = 'encrypted_credentials';
const STORE_CATEGORIES = 'encrypted_categories';
const STORE_QUEUE = 'sync_queue';
const STORE_LOCAL_META = 'local_meta';

export interface PendingSyncItem {
  queueId: string;
  table: 'encrypted_credentials' | 'encrypted_categories';
  record: EncryptedDbRecord;
  queuedAt: string;
}

export interface LocalDeviceWrap {
  alias: string;
  ciphertext: string;
  iv: string;
  aadBase64: string;
  vaultId: string;
  createdAt: string;
}

export interface LocalPreferences {
  theme: 'dark' | 'light';
  autoLockMinutes: number;        // 0 = immediate
  lockOnBackground: boolean;
  clipboardClearSeconds: number;  // 0 = off
  revealSeconds: number;
  requireReauthToReveal: boolean;
  biometricEnabled: boolean;
  lastUnlockAt?: string;
  lastSyncAt?: string;
  deviceId?: string;
}

export const DEFAULT_LOCAL_PREFERENCES: LocalPreferences = {
  theme: 'dark',
  autoLockMinutes: 2,
  lockOnBackground: true,
  clipboardClearSeconds: 30,
  revealSeconds: 15,
  requireReauthToReveal: false,
  biometricEnabled: false,
};

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB is unavailable in this browser mode.'));
      return;
    }
    let settled = false;
    const timer = globalThis.setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new Error('Local encrypted cache timed out (IndexedDB blocked).'));
    }, 3000);

    let req: IDBOpenDBRequest;
    try {
      req = indexedDB.open(DB_NAME, DB_VERSION);
    } catch (err) {
      globalThis.clearTimeout(timer);
      reject(err instanceof Error ? err : new Error('Failed to open IndexedDB.'));
      return;
    }

    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_VAULT)) db.createObjectStore(STORE_VAULT);
      if (!db.objectStoreNames.contains(STORE_CREDENTIALS)) {
        db.createObjectStore(STORE_CREDENTIALS, { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains(STORE_CATEGORIES)) {
        db.createObjectStore(STORE_CATEGORIES, { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains(STORE_QUEUE)) {
        db.createObjectStore(STORE_QUEUE, { keyPath: 'queueId' });
      }
      if (!db.objectStoreNames.contains(STORE_LOCAL_META)) db.createObjectStore(STORE_LOCAL_META);
    };
    req.onblocked = () => {
      if (settled) return;
      settled = true;
      globalThis.clearTimeout(timer);
      reject(new Error('Local encrypted cache is blocked by another open tab.'));
    };
    req.onsuccess = () => {
      if (settled) {
        req.result.close();
        return;
      }
      settled = true;
      globalThis.clearTimeout(timer);
      resolve(req.result);
    };
    req.onerror = () => {
      if (settled) return;
      settled = true;
      globalThis.clearTimeout(timer);
      reject(req.error ?? new Error('Failed to open local encrypted cache.'));
    };
  });
}

function idbReq<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB operation failed.'));
  });
}

export async function saveVaultBundleCache(userId: string, bundle: VaultKeyBundle): Promise<void> {
  const db = await openDb();
  const tx = db.transaction(STORE_VAULT, 'readwrite');
  await idbReq(tx.objectStore(STORE_VAULT).put(bundle, userId));
  db.close();
}

export async function getVaultBundleCache(userId: string): Promise<VaultKeyBundle | null> {
  const db = await openDb();
  const tx = db.transaction(STORE_VAULT, 'readonly');
  const res = (await idbReq(tx.objectStore(STORE_VAULT).get(userId))) as VaultKeyBundle | undefined;
  db.close();
  return res ?? null;
}

export async function putEncryptedCredential(record: EncryptedDbRecord): Promise<void> {
  const db = await openDb();
  const tx = db.transaction(STORE_CREDENTIALS, 'readwrite');
  await idbReq(tx.objectStore(STORE_CREDENTIALS).put(record));
  db.close();
}

export async function putEncryptedCredentialsBulk(records: EncryptedDbRecord[]): Promise<void> {
  if (records.length === 0) return;
  const db = await openDb();
  const tx = db.transaction(STORE_CREDENTIALS, 'readwrite');
  const store = tx.objectStore(STORE_CREDENTIALS);
  for (const r of records) {
    store.put(r);
  }
  await new Promise<void>((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}

export async function getAllEncryptedCredentials(vaultId: string): Promise<EncryptedDbRecord[]> {
  const db = await openDb();
  const tx = db.transaction(STORE_CREDENTIALS, 'readonly');
  const all = (await idbReq(tx.objectStore(STORE_CREDENTIALS).getAll())) as EncryptedDbRecord[];
  db.close();
  return all.filter((r) => r.vaultId === vaultId);
}

export async function putEncryptedCategory(record: EncryptedDbRecord): Promise<void> {
  const db = await openDb();
  const tx = db.transaction(STORE_CATEGORIES, 'readwrite');
  await idbReq(tx.objectStore(STORE_CATEGORIES).put(record));
  db.close();
}

export async function putEncryptedCategoriesBulk(records: EncryptedDbRecord[]): Promise<void> {
  if (records.length === 0) return;
  const db = await openDb();
  const tx = db.transaction(STORE_CATEGORIES, 'readwrite');
  const store = tx.objectStore(STORE_CATEGORIES);
  for (const r of records) {
    store.put(r);
  }
  await new Promise<void>((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}

export async function getAllEncryptedCategories(vaultId: string): Promise<EncryptedDbRecord[]> {
  const db = await openDb();
  const tx = db.transaction(STORE_CATEGORIES, 'readonly');
  const all = (await idbReq(tx.objectStore(STORE_CATEGORIES).getAll())) as EncryptedDbRecord[];
  db.close();
  return all.filter((r) => r.vaultId === vaultId);
}

export async function enqueueSyncMutation(item: PendingSyncItem): Promise<void> {
  const db = await openDb();
  const tx = db.transaction(STORE_QUEUE, 'readwrite');
  await idbReq(tx.objectStore(STORE_QUEUE).put(item));
  db.close();
}

export async function getPendingSyncMutations(): Promise<PendingSyncItem[]> {
  const db = await openDb();
  const tx = db.transaction(STORE_QUEUE, 'readonly');
  const all = (await idbReq(tx.objectStore(STORE_QUEUE).getAll())) as PendingSyncItem[];
  db.close();
  return all.sort((a, b) => a.queuedAt.localeCompare(b.queuedAt));
}

export async function removePendingSyncMutation(queueId: string): Promise<void> {
  const db = await openDb();
  const tx = db.transaction(STORE_QUEUE, 'readwrite');
  await idbReq(tx.objectStore(STORE_QUEUE).delete(queueId));
  db.close();
}

export async function saveLocalDeviceWrap(userId: string, wrap: LocalDeviceWrap): Promise<void> {
  const db = await openDb();
  const tx = db.transaction(STORE_LOCAL_META, 'readwrite');
  await idbReq(tx.objectStore(STORE_LOCAL_META).put(wrap, `dev_wrap:${userId}`));
  db.close();
}

export async function getLocalDeviceWrap(userId: string): Promise<LocalDeviceWrap | null> {
  const db = await openDb();
  const tx = db.transaction(STORE_LOCAL_META, 'readonly');
  const res = (await idbReq(tx.objectStore(STORE_LOCAL_META).get(`dev_wrap:${userId}`))) as
    | LocalDeviceWrap
    | undefined;
  db.close();
  return res ?? null;
}

export async function deleteLocalDeviceWrap(userId: string): Promise<void> {
  const db = await openDb();
  const tx = db.transaction(STORE_LOCAL_META, 'readwrite');
  await idbReq(tx.objectStore(STORE_LOCAL_META).delete(`dev_wrap:${userId}`));
  db.close();
}

export function loadLocalPreferences(): LocalPreferences {
  try {
    const raw = localStorage.getItem('loxvlt_prefs_v1');
    if (!raw) return { ...DEFAULT_LOCAL_PREFERENCES };
    return { ...DEFAULT_LOCAL_PREFERENCES, ...(JSON.parse(raw) as Partial<LocalPreferences>) };
  } catch {
    return { ...DEFAULT_LOCAL_PREFERENCES };
  }
}

export function saveLocalPreferences(prefs: LocalPreferences): void {
  try {
    localStorage.setItem('loxvlt_prefs_v1', JSON.stringify(prefs));
  } catch {
    // ignore storage quota errors
  }
}

/**
 * Wipe all local encrypted cache data (used during account deletion or explicit local wipe).
 */
export async function wipeAllLocalEncryptedCache(): Promise<void> {
  const db = await openDb();
  const stores = [
    STORE_VAULT,
    STORE_CREDENTIALS,
    STORE_CATEGORIES,
    STORE_QUEUE,
    STORE_LOCAL_META,
  ];
  const tx = db.transaction(stores, 'readwrite');
  for (const s of stores) {
    tx.objectStore(s).clear();
  }
  await new Promise<void>((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}
