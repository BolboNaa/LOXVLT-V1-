/**
 * Zero-knowledge cloud synchronization service for Supabase PostgreSQL.
 * Pushes and pulls ONLY encrypted records, IVs, key envelopes, and sync metadata.
 *
 * Every IndexedDB operation is fail-soft so blocked browser storage (common in
 * mobile Custom Tabs / private mode) never freezes vault setup, unlock, or saves.
 * Every remote write/read is bounded by a network timeout so spinners never hang.
 */
import type {
  Argon2Params,
  CipherEnvelope,
  EncryptedDbRecord,
  MasterKeyEnvelope,
  RecoveryKeyEnvelope,
  VaultKeyBundle,
} from '../security/securityTypes';
import { getSupabase, isSupabaseConfigured } from './supabase';
import {
  enqueueSyncMutation,
  getAllEncryptedCategories,
  getAllEncryptedCredentials,
  getPendingSyncMutations,
  getVaultBundleCache,
  putEncryptedCategoriesBulk,
  putEncryptedCategory,
  putEncryptedCredential,
  putEncryptedCredentialsBulk,
  removePendingSyncMutation,
  saveVaultBundleCache,
} from './localCache';

const NET_TIMEOUT_MS = 15000;

function withNetTimeout<T>(promise: PromiseLike<T>, ms: number, message: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = globalThis.setTimeout(() => reject(new Error(message)), ms);
    Promise.resolve(promise).then(
      (value) => {
        globalThis.clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        globalThis.clearTimeout(timer);
        reject(err);
      }
    );
  });
}

interface RemoteVaultRow {
  id: string;
  user_id: string;
  encryption_version: number;
  key_version: number;
  kdf_algorithm: 'argon2id';
  kdf_salt: string;
  kdf_parameters: Argon2Params;
  wrapped_dek_by_master: MasterKeyEnvelope;
  wrapped_dek_by_recovery: RecoveryKeyEnvelope;
  encrypted_vault_meta: CipherEnvelope | null;
  recovery_created_at: string | null;
  recovery_verified_at: string | null;
}

interface RemoteEncryptedRow {
  id: string;
  vault_id: string;
  user_id: string;
  ciphertext: string;
  iv: string;
  encryption_version: number;
  revision: number;
  is_deleted: boolean;
  client_updated_at: string;
  updated_at: string;
}

function toBundle(row: RemoteVaultRow): VaultKeyBundle {
  return {
    vaultId: row.id,
    encryptionVersion: row.encryption_version,
    keyVersion: row.key_version,
    kdfSalt: row.kdf_salt,
    kdfParameters: row.kdf_parameters,
    wrappedDekByMaster: row.wrapped_dek_by_master,
    wrappedDekByRecovery: row.wrapped_dek_by_recovery,
    encryptedVaultMeta: row.encrypted_vault_meta,
  };
}

function fromRemoteEncrypted(row: RemoteEncryptedRow): EncryptedDbRecord {
  return {
    id: row.id,
    vaultId: row.vault_id,
    ciphertext: row.ciphertext,
    iv: row.iv,
    encryptionVersion: row.encryption_version,
    revision: row.revision,
    isDeleted: row.is_deleted,
    clientUpdatedAt: row.client_updated_at,
    serverUpdatedAt: row.updated_at,
  };
}

export async function fetchRemoteVaultBundle(userId: string): Promise<{
  bundle: VaultKeyBundle | null;
  recoveryVerifiedAt: string | null;
}> {
  if (!isSupabaseConfigured) {
    return {
      bundle: await getVaultBundleCache(userId).catch(() => null),
      recoveryVerifiedAt: null,
    };
  }
  const sb = getSupabase();
  let result: { data: unknown; error: { message: string } | null };
  try {
    result = await withNetTimeout(
      sb.from('vaults').select('*').eq('user_id', userId).maybeSingle(),
      NET_TIMEOUT_MS,
      'Loading vault metadata timed out. Check your connection and retry.'
    );
  } catch (err) {
    const cached = await getVaultBundleCache(userId).catch(() => null);
    if (cached) return { bundle: cached, recoveryVerifiedAt: null };
    throw err;
  }

  if (result.error) {
    const cached = await getVaultBundleCache(userId).catch(() => null);
    if (cached) return { bundle: cached, recoveryVerifiedAt: null };
    throw new Error(`Failed to fetch vault metadata: ${result.error.message}`);
  }
  if (!result.data) return { bundle: null, recoveryVerifiedAt: null };
  const row = result.data as RemoteVaultRow;
  const bundle = toBundle(row);
  await saveVaultBundleCache(userId, bundle).catch(() => undefined);
  return { bundle, recoveryVerifiedAt: row.recovery_verified_at };
}

export async function createRemoteVaultBundle(
  userId: string,
  bundle: VaultKeyBundle,
  recoveryVerified: boolean
): Promise<void> {
  // Fail-soft local cache write so blocked IndexedDB on mobile never stalls vault creation
  await saveVaultBundleCache(userId, bundle).catch(() => undefined);
  if (!isSupabaseConfigured) return;

  const now = new Date().toISOString();
  const hasRecovery =
    bundle.wrappedDekByRecovery?.status !== 'unconfigured' &&
    Boolean(bundle.wrappedDekByRecovery?.ct);
  const sb = getSupabase();
  const { error } = await withNetTimeout(
    sb.from('vaults').insert({
      id: bundle.vaultId,
      user_id: userId,
      encryption_version: bundle.encryptionVersion,
      key_version: bundle.keyVersion,
      kdf_algorithm: 'argon2id',
      kdf_salt: bundle.kdfSalt,
      kdf_parameters: bundle.kdfParameters,
      wrapped_dek_by_master: bundle.wrappedDekByMaster,
      wrapped_dek_by_recovery: bundle.wrappedDekByRecovery,
      encrypted_vault_meta: bundle.encryptedVaultMeta ?? null,
      recovery_created_at: hasRecovery ? now : null,
      recovery_verified_at: hasRecovery && recoveryVerified ? now : null,
    }),
    NET_TIMEOUT_MS,
    'Cloud vault initialization timed out. Check your connection and retry.'
  );

  if (error) throw new Error(`Failed to initialize cloud vault: ${error.message}`);
}

export async function updateRemoteMasterWrap(params: {
  userId: string;
  bundle: VaultKeyBundle;
  expectedKeyVersion: number;
  newKeyVersion: number;
  newSalt: string;
  newParams: Argon2Params;
  newEnvelope: MasterKeyEnvelope;
}): Promise<VaultKeyBundle> {
  const updated: VaultKeyBundle = {
    ...params.bundle,
    keyVersion: params.newKeyVersion,
    kdfSalt: params.newSalt,
    kdfParameters: params.newParams,
    wrappedDekByMaster: params.newEnvelope,
  };
  if (isSupabaseConfigured) {
    const sb = getSupabase();
    const { data, error } = await withNetTimeout(
      sb
        .from('vaults')
        .update({
          key_version: params.newKeyVersion,
          kdf_salt: params.newSalt,
          kdf_parameters: params.newParams,
          wrapped_dek_by_master: params.newEnvelope,
        })
        .eq('id', params.bundle.vaultId)
        .eq('user_id', params.userId)
        .eq('key_version', params.expectedKeyVersion)
        .select('id')
        .maybeSingle(),
      NET_TIMEOUT_MS,
      'Updating master password timed out. Check your connection and retry.'
    );

    if (error) throw new Error(`Failed to update master password envelope: ${error.message}`);
    if (!data) {
      throw new Error('Vault key version conflict detected. Sync and retry master password change.');
    }
  }
  await saveVaultBundleCache(params.userId, updated).catch(() => undefined);
  return updated;
}

export async function updateRemoteRecoveryWrap(params: {
  userId: string;
  bundle: VaultKeyBundle;
  newRecoveryEnvelope: RecoveryKeyEnvelope;
  verified: boolean;
}): Promise<VaultKeyBundle> {
  const now = new Date().toISOString();
  const updated: VaultKeyBundle = {
    ...params.bundle,
    wrappedDekByRecovery: params.newRecoveryEnvelope,
  };
  if (isSupabaseConfigured) {
    const sb = getSupabase();
    const { error } = await withNetTimeout(
      sb
        .from('vaults')
        .update({
          wrapped_dek_by_recovery: params.newRecoveryEnvelope,
          recovery_created_at: now,
          recovery_verified_at: params.verified ? now : null,
        })
        .eq('id', params.bundle.vaultId)
        .eq('user_id', params.userId),
      NET_TIMEOUT_MS,
      'Saving recovery key to cloud timed out. Check your connection and retry.'
    );
    if (error) throw new Error(`Failed to update recovery envelope: ${error.message}`);
  }
  await saveVaultBundleCache(params.userId, updated).catch(() => undefined);
  return updated;
}

export async function updateRemoteVaultMeta(
  userId: string,
  bundle: VaultKeyBundle,
  metaEnvelope: CipherEnvelope
): Promise<VaultKeyBundle> {
  const updated: VaultKeyBundle = { ...bundle, encryptedVaultMeta: metaEnvelope };
  await saveVaultBundleCache(userId, updated).catch(() => undefined);
  if (isSupabaseConfigured) {
    const sb = getSupabase();
    const { error } = await withNetTimeout(
      sb
        .from('vaults')
        .update({ encrypted_vault_meta: metaEnvelope })
        .eq('id', bundle.vaultId)
        .eq('user_id', userId),
      NET_TIMEOUT_MS,
      'Syncing encrypted preferences timed out. Check your connection and retry.'
    );
    if (error) throw new Error(`Failed to sync encrypted vault preferences: ${error.message}`);
  }
  return updated;
}

/**
 * Persist an encrypted record strictly in the local cache (no revision bump, no cloud upload).
 * Used for metadata like lastAccessedAt so simply viewing/copying a credential never overwrites cloud edits.
 */
export async function saveLocalOnlyRecord(
  table: 'encrypted_credentials' | 'encrypted_categories',
  record: EncryptedDbRecord
): Promise<void> {
  if (table === 'encrypted_credentials') {
    await putEncryptedCredential(record).catch(() => undefined);
  } else {
    await putEncryptedCategory(record).catch(() => undefined);
  }
}

type RevisionPushResult =
  | { status: 'ok' }
  | { status: 'conflict'; remote?: EncryptedDbRecord }
  | { status: 'error'; message: string };

/**
 * Optimistic compare-and-swap write so a stale offline device cannot silently
 * overwrite a newer password saved from another device.
 */
async function pushRecordWithRevisionCheck(
  userId: string,
  table: 'encrypted_credentials' | 'encrypted_categories',
  record: EncryptedDbRecord
): Promise<RevisionPushResult> {
  const sb = getSupabase();
  const payload = {
    id: record.id,
    vault_id: record.vaultId,
    user_id: userId,
    ciphertext: record.ciphertext,
    iv: record.iv,
    encryption_version: record.encryptionVersion,
    revision: record.revision,
    is_deleted: record.isDeleted,
    client_updated_at: record.clientUpdatedAt,
  };

  if (record.revision <= 1) {
    const { error } = await withNetTimeout(
      sb.from(table).insert(payload),
      NET_TIMEOUT_MS,
      'Cloud sync timed out.'
    );
    if (!error) return { status: 'ok' };
    // Duplicate key (23505): another device already created this record
    if ((error as { code?: string }).code === '23505') {
      const existingRes = await withNetTimeout(
        sb.from(table).select('*').eq('id', record.id).eq('user_id', userId).maybeSingle(),
        NET_TIMEOUT_MS,
        'Cloud conflict check timed out.'
      );
      if (existingRes.data) {
        return { status: 'conflict', remote: fromRemoteEncrypted(existingRes.data as RemoteEncryptedRow) };
      }
      return { status: 'conflict' };
    }
    return { status: 'error', message: error.message };
  }

  // Only update if the cloud revision is strictly older than our local revision
  const { data, error } = await withNetTimeout(
    sb
      .from(table)
      .update({
        ciphertext: payload.ciphertext,
        iv: payload.iv,
        encryption_version: payload.encryption_version,
        revision: payload.revision,
        is_deleted: payload.is_deleted,
        client_updated_at: payload.client_updated_at,
      })
      .eq('id', record.id)
      .eq('user_id', userId)
      .lt('revision', record.revision)
      .select('id')
      .maybeSingle(),
    NET_TIMEOUT_MS,
    'Cloud sync timed out.'
  );
  if (error) return { status: 'error', message: error.message };
  if (data) return { status: 'ok' };

  // Either row doesn't exist remotely yet (e.g. offline creation edited before first sync)
  // OR remote revision is >= local revision (true conflict — never overwrite!).
  const existingRes = await withNetTimeout(
    sb.from(table).select('*').eq('id', record.id).eq('user_id', userId).maybeSingle(),
    NET_TIMEOUT_MS,
    'Cloud conflict check timed out.'
  );
  if (existingRes.error) {
    return { status: 'error', message: existingRes.error.message };
  }
  if (!existingRes.data) {
    const insertRes = await withNetTimeout(
      sb.from(table).insert(payload),
      NET_TIMEOUT_MS,
      'Cloud sync timed out.'
    );
    if (!insertRes.error) return { status: 'ok' };
    return { status: 'error', message: insertRes.error.message };
  }
  return {
    status: 'conflict',
    remote: fromRemoteEncrypted(existingRes.data as RemoteEncryptedRow),
  };
}

/**
 * Persist an encrypted record locally (fail-soft if IndexedDB is blocked),
 * queue for cloud sync, and push immediately if online with revision checking.
 */
export async function saveAndQueueRecord(
  userId: string,
  table: 'encrypted_credentials' | 'encrypted_categories',
  record: EncryptedDbRecord
): Promise<{
  synced: boolean;
  cachedLocally: boolean;
  conflict?: boolean;
  remoteConflictRecord?: EncryptedDbRecord;
  syncError?: string;
}> {
  let cachedLocally = true;
  if (table === 'encrypted_credentials') {
    await putEncryptedCredential(record).catch(() => {
      cachedLocally = false;
    });
  } else {
    await putEncryptedCategory(record).catch(() => {
      cachedLocally = false;
    });
  }

  const queueId = `${table}:${record.id}:${record.revision}`;
  await enqueueSyncMutation({
    queueId,
    table,
    record,
    queuedAt: new Date().toISOString(),
  }).catch(() => undefined);

  if (!isSupabaseConfigured || !navigator.onLine) {
    return { synced: false, cachedLocally };
  }

  try {
    const res = await pushRecordWithRevisionCheck(userId, table, record);
    if (res.status === 'ok') {
      await removePendingSyncMutation(queueId).catch(() => undefined);
      return { synced: true, cachedLocally };
    }
    if (res.status === 'conflict') {
      await removePendingSyncMutation(queueId).catch(() => undefined);
      if (res.remote) {
        await saveLocalOnlyRecord(table, res.remote);
      }
      return {
        synced: false,
        cachedLocally,
        conflict: true,
        remoteConflictRecord: res.remote,
        syncError: 'A newer version exists in the cloud. Synced the latest version instead of overwriting it.',
      };
    }
    return { synced: false, cachedLocally, syncError: res.message };
  } catch {
    return { synced: false, cachedLocally };
  }
}

/**
 * Flush offline queue and pull latest remote records with conflict-safe revision comparison.
 */
export async function synchronizeVault(
  userId: string,
  vaultId: string
): Promise<{
  pushed: number;
  pulled: number;
  conflictsResolved: number;
  credentials: EncryptedDbRecord[];
  categories: EncryptedDbRecord[];
  syncedAt: string;
}> {
  let pushed = 0;
  let pulled = 0;
  let conflictsResolved = 0;

  if (isSupabaseConfigured && navigator.onLine) {
    const sb = getSupabase();
    const queue = await getPendingSyncMutations().catch(() => []);

    for (const item of queue) {
      if (item.record.vaultId !== vaultId) continue;
      const res = await pushRecordWithRevisionCheck(userId, item.table, item.record);
      if (res.status === 'ok') {
        await removePendingSyncMutation(item.queueId).catch(() => undefined);
        pushed++;
      } else if (res.status === 'conflict') {
        await removePendingSyncMutation(item.queueId).catch(() => undefined);
        if (res.remote) {
          await saveLocalOnlyRecord(item.table, res.remote);
        }
        conflictsResolved++;
      }
    }

    const [remoteCredsRes, remoteCatsRes] = await withNetTimeout(
      Promise.all([
        sb.from('encrypted_credentials').select('*').eq('vault_id', vaultId),
        sb.from('encrypted_categories').select('*').eq('vault_id', vaultId),
      ]),
      NET_TIMEOUT_MS,
      'Cloud sync timed out while fetching encrypted records.'
    );

    if (remoteCredsRes.error) {
      throw new Error(`Sync failed (credentials): ${remoteCredsRes.error.message}`);
    }
    if (remoteCatsRes.error) {
      throw new Error(`Sync failed (categories): ${remoteCatsRes.error.message}`);
    }

    const merge = (local: EncryptedDbRecord[], remoteRows: RemoteEncryptedRow[]) => {
      const byId = new Map<string, EncryptedDbRecord>();
      for (const r of local) byId.set(r.id, r);
      const toWrite: EncryptedDbRecord[] = [];
      for (const row of remoteRows) {
        const rem = fromRemoteEncrypted(row);
        const loc = byId.get(rem.id);
        if (!loc) {
          byId.set(rem.id, rem);
          toWrite.push(rem);
          pulled++;
        } else if (rem.revision > loc.revision) {
          byId.set(rem.id, rem);
          toWrite.push(rem);
          pulled++;
        } else if (
          rem.revision === loc.revision &&
          Date.parse(rem.clientUpdatedAt) > Date.parse(loc.clientUpdatedAt)
        ) {
          byId.set(rem.id, rem);
          toWrite.push(rem);
          conflictsResolved++;
        }
      }
      return { merged: Array.from(byId.values()), toWrite };
    };

    const [localCreds, localCats] = await Promise.all([
      getAllEncryptedCredentials(vaultId).catch(() => []),
      getAllEncryptedCategories(vaultId).catch(() => []),
    ]);

    const credMerge = merge(localCreds, (remoteCredsRes.data ?? []) as RemoteEncryptedRow[]);
    const catMerge = merge(localCats, (remoteCatsRes.data ?? []) as RemoteEncryptedRow[]);

    await Promise.all([
      putEncryptedCredentialsBulk(credMerge.toWrite).catch(() => undefined),
      putEncryptedCategoriesBulk(catMerge.toWrite).catch(() => undefined),
    ]);

    return {
      pushed,
      pulled,
      conflictsResolved,
      credentials: credMerge.merged,
      categories: catMerge.merged,
      syncedAt: new Date().toISOString(),
    };
  }

  // Offline fallback: return local encrypted cache
  const [credentials, categories] = await Promise.all([
    getAllEncryptedCredentials(vaultId).catch(() => []),
    getAllEncryptedCategories(vaultId).catch(() => []),
  ]);
  return {
    pushed: 0,
    pulled: 0,
    conflictsResolved: 0,
    credentials,
    categories,
    syncedAt: new Date().toISOString(),
  };
}
