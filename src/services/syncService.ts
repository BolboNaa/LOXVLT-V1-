/**
 * Zero-knowledge cloud synchronization service for Supabase PostgreSQL.
 * Pushes and pulls ONLY encrypted records, IVs, key envelopes, and sync metadata.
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
    return { bundle: await getVaultBundleCache(userId), recoveryVerifiedAt: null };
  }
  const sb = getSupabase();
  const { data, error } = await sb
    .from('vaults')
    .select('*')
    .eq('user_id', userId)
    .maybeSingle();

  if (error) {
    const cached = await getVaultBundleCache(userId);
    if (cached) return { bundle: cached, recoveryVerifiedAt: null };
    throw new Error(`Failed to fetch vault metadata: ${error.message}`);
  }
  if (!data) return { bundle: null, recoveryVerifiedAt: null };
  const row = data as RemoteVaultRow;
  const bundle = toBundle(row);
  await saveVaultBundleCache(userId, bundle);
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
  const sb = getSupabase();
  const insertPromise = sb.from('vaults').insert({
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
    recovery_created_at: now,
    recovery_verified_at: recoveryVerified ? now : null,
  });

  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    window.setTimeout(
      () => reject(new Error('Cloud vault initialization timed out. Check your connection and retry.')),
      15000
    );
  });

  const { error } = await Promise.race([insertPromise, timeoutPromise]);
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
    const { data, error } = await sb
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
      .maybeSingle();

    if (error) throw new Error(`Failed to update master password envelope: ${error.message}`);
    if (!data) {
      throw new Error('Vault key version conflict detected. Sync and retry master password change.');
    }
  }
  await saveVaultBundleCache(params.userId, updated);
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
    const { error } = await sb
      .from('vaults')
      .update({
        wrapped_dek_by_recovery: params.newRecoveryEnvelope,
        recovery_created_at: now,
        recovery_verified_at: params.verified ? now : null,
      })
      .eq('id', params.bundle.vaultId)
      .eq('user_id', params.userId);
    if (error) throw new Error(`Failed to update recovery envelope: ${error.message}`);
  }
  await saveVaultBundleCache(params.userId, updated);
  return updated;
}

export async function updateRemoteVaultMeta(
  userId: string,
  bundle: VaultKeyBundle,
  metaEnvelope: CipherEnvelope
): Promise<VaultKeyBundle> {
  const updated: VaultKeyBundle = { ...bundle, encryptedVaultMeta: metaEnvelope };
  await saveVaultBundleCache(userId, updated);
  if (isSupabaseConfigured) {
    const sb = getSupabase();
    const { error } = await sb
      .from('vaults')
      .update({ encrypted_vault_meta: metaEnvelope })
      .eq('id', bundle.vaultId)
      .eq('user_id', userId);
    if (error) throw new Error(`Failed to sync encrypted vault preferences: ${error.message}`);
  }
  return updated;
}

/**
 * Persist an encrypted record locally immediately, queue for cloud sync, and push if online.
 */
export async function saveAndQueueRecord(
  userId: string,
  table: 'encrypted_credentials' | 'encrypted_categories',
  record: EncryptedDbRecord
): Promise<{ synced: boolean }> {
  if (table === 'encrypted_credentials') {
    await putEncryptedCredential(record);
  } else {
    await putEncryptedCategory(record);
  }

  const queueId = `${table}:${record.id}:${record.revision}`;
  await enqueueSyncMutation({
    queueId,
    table,
    record,
    queuedAt: new Date().toISOString(),
  });

  if (!isSupabaseConfigured || !navigator.onLine) {
    return { synced: false };
  }

  try {
    const sb = getSupabase();
    const { error } = await sb.from(table).upsert(
      {
        id: record.id,
        vault_id: record.vaultId,
        user_id: userId,
        ciphertext: record.ciphertext,
        iv: record.iv,
        encryption_version: record.encryptionVersion,
        revision: record.revision,
        is_deleted: record.isDeleted,
        client_updated_at: record.clientUpdatedAt,
      },
      { onConflict: 'id' }
    );
    if (error) return { synced: false };
    await removePendingSyncMutation(queueId);
    return { synced: true };
  } catch {
    return { synced: false };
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
    const queue = await getPendingSyncMutations();

    for (const item of queue) {
      if (item.record.vaultId !== vaultId) continue;
      const { error } = await sb.from(item.table).upsert(
        {
          id: item.record.id,
          vault_id: item.record.vaultId,
          user_id: userId,
          ciphertext: item.record.ciphertext,
          iv: item.record.iv,
          encryption_version: item.record.encryptionVersion,
          revision: item.record.revision,
          is_deleted: item.record.isDeleted,
          client_updated_at: item.record.clientUpdatedAt,
        },
        { onConflict: 'id' }
      );
      if (!error) {
        await removePendingSyncMutation(item.queueId);
        pushed++;
      }
    }

    const [remoteCredsRes, remoteCatsRes] = await Promise.all([
      sb.from('encrypted_credentials').select('*').eq('vault_id', vaultId),
      sb.from('encrypted_categories').select('*').eq('vault_id', vaultId),
    ]);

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

    const localCreds = await getAllEncryptedCredentials(vaultId);
    const localCats = await getAllEncryptedCategories(vaultId);

    const credMerge = merge(localCreds, (remoteCredsRes.data ?? []) as RemoteEncryptedRow[]);
    const catMerge = merge(localCats, (remoteCatsRes.data ?? []) as RemoteEncryptedRow[]);

    await Promise.all([
      putEncryptedCredentialsBulk(credMerge.toWrite),
      putEncryptedCategoriesBulk(catMerge.toWrite),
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
    getAllEncryptedCredentials(vaultId),
    getAllEncryptedCategories(vaultId),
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
