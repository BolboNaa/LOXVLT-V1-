/**
 * Vault record encryption/decryption for credentials, categories, and metadata.
 * All sensitive fields (including service names, usernames, URLs, notes, and category names)
 * are encrypted inside AES-256-GCM envelopes before storage or cloud sync.
 */
import {
  ENCRYPTION_VERSION,
  SecurityError,
  type CategoryPayload,
  type CategoryRecord,
  type CipherEnvelope,
  type CredentialPayload,
  type CredentialRecord,
  type DerivedSubKeys,
  type EncryptedBackupArchive,
  type EncryptedDbRecord,
  type VaultKeyBundle,
  type VaultMetaPayload,
} from './securityTypes';
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  buildRecordAad,
  bytesToUtf8,
  generateUuid,
  utf8ToBytes,
} from './cryptoEngine';
import { zeroBytes } from './secureMemory';

export interface DefaultCategoryDef {
  name: string;
  icon: string;
}

export const DEFAULT_CATEGORIES: readonly DefaultCategoryDef[] = [
  { name: 'Social Media', icon: 'users' },
  { name: 'Banking & Finance', icon: 'landmark' },
  { name: 'Work & Business', icon: 'briefcase' },
  { name: 'Shopping', icon: 'shopping-bag' },
  { name: 'Email', icon: 'mail' },
  { name: 'Entertainment', icon: 'tv' },
  { name: 'Government & Identity', icon: 'shield' },
  { name: 'Other', icon: 'folder' },
];

export function createDefaultCategories(vaultId: string): CategoryRecord[] {
  const now = new Date().toISOString();
  return DEFAULT_CATEGORIES.map((def) => ({
    id: generateUuid(),
    vaultId,
    revision: 1,
    isDeleted: false,
    clientUpdatedAt: now,
    data: {
      schemaVersion: 1,
      name: def.name,
      icon: def.icon,
      isDefault: true,
      createdAt: now,
      updatedAt: now,
    },
  }));
}

export async function encryptCredentialRecord(
  record: CredentialRecord,
  subKeys: DerivedSubKeys
): Promise<EncryptedDbRecord> {
  if (!record.data.serviceName.trim()) {
    throw new SecurityError('VALIDATION_ERROR', 'App / Website / Service name is required.');
  }
  if (!record.data.password) {
    throw new SecurityError('VALIDATION_ERROR', 'Password is required.');
  }
  if (!record.data.categoryId) {
    throw new SecurityError('VALIDATION_ERROR', 'Category is required.');
  }

  const plainBytes = utf8ToBytes(JSON.stringify(record.data));
  try {
    const aad = buildRecordAad(record.vaultId, 'cred', record.id);
    const env = await aesGcmEncrypt(subKeys.credKey, plainBytes, aad);
    return {
      id: record.id,
      vaultId: record.vaultId,
      ciphertext: env.ct,
      iv: env.iv,
      encryptionVersion: env.v,
      revision: record.revision,
      isDeleted: record.isDeleted,
      clientUpdatedAt: record.clientUpdatedAt,
      serverUpdatedAt: record.serverUpdatedAt,
    };
  } finally {
    zeroBytes(plainBytes);
  }
}

export async function decryptCredentialRecord(
  encrypted: EncryptedDbRecord,
  subKeys: DerivedSubKeys
): Promise<CredentialRecord> {
  const aad = buildRecordAad(encrypted.vaultId, 'cred', encrypted.id);
  const plainBytes = await aesGcmDecrypt(
    subKeys.credKey,
    {
      v: encrypted.encryptionVersion,
      ct: encrypted.ciphertext,
      iv: encrypted.iv,
    },
    aad
  );
  try {
    const parsed = JSON.parse(bytesToUtf8(plainBytes)) as CredentialPayload;
    return {
      id: encrypted.id,
      vaultId: encrypted.vaultId,
      revision: encrypted.revision,
      isDeleted: encrypted.isDeleted,
      clientUpdatedAt: encrypted.clientUpdatedAt,
      serverUpdatedAt: encrypted.serverUpdatedAt,
      data: parsed,
    };
  } finally {
    zeroBytes(plainBytes);
  }
}

export async function encryptCategoryRecord(
  record: CategoryRecord,
  subKeys: DerivedSubKeys
): Promise<EncryptedDbRecord> {
  if (!record.data.name.trim()) {
    throw new SecurityError('VALIDATION_ERROR', 'Category name is required.');
  }
  const plainBytes = utf8ToBytes(JSON.stringify(record.data));
  try {
    const aad = buildRecordAad(record.vaultId, 'cat', record.id);
    const env = await aesGcmEncrypt(subKeys.catKey, plainBytes, aad);
    return {
      id: record.id,
      vaultId: record.vaultId,
      ciphertext: env.ct,
      iv: env.iv,
      encryptionVersion: env.v,
      revision: record.revision,
      isDeleted: record.isDeleted,
      clientUpdatedAt: record.clientUpdatedAt,
      serverUpdatedAt: record.serverUpdatedAt,
    };
  } finally {
    zeroBytes(plainBytes);
  }
}

export async function decryptCategoryRecord(
  encrypted: EncryptedDbRecord,
  subKeys: DerivedSubKeys
): Promise<CategoryRecord> {
  const aad = buildRecordAad(encrypted.vaultId, 'cat', encrypted.id);
  const plainBytes = await aesGcmDecrypt(
    subKeys.catKey,
    {
      v: encrypted.encryptionVersion,
      ct: encrypted.ciphertext,
      iv: encrypted.iv,
    },
    aad
  );
  try {
    const parsed = JSON.parse(bytesToUtf8(plainBytes)) as CategoryPayload;
    return {
      id: encrypted.id,
      vaultId: encrypted.vaultId,
      revision: encrypted.revision,
      isDeleted: encrypted.isDeleted,
      clientUpdatedAt: encrypted.clientUpdatedAt,
      serverUpdatedAt: encrypted.serverUpdatedAt,
      data: parsed,
    };
  } finally {
    zeroBytes(plainBytes);
  }
}

export async function encryptVaultMeta(
  vaultId: string,
  meta: VaultMetaPayload,
  subKeys: DerivedSubKeys
): Promise<CipherEnvelope> {
  const plainBytes = utf8ToBytes(JSON.stringify(meta));
  try {
    const aad = buildRecordAad(vaultId, 'meta', 'vault-meta');
    return await aesGcmEncrypt(subKeys.metaKey, plainBytes, aad);
  } finally {
    zeroBytes(plainBytes);
  }
}

export async function decryptVaultMeta(
  vaultId: string,
  envelope: CipherEnvelope,
  subKeys: DerivedSubKeys
): Promise<VaultMetaPayload> {
  const aad = buildRecordAad(vaultId, 'meta', 'vault-meta');
  const plainBytes = await aesGcmDecrypt(subKeys.metaKey, envelope, aad);
  try {
    return JSON.parse(bytesToUtf8(plainBytes)) as VaultMetaPayload;
  } finally {
    zeroBytes(plainBytes);
  }
}

/**
 * Create a portable zero-knowledge backup containing ONLY ciphertext and key envelopes.
 */
export function buildEncryptedBackupArchive(
  bundle: VaultKeyBundle,
  categories: EncryptedDbRecord[],
  credentials: EncryptedDbRecord[]
): EncryptedBackupArchive {
  return {
    format: 'loxvlt-encrypted-backup',
    version: ENCRYPTION_VERSION,
    exportedAt: new Date().toISOString(),
    vault: {
      vaultId: bundle.vaultId,
      encryptionVersion: bundle.encryptionVersion,
      keyVersion: bundle.keyVersion,
      kdfAlgorithm: 'argon2id',
      kdfSalt: bundle.kdfSalt,
      kdfParameters: bundle.kdfParameters,
      wrappedDekByMaster: bundle.wrappedDekByMaster,
      wrappedDekByRecovery: bundle.wrappedDekByRecovery,
      encryptedVaultMeta: bundle.encryptedVaultMeta ?? null,
    },
    categories,
    credentials,
  };
}

const MAX_BACKUP_BYTES = 20 * 1024 * 1024; // 20 MB sanity limit
const MAX_BACKUP_RECORDS = 25_000;

export function validateEncryptedBackupArchive(raw: string): EncryptedBackupArchive {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > MAX_BACKUP_BYTES) {
    throw new SecurityError('INVALID_BACKUP', 'Backup file is empty or exceeds safe size limits.');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new SecurityError('INVALID_BACKUP', 'Backup file is not valid JSON.');
  }
  const obj = parsed as Partial<EncryptedBackupArchive>;
  const kdf = obj.vault?.kdfParameters;
  if (
    obj.format !== 'loxvlt-encrypted-backup' ||
    obj.version !== 1 ||
    typeof obj.vault?.vaultId !== 'string' ||
    typeof obj.vault?.kdfSalt !== 'string' ||
    !obj.vault?.kdfSalt ||
    !kdf ||
    kdf.algorithm !== 'argon2id' ||
    kdf.version !== 19 ||
    !Number.isInteger(kdf.memoryKiB) ||
    kdf.memoryKiB < 19456 ||
    kdf.memoryKiB > 262144 ||
    !Number.isInteger(kdf.iterations) ||
    kdf.iterations < 2 ||
    kdf.iterations > 16 ||
    !Number.isInteger(kdf.parallelism) ||
    kdf.parallelism < 1 ||
    kdf.parallelism > 4 ||
    !Number.isInteger(kdf.hashBytes) ||
    kdf.hashBytes !== 32 ||
    !Number.isInteger(kdf.saltBytes) ||
    kdf.saltBytes !== 32 ||
    !obj.vault?.wrappedDekByMaster?.ct ||
    !obj.vault?.wrappedDekByMaster?.iv ||
    !obj.vault?.wrappedDekByRecovery ||
    !Array.isArray(obj.credentials) ||
    !Array.isArray(obj.categories) ||
    obj.credentials.length > MAX_BACKUP_RECORDS ||
    obj.categories.length > 1000
  ) {
    throw new SecurityError('INVALID_BACKUP', 'Unrecognized, unsafe, or corrupted LOXVLT backup archive.');
  }
  const validRecord = (r: unknown): boolean =>
    Boolean(
      r &&
        typeof r === 'object' &&
        typeof (r as { id?: unknown }).id === 'string' &&
        typeof (r as { ciphertext?: unknown }).ciphertext === 'string' &&
        typeof (r as { iv?: unknown }).iv === 'string'
    );
  if (!obj.credentials.every(validRecord) || !obj.categories.every(validRecord)) {
    throw new SecurityError('INVALID_BACKUP', 'Backup archive contains malformed encrypted records.');
  }
  return obj as EncryptedBackupArchive;
}
