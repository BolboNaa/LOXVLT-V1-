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

export function validateEncryptedBackupArchive(raw: string): EncryptedBackupArchive {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new SecurityError('INVALID_BACKUP', 'Backup file is not valid JSON.');
  }
  const obj = parsed as Partial<EncryptedBackupArchive>;
  if (
    obj.format !== 'loxvlt-encrypted-backup' ||
    !obj.vault?.vaultId ||
    !obj.vault?.kdfSalt ||
    !obj.vault?.wrappedDekByMaster ||
    !obj.vault?.wrappedDekByRecovery ||
    !Array.isArray(obj.credentials) ||
    !Array.isArray(obj.categories)
  ) {
    throw new SecurityError('INVALID_BACKUP', 'Unrecognized or corrupted LOXVLT backup archive.');
  }
  return obj as EncryptedBackupArchive;
}
