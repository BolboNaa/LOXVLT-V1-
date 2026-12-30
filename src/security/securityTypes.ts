/**
 * Strict cryptographic and domain types for the LOXVLT local security engine.
 * Zero React or Supabase dependencies.
 */

export const ENCRYPTION_VERSION = 1 as const;
export const AES_KEY_BYTES = 32; // 256-bit
export const GCM_IV_BYTES = 12;  // 96-bit recommended for AES-GCM
export const GCM_TAG_BITS = 128;
export const KDF_SALT_BYTES = 32;

export interface Argon2Params {
  algorithm: 'argon2id';
  version: 19;
  memoryKiB: number;
  iterations: number;
  parallelism: number;
  saltBytes: number;
  hashBytes: number;
}

export const DEFAULT_ARGON2_PARAMS: Readonly<Argon2Params> = {
  algorithm: 'argon2id',
  version: 19,
  memoryKiB: 65536, // 64 MiB (OWASP recommended baseline)
  iterations: 3,
  parallelism: 1,
  saltBytes: KDF_SALT_BYTES,
  hashBytes: AES_KEY_BYTES,
};

/** Fallback parameters for constrained Android WebViews while staying above OWASP minimums. */
export const CONSTRAINED_ARGON2_PARAMS: Readonly<Argon2Params> = {
  algorithm: 'argon2id',
  version: 19,
  memoryKiB: 19456, // 19 MiB (OWASP minimum for Argon2id)
  iterations: 2,
  parallelism: 1,
  saltBytes: KDF_SALT_BYTES,
  hashBytes: AES_KEY_BYTES,
};

/**
 * Explicit allowlist of Argon2id profiles LOXVLT accepts for unlock, rotation,
 * and backup restore. Prevents resource-exhaustion (DoS) and downgrade parameters.
 */
export const SUPPORTED_ARGON2_PROFILES: ReadonlyArray<Readonly<Argon2Params>> = [
  DEFAULT_ARGON2_PARAMS,
  CONSTRAINED_ARGON2_PARAMS,
];

export function isSupportedArgon2Profile(params: unknown): params is Argon2Params {
  if (!params || typeof params !== 'object') return false;
  const p = params as Partial<Argon2Params>;
  return SUPPORTED_ARGON2_PROFILES.some(
    (allowed) =>
      p.algorithm === allowed.algorithm &&
      p.version === allowed.version &&
      p.memoryKiB === allowed.memoryKiB &&
      p.iterations === allowed.iterations &&
      p.parallelism === allowed.parallelism &&
      p.saltBytes === allowed.saltBytes &&
      p.hashBytes === allowed.hashBytes
  );
}

export interface CipherEnvelope {
  v: number;
  ct: string; // base64url ciphertext + GCM tag
  iv: string; // base64url 12-byte unique nonce
}

export interface MasterKeyEnvelope extends CipherEnvelope {
  kv: number; // monotonic key_version for password rotation without re-encryption
}

export interface RecoveryKeyEnvelope extends CipherEnvelope {
  salt: string; // base64url 32-byte HKDF salt
  status?: 'configured' | 'unconfigured';
  format?: 'code' | 'bip39';
}

export interface DeviceKeyEnvelope extends CipherEnvelope {
  ephemeralPub: string; // base64url SPKI ECDH P-256 public key
  fromDeviceId: string;
}

export interface VaultKeyBundle {
  vaultId: string;
  encryptionVersion: number;
  keyVersion: number;
  kdfSalt: string; // base64url
  kdfParameters: Argon2Params;
  wrappedDekByMaster: MasterKeyEnvelope;
  wrappedDekByRecovery: RecoveryKeyEnvelope;
  encryptedVaultMeta?: CipherEnvelope | null;
}

export interface CredentialPayload {
  schemaVersion: 1;
  serviceName: string;
  websiteUrl?: string;
  username?: string;
  userId?: string;
  password: string;
  categoryId: string;
  lastPasswordChangedAt: string; // ISO-8601
  notes?: string;
  isFavourite: boolean;
  createdAt: string; // ISO-8601
  updatedAt: string; // ISO-8601
  lastAccessedAt?: string; // ISO-8601
  sharedFrom?: string; // sender label/email when imported via encrypted share link
  sharedReceivedAt?: string; // ISO-8601
}

export interface CredentialRecord {
  id: string;
  vaultId: string;
  revision: number;
  isDeleted: boolean;
  clientUpdatedAt: string;
  serverUpdatedAt?: string;
  data: CredentialPayload;
}

export interface CategoryPayload {
  schemaVersion: 1;
  name: string;
  icon: string; // icon identifier key (e.g. 'landmark', 'users', 'briefcase')
  isDefault: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface CategoryRecord {
  id: string;
  vaultId: string;
  revision: number;
  isDeleted: boolean;
  clientUpdatedAt: string;
  serverUpdatedAt?: string;
  data: CategoryPayload;
}

export interface SharedHistoryEntry {
  id: string;
  credentialNames: string[];
  recipientEmail?: string;
  itemCount: number;
  sharedAt: string; // ISO-8601
}

export interface VaultMetaPayload {
  schemaVersion: 1;
  initialFavoritePhrase?: string;
  defaultRevealSeconds?: number;
  defaultClipboardSeconds?: number;
  sharedHistory?: SharedHistoryEntry[];
  updatedAt: string;
}

export interface EncryptedDbRecord {
  id: string;
  vaultId: string;
  ciphertext: string;
  iv: string;
  encryptionVersion: number;
  revision: number;
  isDeleted: boolean;
  clientUpdatedAt: string;
  serverUpdatedAt?: string;
}

export interface DerivedSubKeys {
  credKey: CryptoKey;
  catKey: CryptoKey;
  metaKey: CryptoKey;
}

export interface PairingQrPayload {
  v: 1;
  sessionId: string;
  deviceId: string;
  deviceName: string;
  devicePubKey: string; // base64url SPKI ECDH P-256 public key
  nonce: string;        // base64url 16-byte random nonce
  expiresAt: string;    // ISO-8601 (2 min TTL)
}

export interface EncryptedBackupArchive {
  format: 'loxvlt-encrypted-backup';
  version: 1;
  exportedAt: string;
  vault: {
    vaultId: string;
    encryptionVersion: number;
    keyVersion: number;
    kdfAlgorithm: 'argon2id';
    kdfSalt: string;
    kdfParameters: Argon2Params;
    wrappedDekByMaster: MasterKeyEnvelope;
    wrappedDekByRecovery: RecoveryKeyEnvelope;
    encryptedVaultMeta?: CipherEnvelope | null;
  };
  categories: EncryptedDbRecord[];
  credentials: EncryptedDbRecord[];
}

export class SecurityError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'SecurityError';
    this.code = code;
  }
}
