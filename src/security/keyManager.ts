/**
 * Vault Data Encryption Key (DEK) lifecycle, HKDF domain-separated sub-keys,
 * master-password wrapping, and zero-reencryption master password rotation.
 */
import {
  AES_KEY_BYTES,
  ENCRYPTION_VERSION,
  SecurityError,
  type Argon2Params,
  type DerivedSubKeys,
  type MasterKeyEnvelope,
  type VaultKeyBundle,
} from './securityTypes';
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  buildKeyWrapAad,
  generateUuid,
  hkdfSha256,
  importAesGcmKey,
  randomBytes,
  utf8ToBytes,
} from './cryptoEngine';
import { deriveMasterKek, deriveMasterKekForNewVault, generateKdfSalt } from './masterPassword';
import {
  createUnconfiguredRecoveryEnvelope,
  wrapDekWithRecoveryKey,
} from './recoveryManager';
import { zeroBytes } from './secureMemory';

const SUBKEY_SALT = utf8ToBytes('loxvlt-subkey-hkdf-v1');
const INFO_CRED = 'loxvlt:cred:v1';
const INFO_CAT = 'loxvlt:cat:v1';
const INFO_META = 'loxvlt:meta:v1';

/**
 * Generate a fresh 256-bit cryptographically random Vault DEK.
 * Never derived directly from the master password.
 */
export function generateVaultDek(): Uint8Array {
  return randomBytes(AES_KEY_BYTES);
}

/**
 * Derive purpose-bound CryptoKeys from the unlocked DEK via HKDF-SHA256.
 * Keeping CryptoKeys non-extractable minimizes exposure of raw key bytes.
 */
export async function deriveVaultSubKeys(dek: Uint8Array): Promise<DerivedSubKeys> {
  if (dek.byteLength !== AES_KEY_BYTES) {
    throw new SecurityError('INVALID_DEK', 'Vault DEK must be 256 bits.');
  }
  const [credRaw, catRaw, metaRaw] = await Promise.all([
    hkdfSha256(dek, SUBKEY_SALT, INFO_CRED, AES_KEY_BYTES),
    hkdfSha256(dek, SUBKEY_SALT, INFO_CAT, AES_KEY_BYTES),
    hkdfSha256(dek, SUBKEY_SALT, INFO_META, AES_KEY_BYTES),
  ]);
  try {
    const [credKey, catKey, metaKey] = await Promise.all([
      importAesGcmKey(credRaw, false),
      importAesGcmKey(catRaw, false),
      importAesGcmKey(metaRaw, false),
    ]);
    return { credKey, catKey, metaKey };
  } finally {
    zeroBytes(credRaw);
    zeroBytes(catRaw);
    zeroBytes(metaRaw);
  }
}

export async function wrapDekWithMasterPassword(
  dek: Uint8Array,
  vaultId: string,
  masterPassword: string,
  kdfSalt: string,
  kdfParameters: Argon2Params,
  keyVersion: number,
  onProgress?: (label: string) => void
): Promise<MasterKeyEnvelope> {
  const kekBytes = await deriveMasterKek(masterPassword, kdfSalt, kdfParameters, onProgress);
  try {
    const kek = await importAesGcmKey(kekBytes, false);
    const aad = buildKeyWrapAad(vaultId, 'master', keyVersion);
    const env = await aesGcmEncrypt(kek, dek, aad);
    return { ...env, kv: keyVersion };
  } finally {
    zeroBytes(kekBytes);
  }
}

export async function unwrapDekWithMasterPassword(
  envelope: MasterKeyEnvelope,
  vaultId: string,
  masterPassword: string,
  kdfSalt: string,
  kdfParameters: Argon2Params,
  onProgress?: (label: string) => void
): Promise<Uint8Array> {
  const kekBytes = await deriveMasterKek(masterPassword, kdfSalt, kdfParameters, onProgress);
  try {
    onProgress?.('Decrypting vault key…');
    const kek = await importAesGcmKey(kekBytes, false);
    const aad = buildKeyWrapAad(vaultId, 'master', envelope.kv);
    const dek = await aesGcmDecrypt(kek, envelope, aad);
    if (dek.byteLength !== AES_KEY_BYTES) {
      zeroBytes(dek);
      throw new SecurityError('CORRUPT_DEK', 'Unwrapped vault key has invalid length.');
    }
    return dek;
  } finally {
    zeroBytes(kekBytes);
  }
}

/**
 * Initialize a brand-new zero-knowledge vault.
 * When `recoverySecret` is omitted, stores an explicit unconfigured recovery envelope
 * (no throwaway 24-word phrase) so the user can configure recovery anytime in Security.
 */
export async function initializeVaultKeyBundle(
  masterPassword: string,
  recoverySecret?: string,
  params?: Argon2Params,
  existingVaultId?: string,
  onProgress?: (label: string) => void
): Promise<{ bundle: VaultKeyBundle; dek: Uint8Array }> {
  const vaultId = existingVaultId ?? generateUuid();
  const kdfSalt = generateKdfSalt();
  const keyVersion = 1;
  const dek = generateVaultDek();

  try {
    const { kekBytes, usedParams } = await deriveMasterKekForNewVault(
      masterPassword,
      kdfSalt,
      params,
      onProgress
    );
    onProgress?.('Wrapping vault key…');
    let wrappedDekByMaster: MasterKeyEnvelope;
    try {
      const kek = await importAesGcmKey(kekBytes, false);
      const aad = buildKeyWrapAad(vaultId, 'master', keyVersion);
      const env = await aesGcmEncrypt(kek, dek, aad);
      wrappedDekByMaster = { ...env, kv: keyVersion };
    } finally {
      zeroBytes(kekBytes);
    }

    const wrappedDekByRecovery = recoverySecret?.trim()
      ? await wrapDekWithRecoveryKey(dek, vaultId, recoverySecret)
      : createUnconfiguredRecoveryEnvelope();

    return {
      bundle: {
        vaultId,
        encryptionVersion: ENCRYPTION_VERSION,
        keyVersion,
        kdfSalt,
        kdfParameters: usedParams,
        wrappedDekByMaster,
        wrappedDekByRecovery,
        encryptedVaultMeta: null,
      },
      dek,
    };
  } catch (err) {
    zeroBytes(dek);
    throw err;
  }
}

/**
 * Change master password WITHOUT re-encrypting any stored credentials.
 * Re-wraps the existing DEK with a fresh Argon2id salt, new IV, and incremented keyVersion.
 */
export async function rotateMasterPasswordWrap(
  dek: Uint8Array,
  vaultId: string,
  currentKeyVersion: number,
  newMasterPassword: string,
  params?: Argon2Params
): Promise<{
  newKeyVersion: number;
  newSalt: string;
  newParams: Argon2Params;
  newEnvelope: MasterKeyEnvelope;
}> {
  const newSalt = generateKdfSalt();
  const newKeyVersion = currentKeyVersion + 1;
  const { kekBytes, usedParams } = await deriveMasterKekForNewVault(
    newMasterPassword,
    newSalt,
    params
  );
  try {
    const kek = await importAesGcmKey(kekBytes, false);
    const aad = buildKeyWrapAad(vaultId, 'master', newKeyVersion);
    const env = await aesGcmEncrypt(kek, dek, aad);
    return {
      newKeyVersion,
      newSalt,
      newParams: usedParams,
      newEnvelope: { ...env, kv: newKeyVersion },
    };
  } finally {
    zeroBytes(kekBytes);
  }
}
