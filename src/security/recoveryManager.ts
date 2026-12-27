/**
 * Emergency Recovery Key manager using audited BIP-39 24-word mnemonic
 * (256-bit CSPRNG entropy + built-in 8-bit checksum).
 *
 * The recovery phrase is NEVER uploaded to Supabase, NEVER logged, and
 * independently wraps the Vault DEK using HKDF-SHA256 + AES-256-GCM.
 */
import {
  entropyToMnemonic,
  mnemonicToEntropy,
  validateMnemonic,
} from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import {
  AES_KEY_BYTES,
  KDF_SALT_BYTES,
  SecurityError,
  type RecoveryKeyEnvelope,
} from './securityTypes';
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  base64UrlToBytes,
  buildKeyWrapAad,
  bytesToBase64Url,
  hkdfSha256,
  importAesGcmKey,
  randomBytes,
} from './cryptoEngine';
import { zeroBytes } from './secureMemory';

const RECOVERY_INFO = 'loxvlt:recovery-kek:v1';

export function normalizeRecoveryPhrase(input: string): string {
  return input
    .trim()
    .toLowerCase()
    .replace(/\s+/g, ' ');
}

export function generateRecoveryPhrase(): string {
  const entropy = randomBytes(AES_KEY_BYTES); // 256-bit -> 24 English words
  try {
    return entropyToMnemonic(entropy, wordlist);
  } finally {
    zeroBytes(entropy);
  }
}

export function validateRecoveryPhrase(phrase: string): boolean {
  const normalized = normalizeRecoveryPhrase(phrase);
  const words = normalized.split(' ');
  if (words.length !== 24) return false;
  return validateMnemonic(normalized, wordlist);
}

/**
 * Derive a 256-bit recovery wrapping key from the 256-bit BIP-39 entropy via HKDF-SHA256.
 */
export async function deriveRecoveryKek(
  phrase: string,
  saltBase64Url: string
): Promise<Uint8Array> {
  const normalized = normalizeRecoveryPhrase(phrase);
  if (!validateRecoveryPhrase(normalized)) {
    throw new SecurityError(
      'INVALID_RECOVERY_PHRASE',
      'Invalid 24-word recovery phrase or failed checksum validation.'
    );
  }
  const entropy = mnemonicToEntropy(normalized, wordlist);
  const salt = base64UrlToBytes(saltBase64Url);
  try {
    return await hkdfSha256(entropy, salt, RECOVERY_INFO, AES_KEY_BYTES);
  } finally {
    zeroBytes(entropy);
    zeroBytes(salt);
  }
}

/**
 * Wrap the Vault DEK independently using a freshly salted recovery KEK.
 */
export async function wrapDekWithRecoveryPhrase(
  dek: Uint8Array,
  vaultId: string,
  phrase: string
): Promise<RecoveryKeyEnvelope> {
  const saltBytes = randomBytes(KDF_SALT_BYTES);
  const salt = bytesToBase64Url(saltBytes);
  zeroBytes(saltBytes);

  const kekBytes = await deriveRecoveryKek(phrase, salt);
  try {
    const kek = await importAesGcmKey(kekBytes, false);
    const aad = buildKeyWrapAad(vaultId, 'recovery');
    const env = await aesGcmEncrypt(kek, dek, aad);
    return {
      ...env,
      salt,
    };
  } finally {
    zeroBytes(kekBytes);
  }
}

/**
 * Unwrap the Vault DEK using the user's 24-word recovery phrase.
 */
export async function unwrapDekWithRecoveryPhrase(
  envelope: RecoveryKeyEnvelope,
  vaultId: string,
  phrase: string
): Promise<Uint8Array> {
  if (!envelope?.salt || !envelope?.ct || !envelope?.iv) {
    throw new SecurityError('CORRUPT_RECOVERY_ENVELOPE', 'Recovery key envelope is incomplete.');
  }
  const kekBytes = await deriveRecoveryKek(phrase, envelope.salt);
  try {
    const kek = await importAesGcmKey(kekBytes, false);
    const aad = buildKeyWrapAad(vaultId, 'recovery');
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
 * Pick N distinct 1-based word indices using CSPRNG for setup confirmation.
 */
export function pickVerificationIndices(wordCount = 24, sampleSize = 3): number[] {
  const selected = new Set<number>();
  while (selected.size < Math.min(sampleSize, wordCount)) {
    const rand = randomBytes(1)[0] % wordCount;
    selected.add(rand + 1);
  }
  return Array.from(selected).sort((a, b) => a - b);
}
