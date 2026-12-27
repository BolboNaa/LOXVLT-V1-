/**
 * Emergency Recovery Key manager supporting two audited, zero-knowledge formats:
 *   1. Recovery Code (default): `LV1-XXXX-...` (256-bit CSPRNG entropy + 24-bit SHA-256 checksum,
 *      unambiguous 32-char alphabet — zero mobile autocorrect issues).
 *   2. BIP-39 24-word mnemonic (backward-compatible & optional).
 *
 * The recovery secret is NEVER uploaded to Supabase, NEVER logged, and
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
  ENCRYPTION_VERSION,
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
  sha256,
} from './cryptoEngine';
import { zeroBytes } from './secureMemory';

const RECOVERY_INFO = 'loxvlt:recovery-kek:v1';
const RECOVERY_CODE_PREFIX = 'LV1';
// 32-character unambiguous alphabet (omits 0, 1, I, O)
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const CODE_RAW_BYTES = AES_KEY_BYTES; // 32 bytes (256-bit entropy)
const CODE_CHECKSUM_BYTES = 3;        // 24-bit SHA-256 checksum (total 35 bytes = 280 bits = 56 chars)
const CODE_TOTAL_BYTES = CODE_RAW_BYTES + CODE_CHECKSUM_BYTES;
const CODE_CHAR_LENGTH = 56;          // 14 groups of 4 characters

function encodeBase32Unambiguous(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      out += CODE_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += CODE_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

function decodeBase32Unambiguous(str: string): Uint8Array | null {
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < str.length; i++) {
    const idx = CODE_ALPHABET.indexOf(str[i]);
    if (idx === -1) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

/**
 * Honest unconfigured envelope used when a user initializes a vault with Master Password only.
 */
export function createUnconfiguredRecoveryEnvelope(): RecoveryKeyEnvelope {
  return {
    v: ENCRYPTION_VERSION,
    status: 'unconfigured',
    format: 'code',
    ct: '',
    iv: '',
    salt: '',
  };
}

export function isRecoveryEnvelopeConfigured(envelope?: RecoveryKeyEnvelope | null): boolean {
  if (!envelope) return false;
  if (envelope.status === 'unconfigured') return false;
  return Boolean(envelope.ct && envelope.iv && envelope.salt);
}

// ---------------------------------------------------------------------------
// Recovery Code (`LV1-XXXX-...`, 256-bit entropy + 24-bit SHA-256 checksum)
// ---------------------------------------------------------------------------

export function normalizeRecoveryCode(input: string): string {
  return input
    .toUpperCase()
    .replace(/[\s\-_]+/g, '');
}

export function formatRecoveryCode(rawBody: string): string {
  const clean = normalizeRecoveryCode(rawBody).replace(/^LV1/, '');
  const groups = clean.match(/.{1,4}/g) ?? [];
  return `${RECOVERY_CODE_PREFIX}-${groups.join('-')}`;
}

export async function generateRecoveryCode(): Promise<string> {
  const entropy = randomBytes(CODE_RAW_BYTES);
  try {
    const digest = await sha256(entropy);
    const combined = new Uint8Array(CODE_TOTAL_BYTES);
    combined.set(entropy, 0);
    combined.set(digest.subarray(0, CODE_CHECKSUM_BYTES), CODE_RAW_BYTES);
    try {
      const body = encodeBase32Unambiguous(combined);
      return formatRecoveryCode(body);
    } finally {
      zeroBytes(combined);
      zeroBytes(digest);
    }
  } finally {
    zeroBytes(entropy);
  }
}

async function decodeAndVerifyRecoveryCode(code: string): Promise<Uint8Array> {
  const compact = normalizeRecoveryCode(code);
  const body = compact.startsWith(RECOVERY_CODE_PREFIX)
    ? compact.slice(RECOVERY_CODE_PREFIX.length)
    : compact;

  if (body.length !== CODE_CHAR_LENGTH) {
    throw new SecurityError(
      'INVALID_RECOVERY_CODE',
      'Invalid Recovery Code length. Paste the full LV1-... code exactly as saved.'
    );
  }
  const combined = decodeBase32Unambiguous(body);
  if (!combined || combined.byteLength !== CODE_TOTAL_BYTES) {
    throw new SecurityError(
      'INVALID_RECOVERY_CODE',
      'Recovery Code contains invalid characters.'
    );
  }
  const entropy = new Uint8Array(combined.subarray(0, CODE_RAW_BYTES));
  const expectedChecksum = combined.subarray(CODE_RAW_BYTES, CODE_TOTAL_BYTES);
  const digest = await sha256(entropy);
  try {
    for (let i = 0; i < CODE_CHECKSUM_BYTES; i++) {
      if (digest[i] !== expectedChecksum[i]) {
        zeroBytes(entropy);
        throw new SecurityError(
          'INVALID_RECOVERY_CODE',
          'Recovery Code checksum failed. Check for typos and try again.'
        );
      }
    }
    return entropy;
  } finally {
    zeroBytes(combined);
    zeroBytes(digest);
  }
}

export async function validateRecoveryCode(code: string): Promise<boolean> {
  try {
    const entropy = await decodeAndVerifyRecoveryCode(code);
    zeroBytes(entropy);
    return true;
  } catch {
    return false;
  }
}

export function looksLikeRecoveryCode(input: string): boolean {
  const compact = normalizeRecoveryCode(input);
  if (compact.startsWith(RECOVERY_CODE_PREFIX)) return true;
  return !input.trim().includes(' ') && compact.length >= 40;
}

export async function wrapDekWithRecoveryCode(
  dek: Uint8Array,
  vaultId: string,
  code: string
): Promise<RecoveryKeyEnvelope> {
  const entropy = await decodeAndVerifyRecoveryCode(code);
  const saltBytes = randomBytes(KDF_SALT_BYTES);
  const salt = bytesToBase64Url(saltBytes);
  let kekBytes: Uint8Array | null = null;
  try {
    kekBytes = await hkdfSha256(entropy, saltBytes, RECOVERY_INFO, AES_KEY_BYTES);
    const kek = await importAesGcmKey(kekBytes, false);
    const aad = buildKeyWrapAad(vaultId, 'recovery');
    const env = await aesGcmEncrypt(kek, dek, aad);
    return {
      ...env,
      salt,
      status: 'configured',
      format: 'code',
    };
  } finally {
    zeroBytes(entropy);
    zeroBytes(saltBytes);
    if (kekBytes) zeroBytes(kekBytes);
  }
}

export async function unwrapDekWithRecoveryCode(
  envelope: RecoveryKeyEnvelope,
  vaultId: string,
  code: string
): Promise<Uint8Array> {
  if (!isRecoveryEnvelopeConfigured(envelope)) {
    throw new SecurityError(
      'RECOVERY_NOT_CONFIGURED',
      'Recovery key has not been set up yet. Unlock with your Master Password, then set it up in Security.'
    );
  }
  const entropy = await decodeAndVerifyRecoveryCode(code);
  const salt = base64UrlToBytes(envelope.salt);
  let kekBytes: Uint8Array | null = null;
  try {
    kekBytes = await hkdfSha256(entropy, salt, RECOVERY_INFO, AES_KEY_BYTES);
    const kek = await importAesGcmKey(kekBytes, false);
    const aad = buildKeyWrapAad(vaultId, 'recovery');
    const dek = await aesGcmDecrypt(kek, envelope, aad);
    if (dek.byteLength !== AES_KEY_BYTES) {
      zeroBytes(dek);
      throw new SecurityError('CORRUPT_DEK', 'Unwrapped vault key has invalid length.');
    }
    return dek;
  } finally {
    zeroBytes(entropy);
    zeroBytes(salt);
    if (kekBytes) zeroBytes(kekBytes);
  }
}

// ---------------------------------------------------------------------------
// BIP-39 24-Word Mnemonic (backward compatible & optional)
// ---------------------------------------------------------------------------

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
 * Wrap the Vault DEK independently using a freshly salted BIP-39 recovery KEK.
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
      status: 'configured',
      format: 'bip39',
    };
  } finally {
    zeroBytes(kekBytes);
  }
}

/**
 * Unwrap the Vault DEK using the user's 24-word BIP-39 recovery phrase.
 */
export async function unwrapDekWithRecoveryPhrase(
  envelope: RecoveryKeyEnvelope,
  vaultId: string,
  phrase: string
): Promise<Uint8Array> {
  if (!isRecoveryEnvelopeConfigured(envelope)) {
    throw new SecurityError(
      'RECOVERY_NOT_CONFIGURED',
      'Recovery key has not been set up yet. Unlock with your Master Password, then set it up in Security.'
    );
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

// ---------------------------------------------------------------------------
// Unified Recovery Key helpers (auto-detects LV1 code vs. 24-word BIP-39)
// ---------------------------------------------------------------------------

export async function wrapDekWithRecoveryKey(
  dek: Uint8Array,
  vaultId: string,
  secret: string
): Promise<RecoveryKeyEnvelope> {
  if (looksLikeRecoveryCode(secret)) {
    return wrapDekWithRecoveryCode(dek, vaultId, secret);
  }
  return wrapDekWithRecoveryPhrase(dek, vaultId, secret);
}

export async function unwrapDekWithRecoveryKey(
  envelope: RecoveryKeyEnvelope,
  vaultId: string,
  secret: string
): Promise<Uint8Array> {
  if (!isRecoveryEnvelopeConfigured(envelope)) {
    throw new SecurityError(
      'RECOVERY_NOT_CONFIGURED',
      'Recovery key has not been set up yet. Unlock with your Master Password, then set it up in Security.'
    );
  }
  const trimmed = secret.trim();
  if (!trimmed) {
    throw new SecurityError('EMPTY_RECOVERY_KEY', 'Enter your LV1-... Recovery Code or 24-word phrase.');
  }
  if (looksLikeRecoveryCode(trimmed) || envelope.format === 'code') {
    if (looksLikeRecoveryCode(trimmed)) {
      return unwrapDekWithRecoveryCode(envelope, vaultId, trimmed);
    }
    // User typed a phrase against a code-wrapped vault — give a clear mismatch error
    throw new SecurityError(
      'RECOVERY_FORMAT_MISMATCH',
      'This vault uses an LV1-... Recovery Code, not a 24-word phrase.'
    );
  }
  return unwrapDekWithRecoveryPhrase(envelope, vaultId, trimmed);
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

/**
 * Pick 4 distinct BIP-39 word options including the exact target word (for tap-to-verify UI).
 */
export function buildWordChoices(targetWord: string): string[] {
  const target = targetWord.toLowerCase();
  const options = new Set<string>([target]);
  while (options.size < 4) {
    const b = randomBytes(2);
    const idx = ((b[0] << 8) | b[1]) % wordlist.length;
    options.add(wordlist[idx]);
  }
  const arr = Array.from(options);
  // Fisher-Yates shuffle with CSPRNG
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomBytes(1)[0] % (i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}
