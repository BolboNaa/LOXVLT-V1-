/**
 * Core cryptographic primitives using exclusively Web Crypto API (crypto.subtle)
 * and CSPRNG (crypto.getRandomValues). Zero custom cryptographic algorithms.
 */
import {
  AES_KEY_BYTES,
  ENCRYPTION_VERSION,
  GCM_IV_BYTES,
  GCM_TAG_BITS,
  SecurityError,
  type CipherEnvelope,
} from './securityTypes';
import { zeroBytes } from './secureMemory';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function getCrypto(): Crypto {
  const c = globalThis.crypto;
  if (!c || !c.subtle || typeof c.getRandomValues !== 'function') {
    throw new SecurityError(
      'CRYPTO_UNAVAILABLE',
      'Web Crypto API (CSPRNG + SubtleCrypto) is unavailable in this environment.'
    );
  }
  return c;
}

export function randomBytes(length: number): Uint8Array {
  if (length <= 0 || !Number.isInteger(length)) {
    throw new SecurityError('INVALID_LENGTH', 'Random byte length must be a positive integer.');
  }
  const out = new Uint8Array(length);
  getCrypto().getRandomValues(out);
  return out;
}

/** Avoid unnecessary copies when bytes already own an exact plain ArrayBuffer. */
function toBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return bytes as Uint8Array<ArrayBuffer>;
  }
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy;
}

export function utf8ToBytes(str: string): Uint8Array {
  return textEncoder.encode(str);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(input: string): Uint8Array {
  if (!input || typeof input !== 'string') {
    throw new SecurityError('INVALID_BASE64', 'Expected non-empty base64url string.');
  }
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function generateUuid(): string {
  const c = getCrypto();
  if (typeof c.randomUUID === 'function') {
    return c.randomUUID();
  }
  const b = randomBytes(16);
  try {
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const hex = bytesToHex(b);
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  } finally {
    zeroBytes(b);
  }
}

/**
 * Deterministic AAD builders binding ciphertext to its exact domain and record.
 */
export function buildKeyWrapAad(
  vaultId: string,
  purpose: 'master' | 'recovery' | 'device',
  keyVersion?: number
): Uint8Array {
  const kvPart = keyVersion !== undefined ? `|kv=${keyVersion}` : '';
  return utf8ToBytes(`loxvlt:v${ENCRYPTION_VERSION}|vault=${vaultId}|purpose=${purpose}${kvPart}`);
}

export function buildRecordAad(
  vaultId: string,
  table: 'cred' | 'cat' | 'meta',
  recordId: string
): Uint8Array {
  return utf8ToBytes(`loxvlt:v${ENCRYPTION_VERSION}|vault=${vaultId}|table=${table}|id=${recordId}`);
}

export function buildPairingAad(
  vaultId: string,
  fromDeviceId: string,
  toDeviceId: string
): Uint8Array {
  return utf8ToBytes(`loxvlt:v${ENCRYPTION_VERSION}|vault=${vaultId}|from=${fromDeviceId}|to=${toDeviceId}`);
}

export async function importAesGcmKey(rawKey: Uint8Array, extractable = false): Promise<CryptoKey> {
  if (rawKey.byteLength !== AES_KEY_BYTES) {
    throw new SecurityError(
      'INVALID_KEY_LENGTH',
      `AES-256-GCM key must be exactly ${AES_KEY_BYTES} bytes.`
    );
  }
  const keyView = toBufferSource(rawKey);
  try {
    return await getCrypto().subtle.importKey(
      'raw',
      keyView,
      { name: 'AES-GCM', length: 256 },
      extractable,
      ['encrypt', 'decrypt']
    );
  } finally {
    if (keyView !== rawKey) zeroBytes(keyView);
  }
}

/**
 * Authenticated AES-256-GCM encryption with a guaranteed unique 96-bit CSPRNG IV.
 */
export async function aesGcmEncrypt(
  key: CryptoKey,
  plaintext: Uint8Array,
  aad: Uint8Array
): Promise<CipherEnvelope> {
  const iv = randomBytes(GCM_IV_BYTES);
  const ptView = toBufferSource(plaintext);
  const aadView = toBufferSource(aad);
  try {
    const cipherBuffer = await getCrypto().subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toBufferSource(iv),
        additionalData: aadView,
        tagLength: GCM_TAG_BITS,
      },
      key,
      ptView
    );
    const ctBytes = new Uint8Array(cipherBuffer);
    return {
      v: ENCRYPTION_VERSION,
      ct: bytesToBase64Url(ctBytes),
      iv: bytesToBase64Url(iv),
    };
  } finally {
    zeroBytes(iv);
    if (ptView !== plaintext) zeroBytes(ptView);
    if (aadView !== aad) zeroBytes(aadView);
  }
}

/**
 * Authenticated AES-256-GCM decryption. Rejects tampered ciphertext, wrong key, or wrong AAD.
 */
export async function aesGcmDecrypt(
  key: CryptoKey,
  envelope: CipherEnvelope,
  aad: Uint8Array
): Promise<Uint8Array> {
  if (!envelope || !envelope.ct || !envelope.iv) {
    throw new SecurityError('CORRUPT_ENVELOPE', 'Cipher envelope is missing ciphertext or IV.');
  }
  const iv = base64UrlToBytes(envelope.iv);
  if (iv.byteLength !== GCM_IV_BYTES) {
    zeroBytes(iv);
    throw new SecurityError('INVALID_IV', `Expected ${GCM_IV_BYTES}-byte GCM IV.`);
  }
  const ciphertext = base64UrlToBytes(envelope.ct);
  const aadView = toBufferSource(aad);
  try {
    const plainBuffer = await getCrypto().subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toBufferSource(iv),
        additionalData: aadView,
        tagLength: GCM_TAG_BITS,
      },
      key,
      toBufferSource(ciphertext)
    );
    return new Uint8Array(plainBuffer);
  } catch {
    throw new SecurityError(
      'DECRYPTION_FAILED',
      'Authentication tag verification failed: wrong key, invalid passphrase, or corrupted data.'
    );
  } finally {
    zeroBytes(iv);
    zeroBytes(ciphertext);
    if (aadView !== aad) zeroBytes(aadView);
  }
}

/**
 * RFC 5869 HKDF-SHA256 key derivation returning raw 256-bit key bytes.
 */
export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: string,
  lengthBytes = AES_KEY_BYTES
): Promise<Uint8Array> {
  const subtle = getCrypto().subtle;
  const ikmView = toBufferSource(ikm);
  const saltView = toBufferSource(salt);
  const infoBytes = utf8ToBytes(info);
  try {
    const baseKey = await subtle.importKey('raw', ikmView, 'HKDF', false, ['deriveBits']);
    const bits = await subtle.deriveBits(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: saltView,
        info: toBufferSource(infoBytes),
      },
      baseKey,
      lengthBytes * 8
    );
    return new Uint8Array(bits);
  } finally {
    if (ikmView !== ikm) zeroBytes(ikmView);
    if (saltView !== salt) zeroBytes(saltView);
    zeroBytes(infoBytes);
  }
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const view = toBufferSource(data);
  try {
    const digest = await getCrypto().subtle.digest('SHA-256', view);
    return new Uint8Array(digest);
  } finally {
    if (view !== data) zeroBytes(view);
  }
}

/**
 * SHA-1 used STRICTLY for HIBP k-anonymity password breach range checks
 * (only the first 5 hex characters are transmitted — never the full hash or password).
 */
export async function sha1HexUpper(text: string): Promise<string> {
  const data = utf8ToBytes(text);
  let digestBytes: Uint8Array | null = null;
  try {
    const digest = await getCrypto().subtle.digest('SHA-1', toBufferSource(data));
    digestBytes = new Uint8Array(digest);
    return bytesToHex(digestBytes).toUpperCase();
  } finally {
    zeroBytes(data);
    if (digestBytes) zeroBytes(digestBytes);
  }
}

/**
 * ECDH P-256 helpers for authenticated trusted-device QR pairing.
 */
export async function generateEcdhKeyPair(): Promise<{
  publicKeySpki: string;
  privateKey: CryptoKey;
}> {
  const subtle = getCrypto().subtle;
  const pair = await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  );
  const spki = await subtle.exportKey('spki', pair.publicKey);
  return {
    publicKeySpki: bytesToBase64Url(new Uint8Array(spki)),
    privateKey: pair.privateKey,
  };
}

export async function deriveEcdhSharedSecret(
  privateKey: CryptoKey,
  peerPublicKeySpki: string
): Promise<Uint8Array> {
  const subtle = getCrypto().subtle;
  const peerBytes = base64UrlToBytes(peerPublicKeySpki);
  try {
    const peerKey = await subtle.importKey(
      'spki',
      toBufferSource(peerBytes),
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    );
    const bits = await subtle.deriveBits(
      { name: 'ECDH', public: peerKey },
      privateKey,
      256
    );
    return new Uint8Array(bits);
  } finally {
    zeroBytes(peerBytes);
  }
}
