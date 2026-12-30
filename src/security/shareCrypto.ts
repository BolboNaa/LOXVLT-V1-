/**
 * Zero-knowledge selective credential sharing via end-to-end encrypted URL fragment (`#share=...`).
 *
 * SECURITY PROPERTIES:
 *   - Uses Web Crypto PBKDF2-SHA256 (600,000 iterations, random 16-byte salt) -> AES-256-GCM.
 *   - Ciphertext travels strictly inside the URL `#share=` fragment, which browsers NEVER send
 *     to HTTP servers (GitHub Pages / Supabase / logs never receive the encrypted blob).
 *   - Sender shares the decryption passphrase through a SEPARATE channel (e.g. SMS / phone call).
 *   - ZERO plaintext passwords ever leave the device unencrypted.
 */
import { SecurityError } from './securityTypes';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToUtf8,
  getCrypto,
  randomBytes,
  utf8ToBytes,
} from './cryptoEngine';
import { zeroBytes } from './secureMemory';

const SHARE_VERSION = 1;
const SHARE_PBKDF2_ITERS = 600_000;
const SHARE_MIN_PBKDF2_ITERS = 100_000; // Backward-compatible floor for older links
const SHARE_MAX_PBKDF2_ITERS = 1_500_000; // CPU DoS protection cap
const SHARE_MAX_TOKEN_CHARS = 65_536;
const SHARE_DEFAULT_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const SHARE_MIN_PASSPHRASE_LENGTH = 10;
const SHARE_SALT_BYTES = 16;
const SHARE_IV_BYTES = 12;
const SHARE_AAD = utf8ToBytes('loxvlt:share:v1');

export interface SharedCredentialItem {
  serviceName: string;
  websiteUrl?: string;
  username?: string;
  userId?: string;
  password: string;
  notes?: string;
}

export interface SharedBundlePayload {
  v: 1;
  createdAt: string;
  expiresAt?: string;
  senderLabel?: string;
  items: SharedCredentialItem[];
}

interface EncryptedShareEnvelope {
  v: 1;
  s: string; // base64url salt
  iv: string; // base64url IV
  ct: string; // base64url AES-GCM ciphertext
  i: number; // PBKDF2 iterations
}

function toArrayBufferView(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy;
}

async function deriveShareKey(
  passphrase: string,
  salt: Uint8Array,
  iterations: number
): Promise<CryptoKey> {
  const subtle = getCrypto().subtle;
  const pwBytes = utf8ToBytes(passphrase.trim());
  try {
    const baseKey = await subtle.importKey(
      'raw',
      toArrayBufferView(pwBytes),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return await subtle.deriveKey(
      {
        name: 'PBKDF2',
        hash: 'SHA-256',
        salt: toArrayBufferView(salt),
        iterations,
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  } finally {
    zeroBytes(pwBytes);
  }
}

/** Generate a human-friendly, high-entropy CSPRNG sharing code (`XXXX-XXXX-XXXX`). */
export function generateSharePasscode(): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = randomBytes(12);
  try {
    const chars = Array.from(bytes, (b) => alphabet[b % alphabet.length]).join('');
    return `${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}`;
  } finally {
    zeroBytes(bytes);
  }
}

/**
 * Encrypt selected credentials into a compact URL-safe token for `#share=<token>`.
 */
export async function encryptSharedCredentials(
  items: SharedCredentialItem[],
  passphrase: string,
  senderLabel?: string
): Promise<string> {
  if (items.length === 0) {
    throw new SecurityError('EMPTY_SHARE', 'Select at least one credential to share.');
  }
  if (!passphrase || passphrase.trim().length < SHARE_MIN_PASSPHRASE_LENGTH) {
    throw new SecurityError(
      'WEAK_SHARE_KEY',
      `Use a sharing passphrase of at least ${SHARE_MIN_PASSPHRASE_LENGTH} characters (or keep the generated code).`
    );
  }

  const now = Date.now();
  const payload: SharedBundlePayload = {
    v: SHARE_VERSION,
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + SHARE_DEFAULT_TTL_MS).toISOString(),
    senderLabel: senderLabel?.trim() || undefined,
    items,
  };

  const salt = randomBytes(SHARE_SALT_BYTES);
  const iv = randomBytes(SHARE_IV_BYTES);
  const plaintext = utf8ToBytes(JSON.stringify(payload));
  try {
    const key = await deriveShareKey(passphrase, salt, SHARE_PBKDF2_ITERS);
    const cipherBuffer = await getCrypto().subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBufferView(iv),
        additionalData: toArrayBufferView(SHARE_AAD),
        tagLength: 128,
      },
      key,
      toArrayBufferView(plaintext)
    );
    const env: EncryptedShareEnvelope = {
      v: SHARE_VERSION,
      s: bytesToBase64Url(salt),
      iv: bytesToBase64Url(iv),
      ct: bytesToBase64Url(new Uint8Array(cipherBuffer)),
      i: SHARE_PBKDF2_ITERS,
    };
    return bytesToBase64Url(utf8ToBytes(JSON.stringify(env)));
  } finally {
    zeroBytes(salt);
    zeroBytes(iv);
    zeroBytes(plaintext);
  }
}

/**
 * Decrypt a `#share=<token>` payload locally using the sender's out-of-band passphrase.
 */
export async function decryptSharedCredentials(
  token: string,
  passphrase: string
): Promise<SharedBundlePayload> {
  const trimmedToken = token?.trim() ?? '';
  if (!trimmedToken) {
    throw new SecurityError('INVALID_SHARE_LINK', 'Share link is empty or incomplete.');
  }
  if (trimmedToken.length > SHARE_MAX_TOKEN_CHARS) {
    throw new SecurityError('INVALID_SHARE_LINK', 'Share link exceeds the maximum safe size.');
  }
  if (!passphrase?.trim()) {
    throw new SecurityError('EMPTY_SHARE_KEY', 'Enter the sharing passphrase to decrypt.');
  }

  let env: EncryptedShareEnvelope;
  try {
    const json = bytesToUtf8(base64UrlToBytes(trimmedToken));
    env = JSON.parse(json) as EncryptedShareEnvelope;
  } catch {
    throw new SecurityError('INVALID_SHARE_LINK', 'This share link is corrupted or invalid.');
  }

  if (
    env.v !== SHARE_VERSION ||
    typeof env.s !== 'string' ||
    typeof env.iv !== 'string' ||
    typeof env.ct !== 'string' ||
    !env.s ||
    !env.iv ||
    !env.ct ||
    !Number.isInteger(env.i) ||
    env.i < SHARE_MIN_PBKDF2_ITERS ||
    env.i > SHARE_MAX_PBKDF2_ITERS
  ) {
    throw new SecurityError('INVALID_SHARE_LINK', 'Unsupported or tampered share envelope.');
  }

  const salt = base64UrlToBytes(env.s);
  const iv = base64UrlToBytes(env.iv);
  const ct = base64UrlToBytes(env.ct);
  try {
    const key = await deriveShareKey(passphrase, salt, env.i);
    const plainBuffer = await getCrypto().subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBufferView(iv),
        additionalData: toArrayBufferView(SHARE_AAD),
        tagLength: 128,
      },
      key,
      toArrayBufferView(ct)
    );
    const parsed = JSON.parse(bytesToUtf8(new Uint8Array(plainBuffer))) as SharedBundlePayload;
    if (!parsed || !Array.isArray(parsed.items)) {
      throw new SecurityError('INVALID_SHARE_PAYLOAD', 'Decrypted share payload is invalid.');
    }
    if (parsed.expiresAt) {
      const expMs = Date.parse(parsed.expiresAt);
      if (!Number.isNaN(expMs) && expMs < Date.now()) {
        throw new SecurityError(
          'SHARE_EXPIRED',
          'This shared link has expired. Ask the sender to generate a fresh link.'
        );
      }
    }
    return parsed;
  } catch (err) {
    if (err instanceof SecurityError) throw err;
    throw new SecurityError(
      'SHARE_DECRYPT_FAILED',
      'Wrong sharing passphrase or corrupted link.'
    );
  } finally {
    zeroBytes(salt);
    zeroBytes(iv);
    zeroBytes(ct);
  }
}

export function buildShareUrl(token: string): string {
  const basePath = window.location.pathname || '/';
  const normalizedPath = basePath.endsWith('/') ? basePath : basePath.replace(/[^/]*$/, '');
  return `${window.location.origin}${normalizedPath}#share=${token}`;
}

export function readShareTokenFromHash(): string | null {
  const hash = window.location.hash || '';
  if (!hash.startsWith('#share=')) return null;
  const token = hash.slice('#share='.length).trim();
  return token || null;
}

export function clearShareHash(): void {
  if (window.location.hash.startsWith('#share=')) {
    window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`);
  }
}
