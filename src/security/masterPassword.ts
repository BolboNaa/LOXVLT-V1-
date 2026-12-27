/**
 * Master Password KEK derivation via Argon2id (hash-wasm).
 * Never stores, logs, or transmits the master password or derived KEK.
 */
import { argon2id } from 'hash-wasm';
import {
  CONSTRAINED_ARGON2_PARAMS,
  DEFAULT_ARGON2_PARAMS,
  KDF_SALT_BYTES,
  SecurityError,
  type Argon2Params,
} from './securityTypes';
import { base64UrlToBytes, bytesToBase64Url, randomBytes } from './cryptoEngine';
import { zeroBytes } from './secureMemory';

export interface MasterPasswordStrength {
  score: number; // 0–4
  label: 'Too weak' | 'Weak' | 'Fair' | 'Strong' | 'Very strong';
  feedback: string[];
  meetsMinimum: boolean;
}

export function evaluateMasterPassword(password: string): MasterPasswordStrength {
  const feedback: string[] = [];
  if (password.length < 10) {
    feedback.push('Use at least 10 characters (14+ recommended).');
  }
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigit = /\d/.test(password);
  const hasSymbol = /[^A-Za-z0-9]/.test(password);
  const classes = [hasUpper, hasLower, hasDigit, hasSymbol].filter(Boolean).length;

  if (classes < 3) {
    feedback.push('Mix uppercase, lowercase, numbers, and symbols.');
  }
  if (/^(.)\1+$/.test(password) || /(12345|password|qwerty|loxvlt)/i.test(password)) {
    feedback.push('Avoid common words or repeated characters.');
  }

  let score = 0;
  if (password.length >= 10) score++;
  if (password.length >= 14) score++;
  if (classes >= 3) score++;
  if (classes === 4 && password.length >= 12) score++;
  if (feedback.some((f) => f.includes('common'))) score = Math.max(0, score - 2);

  const labels: MasterPasswordStrength['label'][] = [
    'Too weak',
    'Weak',
    'Fair',
    'Strong',
    'Very strong',
  ];

  return {
    score: Math.min(4, Math.max(0, score)),
    label: labels[Math.min(4, Math.max(0, score))],
    feedback,
    meetsMinimum: password.length >= 10 && !feedback.some((f) => f.includes('common')),
  };
}

export function generateKdfSalt(): string {
  return bytesToBase64Url(randomBytes(KDF_SALT_BYTES));
}

async function runArgon2InWorker(
  password: string,
  salt: Uint8Array,
  params: Argon2Params
): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL('./argon2Worker.ts', import.meta.url), {
      type: 'module',
    });
    const reqId = 1;
    const saltCopy = new Uint8Array(salt);

    const cleanup = () => {
      worker.terminate();
      zeroBytes(saltCopy);
    };

    worker.onmessage = (
      event: MessageEvent<{ id: number; ok: boolean; derived?: Uint8Array; error?: string }>
    ) => {
      if (event.data.id !== reqId) return;
      cleanup();
      if (event.data.ok && event.data.derived) {
        resolve(event.data.derived);
      } else {
        reject(new SecurityError('KDF_FAILED', event.data.error ?? 'Argon2id worker failed.'));
      }
    };

    worker.onerror = (err) => {
      cleanup();
      reject(new SecurityError('KDF_WORKER_ERROR', err.message || 'Argon2id worker error.'));
    };

    worker.postMessage(
      {
        id: reqId,
        password,
        salt: saltCopy,
        memorySize: params.memoryKiB,
        iterations: params.iterations,
        parallelism: params.parallelism,
        hashLength: params.hashBytes,
      },
      [saltCopy.buffer]
    );
  });
}

/**
 * Derive a 256-bit Key Encryption Key (KEK_master) from the user's master password.
 * Caller MUST call zeroBytes() on the returned Uint8Array once imported/used.
 */
export async function deriveMasterKek(
  masterPassword: string,
  saltBase64Url: string,
  params: Argon2Params = DEFAULT_ARGON2_PARAMS
): Promise<Uint8Array> {
  if (!masterPassword) {
    throw new SecurityError('EMPTY_MASTER_PASSWORD', 'Master password cannot be empty.');
  }
  if (params.algorithm !== 'argon2id') {
    throw new SecurityError('UNSUPPORTED_KDF', `Unsupported KDF algorithm: ${params.algorithm}`);
  }
  if (params.memoryKiB < CONSTRAINED_ARGON2_PARAMS.memoryKiB) {
    throw new SecurityError('WEAK_KDF_PARAMS', 'Argon2id memory parameter below OWASP minimum.');
  }

  const salt = base64UrlToBytes(saltBase64Url);
  try {
    // Use Web Worker in browsers so UI remains silky smooth
    if (typeof Worker !== 'undefined') {
      try {
        return await runArgon2InWorker(masterPassword, salt, params);
      } catch {
        // Graceful direct execution fallback if worker bundling is restricted
      }
    }

    const derived = await argon2id({
      password: masterPassword,
      salt,
      parallelism: params.parallelism,
      iterations: params.iterations,
      memorySize: params.memoryKiB,
      hashLength: params.hashBytes,
      outputType: 'binary',
    });
    return new Uint8Array(derived);
  } finally {
    zeroBytes(salt);
  }
}

export function getRecommendedArgon2Params(): Argon2Params {
  return { ...DEFAULT_ARGON2_PARAMS };
}

export function getConstrainedArgon2Params(): Argon2Params {
  return { ...CONSTRAINED_ARGON2_PARAMS };
}
