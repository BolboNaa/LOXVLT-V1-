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

const WORKER_READY_TIMEOUT_MS = 4000;
const WORKER_COMPUTE_TIMEOUT_MS = 12000;
const DIRECT_COMPUTE_TIMEOUT_MS = 15000;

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

function withTimeout<T>(promise: Promise<T>, ms: number, code: string, message: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = globalThis.setTimeout(() => reject(new SecurityError(code, message)), ms);
    promise.then(
      (value) => {
        globalThis.clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        globalThis.clearTimeout(timer);
        reject(err);
      }
    );
  });
}

async function runArgon2InWorker(
  password: string,
  salt: Uint8Array,
  params: Argon2Params
): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    let worker: Worker;
    try {
      worker = new Worker(new URL('./argon2Worker.ts', import.meta.url), {
        type: 'module',
      });
    } catch (err) {
      reject(new SecurityError('KDF_WORKER_INIT', err instanceof Error ? err.message : 'Worker unavailable.'));
      return;
    }

    const reqId = 1;
    const saltCopy = new Uint8Array(salt);
    let settled = false;
    let readyTimer: ReturnType<typeof globalThis.setTimeout> | null = null;
    let computeTimer: ReturnType<typeof globalThis.setTimeout> | null = null;

    const cleanup = () => {
      if (readyTimer !== null) {
        globalThis.clearTimeout(readyTimer);
        readyTimer = null;
      }
      if (computeTimer !== null) {
        globalThis.clearTimeout(computeTimer);
        computeTimer = null;
      }
      worker.onmessage = null;
      worker.onerror = null;
      worker.onmessageerror = null;
      worker.terminate();
      zeroBytes(saltCopy);
    };

    const fail = (code: string, message: string) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new SecurityError(code, message));
    };

    // Fail fast if mobile browser/WebView refuses to load module worker
    readyTimer = globalThis.setTimeout(() => {
      fail('KDF_WORKER_TIMEOUT', 'Argon2id worker did not initialize in time.');
    }, WORKER_READY_TIMEOUT_MS);

    worker.onmessage = (
      event: MessageEvent<{ id: number; ready?: boolean; ok?: boolean; derived?: Uint8Array; error?: string }>
    ) => {
      if (event.data?.ready && event.data.id === 0) {
        if (readyTimer !== null) {
          globalThis.clearTimeout(readyTimer);
          readyTimer = null;
        }
        return;
      }
      if (event.data?.id !== reqId || settled) return;
      settled = true;
      cleanup();
      if (event.data.ok && event.data.derived) {
        resolve(event.data.derived instanceof Uint8Array ? event.data.derived : new Uint8Array(event.data.derived));
      } else {
        reject(new SecurityError('KDF_FAILED', event.data.error ?? 'Argon2id worker failed.'));
      }
    };

    worker.onerror = (err) => {
      fail('KDF_WORKER_ERROR', err.message || 'Argon2id worker error.');
    };

    worker.onmessageerror = () => {
      fail('KDF_WORKER_MESSAGE_ERROR', 'Argon2id worker returned an unreadable message.');
    };

    computeTimer = globalThis.setTimeout(() => {
      fail('KDF_WORKER_TIMEOUT', 'Argon2id key derivation timed out in worker.');
    }, WORKER_COMPUTE_TIMEOUT_MS);

    try {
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
    } catch (err) {
      fail('KDF_WORKER_POST_ERROR', err instanceof Error ? err.message : 'Unable to send job to worker.');
    }
  });
}

async function runArgon2Direct(
  password: string,
  salt: Uint8Array,
  params: Argon2Params
): Promise<Uint8Array> {
  // Yield one frame so any button/loading state paints before WASM runs on main thread
  await new Promise((r) => globalThis.setTimeout(r, 16));
  const derived = await withTimeout(
    argon2id({
      password,
      salt,
      parallelism: params.parallelism,
      iterations: params.iterations,
      memorySize: params.memoryKiB,
      hashLength: params.hashBytes,
      outputType: 'binary',
    }),
    DIRECT_COMPUTE_TIMEOUT_MS,
    'KDF_TIMEOUT',
    'Argon2id key derivation timed out on this device.'
  );
  return new Uint8Array(derived);
}

/**
 * Derive a 256-bit Key Encryption Key (KEK_master) using exact stored parameters.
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
    if (typeof Worker !== 'undefined') {
      try {
        return await runArgon2InWorker(masterPassword, salt, params);
      } catch {
        // Worker unavailable, timed out, or failed — fall back cleanly to direct WASM
      }
    }
    return await runArgon2Direct(masterPassword, salt, params);
  } finally {
    zeroBytes(salt);
  }
}

/**
 * Derive a KEK for a NEW vault or master password rotation.
 * Tries DEFAULT_ARGON2_PARAMS (64 MiB) first; if the device runs out of WASM memory
 * or times out, cleanly retries with CONSTRAINED_ARGON2_PARAMS (19 MiB OWASP minimum)
 * and returns the exact parameters used so vaults.kdf_parameters stays authoritative.
 */
export async function deriveMasterKekForNewVault(
  masterPassword: string,
  saltBase64Url: string,
  preferredParams?: Argon2Params
): Promise<{ kekBytes: Uint8Array; usedParams: Argon2Params }> {
  const primary = preferredParams ?? DEFAULT_ARGON2_PARAMS;
  try {
    const kekBytes = await deriveMasterKek(masterPassword, saltBase64Url, primary);
    return { kekBytes, usedParams: primary };
  } catch {
    if (primary.memoryKiB <= CONSTRAINED_ARGON2_PARAMS.memoryKiB) {
      throw new SecurityError(
        'KDF_FAILED',
        'Unable to derive encryption key on this device. Please refresh and try again.'
      );
    }
    const fallback = { ...CONSTRAINED_ARGON2_PARAMS };
    const kekBytes = await deriveMasterKek(masterPassword, saltBase64Url, fallback);
    return { kekBytes, usedParams: fallback };
  }
}

export function getRecommendedArgon2Params(): Argon2Params {
  return { ...DEFAULT_ARGON2_PARAMS };
}

export function getConstrainedArgon2Params(): Argon2Params {
  return { ...CONSTRAINED_ARGON2_PARAMS };
}
