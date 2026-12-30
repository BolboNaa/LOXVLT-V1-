/**
 * Master Password KEK derivation via RFC 9106 Argon2id.
 *
 * Dual-engine strategy (bit-for-bit identical output):
 *   1. Web Worker running hash-wasm (fastest, off the main thread).
 *   2. Pure-JS cooperative argon2idAsync from @noble/hashes/argon2.js
 *      (works even when Android Custom Tabs/WebViews block WASM or Workers,
 *       and yields to the event loop so the UI & timeouts never freeze).
 *
 * NEVER calls synchronous WASM on the main thread.
 * Never stores, logs, or transmits the master password or derived KEK.
 */
import { argon2idAsync } from '@noble/hashes/argon2.js';
import {
  CONSTRAINED_ARGON2_PARAMS,
  DEFAULT_ARGON2_PARAMS,
  KDF_SALT_BYTES,
  SecurityError,
  type Argon2Params,
} from './securityTypes';
import { base64UrlToBytes, bytesToBase64Url, randomBytes, utf8ToBytes } from './cryptoEngine';
import { zeroBytes } from './secureMemory';

const WORKER_READY_TIMEOUT_MS = 2500;
const WORKER_COMPUTE_TIMEOUT_MS = 4500;
const JS_ASYNC_TIMEOUT_MS = 20000;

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

function isMobileOrConstrainedDevice(): boolean {
  if (typeof navigator === 'undefined') return false;
  const mem = (navigator as Navigator & { deviceMemory?: number }).deviceMemory;
  if (typeof mem === 'number' && mem <= 4) return true;
  if (/Android|iPhone|iPad|Mobile/i.test(navigator.userAgent)) return true;
  if (typeof window !== 'undefined' && window.matchMedia?.('(pointer: coarse)').matches) return true;
  return false;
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
      try {
        worker.terminate();
      } catch {
        // Ignore terminate errors on closed workers
      }
      if (saltCopy.byteLength > 0) {
        zeroBytes(saltCopy);
      }
    };

    const fail = (code: string, message: string) => {
      if (settled) return;
      settled = true;
      try {
        cleanup();
      } finally {
        reject(new SecurityError(code, message));
      }
    };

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
      try {
        cleanup();
      } finally {
        if (event.data.ok && event.data.derived) {
          resolve(event.data.derived instanceof Uint8Array ? event.data.derived : new Uint8Array(event.data.derived));
        } else {
          reject(new SecurityError('KDF_FAILED', event.data.error ?? 'Argon2id worker failed.'));
        }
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

/**
 * Pure-JS cooperative RFC 9106 Argon2id fallback (zero WASM, zero main-thread freeze).
 * Produces bit-for-bit identical output to hash-wasm for the same parameters.
 */
async function runArgon2PureJsAsync(
  password: string,
  salt: Uint8Array,
  params: Argon2Params
): Promise<Uint8Array> {
  const pwBytes = utf8ToBytes(password);
  try {
    const derived = await withTimeout(
      argon2idAsync(pwBytes, salt, {
        m: params.memoryKiB,
        t: params.iterations,
        p: params.parallelism,
        dkLen: params.hashBytes,
        version: params.version,
        maxmem: 2 ** 32 - 1,
        asyncTick: 5,
      }),
      JS_ASYNC_TIMEOUT_MS,
      'KDF_TIMEOUT',
      'Argon2id key derivation timed out on this device.'
    );
    return new Uint8Array(derived);
  } finally {
    zeroBytes(pwBytes);
  }
}

/**
 * Derive a 256-bit Key Encryption Key (KEK_master) using exact stored parameters.
 * Caller MUST call zeroBytes() on the returned Uint8Array once imported/used.
 */
export async function deriveMasterKek(
  masterPassword: string,
  saltBase64Url: string,
  params: Argon2Params = DEFAULT_ARGON2_PARAMS,
  onProgress?: (label: string) => void
): Promise<Uint8Array> {
  if (!masterPassword) {
    throw new SecurityError('EMPTY_MASTER_PASSWORD', 'Master password cannot be empty.');
  }
  if (params.algorithm !== 'argon2id') {
    throw new SecurityError('UNSUPPORTED_KDF', `Unsupported KDF algorithm: ${params.algorithm}`);
  }
  if (params.version !== 19) {
    throw new SecurityError('UNSUPPORTED_KDF', `Unsupported Argon2id version: ${params.version}`);
  }
  if (
    !Number.isInteger(params.memoryKiB) ||
    params.memoryKiB < CONSTRAINED_ARGON2_PARAMS.memoryKiB
  ) {
    throw new SecurityError('WEAK_KDF_PARAMS', 'Argon2id memory parameter below OWASP minimum.');
  }
  if (params.memoryKiB > 262_144) {
    throw new SecurityError('UNSAFE_KDF_PARAMS', 'Argon2id memory parameter exceeds safe limit.');
  }
  if (!Number.isInteger(params.iterations) || params.iterations < 2 || params.iterations > 16) {
    throw new SecurityError(
      'UNSAFE_KDF_PARAMS',
      'Argon2id iteration count is outside safe bounds (2–16).'
    );
  }
  if (!Number.isInteger(params.parallelism) || params.parallelism < 1 || params.parallelism > 4) {
    throw new SecurityError(
      'UNSAFE_KDF_PARAMS',
      'Argon2id parallelism is outside safe bounds (1–4).'
    );
  }
  if (!Number.isInteger(params.hashBytes) || params.hashBytes !== 32) {
    throw new SecurityError('UNSAFE_KDF_PARAMS', 'Argon2id output length must be 32 bytes.');
  }
  if (!Number.isInteger(params.saltBytes) || params.saltBytes !== KDF_SALT_BYTES) {
    throw new SecurityError(
      'UNSAFE_KDF_PARAMS',
      `Argon2id saltBytes must be exactly ${KDF_SALT_BYTES} bytes.`
    );
  }

  const salt = base64UrlToBytes(saltBase64Url);
  if (salt.byteLength !== KDF_SALT_BYTES) {
    zeroBytes(salt);
    throw new SecurityError(
      'INVALID_KDF_SALT',
      `Stored Argon2id salt must decode to exactly ${KDF_SALT_BYTES} bytes.`
    );
  }
  try {
    if (!isMobileOrConstrainedDevice() && typeof Worker !== 'undefined') {
      try {
        onProgress?.('Deriving key (worker)…');
        return await runArgon2InWorker(masterPassword, salt, params);
      } catch {
        // Fall through cleanly to cooperative pure-JS Argon2id
      }
    }
    onProgress?.('Securing password key…');
    return await runArgon2PureJsAsync(masterPassword, salt, params);
  } finally {
    zeroBytes(salt);
  }
}

/**
 * Derive a KEK for a NEW vault or master password rotation.
 * Mobile/touch devices go straight to audited pure-JS argon2idAsync (19 MiB OWASP minimum,
 * zero Web Worker / WebAssembly issues). Desktop tries fast Worker first.
 */
export async function deriveMasterKekForNewVault(
  masterPassword: string,
  saltBase64Url: string,
  preferredParams?: Argon2Params,
  onProgress?: (label: string) => void
): Promise<{ kekBytes: Uint8Array; usedParams: Argon2Params }> {
  const salt = base64UrlToBytes(saltBase64Url);
  if (salt.byteLength !== KDF_SALT_BYTES) {
    zeroBytes(salt);
    throw new SecurityError(
      'INVALID_KDF_SALT',
      `Argon2id salt must decode to exactly ${KDF_SALT_BYTES} bytes.`
    );
  }
  try {
    const mobile = isMobileOrConstrainedDevice();
    const startParams = preferredParams
      ? preferredParams
      : mobile
        ? { ...CONSTRAINED_ARGON2_PARAMS }
        : { ...DEFAULT_ARGON2_PARAMS };

    // On mobile phones, skip Web Worker / WASM completely and run pure-JS argon2idAsync directly
    if (mobile) {
      const mobileParams =
        startParams.memoryKiB > CONSTRAINED_ARGON2_PARAMS.memoryKiB
          ? { ...CONSTRAINED_ARGON2_PARAMS }
          : startParams;
      onProgress?.('Securing master password…');
      const kekBytes = await runArgon2PureJsAsync(masterPassword, salt, mobileParams);
      return { kekBytes, usedParams: mobileParams };
    }

    const workerCandidates: Argon2Params[] =
      startParams.memoryKiB > CONSTRAINED_ARGON2_PARAMS.memoryKiB
        ? [startParams, { ...CONSTRAINED_ARGON2_PARAMS }]
        : [startParams];

    if (typeof Worker !== 'undefined') {
      for (const candidate of workerCandidates) {
        try {
          onProgress?.(`Securing master password (${Math.round(candidate.memoryKiB / 1024)}MB)…`);
          const kekBytes = await runArgon2InWorker(masterPassword, salt, candidate);
          return { kekBytes, usedParams: candidate };
        } catch {
          // Try next candidate or cooperative pure-JS fallback
        }
      }
    }

    // Cooperative pure-JS fallback (never blocks UI, zero WASM requirement)
    const fallbackParams =
      startParams.memoryKiB > CONSTRAINED_ARGON2_PARAMS.memoryKiB
        ? { ...CONSTRAINED_ARGON2_PARAMS }
        : startParams;

    onProgress?.('Securing master password (JS)…');
    const kekBytes = await runArgon2PureJsAsync(masterPassword, salt, fallbackParams);
    return { kekBytes, usedParams: fallbackParams };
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
