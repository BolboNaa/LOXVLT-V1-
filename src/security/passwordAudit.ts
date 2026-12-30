/**
 * Local password hygiene audit, Security Score calculation, and optional
 * privacy-preserving HIBP k-anonymity range check.
 *
 * ZERO plaintext passwords ever leave the device.
 */
import type { CredentialRecord } from './securityTypes';
import { sha1HexUpper } from './cryptoEngine';

export interface PasswordHealth {
  weakIds: string[];
  reusedGroups: string[][];
  oldIds: string[]; // older than 180 days
  score: number; // 0–100
  checksPassed: number;
  totalChecks: number;
  recommendations: Array<{
    id: string;
    severity: 'high' | 'medium' | 'info';
    title: string;
    description: string;
  }>;
}

const COMMON_PASSWORD_PATTERNS = [
  'password', 'passw0rd', 'p@ssword', 'qwerty', 'asdfgh', 'zxcvbn', '123456',
  '654321', 'letmein', 'welcome', 'admin', 'monkey', 'dragon', 'master', 'shadow',
  'iloveyou', 'trustno1', 'sunshine', 'princess', 'football', 'india', 'login',
  'superman', 'batman', 'secret', 'default', 'changeme', 'abc123',
];

function hasSequentialRun(str: string, minRun = 4): boolean {
  const lower = str.toLowerCase();
  let asc = 1;
  let desc = 1;
  for (let i = 1; i < lower.length; i++) {
    const prev = lower.charCodeAt(i - 1);
    const curr = lower.charCodeAt(i);
    if (curr === prev + 1) {
      asc++;
      desc = 1;
    } else if (curr === prev - 1) {
      desc++;
      asc = 1;
    } else {
      asc = 1;
      desc = 1;
    }
    if (asc >= minRun || desc >= minRun) return true;
  }
  return false;
}

export function estimatePasswordStrength(password: string): {
  score: number; // 0–4
  label: 'Weak' | 'Fair' | 'Strong' | 'Very Strong';
} {
  if (!password) return { score: 1, label: 'Weak' };
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/\d/.test(password)) pool += 10;
  if (/[^A-Za-z0-9]/.test(password)) pool += 28;

  // Use unique character diversity so "aaaaaaaaaa" does not score as high entropy
  const uniqueCount = new Set(password).size;
  const effectiveLength = Math.min(password.length, uniqueCount + (password.length - uniqueCount) * 0.35);
  let entropy = effectiveLength * Math.log2(Math.max(1, pool));

  const lower = password.toLowerCase();
  if (COMMON_PASSWORD_PATTERNS.some((p) => lower.includes(p))) {
    entropy -= 32;
  }
  if (/(.)\1{2,}/.test(password)) {
    entropy -= 14;
  }
  if (hasSequentialRun(password, 4)) {
    entropy -= 14;
  }
  if (/(19\d\d|20[0-3]\d)/.test(password)) {
    entropy -= 8;
  }

  if (entropy >= 75 && password.length >= 12) return { score: 4, label: 'Very Strong' };
  if (entropy >= 55 && password.length >= 10) return { score: 3, label: 'Strong' };
  if (entropy >= 38 && password.length >= 8) return { score: 2, label: 'Fair' };
  return { score: 1, label: 'Weak' };
}

export function computeSecurityAudit(params: {
  credentials: CredentialRecord[];
  biometricEnabled: boolean;
  recoveryVerified: boolean;
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  trustedDeviceCount: number;
}): PasswordHealth {
  const active = params.credentials.filter((c) => !c.isDeleted);
  const weakIds: string[] = [];
  const oldIds: string[] = [];
  const byPassword = new Map<string, string[]>();
  const nowMs = Date.now();
  const sixMonthsMs = 180 * 24 * 60 * 60 * 1000;

  for (const rec of active) {
    const pwd = rec.data.password;
    const est = estimatePasswordStrength(pwd);
    if (est.score <= 1) weakIds.push(rec.id);

    const changedMs = Date.parse(rec.data.lastPasswordChangedAt || rec.data.createdAt);
    if (!Number.isNaN(changedMs) && nowMs - changedMs > sixMonthsMs) {
      oldIds.push(rec.id);
    }

    const group = byPassword.get(pwd) ?? [];
    group.push(rec.id);
    byPassword.set(pwd, group);
  }

  const reusedGroups = Array.from(byPassword.values()).filter((g) => g.length > 1);
  const reusedCount = reusedGroups.reduce((acc, g) => acc + g.length, 0);

  const checks: Array<{ ok: boolean; weight: number }> = [
    { ok: true, weight: 25 }, // Master password + Argon2id + AES-256-GCM active
    { ok: params.recoveryVerified, weight: 20 },
    { ok: params.biometricEnabled, weight: 10 },
    { ok: params.autoLockMinutes >= 0 && params.autoLockMinutes <= 5, weight: 10 },
    { ok: params.clipboardClearSeconds > 0 && params.clipboardClearSeconds <= 60, weight: 5 },
    { ok: weakIds.length === 0, weight: 15 },
    { ok: reusedCount === 0, weight: 10 },
    { ok: oldIds.length === 0, weight: 5 },
  ];

  const totalWeight = checks.reduce((sum, c) => sum + c.weight, 0);
  const earned = checks.reduce((sum, c) => sum + (c.ok ? c.weight : 0), 0);
  const score = Math.round((earned / totalWeight) * 100);
  const checksPassed = checks.filter((c) => c.ok).length;

  const recommendations: PasswordHealth['recommendations'] = [];
  if (!params.recoveryVerified) {
    recommendations.push({
      id: 'rec-key',
      severity: 'high',
      title: 'Set up & verify your Recovery Key',
      description: 'Without an offline Recovery Key, losing your master password permanently locks your vault.',
    });
  }
  if (weakIds.length > 0) {
    recommendations.push({
      id: 'weak-pwds',
      severity: 'high',
      title: `${weakIds.length} weak password${weakIds.length > 1 ? 's' : ''} detected`,
      description: 'Replace short or predictable passwords using the CSPRNG Generator.',
    });
  }
  if (reusedCount > 0) {
    recommendations.push({
      id: 'reused-pwds',
      severity: 'high',
      title: `${reusedCount} accounts share reused passwords`,
      description: 'Unique passwords stop one breach from compromising multiple accounts.',
    });
  }
  if (oldIds.length > 0) {
    recommendations.push({
      id: 'old-pwds',
      severity: 'medium',
      title: `${oldIds.length} password${oldIds.length > 1 ? 's' : ''} older than 180 days`,
      description: 'Review important banking, email, and work credentials for rotation.',
    });
  }
  if (!params.biometricEnabled) {
    recommendations.push({
      id: 'bio',
      severity: 'info',
      title: 'Enable biometric unlock',
      description: 'Protect the local device key with Android Keystore and BiometricPrompt.',
    });
  }
  if (params.autoLockMinutes > 5) {
    recommendations.push({
      id: 'autolock',
      severity: 'info',
      title: 'Shorten auto-lock timer',
      description: 'Setting auto-lock to 2 minutes or immediate reduces exposure on unlocked phones.',
    });
  }

  return {
    weakIds,
    reusedGroups,
    oldIds,
    score,
    checksPassed,
    totalChecks: checks.length,
    recommendations,
  };
}

/**
 * Privacy-preserving Have I Been Pwned k-anonymity check.
 * Sends ONLY the first 5 uppercase hex chars of SHA-1(password) to api.pwnedpasswords.com.
 * Returns the breach occurrence count (0 = not found).
 */
export async function checkPasswordBreachKAnonymity(password: string): Promise<number> {
  const fullHash = await sha1HexUpper(password);
  const prefix = fullHash.slice(0, 5);
  const suffix = fullHash.slice(5);

  const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
    method: 'GET',
    headers: { 'Add-Padding': 'true' },
  });
  if (!response.ok) {
    throw new Error(`Breach check request failed (HTTP ${response.status}).`);
  }
  const text = await response.text();
  for (const line of text.split(/\r?\n/)) {
    const [candidateSuffix, countStr] = line.split(':');
    if (candidateSuffix?.trim().toUpperCase() === suffix) {
      return Number.parseInt(countStr?.trim() ?? '0', 10) || 0;
    }
  }
  return 0;
}
