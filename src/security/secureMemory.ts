/**
 * Best-effort memory hygiene, timing-safe comparison, and UI-only password masking.
 *
 * NOTE: JavaScript strings are immutable and cannot be reliably zeroized.
 * Sensitive binary keys/buffers MUST be kept in Uint8Array and cleared with zeroBytes()
 * as soon as they are no longer needed, and plaintext string lifetime minimized.
 */

export function zeroBytes(buf: Uint8Array | null | undefined): void {
  if (!buf || buf.byteLength === 0) return;
  try {
    buf.fill(0);
  } catch {
    // Buffer may already be detached after postMessage transfer
  }
}

/**
 * Constant-time equality check for equal-length byte arrays.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Deterministic UI-only password masking preview.
 * Keeps first character, last character, and optionally 1–2 subtle middle anchor chars
 * visible (e.g. "Hijibiji$1234" -> "H*****j*$1**4").
 *
 * This is strictly for shoulder-surfing reduction in UI — NEVER store masked output.
 */
export function maskPassword(password: string, showMiddleAnchors = true): string {
  if (!password) return '';
  const len = password.length;
  if (len <= 2) return '*'.repeat(len);
  if (len <= 4) {
    return `${password[0]}${'*'.repeat(len - 2)}${password[len - 1]}`;
  }

  const chars = Array.from(password);
  const last = chars.length - 1;
  const visible = new Set<number>([0, last]);

  if (showMiddleAnchors && chars.length >= 8) {
    // Stable pseudo-anchor selection based purely on length (reveals ~2-3 chars, never secrets pattern)
    const mid = Math.floor(chars.length / 2);
    visible.add(mid);
    if (chars.length >= 12) {
      visible.add(Math.min(last - 2, mid + 2));
      visible.add(Math.min(last - 1, mid + 3));
    }
  }

  return chars.map((ch, idx) => (visible.has(idx) ? ch : '*')).join('');
}

/**
 * Mask password fully with bullets for minimal exposure (e.g. Home screen).
 */
export function bulletMask(length = 10): string {
  return '•'.repeat(Math.max(6, Math.min(length, 14)));
}
