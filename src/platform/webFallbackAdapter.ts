import type {
  BiometricStatus,
  KeystoreUnwrapResult,
  KeystoreWrapResult,
  NativeSecurityAdapter,
} from './types';

/**
 * Explicit Web/Desktop Phase 2 fallback adapter.
 * NEVER weakens Android Keystore security; hardware-backed biometrics report unavailable
 * in browser environments so users unlock with their Argon2id Master Password.
 */
export class WebFallbackAdapter implements NativeSecurityAdapter {
  readonly platform = 'web' as const;
  private clearTimer: number | null = null;
  private lastCopied = '';

  async getBiometricStatus(): Promise<BiometricStatus> {
    return {
      available: false,
      strongBiometric: false,
      hasDeviceCredential: false,
      hasStrongBox: false,
      reason: 'Hardware-backed Android Keystore biometrics are available in the Android app.',
    };
  }

  async generateDeviceKey(): Promise<boolean> {
    return false;
  }

  async wrapDekWithKeystore(): Promise<KeystoreWrapResult> {
    throw new Error('Android Keystore is unavailable in browser preview mode.');
  }

  async unwrapDekWithKeystore(): Promise<KeystoreUnwrapResult> {
    throw new Error('Android Keystore is unavailable in browser preview mode.');
  }

  async deleteDeviceKey(): Promise<void> {
    // no-op on web
  }

  async generatePairingKeypair(): Promise<string> {
    throw new Error('Native Keystore ECDH pairing requires the Android app.');
  }

  async unwrapPairingEnvelope(): Promise<string> {
    throw new Error('Native Keystore ECDH pairing requires the Android app.');
  }

  async setSecureScreen(): Promise<void> {
    // FLAG_SECURE is enforced natively on Android
  }

  async copySensitiveText(text: string, clearAfterSeconds: number): Promise<void> {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    this.lastCopied = text;

    if (this.clearTimer !== null) {
      window.clearTimeout(this.clearTimer);
      this.clearTimer = null;
    }
    if (clearAfterSeconds > 0) {
      this.clearTimer = window.setTimeout(() => {
        void this.clearClipboard();
      }, clearAfterSeconds * 1000);
    }
  }

  async clearClipboard(): Promise<void> {
    if (this.clearTimer !== null) {
      window.clearTimeout(this.clearTimer);
      this.clearTimer = null;
    }
    try {
      if (navigator.clipboard?.readText && navigator.clipboard?.writeText) {
        const current = await navigator.clipboard.readText().catch(() => this.lastCopied);
        if (current === this.lastCopied) {
          await navigator.clipboard.writeText('');
        }
      } else if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText('');
      }
    } catch {
      // Browser may deny clipboard access when unfocused
    }
    this.lastCopied = '';
  }

  async getDeviceName(): Promise<string> {
    const ua = navigator.userAgent;
    if (/Android/i.test(ua)) return 'Android Browser';
    if (/iPhone|iPad/i.test(ua)) return 'iOS Browser';
    if (/Mac/i.test(ua)) return 'macOS Browser';
    if (/Windows/i.test(ua)) return 'Windows Browser';
    return 'Web Browser';
  }
}
