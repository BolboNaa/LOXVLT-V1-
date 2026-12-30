export interface BiometricStatus {
  available: boolean;
  strongBiometric: boolean;
  hasDeviceCredential: boolean;
  hasStrongBox: boolean;
  reason?: string;
}

export interface KeystoreWrapResult {
  ciphertext: string; // base64url
  iv: string;         // base64url
  invalidated?: boolean;
}

export interface KeystoreUnwrapResult {
  dekBase64: string;
  invalidated?: boolean;
  cancelled?: boolean;
}

export interface NativeSecurityAdapter {
  readonly platform: 'android' | 'web';
  getBiometricStatus(): Promise<BiometricStatus>;
  generateDeviceKey(alias: string, requireBiometric: boolean): Promise<boolean>;
  wrapDekWithKeystore(params: {
    alias: string;
    dekBase64: string;
    aadBase64: string;
    promptTitle: string;
    promptSubtitle: string;
    requireBiometric: boolean;
  }): Promise<KeystoreWrapResult>;
  unwrapDekWithKeystore(params: {
    alias: string;
    ciphertext: string;
    iv: string;
    aadBase64: string;
    promptTitle: string;
    promptSubtitle: string;
    requireBiometric: boolean;
  }): Promise<KeystoreUnwrapResult>;
  deleteDeviceKey(alias: string): Promise<void>;
  generatePairingKeypair(alias: string): Promise<string>; // returns base64url SPKI public key
  unwrapPairingEnvelope(params: {
    alias: string;
    peerPublicKeySpki: string;
    saltBase64: string;
    info: string;
    aadBase64: string;
    ciphertext: string;
    iv: string;
  }): Promise<string>; // returns unwrapped DEK base64url (shared secret stays native)
  setSecureScreen(enabled: boolean): Promise<void>;
  copySensitiveText(text: string, clearAfterSeconds: number): Promise<void>;
  clearClipboard(): Promise<void>;
  getDeviceName(): Promise<string>;
}
