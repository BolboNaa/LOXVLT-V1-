import { registerPlugin } from '@capacitor/core';
import type {
  BiometricStatus,
  KeystoreUnwrapResult,
  KeystoreWrapResult,
  NativeSecurityAdapter,
} from './types';

interface LoxvltSecurityPluginInterface {
  getBiometricStatus(): Promise<BiometricStatus>;
  generateDeviceKey(options: { alias: string; requireBiometric: boolean }): Promise<{ ok: boolean }>;
  wrapDekWithKeystore(options: {
    alias: string;
    dekBase64: string;
    aadBase64: string;
    promptTitle: string;
    promptSubtitle: string;
    requireBiometric: boolean;
  }): Promise<KeystoreWrapResult>;
  unwrapDekWithKeystore(options: {
    alias: string;
    ciphertext: string;
    iv: string;
    aadBase64: string;
    promptTitle: string;
    promptSubtitle: string;
    requireBiometric: boolean;
  }): Promise<KeystoreUnwrapResult>;
  deleteDeviceKey(options: { alias: string }): Promise<void>;
  generatePairingKeypair(options: { alias: string }): Promise<{ publicKeySpki: string }>;
  unwrapPairingEnvelope(options: {
    alias: string;
    peerPublicKeySpki: string;
    saltBase64: string;
    info: string;
    aadBase64: string;
    ciphertext: string;
    iv: string;
  }): Promise<{ dekBase64: string }>;
  setSecureScreen(options: { enabled: boolean }): Promise<void>;
  copySensitiveText(options: { text: string; clearAfterSeconds: number }): Promise<void>;
  clearClipboard(): Promise<void>;
  getDeviceName(): Promise<{ name: string }>;
}

const LoxvltSecurity = registerPlugin<LoxvltSecurityPluginInterface>('LoxvltSecurity');

export class AndroidSecurityAdapter implements NativeSecurityAdapter {
  readonly platform = 'android' as const;

  getBiometricStatus(): Promise<BiometricStatus> {
    return LoxvltSecurity.getBiometricStatus();
  }

  async generateDeviceKey(alias: string, requireBiometric: boolean): Promise<boolean> {
    const res = await LoxvltSecurity.generateDeviceKey({ alias, requireBiometric });
    return res.ok;
  }

  wrapDekWithKeystore(params: {
    alias: string;
    dekBase64: string;
    aadBase64: string;
    promptTitle: string;
    promptSubtitle: string;
    requireBiometric: boolean;
  }): Promise<KeystoreWrapResult> {
    return LoxvltSecurity.wrapDekWithKeystore(params);
  }

  unwrapDekWithKeystore(params: {
    alias: string;
    ciphertext: string;
    iv: string;
    aadBase64: string;
    promptTitle: string;
    promptSubtitle: string;
    requireBiometric: boolean;
  }): Promise<KeystoreUnwrapResult> {
    return LoxvltSecurity.unwrapDekWithKeystore(params);
  }

  deleteDeviceKey(alias: string): Promise<void> {
    return LoxvltSecurity.deleteDeviceKey({ alias });
  }

  async generatePairingKeypair(alias: string): Promise<string> {
    const res = await LoxvltSecurity.generatePairingKeypair({ alias });
    return res.publicKeySpki;
  }

  async unwrapPairingEnvelope(params: {
    alias: string;
    peerPublicKeySpki: string;
    saltBase64: string;
    info: string;
    aadBase64: string;
    ciphertext: string;
    iv: string;
  }): Promise<string> {
    const res = await LoxvltSecurity.unwrapPairingEnvelope(params);
    return res.dekBase64;
  }

  setSecureScreen(enabled: boolean): Promise<void> {
    return LoxvltSecurity.setSecureScreen({ enabled });
  }

  copySensitiveText(text: string, clearAfterSeconds: number): Promise<void> {
    return LoxvltSecurity.copySensitiveText({ text, clearAfterSeconds });
  }

  clearClipboard(): Promise<void> {
    return LoxvltSecurity.clearClipboard();
  }

  async getDeviceName(): Promise<string> {
    const res = await LoxvltSecurity.getDeviceName();
    return res.name;
  }
}
