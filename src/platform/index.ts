import { Capacitor } from '@capacitor/core';
import { AndroidSecurityAdapter } from './androidSecurityAdapter';
import { WebFallbackAdapter } from './webFallbackAdapter';
import type { NativeSecurityAdapter } from './types';

let cachedAdapter: NativeSecurityAdapter | null = null;

export function getSecurityAdapter(): NativeSecurityAdapter {
  if (!cachedAdapter) {
    cachedAdapter =
      Capacitor.isNativePlatform() && Capacitor.getPlatform() === 'android'
        ? new AndroidSecurityAdapter()
        : new WebFallbackAdapter();
  }
  return cachedAdapter;
}

export * from './types';
