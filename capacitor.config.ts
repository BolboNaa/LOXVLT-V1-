import type { CapacitorConfig } from '@capacitor/cli';

const config: CapacitorConfig = {
  appId: 'com.loxvlt.app',
  appName: 'LOXVLT',
  webDir: 'dist',
  backgroundColor: '#0B0E17',
  android: {
    allowMixedContent: false,
    captureInput: true,
    webContentsDebuggingEnabled: false,
  },
  plugins: {
    StatusBar: {
      style: 'DARK',
      backgroundColor: '#0B0E17',
    },
  },
};

export default config;
