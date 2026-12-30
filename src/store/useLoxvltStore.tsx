import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import type { User } from '@supabase/supabase-js';
import { App as CapApp } from '@capacitor/app';
import { Capacitor } from '@capacitor/core';
import { StatusBar, Style } from '@capacitor/status-bar';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToHex,
  createDefaultCategories,
  decryptCategoryRecord,
  decryptCredentialRecord,
  decryptVaultMeta,
  deriveVaultSubKeys,
  encryptCategoryRecord,
  encryptCredentialRecord,
  encryptVaultMeta,
  generateUuid,
  initializeVaultKeyBundle,
  isRecoveryEnvelopeConfigured,
  rotateMasterPasswordWrap,
  sha256,
  unwrapDekWithMasterPassword,
  unwrapDekWithRecoveryKey,
  utf8ToBytes,
  wrapDekWithRecoveryKey,
  zeroBytes,
  type CategoryRecord,
  type CredentialPayload,
  type CredentialRecord,
  type DerivedSubKeys,
  type EncryptedDbRecord,
  type SharedCredentialItem,
  type SharedHistoryEntry,
  type VaultKeyBundle,
  type VaultMetaPayload,
} from '../security';
import { getSecurityAdapter, type BiometricStatus } from '../platform';
import {
  getCurrentSession,
  reauthenticateWithPassword,
  resendVerificationEmail,
  signInAccount,
  signOutAccount,
  signUpAccount,
} from '../services/authService';
import { getSupabase, isSupabaseConfigured } from '../services/supabase';
import {
  deleteLocalDeviceWrap,
  getAllEncryptedCategories,
  getAllEncryptedCredentials,
  getLocalDeviceWrap,
  loadLocalPreferences,
  saveLocalDeviceWrap,
  saveLocalPreferences,
  wipeAllLocalEncryptedCache,
  type LocalPreferences,
} from '../services/localCache';
import {
  createRemoteVaultBundle,
  fetchRemoteVaultBundle,
  saveAndQueueRecord,
  saveLocalOnlyRecord,
  synchronizeVault,
  updateRemoteMasterWrap,
  updateRemoteRecoveryWrap,
  updateRemoteVaultMeta,
} from '../services/syncService';
import {
  listTrustedDevices,
  registerCurrentDevice,
  requestRemoteAccountDeletion,
  revokeTrustedDevice,
  type TrustedDevice,
} from '../services/deviceService';

export type AppRoute = 'home' | 'vault' | 'security' | 'settings' | 'generator' | 'about';
export type AuthStage =
  | 'booting'
  | 'welcome'
  | 'login'
  | 'signup'
  | 'verify-email'
  | 'onboarding-master'
  | 'onboarding-recovery'
  | 'onboarding-biometric'
  | 'locked'
  | 'unlocked';

export interface ToastMessage {
  id: string;
  text: string;
  tone: 'info' | 'success' | 'error';
}

interface LoxvltContextValue {
  stage: AuthStage;
  setStage: (s: AuthStage) => void;
  route: AppRoute;
  navigate: (r: AppRoute) => void;
  user: User | null;
  pendingEmail: string;
  vaultBundle: VaultKeyBundle | null;
  recoveryConfigured: boolean;
  recoveryVerified: boolean;
  biometricStatus: BiometricStatus;
  hasLocalBiometricWrap: boolean;
  preferences: LocalPreferences;
  updatePreferences: (patch: Partial<LocalPreferences>) => void;
  credentials: CredentialRecord[];
  categories: CategoryRecord[];
  vaultMeta: VaultMetaPayload;
  trustedDevices: TrustedDevice[];
  syncing: boolean;
  online: boolean;
  lastError: string | null;
  clearError: () => void;
  toast: ToastMessage | null;
  showToast: (text: string, tone?: ToastMessage['tone']) => void;
  // Auth
  handleSignUp: (email: string, password: string, displayName: string) => Promise<void>;
  handleSignIn: (email: string, password: string) => Promise<void>;
  handleResendVerification: () => Promise<void>;
  handleSignOut: () => Promise<void>;
  // Onboarding & Unlock
  pendingRecoveryPhrase: string;
  completeMasterPasswordStep: (
    masterPassword: string,
    onProgress?: (label: string) => void
  ) => Promise<void>;
  completeRecoverySetup: (verified: boolean, onProgress?: (label: string) => void) => Promise<void>;
  setupBiometricUnlock: () => Promise<boolean>;
  skipBiometricSetup: () => void;
  unlockWithMasterPassword: (
    masterPassword: string,
    onProgress?: (label: string) => void
  ) => Promise<void>;
  unlockWithRecoveryPhrase: (
    secret: string,
    onProgress?: (label: string) => void
  ) => Promise<void>;
  unlockWithBiometrics: () => Promise<boolean>;
  verifyBiometricsForReveal: () => Promise<'ok' | 'cancelled' | 'invalidated' | 'unavailable'>;
  lockVault: () => void;
  // Vault CRUD
  saveCredential: (
    existing: CredentialRecord | null,
    payload: Omit<CredentialPayload, 'schemaVersion' | 'createdAt' | 'updatedAt'> & {
      lastPasswordChangedAt?: string;
    }
  ) => Promise<CredentialRecord>;
  deleteCredential: (record: CredentialRecord) => Promise<void>;
  toggleFavourite: (record: CredentialRecord) => Promise<void>;
  markCredentialAccessed: (record: CredentialRecord) => Promise<void>;
  saveCategory: (existing: CategoryRecord | null, name: string, icon: string) => Promise<void>;
  deleteCustomCategory: (category: CategoryRecord) => Promise<void>;
  saveFavoritePhrase: (phrase: string) => Promise<void>;
  recordSharedHistoryEntry: (
    entry: Omit<SharedHistoryEntry, 'id' | 'sharedAt'>
  ) => Promise<void>;
  pendingSharedCount: number;
  stagePendingSharedImport: (
    items: SharedCredentialItem[],
    senderLabel: string,
    targetStage: 'signup' | 'login'
  ) => void;
  // Security ops
  unlockedViaRecovery: boolean;
  changeMasterPassword: (currentPassword: string, newPassword: string) => Promise<void>;
  rotateRecoveryKey: (
    newSecret: string,
    onProgress?: (label: string) => void
  ) => Promise<void>;
  toggleBiometrics: (enabled: boolean) => Promise<void>;
  copySensitive: (text: string, label: string, overrideSeconds?: number) => Promise<void>;
  syncNow: () => Promise<void>;
  refreshDevices: () => Promise<void>;
  revokeDevice: (deviceId: string) => Promise<void>;
  exportDekForPairing: () => Uint8Array | null;
  completePairingUnlock: (dek: Uint8Array, deviceId: string) => Promise<void>;
  importBackupRecords: (
    creds: CredentialRecord[],
    cats: CategoryRecord[]
  ) => Promise<{ importedCreds: number; importedCats: number; skippedDupes: number }>;
  verifyMasterPassword: (password: string) => Promise<boolean>;
  deleteAccountPermanently: (
    masterPassword: string,
    onProgress?: (label: string) => void
  ) => Promise<void>;
}

const LoxvltContext = createContext<LoxvltContextValue | null>(null);

const KEYSTORE_ALIAS_PREFIX = 'loxvlt_dek_wrap_';

export const LoxvltProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const adapter = useMemo(() => getSecurityAdapter(), []);
  const [stage, setStage] = useState<AuthStage>('booting');
  const [route, setRoute] = useState<AppRoute>('home');
  const [user, setUser] = useState<User | null>(null);
  const [pendingEmail, setPendingEmail] = useState('');
  const [vaultBundle, setVaultBundle] = useState<VaultKeyBundle | null>(null);
  const [recoveryVerified, setRecoveryVerified] = useState(false);
  const [biometricStatus, setBiometricStatus] = useState<BiometricStatus>({
    available: false,
    strongBiometric: false,
    hasDeviceCredential: false,
    hasStrongBox: false,
  });
  const [hasLocalBiometricWrap, setHasLocalBiometricWrap] = useState(false);
  const [preferences, setPreferences] = useState<LocalPreferences>(() => loadLocalPreferences());
  const [credentials, setCredentials] = useState<CredentialRecord[]>([]);
  const [categories, setCategories] = useState<CategoryRecord[]>([]);
  const [vaultMeta, setVaultMeta] = useState<VaultMetaPayload>({
    schemaVersion: 1,
    initialFavoritePhrase: '',
    updatedAt: new Date().toISOString(),
  });
  const [trustedDevices, setTrustedDevices] = useState<TrustedDevice[]>([]);
  const [syncing, setSyncing] = useState(false);
  const [online, setOnline] = useState<boolean>(() =>
    typeof navigator !== 'undefined' ? navigator.onLine : true
  );
  const [lastError, setLastError] = useState<string | null>(null);
  const [toast, setToast] = useState<ToastMessage | null>(null);

  // Ephemeral in-memory cryptographic state — cleared immediately on lock/background
  const dekRef = useRef<Uint8Array | null>(null);
  const subKeysRef = useRef<DerivedSubKeys | null>(null);
  const pendingMasterPasswordRef = useRef<string>('');
  const [pendingRecoveryPhrase, setPendingRecoveryPhrase] = useState('');
  const pendingSharedImportRef = useRef<{
    items: SharedCredentialItem[];
    senderLabel: string;
  } | null>(null);
  const [pendingSharedCount, setPendingSharedCount] = useState(0);
  const inactivityTimerRef = useRef<number | null>(null);
  const lastHiddenAtRef = useRef<number | null>(null);
  const biometricPromptActiveRef = useRef(false);
  // Ephemeral one-way SHA-256 digest of the account login password (memory-only, cleared on lock/logout)
  const accountPwdDigestRef = useRef<string | null>(null);
  const [unlockedViaRecovery, setUnlockedViaRecovery] = useState(false);

  const showToast = useCallback((text: string, tone: ToastMessage['tone'] = 'info') => {
    const id = generateUuid();
    setToast({ id, text, tone });
    window.setTimeout(() => {
      setToast((prev) => (prev?.id === id ? null : prev));
    }, 3200);
  }, []);

  const clearError = useCallback(() => setLastError(null), []);

  // Theme application
  useEffect(() => {
    const root = document.documentElement;
    if (preferences.theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute('content', preferences.theme === 'dark' ? '#090c14' : '#f4f6fb');
    }
    if (Capacitor.isNativePlatform()) {
      void StatusBar.setStyle({
        style: preferences.theme === 'dark' ? Style.Dark : Style.Light,
      }).catch(() => undefined);
    }
  }, [preferences.theme]);

  const updatePreferences = useCallback((patch: Partial<LocalPreferences>) => {
    setPreferences((prev) => {
      const next = { ...prev, ...patch };
      saveLocalPreferences(next);
      return next;
    });
  }, []);

  // Network listeners
  useEffect(() => {
    const onOnline = () => setOnline(true);
    const onOffline = () => setOnline(false);
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);
    return () => {
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
    };
  }, []);

  // Android FLAG_SECURE enabled while app runs
  useEffect(() => {
    void adapter.setSecureScreen(true).catch(() => undefined);
    void adapter
      .getBiometricStatus()
      .then((status) => setBiometricStatus(status))
      .catch(() => undefined);
  }, [adapter]);

  const wipeEphemeralMemory = useCallback(() => {
    zeroBytes(dekRef.current);
    dekRef.current = null;
    subKeysRef.current = null;
    pendingMasterPasswordRef.current = '';
    accountPwdDigestRef.current = null;
    setUnlockedViaRecovery(false);
    setPendingRecoveryPhrase('');
    setCredentials([]);
    setCategories([]);
    setVaultMeta({
      schemaVersion: 1,
      initialFavoritePhrase: '',
      updatedAt: new Date().toISOString(),
    });
  }, []);

  const lockVault = useCallback(() => {
    wipeEphemeralMemory();
    setStage((prev) => (prev === 'unlocked' ? 'locked' : prev));
  }, [wipeEphemeralMemory]);

  // Auto-lock on inactivity
  const resetInactivityTimer = useCallback(() => {
    if (inactivityTimerRef.current !== null) {
      window.clearTimeout(inactivityTimerRef.current);
      inactivityTimerRef.current = null;
    }
    if (stage !== 'unlocked' || preferences.autoLockMinutes <= 0) return;
    inactivityTimerRef.current = window.setTimeout(() => {
      lockVault();
      showToast('Vault auto-locked due to inactivity.', 'info');
    }, preferences.autoLockMinutes * 60 * 1000);
  }, [lockVault, preferences.autoLockMinutes, showToast, stage]);

  useEffect(() => {
    if (stage !== 'unlocked') return;
    resetInactivityTimer();
    const events: Array<keyof WindowEventMap> = ['pointerdown', 'keydown', 'scroll'];
    const handler = () => resetInactivityTimer();
    for (const ev of events) window.addEventListener(ev, handler, { passive: true });
    return () => {
      for (const ev of events) window.removeEventListener(ev, handler);
      if (inactivityTimerRef.current !== null) window.clearTimeout(inactivityTimerRef.current);
    };
  }, [resetInactivityTimer, stage]);

  // Lock on background / visibility change (wall-clock aware so OS timer throttling cannot bypass lock)
  useEffect(() => {
    if (!preferences.lockOnBackground || stage !== 'unlocked') {
      lastHiddenAtRef.current = null;
      return;
    }
    const handleHidden = () => {
      if (biometricPromptActiveRef.current) return;
      if (preferences.autoLockMinutes === 0) {
        lastHiddenAtRef.current = null;
        lockVault();
        return;
      }
      if (lastHiddenAtRef.current === null) {
        lastHiddenAtRef.current = Date.now();
      }
    };
    const handleVisible = () => {
      const hiddenAt = lastHiddenAtRef.current;
      lastHiddenAtRef.current = null;
      if (hiddenAt !== null) {
        const elapsedMs = Date.now() - hiddenAt;
        const limitMs = Math.max(0, preferences.autoLockMinutes) * 60_000;
        if (elapsedMs >= limitMs) {
          lockVault();
          return;
        }
      }
      resetInactivityTimer();
    };
    const onVisibility = () => {
      if (document.hidden) handleHidden();
      else handleVisible();
    };
    document.addEventListener('visibilitychange', onVisibility);
    let removeCap: (() => void) | undefined;
    if (Capacitor.isNativePlatform()) {
      void CapApp.addListener('appStateChange', ({ isActive }) => {
        if (!isActive) handleHidden();
        else handleVisible();
      }).then((handle) => {
        removeCap = () => void handle.remove();
      });
    }
    return () => {
      document.removeEventListener('visibilitychange', onVisibility);
      removeCap?.();
    };
  }, [lockVault, preferences.autoLockMinutes, preferences.lockOnBackground, resetInactivityTimer, stage]);

  // Refresh Android biometric availability on resume and support hardware back button
  useEffect(() => {
    if (!Capacitor.isNativePlatform()) return;
    let removeState: (() => void) | undefined;
    let removeBack: (() => void) | undefined;
    void CapApp.addListener('appStateChange', ({ isActive }) => {
      if (isActive) {
        void adapter
          .getBiometricStatus()
          .then((status) => setBiometricStatus(status))
          .catch(() => undefined);
      }
    }).then((handle) => {
      removeState = () => void handle.remove();
    });
    void CapApp.addListener('backButton', ({ canGoBack }) => {
      if (stage === 'unlocked') {
        if (route === 'about') {
          setRoute('settings');
          return;
        }
        if (route !== 'home') {
          setRoute('home');
          return;
        }
      }
      if (canGoBack) {
        window.history.back();
      } else {
        void CapApp.minimizeApp();
      }
    }).then((handle) => {
      removeBack = () => void handle.remove();
    });
    return () => {
      removeState?.();
      removeBack?.();
    };
  }, [adapter, route, stage]);

  const decryptAndLoadVault = useCallback(
    async (
      bundle: VaultKeyBundle,
      encCreds: EncryptedDbRecord[],
      encCats: EncryptedDbRecord[],
      subKeys: DerivedSubKeys
    ) => {
      const [decCreds, decCats] = await Promise.all([
        Promise.all(
          encCreds.map((c) => decryptCredentialRecord(c, subKeys).catch(() => null))
        ),
        Promise.all(
          encCats.map((c) => decryptCategoryRecord(c, subKeys).catch(() => null))
        ),
      ]);

      setCredentials(
        decCreds
          .filter((r): r is CredentialRecord => r !== null && !r.isDeleted)
          .sort((a, b) => Date.parse(b.data.updatedAt) - Date.parse(a.data.updatedAt))
      );

      let loadedCats = decCats.filter((r): r is CategoryRecord => r !== null && !r.isDeleted);
      if (loadedCats.length === 0) {
        loadedCats = createDefaultCategories(bundle.vaultId);
      }
      setCategories(loadedCats);

      if (bundle.encryptedVaultMeta) {
        try {
          const meta = await decryptVaultMeta(bundle.vaultId, bundle.encryptedVaultMeta, subKeys);
          setVaultMeta(meta);
        } catch {
          // ignore unreadable meta envelope
        }
      }
    },
    []
  );

  const loadAccountState = useCallback(async (authUser: User) => {
    setUser(authUser);
    setLastError(null);
    const wrap = await getLocalDeviceWrap(authUser.id).catch(() => null);
    setHasLocalBiometricWrap(Boolean(wrap));

    try {
      const { bundle, recoveryVerifiedAt } = await fetchRemoteVaultBundle(authUser.id);
      if (!bundle) {
        setVaultBundle(null);
        setRecoveryVerified(false);
        setStage('onboarding-master');
      } else {
        setVaultBundle(bundle);
        setRecoveryVerified(
          Boolean(recoveryVerifiedAt) && isRecoveryEnvelopeConfigured(bundle.wrappedDekByRecovery)
        );
        setStage('locked');
      }
    } catch (err) {
      setLastError(err instanceof Error ? err.message : 'Unable to reach vault metadata.');
      setStage('locked');
    }
  }, []);

  // Boot session check
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const session = await getCurrentSession();
        if (!active) return;
        if (session?.user) {
          await loadAccountState(session.user);
        } else {
          setStage('welcome');
        }
      } catch {
        if (active) setStage('welcome');
      }
    })();

    if (!isSupabaseConfigured) return;
    const sb = getSupabase();
    const {
      data: { subscription },
    } = sb.auth.onAuthStateChange((_event, session) => {
      if (!session) {
        setUser(null);
      }
    });
    return () => {
      active = false;
      subscription.unsubscribe();
    };
  }, [loadAccountState]);

  const navigate = useCallback((r: AppRoute) => {
    setRoute(r);
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  }, []);

  const hashForReuseCheck = useCallback(async (secret: string): Promise<string> => {
    const bytes = utf8ToBytes(secret);
    let digest: Uint8Array | null = null;
    try {
      digest = await sha256(bytes);
      return bytesToHex(digest);
    } finally {
      zeroBytes(bytes);
      if (digest) zeroBytes(digest);
    }
  }, []);

  const handleSignUp = useCallback(
    async (email: string, password: string, displayName: string) => {
      setLastError(null);
      const res = await signUpAccount(email, password, displayName);
      accountPwdDigestRef.current = await hashForReuseCheck(password);
      setPendingEmail(email.trim());
      if (res.needsEmailVerification) {
        setStage('verify-email');
        showToast('Verification link sent. Check your inbox.', 'info');
      } else if (res.user) {
        await loadAccountState(res.user);
      }
    },
    [hashForReuseCheck, loadAccountState, showToast]
  );

  const handleSignIn = useCallback(
    async (email: string, password: string) => {
      setLastError(null);
      const res = await signInAccount(email, password);
      accountPwdDigestRef.current = await hashForReuseCheck(password);
      if (res.user) {
        await loadAccountState(res.user);
      }
    },
    [hashForReuseCheck, loadAccountState]
  );

  const handleResendVerification = useCallback(async () => {
    if (!pendingEmail) return;
    await resendVerificationEmail(pendingEmail);
    showToast('Verification email resent.', 'success');
  }, [pendingEmail, showToast]);

  const handleSignOut = useCallback(async () => {
    wipeEphemeralMemory();
    await signOutAccount();
    setUser(null);
    setVaultBundle(null);
    setTrustedDevices([]);
    setStage('welcome');
    setRoute('home');
  }, [wipeEphemeralMemory]);

  const stagePendingSharedImport = useCallback(
    (items: SharedCredentialItem[], senderLabel: string, targetStage: 'signup' | 'login') => {
      pendingSharedImportRef.current = { items, senderLabel };
      setPendingSharedCount(items.length);
      if (targetStage === 'login' && user) {
        setStage(vaultBundle ? 'locked' : 'onboarding-master');
      } else {
        setStage(targetStage);
      }
      showToast(
        `${items.length} shared credential${items.length > 1 ? 's' : ''} ready to save after you ${
          targetStage === 'signup' ? 'create your account' : 'unlock your vault'
        }.`,
        'info'
      );
    },
    [showToast, user, vaultBundle]
  );

  const flushPendingSharedImport = useCallback(
    async (
      authUser: User,
      bundle: VaultKeyBundle,
      subKeys: DerivedSubKeys,
      availableCats: CategoryRecord[],
      existingCreds: CredentialRecord[]
    ) => {
      const pending = pendingSharedImportRef.current;
      if (!pending || pending.items.length === 0) return;
      pendingSharedImportRef.current = null;
      setPendingSharedCount(0);

      const fallbackCat =
        availableCats.find((c) => c.data.name === 'Other') ?? availableCats[0];
      if (!fallbackCat) return;

      const takenNames = new Set(
        existingCreds.map((c) => c.data.serviceName.trim().toLowerCase().replace(/\s+/g, ' '))
      );
      const imported: CredentialRecord[] = [];
      const now = new Date().toISOString();

      for (const item of pending.items) {
        let baseName = item.serviceName.trim() || 'Shared Account';
        let finalName = baseName;
        let suffix = 2;
        while (takenNames.has(finalName.toLowerCase().replace(/\s+/g, ' '))) {
          finalName = `${baseName} (Shared ${suffix++})`;
        }
        takenNames.add(finalName.toLowerCase().replace(/\s+/g, ' '));

        const record: CredentialRecord = {
          id: generateUuid(),
          vaultId: bundle.vaultId,
          revision: 1,
          isDeleted: false,
          clientUpdatedAt: now,
          data: {
            schemaVersion: 1,
            serviceName: finalName,
            websiteUrl: item.websiteUrl?.trim() || undefined,
            username: item.username?.trim() || undefined,
            userId: item.userId?.trim() || undefined,
            password: item.password,
            categoryId: fallbackCat.id,
            lastPasswordChangedAt: now,
            notes: item.notes?.trim() || undefined,
            isFavourite: false,
            createdAt: now,
            updatedAt: now,
            lastAccessedAt: now,
            sharedFrom: pending.senderLabel || 'Trusted Contact',
            sharedReceivedAt: now,
          },
        };
        const enc = await encryptCredentialRecord(record, subKeys);
        await saveAndQueueRecord(authUser.id, 'encrypted_credentials', enc).catch(() => undefined);
        imported.push(record);
      }

      if (imported.length > 0) {
        setCredentials((prev) =>
          [...imported, ...prev].sort(
            (a, b) => Date.parse(b.data.updatedAt) - Date.parse(a.data.updatedAt)
          )
        );
        showToast(
          `Saved ${imported.length} shared credential${imported.length > 1 ? 's' : ''} under Shared Credentials!`,
          'success'
        );
      }
    },
    [showToast]
  );

  const completeMasterPasswordStep = useCallback(
    async (masterPassword: string, onProgress?: (label: string) => void): Promise<void> => {
      if (!user) throw new Error('Account session missing. Please sign in again.');
      if (accountPwdDigestRef.current) {
        const candidateDigest = await hashForReuseCheck(masterPassword);
        if (candidateDigest === accountPwdDigestRef.current) {
          throw new Error(
            'Your Master Password must be DIFFERENT from your account login password to keep your vault zero-knowledge.'
          );
        }
      }

      onProgress?.('Deriving key…');
      const { bundle, dek } = await initializeVaultKeyBundle(
        masterPassword,
        undefined,
        undefined,
        undefined,
        onProgress
      );

      onProgress?.('Creating vault keys…');
      const subKeys = await deriveVaultSubKeys(dek);
      dekRef.current = dek;
      subKeysRef.current = subKeys;

      onProgress?.('Saving to cloud…');
      await createRemoteVaultBundle(user.id, bundle, false);

      pendingMasterPasswordRef.current = '';
      setPendingRecoveryPhrase('');
      setVaultBundle(bundle);
      setRecoveryVerified(false);

      const defaultCats = createDefaultCategories(bundle.vaultId);
      setCategories(defaultCats);
      updatePreferences({ lastUnlockAt: new Date().toISOString() });

      // Import any decrypted shared credentials received before signup right into the new vault
      if (pendingSharedImportRef.current) {
        onProgress?.('Saving shared credentials…');
        await flushPendingSharedImport(user, bundle, subKeys, defaultCats, []);
      }

      // Persist encrypted default categories & register device in background so entering the app is instant
      void (async () => {
        try {
          await Promise.all(
            defaultCats.map(async (cat) => {
              const enc = await encryptCategoryRecord(cat, subKeys);
              await saveAndQueueRecord(user.id, 'encrypted_categories', enc).catch(() => undefined);
            })
          );
          const reg = await registerCurrentDevice(user.id, bundle.vaultId, preferences.deviceId).catch(() => null);
          if (reg) {
            updatePreferences({ deviceId: reg.id });
            setTrustedDevices([reg]);
          }
        } catch {
          // Non-blocking; offline queue / next sync retries automatically
        }
      })();

      if (biometricStatus.available && biometricStatus.strongBiometric) {
        setStage('onboarding-biometric');
      } else {
        setStage('unlocked');
        setRoute('home');
        showToast('Vault ready! Set up a Recovery Key anytime in Security.', 'success');
      }
    },
    [
      biometricStatus,
      flushPendingSharedImport,
      hashForReuseCheck,
      preferences.deviceId,
      showToast,
      updatePreferences,
      user,
    ]
  );

  const completeRecoverySetup = useCallback(
    async (verified: boolean, onProgress?: (label: string) => void) => {
      if (!user) throw new Error('Account session missing.');
      const mp = pendingMasterPasswordRef.current;
      const phrase = pendingRecoveryPhrase;
      if (!mp || !phrase) throw new Error('Onboarding state expired. Please restart setup.');

      onProgress?.('1/3 Deriving key…');
      const { bundle, dek } = await initializeVaultKeyBundle(mp, phrase, undefined, undefined, onProgress);

      onProgress?.('2/3 Creating vault keys…');
      const subKeys = await deriveVaultSubKeys(dek);
      dekRef.current = dek;
      subKeysRef.current = subKeys;

      onProgress?.('3/3 Saving to cloud…');
      await createRemoteVaultBundle(user.id, bundle, verified);

      // Vault is safely created in Supabase — clear sensitive onboarding state now
      pendingMasterPasswordRef.current = '';
      setPendingRecoveryPhrase('');
      setVaultBundle(bundle);
      setRecoveryVerified(verified);

      const defaultCats = createDefaultCategories(bundle.vaultId);
      setCategories(defaultCats);
      updatePreferences({ lastUnlockAt: new Date().toISOString() });

      // Persist encrypted default categories & register device in background so UI never stalls
      void (async () => {
        try {
          await Promise.all(
            defaultCats.map(async (cat) => {
              const enc = await encryptCategoryRecord(cat, subKeys);
              await saveAndQueueRecord(user.id, 'encrypted_categories', enc).catch(() => undefined);
            })
          );
          const reg = await registerCurrentDevice(user.id, bundle.vaultId, preferences.deviceId).catch(() => null);
          if (reg) {
            updatePreferences({ deviceId: reg.id });
            setTrustedDevices([reg]);
          }
        } catch {
          // Non-blocking; offline queue / next sync retries automatically
        }
      })();

      if (biometricStatus.available && biometricStatus.strongBiometric) {
        setStage('onboarding-biometric');
      } else {
        setStage('unlocked');
        setRoute('home');
        showToast('Zero-knowledge vault initialized.', 'success');
      }
    },
    [biometricStatus, pendingRecoveryPhrase, preferences.deviceId, showToast, updatePreferences, user]
  );

  const setupBiometricUnlock = useCallback(async (): Promise<boolean> => {
    if (!user || !vaultBundle || !dekRef.current) return false;
    const liveStatus = await adapter.getBiometricStatus().catch(() => biometricStatus);
    setBiometricStatus(liveStatus);
    if (!liveStatus.available) {
      if (stage === 'onboarding-biometric') {
        setStage('unlocked');
        setRoute('home');
      } else {
        showToast(liveStatus.reason || 'Strong biometric unlock is unavailable.', 'error');
      }
      return false;
    }

    const alias = `${KEYSTORE_ALIAS_PREFIX}${vaultBundle.vaultId}`;
    biometricPromptActiveRef.current = true;
    try {
      const generated = await adapter.generateDeviceKey(alias, true);
      if (!generated) {
        showToast('Device biometric key could not be created.', 'error');
        return false;
      }

      const aadBase64 = bytesToBase64Url(
        utf8ToBytes(`loxvlt:v1|vault=${vaultBundle.vaultId}|purpose=device`)
      );
      const wrapped = await adapter.wrapDekWithKeystore({
        alias,
        dekBase64: bytesToBase64Url(dekRef.current),
        aadBase64,
        promptTitle: 'Enable Fingerprint Unlock',
        promptSubtitle: 'Verify biometrics to protect your local LOXVLT key',
        requireBiometric: true,
      });
      if (wrapped.invalidated || !wrapped.ciphertext || !wrapped.iv) {
        await adapter.deleteDeviceKey(alias).catch(() => undefined);
        showToast('Device biometric key could not be created.', 'error');
        return false;
      }

      await saveLocalDeviceWrap(user.id, {
        alias,
        ciphertext: wrapped.ciphertext,
        iv: wrapped.iv,
        aadBase64,
        vaultId: vaultBundle.vaultId,
        createdAt: new Date().toISOString(),
      });
      setHasLocalBiometricWrap(true);
      updatePreferences({ biometricEnabled: true });
      if (stage === 'onboarding-biometric') {
        setStage('unlocked');
        setRoute('home');
      }
      showToast('Fingerprint / biometric unlock enabled via Android Keystore.', 'success');
      return true;
    } catch (err) {
      await adapter.deleteDeviceKey(alias).catch(() => undefined);
      const msg = err instanceof Error ? err.message : 'Biometric setup cancelled.';
      showToast(msg, 'info');
      return false;
    } finally {
      biometricPromptActiveRef.current = false;
    }
  }, [adapter, biometricStatus, showToast, stage, updatePreferences, user, vaultBundle]);

  const skipBiometricSetup = useCallback(() => {
    setStage('unlocked');
    setRoute('home');
    showToast('Vault ready. You can enable biometrics later in Security.', 'info');
  }, [showToast]);

  const finishUnlockWithDek = useCallback(
    async (authUser: User, bundle: VaultKeyBundle, dek: Uint8Array) => {
      const subKeys = await deriveVaultSubKeys(dek);
      dekRef.current = dek;
      subKeysRef.current = subKeys;

      const [cachedCreds, cachedCats] = await Promise.all([
        getAllEncryptedCredentials(bundle.vaultId).catch(() => []),
        getAllEncryptedCategories(bundle.vaultId).catch(() => []),
      ]);
      await decryptAndLoadVault(bundle, cachedCreds, cachedCats, subKeys);

      const now = new Date().toISOString();
      updatePreferences({ lastUnlockAt: now });
      setStage('unlocked');
      setRoute('home');

      // Background sync + device registration without blocking UI
      void (async () => {
        try {
          setSyncing(true);
          const syncRes = await synchronizeVault(authUser.id, bundle.vaultId);
          await decryptAndLoadVault(bundle, syncRes.credentials, syncRes.categories, subKeys);
          updatePreferences({ lastSyncAt: syncRes.syncedAt });
          if (pendingSharedImportRef.current) {
            const decCats = await Promise.all(
              syncRes.categories.map((c) => decryptCategoryRecord(c, subKeys).catch(() => null))
            );
            const decCreds = await Promise.all(
              syncRes.credentials.map((c) => decryptCredentialRecord(c, subKeys).catch(() => null))
            );
            const liveCats = decCats.filter((c): c is CategoryRecord => c !== null && !c.isDeleted);
            const liveCreds = decCreds.filter((c): c is CredentialRecord => c !== null && !c.isDeleted);
            await flushPendingSharedImport(
              authUser,
              bundle,
              subKeys,
              liveCats.length > 0 ? liveCats : createDefaultCategories(bundle.vaultId),
              liveCreds
            );
          }
          const reg = await registerCurrentDevice(authUser.id, bundle.vaultId, preferences.deviceId);
          if (reg) updatePreferences({ deviceId: reg.id });
          const devs = await listTrustedDevices(bundle.vaultId);
          setTrustedDevices(devs);
        } catch {
          // If offline and user has pending shared credentials, still import them into the vault
          if (pendingSharedImportRef.current) {
            await flushPendingSharedImport(
              authUser,
              bundle,
              subKeys,
              createDefaultCategories(bundle.vaultId),
              []
            );
          }
        } finally {
          setSyncing(false);
        }
      })();
    },
    [decryptAndLoadVault, flushPendingSharedImport, preferences.deviceId, updatePreferences]
  );

  const unlockWithMasterPassword = useCallback(
    async (masterPassword: string, onProgress?: (label: string) => void) => {
      if (!user || !vaultBundle) {
        throw new Error('Vault metadata not loaded. Check connection and try again.');
      }
      onProgress?.('Deriving key…');
      const dek = await unwrapDekWithMasterPassword(
        vaultBundle.wrappedDekByMaster,
        vaultBundle.vaultId,
        masterPassword,
        vaultBundle.kdfSalt,
        vaultBundle.kdfParameters,
        onProgress
      );
      setUnlockedViaRecovery(false);
      onProgress?.('Unlocking vault…');
      await finishUnlockWithDek(user, vaultBundle, dek);
      showToast('Vault unlocked.', 'success');
    },
    [finishUnlockWithDek, showToast, user, vaultBundle]
  );

  const unlockWithRecoveryPhrase = useCallback(
    async (secret: string, onProgress?: (label: string) => void) => {
      if (!user || !vaultBundle) {
        throw new Error('Vault metadata not loaded.');
      }
      onProgress?.('Verifying recovery key…');
      const dek = await unwrapDekWithRecoveryKey(
        vaultBundle.wrappedDekByRecovery,
        vaultBundle.vaultId,
        secret
      );
      setUnlockedViaRecovery(true);
      onProgress?.('Restoring vault…');
      await finishUnlockWithDek(user, vaultBundle, dek);
      showToast('Vault restored with recovery key. Open Security → Change Master Password to reset it.', 'success');
    },
    [finishUnlockWithDek, showToast, user, vaultBundle]
  );

  const unlockWithBiometrics = useCallback(async (): Promise<boolean> => {
    if (!user || !vaultBundle) return false;
    const wrap = await getLocalDeviceWrap(user.id).catch(() => null);
    if (!wrap) return false;

    biometricPromptActiveRef.current = true;
    try {
      const res = await adapter.unwrapDekWithKeystore({
        alias: wrap.alias,
        ciphertext: wrap.ciphertext,
        iv: wrap.iv,
        aadBase64: wrap.aadBase64,
        promptTitle: 'Unlock LOXVLT',
        promptSubtitle: 'Verify fingerprint or biometrics to unlock your vault',
        requireBiometric: true,
      });

      if (res.invalidated) {
        await deleteLocalDeviceWrap(user.id).catch(() => undefined);
        await adapter.deleteDeviceKey(wrap.alias).catch(() => undefined);
        setHasLocalBiometricWrap(false);
        updatePreferences({ biometricEnabled: false });
        showToast(
          'Device biometrics changed. Keystore key invalidated — unlock with Master Password.',
          'error'
        );
        return false;
      }
      if (res.cancelled || !res.dekBase64) return false;

      const dek = base64UrlToBytes(res.dekBase64);
      setUnlockedViaRecovery(false);
      await finishUnlockWithDek(user, vaultBundle, dek);
      showToast('Unlocked with biometrics.', 'success');
      return true;
    } finally {
      biometricPromptActiveRef.current = false;
    }
  }, [adapter, finishUnlockWithDek, showToast, updatePreferences, user, vaultBundle]);

  const verifyBiometricsForReveal = useCallback(async (): Promise<
    'ok' | 'cancelled' | 'invalidated' | 'unavailable'
  > => {
    if (!user || !vaultBundle || !dekRef.current) return 'unavailable';
    const wrap = await getLocalDeviceWrap(user.id).catch(() => null);
    if (!wrap) return 'unavailable';

    biometricPromptActiveRef.current = true;
    let candidate: Uint8Array | null = null;
    try {
      const res = await adapter.unwrapDekWithKeystore({
        alias: wrap.alias,
        ciphertext: wrap.ciphertext,
        iv: wrap.iv,
        aadBase64: wrap.aadBase64,
        promptTitle: 'Reveal Password',
        promptSubtitle: 'Confirm fingerprint or biometrics to view secret',
        requireBiometric: true,
      });

      if (res.invalidated) {
        await deleteLocalDeviceWrap(user.id).catch(() => undefined);
        await adapter.deleteDeviceKey(wrap.alias).catch(() => undefined);
        setHasLocalBiometricWrap(false);
        updatePreferences({ biometricEnabled: false });
        showToast(
          'Device biometrics changed. Enter your Master Password to reveal.',
          'error'
        );
        return 'invalidated';
      }
      if (res.cancelled) return 'cancelled';
      if (!res.dekBase64) return 'unavailable';

      candidate = base64UrlToBytes(res.dekBase64);
      const current = dekRef.current;
      if (candidate.byteLength !== current.byteLength) return 'unavailable';
      let diff = 0;
      for (let i = 0; i < candidate.byteLength; i++) diff |= candidate[i]! ^ current[i]!;
      return diff === 0 ? 'ok' : 'unavailable';
    } catch {
      return 'unavailable';
    } finally {
      zeroBytes(candidate);
      biometricPromptActiveRef.current = false;
    }
  }, [adapter, showToast, updatePreferences, user, vaultBundle]);

  const completePairingUnlock = useCallback(
    async (dek: Uint8Array, deviceId: string) => {
      if (!user || !vaultBundle) throw new Error('Account session or vault metadata missing.');
      updatePreferences({ deviceId });
      setUnlockedViaRecovery(false);
      await finishUnlockWithDek(user, vaultBundle, dek);
      showToast('Device paired & vault unlocked!', 'success');
    },
    [finishUnlockWithDek, showToast, updatePreferences, user, vaultBundle]
  );

  const saveCredential = useCallback(
    async (
      existing: CredentialRecord | null,
      payload: Omit<CredentialPayload, 'schemaVersion' | 'createdAt' | 'updatedAt'> & {
        lastPasswordChangedAt?: string;
      }
    ): Promise<CredentialRecord> => {
      if (!user || !vaultBundle || !subKeysRef.current) {
        throw new Error('Vault is locked.');
      }
      const cleanName = payload.serviceName.trim();
      const normalizedName = cleanName.toLowerCase().replace(/\s+/g, ' ');
      const duplicate = credentials.find(
        (c) =>
          c.id !== existing?.id &&
          c.data.serviceName.trim().toLowerCase().replace(/\s+/g, ' ') === normalizedName
      );
      if (duplicate) {
        throw new Error(
          `A credential named "${duplicate.data.serviceName}" already exists. Use a unique name for multiple accounts — e.g. "${cleanName} - Biplab" or "${cleanName} - Rajashree".`
        );
      }

      const now = new Date().toISOString();
      const passwordChanged = existing ? existing.data.password !== payload.password : true;
      const lastChanged =
        payload.lastPasswordChangedAt &&
        (!existing || payload.lastPasswordChangedAt !== existing.data.lastPasswordChangedAt)
          ? payload.lastPasswordChangedAt
          : passwordChanged
            ? now
            : existing?.data.lastPasswordChangedAt ?? now;

      const record: CredentialRecord = {
        id: existing?.id ?? generateUuid(),
        vaultId: vaultBundle.vaultId,
        revision: (existing?.revision ?? 0) + 1,
        isDeleted: false,
        clientUpdatedAt: now,
        data: {
          schemaVersion: 1,
          serviceName: cleanName,
          websiteUrl: payload.websiteUrl?.trim() || undefined,
          username: payload.username?.trim() || undefined,
          userId: payload.userId?.trim() || undefined,
          password: payload.password,
          categoryId: payload.categoryId,
          lastPasswordChangedAt: lastChanged,
          notes: payload.notes?.trim() || undefined,
          isFavourite: payload.isFavourite,
          createdAt: existing?.data.createdAt ?? now,
          updatedAt: now,
          lastAccessedAt: existing?.data.lastAccessedAt ?? now,
        },
      };

      const enc = await encryptCredentialRecord(record, subKeysRef.current);
      const saveRes = await saveAndQueueRecord(user.id, 'encrypted_credentials', enc);
      if (saveRes.conflict && saveRes.remoteConflictRecord) {
        const remoteDec = await decryptCredentialRecord(
          saveRes.remoteConflictRecord,
          subKeysRef.current
        ).catch(() => null);
        if (remoteDec && !remoteDec.isDeleted) {
          setCredentials((prev) => {
            const filtered = prev.filter((r) => r.id !== remoteDec.id);
            return [remoteDec, ...filtered].sort(
              (a, b) => Date.parse(b.data.updatedAt) - Date.parse(a.data.updatedAt)
            );
          });
        }
        throw new Error(
          saveRes.syncError ??
            'A newer version of this credential exists on another device. Synced latest version — please review and re-apply your edit.'
        );
      }
      if (!saveRes.synced && !saveRes.cachedLocally) {
        throw new Error(
          saveRes.syncError ||
            'Could not save encrypted credential to cloud or local storage. Check your internet connection and retry.'
        );
      }
      setCredentials((prev) => {
        const filtered = prev.filter((r) => r.id !== record.id);
        return [record, ...filtered].sort(
          (a, b) => Date.parse(b.data.updatedAt) - Date.parse(a.data.updatedAt)
        );
      });
      if (saveRes.synced) updatePreferences({ lastSyncAt: now });
      showToast(
        saveRes.synced
          ? 'Credential encrypted & synced.'
          : saveRes.syncError
            ? `Saved locally (sync pending: ${saveRes.syncError})`
            : 'Encrypted locally (sync queued).',
        saveRes.synced ? 'success' : 'info'
      );
      return record;
    },
    [credentials, showToast, updatePreferences, user, vaultBundle]
  );

  const deleteCredential = useCallback(
    async (record: CredentialRecord) => {
      if (!user || !subKeysRef.current) throw new Error('Vault is locked.');
      const now = new Date().toISOString();
      const tombstone: CredentialRecord = {
        ...record,
        revision: record.revision + 1,
        isDeleted: true,
        clientUpdatedAt: now,
        data: { ...record.data, updatedAt: now },
      };
      const enc = await encryptCredentialRecord(tombstone, subKeysRef.current);
      await saveAndQueueRecord(user.id, 'encrypted_credentials', enc);
      setCredentials((prev) => prev.filter((r) => r.id !== record.id));
      showToast('Credential deleted.', 'info');
    },
    [showToast, user]
  );

  const toggleFavourite = useCallback(
    async (record: CredentialRecord) => {
      await saveCredential(record, {
        ...record.data,
        isFavourite: !record.data.isFavourite,
      });
    },
    [saveCredential]
  );

  // Local-only update: viewing/copying a credential never bumps revision or re-uploads to cloud
  const markCredentialAccessed = useCallback(
    async (record: CredentialRecord) => {
      if (!subKeysRef.current) return;
      const now = new Date().toISOString();
      const updated: CredentialRecord = {
        ...record,
        data: { ...record.data, lastAccessedAt: now },
      };
      setCredentials((prev) => prev.map((r) => (r.id === record.id ? updated : r)));
      const enc = await encryptCredentialRecord(updated, subKeysRef.current);
      void saveLocalOnlyRecord('encrypted_credentials', enc);
    },
    []
  );

  const saveCategory = useCallback(
    async (existing: CategoryRecord | null, name: string, icon: string) => {
      if (!user || !vaultBundle || !subKeysRef.current) throw new Error('Vault is locked.');
      const now = new Date().toISOString();
      const cat: CategoryRecord = {
        id: existing?.id ?? generateUuid(),
        vaultId: vaultBundle.vaultId,
        revision: (existing?.revision ?? 0) + 1,
        isDeleted: false,
        clientUpdatedAt: now,
        data: {
          schemaVersion: 1,
          name: name.trim(),
          icon,
          isDefault: existing?.data.isDefault ?? false,
          createdAt: existing?.data.createdAt ?? now,
          updatedAt: now,
        },
      };
      const enc = await encryptCategoryRecord(cat, subKeysRef.current);
      await saveAndQueueRecord(user.id, 'encrypted_categories', enc);
      setCategories((prev) => {
        const exists = prev.some((c) => c.id === cat.id);
        return exists ? prev.map((c) => (c.id === cat.id ? cat : c)) : [...prev, cat];
      });
      showToast(existing ? 'Category updated.' : 'Category created.', 'success');
    },
    [showToast, user, vaultBundle]
  );

  const deleteCustomCategory = useCallback(
    async (category: CategoryRecord) => {
      if (!user || !vaultBundle || !subKeysRef.current) throw new Error('Vault is locked.');
      if (category.data.isDefault) {
        showToast('Default categories cannot be deleted.', 'error');
        return;
      }
      const fallbackCat =
        categories.find((c) => c.data.name === 'Other' && c.id !== category.id) ??
        categories.find((c) => c.id !== category.id);
      if (!fallbackCat) {
        showToast('At least one category must remain.', 'error');
        return;
      }

      // Safely reassign orphaned credentials before deleting category
      const orphaned = credentials.filter((cr) => cr.data.categoryId === category.id);
      for (const cred of orphaned) {
        await saveCredential(cred, {
          ...cred.data,
          categoryId: fallbackCat.id,
        });
      }

      const now = new Date().toISOString();
      const tombstone: CategoryRecord = {
        ...category,
        revision: category.revision + 1,
        isDeleted: true,
        clientUpdatedAt: now,
        data: { ...category.data, updatedAt: now },
      };
      const enc = await encryptCategoryRecord(tombstone, subKeysRef.current);
      await saveAndQueueRecord(user.id, 'encrypted_categories', enc);
      setCategories((prev) => prev.filter((c) => c.id !== category.id));
      showToast(
        orphaned.length > 0
          ? `Category deleted. ${orphaned.length} credential(s) moved to ${fallbackCat.data.name}.`
          : 'Category deleted.',
        'info'
      );
    },
    [categories, credentials, saveCredential, showToast, user, vaultBundle]
  );

  const saveFavoritePhrase = useCallback(
    async (phrase: string) => {
      if (!user || !vaultBundle || !subKeysRef.current) throw new Error('Vault is locked.');
      const nextMeta: VaultMetaPayload = {
        ...vaultMeta,
        schemaVersion: 1,
        initialFavoritePhrase: phrase.trim(),
        updatedAt: new Date().toISOString(),
      };
      const env = await encryptVaultMeta(vaultBundle.vaultId, nextMeta, subKeysRef.current);
      const updatedBundle = await updateRemoteVaultMeta(user.id, vaultBundle, env);
      setVaultBundle(updatedBundle);
      setVaultMeta(nextMeta);
      showToast('Favorite phrase encrypted & saved.', 'success');
    },
    [showToast, user, vaultBundle, vaultMeta]
  );

  const recordSharedHistoryEntry = useCallback(
    async (entry: Omit<SharedHistoryEntry, 'id' | 'sharedAt'>) => {
      if (!user || !vaultBundle || !subKeysRef.current) return;
      const newItem: SharedHistoryEntry = {
        id: generateUuid(),
        credentialNames: entry.credentialNames,
        recipientEmail: entry.recipientEmail?.trim() || undefined,
        itemCount: entry.itemCount,
        sharedAt: new Date().toISOString(),
      };
      const existingHistory = vaultMeta.sharedHistory ?? [];
      const nextMeta: VaultMetaPayload = {
        ...vaultMeta,
        schemaVersion: 1,
        sharedHistory: [newItem, ...existingHistory].slice(0, 50),
        updatedAt: newItem.sharedAt,
      };
      setVaultMeta(nextMeta);
      try {
        const env = await encryptVaultMeta(vaultBundle.vaultId, nextMeta, subKeysRef.current);
        const updatedBundle = await updateRemoteVaultMeta(user.id, vaultBundle, env);
        setVaultBundle(updatedBundle);
      } catch {
        // Keep history visible locally even if offline; next vault meta update syncs it
      }
    },
    [user, vaultBundle, vaultMeta]
  );

  const changeMasterPassword = useCallback(
    async (currentPassword: string, newPassword: string) => {
      if (!user || !vaultBundle || !dekRef.current) throw new Error('Vault is locked.');
      if (accountPwdDigestRef.current) {
        const candidateDigest = await hashForReuseCheck(newPassword);
        if (candidateDigest === accountPwdDigestRef.current) {
          throw new Error(
            'Your Master Password must be DIFFERENT from your account login password.'
          );
        }
      }

      if (!unlockedViaRecovery) {
        // Verify current master password locally first
        const checkDek = await unwrapDekWithMasterPassword(
          vaultBundle.wrappedDekByMaster,
          vaultBundle.vaultId,
          currentPassword,
          vaultBundle.kdfSalt,
          vaultBundle.kdfParameters
        );
        zeroBytes(checkDek);
      }

      const rotated = await rotateMasterPasswordWrap(
        dekRef.current,
        vaultBundle.vaultId,
        vaultBundle.keyVersion,
        newPassword
      );
      const updated = await updateRemoteMasterWrap({
        userId: user.id,
        bundle: vaultBundle,
        expectedKeyVersion: vaultBundle.keyVersion,
        ...rotated,
      });
      setVaultBundle(updated);
      setUnlockedViaRecovery(false);
      showToast(
        unlockedViaRecovery
          ? 'Master password reset successfully! All existing credentials remain safe.'
          : 'Master password rotated without re-encrypting credentials.',
        'success'
      );
    },
    [hashForReuseCheck, showToast, unlockedViaRecovery, user, vaultBundle]
  );

  const rotateRecoveryKey = useCallback(
    async (newSecret: string, onProgress?: (label: string) => void) => {
      if (!user || !vaultBundle || !dekRef.current) throw new Error('Vault is locked.');
      onProgress?.('Wrapping vault key…');
      const newEnv = await wrapDekWithRecoveryKey(
        dekRef.current,
        vaultBundle.vaultId,
        newSecret
      );
      onProgress?.('Saving recovery envelope…');
      const updated = await updateRemoteRecoveryWrap({
        userId: user.id,
        bundle: vaultBundle,
        newRecoveryEnvelope: newEnv,
        verified: true,
      });
      setVaultBundle(updated);
      setRecoveryVerified(true);
      showToast(
        newEnv.format === 'bip39'
          ? 'New 24-word recovery phrase active.'
          : 'New LV1 Recovery Code active.',
        'success'
      );
    },
    [showToast, user, vaultBundle]
  );

  const toggleBiometrics = useCallback(
    async (enabled: boolean) => {
      if (!user || !vaultBundle) return;
      if (enabled) {
        await setupBiometricUnlock();
      } else {
        const alias = `${KEYSTORE_ALIAS_PREFIX}${vaultBundle.vaultId}`;
        await deleteLocalDeviceWrap(user.id).catch(() => undefined);
        await adapter.deleteDeviceKey(alias).catch(() => undefined);
        setHasLocalBiometricWrap(false);
        updatePreferences({ biometricEnabled: false });
        showToast('Biometric unlock disabled. Device key deleted.', 'info');
      }
    },
    [adapter, setupBiometricUnlock, showToast, updatePreferences, user, vaultBundle]
  );

  const copySensitive = useCallback(
    async (text: string, label: string, overrideSeconds?: number) => {
      const clearSec = overrideSeconds ?? preferences.clipboardClearSeconds;
      await adapter.copySensitiveText(text, clearSec);
      showToast(
        clearSec > 0 ? `${label} copied (clears in ${clearSec}s).` : `${label} copied.`,
        'success'
      );
    },
    [adapter, preferences.clipboardClearSeconds, showToast]
  );

  const syncNow = useCallback(async () => {
    if (!user || !vaultBundle || !subKeysRef.current) return;
    setSyncing(true);
    try {
      const res = await synchronizeVault(user.id, vaultBundle.vaultId);
      await decryptAndLoadVault(vaultBundle, res.credentials, res.categories, subKeysRef.current);
      updatePreferences({ lastSyncAt: res.syncedAt });
      showToast(
        online
          ? `Synced (${res.pushed} up, ${res.pulled} down).`
          : 'Offline mode — showing encrypted local cache.',
        'success'
      );
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Sync failed.', 'error');
    } finally {
      setSyncing(false);
    }
  }, [decryptAndLoadVault, online, showToast, updatePreferences, user, vaultBundle]);

  const refreshDevices = useCallback(async () => {
    if (!vaultBundle) return;
    const devs = await listTrustedDevices(vaultBundle.vaultId);
    setTrustedDevices(devs);
  }, [vaultBundle]);

  const revokeDevice = useCallback(
    async (deviceId: string) => {
      if (!user) return;
      const { edgeRevoked } = await revokeTrustedDevice(user.id, deviceId);
      await refreshDevices();
      showToast(
        edgeRevoked
          ? 'Device revoked. Previously cached offline data cannot be erased remotely.'
          : 'Device marked revoked in vault records. Note: full remote session invalidation requires the revoke-device Edge Function.',
        'info'
      );
    },
    [refreshDevices, showToast, user]
  );

  const exportDekForPairing = useCallback((): Uint8Array | null => {
    if (!dekRef.current) return null;
    return new Uint8Array(dekRef.current);
  }, []);

  const verifyMasterPassword = useCallback(
    async (password: string): Promise<boolean> => {
      if (!vaultBundle || !password) return false;
      try {
        const verifiedDek = await unwrapDekWithMasterPassword(
          vaultBundle.wrappedDekByMaster,
          vaultBundle.vaultId,
          password,
          vaultBundle.kdfSalt,
          vaultBundle.kdfParameters
        );
        zeroBytes(verifiedDek);
        return true;
      } catch {
        return false;
      }
    },
    [vaultBundle]
  );

  const importBackupRecords = useCallback(
    async (
      backupCreds: CredentialRecord[],
      backupCats: CategoryRecord[]
    ): Promise<{ importedCreds: number; importedCats: number; skippedDupes: number }> => {
      if (!user || !vaultBundle || !subKeysRef.current) {
        throw new Error('Unlock your vault before restoring a backup.');
      }
      const subKeys = subKeysRef.current;
      const now = new Date().toISOString();

      // 1. Import missing categories (remap IDs by normalized name if already present)
      const catByName = new Map(
        categories.map((c) => [c.data.name.trim().toLowerCase(), c.id])
      );
      const catIdMap = new Map<string, string>();
      const addedCats: CategoryRecord[] = [];

      for (const bCat of backupCats) {
        if (bCat.isDeleted) continue;
        const normName = bCat.data.name.trim().toLowerCase();
        const existingId = catByName.get(normName);
        if (existingId) {
          catIdMap.set(bCat.id, existingId);
          continue;
        }
        const newCat: CategoryRecord = {
          id: generateUuid(),
          vaultId: vaultBundle.vaultId,
          revision: 1,
          isDeleted: false,
          clientUpdatedAt: now,
          data: { ...bCat.data, updatedAt: now },
        };
        const enc = await encryptCategoryRecord(newCat, subKeys);
        await saveAndQueueRecord(user.id, 'encrypted_categories', enc);
        catIdMap.set(bCat.id, newCat.id);
        catByName.set(normName, newCat.id);
        addedCats.push(newCat);
      }

      const fallbackCatId =
        categories.find((c) => c.data.name === 'Other')?.id ??
        categories[0]?.id ??
        addedCats[0]?.id;

      // 2. Import credentials without duplicating existing service names
      const takenNames = new Set(
        credentials.map((c) => c.data.serviceName.trim().toLowerCase().replace(/\s+/g, ' '))
      );
      const addedCreds: CredentialRecord[] = [];
      let skippedDupes = 0;

      for (const bCred of backupCreds) {
        if (bCred.isDeleted) continue;
        const normName = bCred.data.serviceName.trim().toLowerCase().replace(/\s+/g, ' ');
        if (takenNames.has(normName)) {
          skippedDupes++;
          continue;
        }
        const targetCatId = catIdMap.get(bCred.data.categoryId) ?? fallbackCatId;
        if (!targetCatId) continue;
        const newCred: CredentialRecord = {
          id: generateUuid(),
          vaultId: vaultBundle.vaultId,
          revision: 1,
          isDeleted: false,
          clientUpdatedAt: now,
          data: {
            ...bCred.data,
            categoryId: targetCatId,
            updatedAt: now,
          },
        };
        const enc = await encryptCredentialRecord(newCred, subKeys);
        await saveAndQueueRecord(user.id, 'encrypted_credentials', enc);
        takenNames.add(normName);
        addedCreds.push(newCred);
      }

      if (addedCats.length > 0) {
        setCategories((prev) => [...prev, ...addedCats]);
      }
      if (addedCreds.length > 0) {
        setCredentials((prev) =>
          [...addedCreds, ...prev].sort(
            (a, b) => Date.parse(b.data.updatedAt) - Date.parse(a.data.updatedAt)
          )
        );
      }
      showToast(
        `Restored ${addedCreds.length} credential(s) & ${addedCats.length} categor${addedCats.length === 1 ? 'y' : 'ies'}${skippedDupes > 0 ? ` (${skippedDupes} duplicate(s) skipped)` : ''}.`,
        'success'
      );
      return {
        importedCreds: addedCreds.length,
        importedCats: addedCats.length,
        skippedDupes,
      };
    },
    [categories, credentials, showToast, user, vaultBundle]
  );

  const deleteAccountPermanently = useCallback(
    async (masterPassword: string, onProgress?: (label: string) => void) => {
      if (!user?.email) throw new Error('Account session missing.');
      if (!masterPassword) {
        throw new Error('Enter your Master Password to confirm permanent deletion.');
      }
      if (vaultBundle) {
        onProgress?.('Verifying Master Password…');
        let verifiedDek: Uint8Array;
        try {
          verifiedDek = await unwrapDekWithMasterPassword(
            vaultBundle.wrappedDekByMaster,
            vaultBundle.vaultId,
            masterPassword,
            vaultBundle.kdfSalt,
            vaultBundle.kdfParameters,
            onProgress
          );
        } catch {
          throw new Error(
            'Incorrect Master Password. Enter your vault Master Password to confirm deletion.'
          );
        }
        zeroBytes(verifiedDek);
        await adapter
          .deleteDeviceKey(`${KEYSTORE_ALIAS_PREFIX}${vaultBundle.vaultId}`)
          .catch(() => undefined);
      } else {
        onProgress?.('Verifying credentials…');
        await reauthenticateWithPassword(user.email, masterPassword);
      }

      onProgress?.('Deleting encrypted vault…');
      const { deletedViaEdge } = await requestRemoteAccountDeletion();
      await wipeAllLocalEncryptedCache().catch(() => undefined);
      await adapter.clearClipboard().catch(() => undefined);
      localStorage.removeItem('loxvlt_prefs_v1');
      wipeEphemeralMemory();
      await signOutAccount();
      setUser(null);
      setVaultBundle(null);
      setTrustedDevices([]);
      setStage('welcome');
      showToast(
        deletedViaEdge
          ? 'Account and encrypted cloud vault permanently deleted.'
          : 'Vault & encrypted records wiped. Backend login removal requires deploying the delete-account Edge Function.',
        deletedViaEdge ? 'success' : 'info'
      );
    },
    [adapter, showToast, user, vaultBundle, wipeEphemeralMemory]
  );

  const recoveryConfigured = isRecoveryEnvelopeConfigured(vaultBundle?.wrappedDekByRecovery);

  const value: LoxvltContextValue = {
    stage,
    setStage,
    route,
    navigate,
    user,
    pendingEmail,
    vaultBundle,
    recoveryConfigured,
    recoveryVerified,
    biometricStatus,
    hasLocalBiometricWrap,
    preferences,
    updatePreferences,
    credentials,
    categories,
    vaultMeta,
    trustedDevices,
    syncing,
    online,
    lastError,
    clearError,
    toast,
    showToast,
    handleSignUp,
    handleSignIn,
    handleResendVerification,
    handleSignOut,
    pendingRecoveryPhrase,
    completeMasterPasswordStep,
    completeRecoverySetup,
    setupBiometricUnlock,
    skipBiometricSetup,
    unlockWithMasterPassword,
    unlockWithRecoveryPhrase,
    unlockWithBiometrics,
    verifyBiometricsForReveal,
    lockVault,
    saveCredential,
    deleteCredential,
    toggleFavourite,
    markCredentialAccessed,
    saveCategory,
    deleteCustomCategory,
    saveFavoritePhrase,
    recordSharedHistoryEntry,
    pendingSharedCount,
    stagePendingSharedImport,
    unlockedViaRecovery,
    changeMasterPassword,
    rotateRecoveryKey,
    toggleBiometrics,
    copySensitive,
    syncNow,
    refreshDevices,
    revokeDevice,
    exportDekForPairing,
    completePairingUnlock,
    importBackupRecords,
    verifyMasterPassword,
    deleteAccountPermanently,
  };

  return <LoxvltContext.Provider value={value}>{children}</LoxvltContext.Provider>;
};

export function useLoxvlt(): LoxvltContextValue {
  const ctx = useContext(LoxvltContext);
  if (!ctx) throw new Error('useLoxvlt must be used within LoxvltProvider.');
  return ctx;
}
