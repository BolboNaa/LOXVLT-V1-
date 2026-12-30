import React, { useEffect, useRef, useState } from 'react';
import { Eye, EyeOff, Fingerprint, KeyRound, Lock, LogOut } from 'lucide-react';
import { useLoxvlt } from '../store/useLoxvltStore';
import { BrandLogo } from '../components/common/BrandLogo';

export const Unlock: React.FC = () => {
  const {
    user,
    preferences,
    recoveryConfigured,
    hasLocalBiometricWrap,
    biometricStatus,
    unlockWithMasterPassword,
    unlockWithRecoveryPhrase,
    unlockWithBiometrics,
    handleSignOut,
    lastError,
  } = useLoxvlt();

  const [mode, setMode] = useState<'master' | 'recovery'>('master');
  const [masterPwd, setMasterPwd] = useState('');
  const [recoveryInput, setRecoveryInput] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [busy, setBusy] = useState(false);
  const [elapsedSec, setElapsedSec] = useState(0);
  const [progressLabel, setProgressLabel] = useState('Unlocking Vault…');
  const [error, setError] = useState<string | null>(null);
  const autoPromptedRef = useRef(false);

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    setElapsedSec(0);
    setProgressLabel(mode === 'master' ? 'Deriving key…' : 'Verifying recovery key…');
    const started = Date.now();
    const tick = window.setInterval(() => {
      setElapsedSec(Math.floor((Date.now() - started) / 1000));
    }, 500);
    try {
      if (mode === 'master') {
        await unlockWithMasterPassword(masterPwd, (label) => setProgressLabel(label));
        setMasterPwd('');
      } else {
        await unlockWithRecoveryPhrase(recoveryInput, (label) => setProgressLabel(label));
        setRecoveryInput('');
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to decrypt vault. Verify your credentials and try again.'
      );
    } finally {
      window.clearInterval(tick);
      setBusy(false);
    }
  };

  const handleBiometric = async () => {
    setError(null);
    setBusy(true);
    try {
      await unlockWithBiometrics();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Biometric unlock failed.');
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    if (
      autoPromptedRef.current ||
      !preferences.biometricEnabled ||
      !hasLocalBiometricWrap ||
      !biometricStatus.available
    ) {
      return;
    }
    autoPromptedRef.current = true;
    const timer = window.setTimeout(() => {
      void unlockWithBiometrics().catch((err) => {
        setError(err instanceof Error ? err.message : 'Biometric unlock failed.');
      });
    }, 250);
    return () => window.clearTimeout(timer);
  }, [
    biometricStatus.available,
    hasLocalBiometricWrap,
    preferences.biometricEnabled,
    unlockWithBiometrics,
  ]);

  return (
    <div className="lox-shell flex flex-col justify-between px-5 py-10 safe-top safe-bottom">
      <div className="flex flex-col items-center text-center mt-6">
        <BrandLogo variant="long" className="h-9 mb-3 lox-float" />
        <p className="text-xs text-[var(--text-muted)]">{user?.email}</p>
        <h1 className="text-2xl font-extrabold tracking-tight mt-4">Vault Locked</h1>
        <p className="text-xs text-[var(--text-secondary)] mt-1">
          Decrypt locally with your Master Password, Biometrics, or Recovery Key
        </p>
      </div>

      <div className="space-y-4 my-6">
        <div className="grid grid-cols-2 gap-1.5 rounded-xl bg-[var(--bg-input)] p-1 border border-[var(--border-subtle)]">
          <button
            type="button"
            onClick={() => {
              setMode('master');
              setError(null);
            }}
            className={`lox-press rounded-lg py-2 text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer transition-colors ${
              mode === 'master' ? 'bg-cyan-500/20 text-cyan-300' : 'text-[var(--text-muted)]'
            }`}
          >
            <Lock className="w-3.5 h-3.5" />
            Master Password
          </button>
          <button
            type="button"
            onClick={() => {
              setMode('recovery');
              setError(null);
            }}
            className={`lox-press rounded-lg py-2 text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer transition-colors ${
              mode === 'recovery' ? 'bg-cyan-500/20 text-cyan-300' : 'text-[var(--text-muted)]'
            }`}
          >
            <KeyRound className="w-3.5 h-3.5" />
            Recovery Key
          </button>
        </div>

        <form key={mode} onSubmit={handleUnlock} className="lox-card lox-fade-in p-5 space-y-4">
          {(error ?? lastError) && (
            <div
              key={error ?? lastError}
              className="lox-shake rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300"
            >
              {error ?? lastError}
            </div>
          )}

          {mode === 'master' ? (
            <div>
              <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                Master Password
              </label>
              <div className="relative">
                <input
                  type={showPwd ? 'text' : 'password'}
                  className="lox-input pr-11"
                  placeholder="Enter your master password"
                  value={masterPwd}
                  onChange={(e) => setMasterPwd(e.target.value)}
                  autoComplete="current-password"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPwd((v) => !v)}
                  aria-label="Toggle master password visibility"
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)] cursor-pointer"
                >
                  {showPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>
          ) : (
            <div className="space-y-2">
              {!recoveryConfigured && (
                <div className="rounded-xl border border-amber-400/35 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200">
                  Recovery key has not been set up for this vault yet. Unlock with your Master
                  Password, then activate one in <strong>Security → Recovery Key</strong>.
                </div>
              )}
              <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                LV1 Recovery Code or 24-Word Phrase
              </label>
              <textarea
                className="lox-input font-mono text-xs min-h-[100px]"
                placeholder="LV1-XXXX-XXXX-XXXX-... or 24-word BIP-39 phrase"
                value={recoveryInput}
                onChange={(e) => setRecoveryInput(e.target.value)}
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                required
              />
            </div>
          )}

          <button
            type="submit"
            disabled={busy || (mode === 'recovery' && !recoveryConfigured)}
            className="lox-btn-primary w-full py-3.5"
          >
            {busy
              ? `${progressLabel}${elapsedSec > 0 ? ` (${elapsedSec}s)` : ''}`
              : mode === 'master'
                ? 'Unlock Vault'
                : 'Restore Vault'}
          </button>

          {hasLocalBiometricWrap && biometricStatus.available && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleBiometric()}
              className="lox-btn-ghost w-full border-emerald-500/35 text-emerald-300"
            >
              <Fingerprint className="w-4 h-4" />
              Unlock with Fingerprint / Biometrics
            </button>
          )}
        </form>
      </div>

      <button
        type="button"
        onClick={() => void handleSignOut()}
        className="inline-flex items-center justify-center gap-1.5 text-xs text-[var(--text-muted)] hover:text-rose-300 cursor-pointer"
      >
        <LogOut className="w-3.5 h-3.5" />
        Sign out of account
      </button>
    </div>
  );
};
