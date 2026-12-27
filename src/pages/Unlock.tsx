import React, { useState } from 'react';
import { Eye, EyeOff, Fingerprint, KeyRound, Lock, LogOut } from 'lucide-react';
import { useLoxvlt } from '../store/useLoxvltStore';
import { BrandLogo } from '../components/common/BrandLogo';

export const Unlock: React.FC = () => {
  const {
    user,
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
  const [recoveryPhrase, setRecoveryPhrase] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      if (mode === 'master') {
        await unlockWithMasterPassword(masterPwd);
        setMasterPwd('');
      } else {
        await unlockWithRecoveryPhrase(recoveryPhrase);
        setRecoveryPhrase('');
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to decrypt vault. Verify your credentials and try again.'
      );
    } finally {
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

  return (
    <div className="lox-shell flex flex-col justify-between px-5 py-10 safe-top safe-bottom">
      <div className="flex flex-col items-center text-center mt-6">
        <BrandLogo variant="long" className="h-16 mb-3" />
        <p className="text-xs text-[var(--text-muted)]">{user?.email}</p>
        <h1 className="text-2xl font-extrabold tracking-tight mt-4">Vault Locked</h1>
        <p className="text-xs text-[var(--text-secondary)] mt-1">
          Decrypt your vault locally using your Master Password, Biometrics, or 24-word Recovery Key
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
            className={`rounded-lg py-2 text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer ${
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
            className={`rounded-lg py-2 text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer ${
              mode === 'recovery' ? 'bg-cyan-500/20 text-cyan-300' : 'text-[var(--text-muted)]'
            }`}
          >
            <KeyRound className="w-3.5 h-3.5" />
            Recovery Phrase
          </button>
        </div>

        <form onSubmit={handleUnlock} className="lox-card p-5 space-y-4">
          {(error ?? lastError) && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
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
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)] cursor-pointer"
                >
                  {showPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>
          ) : (
            <div>
              <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                24-Word BIP-39 Recovery Phrase (New Phone Restore)
              </label>
              <textarea
                className="lox-input font-mono text-xs min-h-[100px]"
                placeholder="word1 word2 word3 ... word24"
                value={recoveryPhrase}
                onChange={(e) => setRecoveryPhrase(e.target.value)}
                autoCapitalize="none"
                autoCorrect="off"
                required
              />
            </div>
          )}

          <button type="submit" disabled={busy} className="lox-btn-primary w-full py-3.5">
            {busy ? 'Deriving Argon2id Key…' : mode === 'master' ? 'Unlock Vault' : 'Restore Vault'}
          </button>

          {hasLocalBiometricWrap && biometricStatus.available && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleBiometric()}
              className="lox-btn-ghost w-full border-emerald-500/35 text-emerald-300"
            >
              <Fingerprint className="w-4 h-4" />
              Unlock with Biometrics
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
