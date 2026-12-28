import React, { useState } from 'react';
import { createPortal } from 'react-dom';
import {
  Copy,
  Download,
  Eye,
  EyeOff,
  Lock,
  ShieldCheck,
  UserPlus,
  X,
} from 'lucide-react';
import {
  clearShareHash,
  decryptSharedCredentials,
  maskPassword,
  type SharedBundlePayload,
  type SharedCredentialItem,
} from '../../security';
import { useLoxvlt } from '../../store/useLoxvltStore';

interface ImportShareModalProps {
  token: string;
  onDismiss: () => void;
}

export const ImportShareModal: React.FC<ImportShareModalProps> = ({ token, onDismiss }) => {
  const {
    stage,
    categories,
    saveCredential,
    stagePendingSharedImport,
    copySensitive,
    showToast,
  } = useLoxvlt();
  const [passcode, setPasscode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [bundle, setBundle] = useState<SharedBundlePayload | null>(null);
  const [revealed, setRevealed] = useState<Record<number, boolean>>({});
  const [savedIdx, setSavedIdx] = useState<Record<number, boolean>>({});

  const close = () => {
    clearShareHash();
    onDismiss();
  };

  const handleDecrypt = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const dec = await decryptSharedCredentials(token, passcode);
      setBundle(dec);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to decrypt shared credentials.');
    } finally {
      setBusy(false);
    }
  };

  const handleSaveToVault = async (item: SharedCredentialItem, idx: number) => {
    if (!bundle) return;
    if (stage !== 'unlocked' || categories.length === 0) {
      stagePendingSharedImport([item], bundle.senderLabel || 'Trusted Contact', 'signup');
      close();
      return;
    }
    try {
      const now = new Date().toISOString();
      const fallbackCat = categories.find((c) => c.data.name === 'Other') ?? categories[0];
      await saveCredential(null, {
        serviceName: item.serviceName,
        websiteUrl: item.websiteUrl,
        username: item.username,
        userId: item.userId,
        password: item.password,
        categoryId: fallbackCat.id,
        lastPasswordChangedAt: now,
        notes: item.notes,
        isFavourite: false,
        sharedFrom: bundle.senderLabel || 'Trusted Contact',
        sharedReceivedAt: now,
      });
      setSavedIdx((prev) => ({ ...prev, [idx]: true }));
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Could not save credential.', 'error');
    }
  };

  const handleSaveAllUnlocked = async () => {
    if (!bundle || stage !== 'unlocked' || categories.length === 0) return;
    for (let i = 0; i < bundle.items.length; i++) {
      if (!savedIdx[i]) {
        await handleSaveToVault(bundle.items[i], i);
      }
    }
  };

  const handleCreateAccountAndSave = () => {
    if (!bundle) return;
    stagePendingSharedImport(bundle.items, bundle.senderLabel || 'Trusted Contact', 'signup');
    close();
  };

  const handleSignInAndSave = () => {
    if (!bundle) return;
    stagePendingSharedImport(bundle.items, bundle.senderLabel || 'Trusted Contact', 'login');
    close();
  };

  if (typeof document === 'undefined') return null;

  return createPortal(
    <div className="lox-fade-in fixed inset-0 z-[70] flex items-end sm:items-center justify-center bg-slate-950/80 backdrop-blur-sm p-3">
      <div className="lox-sheet-enter lox-card w-full max-w-md max-h-[90dvh] overflow-y-auto p-5 safe-bottom space-y-4">
        <div className="flex items-start justify-between gap-2">
          <div>
            <h2 className="text-lg font-extrabold tracking-tight flex items-center gap-2">
              <ShieldCheck className="w-5 h-5 text-cyan-400" />
              Shared Encrypted Credentials
            </h2>
            <p className="text-[11px] text-[var(--text-muted)]">
              Decrypted locally in your browser — never sent to any server
            </p>
          </div>
          <button
            type="button"
            onClick={close}
            aria-label="Close shared link"
            className="p-1.5 rounded-xl border border-[var(--border-subtle)] text-[var(--text-muted)] cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {!bundle ? (
          <form onSubmit={handleDecrypt} className="space-y-3.5">
            {error && (
              <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                {error}
              </div>
            )}
            <div>
              <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                Enter One-Time Sharing Passcode
              </label>
              <input
                className="lox-input font-mono text-sm tracking-wider"
                placeholder="XXXX-XXXX-XXXX"
                value={passcode}
                onChange={(e) => setPasscode(e.target.value)}
                required
              />
            </div>
            <button type="submit" disabled={busy} className="lox-btn-primary w-full py-3">
              <Lock className="w-4 h-4" />
              {busy ? 'Decrypting Locally…' : 'Decrypt & View Credentials'}
            </button>
          </form>
        ) : (
          <div className="space-y-3">
            <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
              Shared by <strong>{bundle.senderLabel || 'Trusted Contact'}</strong> ·{' '}
              {bundle.items.length} credential(s)
            </div>

            {bundle.items.map((item, idx) => (
              <div key={`${item.serviceName}-${idx}`} className="lox-card p-3.5 space-y-2">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-sm font-bold truncate">{item.serviceName}</div>
                    {(item.username || item.userId) && (
                      <div className="text-xs text-[var(--text-muted)] truncate">
                        {item.username || item.userId}
                      </div>
                    )}
                  </div>
                  {stage === 'unlocked' && (
                    <button
                      type="button"
                      disabled={savedIdx[idx]}
                      onClick={() => void handleSaveToVault(item, idx)}
                      className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/35 bg-cyan-500/12 px-2.5 py-1 text-[11px] font-semibold text-cyan-300 cursor-pointer disabled:opacity-50"
                    >
                      <Download className="w-3 h-3" />
                      {savedIdx[idx] ? 'Saved' : 'Save'}
                    </button>
                  )}
                </div>

                <div className="flex items-center justify-between gap-2 rounded-lg bg-[var(--bg-input)] border border-[var(--border-subtle)] px-3 py-2">
                  <span className="font-mono text-xs truncate">
                    {revealed[idx] ? item.password : maskPassword(item.password, true)}
                  </span>
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      onClick={() => setRevealed((p) => ({ ...p, [idx]: !p[idx] }))}
                      aria-label={revealed[idx] ? 'Hide password' : 'Reveal password'}
                      className="p-1 text-[var(--text-muted)] hover:text-cyan-400 cursor-pointer"
                    >
                      {revealed[idx] ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>
                    <button
                      type="button"
                      onClick={() => void copySensitive(item.password, 'Password')}
                      aria-label="Copy password"
                      className="p-1 text-[var(--text-muted)] hover:text-cyan-400 cursor-pointer"
                    >
                      <Copy className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
                {item.notes && (
                  <p className="text-[11px] text-[var(--text-secondary)] whitespace-pre-wrap">
                    {item.notes}
                  </p>
                )}
              </div>
            ))}

            {stage !== 'unlocked' ? (
              <div className="rounded-2xl border border-cyan-500/35 bg-cyan-500/10 p-3.5 space-y-2.5">
                <div className="text-xs font-semibold text-cyan-100">
                  Save {bundle.items.length > 1 ? 'these credentials' : 'this credential'} securely
                  in LOXVLT
                </div>
                <p className="text-[11px] text-cyan-200/85 leading-relaxed">
                  Create a free zero-knowledge account to keep {bundle.items.length > 1 ? 'them' : 'it'}{' '}
                  encrypted under your <strong>Shared Credentials</strong> section on Home.
                </p>
                <button
                  type="button"
                  onClick={handleCreateAccountAndSave}
                  className="lox-btn-primary w-full py-2.5 text-xs"
                >
                  <UserPlus className="w-4 h-4" />
                  Create LOXVLT Account &amp; Save
                </button>
                <button
                  type="button"
                  onClick={handleSignInAndSave}
                  className="lox-btn-ghost w-full py-2 text-xs"
                >
                  Already have an account? Sign In &amp; Save
                </button>
              </div>
            ) : (
              bundle.items.some((_, i) => !savedIdx[i]) && (
                <button
                  type="button"
                  onClick={() => void handleSaveAllUnlocked()}
                  className="lox-btn-primary w-full py-2.5 text-xs"
                >
                  <Download className="w-4 h-4" />
                  Save All to Shared Credentials
                </button>
              )
            )}

            <button type="button" onClick={close} className="lox-btn-ghost w-full text-xs">
              Done &amp; Clear Link from Address Bar
            </button>
          </div>
        )}
      </div>
    </div>,
    document.body
  );
};
