import React, { useState } from 'react';
import {
  CheckCircle2,
  ChevronRight,
  Clipboard,
  Clock,
  Download,
  Eye,
  EyeOff,
  FileText,
  Info,
  LogOut,
  Palette,
  RefreshCw,
  Share2,
  Shield,
  Trash2,
  Upload,
  User,
} from 'lucide-react';
import { useLoxvlt } from '../store/useLoxvltStore';
import { exportEncryptedBackupJson, triggerBackupDownload } from '../services/backupService';
import { SheetModal, Toggle } from '../components/common/UiPrimitives';
import { ShareCredentialsModal } from '../components/settings/ShareCredentialsModal';
import { RestoreBackupModal } from '../components/settings/RestoreBackupModal';

export const Settings: React.FC = () => {
  const {
    user,
    vaultBundle,
    preferences,
    updatePreferences,
    online,
    syncing,
    syncNow,
    navigate,
    handleSignOut,
    deleteAccountPermanently,
    showToast,
  } = useLoxvlt();

  const [deleteOpen, setDeleteOpen] = useState(false);
  const [accountPwd, setAccountPwd] = useState('');
  const [showDelPwd, setShowDelPwd] = useState(false);
  const [confirmWord, setConfirmWord] = useState('');
  const [delBusy, setDelBusy] = useState(false);
  const [delStatus, setDelStatus] = useState('Verifying Master Password…');
  const [delElapsed, setDelElapsed] = useState(0);
  const [delErr, setDelErr] = useState<string | null>(null);
  const [clipOpen, setClipOpen] = useState(false);
  const [revealOpen, setRevealOpen] = useState(false);
  const [shareOpen, setShareOpen] = useState(false);
  const [restoreOpen, setRestoreOpen] = useState(false);

  const appVersion = import.meta.env.VITE_APP_VERSION || '1.0.0';

  const handleExportBackup = async () => {
    if (!vaultBundle) return;
    try {
      const json = await exportEncryptedBackupJson(vaultBundle);
      const method = await triggerBackupDownload(json);
      showToast(
        method === 'shared'
          ? 'Encrypted backup ready to save or share.'
          : method === 'copied'
            ? 'Encrypted backup JSON copied to clipboard.'
            : 'Zero-knowledge encrypted backup downloaded.',
        'success'
      );
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Backup export failed.', 'error');
    }
  };

  const handleDeleteAccount = async (e: React.FormEvent) => {
    e.preventDefault();
    setDelErr(null);
    if (confirmWord.trim().toUpperCase() !== 'DELETE') {
      setDelErr('Type DELETE to confirm permanent account deletion.');
      return;
    }
    setDelBusy(true);
    setDelElapsed(0);
    setDelStatus('Verifying Master Password…');
    const started = Date.now();
    const tick = window.setInterval(() => {
      setDelElapsed(Math.floor((Date.now() - started) / 1000));
    }, 500);
    try {
      await deleteAccountPermanently(accountPwd, (label) => setDelStatus(label));
      setDeleteOpen(false);
    } catch (err) {
      setDelErr(err instanceof Error ? err.message : 'Account deletion failed.');
    } finally {
      window.clearInterval(tick);
      setDelBusy(false);
    }
  };

  return (
    <div className="px-4 pt-5 pb-28 lg:px-8 lg:py-8 lg:pb-12 space-y-4 safe-top">
      <header className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight">Settings</h1>
          <p className="text-xs text-[var(--text-muted)]">Zero-Knowledge Vault · AES-256</p>
        </div>
        <button
          type="button"
          onClick={() => void syncNow()}
          disabled={syncing}
          className="lox-btn-ghost !py-1.5 !px-3 text-xs"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
          Sync
        </button>
      </header>

      {/* Profile Card */}
      <div className="lox-card-accent p-4 flex items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <div className="w-12 h-12 shrink-0 rounded-2xl bg-cyan-500/15 border border-cyan-400/35 flex items-center justify-center text-cyan-300">
            <User className="w-6 h-6" />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-bold truncate">
              {(user?.user_metadata?.display_name as string) || 'LOXVLT User'}
            </div>
            <div className="text-xs text-[var(--text-muted)] truncate">{user?.email}</div>
          </div>
        </div>
        <span className="shrink-0 inline-flex items-center gap-1 rounded-full bg-emerald-500/15 border border-emerald-400/35 px-2.5 py-1 text-[11px] font-semibold text-emerald-300">
          <CheckCircle2 className="w-3 h-3" />
          {online ? 'Synced' : 'Offline'}
        </span>
      </div>

      {/* Preferences & Security */}
      <section className="space-y-2">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)] px-1">
          Preferences & Security
        </h2>
        <div className="lox-card divide-y divide-[var(--border-subtle)] overflow-hidden">
          <div className="px-4 py-3.5 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <Palette className="w-4 h-4 text-sky-400" />
              <div>
                <div className="text-sm font-semibold">Theme</div>
                <div className="text-[11px] text-[var(--text-muted)]">
                  {preferences.theme === 'dark' ? 'Dark Mode' : 'Light Mode'}
                </div>
              </div>
            </div>
            <Toggle
              checked={preferences.theme === 'dark'}
              label="Toggle dark mode"
              onChange={(dark) => updatePreferences({ theme: dark ? 'dark' : 'light' })}
            />
          </div>

          <button
            type="button"
            onClick={() => navigate('security')}
            className="w-full px-4 py-3.5 flex items-center justify-between cursor-pointer hover:bg-[var(--bg-card-hover)]"
          >
            <div className="flex items-center gap-3">
              <Clock className="w-4 h-4 text-cyan-400" />
              <div className="text-left">
                <div className="text-sm font-semibold">Auto-Lock Timer</div>
                <div className="text-[11px] text-[var(--text-muted)]">Locks when inactive</div>
              </div>
            </div>
            <span className="text-xs font-semibold text-cyan-300">
              {preferences.autoLockMinutes === 0 ? 'Immediate' : `${preferences.autoLockMinutes} min`}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setClipOpen(true)}
            className="w-full px-4 py-3.5 flex items-center justify-between cursor-pointer hover:bg-[var(--bg-card-hover)]"
          >
            <div className="flex items-center gap-3">
              <Clipboard className="w-4 h-4 text-violet-400" />
              <div className="text-left">
                <div className="text-sm font-semibold">Clipboard Clear</div>
                <div className="text-[11px] text-[var(--text-muted)]">Clear copied passwords</div>
              </div>
            </div>
            <span className="text-xs font-semibold text-violet-300">
              {preferences.clipboardClearSeconds === 0
                ? 'Off'
                : `${preferences.clipboardClearSeconds} sec`}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setRevealOpen(true)}
            className="w-full px-4 py-3.5 flex items-center justify-between cursor-pointer hover:bg-[var(--bg-card-hover)]"
          >
            <div className="flex items-center gap-3">
              <Shield className="w-4 h-4 text-emerald-400" />
              <div className="text-left">
                <div className="text-sm font-semibold">Password Hide Timer</div>
                <div className="text-[11px] text-[var(--text-muted)]">Auto-hide revealed value</div>
              </div>
            </div>
            <span className="text-xs font-semibold text-emerald-300">
              {preferences.revealSeconds} sec
            </span>
          </button>

          <button
            type="button"
            onClick={() => setShareOpen(true)}
            className="w-full px-4 py-3.5 flex items-center justify-between cursor-pointer hover:bg-[var(--bg-card-hover)]"
          >
            <div className="flex items-center gap-3">
              <Share2 className="w-4 h-4 text-emerald-400" />
              <div className="text-left">
                <div className="text-sm font-semibold">Share Selective Credentials</div>
                <div className="text-[11px] text-[var(--text-muted)]">
                  Encrypted link via Gmail or trusted chat
                </div>
              </div>
            </div>
            <ChevronRight className="w-4 h-4 text-[var(--text-muted)]" />
          </button>

          <button
            type="button"
            onClick={() => void handleExportBackup()}
            className="w-full px-4 py-3.5 flex items-center justify-between cursor-pointer hover:bg-[var(--bg-card-hover)]"
          >
            <div className="flex items-center gap-3">
              <Download className="w-4 h-4 text-cyan-400" />
              <div className="text-left">
                <div className="text-sm font-semibold">Export Encrypted Backup</div>
                <div className="text-[11px] text-[var(--text-muted)]">Save or share zero-knowledge archive</div>
              </div>
            </div>
            <ChevronRight className="w-4 h-4 text-[var(--text-muted)]" />
          </button>

          <button
            type="button"
            onClick={() => setRestoreOpen(true)}
            className="w-full px-4 py-3.5 flex items-center justify-between cursor-pointer hover:bg-[var(--bg-card-hover)]"
          >
            <div className="flex items-center gap-3">
              <Upload className="w-4 h-4 text-emerald-400" />
              <div className="text-left">
                <div className="text-sm font-semibold">Restore Encrypted Backup</div>
                <div className="text-[11px] text-[var(--text-muted)]">Import records from a .json archive</div>
              </div>
            </div>
            <ChevronRight className="w-4 h-4 text-[var(--text-muted)]" />
          </button>
        </div>
      </section>

      {/* Information & Legal */}
      <section className="space-y-2">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)] px-1">
          Information & Legal
        </h2>
        <div className="lox-card divide-y divide-[var(--border-subtle)] overflow-hidden">
          <button
            type="button"
            onClick={() => navigate('about')}
            className="w-full px-4 py-3.5 flex items-center justify-between cursor-pointer hover:bg-[var(--bg-card-hover)]"
          >
            <div className="flex items-center gap-3">
              <Info className="w-4 h-4 text-cyan-400" />
              <span className="text-sm font-semibold">About LOXVLT & Developer</span>
            </div>
            <ChevronRight className="w-4 h-4 text-[var(--text-muted)]" />
          </button>

          <a
            href="./privacy-policy.html"
            target="_blank"
            rel="noopener noreferrer"
            className="w-full px-4 py-3.5 flex items-center justify-between hover:bg-[var(--bg-card-hover)]"
          >
            <div className="flex items-center gap-3">
              <FileText className="w-4 h-4 text-violet-400" />
              <span className="text-sm font-semibold">Privacy Policy</span>
            </div>
            <ChevronRight className="w-4 h-4 text-[var(--text-muted)]" />
          </a>

          <a
            href="./terms.html"
            target="_blank"
            rel="noopener noreferrer"
            className="w-full px-4 py-3.5 flex items-center justify-between hover:bg-[var(--bg-card-hover)]"
          >
            <div className="flex items-center gap-3">
              <Shield className="w-4 h-4 text-indigo-400" />
              <span className="text-sm font-semibold">Terms & Conditions</span>
            </div>
            <ChevronRight className="w-4 h-4 text-[var(--text-muted)]" />
          </a>

          <div className="px-4 py-3.5 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <Info className="w-4 h-4 text-emerald-400" />
              <span className="text-sm font-semibold">App Version</span>
            </div>
            <span className="text-xs font-mono text-[var(--text-muted)]">v{appVersion}</span>
          </div>
        </div>
      </section>

      <button type="button" onClick={() => void handleSignOut()} className="lox-btn-ghost w-full">
        <LogOut className="w-4 h-4" />
        Sign Out
      </button>

      {/* Danger Zone */}
      <section className="space-y-2">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-rose-400/90 px-1">
          Danger Zone
        </h2>
        <button
          type="button"
          onClick={() => {
            setDelErr(null);
            setAccountPwd('');
            setConfirmWord('');
            setDeleteOpen(true);
          }}
          className="lox-btn-danger w-full justify-between px-4 py-3.5"
        >
          <div className="flex items-center gap-3">
            <Trash2 className="w-5 h-5" />
            <div className="text-left">
              <div className="text-sm font-bold">Delete Account</div>
              <div className="text-[11px] opacity-80">Permanently wipe vault & auth account</div>
            </div>
          </div>
          <ChevronRight className="w-4 h-4" />
        </button>
      </section>

      {/* Clipboard Timer Modal */}
      <SheetModal open={clipOpen} onClose={() => setClipOpen(false)} title="Clipboard Clear Timer">
        <div className="space-y-2">
          {[15, 30, 60, 0].map((sec) => (
            <button
              key={sec}
              type="button"
              onClick={() => {
                updatePreferences({ clipboardClearSeconds: sec });
                setClipOpen(false);
              }}
              className={`lox-card w-full px-4 py-3 text-left text-sm flex items-center justify-between cursor-pointer ${
                preferences.clipboardClearSeconds === sec ? 'border-cyan-400 text-cyan-300' : ''
              }`}
            >
              <span>{sec === 0 ? 'Disabled' : `${sec} seconds`}</span>
              {preferences.clipboardClearSeconds === sec && <CheckCircle2 className="w-4 h-4" />}
            </button>
          ))}
        </div>
      </SheetModal>

      {/* Password Reveal Timer Modal */}
      <SheetModal open={revealOpen} onClose={() => setRevealOpen(false)} title="Password Auto-Hide Timer">
        <div className="space-y-2">
          {[10, 15, 30, 60].map((sec) => (
            <button
              key={sec}
              type="button"
              onClick={() => {
                updatePreferences({ revealSeconds: sec });
                setRevealOpen(false);
              }}
              className={`lox-card w-full px-4 py-3 text-left text-sm flex items-center justify-between cursor-pointer ${
                preferences.revealSeconds === sec ? 'border-cyan-400 text-cyan-300' : ''
              }`}
            >
              <span>{sec} seconds</span>
              {preferences.revealSeconds === sec && <CheckCircle2 className="w-4 h-4" />}
            </button>
          ))}
        </div>
      </SheetModal>

      {/* Permanent Account Deletion Modal */}
      <SheetModal
        open={deleteOpen}
        onClose={() => setDeleteOpen(false)}
        title="Delete Account Permanently"
        subtitle="Master Password verification required — this action cannot be undone"
      >
        <form onSubmit={handleDeleteAccount} className="space-y-3.5">
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200 leading-relaxed">
            This permanently deletes your encrypted credentials, categories, trusted devices, key
            envelopes, profile, local cache, and Backend authentication account.
          </div>
          {delErr && (
            <div className="rounded-xl border border-rose-500/50 bg-rose-500/15 px-3 py-2 text-xs text-rose-200 leading-relaxed">
              {delErr}
            </div>
          )}
          <div>
            <label className="block text-[11px] font-medium text-[var(--text-secondary)] mb-1">
              Master Password
            </label>
            <div className="relative">
              <input
                type={showDelPwd ? 'text' : 'password'}
                className="lox-input pr-11"
                placeholder="Enter your vault Master Password"
                value={accountPwd}
                onChange={(e) => setAccountPwd(e.target.value)}
                autoComplete="current-password"
                required
              />
              <button
                type="button"
                onClick={() => setShowDelPwd((v) => !v)}
                aria-label={showDelPwd ? 'Hide password' : 'Show password'}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)] cursor-pointer"
              >
                {showDelPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>
          <div>
            <label className="block text-[11px] font-medium text-[var(--text-secondary)] mb-1">
              Type <strong>DELETE</strong> to confirm
            </label>
            <input
              className="lox-input font-mono uppercase"
              placeholder='Type "DELETE" to confirm'
              value={confirmWord}
              onChange={(e) => setConfirmWord(e.target.value)}
              autoCapitalize="characters"
              autoCorrect="off"
              spellCheck={false}
              required
            />
          </div>
          <button type="submit" disabled={delBusy} className="lox-btn-danger w-full">
            {delBusy
              ? `${delStatus}${delElapsed > 0 ? ` (${delElapsed}s)` : ''}`
              : 'Permanently Delete My Account'}
          </button>
        </form>
      </SheetModal>

      <ShareCredentialsModal open={shareOpen} onClose={() => setShareOpen(false)} />
      <RestoreBackupModal open={restoreOpen} onClose={() => setRestoreOpen(false)} />
    </div>
  );
};
