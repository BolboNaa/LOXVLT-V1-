import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  Pencil,
  ShieldCheck,
  Star,
  Trash2,
} from 'lucide-react';
import { maskPassword, type CredentialRecord } from '../../security';
import { useLoxvlt } from '../../store/useLoxvltStore';
import { SheetModal } from '../common/UiPrimitives';
import { CategoryIcon, serviceMonogramColor } from '../common/CategoryIcon';

interface ViewCredentialProps {
  record: CredentialRecord | null;
  onClose: () => void;
  onEdit: (record: CredentialRecord) => void;
}

export const ViewCredential: React.FC<ViewCredentialProps> = ({ record, onClose, onEdit }) => {
  const {
    credentials,
    categories,
    preferences,
    copySensitive,
    deleteCredential,
    toggleFavourite,
    verifyBiometricsForReveal,
    verifyMasterPassword,
    hasLocalBiometricWrap,
    showToast,
  } = useLoxvlt();
  const [revealed, setRevealed] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [hideCountdown, setHideCountdown] = useState<number | null>(null);
  const [favPending, setFavPending] = useState(false);
  const [reauthOpen, setReauthOpen] = useState(false);
  const [reauthPwd, setReauthPwd] = useState('');
  const [reauthBusy, setReauthBusy] = useState(false);
  const [reauthErr, setReauthErr] = useState<string | null>(null);

  const liveRecord = record ? (credentials.find((c) => c.id === record.id) ?? record) : null;

  useEffect(() => {
    setRevealed(false);
    setConfirmDelete(false);
    setHideCountdown(null);
    setReauthOpen(false);
    setReauthPwd('');
    setReauthErr(null);
  }, [record?.id]);

  // Auto re-hide revealed password after configurable interval
  useEffect(() => {
    if (!revealed || preferences.revealSeconds <= 0) {
      setHideCountdown(null);
      return;
    }
    setHideCountdown(preferences.revealSeconds);
    const interval = window.setInterval(() => {
      setHideCountdown((prev) => {
        if (prev === null || prev <= 1) {
          setRevealed(false);
          return null;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(interval);
  }, [preferences.revealSeconds, revealed]);

  if (!liveRecord) return null;

  const activeRecord = liveRecord;
  const category = categories.find((c) => c.id === activeRecord.data.categoryId);
  const safeWebsiteUrl = (() => {
    const raw = activeRecord.data.websiteUrl?.trim();
    if (!raw) return null;
    try {
      const candidate = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
      const parsed = new URL(candidate);
      return parsed.protocol === 'https:' || parsed.protocol === 'http:' ? parsed.href : null;
    } catch {
      return null;
    }
  })();
  const formattedDate = (() => {
    const d = new Date(activeRecord.data.lastPasswordChangedAt || activeRecord.data.createdAt);
    return Number.isNaN(d.getTime())
      ? 'Unknown'
      : d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
  })();

  const handleToggleReveal = async () => {
    if (revealed) {
      setRevealed(false);
      return;
    }
    if (preferences.requireReauthToReveal) {
      if (hasLocalBiometricWrap) {
        const result = await verifyBiometricsForReveal();
        if (result === 'ok') {
          setRevealed(true);
          return;
        }
        if (result === 'cancelled') {
          showToast('Authentication cancelled.', 'info');
          return;
        }
        // Invalidated or unavailable: fall through to Master Password re-auth prompt
      }
      // Fail closed: require Master Password when biometrics are unavailable
      setReauthErr(null);
      setReauthPwd('');
      setReauthOpen(true);
      return;
    }
    setRevealed(true);
  };

  const handleReauthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setReauthErr(null);
    if (!reauthPwd) {
      setReauthErr('Enter your Master Password.');
      return;
    }
    setReauthBusy(true);
    try {
      const ok = await verifyMasterPassword(reauthPwd);
      if (!ok) {
        setReauthErr('Incorrect Master Password.');
        return;
      }
      setReauthOpen(false);
      setReauthPwd('');
      setRevealed(true);
    } catch (err) {
      setReauthErr(err instanceof Error ? err.message : 'Verification failed.');
    } finally {
      setReauthBusy(false);
    }
  };

  const handleToggleFav = async () => {
    if (favPending) return;
    setFavPending(true);
    try {
      await toggleFavourite(activeRecord);
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Could not update favourite.', 'error');
    } finally {
      setFavPending(false);
    }
  };

  const handleDelete = async () => {
    await deleteCredential(activeRecord);
    onClose();
  };

  const initials = activeRecord.data.serviceName.trim().slice(0, 2).toUpperCase() || 'LV';

  return (
    <SheetModal open={Boolean(record)} onClose={onClose} title="Credential Details">
      <div className="space-y-3.5">
        <div className="flex items-center justify-center">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-input)] px-3 py-1 text-[11px] font-medium text-[var(--text-secondary)]">
            <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
            Zero-Knowledge AES-256 Vault
          </span>
        </div>

        {/* Header Card */}
        <div className="lox-card-accent p-4 flex items-center gap-3.5">
          <div
            className={`w-14 h-14 shrink-0 rounded-2xl border bg-gradient-to-br flex items-center justify-center font-extrabold text-lg ${serviceMonogramColor(
              activeRecord.data.serviceName
            )}`}
          >
            {initials}
          </div>
          <div className="min-w-0 flex-1">
            <h3 className="text-lg font-bold truncate">{activeRecord.data.serviceName}</h3>
            {category && (
              <span className="inline-flex items-center gap-1.5 rounded-full bg-cyan-500/12 border border-cyan-500/25 px-2.5 py-0.5 text-[11px] font-medium text-cyan-300 mt-1">
                <CategoryIcon icon={category.data.icon} className="w-3 h-3" />
                {category.data.name}
              </span>
            )}
            {safeWebsiteUrl && (
              <a
                href={safeWebsiteUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-1 text-xs text-cyan-400 hover:underline mt-1 truncate"
              >
                <span className="truncate">{activeRecord.data.websiteUrl}</span>
                <ExternalLink className="w-3 h-3 shrink-0" />
              </a>
            )}
          </div>
          <button
            type="button"
            disabled={favPending}
            onClick={() => void handleToggleFav()}
            aria-label={activeRecord.data.isFavourite ? 'Remove from favourites' : 'Add to favourites'}
            aria-pressed={activeRecord.data.isFavourite}
            className={`p-2 rounded-xl border cursor-pointer transition-colors ${
              activeRecord.data.isFavourite
                ? 'border-amber-400/50 bg-amber-500/15 text-amber-400'
                : 'border-[var(--border-subtle)] text-[var(--text-muted)] hover:text-amber-300'
            }`}
          >
            <Star
              className={`w-5 h-5 transition-colors ${
                activeRecord.data.isFavourite ? 'fill-amber-400 text-amber-400 lox-star-pop' : ''
              }`}
            />
          </button>
        </div>

        {/* Separate Username field */}
        {activeRecord.data.username && (
          <div className="lox-card px-4 py-3 flex items-center justify-between gap-2">
            <div className="min-w-0">
              <div className="text-[11px] text-[var(--text-muted)]">Username</div>
              <div className="text-sm font-semibold truncate mt-0.5">{activeRecord.data.username}</div>
            </div>
            <button
              type="button"
              onClick={() => void copySensitive(activeRecord.data.username!, 'Username', 0)}
              aria-label="Copy username"
              className="p-2 rounded-xl text-cyan-400 hover:bg-cyan-500/10 cursor-pointer"
            >
              <Copy className="w-4 h-4" />
            </button>
          </div>
        )}

        {/* Separate User ID field */}
        {activeRecord.data.userId && (
          <div className="lox-card px-4 py-3 flex items-center justify-between gap-2">
            <div className="min-w-0">
              <div className="text-[11px] text-[var(--text-muted)]">User ID</div>
              <div className="text-sm font-semibold truncate mt-0.5">{activeRecord.data.userId}</div>
            </div>
            <button
              type="button"
              onClick={() => void copySensitive(activeRecord.data.userId!, 'User ID', 0)}
              aria-label="Copy user ID"
              className="p-2 rounded-xl text-cyan-400 hover:bg-cyan-500/10 cursor-pointer"
            >
              <Copy className="w-4 h-4" />
            </button>
          </div>
        )}

        {/* Password Card with Masked Preview */}
        <div className="lox-card-accent px-4 py-3.5 flex items-center justify-between gap-2">
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 text-[11px] text-[var(--text-muted)]">
              <span>Password</span>
              {revealed && hideCountdown !== null && (
                <span className="text-cyan-400 font-medium">hides in {hideCountdown}s</span>
              )}
            </div>
            <div className="font-mono text-base font-semibold tracking-wide break-all mt-1">
              {revealed ? activeRecord.data.password : maskPassword(activeRecord.data.password, true)}
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void handleToggleReveal()}
              aria-label={revealed ? 'Hide password' : 'Reveal password'}
              className="p-2 rounded-xl border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-cyan-400 cursor-pointer"
            >
              {revealed ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
            <button
              type="button"
              onClick={() => void copySensitive(activeRecord.data.password, 'Password')}
              className="lox-btn-primary !py-2 !px-3.5 text-xs"
            >
              Copy
            </button>
          </div>
        </div>

        {/* Last Password Changed */}
        <div className="flex items-center gap-2 text-xs text-[var(--text-muted)] px-1">
          <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
          <span>Last Password Changed: {formattedDate}</span>
        </div>

        {/* Notes */}
        {activeRecord.data.notes && (
          <div className="lox-card p-3.5">
            <div className="text-[11px] text-[var(--text-muted)] mb-1">Notes</div>
            <p className="text-xs leading-relaxed text-[var(--text-secondary)] whitespace-pre-wrap">
              {activeRecord.data.notes}
            </p>
          </div>
        )}

        {/* Action buttons */}
        {!confirmDelete ? (
          <div className="grid grid-cols-2 gap-3 pt-2">
            <button
              type="button"
              onClick={() => {
                onClose();
                onEdit(activeRecord);
              }}
              className="lox-btn-ghost border-cyan-500/40 text-cyan-300"
            >
              <Pencil className="w-4 h-4" />
              Edit Credential
            </button>
            <button
              type="button"
              onClick={() => setConfirmDelete(true)}
              className="lox-btn-danger"
            >
              <AlertTriangle className="w-4 h-4" />
              Delete
            </button>
          </div>
        ) : (
          <div className="rounded-2xl border border-rose-500/45 bg-rose-500/10 p-3.5 space-y-2.5">
            <p className="text-xs text-rose-200 font-medium">
              Permanently delete <strong>{activeRecord.data.serviceName}</strong> from your vault?
            </p>
            <div className="grid grid-cols-2 gap-2.5">
              <button
                type="button"
                onClick={() => setConfirmDelete(false)}
                className="lox-btn-ghost text-xs"
              >
                Cancel
              </button>
              <button type="button" onClick={() => void handleDelete()} className="lox-btn-danger text-xs">
                <Trash2 className="w-3.5 h-3.5" />
                Confirm Delete
              </button>
            </div>
          </div>
        )}
        {reauthOpen && (
          <form
            onSubmit={(e) => void handleReauthSubmit(e)}
            className="rounded-2xl border border-cyan-500/40 bg-cyan-500/10 p-3.5 space-y-2.5"
          >
            <div className="text-xs font-semibold text-cyan-200">
              Confirm your Master Password to reveal this password
            </div>
            {reauthErr && <div className="text-[11px] text-rose-300">{reauthErr}</div>}
            <input
              type="password"
              autoFocus
              className="lox-input text-xs"
              placeholder="Master Password"
              value={reauthPwd}
              onChange={(e) => setReauthPwd(e.target.value)}
            />
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => {
                  setReauthOpen(false);
                  setReauthPwd('');
                  setReauthErr(null);
                }}
                className="lox-btn-ghost text-xs"
              >
                Cancel
              </button>
              <button type="submit" disabled={reauthBusy} className="lox-btn-primary text-xs">
                {reauthBusy ? 'Verifying…' : 'Verify & Reveal'}
              </button>
            </div>
          </form>
        )}
      </div>
    </SheetModal>
  );
};
