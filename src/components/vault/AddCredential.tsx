import React, { useEffect, useState } from 'react';
import { Eye, EyeOff, RefreshCw, Sparkles, Star } from 'lucide-react';
import {
  DEFAULT_GENERATOR_OPTIONS,
  generateSecurePassword,
  type CredentialRecord,
} from '../../security';
import { useLoxvlt } from '../../store/useLoxvltStore';
import { SheetModal } from '../common/UiPrimitives';

interface AddCredentialProps {
  open: boolean;
  existing: CredentialRecord | null;
  onClose: () => void;
  onSaved?: (rec: CredentialRecord) => void;
}

export const AddCredential: React.FC<AddCredentialProps> = ({
  open,
  existing,
  onClose,
  onSaved,
}) => {
  const { credentials, categories, vaultMeta, saveCredential, showToast } = useLoxvlt();
  const [serviceName, setServiceName] = useState('');
  const [websiteUrl, setWebsiteUrl] = useState('');
  const [username, setUsername] = useState('');
  const [userId, setUserId] = useState('');
  const [password, setPassword] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [categoryId, setCategoryId] = useState('');
  const [lastChangedDate, setLastChangedDate] = useState('');
  const [notes, setNotes] = useState('');
  const [isFavourite, setIsFavourite] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const normalizeName = (s: string) => s.trim().toLowerCase().replace(/\s+/g, ' ');
  const extractHost = (raw: string): string => {
    const trimmed = raw.trim();
    if (!trimmed) return '';
    try {
      const url = new URL(/^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`);
      return url.hostname.replace(/^www\./i, '').toLowerCase();
    } catch {
      return trimmed.toLowerCase();
    }
  };

  const duplicateMatch = serviceName.trim()
    ? credentials.find(
        (c) =>
          c.id !== existing?.id &&
          normalizeName(c.data.serviceName) === normalizeName(serviceName)
      )
    : undefined;

  const sameHostMatches = (() => {
    const host = extractHost(websiteUrl);
    if (!host) return [];
    return credentials.filter(
      (c) =>
        c.id !== existing?.id &&
        c.data.websiteUrl &&
        extractHost(c.data.websiteUrl) === host
    );
  })();

  useEffect(() => {
    if (!open) return;
    setError(null);
    setShowPwd(false);
    if (existing) {
      setServiceName(existing.data.serviceName);
      setWebsiteUrl(existing.data.websiteUrl ?? '');
      setUsername(existing.data.username ?? '');
      setUserId(existing.data.userId ?? '');
      setPassword(existing.data.password);
      setCategoryId(existing.data.categoryId);
      setLastChangedDate(existing.data.lastPasswordChangedAt.slice(0, 10));
      setNotes(existing.data.notes ?? '');
      setIsFavourite(existing.data.isFavourite);
    } else {
      setServiceName('');
      setWebsiteUrl('');
      setUsername('');
      setUserId('');
      setPassword('');
      setCategoryId(categories[0]?.id ?? '');
      setLastChangedDate(new Date().toISOString().slice(0, 10));
      setNotes('');
      setIsFavourite(false);
    }
  }, [categories, existing, open]);

  const handleQuickGenerate = () => {
    const res = generateSecurePassword({
      ...DEFAULT_GENERATOR_OPTIONS,
      length: 18,
      includeFavoritePhrase: Boolean(vaultMeta.initialFavoritePhrase),
      favoritePhrase: vaultMeta.initialFavoritePhrase ?? '',
    });
    setPassword(res.value);
    setShowPwd(true);
    showToast(`Generated ${res.strengthLabel.toLowerCase()} password (${res.entropyBits} bits).`, 'info');
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!serviceName.trim()) {
      setError('App / Website / Service name is required.');
      return;
    }
    if (duplicateMatch) {
      setError(
        `A credential named "${duplicateMatch.data.serviceName}" already exists. Use a unique label for multiple accounts — e.g. "${serviceName.trim()} - Biplab" or "${serviceName.trim()} - Rajashree".`
      );
      return;
    }
    if (!password) {
      setError('Password is required.');
      return;
    }
    if (!categoryId) {
      setError('Please select a category.');
      return;
    }

    setSaving(true);
    try {
      const isoDate = lastChangedDate
        ? new Date(`${lastChangedDate}T12:00:00.000Z`).toISOString()
        : new Date().toISOString();

      const saved = await saveCredential(existing, {
        serviceName,
        websiteUrl,
        username,
        userId,
        password,
        categoryId,
        lastPasswordChangedAt:
          existing && lastChangedDate === existing.data.lastPasswordChangedAt.slice(0, 10)
            ? existing.data.lastPasswordChangedAt
            : isoDate,
        notes,
        isFavourite,
      });
      onSaved?.(saved);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save encrypted credential.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <SheetModal
      open={open}
      onClose={onClose}
      title={existing ? 'Edit Credential' : 'Add Credential'}
      subtitle="All fields are encrypted locally with AES-256-GCM before sync"
    >
      <form onSubmit={handleSubmit} className="space-y-3.5">
        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
            {error}
          </div>
        )}

        <div>
          <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
            App / Website / Service *
          </label>
          <input
            className={`lox-input ${duplicateMatch ? 'border-rose-500/60 focus:border-rose-400' : ''}`}
            placeholder="e.g. YouTube - Biplab, HDFC Banking"
            value={serviceName}
            onChange={(e) => setServiceName(e.target.value)}
            required
          />
          {duplicateMatch && (
            <p className="mt-1 text-[11px] text-rose-300 leading-snug">
              &ldquo;{duplicateMatch.data.serviceName}&rdquo; already exists. Use a unique label
              for multiple accounts (e.g. <strong>{serviceName.trim()} - Biplab</strong>).
            </p>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
              Category *
            </label>
            <select
              className="lox-input"
              value={categoryId}
              onChange={(e) => setCategoryId(e.target.value)}
              required
            >
              {categories.map((c) => (
                <option key={c.id} value={c.id} className="bg-slate-900 text-slate-100">
                  {c.data.name}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
              Last Password Changed
            </label>
            <input
              type="date"
              className="lox-input"
              value={lastChangedDate}
              onChange={(e) => setLastChangedDate(e.target.value)}
            />
          </div>
        </div>

        <div>
          <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
            Website URL (optional)
          </label>
          <input
            className="lox-input"
            placeholder="https://example.com"
            value={websiteUrl}
            onChange={(e) => setWebsiteUrl(e.target.value)}
          />
          {sameHostMatches.length > 0 && (
            <p className="mt-1 text-[11px] text-amber-300 leading-snug">
              You already have {sameHostMatches.length} saved account
              {sameHostMatches.length > 1 ? 's' : ''} for this site (
              {sameHostMatches.map((m) => m.data.serviceName).join(', ')}). Keep the label unique
              (e.g. <em>Site - Person</em>).
            </p>
          )}
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
              Username
            </label>
            <input
              className="lox-input"
              placeholder="alex_dev"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoCapitalize="none"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
              User ID (separate)
            </label>
            <input
              className="lox-input"
              placeholder="GH-904821"
              value={userId}
              onChange={(e) => setUserId(e.target.value)}
              autoCapitalize="none"
            />
          </div>
        </div>

        <div>
          <div className="flex items-center justify-between mb-1">
            <label className="text-xs font-medium text-[var(--text-secondary)]">Password *</label>
            <button
              type="button"
              onClick={handleQuickGenerate}
              className="inline-flex items-center gap-1 text-xs font-semibold text-cyan-400 hover:text-cyan-300 cursor-pointer"
            >
              <Sparkles className="w-3.5 h-3.5" />
              Generate
            </button>
          </div>
          <div className="relative">
            <input
              type={showPwd ? 'text' : 'password'}
              className="lox-input pr-20 font-mono"
              placeholder="Enter or generate a strong password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              autoComplete="new-password"
            />
            <div className="absolute right-2 top-1/2 -translate-y-1/2 flex items-center gap-1">
              <button
                type="button"
                onClick={handleQuickGenerate}
                aria-label="Regenerate password"
                className="p-1.5 rounded-lg text-[var(--text-muted)] hover:text-cyan-400 cursor-pointer"
              >
                <RefreshCw className="w-4 h-4" />
              </button>
              <button
                type="button"
                onClick={() => setShowPwd((v) => !v)}
                aria-label={showPwd ? 'Hide password' : 'Show password'}
                className="p-1.5 rounded-lg text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
              >
                {showPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>
        </div>

        <div>
          <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
            Notes (optional)
          </label>
          <textarea
            className="lox-input min-h-[76px] resize-none"
            placeholder="Security notes, recovery hints, etc."
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
          />
        </div>

        <button
          type="button"
          onClick={() => setIsFavourite((f) => !f)}
          className={`w-full flex items-center justify-center gap-2 rounded-xl border px-3 py-2.5 text-xs font-semibold cursor-pointer transition-colors ${
            isFavourite
              ? 'border-cyan-400/50 bg-cyan-500/12 text-cyan-300'
              : 'border-[var(--border-subtle)] bg-[var(--bg-input)] text-[var(--text-secondary)]'
          }`}
        >
          <Star className={`w-4 h-4 ${isFavourite ? 'fill-cyan-400 text-cyan-400' : ''}`} />
          {isFavourite ? 'Marked as Favourite' : 'Mark as Favourite'}
        </button>

        <div className="flex gap-2.5 pt-2">
          <button type="button" onClick={onClose} className="lox-btn-ghost flex-1">
            Cancel
          </button>
          <button type="submit" disabled={saving} className="lox-btn-primary flex-1">
            {saving ? 'Encrypting…' : existing ? 'Save Changes' : 'Encrypt & Save'}
          </button>
        </div>
      </form>
    </SheetModal>
  );
};
