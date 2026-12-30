import React, { useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Mail,
  RefreshCw,
  Search,
  Share2,
  ShieldCheck,
} from 'lucide-react';
import {
  buildShareUrl,
  encryptSharedCredentials,
  generateSharePasscode,
  type SharedCredentialItem,
} from '../../security';
import { useLoxvlt } from '../../store/useLoxvltStore';
import { SheetModal } from '../common/UiPrimitives';

interface ShareCredentialsModalProps {
  open: boolean;
  onClose: () => void;
  initialTab?: 'share' | 'history';
}

export const ShareCredentialsModal: React.FC<ShareCredentialsModalProps> = ({
  open,
  onClose,
  initialTab = 'share',
}) => {
  const { credentials, categories, vaultMeta, user, recordSharedHistoryEntry, showToast } =
    useLoxvlt();
  const [tab, setTab] = useState<'share' | 'history'>(initialTab);
  const [search, setSearch] = useState('');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [recipientEmail, setRecipientEmail] = useState('');
  const [passcode, setPasscode] = useState(() => generateSharePasscode());
  const [busy, setBusy] = useState(false);
  const [shareUrl, setShareUrl] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedLink, setCopiedLink] = useState(false);
  const [copiedCode, setCopiedCode] = useState(false);

  const history = vaultMeta.sharedHistory ?? [];

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return credentials;
    return credentials.filter((c) => {
      const catName = categories.find((cat) => cat.id === c.data.categoryId)?.data.name ?? '';
      return (
        c.data.serviceName.toLowerCase().includes(q) ||
        (c.data.username ?? '').toLowerCase().includes(q) ||
        catName.toLowerCase().includes(q)
      );
    });
  }, [categories, credentials, search]);

  const toggleId = (id: string) => {
    setShareUrl(null);
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const resetAndClose = () => {
    setShareUrl(null);
    setError(null);
    setSelectedIds([]);
    setSearch('');
    setRecipientEmail('');
    setTab(initialTab);
    setPasscode(generateSharePasscode());
    onClose();
  };

  const handleGenerateLink = async () => {
    setError(null);
    if (selectedIds.length === 0) {
      setError('Select at least one credential to share.');
      return;
    }
    if (passcode.trim().length < 10) {
      setError('Use a sharing passcode of at least 10 characters (or keep the generated code).');
      return;
    }
    setBusy(true);
    try {
      const picked = credentials.filter((c) => selectedIds.includes(c.id));
      const items: SharedCredentialItem[] = picked.map((c) => ({
        serviceName: c.data.serviceName,
        websiteUrl: c.data.websiteUrl,
        username: c.data.username,
        userId: c.data.userId,
        password: c.data.password,
        notes: c.data.notes,
      }));
      const senderLabel =
        (user?.user_metadata?.display_name as string) || user?.email || 'LOXVLT User';
      const token = await encryptSharedCredentials(items, passcode, senderLabel);
      const url = buildShareUrl(token);
      setShareUrl(url);
      void recordSharedHistoryEntry({
        credentialNames: picked.map((c) => c.data.serviceName),
        recipientEmail: recipientEmail.trim() || undefined,
        itemCount: picked.length,
      });
      showToast(`Encrypted ${items.length} credential(s) & logged in Shared History.`, 'success');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to encrypt credentials for sharing.');
    } finally {
      setBusy(false);
    }
  };

  const handleCopyLink = async () => {
    if (!shareUrl) return;
    await navigator.clipboard?.writeText(shareUrl);
    setCopiedLink(true);
    showToast('Encrypted share link copied.', 'success');
    window.setTimeout(() => setCopiedLink(false), 2500);
  };

  const handleCopyCode = async () => {
    await navigator.clipboard?.writeText(passcode);
    setCopiedCode(true);
    showToast('Passcode copied — send it separately from the link!', 'info');
    window.setTimeout(() => setCopiedCode(false), 2500);
  };

  const handleEmailShare = () => {
    if (!shareUrl) return;
    const subject = encodeURIComponent(`Encrypted LOXVLT Credentials (${selectedIds.length})`);
    const body = encodeURIComponent(
      [
        `I shared ${selectedIds.length} encrypted credential(s) with you via LOXVLT.`,
        '',
        'Open this encrypted link to unlock them locally (expires in 7 days; you can also create a free LOXVLT account to save them):',
        shareUrl,
        '',
        'NOTE: For security, I will send the decryption passcode separately (via SMS/WhatsApp/call).',
        'No server can read the contents of this link.',
      ].join('\n')
    );
    const to = encodeURIComponent(recipientEmail.trim());
    window.open(`mailto:${to}?subject=${subject}&body=${body}`, '_blank', 'noopener,noreferrer');
  };

  const handleNativeShare = async () => {
    if (!shareUrl || !navigator.share) return;
    try {
      await navigator.share({
        title: 'LOXVLT Encrypted Credentials',
        text: `Open this encrypted LOXVLT link (${selectedIds.length} credential(s)). I will share the passcode separately.`,
        url: shareUrl,
      });
    } catch {
      // user cancelled share sheet
    }
  };

  return (
    <SheetModal
      open={open}
      onClose={resetAndClose}
      title="Share Selective Credentials"
      subtitle="AES-256-GCM encrypted locally before creating link"
    >
      <div className="space-y-4">
        <div className="grid grid-cols-2 gap-1.5 rounded-xl bg-[var(--bg-input)] p-1 border border-[var(--border-subtle)]">
          <button
            type="button"
            onClick={() => setTab('share')}
            className={`rounded-lg py-2 text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer ${
              tab === 'share' ? 'bg-cyan-500/20 text-cyan-300' : 'text-[var(--text-muted)]'
            }`}
          >
            <Share2 className="w-3.5 h-3.5" />
            Share New
          </button>
          <button
            type="button"
            onClick={() => setTab('history')}
            className={`rounded-lg py-2 text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer ${
              tab === 'history' ? 'bg-cyan-500/20 text-cyan-300' : 'text-[var(--text-muted)]'
            }`}
          >
            <Clock className="w-3.5 h-3.5" />
            Shared History ({history.length})
          </button>
        </div>

        {tab === 'history' ? (
          <div className="space-y-2.5 max-h-80 overflow-y-auto pr-1">
            {history.length === 0 ? (
              <div className="lox-card p-6 text-center space-y-1.5">
                <p className="text-sm font-semibold">No shared history yet</p>
                <p className="text-xs text-[var(--text-muted)]">
                  When you share selective credentials via link or Gmail, they will be logged here
                  encrypted inside your vault metadata.
                </p>
              </div>
            ) : (
              history.map((entry) => (
                <div key={entry.id} className="lox-card p-3.5 space-y-1.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-xs font-bold truncate">
                        {entry.credentialNames.join(', ')}
                      </div>
                      <div className="text-[11px] text-[var(--text-muted)] truncate">
                        {entry.recipientEmail
                          ? `To: ${entry.recipientEmail}`
                          : 'Shared via encrypted link'}
                      </div>
                    </div>
                    <span className="shrink-0 rounded-full bg-emerald-500/15 border border-emerald-400/35 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
                      {entry.itemCount} item{entry.itemCount > 1 ? 's' : ''}
                    </span>
                  </div>
                  <div className="text-[10px] text-[var(--text-muted)]">
                    {new Date(entry.sharedAt).toLocaleString()}
                  </div>
                </div>
              ))
            )}
          </div>
        ) : (
          <>
            <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/10 p-3 text-[11px] text-cyan-100 leading-relaxed flex gap-2.5">
              <ShieldCheck className="w-4 h-4 text-cyan-300 shrink-0 mt-0.5" />
              <span>
                Credentials are encrypted inside the link&rsquo;s <code>#share=</code> fragment,
                which browsers never send to servers. Always send the{' '}
                <strong>passcode separately</strong> (e.g. SMS/call) from the email/link.
              </span>
            </div>

            {error && (
              <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                {error}
              </div>
            )}

            {!shareUrl ? (
              <>
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <label className="text-xs font-semibold text-[var(--text-secondary)]">
                      Select Credentials ({selectedIds.length})
                    </label>
                    {credentials.length > 0 && (
                      <button
                        type="button"
                        onClick={() =>
                          setSelectedIds((prev) =>
                            prev.length === credentials.length ? [] : credentials.map((c) => c.id)
                          )
                        }
                        className="text-[11px] font-semibold text-cyan-400 hover:underline cursor-pointer"
                      >
                        {selectedIds.length === credentials.length ? 'Clear All' : 'Select All'}
                      </button>
                    )}
                  </div>

                  <div className="relative">
                    <Search className="w-4 h-4 text-[var(--text-muted)] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <input
                      type="search"
                      className="lox-input pl-10 py-2 text-xs"
                      placeholder="Filter credentials…"
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                    />
                  </div>

                  <div className="max-h-48 overflow-y-auto space-y-1.5 pr-1">
                    {filtered.length === 0 ? (
                      <div className="lox-card p-4 text-center text-xs text-[var(--text-muted)]">
                        No credentials available to share.
                      </div>
                    ) : (
                      filtered.map((rec) => {
                        const checked = selectedIds.includes(rec.id);
                        return (
                          <button
                            key={rec.id}
                            type="button"
                            onClick={() => toggleId(rec.id)}
                            className={`w-full rounded-xl border px-3 py-2.5 flex items-center justify-between gap-2.5 text-left cursor-pointer transition-colors ${
                              checked
                                ? 'border-cyan-400/60 bg-cyan-500/12'
                                : 'border-[var(--border-subtle)] bg-[var(--bg-input)] hover:border-cyan-400/30'
                            }`}
                          >
                            <div className="min-w-0">
                              <div className="text-xs font-bold truncate">{rec.data.serviceName}</div>
                              <div className="text-[11px] text-[var(--text-muted)] truncate">
                                {rec.data.username || rec.data.userId || 'No username'}
                              </div>
                            </div>
                            <div
                              className={`w-5 h-5 rounded-md border flex items-center justify-center shrink-0 ${
                                checked
                                  ? 'border-cyan-400 bg-cyan-400 text-slate-950'
                                  : 'border-[var(--border-subtle)]'
                              }`}
                            >
                              {checked && <Check className="w-3.5 h-3.5 stroke-[3]" />}
                            </div>
                          </button>
                        );
                      })
                    )}
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                    Recipient Email / Gmail (optional)
                  </label>
                  <input
                    type="email"
                    className="lox-input text-xs"
                    placeholder="trusted.person@gmail.com"
                    value={recipientEmail}
                    onChange={(e) => setRecipientEmail(e.target.value)}
                  />
                </div>

                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="text-xs font-medium text-[var(--text-secondary)]">
                      One-Time Sharing Passcode
                    </label>
                    <button
                      type="button"
                      onClick={() => setPasscode(generateSharePasscode())}
                      className="inline-flex items-center gap-1 text-[11px] text-cyan-400 cursor-pointer"
                    >
                      <RefreshCw className="w-3 h-3" />
                      Regenerate
                    </button>
                  </div>
                  <input
                    className="lox-input font-mono text-xs tracking-wider"
                    value={passcode}
                    onChange={(e) => setPasscode(e.target.value)}
                    required
                  />
                </div>

                <button
                  type="button"
                  disabled={busy || selectedIds.length === 0}
                  onClick={() => void handleGenerateLink()}
                  className="lox-btn-primary w-full py-3"
                >
                  {busy
                    ? 'Encrypting Locally…'
                    : `Create Encrypted Share Link (${selectedIds.length})`}
                </button>
              </>
            ) : (
              <div className="space-y-3.5">
                <div className="lox-card p-3.5 space-y-2">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-emerald-400">
                    Step 1 — Send Encrypted Link (Email / Gmail)
                  </div>
                  <div className="rounded-lg bg-[var(--bg-input)] border border-[var(--border-subtle)] p-2.5 text-[11px] font-mono break-all max-h-20 overflow-y-auto text-[var(--text-secondary)]">
                    {shareUrl}
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={handleEmailShare}
                      className="lox-btn-primary text-xs py-2.5"
                    >
                      <Mail className="w-4 h-4" />
                      Gmail / Email
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleCopyLink()}
                      className="lox-btn-ghost text-xs py-2.5"
                    >
                      {copiedLink ? (
                        <>
                          <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                          Copied
                        </>
                      ) : (
                        <>
                          <Copy className="w-4 h-4" />
                          Copy Link
                        </>
                      )}
                    </button>
                  </div>
                  {typeof navigator !== 'undefined' && typeof navigator.share === 'function' && (
                    <button
                      type="button"
                      onClick={() => void handleNativeShare()}
                      className="lox-btn-ghost w-full text-xs py-2"
                    >
                      <Share2 className="w-4 h-4" />
                      Share via Other App
                    </button>
                  )}
                </div>

                <div className="lox-card p-3.5 space-y-2">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-amber-300">
                    Step 2 — Share Passcode Separately (SMS / Call)
                  </div>
                  <div className="flex items-center justify-between gap-2 rounded-lg bg-[var(--bg-input)] border border-[var(--border-subtle)] px-3 py-2.5">
                    <span className="font-mono text-sm font-bold tracking-widest text-amber-200">
                      {passcode}
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleCopyCode()}
                      className="text-xs font-semibold text-cyan-400 hover:underline cursor-pointer shrink-0"
                    >
                      {copiedCode ? 'Copied!' : 'Copy'}
                    </button>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => setShareUrl(null)}
                  className="w-full text-center text-xs text-[var(--text-muted)] hover:text-[var(--text-primary)] py-1 cursor-pointer"
                >
                  ← Pick different credentials
                </button>
              </div>
            )}
          </>
        )}
      </div>
    </SheetModal>
  );
};
