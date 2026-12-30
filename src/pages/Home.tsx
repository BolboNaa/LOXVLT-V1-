import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  Clock,
  FolderKanban,
  KeyRound,
  Plus,
  Search,
  Share2,
  ShieldCheck,
  Sparkles,
  User,
  Users,
  X,
} from 'lucide-react';
import { bulletMask, computeSecurityAudit, type CredentialRecord } from '../security';
import { useLoxvlt } from '../store/useLoxvltStore';
import { BrandLogo } from '../components/common/BrandLogo';
import { ScoreRing } from '../components/common/UiPrimitives';
import { serviceMonogramColor } from '../components/common/CategoryIcon';
import { AddCredential } from '../components/vault/AddCredential';
import { ViewCredential } from '../components/vault/ViewCredential';
import { ShareCredentialsModal } from '../components/settings/ShareCredentialsModal';

function formatRelative(iso?: string): string {
  if (!iso) return 'Recently';
  const diffMin = Math.floor((Date.now() - Date.parse(iso)) / 60000);
  if (diffMin < 1) return 'Just now';
  if (diffMin < 60) return `${diffMin} min ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr} hour${diffHr > 1 ? 's' : ''} ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay} day${diffDay > 1 ? 's' : ''} ago`;
}

export const Home: React.FC = () => {
  const {
    credentials,
    categories,
    vaultMeta,
    preferences,
    recoveryVerified,
    trustedDevices,
    navigate,
    markCredentialAccessed,
  } = useLoxvlt();
  const [query, setQuery] = useState('');
  const [addingOpen, setAddingOpen] = useState(false);
  const [editing, setEditing] = useState<CredentialRecord | null>(null);
  const [viewing, setViewing] = useState<CredentialRecord | null>(null);
  const [shareModalOpen, setShareModalOpen] = useState(false);
  const [shareInitialTab, setShareInitialTab] = useState<'share' | 'history'>('share');

  const audit = useMemo(
    () =>
      computeSecurityAudit({
        credentials,
        biometricEnabled: preferences.biometricEnabled,
        recoveryVerified,
        autoLockMinutes: preferences.autoLockMinutes,
        clipboardClearSeconds: preferences.clipboardClearSeconds,
        trustedDeviceCount: trustedDevices.filter((d) => !d.revokedAt).length || 1,
      }),
    [
      credentials,
      preferences.autoLockMinutes,
      preferences.biometricEnabled,
      preferences.clipboardClearSeconds,
      recoveryVerified,
      trustedDevices,
    ]
  );

  const favourites = useMemo(
    () => credentials.filter((c) => c.data.isFavourite),
    [credentials]
  );

  const sharedCredentials = useMemo(
    () => credentials.filter((c) => Boolean(c.data.sharedFrom)),
    [credentials]
  );

  const sharedHistory = vaultMeta.sharedHistory ?? [];

  const trimmedQuery = query.trim().toLowerCase();

  const searchResults = useMemo(() => {
    if (!trimmedQuery) return [];
    return credentials.filter((c) => {
      const catName = categories.find((cat) => cat.id === c.data.categoryId)?.data.name ?? '';
      return (
        c.data.serviceName.toLowerCase().includes(trimmedQuery) ||
        (c.data.username ?? '').toLowerCase().includes(trimmedQuery) ||
        (c.data.userId ?? '').toLowerCase().includes(trimmedQuery) ||
        (c.data.websiteUrl ?? '').toLowerCase().includes(trimmedQuery) ||
        (c.data.notes ?? '').toLowerCase().includes(trimmedQuery) ||
        (c.data.sharedFrom ?? '').toLowerCase().includes(trimmedQuery) ||
        catName.toLowerCase().includes(trimmedQuery)
      );
    });
  }, [categories, credentials, trimmedQuery]);

  const recentlyAccessed = useMemo(
    () =>
      [...credentials]
        .sort(
          (a, b) =>
            Date.parse(b.data.lastAccessedAt ?? b.data.updatedAt) -
            Date.parse(a.data.lastAccessedAt ?? a.data.updatedAt)
        )
        .slice(0, 5),
    [credentials]
  );

  const openDetail = (rec: CredentialRecord) => {
    void markCredentialAccessed(rec);
    setViewing(rec);
  };

  return (
    <div className="px-4 pt-5 pb-28 lg:px-8 lg:py-8 lg:pb-12 space-y-5 safe-top">
      {/* Header: Large Full Logo on Mobile (hidden on desktop where Sidebar shows it) */}
      <header className="space-y-2.5 lg:space-y-0">
        <div className="flex items-center justify-between gap-3">
          <BrandLogo
            variant="long"
            className="lg:hidden h-16 sm:h-20 max-w-[82%] object-contain object-left"
          />
          <div className="hidden lg:flex lg:flex-col">
            <h1 className="text-2xl font-extrabold tracking-tight">Welcome Back</h1>
            <div className="flex items-center gap-1.5 text-xs text-[var(--text-muted)] mt-0.5">
              <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
              <span>Zero-Knowledge · AES-256</span>
            </div>
          </div>
          <button
            type="button"
            onClick={() => navigate('settings')}
            aria-label="Account settings"
            className="w-10 h-10 shrink-0 rounded-full border border-cyan-400/45 bg-cyan-500/12 flex items-center justify-center text-cyan-300 cursor-pointer transition-transform duration-150 hover:scale-105 active:scale-95"
          >
            <User className="w-5 h-5" />
          </button>
        </div>
        <div className="flex lg:hidden items-center justify-between gap-2">
          <h1 className="text-sm font-semibold text-[var(--text-secondary)] tracking-tight">
            Welcome Back
          </h1>
          <div className="flex items-center gap-1.5 text-[11px] text-[var(--text-muted)]">
            <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
            <span>Zero-Knowledge · AES-256</span>
          </div>
        </div>
      </header>

      {/* Search */}
      <div className="relative">
        <Search className="w-4 h-4 text-[var(--text-muted)] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
        <input
          type="search"
          aria-label="Search credentials"
          className="lox-input pl-11 pr-10"
          placeholder="Search credentials..."
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        {query && (
          <button
            type="button"
            aria-label="Clear search"
            onClick={() => setQuery('')}
            className="p-1 rounded-lg text-[var(--text-muted)] hover:text-[var(--text-primary)] absolute right-2.5 top-1/2 -translate-y-1/2 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        )}
      </div>

      {/* Live Search Results right under search bar when typing */}
      {trimmedQuery ? (
        <section className="space-y-2.5">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-bold">Search Results ({searchResults.length})</h2>
            <button
              type="button"
              onClick={() => setQuery('')}
              className="text-xs font-semibold text-cyan-400 hover:underline cursor-pointer"
            >
              Clear
            </button>
          </div>
          {searchResults.length === 0 ? (
            <div className="lox-card p-6 text-center space-y-2">
              <p className="text-sm font-semibold">No matches for &ldquo;{query.trim()}&rdquo;</p>
              <p className="text-xs text-[var(--text-muted)]">
                Try searching by app name, username, user ID, URL, category, or notes.
              </p>
            </div>
          ) : (
            <div className="lox-stagger grid grid-cols-1 lg:grid-cols-2 gap-2.5">
              {searchResults.map((rec) => {
                const catName = categories.find((c) => c.id === rec.data.categoryId)?.data.name;
                return (
                  <button
                    key={rec.id}
                    type="button"
                    onClick={() => openDetail(rec)}
                    className="lox-card lox-card-hover w-full p-3.5 flex items-center gap-3 text-left cursor-pointer hover:bg-[var(--bg-card-hover)]"
                  >
                    <div
                      className={`w-11 h-11 shrink-0 rounded-xl border bg-gradient-to-br flex items-center justify-center font-bold text-sm ${serviceMonogramColor(
                        rec.data.serviceName
                      )}`}
                    >
                      {rec.data.serviceName.slice(0, 2).toUpperCase()}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="text-sm font-semibold truncate">{rec.data.serviceName}</div>
                      <div className="text-xs text-[var(--text-muted)] truncate">
                        {catName ? `${catName} · ` : ''}
                        {rec.data.username || rec.data.userId || rec.data.websiteUrl || 'Saved'}
                      </div>
                      <div className="font-mono text-[11px] text-[var(--text-muted)] tracking-widest mt-0.5">
                        {bulletMask(10)}
                      </div>
                    </div>
                    <span className="text-[11px] font-semibold text-cyan-400 shrink-0">View →</span>
                  </button>
                );
              })}
            </div>
          )}
        </section>
      ) : (
        <div className="lox-stagger space-y-5">
          {/* Stat Cards + Quick Actions */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="grid grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => navigate('vault')}
                className="lox-card-hover rounded-2xl p-4 text-left text-white relative overflow-hidden cursor-pointer"
                style={{
                  background: 'linear-gradient(135deg, #06b6d4 0%, #3b82f6 55%, #6366f1 100%)',
                }}
              >
                <KeyRound className="w-7 h-7 opacity-85 absolute right-3.5 top-4" />
                <div className="text-4xl font-extrabold tracking-tight">{credentials.length}</div>
                <div className="text-xs font-medium opacity-90 mt-1">Credentials</div>
              </button>

              <button
                type="button"
                onClick={() => navigate('vault')}
                className="lox-card-hover rounded-2xl p-4 text-left text-white relative overflow-hidden cursor-pointer"
                style={{
                  background: 'linear-gradient(135deg, #8b5cf6 0%, #a855f7 52%, #34d399 100%)',
                }}
              >
                <FolderKanban className="w-7 h-7 opacity-85 absolute right-3.5 top-4" />
                <div className="text-4xl font-extrabold tracking-tight">{categories.length}</div>
                <div className="text-xs font-medium opacity-90 mt-1">Categories</div>
              </button>
            </div>

            <div className="space-y-3">
              {/* Security Status Summary */}
              <button
                type="button"
                onClick={() => navigate('security')}
                className="lox-card lox-card-hover w-full px-4 py-3 flex items-center justify-between gap-3 cursor-pointer hover:bg-[var(--bg-card-hover)]"
              >
                <span className="text-sm font-semibold">Security Status</span>
                <div className="flex items-center gap-2.5">
                  <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 border border-emerald-400/35 px-2.5 py-1 text-[11px] font-semibold text-emerald-300">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    {audit.score}% Protected
                  </span>
                  <ScoreRing score={audit.score} size={34} strokeWidth={4} showLabel={false} />
                </div>
              </button>

              {/* Quick Action: Password Generator */}
              <button
                type="button"
                onClick={() => navigate('generator')}
                className="lox-card lox-card-hover w-full px-4 py-3 flex items-center justify-between gap-3 cursor-pointer hover:bg-[var(--bg-card-hover)]"
              >
                <div className="flex items-center gap-2.5">
                  <div className="w-9 h-9 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-cyan-300">
                    <Sparkles className="w-4 h-4" />
                  </div>
                  <div className="text-left">
                    <div className="text-sm font-semibold">Password Generator</div>
                    <div className="text-[11px] text-[var(--text-muted)]">
                      CSPRNG · Passphrases · Favorite Phrase
                    </div>
                  </div>
                </div>
                <span className="text-xs font-semibold text-cyan-400">Open →</span>
              </button>
            </div>
          </div>

          {/* Favourites */}
          <section className="space-y-2.5">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-bold">Favourites</h2>
              <button
                type="button"
                onClick={() => navigate('vault')}
                className="text-xs font-semibold text-cyan-400 hover:underline cursor-pointer"
              >
                See all
              </button>
            </div>
            {favourites.length === 0 ? (
              <div className="lox-card p-4 text-xs text-[var(--text-muted)]">
                Star credentials in your Vault for quick access here.
              </div>
            ) : (
              <div className="flex gap-2.5 overflow-x-auto no-scrollbar pb-1">
                {favourites.map((rec) => (
                  <button
                    key={rec.id}
                    type="button"
                    onClick={() => openDetail(rec)}
                    className="lox-card shrink-0 w-28 p-3 text-left cursor-pointer hover:border-cyan-400/40 transition-colors"
                  >
                    <div
                      className={`w-9 h-9 rounded-xl border bg-gradient-to-br flex items-center justify-center font-bold text-xs mb-2 ${serviceMonogramColor(
                        rec.data.serviceName
                      )}`}
                    >
                      {rec.data.serviceName.slice(0, 2).toUpperCase()}
                    </div>
                    <div className="text-xs font-semibold truncate">{rec.data.serviceName}</div>
                    <div className="text-[10px] text-[var(--text-muted)] truncate mt-0.5">
                      {rec.data.username || rec.data.userId || rec.data.websiteUrl || 'Saved'}
                    </div>
                  </button>
                ))}
              </div>
            )}
          </section>

          {/* Shared Credentials (received) & Shared History (sent) */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <section className="space-y-2.5">
              <div className="flex items-center justify-between">
                <h2 className="text-base font-bold flex items-center gap-1.5">
                  <Users className="w-4 h-4 text-emerald-400" />
                  Shared Credentials ({sharedCredentials.length})
                </h2>
              </div>
              {sharedCredentials.length === 0 ? (
                <div className="lox-card p-4 text-xs text-[var(--text-muted)]">
                  Encrypted credentials shared with you and saved to your vault appear here.
                </div>
              ) : (
                <div className="space-y-2.5">
                  {sharedCredentials.map((rec) => (
                    <button
                      key={rec.id}
                      type="button"
                      onClick={() => openDetail(rec)}
                      className="lox-card w-full p-3.5 flex items-center gap-3 text-left cursor-pointer hover:border-emerald-400/40 transition-colors"
                    >
                      <div
                        className={`w-10 h-10 shrink-0 rounded-xl border bg-gradient-to-br flex items-center justify-center font-bold text-xs ${serviceMonogramColor(
                          rec.data.serviceName
                        )}`}
                      >
                        {rec.data.serviceName.slice(0, 2).toUpperCase()}
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="text-sm font-semibold truncate">{rec.data.serviceName}</div>
                        <div className="text-[11px] text-emerald-300 truncate">
                          From: {rec.data.sharedFrom}
                        </div>
                        <div className="font-mono text-[10px] text-[var(--text-muted)] tracking-widest mt-0.5">
                          {bulletMask(10)}
                        </div>
                      </div>
                      <span className="text-[10px] text-[var(--text-muted)] shrink-0">
                        {formatRelative(rec.data.sharedReceivedAt ?? rec.data.createdAt)}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </section>

            <section className="space-y-2.5">
              <div className="flex items-center justify-between">
                <h2 className="text-base font-bold flex items-center gap-1.5">
                  <Share2 className="w-4 h-4 text-cyan-400" />
                  Shared History ({sharedHistory.length})
                </h2>
                <button
                  type="button"
                  onClick={() => {
                    setShareInitialTab('share');
                    setShareModalOpen(true);
                  }}
                  className="text-xs font-semibold text-cyan-400 hover:underline cursor-pointer"
                >
                  + Share
                </button>
              </div>
              {sharedHistory.length === 0 ? (
                <div className="lox-card p-4 text-xs text-[var(--text-muted)]">
                  Credentials you share via Gmail or encrypted link will be logged here.
                </div>
              ) : (
                <div className="space-y-2">
                  {sharedHistory.slice(0, 4).map((entry) => (
                    <button
                      key={entry.id}
                      type="button"
                      onClick={() => {
                        setShareInitialTab('history');
                        setShareModalOpen(true);
                      }}
                      className="lox-card w-full p-3.5 flex items-start justify-between gap-2.5 text-left cursor-pointer hover:bg-[var(--bg-card-hover)] transition-colors"
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-bold truncate">
                          {entry.credentialNames.join(', ')}
                        </div>
                        <div className="text-[11px] text-[var(--text-muted)] truncate mt-0.5">
                          {entry.recipientEmail
                            ? `To: ${entry.recipientEmail}`
                            : 'Encrypted share link'}
                        </div>
                      </div>
                      <span className="shrink-0 inline-flex items-center gap-1 text-[10px] text-[var(--text-muted)]">
                        <Clock className="w-3 h-3" />
                        {formatRelative(entry.sharedAt)}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </section>
          </div>

          {/* Recently Accessed */}
          <section className="space-y-2.5">
            <h2 className="text-base font-bold">Recently Accessed</h2>
            {recentlyAccessed.length === 0 ? (
              <div className="lox-card p-5 text-center space-y-2">
                <p className="text-xs text-[var(--text-muted)]">
                  Your vault is empty. Tap + to add your first encrypted credential.
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setEditing(null);
                    setAddingOpen(true);
                  }}
                  className="lox-btn-primary text-xs"
                >
                  <Plus className="w-4 h-4" />
                  Add First Credential
                </button>
              </div>
            ) : (
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-2.5">
                {recentlyAccessed.map((rec) => (
                  <button
                    key={rec.id}
                    type="button"
                    onClick={() => openDetail(rec)}
                    className="lox-card w-full p-3.5 flex items-center gap-3 text-left cursor-pointer hover:bg-[var(--bg-card-hover)] transition-colors"
                  >
                    <div
                      className={`w-11 h-11 shrink-0 rounded-xl border bg-gradient-to-br flex items-center justify-center font-bold text-sm ${serviceMonogramColor(
                        rec.data.serviceName
                      )}`}
                    >
                      {rec.data.serviceName.slice(0, 2).toUpperCase()}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="text-sm font-semibold truncate">{rec.data.serviceName}</div>
                      <div className="text-xs text-[var(--text-muted)] truncate">
                        {rec.data.username || rec.data.userId || 'No username'}
                      </div>
                      <div className="font-mono text-[11px] text-[var(--text-muted)] tracking-widest mt-0.5">
                        {bulletMask(10)}
                      </div>
                    </div>
                    <span className="text-[10px] text-[var(--text-muted)] shrink-0">
                      {formatRelative(rec.data.lastAccessedAt ?? rec.data.updatedAt)}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </section>
        </div>
      )}

      {/* Floating Quick Add button */}
      <button
        type="button"
        onClick={() => {
          setEditing(null);
          setAddingOpen(true);
        }}
        aria-label="Quick add credential"
        className="group lox-fab fixed bottom-24 right-5 sm:right-[calc(50%-220px)] lg:bottom-8 lg:right-8 z-30 w-14 h-14 rounded-full shadow-2xl flex items-center justify-center text-slate-950 cursor-pointer"
        style={{ background: 'linear-gradient(135deg, #34d399 0%, #22d3ee 100%)' }}
      >
        <Plus
          className={`lox-fab-icon w-7 h-7 stroke-[2.5] ${
            addingOpen ? 'rotate-45' : 'group-hover:rotate-90 group-active:rotate-90'
          }`}
        />
      </button>

      <AddCredential
        open={addingOpen}
        existing={editing}
        onClose={() => {
          setAddingOpen(false);
          setEditing(null);
        }}
      />
      <ViewCredential
        record={viewing}
        onClose={() => setViewing(null)}
        onEdit={(rec) => {
          setEditing(rec);
          setAddingOpen(true);
        }}
      />
      <ShareCredentialsModal
        open={shareModalOpen}
        initialTab={shareInitialTab}
        onClose={() => setShareModalOpen(false)}
      />
    </div>
  );
};
