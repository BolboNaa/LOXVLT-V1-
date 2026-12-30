import React, { useMemo, useState } from 'react';
import {
  Copy,
  Eye,
  EyeOff,
  FolderPlus,
  Plus,
  Search,
  ShieldCheck,
  Sparkles,
  Star,
} from 'lucide-react';
import { maskPassword, type CredentialRecord } from '../security';
import { useLoxvlt } from '../store/useLoxvltStore';
import { CategoryIcon, serviceMonogramColor } from '../components/common/CategoryIcon';
import { AddCredential } from '../components/vault/AddCredential';
import { ViewCredential } from '../components/vault/ViewCredential';
import { CategoryManagerModal } from '../components/vault/CategoryManagerModal';

type SortMode = 'updated' | 'name' | 'recent';

export const Vault: React.FC = () => {
  const {
    credentials,
    categories,
    copySensitive,
    toggleFavourite,
    markCredentialAccessed,
    navigate,
  } = useLoxvlt();

  const [query, setQuery] = useState('');
  const [filterCat, setFilterCat] = useState<string>('all'); // 'all' | 'fav' | categoryId
  const [sortBy, setSortBy] = useState<SortMode>('updated');
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({});
  const [addingOpen, setAddingOpen] = useState(false);
  const [editing, setEditing] = useState<CredentialRecord | null>(null);
  const [viewing, setViewing] = useState<CredentialRecord | null>(null);
  const [catManagerOpen, setCatManagerOpen] = useState(false);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = credentials.filter((c) => {
      if (filterCat === 'fav' && !c.data.isFavourite) return false;
      if (filterCat !== 'all' && filterCat !== 'fav' && c.data.categoryId !== filterCat) {
        return false;
      }
      if (!q) return true;
      const catName = categories.find((cat) => cat.id === c.data.categoryId)?.data.name ?? '';
      return (
        c.data.serviceName.toLowerCase().includes(q) ||
        (c.data.username ?? '').toLowerCase().includes(q) ||
        (c.data.userId ?? '').toLowerCase().includes(q) ||
        (c.data.websiteUrl ?? '').toLowerCase().includes(q) ||
        (c.data.notes ?? '').toLowerCase().includes(q) ||
        catName.toLowerCase().includes(q)
      );
    });

    return [...list].sort((a, b) => {
      if (sortBy === 'name') return a.data.serviceName.localeCompare(b.data.serviceName);
      if (sortBy === 'recent') {
        return Date.parse(b.data.createdAt) - Date.parse(a.data.createdAt);
      }
      return Date.parse(b.data.updatedAt) - Date.parse(a.data.updatedAt);
    });
  }, [categories, credentials, filterCat, query, sortBy]);

  const toggleRowReveal = (id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    setRevealedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <div className="px-4 pt-5 pb-28 lg:px-8 lg:py-8 lg:pb-12 space-y-4 safe-top">
      {/* Header */}
      <header className="flex items-center justify-between gap-2">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight flex items-center gap-2">
            Vault
            <ShieldCheck className="w-5 h-5 text-cyan-400" />
          </h1>
          <div className="text-xs text-[var(--text-muted)]">Zero-Knowledge · AES-256</div>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => navigate('generator')}
            aria-label="Password Generator"
            className="p-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-input)] text-cyan-400 cursor-pointer"
          >
            <Sparkles className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={() => setCatManagerOpen(true)}
            aria-label="Manage Categories"
            className="p-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-input)] text-[var(--text-secondary)] cursor-pointer"
          >
            <FolderPlus className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={() => {
              setEditing(null);
              setAddingOpen(true);
            }}
            className="lox-btn-primary !py-2 !px-3.5 text-xs"
          >
            <Plus className="w-4 h-4" />
            Add
          </button>
        </div>
      </header>

      {/* Search + Sort */}
      <div className="flex items-center gap-2">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-[var(--text-muted)] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="search"
            aria-label="Search vault"
            className="lox-input pl-11 pr-9"
            placeholder="Search locally decrypted vault…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          {query && (
            <button
              type="button"
              aria-label="Clear search"
              onClick={() => setQuery('')}
              className="p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)] absolute right-2 top-1/2 -translate-y-1/2 cursor-pointer"
            >
              ×
            </button>
          )}
        </div>
        <select
          aria-label="Sort credentials"
          className="lox-input !w-auto text-xs font-medium"
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value as SortMode)}
        >
          <option value="updated" className="bg-slate-900">Updated</option>
          <option value="recent" className="bg-slate-900">Newest</option>
          <option value="name" className="bg-slate-900">A–Z</option>
        </select>
      </div>

      {/* Category filter chips */}
      <div className="flex gap-2 overflow-x-auto no-scrollbar pb-0.5">
        <button
          type="button"
          onClick={() => setFilterCat('all')}
          className={`lox-press shrink-0 rounded-full px-3.5 py-1.5 text-xs font-semibold border cursor-pointer transition-colors ${
            filterCat === 'all'
              ? 'border-transparent text-white'
              : 'border-[var(--border-subtle)] bg-[var(--bg-input)] text-[var(--text-secondary)]'
          }`}
          style={
            filterCat === 'all'
              ? { background: 'linear-gradient(135deg, #22d3ee, #a855f7)' }
              : undefined
          }
        >
          All ({credentials.length})
        </button>
        <button
          type="button"
          onClick={() => setFilterCat('fav')}
          className={`lox-press shrink-0 inline-flex items-center gap-1 rounded-full px-3.5 py-1.5 text-xs font-semibold border cursor-pointer transition-colors ${
            filterCat === 'fav'
              ? 'border-cyan-400 bg-cyan-500/20 text-cyan-300'
              : 'border-[var(--border-subtle)] bg-[var(--bg-input)] text-[var(--text-secondary)]'
          }`}
        >
          <Star className="w-3.5 h-3.5" />
          Favourites
        </button>
        {categories.map((cat) => (
          <button
            key={cat.id}
            type="button"
            onClick={() => setFilterCat(cat.id)}
            className={`lox-press shrink-0 inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-semibold border cursor-pointer transition-colors ${
              filterCat === cat.id
                ? 'border-cyan-400 bg-cyan-500/20 text-cyan-300'
                : 'border-[var(--border-subtle)] bg-[var(--bg-input)] text-[var(--text-secondary)]'
            }`}
          >
            <CategoryIcon icon={cat.data.icon} className="w-3.5 h-3.5" />
            {cat.data.name}
          </button>
        ))}
      </div>

      {/* Credential list */}
      {filtered.length === 0 ? (
        <div className="lox-card lox-fade-in p-8 text-center space-y-2">
          <p className="text-sm font-semibold">No credentials found</p>
          <p className="text-xs text-[var(--text-muted)]">
            {query ? 'Try a different search term or category filter.' : 'Tap + Add to save an encrypted credential.'}
          </p>
        </div>
      ) : (
        <div className="lox-stagger grid grid-cols-1 lg:grid-cols-2 gap-3">
          {filtered.map((rec) => {
            const cat = categories.find((c) => c.id === rec.data.categoryId);
            const isShown = Boolean(revealedIds[rec.id]);
            return (
              <div
                key={rec.id}
                role="button"
                tabIndex={0}
                onClick={() => {
                  void markCredentialAccessed(rec);
                  setViewing(rec);
                }}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    void markCredentialAccessed(rec);
                    setViewing(rec);
                  }
                }}
                className="lox-card lox-card-hover p-3.5 flex flex-col gap-2.5 cursor-pointer hover:border-cyan-400/45"
              >
                <div className="flex items-start justify-between gap-2.5">
                  <div className="flex items-center gap-3 min-w-0">
                    <div
                      className={`w-11 h-11 shrink-0 rounded-xl border bg-gradient-to-br flex items-center justify-center font-bold text-sm ${serviceMonogramColor(
                        rec.data.serviceName
                      )}`}
                    >
                      {rec.data.serviceName.slice(0, 2).toUpperCase()}
                    </div>
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="text-sm font-bold truncate">{rec.data.serviceName}</span>
                      </div>
                      <div className="text-xs text-[var(--text-muted)] truncate">
                        {cat?.data.name ?? 'Other'}
                        {rec.data.username ? ` · ${rec.data.username}` : rec.data.userId ? ` · ${rec.data.userId}` : ''}
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      void toggleFavourite(rec);
                    }}
                    aria-label={rec.data.isFavourite ? 'Remove from favourites' : 'Mark as favourite'}
                    aria-pressed={rec.data.isFavourite}
                    className={`lox-press p-2 rounded-xl cursor-pointer shrink-0 transition-colors ${
                      rec.data.isFavourite
                        ? 'text-amber-400 bg-amber-500/12 hover:bg-amber-500/20'
                        : 'text-[var(--text-muted)] hover:text-amber-300 hover:bg-amber-500/10'
                    }`}
                  >
                    <Star
                      className={`w-4 h-4 ${
                        rec.data.isFavourite ? 'fill-amber-400 text-amber-400 lox-star-pop' : ''
                      }`}
                    />
                  </button>
                </div>

                {/* Inline masked password bar */}
                <div className="flex items-center justify-between gap-2 rounded-xl bg-[var(--bg-input)] border border-[var(--border-subtle)] px-3 py-1.5">
                  <span
                    key={isShown ? 'shown' : 'masked'}
                    className="lox-fade-in font-mono text-xs tracking-wide truncate text-[var(--text-secondary)]"
                  >
                    {isShown ? rec.data.password : maskPassword(rec.data.password, true)}
                  </span>
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      onClick={(e) => toggleRowReveal(rec.id, e)}
                      aria-label={isShown ? 'Hide password' : 'Reveal password'}
                      className="p-1 text-[var(--text-muted)] hover:text-cyan-400 cursor-pointer"
                    >
                      {isShown ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        void copySensitive(rec.data.password, 'Password');
                      }}
                      aria-label="Copy password"
                      className="p-1 text-[var(--text-muted)] hover:text-cyan-400 cursor-pointer"
                    >
                      <Copy className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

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
      <CategoryManagerModal open={catManagerOpen} onClose={() => setCatManagerOpen(false)} />
    </div>
  );
};
