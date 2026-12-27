import React, { useCallback, useEffect, useState } from 'react';
import {
  ArrowLeft,
  CheckCircle2,
  Copy,
  KeyRound,
  Pencil,
  RefreshCw,
} from 'lucide-react';
import {
  DEFAULT_GENERATOR_OPTIONS,
  generateSecurePassword,
  type PasswordGeneratorOptions,
} from '../security';
import { useLoxvlt } from '../store/useLoxvltStore';
import { SheetModal, Toggle } from '../components/common/UiPrimitives';

export const Generator: React.FC = () => {
  const { vaultMeta, saveFavoritePhrase, copySensitive, navigate } = useLoxvlt();
  const [opts, setOpts] = useState<PasswordGeneratorOptions>(() => ({
    ...DEFAULT_GENERATOR_OPTIONS,
    favoritePhrase: vaultMeta.initialFavoritePhrase ?? '',
    includeFavoritePhrase: Boolean(vaultMeta.initialFavoritePhrase),
  }));
  const [output, setOutput] = useState('');
  const [strengthLabel, setStrengthLabel] = useState<'Weak' | 'Fair' | 'Strong' | 'Very Strong'>('Very Strong');
  const [entropyBits, setEntropyBits] = useState(0);
  const [phraseModalOpen, setPhraseModalOpen] = useState(false);
  const [draftPhrase, setDraftPhrase] = useState(vaultMeta.initialFavoritePhrase ?? '');

  useEffect(() => {
    setDraftPhrase(vaultMeta.initialFavoritePhrase ?? '');
    setOpts((prev) => ({ ...prev, favoritePhrase: vaultMeta.initialFavoritePhrase ?? '' }));
  }, [vaultMeta.initialFavoritePhrase]);

  const regenerate = useCallback((nextOpts: PasswordGeneratorOptions) => {
    try {
      const res = generateSecurePassword(nextOpts);
      setOutput(res.value);
      setStrengthLabel(res.strengthLabel);
      setEntropyBits(res.entropyBits);
    } catch {
      // ensure at least one pool stays active
    }
  }, []);

  useEffect(() => {
    regenerate(opts);
  }, [opts, regenerate]);

  const updateOpt = <K extends keyof PasswordGeneratorOptions>(
    key: K,
    val: PasswordGeneratorOptions[K]
  ) => {
    setOpts((prev) => {
      const next = { ...prev, [key]: val };
      if (
        next.mode === 'password' &&
        !next.uppercase &&
        !next.lowercase &&
        !next.numbers &&
        !next.symbols
      ) {
        return prev;
      }
      return next;
    });
  };

  const handleSavePhrase = async (e: React.FormEvent) => {
    e.preventDefault();
    await saveFavoritePhrase(draftPhrase);
    setOpts((prev) => ({
      ...prev,
      favoritePhrase: draftPhrase.trim(),
      includeFavoritePhrase: Boolean(draftPhrase.trim()),
    }));
    setPhraseModalOpen(false);
  };

  return (
    <div className="px-4 pt-5 pb-28 lg:px-8 lg:py-8 lg:pb-12 space-y-4 safe-top">
      <header className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => navigate('home')}
            aria-label="Back"
            className="p-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-input)] cursor-pointer"
          >
            <ArrowLeft className="w-4 h-4" />
          </button>
          <div>
            <h1 className="text-xl font-extrabold tracking-tight flex items-center gap-1.5">
              Generator
              <KeyRound className="w-4 h-4 text-cyan-400" />
            </h1>
            <p className="text-[11px] text-[var(--text-muted)]">CSPRNG · Zero-Knowledge Vault</p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setPhraseModalOpen(true)}
          className="lox-btn-ghost !py-1.5 !px-3 text-xs border-cyan-500/35 text-cyan-300"
        >
          <Pencil className="w-3.5 h-3.5" />
          Edit Phrase
        </button>
      </header>

      {/* Password / Passphrase Toggle */}
      <div className="grid grid-cols-2 gap-1.5 rounded-2xl bg-[var(--bg-input)] p-1 border border-[var(--border-subtle)]">
        {(['password', 'passphrase'] as const).map((m) => (
          <button
            key={m}
            type="button"
            onClick={() =>
              setOpts((prev) => ({
                ...prev,
                mode: m,
                length: m === 'passphrase' ? Math.min(8, Math.max(4, prev.length > 10 ? 4 : prev.length)) : Math.max(12, prev.length),
              }))
            }
            className={`rounded-xl py-2.5 text-xs font-bold capitalize cursor-pointer transition-all ${
              opts.mode === m ? 'text-white shadow' : 'text-[var(--text-muted)]'
            }`}
            style={
              opts.mode === m
                ? { background: 'linear-gradient(135deg, #22d3ee 0%, #8b5cf6 100%)' }
                : undefined
            }
          >
            {m}
          </button>
        ))}
      </div>

      {/* Preview Card */}
      <div className="lox-card-accent p-4 space-y-3.5">
        <div className="flex items-start justify-between gap-2">
          <div className="font-mono text-lg font-bold tracking-wide break-all leading-snug text-[var(--text-primary)]">
            {output}
          </div>
          <button
            type="button"
            onClick={() => regenerate(opts)}
            aria-label="Regenerate"
            className="w-10 h-10 shrink-0 rounded-full border border-cyan-400/45 bg-cyan-500/12 flex items-center justify-center text-cyan-300 cursor-pointer hover:bg-cyan-500/20"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>

        <div className="flex items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 border border-emerald-400/35 px-2.5 py-1 text-[11px] font-semibold text-emerald-300">
            <CheckCircle2 className="w-3.5 h-3.5" />
            {strengthLabel} · {entropyBits} bits
          </span>
          <button
            type="button"
            onClick={() => setPhraseModalOpen(true)}
            className="inline-flex items-center gap-1 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-input)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)] cursor-pointer"
          >
            <Pencil className="w-3 h-3" />
            {opts.favoritePhrase ? `Phrase: ${opts.favoritePhrase}` : 'Edit Phrase'}
          </button>
        </div>

        <button
          type="button"
          onClick={() => void copySensitive(output, 'Generated password')}
          className="lox-btn-emerald w-full py-3"
        >
          <Copy className="w-4 h-4" />
          Copy {opts.mode === 'passphrase' ? 'Passphrase' : 'Password'}
        </button>
      </div>

      {/* Length Slider */}
      <div className="lox-card p-4 space-y-2.5">
        <div className="flex items-center justify-between text-xs">
          <span className="font-semibold text-[var(--text-secondary)]">
            {opts.mode === 'passphrase' ? 'Word Count' : 'Length'}
          </span>
          <span className="text-base font-extrabold text-cyan-400 font-mono">{opts.length}</span>
        </div>
        <input
          type="range"
          className="lox-slider"
          min={opts.mode === 'passphrase' ? 3 : 4}
          max={opts.mode === 'passphrase' ? 10 : 32}
          value={opts.length}
          onChange={(e) => updateOpt('length', Number(e.target.value))}
        />
        <div className="flex justify-between text-[10px] text-[var(--text-muted)]">
          <span>{opts.mode === 'passphrase' ? '3' : '4'}</span>
          <span>{opts.mode === 'passphrase' ? '10' : '32'}</span>
        </div>
      </div>

      {/* Toggles */}
      <div className="space-y-2.5">
        {opts.mode === 'password' ? (
          <>
            {[
              { label: 'Uppercase (A-Z)', key: 'uppercase' as const, badge: 'A' },
              { label: 'Lowercase (a-z)', key: 'lowercase' as const, badge: 'a' },
              { label: 'Numbers (0-9)', key: 'numbers' as const, badge: '2' },
              { label: 'Special Characters (!@#$)', key: 'symbols' as const, badge: '#' },
              { label: 'Exclude Ambiguous (0/O, 1/l/I)', key: 'excludeAmbiguous' as const, badge: '∅' },
            ].map((item) => (
              <div key={item.key} className="lox-card px-3.5 py-3 flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <span className="w-7 h-7 rounded-lg bg-[var(--bg-input)] border border-[var(--border-subtle)] flex items-center justify-center font-mono text-xs text-[var(--text-secondary)]">
                    {item.badge}
                  </span>
                  <span className="text-xs font-semibold">{item.label}</span>
                </div>
                <Toggle
                  checked={opts[item.key]}
                  label={item.label}
                  onChange={(v) => updateOpt(item.key, v)}
                />
              </div>
            ))}
          </>
        ) : (
          <>
            <div className="lox-card px-3.5 py-3 flex items-center justify-between">
              <span className="text-xs font-semibold">Capitalize Words</span>
              <Toggle
                checked={opts.capitalizePassphrase}
                label="Capitalize words"
                onChange={(v) => updateOpt('capitalizePassphrase', v)}
              />
            </div>
            <div className="lox-card px-3.5 py-3 flex items-center justify-between">
              <span className="text-xs font-semibold">Include Random Number</span>
              <Toggle
                checked={opts.addNumberToPassphrase}
                label="Include random number"
                onChange={(v) => updateOpt('addNumberToPassphrase', v)}
              />
            </div>
            <div className="lox-card px-3.5 py-3 flex items-center justify-between">
              <span className="text-xs font-semibold">Separator</span>
              <div className="flex gap-1.5">
                {(['-', '_', '.', ' '] as const).map((sep) => (
                  <button
                    key={sep}
                    type="button"
                    onClick={() => updateOpt('passphraseSeparator', sep)}
                    className={`w-8 h-8 rounded-lg font-mono text-xs border cursor-pointer ${
                      opts.passphraseSeparator === sep
                        ? 'border-cyan-400 bg-cyan-500/20 text-cyan-300'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-input)]'
                    }`}
                  >
                    {sep === ' ' ? '␣' : sep}
                  </button>
                ))}
              </div>
            </div>
          </>
        )}

        <div className="lox-card px-3.5 py-3 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <span className="w-7 h-7 rounded-lg bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center font-mono text-[10px] text-cyan-300 font-bold">
              Ab
            </span>
            <div>
              <div className="text-xs font-semibold">Include Initial Favorite Phrase</div>
              <div className="text-[10px] text-[var(--text-muted)]">
                {opts.favoritePhrase
                  ? `Encrypted phrase: "${opts.favoritePhrase}"`
                  : 'Tap Edit Phrase above to set one'}
              </div>
            </div>
          </div>
          <Toggle
            checked={opts.includeFavoritePhrase}
            label="Include Initial Favorite Phrase"
            onChange={(v) => {
              if (v && !opts.favoritePhrase.trim()) {
                setPhraseModalOpen(true);
              } else {
                updateOpt('includeFavoritePhrase', v);
              }
            }}
          />
        </div>
      </div>

      {/* Edit Initial Favorite Phrase Modal */}
      <SheetModal
        open={phraseModalOpen}
        onClose={() => setPhraseModalOpen(false)}
        title="Initial Favorite Phrase"
        subtitle="Encrypted inside your vault metadata — never stored in plaintext"
      >
        <form onSubmit={handleSavePhrase} className="space-y-3.5">
          <input
            className="lox-input"
            placeholder="e.g. Riya, Sky, Nova"
            value={draftPhrase}
            onChange={(e) => setDraftPhrase(e.target.value)}
            maxLength={12}
          />
          <p className="text-[11px] text-[var(--text-muted)]">
            Your favorite phrase is prepended for memorability. Strength entropy counts only the
            CSPRNG random characters so your security estimate stays honest.
          </p>
          <div className="grid grid-cols-2 gap-2.5">
            <button
              type="button"
              onClick={() => setPhraseModalOpen(false)}
              className="lox-btn-ghost"
            >
              Cancel
            </button>
            <button type="submit" className="lox-btn-primary">
              Save Phrase
            </button>
          </div>
        </form>
      </SheetModal>
    </div>
  );
};
