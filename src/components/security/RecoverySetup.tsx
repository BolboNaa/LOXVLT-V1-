import React, { useMemo, useState } from 'react';
import { AlertTriangle, CheckCircle2, Copy, ShieldAlert } from 'lucide-react';
import { pickVerificationIndices } from '../../security';

interface RecoverySetupProps {
  phrase: string;
  submitLabel?: string;
  onVerified: (onProgress?: (label: string) => void) => Promise<void>;
  onSkip?: (onProgress?: (label: string) => void) => Promise<void>;
}

export const RecoverySetup: React.FC<RecoverySetupProps> = ({
  phrase,
  submitLabel = 'Verify & Initialize Vault',
  onVerified,
  onSkip,
}) => {
  const words = useMemo(() => phrase.trim().split(/\s+/), [phrase]);
  const indices = useMemo(() => pickVerificationIndices(words.length, 3), [words.length]);
  const [step, setStep] = useState<'save' | 'verify'>('save');
  const [acknowledged, setAcknowledged] = useState(false);
  const [answers, setAnswers] = useState<Record<number, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [statusLabel, setStatusLabel] = useState('Wrapping Keys…');
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    await navigator.clipboard?.writeText(phrase);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 2500);
  };

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    for (const idx of indices) {
      const expected = words[idx - 1]?.toLowerCase();
      const got = (answers[idx] ?? '').trim().toLowerCase();
      if (got !== expected) {
        setError(`Word #${idx} does not match. Please double-check your saved recovery phrase.`);
        return;
      }
    }
    setBusy(true);
    setStatusLabel('1/4 Deriving key…');
    try {
      await onVerified((label) => setStatusLabel(label));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to initialize recovery envelope.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="rounded-2xl border border-amber-400/40 bg-amber-500/10 p-3.5 flex gap-3">
        <ShieldAlert className="w-5 h-5 text-amber-300 shrink-0 mt-0.5" />
        <p className="text-xs leading-relaxed text-amber-100">
          <strong>Important:</strong> If you lose your Master Password, this 24-word Recovery Key,
          and access to every trusted device, <strong>your vault cannot be recovered</strong>.
          LOXVLT has no backdoor or server-side decryption key.
        </p>
      </div>

      {step === 'save' ? (
        <>
          <div className="grid grid-cols-3 gap-2">
            {words.map((word, idx) => (
              <div
                key={`${idx}-${word}`}
                className="lox-card px-2.5 py-2 flex items-center gap-1.5 text-xs"
              >
                <span className="text-[10px] text-[var(--text-muted)] w-4">{idx + 1}.</span>
                <span className="font-mono font-semibold truncate">{word}</span>
              </div>
            ))}
          </div>

          <button
            type="button"
            onClick={() => void handleCopy()}
            className="lox-btn-ghost w-full text-xs"
          >
            {copied ? (
              <>
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                Copied — store offline immediately, then clear clipboard
              </>
            ) : (
              <>
                <Copy className="w-4 h-4" />
                Copy Recovery Phrase (Store Offline)
              </>
            )}
          </button>

          <label className="flex items-start gap-2.5 text-xs text-[var(--text-secondary)] cursor-pointer px-1">
            <input
              type="checkbox"
              checked={acknowledged}
              onChange={(e) => setAcknowledged(e.target.checked)}
              className="mt-0.5 accent-cyan-400"
            />
            <span>
              I have saved all 24 words offline in a safe place. This phrase is never uploaded to
              Supabase.
            </span>
          </label>

          <button
            type="button"
            disabled={!acknowledged}
            onClick={() => setStep('verify')}
            className="lox-btn-primary w-full"
          >
            Continue to Verification
          </button>

          {onSkip && (
            <button
              type="button"
              disabled={busy}
              onClick={async () => {
                setError(null);
                setBusy(true);
                setStatusLabel('1/4 Deriving key…');
                try {
                  await onSkip((label) => setStatusLabel(label));
                } catch (err) {
                  setError(err instanceof Error ? err.message : 'Vault setup failed.');
                } finally {
                  setBusy(false);
                }
              }}
              className="w-full text-center text-xs text-[var(--text-muted)] hover:text-[var(--text-primary)] py-1 cursor-pointer"
            >
              {busy ? statusLabel : 'Skip verification for now (not recommended)'}
            </button>
          )}
        </>
      ) : (
        <form onSubmit={handleVerify} className="space-y-3.5">
          <p className="text-xs text-[var(--text-secondary)]">
            Enter these 3 words from your 24-word phrase to confirm your backup is accurate:
          </p>
          {error && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}
          <div className="space-y-2.5">
            {indices.map((idx) => (
              <div key={idx}>
                <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                  Word #{idx}
                </label>
                <input
                  className="lox-input font-mono"
                  placeholder={`Enter word #${idx}`}
                  value={answers[idx] ?? ''}
                  onChange={(e) => setAnswers((prev) => ({ ...prev, [idx]: e.target.value }))}
                  autoCapitalize="none"
                  autoCorrect="off"
                  required
                />
              </div>
            ))}
          </div>
          <div className="grid grid-cols-2 gap-2.5 pt-1">
            <button type="button" disabled={busy} onClick={() => setStep('save')} className="lox-btn-ghost">
              Back
            </button>
            <button type="submit" disabled={busy} className="lox-btn-primary text-xs">
              {busy ? statusLabel : submitLabel}
            </button>
          </div>
        </form>
      )}
    </div>
  );
};
