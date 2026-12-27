import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  KeyRound,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  buildWordChoices,
  generateRecoveryCode,
  generateRecoveryPhrase,
  normalizeRecoveryCode,
  pickVerificationIndices,
} from '../../security';

interface RecoverySetupProps {
  /** Optional pre-generated BIP-39 phrase (for legacy callers). When omitted, generates fresh keys internally. */
  phrase?: string;
  submitLabel?: string;
  onVerified: (
    secret: string,
    onProgress?: (label: string) => void
  ) => Promise<void>;
  onSkip?: (onProgress?: (label: string) => void) => Promise<void>;
}

export const RecoverySetup: React.FC<RecoverySetupProps> = ({
  phrase: initialPhrase,
  submitLabel = 'Save & Activate Recovery Key',
  onVerified,
  onSkip,
}) => {
  const [format, setFormat] = useState<'code' | 'bip39'>(initialPhrase ? 'bip39' : 'code');
  const [code, setCode] = useState('');
  const [phrase, setPhrase] = useState(initialPhrase ?? '');
  const [step, setStep] = useState<'save' | 'verify'>('save');
  const [acknowledged, setAcknowledged] = useState(false);
  const [last4Input, setLast4Input] = useState('');
  const [selectedWords, setSelectedWords] = useState<Record<number, string>>({});
  const [copied, setCopied] = useState(false);
  const [downloaded, setDownloaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [elapsedSec, setElapsedSec] = useState(0);
  const [statusLabel, setStatusLabel] = useState('Saving Recovery Key…');

  useEffect(() => {
    let active = true;
    if (format === 'code' && !code) {
      void generateRecoveryCode().then((c) => {
        if (active) setCode(c);
      });
    } else if (format === 'bip39' && !phrase) {
      setPhrase(generateRecoveryPhrase());
    }
    return () => {
      active = false;
    };
  }, [code, format, phrase]);

  const words = useMemo(() => (phrase ? phrase.trim().split(/\s+/) : []), [phrase]);
  const verifyIndices = useMemo(
    () => (words.length === 24 ? pickVerificationIndices(24, 3) : []),
    [words.length]
  );
  const wordChoices = useMemo(() => {
    const map: Record<number, string[]> = {};
    for (const idx of verifyIndices) {
      const target = words[idx - 1];
      if (target) map[idx] = buildWordChoices(target);
    }
    return map;
  }, [verifyIndices, words]);

  const expectedLast4 = useMemo(
    () => normalizeRecoveryCode(code).slice(-4),
    [code]
  );

  const activeSecret = format === 'code' ? code : phrase;

  const handleRegenerate = async () => {
    setError(null);
    setAcknowledged(false);
    setLast4Input('');
    setSelectedWords({});
    if (format === 'code') {
      setCode(await generateRecoveryCode());
    } else {
      setPhrase(generateRecoveryPhrase());
    }
  };

  const handleCopy = async () => {
    if (!activeSecret) return;
    try {
      await navigator.clipboard?.writeText(activeSecret);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2500);
    } catch {
      setError('Could not copy automatically. Select the code or tap Download .txt.');
    }
  };

  const handleDownloadTxt = () => {
    if (!activeSecret) return;
    const timestamp = new Date().toISOString().slice(0, 10);
    const label = format === 'code' ? 'LV1 Recovery Code' : '24-Word BIP-39 Recovery Phrase';
    const content = [
      'LOXVLT EMERGENCY RECOVERY KEY',
      '========================================',
      `Format: ${label}`,
      `Created: ${timestamp}`,
      '',
      activeSecret,
      '',
      'IMPORTANT:',
      '- Store this file offline (printed paper or encrypted USB drive).',
      '- Never upload this file to public cloud storage or share it.',
      '- LOXVLT never stores or sees your recovery key.',
      '',
    ].join('\n');

    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `loxvlt-recovery-key-${timestamp}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    setDownloaded(true);
  };

  const runWithTimer = async (fn: (onProgress: (label: string) => void) => Promise<void>) => {
    setBusy(true);
    setElapsedSec(0);
    setStatusLabel('Wrapping vault key…');
    const started = Date.now();
    const tick = window.setInterval(() => {
      setElapsedSec(Math.floor((Date.now() - started) / 1000));
    }, 500);
    try {
      await fn((label) => setStatusLabel(label));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save recovery key.');
    } finally {
      window.clearInterval(tick);
      setBusy(false);
    }
  };

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (format === 'code') {
      const cleaned = normalizeRecoveryCode(last4Input);
      if (cleaned !== expectedLast4) {
        setError('Last 4 characters do not match. Check the end of your saved Recovery Code.');
        return;
      }
    } else {
      for (const idx of verifyIndices) {
        const expected = words[idx - 1]?.toLowerCase();
        const got = (selectedWords[idx] ?? '').toLowerCase();
        if (got !== expected) {
          setError(`Tap the correct word for #${idx}.`);
          return;
        }
      }
    }

    await runWithTimer((onProgress) => onVerified(activeSecret, onProgress));
  };

  return (
    <div className="space-y-4">
      <div className="rounded-2xl border border-amber-400/40 bg-amber-500/10 p-3.5 flex gap-3">
        <ShieldAlert className="w-5 h-5 text-amber-300 shrink-0 mt-0.5" />
        <p className="text-xs leading-relaxed text-amber-100">
          <strong>Zero-Knowledge Warning:</strong> If you lose your Master Password, this Recovery
          Key, and every trusted device, <strong>your vault cannot be recovered</strong>. LOXVLT
          cannot reset it for you.
        </p>
      </div>

      {step === 'save' && (
        <div className="grid grid-cols-2 gap-1.5 rounded-xl bg-[var(--bg-input)] p-1 border border-[var(--border-subtle)]">
          <button
            type="button"
            onClick={() => {
              setFormat('code');
              setError(null);
              setAcknowledged(false);
            }}
            className={`rounded-lg py-2 text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer ${
              format === 'code' ? 'bg-cyan-500/20 text-cyan-300' : 'text-[var(--text-muted)]'
            }`}
          >
            <KeyRound className="w-3.5 h-3.5" />
            Recovery Code
          </button>
          <button
            type="button"
            onClick={() => {
              setFormat('bip39');
              setError(null);
              setAcknowledged(false);
            }}
            className={`rounded-lg py-2 text-xs font-semibold cursor-pointer ${
              format === 'bip39' ? 'bg-cyan-500/20 text-cyan-300' : 'text-[var(--text-muted)]'
            }`}
          >
            24-Word Phrase
          </button>
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {step === 'save' ? (
        <>
          {format === 'code' ? (
            <div className="lox-card p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
                  256-Bit Recovery Code (Checksummed)
                </span>
                <button
                  type="button"
                  onClick={() => void handleRegenerate()}
                  className="inline-flex items-center gap-1 text-[11px] text-[var(--text-muted)] hover:text-cyan-400 cursor-pointer"
                >
                  <RefreshCw className="w-3 h-3" />
                  New
                </button>
              </div>
              <div className="rounded-xl bg-[var(--bg-input)] border border-[var(--border-subtle)] p-3 font-mono text-xs sm:text-sm font-semibold tracking-wider leading-relaxed break-all select-all text-center">
                {code || 'Generating…'}
              </div>
              <p className="text-[11px] text-[var(--text-muted)] leading-relaxed">
                Uses an unambiguous alphabet (no 0/O/1/I) with a built-in SHA-256 checksum — copy
                and save offline with zero typing errors.
              </p>
            </div>
          ) : (
            <div className="space-y-2">
              <div className="flex items-center justify-between px-0.5">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
                  24-Word BIP-39 Mnemonic
                </span>
                <button
                  type="button"
                  onClick={() => void handleRegenerate()}
                  className="inline-flex items-center gap-1 text-[11px] text-[var(--text-muted)] hover:text-cyan-400 cursor-pointer"
                >
                  <RefreshCw className="w-3 h-3" />
                  New
                </button>
              </div>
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
            </div>
          )}

          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="lox-btn-ghost text-xs py-2.5"
            >
              {copied ? (
                <>
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="w-4 h-4" />
                  Copy Key
                </>
              )}
            </button>
            <button
              type="button"
              onClick={handleDownloadTxt}
              className="lox-btn-ghost text-xs py-2.5"
            >
              {downloaded ? (
                <>
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  Downloaded
                </>
              ) : (
                <>
                  <Download className="w-4 h-4" />
                  Download .txt
                </>
              )}
            </button>
          </div>

          <label className="flex items-start gap-2.5 text-xs text-[var(--text-secondary)] cursor-pointer px-1">
            <input
              type="checkbox"
              checked={acknowledged}
              onChange={(e) => setAcknowledged(e.target.checked)}
              className="mt-0.5 accent-cyan-400"
            />
            <span>
              I have saved this Recovery Key offline in a safe place. It is never uploaded to
              the backend.
            </span>
          </label>

          <button
            type="button"
            disabled={!acknowledged || !activeSecret}
            onClick={() => {
              setError(null);
              setStep('verify');
            }}
            className="lox-btn-primary w-full py-3"
          >
            Continue to Quick Confirm
          </button>

          {onSkip && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void runWithTimer((onProgress) => onSkip(onProgress))}
              className="w-full text-center text-xs text-[var(--text-muted)] hover:text-[var(--text-primary)] py-1 cursor-pointer"
            >
              {busy
                ? `${statusLabel}${elapsedSec > 0 ? ` (${elapsedSec}s)` : ''}`
                : 'Skip for now (set up later in Security)'}
            </button>
          )}
        </>
      ) : (
        <form onSubmit={handleVerify} className="space-y-4">
          {format === 'code' ? (
            <div className="space-y-2">
              <p className="text-xs text-[var(--text-secondary)]">
                Enter the <strong>last 4 characters</strong> of your saved Recovery Code to confirm
                you backed it up accurately:
              </p>
              <input
                className="lox-input font-mono text-center text-base tracking-[0.35em] uppercase"
                placeholder="XXXX"
                maxLength={6}
                value={last4Input}
                onChange={(e) => setLast4Input(e.target.value.toUpperCase())}
                autoCapitalize="characters"
                autoCorrect="off"
                spellCheck={false}
                required
              />
            </div>
          ) : (
            <div className="space-y-3">
              <p className="text-xs text-[var(--text-secondary)]">
                Tap the matching word for each position (no typing or autocorrect issues):
              </p>
              {verifyIndices.map((idx) => (
                <div key={idx} className="space-y-1.5">
                  <div className="text-xs font-semibold text-[var(--text-secondary)]">
                    Word #{idx}
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    {(wordChoices[idx] ?? []).map((choice) => {
                      const picked = selectedWords[idx] === choice;
                      return (
                        <button
                          key={choice}
                          type="button"
                          onClick={() =>
                            setSelectedWords((prev) => ({ ...prev, [idx]: choice }))
                          }
                          className={`rounded-xl border px-3 py-2 font-mono text-xs font-semibold cursor-pointer transition-colors ${
                            picked
                              ? 'border-cyan-400 bg-cyan-500/20 text-cyan-300'
                              : 'border-[var(--border-subtle)] bg-[var(--bg-input)] text-[var(--text-secondary)]'
                          }`}
                        >
                          {choice}
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          )}

          <div className="grid grid-cols-2 gap-2.5 pt-1">
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                setError(null);
                setStep('save');
              }}
              className="lox-btn-ghost"
            >
              Back
            </button>
            <button type="submit" disabled={busy} className="lox-btn-primary text-xs">
              {busy
                ? `${statusLabel}${elapsedSec > 0 ? ` (${elapsedSec}s)` : ''}`
                : submitLabel}
            </button>
          </div>
        </form>
      )}
    </div>
  );
};
