import React, { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { X } from 'lucide-react';
import type { ToastMessage } from '../../store/useLoxvltStore';

export const Toggle: React.FC<{
  checked: boolean;
  onChange: (next: boolean) => void;
  label?: string;
  disabled?: boolean;
}> = ({ checked, onChange, label, disabled }) => (
  <button
    type="button"
    role="switch"
    aria-checked={checked}
    aria-label={label}
    disabled={disabled}
    onClick={() => onChange(!checked)}
    className={`relative inline-flex h-7 w-12 shrink-0 items-center rounded-full transition-all duration-200 ${
      disabled ? 'opacity-45 cursor-not-allowed' : 'cursor-pointer active:scale-95'
    }`}
    style={{
      background: checked
        ? 'linear-gradient(135deg, #22d3ee 0%, #34d399 100%)'
        : 'rgba(100,116,139,0.35)',
    }}
  >
    <span
      className={`inline-block h-5 w-5 transform rounded-full bg-white shadow transition-transform duration-200 ${
        checked ? 'translate-x-6' : 'translate-x-1'
      }`}
      style={{ transitionTimingFunction: 'cubic-bezier(0.34, 1.4, 0.64, 1)' }}
    />
  </button>
);

export const SheetModal: React.FC<{
  open: boolean;
  title: string;
  subtitle?: string;
  onClose: () => void;
  children: React.ReactNode;
}> = ({ open, title, subtitle, onClose, children }) => {
  if (!open || typeof document === 'undefined') return null;
  return createPortal(
    <div
      className="lox-fade-in fixed inset-0 z-[60] flex items-end sm:items-center justify-center bg-black/65 backdrop-blur-sm p-0 sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="lox-sheet-enter w-full max-w-[480px] sm:max-w-[520px] max-h-[90dvh] overflow-y-auto rounded-t-3xl sm:rounded-3xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-5 pb-8 safe-bottom shadow-2xl">
        <div className="flex items-start justify-between gap-3 mb-4">
          <div>
            <h2 className="text-lg font-bold tracking-tight">{title}</h2>
            {subtitle && <p className="text-xs text-[var(--text-muted)] mt-0.5">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="lox-press p-2 rounded-xl border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        {children}
      </div>
    </div>,
    document.body
  );
};

export const ScoreRing: React.FC<{
  score: number;
  size?: number;
  strokeWidth?: number;
  showLabel?: boolean;
  subtitle?: string;
}> = ({ score, size = 156, strokeWidth = 12, showLabel = true, subtitle }) => {
  const clamped = Math.max(0, Math.min(100, score));
  const [ready, setReady] = useState(false);

  useEffect(() => {
    const id = window.requestAnimationFrame(() => setReady(true));
    return () => window.cancelAnimationFrame(id);
  }, []);

  const r = (size - strokeWidth) / 2;
  const circ = 2 * Math.PI * r;
  const offset = ready ? circ * (1 - clamped / 100) : circ;
  const gradId = `loxRing-${size}`;

  return (
    <div className="relative inline-flex items-center justify-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <defs>
          <linearGradient id={gradId} x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#22d3ee" />
            <stop offset="50%" stopColor="#34d399" />
            <stop offset="100%" stopColor="#a855f7" />
          </linearGradient>
        </defs>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke="rgba(148,163,184,0.18)"
          strokeWidth={strokeWidth}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={`url(#${gradId})`}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circ}
          strokeDashoffset={offset}
          style={{ transition: 'stroke-dashoffset 650ms cubic-bezier(0.22, 1, 0.36, 1)' }}
        />
      </svg>
      {showLabel && (
        <div className="lox-fade-in absolute inset-0 flex flex-col items-center justify-center text-center px-3">
          <span className="text-4xl font-extrabold tracking-tight text-cyan-400">{clamped}%</span>
          <span className="text-xs font-semibold text-[var(--text-primary)] mt-0.5">Protected</span>
          {subtitle && (
            <span className="text-[11px] text-[var(--text-muted)] mt-1 leading-tight">{subtitle}</span>
          )}
        </div>
      )}
    </div>
  );
};

export const ToastBanner: React.FC<{ toast: ToastMessage | null }> = ({ toast }) => {
  if (!toast) return null;
  const toneClass =
    toast.tone === 'success'
      ? 'border-emerald-400/45 bg-emerald-950/90 text-emerald-100'
      : toast.tone === 'error'
        ? 'border-rose-400/45 bg-rose-950/90 text-rose-100'
        : 'border-cyan-400/45 bg-slate-900/95 text-slate-100';

  return (
    <div className="fixed top-4 left-1/2 -translate-x-1/2 z-[80] w-[calc(100%-32px)] max-w-[440px] pointer-events-none">
      <div
        role="status"
        className={`lox-toast-enter rounded-2xl border px-4 py-3 text-xs font-medium shadow-2xl backdrop-blur-md text-center ${toneClass}`}
      >
        {toast.text}
      </div>
    </div>
  );
};
