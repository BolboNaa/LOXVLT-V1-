import React from 'react';
import { ArrowLeft, Mail, ShieldCheck } from 'lucide-react';
import { useLoxvlt } from '../store/useLoxvltStore';
import { BrandLogo } from '../components/common/BrandLogo';
import founderPhoto from '../assets/biplab-ghosh.jpg';

/**
 * About LOXVLT & Developer page featuring founder details and embedded LinkedIn & Telegram logos.
 */
export const About: React.FC = () => {
  const { navigate } = useLoxvlt();
  const appVersion = import.meta.env.VITE_APP_VERSION || '1.0.0';

  return (
    <div className="px-4 pt-5 pb-28 lg:px-8 lg:py-8 lg:pb-12 space-y-5 safe-top">
      <header className="flex items-center gap-2.5">
        <button
          type="button"
          onClick={() => navigate('settings')}
          aria-label="Back to Settings"
          className="p-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-input)] cursor-pointer"
        >
          <ArrowLeft className="w-4 h-4" />
        </button>
        <div>
          <h1 className="text-xl font-extrabold tracking-tight">About LOXVLT & Developer</h1>
          <p className="text-[11px] text-[var(--text-muted)]">Version v{appVersion}</p>
        </div>
      </header>

      <div className="lox-card-accent p-6 flex flex-col items-center text-center space-y-3">
        <BrandLogo variant="long" className="h-10" />
        <span className="inline-flex items-center gap-1.5 rounded-full bg-cyan-500/12 border border-cyan-400/35 px-3 py-1 text-[11px] font-semibold text-cyan-300">
          <ShieldCheck className="w-3.5 h-3.5" />
          Zero-Knowledge Password Manager
        </span>
        <p className="text-xs text-[var(--text-secondary)] leading-relaxed max-w-sm">
          LOXVLT is built with strict privacy-by-design architecture: AES-256-GCM authenticated
          encryption, Argon2id key derivation, Android Keystore hardware-backed key protection, and
          offline recovery keys (LV1 code &amp; 24-word BIP-39).
        </p>
      </div>

      {/* Founder & Developer Card */}
      <section className="lox-card p-5 space-y-4">
        <div className="flex items-center gap-4">
          <div className="relative w-20 h-20 shrink-0 rounded-full p-[2px] bg-gradient-to-br from-cyan-400 via-blue-500 to-violet-500 shadow-lg">
            <img
              src={founderPhoto}
              alt="Biplab Ghosh — Founder & Developer"
              className="w-full h-full rounded-full object-cover object-top bg-slate-900"
            />
          </div>
          <div className="min-w-0">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
              Founder &amp; Developer
            </div>
            <h2 className="text-2xl font-extrabold tracking-tight mt-0.5 leading-tight">
              Biplab Ghosh
            </h2>
            <p className="text-[11px] text-[var(--text-muted)] mt-0.5">Creator of LOXVLT</p>
          </div>
        </div>

        <a
          href="mailto:biplabghosh.97+loxvlt@gmail.com"
          className="flex items-center gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-input)] px-3.5 py-3 text-sm hover:border-cyan-400/45 transition-colors"
        >
          <div className="w-9 h-9 rounded-lg bg-cyan-500/15 border border-cyan-400/30 flex items-center justify-center text-cyan-300 shrink-0">
            <Mail className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <div className="text-[10px] text-[var(--text-muted)] uppercase tracking-wider">Email</div>
            <div className="text-xs font-semibold truncate">biplabghosh.97+loxvlt@gmail.com</div>
          </div>
        </a>

        {/* Embedded LinkedIn & Telegram logo links */}
        <div className="space-y-2">
          <div className="text-[11px] font-medium text-[var(--text-muted)]">Connect</div>
          <div className="grid grid-cols-2 gap-3">
            <a
              href="https://www.linkedin.com/in/biplab-ghosh-1a8519206"
              target="_blank"
              rel="noopener noreferrer"
              aria-label="Biplab Ghosh on LinkedIn"
              className="flex flex-col items-center justify-center gap-2 rounded-2xl border border-[#0A66C2]/40 bg-[#0A66C2]/12 hover:bg-[#0A66C2]/22 p-4 transition-colors"
            >
              <svg
                xmlns="http://www.w3.org/2000/svg"
                viewBox="0 0 24 24"
                className="w-8 h-8"
                aria-hidden="true"
              >
                <defs>
                  <mask id="loxvlt-linkedin-mask">
                    <rect width="24" height="24" fill="white" />
                    <g fill="black" transform="translate(3.94, 3.12) scale(0.68)">
                      <path d="M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.136 1.445-2.136 2.939v5.667H9.351V9h3.414v1.561h.046c.477-.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 7.433a2.062 2.062 0 0 1-2.063-2.065 2.064 2.064 0 1 1 2.063 2.065zm1.782 13.019H3.555V9h3.564v11.452z" />
                    </g>
                  </mask>
                </defs>
                <circle cx="12" cy="12" r="12" fill="#0A66C2" mask="url(#loxvlt-linkedin-mask)" />
              </svg>
              <span className="text-xs font-bold text-[var(--text-primary)]">LinkedIn</span>
            </a>

            <a
              href="https://t.me/BiplabGhosh95"
              target="_blank"
              rel="noopener noreferrer"
              aria-label="Biplab Ghosh on Telegram"
              className="flex flex-col items-center justify-center gap-2 rounded-2xl border border-[#26A5E4]/40 bg-[#26A5E4]/12 hover:bg-[#26A5E4]/22 p-4 transition-colors"
            >
              <svg
                xmlns="http://www.w3.org/2000/svg"
                viewBox="0 0 24 24"
                className="w-8 h-8 fill-[#26A5E4]"
                aria-hidden="true"
              >
                <path d="M11.944 0A12 12 0 0 0 0 12a12 12 0 0 0 12 12 12 12 0 0 0 12-12A12 12 0 0 0 12 0a12 12 0 0 0-.056 0zm4.962 7.224c.1-.002.321.023.465.14a.506.506 0 0 1 .171.325c.016.093.036.306.02.472-.18 1.898-.962 6.502-1.36 8.627-.168.9-.499 1.201-.82 1.23-.696.065-1.225-.46-1.9-.902-1.056-.693-1.653-1.124-2.678-1.8-1.185-.78-.417-1.21.258-1.91.177-.184 3.247-2.977 3.307-3.23.007-.032.014-.15-.056-.212s-.174-.041-.249-.024c-.106.024-1.793 1.14-5.061 3.345-.48.33-.913.49-1.302.48-.428-.008-1.252-.241-1.865-.44-.752-.245-1.349-.374-1.297-.789.027-.216.325-.437.893-.663 3.498-1.524 5.83-2.529 6.998-3.014 3.332-1.386 4.025-1.627 4.476-1.635z" />
              </svg>
              <span className="text-xs font-bold text-[var(--text-primary)]">Telegram</span>
            </a>
          </div>
        </div>
      </section>

      <div className="lox-card p-4 text-[11px] text-[var(--text-muted)] space-y-1.5 leading-relaxed">
        <div className="font-semibold text-[var(--text-secondary)]">Security Transparency</div>
        <p>
          LOXVLT uses audited, open-standard cryptography (`AES-256-GCM`, `Argon2id`, `HKDF-SHA256`,
          `BIP-39`, `ECDH P-256`) and Android Keystore hardware protection. Independent OWASP
          MASVS/MASTG security testing is recommended prior to public Google Play release.
        </p>
      </div>
    </div>
  );
};
