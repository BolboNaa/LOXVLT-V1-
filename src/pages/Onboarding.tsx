import React, { useState } from 'react';
import {
  ArrowLeft,
  CheckCircle2,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Lock,
  MailCheck,
  ShieldCheck,
} from 'lucide-react';
import { evaluateMasterPassword } from '../security';
import { useLoxvlt } from '../store/useLoxvltStore';
import { BrandLogo } from '../components/common/BrandLogo';
import { RecoverySetup } from '../components/security/RecoverySetup';

export const Onboarding: React.FC = () => {
  const {
    stage,
    setStage,
    pendingEmail,
    handleSignIn,
    handleSignUp,
    handleResendVerification,
    completeMasterPasswordStep,
    pendingRecoveryPhrase,
    completeRecoverySetup,
    setupBiometricUnlock,
    skipBiometricSetup,
    biometricStatus,
    handleSignOut,
    pendingSharedCount,
    lastError,
  } = useLoxvlt();

  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [accountPassword, setAccountPassword] = useState('');
  const [masterPwd, setMasterPwd] = useState('');
  const [masterConfirm, setMasterConfirm] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [busy, setBusy] = useState(false);
  const [elapsedSec, setElapsedSec] = useState(0);
  const [progressLabel, setProgressLabel] = useState('Initializing Vault…');
  const [error, setError] = useState<string | null>(null);

  const mpStrength = evaluateMasterPassword(masterPwd);

  const onLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await handleSignIn(email, accountPassword);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign in failed.');
    } finally {
      setBusy(false);
    }
  };

  const onSignUp = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (accountPassword.length < 8) {
      setError('Account password must be at least 8 characters.');
      return;
    }
    setBusy(true);
    try {
      await handleSignUp(email, accountPassword, displayName);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Account creation failed.');
    } finally {
      setBusy(false);
    }
  };

  const onCreateMaster = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!mpStrength.meetsMinimum) {
      setError('Please choose a stronger master password (10+ characters, mixed types).');
      return;
    }
    if (masterPwd !== masterConfirm) {
      setError('Master passwords do not match.');
      return;
    }
    setBusy(true);
    setElapsedSec(0);
    setProgressLabel('Securing master password…');
    const started = Date.now();
    const tick = window.setInterval(() => {
      setElapsedSec(Math.floor((Date.now() - started) / 1000));
    }, 500);
    try {
      await completeMasterPasswordStep(masterPwd, (label) => setProgressLabel(label));
      setMasterPwd('');
      setMasterConfirm('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not initialize vault. Please retry.');
    } finally {
      window.clearInterval(tick);
      setBusy(false);
    }
  };

  const displayError = error ?? lastError;

  return (
    <div className="lox-shell flex flex-col justify-between px-5 py-8 safe-top safe-bottom">
      {stage === 'welcome' && (
        <div className="flex flex-1 flex-col justify-between py-4">
          <div className="flex flex-col items-center text-center mt-10">
            <BrandLogo variant="long" className="h-11 mb-5" />
            <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-[11px] font-semibold text-cyan-300 mb-5">
              <ShieldCheck className="w-3.5 h-3.5" />
              Zero-Knowledge · AES-256-GCM · Argon2id
            </span>
            <h1 className="text-3xl font-extrabold tracking-tight leading-tight">
              Your secrets, encrypted before they leave your phone.
            </h1>
            <p className="text-sm text-[var(--text-secondary)] mt-3 max-w-sm leading-relaxed">
              LOXVLT protects every password, username, and category locally with hardware-backed
              Android Keystore security and offline recovery keys.
            </p>
          </div>

          <div className="space-y-3 mt-10">
            <div className="grid grid-cols-3 gap-2 mb-4">
              {[
                { icon: Lock, label: 'AES-256-GCM' },
                { icon: Fingerprint, label: 'Biometric Key' },
                { icon: KeyRound, label: 'Recovery Key' },
              ].map(({ icon: Icon, label }) => (
                <div key={label} className="lox-card p-3 flex flex-col items-center text-center gap-1.5">
                  <Icon className="w-4 h-4 text-cyan-400" />
                  <span className="text-[11px] font-medium text-[var(--text-secondary)]">{label}</span>
                </div>
              ))}
            </div>
            <button
              type="button"
              onClick={() => {
                setError(null);
                setStage('signup');
              }}
              className="lox-btn-primary w-full py-3.5"
            >
              Create Account
            </button>
            <button
              type="button"
              onClick={() => {
                setError(null);
                setStage('login');
              }}
              className="lox-btn-ghost w-full py-3.5"
            >
              Sign In to Existing Vault
            </button>
          </div>
        </div>
      )}

      {(stage === 'login' || stage === 'signup') && (
        <div className="flex flex-1 flex-col justify-center">
          <button
            type="button"
            onClick={() => {
              setError(null);
              setStage('welcome');
            }}
            className="inline-flex items-center gap-1.5 text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] mb-6 w-fit cursor-pointer"
          >
            <ArrowLeft className="w-4 h-4" />
            Back
          </button>

          <div className="flex items-center gap-3 mb-6">
            <BrandLogo variant="mark" className="h-9" />
            <div>
              <h1 className="text-2xl font-extrabold tracking-tight">
                {stage === 'login' ? 'Sign In' : 'Create Account'}
              </h1>
              <p className="text-xs text-[var(--text-muted)]">
                Separate from your zero-knowledge Master Password
              </p>
            </div>
          </div>

          <form onSubmit={stage === 'login' ? onLogin : onSignUp} className="lox-card p-5 space-y-4">
            {pendingSharedCount > 0 && (
              <div className="rounded-xl border border-emerald-400/40 bg-emerald-500/12 px-3 py-2 text-xs text-emerald-200 leading-relaxed">
                <strong>{pendingSharedCount}</strong> decrypted shared credential
                {pendingSharedCount > 1 ? 's are' : ' is'} waiting to be encrypted &amp; saved into
                your vault under <strong>Shared Credentials</strong>.
              </div>
            )}
            {displayError && (
              <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-300">
                {displayError}
              </div>
            )}

            {stage === 'signup' && (
              <div>
                <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                  Display Name
                </label>
                <input
                  className="lox-input"
                  placeholder="Biplab Ghosh"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  required
                />
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                Email Address
              </label>
              <input
                type="email"
                className="lox-input"
                placeholder="you@example.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                autoComplete="email"
                required
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                Account Password
              </label>
              <div className="relative">
                <input
                  type={showPwd ? 'text' : 'password'}
                  className="lox-input pr-11"
                  placeholder={stage === 'signup' ? 'Min. 8 characters' : 'Your account password'}
                  value={accountPassword}
                  onChange={(e) => setAccountPassword(e.target.value)}
                  autoComplete={stage === 'signup' ? 'new-password' : 'current-password'}
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPwd((v) => !v)}
                  aria-label="Toggle password visibility"
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)] cursor-pointer"
                >
                  {showPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <button type="submit" disabled={busy} className="lox-btn-primary w-full py-3">
              {busy ? 'Authenticating…' : stage === 'login' ? 'Continue' : 'Create Account'}
            </button>
          </form>

          <button
            type="button"
            onClick={() => {
              setError(null);
              setStage(stage === 'login' ? 'signup' : 'login');
            }}
            className="text-center text-xs text-cyan-400 hover:underline mt-5 cursor-pointer"
          >
            {stage === 'login' ? 'Need an account? Sign up' : 'Already have an account? Sign in'}
          </button>
        </div>
      )}

      {stage === 'verify-email' && (
        <div className="flex flex-1 flex-col items-center justify-center text-center space-y-4">
          <div className="w-16 h-16 rounded-2xl bg-cyan-500/15 border border-cyan-400/35 flex items-center justify-center text-cyan-300">
            <MailCheck className="w-8 h-8" />
          </div>
          <h1 className="text-2xl font-extrabold">Verify Your Email</h1>
          <p className="text-sm text-[var(--text-secondary)] max-w-sm">
            We sent a verification link to <strong>{pendingEmail}</strong>. Confirm your email
            address, then sign in to create your Master Password.
          </p>
          <div className="w-full space-y-2.5 pt-3">
            <button
              type="button"
              onClick={() => setStage('login')}
              className="lox-btn-primary w-full"
            >
              I Verified — Sign In
            </button>
            <button
              type="button"
              onClick={() => void handleResendVerification()}
              className="lox-btn-ghost w-full"
            >
              Resend Verification Email
            </button>
          </div>
        </div>
      )}

      {stage === 'onboarding-master' && (
        <div className="flex flex-1 flex-col justify-center space-y-5">
          <div className="flex items-center gap-3">
            <BrandLogo variant="mark" className="h-9" />
            <div>
              <div className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
                Vault Setup
              </div>
              <h1 className="text-xl font-extrabold">Create Master Password</h1>
            </div>
          </div>

          <div className="lox-card p-4 text-xs text-[var(--text-secondary)] leading-relaxed">
            Your Master Password derives a local 256-bit wrapping key via <strong>Argon2id</strong>.
            It is <strong>never</strong> transmitted, logged, or stored on the backend.
            <div className="mt-2 text-[11px] font-medium text-amber-300">
              Use a unique password — do <strong>not</strong> reuse your email login password.
            </div>
            <div className="mt-1.5 text-[11px] text-cyan-300">
              You can set up your offline Recovery Key (LV1 code or 24-word phrase) anytime later
              under <strong>Security → Recovery Key</strong>.
            </div>
          </div>

          <form onSubmit={onCreateMaster} className="lox-card p-5 space-y-4">
            {displayError && (
              <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                {displayError}
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                Master Password
              </label>
              <div className="relative">
                <input
                  type={showPwd ? 'text' : 'password'}
                  className="lox-input pr-11"
                  placeholder="Strong unique passphrase (10+ chars)"
                  value={masterPwd}
                  onChange={(e) => setMasterPwd(e.target.value)}
                  autoComplete="new-password"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPwd((v) => !v)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)] cursor-pointer"
                >
                  {showPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              {masterPwd && (
                <div className="mt-2 space-y-1">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="text-[var(--text-muted)]">Strength</span>
                    <span
                      className={
                        mpStrength.score >= 3
                          ? 'text-emerald-400 font-semibold'
                          : mpStrength.score >= 2
                            ? 'text-amber-400 font-semibold'
                            : 'text-rose-400 font-semibold'
                      }
                    >
                      {mpStrength.label}
                    </span>
                  </div>
                  <div className="grid grid-cols-4 gap-1">
                    {[1, 2, 3, 4].map((lvl) => (
                      <div
                        key={lvl}
                        className="h-1.5 rounded-full"
                        style={{
                          background:
                            mpStrength.score >= lvl
                              ? mpStrength.score >= 3
                                ? '#34d399'
                                : '#f59e0b'
                              : 'rgba(148,163,184,0.2)',
                        }}
                      />
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div>
              <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                Confirm Master Password
              </label>
              <input
                type={showPwd ? 'text' : 'password'}
                className="lox-input"
                placeholder="Re-enter Master Password"
                value={masterConfirm}
                onChange={(e) => setMasterConfirm(e.target.value)}
                autoComplete="new-password"
                required
              />
            </div>

            <button type="submit" disabled={busy} className="lox-btn-primary w-full py-3">
              {busy ? `${progressLabel}${elapsedSec > 0 ? ` (${elapsedSec}s)` : ''}` : 'Create Vault & Enter App'}
            </button>
          </form>

          <button
            type="button"
            onClick={() => void handleSignOut()}
            className="text-center text-xs text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            Sign out
          </button>
        </div>
      )}

      {stage === 'onboarding-recovery' && pendingRecoveryPhrase && (
        <div className="flex flex-1 flex-col justify-center space-y-4">
          <div>
            <div className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
              Step 2 of 3
            </div>
            <h1 className="text-xl font-extrabold">Save Your 24-Word Recovery Key</h1>
          </div>
          <RecoverySetup
            phrase={pendingRecoveryPhrase}
            onVerified={(_secret, onProgress) => completeRecoverySetup(true, onProgress)}
            onSkip={(onProgress) => completeRecoverySetup(false, onProgress)}
          />
        </div>
      )}

      {stage === 'onboarding-biometric' && (
        <div className="flex flex-1 flex-col items-center justify-center text-center space-y-5">
          <div className="w-20 h-20 rounded-3xl bg-emerald-500/15 border border-emerald-400/35 flex items-center justify-center text-emerald-300">
            <Fingerprint className="w-10 h-10" />
          </div>
          <div>
            <div className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
              Step 3 of 3
            </div>
            <h1 className="text-2xl font-extrabold mt-1">Enable Biometric Unlock</h1>
            <p className="text-sm text-[var(--text-secondary)] mt-2 max-w-sm">
              Use Android Keystore ({biometricStatus.hasStrongBox ? 'StrongBox' : 'TEE'}) to
              protect your local vault key behind fingerprint or strong face authentication.
            </p>
          </div>
          <div className="lox-card p-3.5 text-xs text-left flex items-center gap-2.5 w-full">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>Master Password always stays available as fallback.</span>
          </div>
          <div className="w-full space-y-2.5">
            <button
              type="button"
              onClick={() => void setupBiometricUnlock()}
              className="lox-btn-emerald w-full py-3.5"
            >
              Enable Biometrics
            </button>
            <button type="button" onClick={skipBiometricSetup} className="lox-btn-ghost w-full">
              Skip for Now
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
