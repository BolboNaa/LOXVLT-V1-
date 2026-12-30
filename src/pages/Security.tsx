import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Clock,
  Fingerprint,
  KeyRound,
  Laptop,
  Lock,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
} from 'lucide-react';
import {
  checkPasswordBreachKAnonymity,
  computeSecurityAudit,
  type CredentialRecord,
} from '../security';
import { useLoxvlt } from '../store/useLoxvltStore';
import { ScoreRing, SheetModal, Toggle } from '../components/common/UiPrimitives';
import { RecoverySetup } from '../components/security/RecoverySetup';
import { DevicePairingModal } from '../components/security/DevicePairingModal';
import { AddCredential } from '../components/vault/AddCredential';

export const Security: React.FC = () => {
  const {
    credentials,
    preferences,
    updatePreferences,
    recoveryConfigured,
    recoveryVerified,
    biometricStatus,
    toggleBiometrics,
    trustedDevices,
    refreshDevices,
    revokeDevice,
    changeMasterPassword,
    unlockedViaRecovery,
    rotateRecoveryKey,
    lockVault,
    showToast,
  } = useLoxvlt();

  const [changePwdOpen, setChangePwdOpen] = useState(false);
  const [curPwd, setCurPwd] = useState('');
  const [newPwd, setNewPwd] = useState('');
  const [newPwd2, setNewPwd2] = useState('');
  const [pwdBusy, setPwdBusy] = useState(false);
  const [pwdErr, setPwdErr] = useState<string | null>(null);

  const [rotateRecOpen, setRotateRecOpen] = useState(false);

  const [devicesOpen, setDevicesOpen] = useState(false);
  const [pairingOpen, setPairingOpen] = useState(false);
  const [autoLockOpen, setAutoLockOpen] = useState(false);
  const [breachBusy, setBreachBusy] = useState(false);
  const [breachResults, setBreachResults] = useState<Record<string, number> | null>(null);
  const [editingCred, setEditingCred] = useState<CredentialRecord | null>(null);

  const activeDevices = trustedDevices.filter((d) => !d.revokedAt);

  const audit = useMemo(
    () =>
      computeSecurityAudit({
        credentials,
        biometricEnabled: preferences.biometricEnabled,
        recoveryVerified,
        autoLockMinutes: preferences.autoLockMinutes,
        clipboardClearSeconds: preferences.clipboardClearSeconds,
        trustedDeviceCount: activeDevices.length || 1,
      }),
    [
      activeDevices.length,
      credentials,
      preferences.autoLockMinutes,
      preferences.biometricEnabled,
      preferences.clipboardClearSeconds,
      recoveryVerified,
    ]
  );

  const handleChangeMaster = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwdErr(null);
    if (!unlockedViaRecovery && !curPwd) {
      setPwdErr('Enter your current master password.');
      return;
    }
    if (newPwd.length < 10) {
      setPwdErr('New master password must be at least 10 characters.');
      return;
    }
    if (newPwd !== newPwd2) {
      setPwdErr('New passwords do not match.');
      return;
    }
    setPwdBusy(true);
    try {
      await changeMasterPassword(curPwd, newPwd);
      setCurPwd('');
      setNewPwd('');
      setNewPwd2('');
      setChangePwdOpen(false);
    } catch (err) {
      setPwdErr(err instanceof Error ? err.message : 'Master password rotation failed.');
    } finally {
      setPwdBusy(false);
    }
  };

  const runBreachScan = async () => {
    if (credentials.length === 0) {
      showToast('No credentials to scan.', 'info');
      return;
    }
    setBreachBusy(true);
    try {
      const results: Record<string, number> = {};
      const seenPasswordCounts = new Map<string, number>();
      let scanned = 0;
      for (const cred of credentials) {
        const pwd = cred.data.password;
        let count: number;
        if (seenPasswordCounts.has(pwd)) {
          count = seenPasswordCounts.get(pwd)!;
        } else {
          count = await checkPasswordBreachKAnonymity(pwd);
          seenPasswordCounts.set(pwd, count);
        }
        if (count > 0) results[cred.id] = count;
        scanned++;
      }
      setBreachResults(results);
      const hits = Object.keys(results).length;
      showToast(
        hits === 0
          ? `Scanned all ${scanned} credential(s) — no breached passwords found.`
          : `Scanned ${scanned} credential(s): ${hits} appeared in known breaches!`,
        hits === 0 ? 'success' : 'error'
      );
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Breach check unavailable.', 'error');
    } finally {
      setBreachBusy(false);
    }
  };

  return (
    <div className="px-4 pt-5 pb-28 lg:px-8 lg:py-8 lg:pb-12 space-y-4 safe-top">
      <header className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight flex items-center gap-2">
            Security
            <ShieldCheck className="w-5 h-5 text-cyan-400" />
          </h1>
          <p className="text-xs text-[var(--text-muted)]">Zero-Knowledge Vault · AES-256</p>
        </div>
        <button
          type="button"
          onClick={lockVault}
          className="lox-btn-ghost !py-1.5 !px-3 text-xs"
        >
          <Lock className="w-3.5 h-3.5" />
          Lock Now
        </button>
      </header>

      {/* Score Ring */}
      <div className="flex flex-col items-center py-2">
        <ScoreRing
          score={audit.score}
          size={172}
          strokeWidth={13}
          subtitle={`${audit.checksPassed} of ${audit.totalChecks} checks passed`}
        />
        {preferences.lastUnlockAt && (
          <p className="text-[11px] text-[var(--text-muted)] mt-2">
            Last unlocked: {new Date(preferences.lastUnlockAt).toLocaleString()}
          </p>
        )}
      </div>

      {/* Security Controls */}
      <div className="space-y-2.5">
        <button
          type="button"
          onClick={() => {
            setPwdErr(null);
            setChangePwdOpen(true);
          }}
          className="lox-card w-full px-4 py-3.5 flex items-center justify-between cursor-pointer hover:bg-[var(--bg-card-hover)]"
        >
          <div className="flex items-center gap-3">
            <KeyRound className="w-5 h-5 text-cyan-400" />
            <div className="text-left">
              <div className="text-sm font-semibold">Master Password</div>
              <div className="text-[11px] text-[var(--text-muted)]">Rotate without re-encrypting</div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 border border-emerald-400/35 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-300">
              <CheckCircle2 className="w-3 h-3" /> Active
            </span>
            <ChevronRight className="w-4 h-4 text-[var(--text-muted)]" />
          </div>
        </button>

        <div className="lox-card px-4 py-3.5 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Fingerprint className="w-5 h-5 text-emerald-400" />
            <div>
              <div className="text-sm font-semibold">Biometric Unlock</div>
              <div className="text-[11px] text-[var(--text-muted)]">
                {biometricStatus.available
                  ? `Android Keystore (${biometricStatus.hasStrongBox ? 'StrongBox' : 'TEE'}) · Fingerprint / Strong Biometric`
                  : biometricStatus.reason || 'Available on the LOXVLT Android app'}
              </div>
            </div>
          </div>
          <Toggle
            checked={preferences.biometricEnabled}
            disabled={!biometricStatus.available && !preferences.biometricEnabled}
            label="Biometric unlock"
            onChange={(v) => void toggleBiometrics(v)}
          />
        </div>

        <button
          type="button"
          onClick={() => setRotateRecOpen(true)}
          className="lox-card w-full px-4 py-3.5 flex items-center justify-between cursor-pointer hover:bg-[var(--bg-card-hover)]"
        >
          <div className="flex items-center gap-3">
            <ShieldCheck className="w-5 h-5 text-violet-400" />
            <div className="text-left">
              <div className="text-sm font-semibold">Recovery Key</div>
              <div className="text-[11px] text-[var(--text-muted)]">
                LV1 Recovery Code or 24-word phrase
              </div>
            </div>
          </div>
          <span
            className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
              recoveryVerified
                ? 'bg-violet-500/15 border-violet-400/35 text-violet-300'
                : 'bg-amber-500/15 border-amber-400/35 text-amber-300'
            }`}
          >
            {recoveryVerified ? 'Active' : recoveryConfigured ? 'Verify Now' : 'Not Set Up'}
          </span>
        </button>

        <button
          type="button"
          onClick={() => setAutoLockOpen(true)}
          className="lox-card w-full px-4 py-3.5 flex items-center justify-between cursor-pointer hover:bg-[var(--bg-card-hover)]"
        >
          <div className="flex items-center gap-3">
            <Clock className="w-5 h-5 text-sky-400" />
            <div className="text-left">
              <div className="text-sm font-semibold">Auto-Lock Timer</div>
              <div className="text-[11px] text-[var(--text-muted)]">Locks when inactive</div>
            </div>
          </div>
          <span className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-input)] px-2.5 py-1 text-xs font-semibold text-cyan-300">
            {preferences.autoLockMinutes === 0 ? 'Immediate' : `${preferences.autoLockMinutes} min`}
          </span>
        </button>

        <button
          type="button"
          onClick={() => {
            void refreshDevices();
            setDevicesOpen(true);
          }}
          className="lox-card w-full px-4 py-3.5 flex items-center justify-between cursor-pointer hover:bg-[var(--bg-card-hover)]"
        >
          <div className="flex items-center gap-3">
            <Laptop className="w-5 h-5 text-indigo-400" />
            <div className="text-left">
              <div className="text-sm font-semibold">Trusted Devices</div>
              <div className="text-[11px] text-[var(--text-muted)]">Authorized access & QR pairing</div>
            </div>
          </div>
          <span className="text-xs font-semibold text-[var(--text-secondary)]">
            {activeDevices.length || 1} Active
          </span>
        </button>
      </div>

      {/* Lost Device Protection Card */}
      <div
        className="rounded-2xl p-4 text-white space-y-2.5"
        style={{
          background: 'linear-gradient(135deg, #6366f1 0%, #06b6d4 52%, #22c55e 100%)',
        }}
      >
        <div className="flex items-start gap-3">
          <div className="w-11 h-11 rounded-xl bg-white/18 flex items-center justify-center shrink-0">
            <Radio className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-sm font-bold">Lost Device Protection</h2>
            <p className="text-xs opacity-90 mt-0.5 leading-relaxed">
              Revoke lost devices and invalidate sessions immediately. Pair replacement phones with
              ECDH QR verification.
            </p>
          </div>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => {
              void refreshDevices();
              setDevicesOpen(true);
            }}
            className="rounded-full bg-slate-950/35 hover:bg-slate-950/50 border border-white/25 px-3.5 py-1.5 text-xs font-semibold cursor-pointer"
          >
            Manage Devices →
          </button>
          <button
            type="button"
            onClick={() => setPairingOpen(true)}
            className="rounded-full bg-white/20 hover:bg-white/30 px-3.5 py-1.5 text-xs font-semibold cursor-pointer"
          >
            Pair QR
          </button>
        </div>
      </div>

      {/* Local Security Recommendations + Opt-in Breach Check */}
      <section className="space-y-2.5 pt-1">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-bold">Security Audit</h2>
          <button
            type="button"
            disabled={breachBusy}
            onClick={() => void runBreachScan()}
            className="text-xs font-semibold text-cyan-400 hover:underline cursor-pointer disabled:opacity-50"
          >
            {breachBusy ? 'Checking…' : 'Check Breaches (k-Anonymity)'}
          </button>
        </div>

        {breachResults && (
          <div className="lox-card p-3.5 text-xs">
            {Object.keys(breachResults).length === 0 ? (
              <span className="text-emerald-300 font-medium">
                No matches found via HIBP k-anonymity (only 5-char SHA-1 prefixes sent).
              </span>
            ) : (
              <div className="space-y-2 text-rose-300">
                <div className="font-semibold">
                  {Object.keys(breachResults).length} credential(s) found in public breaches:
                </div>
                <div className="space-y-1.5">
                  {Object.entries(breachResults).map(([id, count]) => {
                    const rec = credentials.find((c) => c.id === id);
                    return (
                      <button
                        key={id}
                        type="button"
                        disabled={!rec}
                        onClick={() => rec && setEditingCred(rec)}
                        className="w-full rounded-xl border border-rose-500/35 bg-rose-500/10 hover:bg-rose-500/20 px-3 py-2 flex items-center justify-between gap-2 text-left cursor-pointer disabled:opacity-50"
                      >
                        <div className="min-w-0">
                          <div className="font-semibold text-rose-100 truncate">
                            {rec?.data.serviceName ?? 'Account'}
                          </div>
                          <div className="text-[10px] text-rose-300/85">
                            {count.toLocaleString()} breach occurrences
                          </div>
                        </div>
                        <span className="text-[11px] font-semibold text-rose-200 shrink-0">
                          Fix →
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        )}

        {audit.recommendations.length === 0 ? (
          <div className="lox-card p-3.5 text-xs text-emerald-300 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            All local security checks passed!
          </div>
        ) : (
          audit.recommendations.map((rec) => {
            const affectedIds =
              rec.id === 'weak-pwds'
                ? audit.weakIds
                : rec.id === 'reused-pwds'
                  ? Array.from(new Set(audit.reusedGroups.flat()))
                  : rec.id === 'old-pwds'
                    ? audit.oldIds
                    : [];
            const affectedCreds = affectedIds
              .map((id) => credentials.find((c) => c.id === id))
              .filter((c): c is CredentialRecord => Boolean(c));

            const isRecoveryAction = rec.id === 'rec-key';
            const isAutoLockAction = rec.id === 'autolock';

            return (
              <div key={rec.id} className="lox-card p-3.5 space-y-2.5">
                <div
                  role={isRecoveryAction || isAutoLockAction ? 'button' : undefined}
                  tabIndex={isRecoveryAction || isAutoLockAction ? 0 : undefined}
                  onClick={() => {
                    if (isRecoveryAction) setRotateRecOpen(true);
                    else if (isAutoLockAction) setAutoLockOpen(true);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      if (isRecoveryAction) setRotateRecOpen(true);
                      else if (isAutoLockAction) setAutoLockOpen(true);
                    }
                  }}
                  className={`flex items-start justify-between gap-2.5 ${
                    isRecoveryAction || isAutoLockAction ? 'cursor-pointer' : ''
                  }`}
                >
                  <div className="flex items-start gap-2.5">
                    {rec.severity === 'high' ? (
                      <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                    ) : (
                      <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    )}
                    <div>
                      <div className="text-xs font-semibold">{rec.title}</div>
                      <div className="text-[11px] text-[var(--text-muted)] mt-0.5">
                        {rec.description}
                      </div>
                    </div>
                  </div>
                  {(isRecoveryAction || isAutoLockAction) && (
                    <ChevronRight className="w-4 h-4 text-[var(--text-muted)] shrink-0 mt-0.5" />
                  )}
                </div>

                {affectedCreds.length > 0 && (
                  <div className="space-y-1.5 pl-6">
                    {affectedCreds.map((cred) => (
                      <button
                        key={cred.id}
                        type="button"
                        onClick={() => setEditingCred(cred)}
                        className="w-full rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-input)] hover:border-cyan-400/50 px-3 py-2 flex items-center justify-between gap-2 text-left cursor-pointer transition-colors"
                      >
                        <div className="min-w-0">
                          <div className="text-xs font-semibold truncate">
                            {cred.data.serviceName}
                          </div>
                          <div className="text-[10px] text-[var(--text-muted)] truncate">
                            {cred.data.username || cred.data.userId || cred.data.websiteUrl || 'Tap to edit password'}
                          </div>
                        </div>
                        <span className="text-[11px] font-semibold text-cyan-400 shrink-0">
                          Fix →
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            );
          })
        )}
      </section>

      {/* Change Master Password Modal */}
      <SheetModal
        open={changePwdOpen}
        onClose={() => setChangePwdOpen(false)}
        title={unlockedViaRecovery ? 'Reset Master Password' : 'Change Master Password'}
        subtitle="Re-wraps your Vault DEK without re-encrypting every credential"
      >
        <form onSubmit={handleChangeMaster} className="space-y-3">
          <div className="rounded-xl border border-amber-400/35 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-300 leading-relaxed">
            For maximum security, make sure your Master Password is <strong>different</strong> from
            your email login password.
          </div>
          {unlockedViaRecovery && (
            <div className="rounded-xl border border-emerald-400/35 bg-emerald-500/12 px-3 py-2 text-xs text-emerald-300">
              Unlocked via Recovery Key — set a brand-new Master Password now (old password not
              required).
            </div>
          )}
          {pwdErr && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
              {pwdErr}
            </div>
          )}
          {!unlockedViaRecovery && (
            <input
              type="password"
              className="lox-input"
              placeholder="Current Master Password"
              value={curPwd}
              onChange={(e) => setCurPwd(e.target.value)}
              required
            />
          )}
          <input
            type="password"
            className="lox-input"
            placeholder="New Master Password (10+ chars)"
            value={newPwd}
            onChange={(e) => setNewPwd(e.target.value)}
            required
          />
          <input
            type="password"
            className="lox-input"
            placeholder="Confirm New Master Password"
            value={newPwd2}
            onChange={(e) => setNewPwd2(e.target.value)}
            required
          />
          <button type="submit" disabled={pwdBusy} className="lox-btn-primary w-full">
            {pwdBusy
              ? 'Re-wrapping Vault Key…'
              : unlockedViaRecovery
                ? 'Save New Master Password'
                : 'Rotate Master Password'}
          </button>
        </form>
      </SheetModal>

      {/* Set Up / Rotate Recovery Key Modal */}
      <SheetModal
        open={rotateRecOpen}
        onClose={() => setRotateRecOpen(false)}
        title={recoveryConfigured ? 'Rotate Recovery Key' : 'Set Up Recovery Key'}
        subtitle={
          recoveryConfigured
            ? 'Replaces your recovery wrap envelope immediately'
            : 'Create an offline backup key in case you forget your Master Password'
        }
      >
        {rotateRecOpen && (
          <RecoverySetup
            submitLabel={
              recoveryConfigured ? 'Save & Replace Recovery Key' : 'Save & Activate Recovery Key'
            }
            onVerified={async (secret, onProgress) => {
              await rotateRecoveryKey(secret, onProgress);
              setRotateRecOpen(false);
            }}
          />
        )}
      </SheetModal>

      {/* Auto-Lock Modal */}
      <SheetModal
        open={autoLockOpen}
        onClose={() => setAutoLockOpen(false)}
        title="Auto-Lock Timer"
      >
        <div className="space-y-2">
          {[0, 1, 2, 5, 15].map((min) => (
            <button
              key={min}
              type="button"
              onClick={() => {
                updatePreferences({ autoLockMinutes: min });
                setAutoLockOpen(false);
              }}
              className={`lox-card w-full px-4 py-3 text-left text-sm font-medium flex items-center justify-between cursor-pointer ${
                preferences.autoLockMinutes === min ? 'border-cyan-400 text-cyan-300' : ''
              }`}
            >
              <span>{min === 0 ? 'Immediate (on background)' : `${min} minute${min > 1 ? 's' : ''}`}</span>
              {preferences.autoLockMinutes === min && <CheckCircle2 className="w-4 h-4" />}
            </button>
          ))}
        </div>
      </SheetModal>

      {/* Trusted Devices & Revocation Modal */}
      <SheetModal
        open={devicesOpen}
        onClose={() => setDevicesOpen(false)}
        title="Trusted Devices & Lost Device Protection"
      >
        <div className="space-y-3">
          <div className="rounded-xl border border-amber-400/40 bg-amber-500/10 p-3 text-[11px] text-amber-100 leading-relaxed">
            <strong>Notice:</strong> Remote revocation blocks future access and clears device key
            envelopes, but <strong>cannot guarantee deletion</strong> of encrypted offline data
            previously downloaded to a stolen device.
          </div>
          {trustedDevices.length === 0 ? (
            <div className="lox-card p-4 text-xs text-[var(--text-muted)] text-center">
              This device is currently your active trusted session.
            </div>
          ) : (
            trustedDevices.map((dev) => (
              <div
                key={dev.id}
                className="lox-card p-3.5 flex items-center justify-between gap-2"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <Smartphone className="w-4 h-4 text-cyan-400 shrink-0" />
                  <div className="min-w-0">
                    <div className="text-xs font-semibold truncate">{dev.deviceName}</div>
                    <div className="text-[10px] text-[var(--text-muted)]">
                      {dev.platform} ·{' '}
                      {dev.revokedAt ? 'Revoked' : dev.lastSyncAt ? `Synced ${new Date(dev.lastSyncAt).toLocaleDateString()}` : 'Active'}
                    </div>
                  </div>
                </div>
                {!dev.revokedAt && (
                  <button
                    type="button"
                    onClick={() => void revokeDevice(dev.id)}
                    className="lox-btn-danger !py-1.5 !px-2.5 text-[11px]"
                  >
                    Revoke
                  </button>
                )}
              </div>
            ))
          )}
          <button
            type="button"
            onClick={() => {
              setDevicesOpen(false);
              setPairingOpen(true);
            }}
            className="lox-btn-primary w-full text-xs"
          >
            Pair a New Device (QR Code)
          </button>
        </div>
      </SheetModal>

      <DevicePairingModal open={pairingOpen} onClose={() => setPairingOpen(false)} />
      <AddCredential
        open={Boolean(editingCred)}
        existing={editingCred}
        onClose={() => setEditingCred(null)}
      />
    </div>
  );
};
