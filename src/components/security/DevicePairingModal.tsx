import React, { useCallback, useEffect, useRef, useState } from 'react';
import QRCode from 'qrcode';
import { AlertTriangle, CheckCircle2, Loader2, QrCode, ShieldCheck } from 'lucide-react';
import {
  computePairingSasCode,
  createPairingQrPayload,
  generateEcdhKeyPair,
  generateUuid,
  parseAndValidatePairingQr,
  serializePairingQr,
  unwrapDekFromPairingEnvelope,
  wrapDekForNewDevice,
  zeroBytes,
  type DeviceKeyEnvelope,
  type PairingQrPayload,
} from '../../security';
import { useLoxvlt } from '../../store/useLoxvltStore';
import {
  clearDevicePairingEnvelope,
  pollDevicePairingEnvelope,
  saveDevicePairingEnvelope,
} from '../../services/deviceService';
import { SheetModal } from '../common/UiPrimitives';

interface PendingAuthorization {
  qr: PairingQrPayload;
  envelope: DeviceKeyEnvelope;
  sasCode: string;
  expiresAtMs: number;
}

interface IncomingEnvelope {
  vaultId: string;
  envelope: DeviceKeyEnvelope;
  sasCode: string;
}

export const DevicePairingModal: React.FC<{ open: boolean; onClose: () => void }> = ({
  open,
  onClose,
}) => {
  const {
    user,
    vaultBundle,
    preferences,
    exportDekForPairing,
    completePairingUnlock,
    refreshDevices,
    showToast,
  } = useLoxvlt();

  const [tab, setTab] = useState<'show' | 'authorize'>('show');
  const [qrDataUrl, setQrDataUrl] = useState('');
  const [qrJson, setQrJson] = useState('');
  const [waitingForApproval, setWaitingForApproval] = useState(false);
  const [incoming, setIncoming] = useState<IncomingEnvelope | null>(null);
  const [incomingConfirmed, setIncomingConfirmed] = useState(false);

  const [scannedInput, setScannedInput] = useState('');
  const [pendingAuth, setPendingAuth] = useState<PendingAuthorization | null>(null);
  const [sasConfirmed, setSasConfirmed] = useState(false);
  const [sentSuccess, setSentSuccess] = useState(false);

  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Ephemeral initiator pairing key kept strictly in memory until unwrap or cancel/expire
  const initiatorPairRef = useRef<{
    privateKey: CryptoKey;
    payload: PairingQrPayload;
  } | null>(null);

  const clearEphemeralState = useCallback(() => {
    initiatorPairRef.current = null;
    setPendingAuth(null);
    setIncoming(null);
    setIncomingConfirmed(false);
    setSasConfirmed(false);
    setSentSuccess(false);
    setWaitingForApproval(false);
    setQrDataUrl('');
    setQrJson('');
    setError(null);
  }, []);

  // Generate QR + ephemeral keypair & poll for approved envelope on the new device
  useEffect(() => {
    if (!open || tab !== 'show') return;
    let active = true;
    let pollTimer: number | null = null;
    const expiresAt = Date.now() + 2 * 60 * 1000;

    (async () => {
      try {
        const pair = await generateEcdhKeyPair();
        const deviceId = preferences.deviceId || generateUuid();
        const payload = createPairingQrPayload(deviceId, 'New LOXVLT Device', pair.publicKeySpki);
        if (!active) return;

        initiatorPairRef.current = { privateKey: pair.privateKey, payload };
        const serialized = serializePairingQr(payload);
        const url = await QRCode.toDataURL(serialized, {
          width: 240,
          margin: 2,
          color: { dark: '#0B0E17', light: '#FFFFFF' },
        });
        if (!active) return;

        setQrJson(serialized);
        setQrDataUrl(url);
        setWaitingForApproval(true);
        setIncoming(null);
        setIncomingConfirmed(false);

        if (user) {
          const tick = async () => {
            if (!active || !initiatorPairRef.current) return;
            if (Date.now() > expiresAt) {
              setWaitingForApproval(false);
              setError('Pairing QR expired. Reopen this modal to generate a fresh code.');
              initiatorPairRef.current = null;
              return;
            }
            const found = await pollDevicePairingEnvelope({
              userId: user.id,
              targetDeviceId: payload.deviceId,
              nonce: payload.nonce,
            });
            if (found && active && initiatorPairRef.current) {
              const sasCode = await computePairingSasCode(
                payload.devicePubKey,
                found.envelope.ephemeralPub,
                payload.nonce
              );
              setIncoming({ vaultId: found.vaultId, envelope: found.envelope, sasCode });
              setWaitingForApproval(false);
              return;
            }
            if (active) {
              pollTimer = window.setTimeout(() => void tick(), 3000);
            }
          };
          pollTimer = window.setTimeout(() => void tick(), 3000);
        }
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Unable to generate pairing QR.');
      }
    })();

    return () => {
      active = false;
      if (pollTimer !== null) window.clearTimeout(pollTimer);
      initiatorPairRef.current = null;
    };
  }, [open, preferences.deviceId, tab, user]);

  // Step 1 on Trusted Device: prepare encrypted envelope IN MEMORY ONLY and show 6-digit SAS (do NOT send yet!)
  const handlePrepareAuthorization = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSentSuccess(false);
    setSasConfirmed(false);
    setPendingAuth(null);
    if (!user || !vaultBundle) return;

    const dek = exportDekForPairing();
    if (!dek) {
      setError('Vault must be unlocked to authorize a new device.');
      return;
    }

    setBusy(true);
    try {
      const qr = parseAndValidatePairingQr(scannedInput.trim());
      const fromDeviceId = preferences.deviceId || generateUuid();
      const { envelope, sasCode } = await wrapDekForNewDevice(
        dek,
        vaultBundle.vaultId,
        fromDeviceId,
        qr
      );
      setPendingAuth({
        qr,
        envelope,
        sasCode,
        expiresAtMs: Math.min(Date.parse(qr.expiresAt), Date.now() + 2 * 60 * 1000),
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Device authorization failed.');
    } finally {
      zeroBytes(dek);
      setBusy(false);
    }
  };

  // Step 2 on Trusted Device: ONLY send after explicit user SAS confirmation
  const handleConfirmAndSend = async () => {
    if (!user || !vaultBundle || !pendingAuth) return;
    if (!sasConfirmed) {
      setError('Confirm that the 6-digit code matches the new device before sending.');
      return;
    }
    if (Date.now() > pendingAuth.expiresAtMs) {
      setPendingAuth(null);
      setSasConfirmed(false);
      setError('Pairing session expired. Ask the new device to generate a new QR code.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await saveDevicePairingEnvelope({
        userId: user.id,
        vaultId: vaultBundle.vaultId,
        targetDeviceId: pendingAuth.qr.deviceId,
        targetDeviceName: pendingAuth.qr.deviceName,
        targetPlatform: /android/i.test(pendingAuth.qr.deviceName) ? 'android' : 'web',
        targetPubKey: pendingAuth.qr.devicePubKey,
        nonce: pendingAuth.qr.nonce,
        envelope: pendingAuth.envelope,
      });
      setPendingAuth(null);
      setSasConfirmed(false);
      setScannedInput('');
      setSentSuccess(true);
      await refreshDevices();
      showToast('Verified & encrypted key envelope sent to new device.', 'success');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not send pairing envelope.');
    } finally {
      setBusy(false);
    }
  };

  // Step 2 on New Device: verify SAS matches, unwrap DEK locally, clear cloud envelope, unlock
  const handleAcceptIncoming = async () => {
    if (!user || !incoming || !initiatorPairRef.current) return;
    if (!incomingConfirmed) {
      setError('Confirm that the 6-digit code matches your existing trusted device.');
      return;
    }
    setBusy(true);
    setError(null);
    const { privateKey, payload } = initiatorPairRef.current;
    try {
      const dek = await unwrapDekFromPairingEnvelope(
        incoming.envelope,
        privateKey,
        incoming.vaultId,
        payload.deviceId,
        payload.nonce
      );
      await clearDevicePairingEnvelope({
        userId: user.id,
        targetDeviceId: payload.deviceId,
      }).catch(() => undefined);
      initiatorPairRef.current = null;
      await completePairingUnlock(dek, payload.deviceId);
      clearEphemeralState();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to unwrap pairing key envelope.');
    } finally {
      setBusy(false);
    }
  };

  const handleClose = () => {
    clearEphemeralState();
    onClose();
  };

  return (
    <SheetModal
      open={open}
      onClose={handleClose}
      title="Trusted Device Pairing"
      subtitle="ECDH P-256 + mandatory 6-digit SAS verification — raw keys never enter QR codes"
    >
      <div className="space-y-4">
        <div className="grid grid-cols-2 gap-1.5 rounded-xl bg-[var(--bg-input)] p-1 border border-[var(--border-subtle)]">
          <button
            type="button"
            onClick={() => {
              setTab('show');
              setError(null);
              setPendingAuth(null);
            }}
            className={`rounded-lg py-2 text-xs font-semibold cursor-pointer ${
              tab === 'show' ? 'bg-cyan-500/20 text-cyan-300' : 'text-[var(--text-muted)]'
            }`}
          >
            Show Pairing QR
          </button>
          <button
            type="button"
            onClick={() => {
              setTab('authorize');
              setError(null);
              setSentSuccess(false);
            }}
            className={`rounded-lg py-2 text-xs font-semibold cursor-pointer ${
              tab === 'authorize' ? 'bg-cyan-500/20 text-cyan-300' : 'text-[var(--text-muted)]'
            }`}
          >
            Authorize New Device
          </button>
        </div>

        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
            {error}
          </div>
        )}

        {tab === 'show' ? (
          incoming ? (
            <div className="space-y-3">
              <div className="rounded-2xl border border-emerald-400/40 bg-emerald-500/10 p-4 text-center space-y-2">
                <div className="inline-flex items-center gap-1.5 text-xs text-emerald-300 font-semibold">
                  <ShieldCheck className="w-4 h-4" />
                  Authorization received! Verify this code matches:
                </div>
                <div className="text-3xl font-mono font-extrabold tracking-[0.25em] text-emerald-200">
                  {incoming.sasCode}
                </div>
              </div>

              <label className="flex items-start gap-2.5 text-xs text-[var(--text-secondary)] cursor-pointer">
                <input
                  type="checkbox"
                  checked={incomingConfirmed}
                  onChange={(e) => setIncomingConfirmed(e.target.checked)}
                  className="mt-0.5 accent-cyan-400"
                />
                <span>
                  I confirm this 6-digit code matches my existing trusted device.
                </span>
              </label>

              <div className="grid grid-cols-2 gap-2.5">
                <button
                  type="button"
                  onClick={() => {
                    setIncoming(null);
                    setIncomingConfirmed(false);
                    initiatorPairRef.current = null;
                    setError('Pairing rejected and session expired.');
                  }}
                  className="lox-btn-danger text-xs"
                >
                  Mismatch — Reject
                </button>
                <button
                  type="button"
                  disabled={busy || !incomingConfirmed}
                  onClick={() => void handleAcceptIncoming()}
                  className="lox-btn-primary text-xs"
                >
                  {busy ? 'Decrypting…' : 'Confirm & Unlock'}
                </button>
              </div>
            </div>
          ) : (
            <div className="flex flex-col items-center text-center space-y-3">
              <div className="rounded-2xl bg-white p-3 shadow-lg">
                {qrDataUrl ? (
                  <img src={qrDataUrl} alt="LOXVLT Pairing QR" className="w-48 h-48" />
                ) : (
                  <div className="w-48 h-48 flex items-center justify-center text-slate-400">
                    <QrCode className="w-10 h-10" />
                  </div>
                )}
              </div>
              <p className="text-xs text-[var(--text-secondary)]">
                Scan or copy this ephemeral payload on your existing trusted device (expires in 2
                minutes). Contains only your public pairing key and nonce.
              </p>
              {waitingForApproval && (
                <div className="inline-flex items-center gap-1.5 text-[11px] text-cyan-300">
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  Waiting for trusted device approval…
                </div>
              )}
              {qrJson && (
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard?.writeText(qrJson);
                    showToast('Pairing payload copied.', 'info');
                  }}
                  className="lox-btn-ghost text-xs"
                >
                  Copy Pairing Payload
                </button>
              )}
            </div>
          )
        ) : pendingAuth ? (
          <div className="space-y-3">
            <div className="rounded-2xl border border-amber-400/40 bg-amber-500/10 p-4 text-center space-y-2">
              <div className="inline-flex items-center gap-1.5 text-xs text-amber-300 font-semibold">
                <AlertTriangle className="w-4 h-4" />
                NOT sent yet — verify this 6-digit code on the new device
              </div>
              <div className="text-3xl font-mono font-extrabold tracking-[0.25em] text-emerald-200">
                {pendingAuth.sasCode}
              </div>
              <p className="text-[11px] text-[var(--text-muted)]">
                Target device: <strong>{pendingAuth.qr.deviceName}</strong>
              </p>
            </div>

            <label className="flex items-start gap-2.5 text-xs text-[var(--text-secondary)] cursor-pointer">
              <input
                type="checkbox"
                checked={sasConfirmed}
                onChange={(e) => setSasConfirmed(e.target.checked)}
                className="mt-0.5 accent-emerald-400"
              />
              <span>
                Yes, this exact 6-digit code matches what is shown on the new device.
              </span>
            </label>

            <div className="grid grid-cols-2 gap-2.5">
              <button
                type="button"
                onClick={() => {
                  setPendingAuth(null);
                  setSasConfirmed(false);
                  setError('Pairing cancelled — nothing was sent and the session expired.');
                }}
                className="lox-btn-danger text-xs"
              >
                Mismatch — Cancel
              </button>
              <button
                type="button"
                disabled={busy || !sasConfirmed}
                onClick={() => void handleConfirmAndSend()}
                className="lox-btn-primary text-xs"
              >
                {busy ? 'Sending…' : 'Confirm & Send Key'}
              </button>
            </div>
          </div>
        ) : (
          <form onSubmit={handlePrepareAuthorization} className="space-y-3">
            {sentSuccess && (
              <div className="rounded-xl border border-emerald-400/40 bg-emerald-500/12 px-3 py-2 text-xs text-emerald-300 flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>Encrypted key envelope delivered! Complete confirmation on the new device.</span>
              </div>
            )}
            <p className="text-xs text-[var(--text-secondary)]">
              Paste the ephemeral pairing payload from your new device. You will verify the 6-digit
              SAS security code <strong>before</strong> anything is uploaded.
            </p>
            <textarea
              className="lox-input font-mono text-[11px] min-h-[96px]"
              placeholder='{"v":1,"sessionId":"...","devicePubKey":"..."}'
              value={scannedInput}
              onChange={(e) => setScannedInput(e.target.value)}
              required
            />
            <button type="submit" disabled={busy} className="lox-btn-primary w-full">
              {busy ? 'Generating Verification Code…' : 'Verify & Generate 6-Digit Code'}
            </button>
          </form>
        )}
      </div>
    </SheetModal>
  );
};
