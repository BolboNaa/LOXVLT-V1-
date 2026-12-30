import React, { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import { QrCode, ShieldCheck } from 'lucide-react';
import {
  createPairingQrPayload,
  generateEcdhKeyPair,
  generateUuid,
  parseAndValidatePairingQr,
  serializePairingQr,
  wrapDekForNewDevice,
  zeroBytes,
} from '../../security';
import { useLoxvlt } from '../../store/useLoxvltStore';
import { saveDevicePairingEnvelope } from '../../services/deviceService';
import { SheetModal } from '../common/UiPrimitives';

export const DevicePairingModal: React.FC<{ open: boolean; onClose: () => void }> = ({
  open,
  onClose,
}) => {
  const { user, vaultBundle, preferences, exportDekForPairing, refreshDevices, showToast } =
    useLoxvlt();
  const [tab, setTab] = useState<'show' | 'authorize'>('show');
  const [qrDataUrl, setQrDataUrl] = useState('');
  const [qrJson, setQrJson] = useState('');
  const [scannedInput, setScannedInput] = useState('');
  const [sasCode, setSasCode] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open || tab !== 'show') return;
    let active = true;
    (async () => {
      try {
        const pair = await generateEcdhKeyPair();
        const payload = createPairingQrPayload(
          preferences.deviceId ?? generateUuid(),
          'New LOXVLT Device',
          pair.publicKeySpki
        );
        const serialized = serializePairingQr(payload);
        const url = await QRCode.toDataURL(serialized, {
          width: 240,
          margin: 2,
          color: { dark: '#0B0E17', light: '#FFFFFF' },
        });
        if (active) {
          setQrJson(serialized);
          setQrDataUrl(url);
        }
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Unable to generate pairing QR.');
      }
    })();
    return () => {
      active = false;
    };
  }, [open, preferences.deviceId, tab]);

  const handleAuthorizeDevice = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSasCode(null);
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
      const { envelope, sasCode: computedSas } = await wrapDekForNewDevice(
        dek,
        vaultBundle.vaultId,
        fromDeviceId,
        qr
      );
      await saveDevicePairingEnvelope({
        userId: user.id,
        vaultId: vaultBundle.vaultId,
        targetDeviceId: qr.deviceId,
        targetDeviceName: qr.deviceName,
        targetPlatform: /android/i.test(qr.deviceName) ? 'android' : 'web',
        targetPubKey: qr.devicePubKey,
        nonce: qr.nonce,
        envelope,
      });
      setSasCode(computedSas);
      await refreshDevices();
      showToast('Encrypted key envelope sent to new device.', 'success');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Device authorization failed.');
    } finally {
      zeroBytes(dek);
      setBusy(false);
    }
  };

  return (
    <SheetModal
      open={open}
      onClose={() => {
        setSasCode(null);
        setError(null);
        onClose();
      }}
      title="Trusted Device Pairing"
      subtitle="ECDH P-256 + 6-digit SAS verification — raw keys never enter QR codes"
    >
      <div className="space-y-4">
        <div className="grid grid-cols-2 gap-1.5 rounded-xl bg-[var(--bg-input)] p-1 border border-[var(--border-subtle)]">
          <button
            type="button"
            onClick={() => setTab('show')}
            className={`rounded-lg py-2 text-xs font-semibold cursor-pointer ${
              tab === 'show' ? 'bg-cyan-500/20 text-cyan-300' : 'text-[var(--text-muted)]'
            }`}
          >
            Show Pairing QR
          </button>
          <button
            type="button"
            onClick={() => setTab('authorize')}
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
              Scan this ephemeral QR from an existing trusted device (expires in 2 minutes). Contains
              only your public pairing key and nonce.
            </p>
            {qrJson && (
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard?.writeText(qrJson);
                  showToast('Pairing payload copied.', 'info');
                }}
                className="lox-btn-ghost text-xs"
              >
                Copy Pairing Payload (for manual verification)
              </button>
            )}
          </div>
        ) : (
          <form onSubmit={handleAuthorizeDevice} className="space-y-3">
            <p className="text-xs text-[var(--text-secondary)]">
              Paste the ephemeral pairing payload scanned from your new device to wrap the vault key
              using ECDH P-256.
            </p>
            <textarea
              className="lox-input font-mono text-[11px] min-h-[96px]"
              placeholder='{"v":1,"sessionId":"...","devicePubKey":"..."}'
              value={scannedInput}
              onChange={(e) => setScannedInput(e.target.value)}
              required
            />
            {sasCode && (
              <div className="rounded-2xl border border-emerald-400/40 bg-emerald-500/10 p-3.5 text-center">
                <div className="inline-flex items-center gap-1.5 text-xs text-emerald-300 font-semibold">
                  <ShieldCheck className="w-4 h-4" />
                  Confirm this 6-digit code matches both devices
                </div>
                <div className="text-3xl font-mono font-extrabold tracking-[0.25em] text-emerald-200 mt-1.5">
                  {sasCode}
                </div>
              </div>
            )}
            <button type="submit" disabled={busy} className="lox-btn-primary w-full">
              {busy ? 'Encrypting Envelope…' : 'Authorize & Send Wrapped Key'}
            </button>
          </form>
        )}
      </div>
    </SheetModal>
  );
};
