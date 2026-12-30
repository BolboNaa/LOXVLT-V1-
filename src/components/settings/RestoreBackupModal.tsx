import React, { useRef, useState } from 'react';
import { CheckCircle2, ShieldCheck, Upload } from 'lucide-react';
import {
  decryptCategoryRecord,
  decryptCredentialRecord,
  deriveVaultSubKeys,
  unwrapDekWithMasterPassword,
  unwrapDekWithRecoveryKey,
  zeroBytes,
  type CategoryRecord,
  type CredentialRecord,
  type EncryptedBackupArchive,
} from '../../security';
import { parseEncryptedBackupFile } from '../../services/backupService';
import { useLoxvlt } from '../../store/useLoxvltStore';
import { SheetModal } from '../common/UiPrimitives';

export const RestoreBackupModal: React.FC<{ open: boolean; onClose: () => void }> = ({
  open,
  onClose,
}) => {
  const { importBackupRecords } = useLoxvlt();
  const fileRef = useRef<HTMLInputElement | null>(null);
  const [rawJson, setRawJson] = useState('');
  const [archive, setArchive] = useState<EncryptedBackupArchive | null>(null);
  const [mode, setMode] = useState<'master' | 'recovery'>('master');
  const [secret, setSecret] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [summary, setSummary] = useState<string | null>(null);

  const reset = () => {
    setRawJson('');
    setArchive(null);
    setSecret('');
    setError(null);
    setSummary(null);
    setMode('master');
  };

  const handleLoadJson = (text: string) => {
    setError(null);
    setSummary(null);
    setRawJson(text);
    if (!text.trim()) {
      setArchive(null);
      return;
    }
    try {
      const parsed = parseEncryptedBackupFile(text);
      setArchive(parsed);
    } catch (err) {
      setArchive(null);
      setError(err instanceof Error ? err.message : 'Invalid encrypted backup file.');
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      handleLoadJson(text);
    } catch {
      setError('Could not read selected file.');
    } finally {
      if (fileRef.current) fileRef.current.value = '';
    }
  };

  const handleRestore = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!archive) {
      setError('Select or paste a valid LOXVLT encrypted backup first.');
      return;
    }
    if (!secret.trim()) {
      setError(
        mode === 'master'
          ? 'Enter the backup Master Password.'
          : 'Enter the backup Recovery Code or 24-word phrase.'
      );
      return;
    }

    setBusy(true);
    setError(null);
    setSummary(null);
    let backupDek: Uint8Array | null = null;
    try {
      backupDek =
        mode === 'master'
          ? await unwrapDekWithMasterPassword(
              archive.vault.wrappedDekByMaster,
              archive.vault.vaultId,
              secret,
              archive.vault.kdfSalt,
              archive.vault.kdfParameters
            )
          : await unwrapDekWithRecoveryKey(
              archive.vault.wrappedDekByRecovery,
              archive.vault.vaultId,
              secret
            );

      const subKeys = await deriveVaultSubKeys(backupDek);
      const cats: CategoryRecord[] = [];
      for (const encCat of archive.categories) {
        try {
          cats.push(await decryptCategoryRecord(encCat, subKeys));
        } catch {
          // Skip corrupted record cleanly
        }
      }
      const creds: CredentialRecord[] = [];
      for (const encCred of archive.credentials) {
        try {
          creds.push(await decryptCredentialRecord(encCred, subKeys));
        } catch {
          // Skip corrupted record cleanly
        }
      }

      const res = await importBackupRecords(creds, cats);
      setSecret('');
      setSummary(
        `Restored ${res.importedCreds} credential(s) & ${res.importedCats} categor${
          res.importedCats === 1 ? 'y' : 'ies'
        }${res.skippedDupes > 0 ? ` (${res.skippedDupes} duplicate(s) skipped)` : ''}.`
      );
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Could not decrypt backup. Verify the password or recovery key used when it was exported.'
      );
    } finally {
      if (backupDek) zeroBytes(backupDek);
      setBusy(false);
    }
  };

  return (
    <SheetModal
      open={open}
      onClose={() => {
        reset();
        onClose();
      }}
      title="Restore Encrypted Backup"
      subtitle="Decrypts locally and re-encrypts missing records into your vault"
    >
      <form onSubmit={handleRestore} className="space-y-3.5">
        <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/10 p-3 text-[11px] text-cyan-100 flex gap-2">
          <ShieldCheck className="w-4 h-4 text-cyan-300 shrink-0 mt-0.5" />
          <span>
            Everything is verified and decrypted <strong>strictly on your device</strong>. Existing
            entries with the same name are skipped safely.
          </span>
        </div>

        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
            {error}
          </div>
        )}
        {summary && (
          <div className="rounded-xl border border-emerald-400/40 bg-emerald-500/12 px-3 py-2 text-xs text-emerald-300 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>{summary}</span>
          </div>
        )}

        <input
          ref={fileRef}
          type="file"
          accept="application/json,.json"
          className="hidden"
          onChange={(e) => void handleFileChange(e)}
        />
        <button
          type="button"
          onClick={() => fileRef.current?.click()}
          className="lox-btn-ghost w-full"
        >
          <Upload className="w-4 h-4" />
          Choose Encrypted Backup (.json)
        </button>

        <textarea
          className="lox-input font-mono text-[11px] min-h-[84px]"
          placeholder="…or paste the encrypted backup JSON here"
          value={rawJson}
          onChange={(e) => handleLoadJson(e.target.value)}
        />

        {archive && (
          <div className="rounded-xl border border-emerald-400/30 bg-emerald-500/10 px-3 py-2 text-[11px] text-emerald-300">
            Valid backup detected: <strong>{archive.credentials.length}</strong> credential(s),{' '}
            <strong>{archive.categories.length}</strong> categor
            {archive.categories.length === 1 ? 'y' : 'ies'}.
          </div>
        )}

        <div className="grid grid-cols-2 gap-1.5 rounded-xl bg-[var(--bg-input)] p-1 border border-[var(--border-subtle)]">
          <button
            type="button"
            onClick={() => setMode('master')}
            className={`rounded-lg py-1.5 text-xs font-semibold cursor-pointer ${
              mode === 'master' ? 'bg-cyan-500/20 text-cyan-300' : 'text-[var(--text-muted)]'
            }`}
          >
            Master Password
          </button>
          <button
            type="button"
            onClick={() => setMode('recovery')}
            className={`rounded-lg py-1.5 text-xs font-semibold cursor-pointer ${
              mode === 'recovery' ? 'bg-cyan-500/20 text-cyan-300' : 'text-[var(--text-muted)]'
            }`}
          >
            Recovery Key
          </button>
        </div>

        <input
          type={mode === 'master' ? 'password' : 'text'}
          className="lox-input text-xs"
          placeholder={
            mode === 'master'
              ? 'Backup Master Password'
              : 'Backup LV1-... code or 24-word phrase'
          }
          value={secret}
          onChange={(e) => setSecret(e.target.value)}
          required
        />

        <button type="submit" disabled={busy || !archive} className="lox-btn-primary w-full">
          {busy ? 'Decrypting & Restoring…' : 'Verify & Restore Backup'}
        </button>
      </form>
    </SheetModal>
  );
};
