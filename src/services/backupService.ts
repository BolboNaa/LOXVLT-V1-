import {
  buildEncryptedBackupArchive,
  validateEncryptedBackupArchive,
  type EncryptedBackupArchive,
  type VaultKeyBundle,
} from '../security';
import {
  getAllEncryptedCategories,
  getAllEncryptedCredentials,
} from './localCache';

export async function exportEncryptedBackupJson(bundle: VaultKeyBundle): Promise<string> {
  const [categories, credentials] = await Promise.all([
    getAllEncryptedCategories(bundle.vaultId),
    getAllEncryptedCredentials(bundle.vaultId),
  ]);
  const archive = buildEncryptedBackupArchive(bundle, categories, credentials);
  return JSON.stringify(archive, null, 2);
}

/**
 * Android-safe encrypted backup export:
 *   1. Uses Web Share API with File when supported (works cleanly in Android WebView & mobile).
 *   2. Falls back to standard browser download link on desktop.
 *   3. Returns which method succeeded so UI can confirm clearly (or offer Copy JSON fallback).
 */
export async function triggerBackupDownload(
  json: string
): Promise<'shared' | 'downloaded' | 'copied'> {
  const dateTag = new Date().toISOString().slice(0, 10);
  const fileName = `loxvlt-encrypted-backup-${dateTag}.json`;

  if (typeof navigator !== 'undefined' && typeof navigator.share === 'function' && typeof File !== 'undefined') {
    try {
      const file = new File([json], fileName, { type: 'application/json' });
      const canShareFiles =
        typeof navigator.canShare !== 'function' || navigator.canShare({ files: [file] });
      if (canShareFiles) {
        await navigator.share({
          title: 'LOXVLT Encrypted Backup',
          text: 'Zero-knowledge encrypted LOXVLT vault backup (.json)',
          files: [file],
        });
        return 'shared';
      }
    } catch (err) {
      // If user dismissed the share sheet, don't force a download
      if (err instanceof Error && err.name === 'AbortError') {
        throw new Error('Backup export cancelled.');
      }
      // Otherwise fall through to download/copy fallback
    }
  }

  try {
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    return 'downloaded';
  } catch {
    await navigator.clipboard?.writeText(json);
    return 'copied';
  }
}

export function parseEncryptedBackupFile(content: string): EncryptedBackupArchive {
  return validateEncryptedBackupArchive(content);
}
