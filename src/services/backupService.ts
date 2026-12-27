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

export function triggerBackupDownload(json: string): void {
  const dateTag = new Date().toISOString().slice(0, 10);
  const blob = new Blob([json], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `loxvlt-encrypted-backup-${dateTag}.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function parseEncryptedBackupFile(content: string): EncryptedBackupArchive {
  return validateEncryptedBackupArchive(content);
}
