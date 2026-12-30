import { getSupabase, isSupabaseConfigured } from './supabase';
import { getSecurityAdapter } from '../platform';
import type { DeviceKeyEnvelope } from '../security/securityTypes';

export interface TrustedDevice {
  id: string;
  vaultId: string;
  deviceName: string;
  platform: 'android' | 'web' | 'desktop';
  devicePublicKey?: string | null;
  pairingStatus: 'pending' | 'trusted' | 'revoked';
  lastSyncAt?: string | null;
  createdAt: string;
  revokedAt?: string | null;
}

interface RemoteDeviceRow {
  id: string;
  vault_id: string;
  device_name: string;
  platform: 'android' | 'web' | 'desktop';
  device_public_key: string | null;
  pairing_status: 'pending' | 'trusted' | 'revoked';
  last_sync_at: string | null;
  created_at: string;
  revoked_at: string | null;
}

function mapRow(r: RemoteDeviceRow): TrustedDevice {
  return {
    id: r.id,
    vaultId: r.vault_id,
    deviceName: r.device_name,
    platform: r.platform,
    devicePublicKey: r.device_public_key,
    pairingStatus: r.pairing_status,
    lastSyncAt: r.last_sync_at,
    createdAt: r.created_at,
    revokedAt: r.revoked_at,
  };
}

export async function registerCurrentDevice(
  userId: string,
  vaultId: string,
  existingDeviceId?: string
): Promise<TrustedDevice | null> {
  if (!isSupabaseConfigured || !navigator.onLine) return null;
  const adapter = getSecurityAdapter();
  const deviceName = await adapter.getDeviceName();
  const platform = adapter.platform === 'android' ? 'android' : 'web';
  const now = new Date().toISOString();
  const sb = getSupabase();

  if (existingDeviceId) {
    const { data, error } = await sb
      .from('trusted_devices')
      .update({ last_sync_at: now, device_name: deviceName })
      .eq('id', existingDeviceId)
      .eq('user_id', userId)
      .is('revoked_at', null)
      .select('*')
      .maybeSingle();
    if (!error && data) return mapRow(data as RemoteDeviceRow);
  }

  const { data, error } = await sb
    .from('trusted_devices')
    .insert({
      vault_id: vaultId,
      user_id: userId,
      device_name: deviceName,
      platform,
      pairing_status: 'trusted',
      last_sync_at: now,
    })
    .select('*')
    .single();

  if (error) return null;
  return mapRow(data as RemoteDeviceRow);
}

export async function listTrustedDevices(vaultId: string): Promise<TrustedDevice[]> {
  if (!isSupabaseConfigured || !navigator.onLine) return [];
  const sb = getSupabase();
  const { data, error } = await sb
    .from('trusted_devices')
    .select('*')
    .eq('vault_id', vaultId)
    .order('created_at', { ascending: false });

  if (error || !data) return [];
  return (data as RemoteDeviceRow[]).map(mapRow);
}

export async function revokeTrustedDevice(
  userId: string,
  deviceId: string
): Promise<{ edgeRevoked: boolean }> {
  if (!isSupabaseConfigured) return { edgeRevoked: false };
  const sb = getSupabase();
  const { error } = await sb
    .from('trusted_devices')
    .update({
      pairing_status: 'revoked',
      revoked_at: new Date().toISOString(),
      device_key_envelope: null,
      pairing_nonce: null,
    })
    .eq('id', deviceId)
    .eq('user_id', userId);

  if (error) throw new Error(`Failed to revoke device: ${error.message}`);

  // Also invoke Edge Function for authoritative revocation checks if deployed
  let edgeRevoked = false;
  try {
    const res = await sb.functions.invoke('revoke-device', { body: { deviceId } });
    edgeRevoked = !res.error;
  } catch {
    edgeRevoked = false;
  }
  return { edgeRevoked };
}

export async function saveDevicePairingEnvelope(params: {
  userId: string;
  vaultId: string;
  targetDeviceId: string;
  targetDeviceName: string;
  targetPlatform?: 'android' | 'web' | 'desktop';
  targetPubKey: string;
  nonce: string;
  envelope: DeviceKeyEnvelope;
}): Promise<void> {
  if (!isSupabaseConfigured) return;
  const sb = getSupabase();
  const { error } = await sb.from('trusted_devices').upsert(
    {
      id: params.targetDeviceId,
      vault_id: params.vaultId,
      user_id: params.userId,
      device_name: params.targetDeviceName,
      platform: params.targetPlatform ?? 'android',
      device_public_key: params.targetPubKey,
      device_key_envelope: params.envelope,
      pairing_status: 'trusted',
      pairing_nonce: params.nonce,
      last_sync_at: new Date().toISOString(),
    },
    { onConflict: 'id' }
  );
  if (error) throw new Error(`Failed to save device pairing envelope: ${error.message}`);
}

/**
 * Poll Supabase for an incoming encrypted pairing envelope addressed to this new device & nonce.
 */
export async function pollDevicePairingEnvelope(params: {
  userId: string;
  targetDeviceId: string;
  nonce: string;
}): Promise<{ vaultId: string; envelope: DeviceKeyEnvelope } | null> {
  if (!isSupabaseConfigured || !navigator.onLine) return null;
  const sb = getSupabase();
  const { data, error } = await sb
    .from('trusted_devices')
    .select('vault_id, device_key_envelope, pairing_nonce, pairing_status')
    .eq('id', params.targetDeviceId)
    .eq('user_id', params.userId)
    .eq('pairing_nonce', params.nonce)
    .eq('pairing_status', 'trusted')
    .is('revoked_at', null)
    .maybeSingle();
  if (error || !data || !data.device_key_envelope) return null;
  return {
    vaultId: data.vault_id as string,
    envelope: data.device_key_envelope as DeviceKeyEnvelope,
  };
}

/**
 * Clear the temporary pairing envelope & nonce from Supabase after the new device unwraps it.
 */
export async function clearDevicePairingEnvelope(params: {
  userId: string;
  targetDeviceId: string;
}): Promise<void> {
  if (!isSupabaseConfigured) return;
  const sb = getSupabase();
  await sb
    .from('trusted_devices')
    .update({ device_key_envelope: null, pairing_nonce: null })
    .eq('id', params.targetDeviceId)
    .eq('user_id', params.userId);
}

export async function requestRemoteAccountDeletion(): Promise<{ deletedViaEdge: boolean }> {
  const sb = getSupabase();
  try {
    const edgePromise = sb.functions.invoke('delete-account', { method: 'POST' });
    const timeoutPromise = new Promise<{ error: Error }>((resolve) => {
      globalThis.setTimeout(() => resolve({ error: new Error('Edge function timeout') }), 10000);
    });
    const res = await Promise.race([edgePromise, timeoutPromise]);
    if (!res.error) return { deletedViaEdge: true };
  } catch {
    // Fall through to RLS-protected client-side deletion
  }

  // Client-side cascade fallback (Edge Function is required to delete auth.users row)
  const { data: userData } = await sb.auth.getUser();
  const uid = userData.user?.id;
  if (uid) {
    const deleteResults = await Promise.all([
      sb.from('encrypted_credentials').delete().eq('user_id', uid),
      sb.from('encrypted_categories').delete().eq('user_id', uid),
      sb.from('trusted_devices').delete().eq('user_id', uid),
      sb.from('vaults').delete().eq('user_id', uid),
      sb.from('profiles').delete().eq('id', uid),
    ]);
    const firstErr = deleteResults.find((r) => r.error)?.error;
    if (firstErr) {
      throw new Error(`Could not delete all cloud vault records: ${firstErr.message}`);
    }
  }
  return { deletedViaEdge: false };
}
