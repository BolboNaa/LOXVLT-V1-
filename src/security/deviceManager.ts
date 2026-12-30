/**
 * Trusted device pairing using ephemeral QR codes + ECDH P-256 + 6-digit SAS verification.
 * Raw vault keys are NEVER encoded in QR codes.
 */
import {
  AES_KEY_BYTES,
  SecurityError,
  type DeviceKeyEnvelope,
  type PairingQrPayload,
} from './securityTypes';
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  base64UrlToBytes,
  buildPairingAad,
  bytesToBase64Url,
  deriveEcdhSharedSecret,
  generateEcdhKeyPair,
  generateUuid,
  hkdfSha256,
  importAesGcmKey,
  randomBytes,
  sha256,
  utf8ToBytes,
} from './cryptoEngine';
import { zeroBytes } from './secureMemory';

const PAIRING_TTL_MS = 2 * 60 * 1000; // 2 minutes
const PAIRING_INFO = 'loxvlt:device-pairing:v1';

export function createPairingQrPayload(
  deviceId: string,
  deviceName: string,
  devicePubKey: string
): PairingQrPayload {
  const nonce = bytesToBase64Url(randomBytes(16));
  return {
    v: 1,
    sessionId: generateUuid(),
    deviceId,
    deviceName: deviceName.slice(0, 64),
    devicePubKey,
    nonce,
    expiresAt: new Date(Date.now() + PAIRING_TTL_MS).toISOString(),
  };
}

export function serializePairingQr(payload: PairingQrPayload): string {
  return JSON.stringify(payload);
}

const PAIRING_MAX_TTL_MS = 5 * 60 * 1000; // Reject QRs claiming >5 min lifetime

export function parseAndValidatePairingQr(raw: string): PairingQrPayload {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 4096) {
    throw new SecurityError('INVALID_PAIRING_QR', 'Pairing QR payload size is invalid.');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new SecurityError('INVALID_PAIRING_QR', 'QR code is not a valid LOXVLT pairing payload.');
  }
  const p = parsed as Partial<PairingQrPayload>;
  if (
    !p ||
    p.v !== 1 ||
    typeof p.sessionId !== 'string' ||
    typeof p.deviceId !== 'string' ||
    typeof p.devicePubKey !== 'string' ||
    typeof p.nonce !== 'string' ||
    typeof p.expiresAt !== 'string' ||
    !p.sessionId ||
    !p.deviceId ||
    p.devicePubKey.length < 40 ||
    p.nonce.length < 16
  ) {
    throw new SecurityError('INVALID_PAIRING_QR', 'Pairing QR code is missing or has invalid fields.');
  }
  const expires = Date.parse(p.expiresAt);
  const now = Date.now();
  if (Number.isNaN(expires) || expires < now) {
    throw new SecurityError('PAIRING_EXPIRED', 'This pairing QR code has expired. Generate a new one.');
  }
  if (expires > now + PAIRING_MAX_TTL_MS) {
    throw new SecurityError(
      'INVALID_PAIRING_QR',
      'Pairing QR lifetime exceeds the safe 5-minute window.'
    );
  }
  return {
    v: 1,
    sessionId: p.sessionId.slice(0, 128),
    deviceId: p.deviceId.slice(0, 128),
    deviceName: (typeof p.deviceName === 'string' && p.deviceName.trim() ? p.deviceName : 'New Device').slice(0, 64),
    devicePubKey: p.devicePubKey,
    nonce: p.nonce,
    expiresAt: p.expiresAt,
  };
}

/**
 * Compute a 6-digit Short Authentication String (SAS) shown on BOTH devices
 * so the user can visually confirm no MITM modified the public keys.
 */
export async function computePairingSasCode(
  initiatorPubKey: string,
  approverPubKey: string,
  nonceBase64Url: string
): Promise<string> {
  const material = utf8ToBytes(`${initiatorPubKey}|${approverPubKey}|${nonceBase64Url}`);
  const digest = await sha256(material);
  const value =
    ((digest[0] << 24) | (digest[1] << 16) | (digest[2] << 8) | digest[3]) >>> 0;
  return String(value % 1_000_000).padStart(6, '0');
}

/**
 * Executed on the EXISTING trusted device to securely wrap the DEK for the NEW device.
 */
export async function wrapDekForNewDevice(
  dek: Uint8Array,
  vaultId: string,
  fromDeviceId: string,
  targetQr: PairingQrPayload
): Promise<{ envelope: DeviceKeyEnvelope; sasCode: string }> {
  const ephemeral = await generateEcdhKeyPair();
  const shared = await deriveEcdhSharedSecret(ephemeral.privateKey, targetQr.devicePubKey);
  const salt = base64UrlToBytes(targetQr.nonce);
  const wrapKeyBytes = await hkdfSha256(shared, salt, PAIRING_INFO, AES_KEY_BYTES);
  zeroBytes(shared);
  zeroBytes(salt);

  try {
    const wrapKey = await importAesGcmKey(wrapKeyBytes, false);
    const aad = buildPairingAad(vaultId, fromDeviceId, targetQr.deviceId);
    const ct = await aesGcmEncrypt(wrapKey, dek, aad);
    const sasCode = await computePairingSasCode(
      targetQr.devicePubKey,
      ephemeral.publicKeySpki,
      targetQr.nonce
    );
    return {
      envelope: {
        ...ct,
        ephemeralPub: ephemeral.publicKeySpki,
        fromDeviceId,
      },
      sasCode,
    };
  } finally {
    zeroBytes(wrapKeyBytes);
  }
}

/**
 * Executed on the NEW device to unwrap the DEK sent by the trusted device.
 */
export async function unwrapDekFromPairingEnvelope(
  envelope: DeviceKeyEnvelope,
  recipientPrivateKey: CryptoKey,
  vaultId: string,
  toDeviceId: string,
  nonceBase64Url: string
): Promise<Uint8Array> {
  const shared = await deriveEcdhSharedSecret(recipientPrivateKey, envelope.ephemeralPub);
  const salt = base64UrlToBytes(nonceBase64Url);
  const wrapKeyBytes = await hkdfSha256(shared, salt, PAIRING_INFO, AES_KEY_BYTES);
  zeroBytes(shared);
  zeroBytes(salt);

  try {
    const wrapKey = await importAesGcmKey(wrapKeyBytes, false);
    const aad = buildPairingAad(vaultId, envelope.fromDeviceId, toDeviceId);
    const dek = await aesGcmDecrypt(wrapKey, envelope, aad);
    if (dek.byteLength !== AES_KEY_BYTES) {
      zeroBytes(dek);
      throw new SecurityError('CORRUPT_DEK', 'Unwrapped pairing DEK has invalid length.');
    }
    return dek;
  } finally {
    zeroBytes(wrapKeyBytes);
  }
}
