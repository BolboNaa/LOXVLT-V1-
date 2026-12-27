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

export function parseAndValidatePairingQr(raw: string): PairingQrPayload {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new SecurityError('INVALID_PAIRING_QR', 'QR code is not a valid LOXVLT pairing payload.');
  }
  const p = parsed as Partial<PairingQrPayload>;
  if (
    p.v !== 1 ||
    !p.sessionId ||
    !p.deviceId ||
    !p.devicePubKey ||
    !p.nonce ||
    !p.expiresAt
  ) {
    throw new SecurityError('INVALID_PAIRING_QR', 'Pairing QR code is missing required fields.');
  }
  const expires = Date.parse(p.expiresAt);
  if (Number.isNaN(expires) || expires < Date.now()) {
    throw new SecurityError('PAIRING_EXPIRED', 'This pairing QR code has expired. Generate a new one.');
  }
  return p as PairingQrPayload;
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
