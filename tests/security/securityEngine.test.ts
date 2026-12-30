import { describe, expect, it } from 'vitest';
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToUtf8,
  computePairingSasCode,
  computeSecurityAudit,
  CONSTRAINED_ARGON2_PARAMS,
  createDefaultCategories,
  createPairingQrPayload,
  decryptCategoryRecord,
  decryptCredentialRecord,
  decryptSharedCredentials,
  decryptVaultMeta,
  deriveVaultSubKeys,
  encryptCategoryRecord,
  encryptCredentialRecord,
  encryptSharedCredentials,
  encryptVaultMeta,
  evaluateMasterPassword,
  generateEcdhKeyPair,
  generateRecoveryCode,
  generateRecoveryPhrase,
  generateSecurePassword,
  generateSharePasscode,
  generateUuid,
  generateVaultDek,
  importAesGcmKey,
  initializeVaultKeyBundle,
  isRecoveryEnvelopeConfigured,
  maskPassword,
  parseAndValidatePairingQr,
  rotateMasterPasswordWrap,
  serializePairingQr,
  unwrapDekFromPairingEnvelope,
  unwrapDekWithMasterPassword,
  unwrapDekWithRecoveryKey,
  unwrapDekWithRecoveryPhrase,
  utf8ToBytes,
  validateEncryptedBackupArchive,
  validateRecoveryCode,
  validateRecoveryPhrase,
  wrapDekForNewDevice,
  wrapDekWithRecoveryCode,
  zeroBytes,
} from '../../src/security';
import { deriveMasterKek } from '../../src/security/masterPassword';
import { estimatePasswordStrength } from '../../src/security/passwordAudit';

describe('LOXVLT Local Security Engine', () => {
  it('encrypts and decrypts payloads with AES-256-GCM and unique IVs', async () => {
    const dek = generateVaultDek();
    const key = await importAesGcmKey(dek, false);
    const aad = utf8ToBytes('loxvlt:v1|test');
    const pt = utf8ToBytes('super-secret-password-value');

    const env1 = await aesGcmEncrypt(key, pt, aad);
    const env2 = await aesGcmEncrypt(key, pt, aad);

    expect(env1.iv).not.toBe(env2.iv);
    expect(env1.ct).not.toBe(env2.ct);

    const out = await aesGcmDecrypt(key, env1, aad);
    expect(bytesToUtf8(out)).toBe('super-secret-password-value');
    zeroBytes(dek);
  });

  it('rejects tampered ciphertext, wrong AAD, and wrong encryption keys', async () => {
    const dek = generateVaultDek();
    const wrongDek = generateVaultDek();
    const key = await importAesGcmKey(dek, false);
    const wrongKey = await importAesGcmKey(wrongDek, false);
    const aad = utf8ToBytes('loxvlt:v1|cred|123');
    const env = await aesGcmEncrypt(key, utf8ToBytes('secret'), aad);

    // Flip a byte in ciphertext
    const ctBytes = base64UrlToBytes(env.ct);
    ctBytes[0] ^= 0xff;
    const tampered = { ...env, ct: bytesToBase64Url(ctBytes) };

    await expect(aesGcmDecrypt(key, tampered, aad)).rejects.toThrow();
    await expect(aesGcmDecrypt(key, env, utf8ToBytes('loxvlt:v1|cred|999'))).rejects.toThrow();
    await expect(aesGcmDecrypt(wrongKey, env, aad)).rejects.toThrow();
    zeroBytes(dek);
    zeroBytes(wrongDek);
  });

  it('initializes vault with Argon2id + independent BIP-39 24-word recovery wrap', async () => {
    const master = 'Correct!Horse#Battery99';
    const recovery = generateRecoveryPhrase();
    expect(recovery.split(' ')).toHaveLength(24);
    expect(validateRecoveryPhrase(recovery)).toBe(true);
    expect(validateRecoveryPhrase('abandon '.repeat(23) + 'wrongword')).toBe(false);

    const { bundle, dek } = await initializeVaultKeyBundle(
      master,
      recovery,
      CONSTRAINED_ARGON2_PARAMS
    );

    const dekFromMaster = await unwrapDekWithMasterPassword(
      bundle.wrappedDekByMaster,
      bundle.vaultId,
      master,
      bundle.kdfSalt,
      bundle.kdfParameters
    );
    const dekFromRecovery = await unwrapDekWithRecoveryPhrase(
      bundle.wrappedDekByRecovery,
      bundle.vaultId,
      recovery
    );

    expect(bytesToBase64Url(dekFromMaster)).toBe(bytesToBase64Url(dek));
    expect(bytesToBase64Url(dekFromRecovery)).toBe(bytesToBase64Url(dek));

    // Wrong master password & wrong recovery phrase MUST fail
    await expect(
      unwrapDekWithMasterPassword(
        bundle.wrappedDekByMaster,
        bundle.vaultId,
        'WrongPassword!123',
        bundle.kdfSalt,
        bundle.kdfParameters
      )
    ).rejects.toThrow();

    const otherPhrase = generateRecoveryPhrase();
    await expect(
      unwrapDekWithRecoveryPhrase(bundle.wrappedDekByRecovery, bundle.vaultId, otherPhrase)
    ).rejects.toThrow();

    zeroBytes(dek);
    zeroBytes(dekFromMaster);
    zeroBytes(dekFromRecovery);
  });

  it('initializes master-password-only vault with honest unconfigured recovery envelope', async () => {
    const master = 'OnlyMaster!Key#2026';
    const { bundle, dek } = await initializeVaultKeyBundle(
      master,
      undefined,
      CONSTRAINED_ARGON2_PARAMS
    );

    expect(bundle.wrappedDekByRecovery.status).toBe('unconfigured');
    expect(isRecoveryEnvelopeConfigured(bundle.wrappedDekByRecovery)).toBe(false);

    const unlocked = await unwrapDekWithMasterPassword(
      bundle.wrappedDekByMaster,
      bundle.vaultId,
      master,
      bundle.kdfSalt,
      bundle.kdfParameters
    );
    expect(bytesToBase64Url(unlocked)).toBe(bytesToBase64Url(dek));

    await expect(
      unwrapDekWithRecoveryKey(bundle.wrappedDekByRecovery, bundle.vaultId, 'LV1-AAAA-BBBB')
    ).rejects.toThrow(/not been set up/i);

    zeroBytes(dek);
    zeroBytes(unlocked);
  });

  it('wraps and unwraps Vault DEK using checksummed LV1 Recovery Code', async () => {
    const code = await generateRecoveryCode();
    expect(code.startsWith('LV1-')).toBe(true);
    expect(await validateRecoveryCode(code)).toBe(true);
    expect(await validateRecoveryCode(code.slice(0, -1) + (code.endsWith('A') ? 'B' : 'A'))).toBe(false);

    const dek = generateVaultDek();
    const vaultId = generateUuid();
    const env = await wrapDekWithRecoveryCode(dek, vaultId, code);
    expect(isRecoveryEnvelopeConfigured(env)).toBe(true);
    expect(env.format).toBe('code');

    // Accepts lowercase / stripped formatting too
    const recovered = await unwrapDekWithRecoveryKey(env, vaultId, code.toLowerCase().replace(/-/g, ' '));
    expect(bytesToBase64Url(recovered)).toBe(bytesToBase64Url(dek));

    // Wrong valid-checksum code must fail AES-GCM decryption
    const otherCode = await generateRecoveryCode();
    await expect(unwrapDekWithRecoveryKey(env, vaultId, otherCode)).rejects.toThrow();

    zeroBytes(dek);
    zeroBytes(recovered);
  });

  it('rotates master password WITHOUT re-encrypting stored credentials', async () => {
    const recovery = generateRecoveryPhrase();
    const { bundle, dek } = await initializeVaultKeyBundle(
      'OldMaster#Pass123',
      recovery,
      CONSTRAINED_ARGON2_PARAMS
    );
    const subKeys = await deriveVaultSubKeys(dek);
    const cats = createDefaultCategories(bundle.vaultId);
    const now = new Date().toISOString();

    const credEnc = await encryptCredentialRecord(
      {
        id: generateUuid(),
        vaultId: bundle.vaultId,
        revision: 1,
        isDeleted: false,
        clientUpdatedAt: now,
        data: {
          schemaVersion: 1,
          serviceName: 'GitHub Work',
          websiteUrl: 'https://github.com',
          username: 'alex_dev',
          userId: 'GH-904821',
          password: 'Hijibiji$1234',
          categoryId: cats[2].id,
          lastPasswordChangedAt: now,
          notes: 'CI/CD tokens',
          isFavourite: true,
          createdAt: now,
          updatedAt: now,
        },
      },
      subKeys
    );

    // Ensure ciphertext does not leak plaintext fields
    expect(credEnc.ciphertext).not.toContain('GitHub');
    expect(credEnc.ciphertext).not.toContain('alex_dev');
    expect(credEnc.ciphertext).not.toContain('Hijibiji');

    // Rotate master password
    const rotated = await rotateMasterPasswordWrap(
      dek,
      bundle.vaultId,
      bundle.keyVersion,
      'BrandNew!Master$987',
      CONSTRAINED_ARGON2_PARAMS
    );
    expect(rotated.newKeyVersion).toBe(2);

    // Old password fails against new envelope
    await expect(
      unwrapDekWithMasterPassword(
        rotated.newEnvelope,
        bundle.vaultId,
        'OldMaster#Pass123',
        rotated.newSalt,
        rotated.newParams
      )
    ).rejects.toThrow();

    // New password unlocks same DEK -> decrypts untouched credential
    const unwrappedDek = await unwrapDekWithMasterPassword(
      rotated.newEnvelope,
      bundle.vaultId,
      'BrandNew!Master$987',
      rotated.newSalt,
      rotated.newParams
    );
    const subKeys2 = await deriveVaultSubKeys(unwrappedDek);
    const decrypted = await decryptCredentialRecord(credEnc, subKeys2);
    expect(decrypted.data.serviceName).toBe('GitHub Work');
    expect(decrypted.data.username).toBe('alex_dev');
    expect(decrypted.data.userId).toBe('GH-904821');
    expect(decrypted.data.password).toBe('Hijibiji$1234');

    // Category & vault meta also stay fully encrypted
    const catEnc = await encryptCategoryRecord(cats[0], subKeys2);
    expect(catEnc.ciphertext).not.toContain('Social Media');
    const catDec = await decryptCategoryRecord(catEnc, subKeys2);
    expect(catDec.data.name).toBe('Social Media');

    const metaEnc = await encryptVaultMeta(
      bundle.vaultId,
      { schemaVersion: 1, initialFavoritePhrase: 'Riya', updatedAt: now },
      subKeys2
    );
    const metaDec = await decryptVaultMeta(bundle.vaultId, metaEnc, subKeys2);
    expect(metaDec.initialFavoritePhrase).toBe('Riya');

    zeroBytes(dek);
    zeroBytes(unwrappedDek);
  });

  it('pairs a new trusted device with ECDH P-256 and matching 6-digit SAS code', async () => {
    const dek = generateVaultDek();
    const vaultId = generateUuid();
    const srcDeviceId = generateUuid();
    const dstDeviceId = generateUuid();

    const recipient = await generateEcdhKeyPair();
    const qrPayload = createPairingQrPayload(dstDeviceId, 'Pixel 9 Pro', recipient.publicKeySpki);
    const parsed = parseAndValidatePairingQr(serializePairingQr(qrPayload));

    const { envelope, sasCode } = await wrapDekForNewDevice(dek, vaultId, srcDeviceId, parsed);
    const recipientSas = await computePairingSasCode(
      recipient.publicKeySpki,
      envelope.ephemeralPub,
      parsed.nonce
    );

    expect(sasCode).toMatch(/^\d{6}$/);
    expect(recipientSas).toBe(sasCode);

    const recoveredDek = await unwrapDekFromPairingEnvelope(
      envelope,
      recipient.privateKey,
      vaultId,
      dstDeviceId,
      parsed.nonce
    );
    expect(bytesToBase64Url(recoveredDek)).toBe(bytesToBase64Url(dek));
    zeroBytes(dek);
    zeroBytes(recoveredDek);
  });

  it('generates secure passwords and passphrases including Favorite Phrase', () => {
    const pwd = generateSecurePassword({
      mode: 'password',
      length: 16,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
      excludeAmbiguous: true,
      includeFavoritePhrase: true,
      favoritePhrase: 'Riya',
      passphraseSeparator: '-',
      capitalizePassphrase: true,
      addNumberToPassphrase: true,
    });
    expect(pwd.value.startsWith('Riya')).toBe(true);
    expect(pwd.value.length).toBe(16);
    expect(pwd.value).not.toMatch(/[O0l1I|`'"~]/);

    const phrase = generateSecurePassword({
      mode: 'passphrase',
      length: 4,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
      excludeAmbiguous: false,
      includeFavoritePhrase: false,
      favoritePhrase: '',
      passphraseSeparator: '-',
      capitalizePassphrase: true,
      addNumberToPassphrase: true,
    });
    expect(phrase.value.split('-')).toHaveLength(4);
    expect(phrase.entropyBits).toBeGreaterThanOrEqual(30);
  });

  it('masks passwords for UI only and evaluates strength / audit score', () => {
    const masked = maskPassword('Hijibiji$1234', true);
    expect(masked.startsWith('H')).toBe(true);
    expect(masked.endsWith('4')).toBe(true);
    expect(masked).toContain('*');
    expect(masked).not.toBe('Hijibiji$1234');

    const strength = evaluateMasterPassword('Str0ng!Vault#2026');
    expect(strength.meetsMinimum).toBe(true);
    expect(strength.score).toBeGreaterThanOrEqual(3);

    const weak = evaluateMasterPassword('12345');
    expect(weak.meetsMinimum).toBe(false);

    const audit = computeSecurityAudit({
      credentials: [],
      biometricEnabled: true,
      recoveryVerified: true,
      autoLockMinutes: 2,
      clipboardClearSeconds: 30,
      trustedDeviceCount: 1,
    });
    expect(audit.score).toBe(100);
  });

  it('encrypts and decrypts selective shared credentials with PBKDF2 + AES-256-GCM', async () => {
    const passcode = generateSharePasscode();
    expect(passcode).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);

    const token = await encryptSharedCredentials(
      [
        {
          serviceName: 'YouTube - Biplab',
          username: 'biplab@gmail.com',
          password: 'Shared!Strong#Pass99',
        },
      ],
      passcode,
      'Biplab Ghosh'
    );
    expect(token).not.toContain('Shared!Strong');
    expect(token).not.toContain('biplab@gmail.com');

    const dec = await decryptSharedCredentials(token, passcode);
    expect(dec.senderLabel).toBe('Biplab Ghosh');
    expect(dec.items).toHaveLength(1);
    expect(dec.items[0].password).toBe('Shared!Strong#Pass99');
    expect(dec.expiresAt).toBeTruthy();

    await expect(decryptSharedCredentials(token, 'WRONG-CODE-1234')).rejects.toThrow();
  });

  it('enforces security hardening bounds across KDF, sharing, pairing, audit, and backups', async () => {
    // 1. Strict KDF profile allowlist, salt length, and genuine cancellation
    const validSalt32 = bytesToBase64Url(new Uint8Array(32).fill(7));
    await expect(
      deriveMasterKek('Strong!Pass#2026', validSalt32, {
        ...CONSTRAINED_ARGON2_PARAMS,
        iterations: 1,
      })
    ).rejects.toThrow(/profile/i);
    await expect(
      deriveMasterKek('Strong!Pass#2026', validSalt32, {
        ...CONSTRAINED_ARGON2_PARAMS,
        memoryKiB: 262_144,
        iterations: 16,
      })
    ).rejects.toThrow(/profile/i);
    await expect(
      deriveMasterKek('Strong!Pass#2026', validSalt32, {
        ...CONSTRAINED_ARGON2_PARAMS,
        saltBytes: 16,
      })
    ).rejects.toThrow(/profile/i);
    await expect(
      deriveMasterKek('Strong!Pass#2026', 'AAAAAAAAAAAAAAAAAAAAAA', CONSTRAINED_ARGON2_PARAMS)
    ).rejects.toThrow(/32 bytes/i);

    const ac = new AbortController();
    ac.abort();
    await expect(
      deriveMasterKek('Strong!Pass#2026', validSalt32, CONSTRAINED_ARGON2_PARAMS, undefined, ac.signal)
    ).rejects.toThrow(/cancelled/i);

    // 2. Weak sharing passphrase rejected
    await expect(
      encryptSharedCredentials([{ serviceName: 'X', password: 'abc' }], 'short6')
    ).rejects.toThrow(/at least 10/i);

    // 3. Share envelope DoS iteration cap rejected before running PBKDF2
    const dosToken = bytesToBase64Url(
      utf8ToBytes(JSON.stringify({ v: 1, s: 'AA', iv: 'AA', ct: 'AA', i: 99_999_999 }))
    );
    await expect(decryptSharedCredentials(dosToken, 'ANY-VALID-PASS')).rejects.toThrow(
      /tampered/i
    );

    // 4. Pairing QR max lifetime enforced (>5 min rejected)
    const pair = await generateEcdhKeyPair();
    const validQr = createPairingQrPayload('dev-1', 'Pixel 9', pair.publicKeySpki);
    const farFutureQr = {
      ...validQr,
      expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
    };
    expect(() => parseAndValidatePairingQr(serializePairingQr(farFutureQr))).toThrow(/5-minute/i);

    // 5. Pattern-aware password audit penalizes common predictable passwords
    expect(estimatePasswordStrength('Password123!').score).toBeLessThan(3);
    expect(estimatePasswordStrength('aaaaaaaaaaaa').score).toBe(1);
    expect(estimatePasswordStrength('xK9#vQ2!mN7$zP4@').score).toBe(4);

    // 6. Backup validator rejects unsafe KDF parameters
    expect(() =>
      validateEncryptedBackupArchive(
        JSON.stringify({
          format: 'loxvlt-encrypted-backup',
          version: 1,
          vault: {
            vaultId: 'v1',
            kdfSalt: 'salt',
            kdfParameters: { ...CONSTRAINED_ARGON2_PARAMS, memoryKiB: 1024 },
            wrappedDekByMaster: { ct: 'a', iv: 'b' },
            wrappedDekByRecovery: {},
          },
          categories: [],
          credentials: [],
        })
      )
    ).toThrow(/INVALID|unsafe|corrupted/i);
  });
});
