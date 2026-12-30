# LOXVLT Development & Security Log

## Decisions Implemented
- **Bottom Navigation:** Consistent 4-tab bar (`Home | Vault | Security | Settings`); Generator accessible from Home, Vault header, and inside Add/Edit Credential.
- **Recovery Metadata:** No separate verifier hash table; `recovery_created_at` and `recovery_verified_at` live on `public.vaults`, verified deterministically via BIP-39 checksum + DEK unwrap.
- **Biometric Decrypt Boundary:** Android Keystore wraps the local DEK copy behind `AUTH_BIOMETRIC_STRONG`; ephemeral DEK lives in volatile JS memory only while unlocked and is wiped via `zeroBytes()` on lock/background.
- **HIBP Breach Checking:** Opt-in k-anonymity range check sending only the first 5 uppercase hex chars of SHA-1.
- **Branding:** Dark/light theme variants of the long wordmark generated from the supplied logos; adaptive Android launcher icons generated from the short padlock mark across `mdpi`–`xxxhdpi`.
- **About LOXVLT & Developer:** Lists founder **Biplab Ghosh**, embedded LinkedIn logo link (`https://www.linkedin.com/in/biplab-ghosh-1a8519206`), and embedded Telegram logo link (`https://t.me/BiplabGhosh95`).

## Automated Verification Completed
- `npx vitest run` — unit tests passing (AES-256-GCM round-trip, unique IVs, tampered ciphertext/AAD/wrong-key rejection, Argon2id explicit profile allowlist + exact 32-byte salt validation + cancellable AbortSignal + BIP-39 / `LV1-...` recovery, zero-reencryption master password rotation, ECDH P-256 + 6-digit SAS device pairing, CSPRNG password/passphrase generator w/ Favorite Phrase, UI-only password masking, pattern-aware audit score, `#share=` PBKDF2 600k + DoS cap + expiry, and backup archive validation).
- Static scan: zero `Math.random()` calls, zero `service_role` references in client code, zero `console.log()` calls, zero third-party `<script>` or external font/CDN links (Inter & JetBrains Mono self-hosted under strict self-only CSP).
- `npm audit --audit-level=high` — 0 known vulnerabilities.
- `tsc -b && vite build` — clean production build with dedicated `argon2Worker` ES worker chunk.
- `npx cap sync android` — clean Capacitor 8 Android sync.
- Live Supabase backend checks (Dec 30, 2026):
  - `supabase/migrations/0002_security_hardening.sql` applied by project owner in Supabase SQL Editor.
  - `delete-account` and `revoke-device` Edge Functions deployed & verified live: `OPTIONS` returns `200` with strict CORS allowlist (`https://bolbonaa.github.io`; untrusted origins are NOT echoed), and unauthenticated `POST` requests return `401` (`UNAUTHORIZED_NO_AUTH_HEADER`).

## Remaining Before Google Play Release
- Benchmark Argon2id profiles (19 MiB vs 32/48/64 MiB) on actual target Android phones and choose the strongest reliable profile.
- Physical Android device testing of `BiometricPrompt`, enrollment changes, `KeyPermanentlyInvalidatedException`, StrongBox vs TEE fallback, native ECDH pairing unwrap, hash-checked clipboard clearing, backup export/restore, and offline sync conflict handling.
- Execute authenticated cross-account RLS isolation tests using two separate test accounts and end-to-end authenticated `delete-account` / `revoke-device` tests on a disposable account.
- Add optional TOTP two-factor authentication (2FA) via Supabase Auth MFA.
- Host `public/account-deletion.html`, `public/privacy-policy.html`, and `public/terms.html` on your dedicated HTTPS domain and complete Google Play Data Safety declarations.
- Independent OWASP MASVS / MASTG security audit.
- Generate upload signing key and build signed `.aab` (`minifyEnabled true`, `shrinkResources true`).
## 2026-12-30 — Play Store Android Packaging & Fingerprint Unlock Hardening
- Hardened native Android biometric unlock:
  - Added dedicated `verifyBiometricsForReveal()` in `src/store/useLoxvltStore.tsx` so `ViewCredential.tsx` confirms fingerprint via constant-time DEK comparison without resetting navigation or reloading the vault.
  - Added `biometricPromptActiveRef` guard so opening `BiometricPrompt` cannot falsely trigger immediate background auto-lock.
  - Added live `getBiometricStatus()` refresh on app resume, Keystore cleanup on setup cancel/error, hardware Back button navigation via `@capacitor/app`, and StrongBox-to-TEE fallback for `ProviderException` in `KeystoreManager.kt`.
  - Mapped AndroidX `BiometricPrompt` lockout/enrollment error codes to clear messages in `BiometricManager.kt` and showed real device status on `Security.tsx`.
  - Added guarded one-shot auto-prompt on `Unlock.tsx` when biometrics are enabled.
- Prepared Google Play Store packaging:
  - Replaced default Capacitor launcher icons and white X splash screens with dark (`#0B0E17`) LOXVLT adaptive/legacy/round icons, splash screens, and Android 12+ `Theme.SplashScreen` config (`values/colors.xml`, `values/styles.xml`, `values-v31/styles.xml`).
  - Added `store-assets/play-store-icon-512.png` (512×512) and `store-assets/feature-graphic-1024x500.png` (1024×500).
  - Declared `<uses-feature android:name="android.hardware.fingerprint" android:required="false" />` in `AndroidManifest.xml`.
  - Configured `android/app/build.gradle` release signing (via env vars or gitignored `android/keystore.properties`) and dynamic `VERSION_CODE`/`VERSION_NAME`, plus `androidx.biometric.**` keep rule in `proguard-rules.pro`.
  - Added `.github/workflows/build-android.yml` (dual Web + Android workflow from one repo) and plain-English `PLAY_STORE_GUIDE.md`.
- Note on local Gradle check: Shared sandbox VM hit Maven Central HTTP 429 on `kotlin-stdlib-jdk8-2.2.0.pom`; GitHub Actions (`build-android.yml`) builds on fresh `ubuntu-latest` runners.
