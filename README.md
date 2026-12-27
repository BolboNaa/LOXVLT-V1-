# LOXVLT — Zero-Knowledge Android Password Manager

**Founder & Developer:** Biplab Ghosh  
**Email:** `biplabghosh.97@gmail.com`  
**LinkedIn:** https://www.linkedin.com/in/biplab-ghosh-1a8519206  
**Telegram:** https://t.me/BiplabGhosh95  

---

## Architecture Highlights

- **Zero-Knowledge Encryption:** Every credential, username, user ID, website URL, note, category name/icon, and generator favorite phrase is encrypted locally with **AES-256-GCM** (unique 96-bit CSPRNG IV + domain-bound AAD) before storage or cloud synchronization.
- **Key Hierarchy:**
  - Supabase account password is completely separate from the Master Password.
  - Random **256-bit Vault DEK** generated once at vault creation.
  - **Argon2id** (64 MiB / t=3 / p=1 in a dedicated Web Worker via `hash-wasm`) derives `KEK_master` to wrap the DEK.
  - Master password rotation **re-wraps the DEK only** without re-encrypting stored credentials.
  - **HKDF-SHA256** derives purpose-bound sub-keys (`cred`, `cat`, `meta`).
- **Recovery System:** Audited **BIP-39 24-word recovery phrase** (`@scure/bip39`, 256-bit entropy + checksum) independently wraps the DEK. Setup requires verifying 3 randomly selected words.
- **Android Native Security (Kotlin Capacitor Plugin):**
  - `KeystoreManager.kt`: Non-exportable AES-256-GCM keys in `AndroidKeyStore` (StrongBox preferred, TEE fallback) + ECDH P-256 pairing keys (API 31+).
  - `BiometricManager.kt`: AndroidX `BiometricPrompt` bound to `CryptoObject` (`BIOMETRIC_STRONG`), handling `KeyPermanentlyInvalidatedException`.
  - `ClipboardSecurityHelper.kt`: `ClipDescription.EXTRA_IS_SENSITIVE` (Android 13+) + scheduled auto-clear.
  - `FLAG_SECURE` enabled in `MainActivity.java` to hide vault screens from recent-app previews.
  - `android:allowBackup="false"` + `backup_rules.xml` + `data_extraction_rules.xml`.
- **Supabase Backend:** PostgreSQL with strict **RLS + FORCE RLS** (`auth.uid()` ownership checks), immutability triggers, monotonic `key_version` enforcement, and zero-knowledge Edge Functions (`delete-account`, `revoke-device`).

---

## Local Development

```bash
# Install dependencies
npm install

# Run security engine unit tests
npx vitest run

# Build production web bundle
npm run build

# Sync web bundle to Android project
npx cap sync android

# Build Android debug APK
cd android && ./gradlew assembleDebug
```

## Environment Variables

Copy `.env.example` to `.env.local` (never commit `.env.local` or any `service_role` key):

```env
VITE_SUPABASE_URL=https://YOUR_PROJECT_REF.supabase.co
VITE_SUPABASE_PUBLISHABLE_KEY=sb_publishable_YOUR_KEY_HERE
VITE_APP_VERSION=1.0.0
```

## Supabase Edge Functions Deployment

```bash
supabase functions deploy delete-account
supabase functions deploy revoke-device
```

The `delete-account` function reads `SUPABASE_SERVICE_ROLE_KEY` exclusively inside Supabase's server-side runtime to delete the `auth.users` identity after removing all cloud rows. It never receives encryption keys.

## Play Store Pre-Launch Checklist

1. Run an independent security review against **OWASP MASVS & MASTG**.
2. Host `public/account-deletion.html`, `public/privacy-policy.html`, and `public/terms.html` on a public HTTPS domain and link them in Google Play Console → Data Safety.
3. Generate a release upload keystore (never commit it to GitHub) and build a signed `.aab`: `./gradlew bundleRelease`.
4. Verify cross-user RLS denial, lost-device revocation, new-phone BIP-39 restore, and biometric invalidation on physical Android hardware.
