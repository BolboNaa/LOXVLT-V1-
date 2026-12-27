# LOXVLT Development & Security Log

## Decisions Implemented
- **Bottom Navigation:** Consistent 4-tab bar (`Home | Vault | Security | Settings`); Generator accessible from Home, Vault header, and inside Add/Edit Credential.
- **Recovery Metadata:** No separate verifier hash table; `recovery_created_at` and `recovery_verified_at` live on `public.vaults`, verified deterministically via BIP-39 checksum + DEK unwrap.
- **Biometric Decrypt Boundary:** Android Keystore wraps the local DEK copy behind `AUTH_BIOMETRIC_STRONG`; ephemeral DEK lives in volatile JS memory only while unlocked and is wiped via `zeroBytes()` on lock/background.
- **HIBP Breach Checking:** Opt-in k-anonymity range check sending only the first 5 uppercase hex chars of SHA-1.
- **Branding:** Dark/light theme variants of the long wordmark generated from the supplied logos; adaptive Android launcher icons generated from the short padlock mark across `mdpi`–`xxxhdpi`.
- **About LOXVLT & Developer:** Lists founder **Biplab Ghosh**, email `biplabghosh.97@gmail.com`, embedded LinkedIn logo link (`https://www.linkedin.com/in/biplab-ghosh-1a8519206`), and embedded Telegram logo link (`https://t.me/BiplabGhosh95`).

## Automated Verification Completed
- `npx vitest run` — 7/7 tests passing (AES-256-GCM round-trip, unique IVs, tampered ciphertext/AAD/wrong-key rejection, Argon2id + BIP-39 24-word recovery, zero-reencryption master password rotation, ECDH P-256 + 6-digit SAS device pairing, CSPRNG password/passphrase generator w/ Favorite Phrase, UI-only password masking & audit score).
- Static scan: zero `Math.random()` calls, zero `service_role` references in client code, zero `console.log()` calls.
- `tsc -b && vite build` — clean production build with dedicated `argon2Worker` ES worker chunk.
- `npx cap sync android` — clean Capacitor 8 Android sync.

## Remaining Before Google Play Release
- Physical Android device testing of `BiometricPrompt`, `KeyPermanentlyInvalidatedException`, StrongBox vs TEE fallback, and offline sync conflict handling.
- Deploy `supabase/functions/delete-account` and `supabase/functions/revoke-device` via Supabase CLI.
- Host `public/account-deletion.html`, `public/privacy-policy.html`, and `public/terms.html` over HTTPS.
- Independent OWASP MASVS / MASTG security audit.
- Generate upload signing key and build signed `.aab`.
