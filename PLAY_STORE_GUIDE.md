# LOXVLT — Android & Google Play Store Guide

This single GitHub repository powers **both** your **Web App** and your **Android App**:

| Platform | Where it lives | How future updates work |
| --- | --- | --- |
| **Web App** | `https://bolbonaa.github.io/LOXVLT-V1-/` | Push changes to `main` → GitHub Pages updates automatically in ~1–2 minutes. |
| **Android App** | Google Play Store (`com.loxvlt.app`) | Push changes to `main` → open GitHub **Actions → Build LOXVLT Android → Run workflow** (or push a tag like `v1.0.1`) → download the new `.aab` → upload to Play Console. |

> **Why we do NOT auto-download hidden JavaScript updates into the Android app:** For a zero-knowledge password manager, secretly swapping executable code inside the installed app bypasses Google Play's security review and weakens tamper protection. Building a signed `.aab` through GitHub Actions keeps every Android update auditable, Play Store-compliant, and safe.

---

## 1. Test Fingerprint Unlock on Your Phone (Before Play Store)

You don't need Android Studio or a Google Play account just to test fingerprint unlock:

1. Open your GitHub repo → **Actions** tab.
2. Click **Build LOXVLT Android (Play Store AAB & APK)** on the left.
3. Click **Run workflow** → **Run workflow**.
4. Wait ~3–5 minutes for it to finish, then download the artifact zip and install **`LOXVLT-v1.0.0-c...-test-debug.apk`** on your Android phone.
5. Sign in with your LOXVLT email & Master Password.
6. Go to **Security → Biometric Unlock** and turn it **ON** (it uses Android Keystore + `BiometricPrompt` Class 3 strong biometrics, such as your fingerprint sensor).
7. Lock the app or reopen it — your phone's real fingerprint dialog will appear!

---

## 2. One-Time Signing Key Setup (Required for Google Play Store)

Google Play requires every upload (`.aab`) to be signed with your **private upload keystore**. Keep this file and passwords backed up safely — **never commit them to GitHub or send them in chat**.

Run this once on any computer with Java installed (or inside Android Studio via **Build → Generate Signed Bundle / APK → Android App Bundle → Create new**):

```bash
keytool -genkey -v -keystore loxvlt-upload.jks -keyalg RSA -keysize 2048 -validity 10000 -alias loxvlt-upload
```

To let **GitHub Actions** automatically sign every future Android release for you:

1. Base64-encode your keystore file locally:
   - **Windows PowerShell:** `[Convert]::ToBase64String([IO.File]::ReadAllBytes("loxvlt-upload.jks")) | Set-Clipboard`
   - **macOS / Linux:** `base64 -w 0 loxvlt-upload.jks` (macOS: `base64 -i loxvlt-upload.jks | pbcopy`)
2. Open your GitHub repo → **Settings → Secrets and variables → Actions → Secrets → New repository secret**, and add these **4 secrets**:
   - `ANDROID_KEYSTORE_BASE64` — the base64 text from step 1
   - `ANDROID_KEYSTORE_PASSWORD` — your keystore password
   - `ANDROID_KEY_ALIAS` — `loxvlt-upload`
   - `ANDROID_KEY_PASSWORD` — your key password
3. *(Already configured? Check under the **Variables** tab)*: make sure `VITE_SUPABASE_URL` and `VITE_SUPABASE_PUBLISHABLE_KEY` exist in **Settings → Secrets and variables → Actions → Variables**.

Once added, every **Build LOXVLT Android** run produces a ready-to-upload **`LOXVLT-vX.Y.Z-cN-playstore.aab`**!

---

## 3. Upload to Google Play Console

1. Create a Google Play Developer account at `https://play.google.com/console`.
2. Click **Create app**:
   - App name: **LOXVLT**
   - Default language: English
   - App or game: App · Free or Paid
3. Upload store graphics from the `store-assets/` folder in this repo:
   - **App icon (512×512 PNG):** `store-assets/play-store-icon-512.png`
   - **Feature graphic (1024×500 PNG):** `store-assets/feature-graphic-1024x500.png`
   - Add 2–8 screenshots from your Android phone.
4. Enter your required compliance URLs (already live on your site):
   - **Privacy Policy:** `https://bolbonaa.github.io/LOXVLT-V1-/privacy-policy.html`
   - **Account Deletion URL:** `https://bolbonaa.github.io/LOXVLT-V1-/account-deletion.html`
   - **Terms:** `https://bolbonaa.github.io/LOXVLT-V1-/terms.html`
5. Complete **Data safety**:
   - Declare **Email address** (account creation & authentication, encrypted in transit).
   - Clarify that saved credentials/notes are **end-to-end encrypted on device** before sync (zero-knowledge).
   - Declare **Data deletion** is available both inside the app (**Settings → Delete Account**) and via the web URL above.
6. Go to **Testing → Internal testing** (or **Production**), click **Create new release**, enable **Play App Signing**, and upload **`LOXVLT-v1.0.0-c...-playstore.aab`**.

> **Note for personal Google Play accounts:** New personal developer accounts typically must run a **Closed test** with at least 12 opted-in testers for 14 consecutive days before Google unlocks Production release.

---

## 4. Publishing Future Updates from GitHub

Whenever you want to improve LOXVLT later:

1. Push the new code to `main` → **Web App updates automatically**.
2. To ship the same update to **Android**:
   - Option A (easiest, from GitHub UI): **Actions → Build LOXVLT Android → Run workflow**, set `version_name` (e.g. `1.0.1`) and leave `version_code` blank (auto-increments!) or enter a higher integer than your previous Play upload.
   - Option B (automatic GitHub Release): create a Git tag like `v1.0.1` and push it — GitHub builds the signed `.aab` + `.apk` and attaches both to the **Releases** page.
3. Upload the new `.aab` in Play Console → **Create new release**.

> Tip: For **local Android Studio builds**, copy `android/keystore.properties.example` to `android/keystore.properties` (automatically gitignored), fill in your local path & passwords, and run **Build → Generate Signed App Bundle**.
