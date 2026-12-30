package com.loxvlt.app.security

import android.os.Build
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.util.Base64
import android.view.WindowManager
import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.CapacitorPlugin
import java.util.Arrays
import javax.crypto.Cipher

@CapacitorPlugin(name = "LoxvltSecurity")
class LoxvltSecurityPlugin : Plugin() {

    private lateinit var keystoreManager: KeystoreManager
    private lateinit var biometricManager: BiometricManager
    private lateinit var clipboardHelper: ClipboardSecurityHelper

    override fun load() {
        keystoreManager = KeystoreManager(context)
        biometricManager = BiometricManager(context)
        clipboardHelper = ClipboardSecurityHelper(context)
    }

    companion object {
        private val SAFE_ALIAS_REGEX = Regex("^loxvlt_[a-zA-Z0-9_-]{1,80}$")
    }

    private fun requireValidAlias(call: PluginCall): String? {
        val alias = call.getString("alias")
        if (alias.isNullOrEmpty() || !SAFE_ALIAS_REGEX.matches(alias)) {
            call.reject("Invalid Keystore alias")
            return null
        }
        return alias
    }

    private fun encodeB64Url(bytes: ByteArray): String {
        return Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    }

    private fun decodeB64Url(str: String): ByteArray {
        return Base64.decode(str, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    }

    @PluginMethod
    fun getBiometricStatus(call: PluginCall) {
        val status = biometricManager.checkStatus()
        val res = JSObject().apply {
            put("available", status.available)
            put("strongBiometric", status.strongBiometric)
            put("hasDeviceCredential", status.hasDeviceCredential)
            put("hasStrongBox", keystoreManager.hasStrongBox())
            if (status.reason != null) put("reason", status.reason)
        }
        call.resolve(res)
    }

    @PluginMethod
    fun generateDeviceKey(call: PluginCall) {
        val alias = requireValidAlias(call) ?: return
        val requireBiometric = call.getBoolean("requireBiometric", true) ?: true
        try {
            val ok = keystoreManager.generateAesKey(alias, requireBiometric)
            call.resolve(JSObject().put("ok", ok))
        } catch (e: Exception) {
            call.reject("Failed to generate Android Keystore key: ${e.message}", e)
        }
    }

    @PluginMethod
    fun wrapDekWithKeystore(call: PluginCall) {
        val alias = requireValidAlias(call) ?: return
        val dekB64 = call.getString("dekBase64") ?: return call.reject("dekBase64 is required")
        val aadB64 = call.getString("aadBase64") ?: ""
        val title = call.getString("promptTitle") ?: "Protect Vault Key"
        val subtitle = call.getString("promptSubtitle") ?: "Authenticate to secure your vault key"
        val requireBio = call.getBoolean("requireBiometric", true) ?: true

        val performEncrypt: (Cipher) -> Unit = { cipher ->
            var dekBytes: ByteArray? = null
            var aadBytes: ByteArray? = null
            try {
                dekBytes = decodeB64Url(dekB64)
                aadBytes = if (aadB64.isNotEmpty()) decodeB64Url(aadB64) else ByteArray(0)
                if (aadBytes.isNotEmpty()) cipher.updateAAD(aadBytes)
                val ct = cipher.doFinal(dekBytes)
                val iv = cipher.iv
                call.resolve(
                    JSObject()
                        .put("ciphertext", encodeB64Url(ct))
                        .put("iv", encodeB64Url(iv))
                        .put("invalidated", false)
                )
            } catch (e: Exception) {
                call.reject("Keystore wrap failed: ${e.message}", e)
            } finally {
                dekBytes?.let { Arrays.fill(it, 0.toByte()) }
                aadBytes?.let { Arrays.fill(it, 0.toByte()) }
            }
        }

        try {
            val cipher = keystoreManager.initEncryptCipher(alias)
            if (requireBio) {
                val hostActivity = activity ?: return call.reject("Activity unavailable")
                biometricManager.authenticateWithCrypto(
                    activity = hostActivity,
                    cipher = cipher,
                    title = title,
                    subtitle = subtitle,
                    onSuccess = performEncrypt,
                    onCancelled = { call.reject("Authentication cancelled") },
                    onError = { msg -> call.reject(msg) }
                )
            } else {
                performEncrypt(cipher)
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            keystoreManager.deleteKey(alias)
            call.resolve(JSObject().put("ciphertext", "").put("iv", "").put("invalidated", true))
        } catch (e: Exception) {
            call.reject("Unable to initialize Keystore cipher: ${e.message}", e)
        }
    }

    @PluginMethod
    fun unwrapDekWithKeystore(call: PluginCall) {
        val alias = requireValidAlias(call) ?: return
        val ctB64 = call.getString("ciphertext") ?: return call.reject("ciphertext is required")
        val ivB64 = call.getString("iv") ?: return call.reject("iv is required")
        val aadB64 = call.getString("aadBase64") ?: ""
        val title = call.getString("promptTitle") ?: "Unlock LOXVLT"
        val subtitle = call.getString("promptSubtitle") ?: "Verify identity to unlock vault"
        val requireBio = call.getBoolean("requireBiometric", true) ?: true

        val performDecrypt: (Cipher) -> Unit = { cipher ->
            var ctBytes: ByteArray? = null
            var aadBytes: ByteArray? = null
            var plainBytes: ByteArray? = null
            try {
                ctBytes = decodeB64Url(ctB64)
                aadBytes = if (aadB64.isNotEmpty()) decodeB64Url(aadB64) else ByteArray(0)
                if (aadBytes.isNotEmpty()) cipher.updateAAD(aadBytes)
                plainBytes = cipher.doFinal(ctBytes)
                call.resolve(
                    JSObject()
                        .put("dekBase64", encodeB64Url(plainBytes))
                        .put("invalidated", false)
                        .put("cancelled", false)
                )
            } catch (e: Exception) {
                call.reject("Keystore unwrap failed: ${e.message}", e)
            } finally {
                plainBytes?.let { Arrays.fill(it, 0.toByte()) }
                ctBytes?.let { Arrays.fill(it, 0.toByte()) }
                aadBytes?.let { Arrays.fill(it, 0.toByte()) }
            }
        }

        try {
            val ivBytes = decodeB64Url(ivB64)
            val cipher = keystoreManager.initDecryptCipher(alias, ivBytes)
            Arrays.fill(ivBytes, 0.toByte())

            if (requireBio) {
                val hostActivity = activity ?: return call.reject("Activity unavailable")
                biometricManager.authenticateWithCrypto(
                    activity = hostActivity,
                    cipher = cipher,
                    title = title,
                    subtitle = subtitle,
                    onSuccess = performDecrypt,
                    onCancelled = {
                        call.resolve(
                            JSObject()
                                .put("dekBase64", "")
                                .put("cancelled", true)
                                .put("invalidated", false)
                        )
                    },
                    onError = { msg -> call.reject(msg) }
                )
            } else {
                performDecrypt(cipher)
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            keystoreManager.deleteKey(alias)
            call.resolve(
                JSObject()
                    .put("dekBase64", "")
                    .put("invalidated", true)
                    .put("cancelled", false)
            )
        } catch (e: Exception) {
            call.reject("Unable to initialize Keystore decrypt cipher: ${e.message}", e)
        }
    }

    @PluginMethod
    fun deleteDeviceKey(call: PluginCall) {
        val alias = requireValidAlias(call) ?: return
        keystoreManager.deleteKey(alias)
        call.resolve()
    }

    @PluginMethod
    fun generatePairingKeypair(call: PluginCall) {
        val alias = requireValidAlias(call) ?: return
        try {
            val spki = keystoreManager.generatePairingKeyPair(alias)
            call.resolve(JSObject().put("publicKeySpki", encodeB64Url(spki)))
        } catch (e: Exception) {
            call.reject("Pairing keypair error: ${e.message}", e)
        }
    }

    @PluginMethod
    fun derivePairingSecret(call: PluginCall) {
        // Disabled intentionally so raw ECDH shared secrets never cross the JS bridge.
        call.reject("Raw ECDH secret export is disabled. Use unwrapPairingEnvelope instead.")
    }

    @PluginMethod
    fun unwrapPairingEnvelope(call: PluginCall) {
        val alias = requireValidAlias(call) ?: return
        val peerB64 = call.getString("peerPublicKeySpki")
            ?: return call.reject("peerPublicKeySpki is required")
        val saltB64 = call.getString("saltBase64") ?: return call.reject("saltBase64 is required")
        val infoStr = call.getString("info") ?: "loxvlt:device-pairing:v1"
        val aadB64 = call.getString("aadBase64") ?: ""
        val ctB64 = call.getString("ciphertext") ?: return call.reject("ciphertext is required")
        val ivB64 = call.getString("iv") ?: return call.reject("iv is required")

        var peerBytes: ByteArray? = null
        var saltBytes: ByteArray? = null
        var aadBytes: ByteArray? = null
        var ctBytes: ByteArray? = null
        var ivBytes: ByteArray? = null
        var infoBytes: ByteArray? = null
        var dekBytes: ByteArray? = null
        try {
            peerBytes = decodeB64Url(peerB64)
            saltBytes = decodeB64Url(saltB64)
            aadBytes = if (aadB64.isNotEmpty()) decodeB64Url(aadB64) else ByteArray(0)
            ctBytes = decodeB64Url(ctB64)
            ivBytes = decodeB64Url(ivB64)
            infoBytes = infoStr.toByteArray(Charsets.UTF_8)
            dekBytes = keystoreManager.unwrapPairingEnvelope(
                alias = alias,
                peerPublicSpki = peerBytes,
                salt = saltBytes,
                info = infoBytes,
                aad = aadBytes,
                ciphertextWithTag = ctBytes,
                iv = ivBytes
            )
            // Delete ephemeral pairing key immediately after unwrap
            keystoreManager.deleteKey(alias)
            call.resolve(JSObject().put("dekBase64", encodeB64Url(dekBytes)))
        } catch (e: Exception) {
            call.reject("Native pairing unwrap failed: ${e.message}", e)
        } finally {
            peerBytes?.let { Arrays.fill(it, 0.toByte()) }
            saltBytes?.let { Arrays.fill(it, 0.toByte()) }
            aadBytes?.let { Arrays.fill(it, 0.toByte()) }
            ctBytes?.let { Arrays.fill(it, 0.toByte()) }
            ivBytes?.let { Arrays.fill(it, 0.toByte()) }
            infoBytes?.let { Arrays.fill(it, 0.toByte()) }
            dekBytes?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    @PluginMethod
    fun setSecureScreen(call: PluginCall) {
        val enabled = call.getBoolean("enabled", true) ?: true
        val hostActivity = activity ?: return call.reject("Activity unavailable")
        hostActivity.runOnUiThread {
            if (enabled) {
                hostActivity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            } else {
                hostActivity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
            call.resolve()
        }
    }

    @PluginMethod
    fun copySensitiveText(call: PluginCall) {
        val text = call.getString("text") ?: ""
        val clearSec = (call.getInt("clearAfterSeconds", 30) ?: 30).coerceIn(0, 600)
        val hostActivity = activity ?: return call.reject("Activity unavailable")
        hostActivity.runOnUiThread {
            clipboardHelper.copySensitive(text, clearSec)
            call.resolve()
        }
    }

    @PluginMethod
    fun clearClipboard(call: PluginCall) {
        val hostActivity = activity ?: return call.reject("Activity unavailable")
        hostActivity.runOnUiThread {
            clipboardHelper.clearClipboard()
            call.resolve()
        }
    }

    @PluginMethod
    fun getDeviceName(call: PluginCall) {
        val name = "${Build.MANUFACTURER} ${Build.MODEL}".trim()
        call.resolve(JSObject().put("name", if (name.isNotEmpty()) name else "Android Device"))
    }
}
