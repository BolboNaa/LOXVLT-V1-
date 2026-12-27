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
        val alias = call.getString("alias") ?: return call.reject("alias is required")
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
        val alias = call.getString("alias") ?: return call.reject("alias is required")
        val dekB64 = call.getString("dekBase64") ?: return call.reject("dekBase64 is required")
        val aadB64 = call.getString("aadBase64") ?: ""
        val title = call.getString("promptTitle") ?: "Protect Vault Key"
        val subtitle = call.getString("promptSubtitle") ?: "Authenticate to secure your vault key"
        val requireBio = call.getBoolean("requireBiometric", true) ?: true

        val performEncrypt: (Cipher) -> Unit = { cipher ->
            val dekBytes = decodeB64Url(dekB64)
            val aadBytes = if (aadB64.isNotEmpty()) decodeB64Url(aadB64) else ByteArray(0)
            try {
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
                Arrays.fill(dekBytes, 0.toByte())
                Arrays.fill(aadBytes, 0.toByte())
            }
        }

        try {
            val cipher = keystoreManager.initEncryptCipher(alias)
            if (requireBio) {
                biometricManager.authenticateWithCrypto(
                    activity = activity,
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
        val alias = call.getString("alias") ?: return call.reject("alias is required")
        val ctB64 = call.getString("ciphertext") ?: return call.reject("ciphertext is required")
        val ivB64 = call.getString("iv") ?: return call.reject("iv is required")
        val aadB64 = call.getString("aadBase64") ?: ""
        val title = call.getString("promptTitle") ?: "Unlock LOXVLT"
        val subtitle = call.getString("promptSubtitle") ?: "Verify identity to unlock vault"
        val requireBio = call.getBoolean("requireBiometric", true) ?: true

        val performDecrypt: (Cipher) -> Unit = { cipher ->
            val ctBytes = decodeB64Url(ctB64)
            val aadBytes = if (aadB64.isNotEmpty()) decodeB64Url(aadB64) else ByteArray(0)
            var plainBytes: ByteArray? = null
            try {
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
                Arrays.fill(ctBytes, 0.toByte())
                Arrays.fill(aadBytes, 0.toByte())
            }
        }

        try {
            val ivBytes = decodeB64Url(ivB64)
            val cipher = keystoreManager.initDecryptCipher(alias, ivBytes)
            Arrays.fill(ivBytes, 0.toByte())

            if (requireBio) {
                biometricManager.authenticateWithCrypto(
                    activity = activity,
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
        val alias = call.getString("alias") ?: return call.reject("alias is required")
        keystoreManager.deleteKey(alias)
        call.resolve()
    }

    @PluginMethod
    fun generatePairingKeypair(call: PluginCall) {
        val alias = call.getString("alias") ?: return call.reject("alias is required")
        try {
            val spki = keystoreManager.generatePairingKeyPair(alias)
            call.resolve(JSObject().put("publicKeySpki", encodeB64Url(spki)))
        } catch (e: Exception) {
            call.reject("Pairing keypair error: ${e.message}", e)
        }
    }

    @PluginMethod
    fun derivePairingSecret(call: PluginCall) {
        val alias = call.getString("alias") ?: return call.reject("alias is required")
        val peerB64 = call.getString("peerPublicKeySpki")
            ?: return call.reject("peerPublicKeySpki is required")
        var secret: ByteArray? = null
        try {
            val peerBytes = decodeB64Url(peerB64)
            secret = keystoreManager.derivePairingSharedSecret(alias, peerBytes)
            call.resolve(JSObject().put("secretBase64", encodeB64Url(secret)))
        } catch (e: Exception) {
            call.reject("ECDH agreement failed: ${e.message}", e)
        } finally {
            secret?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    @PluginMethod
    fun setSecureScreen(call: PluginCall) {
        val enabled = call.getBoolean("enabled", true) ?: true
        activity.runOnUiThread {
            if (enabled) {
                activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            } else {
                activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
            call.resolve()
        }
    }

    @PluginMethod
    fun copySensitiveText(call: PluginCall) {
        val text = call.getString("text") ?: ""
        val clearSec = call.getInt("clearAfterSeconds", 30) ?: 30
        activity.runOnUiThread {
            clipboardHelper.copySensitive(text, clearSec)
            call.resolve()
        }
    }

    @PluginMethod
    fun clearClipboard(call: PluginCall) {
        activity.runOnUiThread {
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
