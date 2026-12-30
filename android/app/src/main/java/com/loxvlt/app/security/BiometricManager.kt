package com.loxvlt.app.security

import android.content.Context
import androidx.biometric.BiometricManager as AndroidXBiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import javax.crypto.Cipher

/**
 * AndroidX BiometricPrompt wrapper bound to a hardware Keystore CryptoObject.
 */
class BiometricManager(private val context: Context) {

    data class Status(
        val available: Boolean,
        val strongBiometric: Boolean,
        val hasDeviceCredential: Boolean,
        val reason: String? = null
    )

    fun checkStatus(): Status {
        val mgr = AndroidXBiometricManager.from(context)
        val strongRes = mgr.canAuthenticate(AndroidXBiometricManager.Authenticators.BIOMETRIC_STRONG)
        val credRes = mgr.canAuthenticate(AndroidXBiometricManager.Authenticators.DEVICE_CREDENTIAL)

        val strongOk = strongRes == AndroidXBiometricManager.BIOMETRIC_SUCCESS
        val credOk = credRes == AndroidXBiometricManager.BIOMETRIC_SUCCESS

        val reason = when (strongRes) {
            AndroidXBiometricManager.BIOMETRIC_SUCCESS -> null
            AndroidXBiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> "No biometric hardware detected."
            AndroidXBiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> "Biometric sensor unavailable."
            AndroidXBiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> "No strong biometric enrolled."
            else -> "Strong biometric authentication unavailable."
        }

        return Status(
            available = strongOk,
            strongBiometric = strongOk,
            hasDeviceCredential = credOk,
            reason = reason
        )
    }

    fun authenticateWithCrypto(
        activity: FragmentActivity,
        cipher: Cipher,
        title: String,
        subtitle: String,
        onSuccess: (Cipher) -> Unit,
        onCancelled: () -> Unit,
        onError: (String) -> Unit
    ) {
        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher
                    if (authedCipher != null) {
                        onSuccess(authedCipher)
                    } else {
                        onError("Authenticated CryptoObject was missing.")
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
                        errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
                        errorCode == BiometricPrompt.ERROR_CANCELED
                    ) {
                        onCancelled()
                    } else {
                        val message = when (errorCode) {
                            BiometricPrompt.ERROR_LOCKOUT ->
                                "Too many biometric attempts. Wait 30 seconds or use your Master Password."
                            BiometricPrompt.ERROR_LOCKOUT_PERMANENT ->
                                "Biometrics locked by Android. Unlock with your Master Password."
                            BiometricPrompt.ERROR_NO_BIOMETRICS ->
                                "No fingerprint or strong biometric enrolled in Android Settings."
                            BiometricPrompt.ERROR_HW_NOT_PRESENT ->
                                "No biometric sensor detected on this device."
                            BiometricPrompt.ERROR_HW_UNAVAILABLE ->
                                "Biometric sensor is temporarily unavailable."
                            else -> errString.toString()
                        }
                        onError(message)
                    }
                }

                override fun onAuthenticationFailed() {
                    // System keeps prompt open for retry until lockout
                }
            }
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText("Use Master Password")
            .setAllowedAuthenticators(AndroidXBiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        activity.runOnUiThread {
            prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
        }
    }
}
