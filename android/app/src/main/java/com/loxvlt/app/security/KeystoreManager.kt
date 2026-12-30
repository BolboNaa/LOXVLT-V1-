package com.loxvlt.app.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed Android Keystore key management.
 * Secret and private key material NEVER leaves the TEE / StrongBox.
 */
class KeystoreManager(private val context: Context) {

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
    }

    private fun keyStore(): KeyStore {
        return KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
    }

    fun hasStrongBox(): Boolean {
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
    }

    fun generateAesKey(alias: String, requireBiometric: Boolean): Boolean {
        deleteKey(alias)
        val tryCreate: (Boolean) -> Boolean = { useStrongBox ->
            val builder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)

            if (requireBiometric) {
                builder.setUserAuthenticationRequired(true)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    builder.setInvalidatedByBiometricEnrollment(true)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    builder.setUserAuthenticationParameters(
                        0,
                        KeyProperties.AUTH_BIOMETRIC_STRONG
                    )
                } else {
                    @Suppress("DEPRECATION")
                    builder.setUserAuthenticationValidityDurationSeconds(-1)
                }
            }

            if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true)
            }

            val keyGenerator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                KEYSTORE_PROVIDER
            )
            keyGenerator.init(builder.build())
            keyGenerator.generateKey()
            true
        }

        return try {
            if (hasStrongBox()) tryCreate(true) else tryCreate(false)
        } catch (_: StrongBoxUnavailableException) {
            tryCreate(false)
        } catch (e: Exception) {
            if (hasStrongBox()) {
                tryCreate(false)
            } else {
                throw e
            }
        }
    }

    fun getSecretKey(alias: String): SecretKey? {
        val ks = keyStore()
        return if (ks.containsAlias(alias)) ks.getKey(alias, null) as? SecretKey else null
    }

    @Throws(KeyPermanentlyInvalidatedException::class)
    fun initEncryptCipher(alias: String): Cipher {
        val key = getSecretKey(alias)
            ?: throw IllegalStateException("Keystore alias not found: $alias")
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        return cipher
    }

    @Throws(KeyPermanentlyInvalidatedException::class)
    fun initDecryptCipher(alias: String, iv: ByteArray): Cipher {
        val key = getSecretKey(alias)
            ?: throw IllegalStateException("Keystore alias not found: $alias")
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        val spec = GCMParameterSpec(GCM_TAG_BITS, iv)
        cipher.init(Cipher.DECRYPT_MODE, key, spec)
        return cipher
    }

    fun deleteKey(alias: String) {
        val ks = keyStore()
        if (ks.containsAlias(alias)) {
            ks.deleteEntry(alias)
        }
    }

    /**
     * Generates a non-exportable ECDH P-256 pairing keypair inside Android Keystore (API 31+).
     * Returns the SPKI-encoded public key bytes.
     */
    fun generatePairingKeyPair(alias: String): ByteArray {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            throw UnsupportedOperationException(
                "Hardware-backed Keystore ECDH requires Android 12 (API 31) or higher."
            )
        }
        deleteKey(alias)
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_AGREE_KEY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build()

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE_PROVIDER)
        kpg.initialize(spec)
        val pair = kpg.generateKeyPair()
        return pair.public.encoded
    }

    /**
     * Performs ECDH P-256 agreement, RFC 5869 HKDF-SHA256, and AES-256-GCM unwrap
     * strictly inside native Kotlin so the raw ECDH shared secret and wrap key
     * NEVER cross the Capacitor JavaScript bridge.
     */
    fun unwrapPairingEnvelope(
        alias: String,
        peerPublicSpki: ByteArray,
        salt: ByteArray,
        info: ByteArray,
        aad: ByteArray,
        ciphertextWithTag: ByteArray,
        iv: ByteArray
    ): ByteArray {
        val sharedSecret = derivePairingSharedSecret(alias, peerPublicSpki)
        val wrapKeyBytes = hkdfSha256(sharedSecret, salt, info, 32)
        java.util.Arrays.fill(sharedSecret, 0.toByte())
        return try {
            val secretKey = javax.crypto.spec.SecretKeySpec(wrapKeyBytes, "AES")
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            if (aad.isNotEmpty()) cipher.updateAAD(aad)
            cipher.doFinal(ciphertextWithTag)
        } finally {
            java.util.Arrays.fill(wrapKeyBytes, 0.toByte())
        }
    }

    private fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val mac = javax.crypto.Mac.getInstance("HmacSHA256")
        val actualSalt = if (salt.isNotEmpty()) salt else ByteArray(32)
        mac.init(javax.crypto.spec.SecretKeySpec(actualSalt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)
        return try {
            val out = ByteArray(length)
            var t = ByteArray(0)
            var offset = 0
            var counter: Byte = 1
            while (offset < length) {
                mac.init(javax.crypto.spec.SecretKeySpec(prk, "HmacSHA256"))
                mac.update(t)
                mac.update(info)
                mac.update(counter)
                val next = mac.doFinal()
                java.util.Arrays.fill(t, 0.toByte())
                t = next
                val copyLen = minOf(t.size, length - offset)
                System.arraycopy(t, 0, out, offset, copyLen)
                offset += copyLen
                counter++
            }
            java.util.Arrays.fill(t, 0.toByte())
            out
        } finally {
            java.util.Arrays.fill(prk, 0.toByte())
        }
    }

    fun derivePairingSharedSecret(alias: String, peerPublicSpki: ByteArray): ByteArray {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            throw UnsupportedOperationException("Keystore ECDH requires Android 12 (API 31+).")
        }
        val ks = keyStore()
        val privateKey = ks.getKey(alias, null)
            ?: throw IllegalStateException("Pairing key alias not found.")
        val peerKey = KeyFactory.getInstance("EC")
            .generatePublic(X509EncodedKeySpec(peerPublicSpki))
        val ka = KeyAgreement.getInstance("ECDH", KEYSTORE_PROVIDER)
        ka.init(privateKey)
        ka.doPhase(peerKey, true)
        return ka.generateSecret()
    }
}
