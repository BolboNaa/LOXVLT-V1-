package com.loxvlt.app.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import java.security.MessageDigest
import java.util.Arrays

/**
 * Privacy-hardened clipboard helper:
 *  - Sets EXTRA_IS_SENSITIVE on Android 13+ (hides copied password from clipboard preview popup)
 *  - Stores only a SHA-256 digest of the copied value in memory and clears the clipboard only
 *    if the same secret is still present (avoiding wiping unrelated copies).
 */
class ClipboardSecurityHelper(private val context: Context) {

    private val handler = Handler(Looper.getMainLooper())
    private var clearRunnable: Runnable? = null
    private var lastCopiedHash: ByteArray? = null

    private fun sha256(text: String): ByteArray {
        val bytes = text.toByteArray(Charsets.UTF_8)
        return try {
            MessageDigest.getInstance("SHA-256").digest(bytes)
        } finally {
            Arrays.fill(bytes, 0.toByte())
        }
    }

    fun copySensitive(text: String, clearAfterSeconds: Int) {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("LOXVLT", text)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)
        lastCopiedHash?.let { Arrays.fill(it, 0.toByte()) }
        lastCopiedHash = sha256(text)

        cancelScheduledClear()
        if (clearAfterSeconds > 0) {
            val runnable = Runnable { clearClipboardIfUnchanged() }
            clearRunnable = runnable
            handler.postDelayed(runnable, clearAfterSeconds * 1000L)
        }
    }

    fun clearClipboardIfUnchanged() {
        cancelScheduledClear()
        val expected = lastCopiedHash ?: return
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val currentText = clipboard.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
        if (currentText != null) {
            val currentHash = sha256(currentText)
            val matches = MessageDigest.isEqual(expected, currentHash)
            Arrays.fill(currentHash, 0.toByte())
            if (matches) {
                wipePrimaryClip(clipboard)
            }
        }
        Arrays.fill(expected, 0.toByte())
        lastCopiedHash = null
    }

    fun clearClipboard() {
        cancelScheduledClear()
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        wipePrimaryClip(clipboard)
        lastCopiedHash?.let { Arrays.fill(it, 0.toByte()) }
        lastCopiedHash = null
    }

    private fun wipePrimaryClip(clipboard: ClipboardManager) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            clipboard.clearPrimaryClip()
        } else {
            clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }

    private fun cancelScheduledClear() {
        clearRunnable?.let { handler.removeCallbacks(it) }
        clearRunnable = null
    }
}
