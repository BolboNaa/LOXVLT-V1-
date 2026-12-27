package com.loxvlt.app.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle

/**
 * Privacy-hardened clipboard helper:
 *  - Sets EXTRA_IS_SENSITIVE on Android 13+ (hides copied password from clipboard preview popup)
 *  - Automatically clears clipboard after configured interval
 */
class ClipboardSecurityHelper(private val context: Context) {

    private val handler = Handler(Looper.getMainLooper())
    private var clearRunnable: Runnable? = null

    fun copySensitive(text: String, clearAfterSeconds: Int) {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("LOXVLT", text)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)

        cancelScheduledClear()
        if (clearAfterSeconds > 0) {
            val runnable = Runnable { clearClipboard() }
            clearRunnable = runnable
            handler.postDelayed(runnable, clearAfterSeconds * 1000L)
        }
    }

    fun clearClipboard() {
        cancelScheduledClear()
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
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
