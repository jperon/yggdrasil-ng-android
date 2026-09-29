package eu.neilalexander.yggdrasil

import android.content.Context
import android.content.Intent
import android.util.Log

/**
 * startService() throws BackgroundServiceStartNotAllowedException (an
 * IllegalStateException) when Android deems the app in the background, e.g.
 * an activity resumed while the screen is off. Callers from the UI must not
 * crash the app for that: log and let the next resume retry.
 */
fun startServiceSafely(context: Context, intent: Intent): Boolean {
    return try {
        context.startService(intent)
        true
    } catch (e: IllegalStateException) {
        Log.w("ServiceStarter", "cannot start ${intent.component?.shortClassName} (${intent.action}) now: ${e.message}")
        false
    }
}
