package com.aegisguard.antivirus

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Restarts real-time protection after a reboot or app update. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (Store.realtime(context)) runCatching { ProtectionService.start(context) }
    }
}
