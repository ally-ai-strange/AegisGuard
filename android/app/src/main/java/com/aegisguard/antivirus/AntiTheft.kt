package com.aegisguard.antivirus

import android.Manifest
import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationManager
import android.media.AudioAttributes
import android.media.AudioManager
import android.media.MediaPlayer
import android.media.RingtoneManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.UserHandle
import android.provider.Telephony
import android.telephony.SmsManager

/**
 * Anti-theft by SMS. From any phone, text:   AEGIS <PIN> LOCATE | LOCK | ALARM | WIPE
 *  LOCATE replies with a map link, LOCK locks the screen, ALARM rings at full volume for 60 s,
 *  WIPE factory-resets (only if remote wipe was enabled in AegisGuard).
 */
object AntiTheft {
    fun admin(ctx: Context) = ComponentName(ctx, AdminReceiver::class.java)
    fun isAdmin(ctx: Context) = (ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager).isAdminActive(admin(ctx))

    @Suppress("DEPRECATION")
    fun sms(ctx: Context, to: String, text: String) {
        if (to.isBlank() || ctx.checkSelfPermission(Manifest.permission.SEND_SMS) != PackageManager.PERMISSION_GRANTED) return
        runCatching {
            val mgr = if (Build.VERSION.SDK_INT >= 31) ctx.getSystemService(SmsManager::class.java) else SmsManager.getDefault()
            mgr.sendMultipartTextMessage(to, null, mgr.divideMessage(text), null, null)
        }
    }

    @Suppress("MissingPermission", "DEPRECATION")
    fun location(ctx: Context, cb: (Location?) -> Unit) {
        val lm = ctx.getSystemService(LocationManager::class.java)
        if (ctx.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) { cb(null); return }
        val last = listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER, LocationManager.PASSIVE_PROVIDER)
            .mapNotNull { runCatching { lm.getLastKnownLocation(it) }.getOrNull() }.maxByOrNull { it.time }
        cb(last)
        if (Build.VERSION.SDK_INT >= 30) {
            val provider = if (lm.isProviderEnabled(LocationManager.GPS_PROVIDER)) LocationManager.GPS_PROVIDER else LocationManager.NETWORK_PROVIDER
            runCatching { lm.getCurrentLocation(provider, null, ctx.mainExecutor) { loc -> if (loc != null) cb(loc) } }
        }
    }

    fun mapLink(l: Location) = "https://maps.google.com/?q=${l.latitude},${l.longitude} (±${l.accuracy.toInt()} m)"

    fun alarm(ctx: Context) {
        val am = ctx.getSystemService(AudioManager::class.java)
        am.setStreamVolume(AudioManager.STREAM_ALARM, am.getStreamMaxVolume(AudioManager.STREAM_ALARM), 0)
        val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM) ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
        val mp = MediaPlayer()
        runCatching {
            mp.setAudioAttributes(AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ALARM).build())
            mp.setDataSource(ctx, uri); mp.isLooping = true; mp.prepare(); mp.start()
            Handler(Looper.getMainLooper()).postDelayed({ runCatching { mp.stop(); mp.release() } }, 60_000)
        }
    }

    fun handleCommand(ctx: Context, from: String, body: String) {
        if (!Store.bool(ctx, "antitheft")) return
        val p = body.trim().split(Regex("\\s+"))
        if (p.size < 3 || !p[0].equals("AEGIS", true)) return
        if (!Store.hasPin(ctx) || !Store.checkPin(ctx, p[1])) { Store.log(ctx, "Anti-theft: wrong PIN from $from"); return }
        val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        Store.log(ctx, "Anti-theft command ${p[2].uppercase()} from $from")
        when (p[2].uppercase()) {
            "LOCATE" -> location(ctx) { l -> sms(ctx, from, if (l != null) "AegisGuard: phone location ${mapLink(l)}" else "AegisGuard: location unavailable (turn on location permission)") }
            "LOCK" -> { if (isAdmin(ctx)) dpm.lockNow(); sms(ctx, from, if (isAdmin(ctx)) "AegisGuard: phone locked" else "AegisGuard: device admin not enabled") }
            "ALARM" -> { alarm(ctx); sms(ctx, from, "AegisGuard: alarm ringing for 60 seconds") }
            "WIPE" -> if (Store.bool(ctx, "allow_wipe") && isAdmin(ctx)) { sms(ctx, from, "AegisGuard: wiping phone now"); dpm.wipeData(0) }
                      else sms(ctx, from, "AegisGuard: remote wipe is not enabled")
            else -> sms(ctx, from, "AegisGuard commands: LOCATE, LOCK, ALARM, WIPE")
        }
    }
}

class SmsCommandReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
        val msgs = Telephony.Sms.Intents.getMessagesFromIntent(intent) ?: return
        val from = msgs.firstOrNull()?.originatingAddress ?: return
        val body = msgs.joinToString("") { it.messageBody ?: "" }
        if (body.trim().startsWith("AEGIS", ignoreCase = true)) AntiTheft.handleCommand(context, from, body)
    }
}

/** Device admin: remote lock/wipe, failed-unlock alerts and uninstall protection (admin must be disabled first). */
class AdminReceiver : DeviceAdminReceiver() {
    override fun onDisableRequested(context: Context, intent: Intent): CharSequence =
        "Disabling AegisGuard device protection turns off anti-theft and lets apps uninstall AegisGuard."

    override fun onDisabled(context: Context, intent: Intent) {
        Store.log(context, "SELF-PROTECTION: device admin was disabled")
        AntiTheft.sms(context, Store.str(context, "trusted_number"), "AegisGuard alert: device protection was disabled on your phone.")
    }

    override fun onPasswordFailed(context: Context, intent: Intent, user: UserHandle) {
        val n = Store.str(context, "failed_unlocks", "0").toInt() + 1
        Store.setStr(context, "failed_unlocks", n.toString())
        Store.log(context, "Failed screen unlock attempt #$n")
        if (n % 3 == 0) {
            val to = Store.str(context, "trusted_number")
            AntiTheft.location(context) { l ->
                AntiTheft.sms(context, to, "AegisGuard: $n failed unlock attempts on your phone." + (l?.let { " Location: " + AntiTheft.mapLink(it) } ?: ""))
            }
        }
    }

    override fun onPasswordSucceeded(context: Context, intent: Intent, user: UserHandle) {
        Store.setStr(context, "failed_unlocks", "0")
    }
}
