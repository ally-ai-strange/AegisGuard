package com.aegisguard.antivirus

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.FileObserver
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import java.io.File

/**
 * Real-time protection:
 *  - scans every newly installed / updated app the moment it lands
 *  - watches Download, Documents, Bluetooth and messenger folders and scans new files
 *  - runs a background app scan every 24 hours
 */
class ProtectionService : Service() {
    private lateinit var worker: Handler
    private val observers = mutableListOf<FileObserver>()
    private var pkgReceiver: BroadcastReceiver? = null

    companion object {
        const val CH_STATUS = "status"
        const val CH_ALERT = "alerts"
        private const val DAY = 24L * 60 * 60 * 1000

        fun start(ctx: Context) {
            val i = Intent(ctx, ProtectionService::class.java)
            if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i) else ctx.startService(i)
        }
        fun stop(ctx: Context) = ctx.stopService(Intent(ctx, ProtectionService::class.java))

        fun channels(ctx: Context) {
            val nm = ctx.getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel(CH_STATUS, "Protection status", NotificationManager.IMPORTANCE_MIN))
            nm.createNotificationChannel(NotificationChannel(CH_ALERT, "Threat alerts", NotificationManager.IMPORTANCE_HIGH))
        }

        fun alert(ctx: Context, d: Detection) {
            channels(ctx)
            val open = PendingIntent.getActivity(ctx, 0, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            val b = Notification.Builder(ctx, CH_ALERT)
                .setSmallIcon(R.drawable.ic_notify)
                .setContentTitle(if (d.verdict == Verdict.MALICIOUS) "Threat detected: ${d.label}" else "Risky item: ${d.label}")
                .setContentText(d.threat)
                .setStyle(Notification.BigTextStyle().bigText("${d.threat}\n${d.reasons.joinToString("\n")}"))
                .setContentIntent(open).setAutoCancel(true)
            if (d.isApp) {
                val un = PendingIntent.getActivity(ctx, d.target.hashCode(),
                    Intent(Intent.ACTION_DELETE, Uri.parse("package:${d.target}")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                    PendingIntent.FLAG_IMMUTABLE)
                b.addAction(Notification.Action.Builder(null as android.graphics.drawable.Icon?, "Uninstall", un).build())
            }
            ctx.getSystemService(NotificationManager::class.java).notify(d.target.hashCode(), b.build())
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        channels(this)
        val n = Notification.Builder(this, CH_STATUS)
            .setSmallIcon(R.drawable.ic_notify)
            .setContentTitle("AegisGuard is protecting this device")
            .setContentText("Real-time scanning of new apps and downloads")
            .setContentIntent(PendingIntent.getActivity(this, 1, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))
            .setOngoing(true).build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(1, n)

        val t = HandlerThread("aegis-rt").apply { start() }
        worker = Handler(t.looper)
        worker.post { Definitions.load(this) }

        // New / updated apps
        pkgReceiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                val pkg = i.data?.schemeSpecificPart ?: return
                worker.postDelayed({ scanApp(pkg) }, 1500)
            }
        }
        val f = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED); addAction(Intent.ACTION_PACKAGE_REPLACED); addDataScheme("package")
        }
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(pkgReceiver, f, Context.RECEIVER_EXPORTED) else registerReceiver(pkgReceiver, f)

        startFileWatchers()
        startRansomwareWatch()
        worker.postDelayed(object : Runnable {
            override fun run() { periodicScan(); worker.postDelayed(this, DAY) }
        }, DAY)
        Store.log(this, "Real-time protection started")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int) = START_STICKY

    private fun scanApp(pkg: String) {
        val d = runCatching { AppScanner(this).scanPackage(pkg, deep = true, cloud = true) }.getOrNull() ?: return
        Store.addThreat(d); alert(this, d)
        Store.log(this, "REAL-TIME: ${d.verdict} ${d.threat} in app ${d.target}")
    }

    private fun scanPath(path: String) {
        val file = File(path)
        if (!file.isFile) return
        val d = runCatching { FileScanner(this).scanFile(file) }.getOrNull() ?: return
        if (d.verdict == Verdict.MALICIOUS && Quarantine.quarantine(this, path, d.threat)) {
            Store.log(this, "REAL-TIME: blocked and quarantined $path (${d.threat})")
            alert(this, d.copy(threat = d.threat + " — quarantined"))
        } else {
            Store.addThreat(d); alert(this, d)
            Store.log(this, "REAL-TIME: ${d.verdict} ${d.threat} in $path")
        }
    }

    private fun startFileWatchers() {
        val root = Environment.getExternalStorageDirectory()
        val dirs = listOf("Download", "Documents", "Bluetooth", "Download/Telegram", "Telegram/Telegram Documents",
            "Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents", "Android/media/org.telegram.messenger/Telegram/Telegram Documents")
            .map { File(root, it) }.filter { it.isDirectory }
        val mask = FileObserver.CLOSE_WRITE or FileObserver.MOVED_TO
        for (dir in dirs) {
            val obs = if (Build.VERSION.SDK_INT >= 29) {
                object : FileObserver(dir, mask) {
                    override fun onEvent(event: Int, p: String?) { if (p != null) worker.postDelayed({ scanPath(File(dir, p).absolutePath) }, 800) }
                }
            } else {
                @Suppress("DEPRECATION")
                object : FileObserver(dir.absolutePath, mask) {
                    override fun onEvent(event: Int, p: String?) { if (p != null) worker.postDelayed({ scanPath(File(dir, p).absolutePath) }, 800) }
                }
            }
            obs.startWatching(); observers += obs
        }
    }

    // ---- Ransomware early warning: bursts of file rewrites in personal folders
    private val burst = java.util.concurrent.ConcurrentLinkedQueue<Long>()
    @Volatile private var lastRansomAlert = 0L

    private fun startRansomwareWatch() {
        val root = Environment.getExternalStorageDirectory()
        val dirs = listOf("Documents", "Pictures", "DCIM/Camera", "Download", "Music", "Movies").map { File(root, it) }.filter { it.isDirectory }
        val mask = FileObserver.MODIFY or FileObserver.MOVED_TO or FileObserver.MOVED_FROM or FileObserver.DELETE
        for (dir in dirs) {
            val obs = if (Build.VERSION.SDK_INT >= 29) object : FileObserver(dir, mask) {
                override fun onEvent(event: Int, p: String?) { onFileChurn() }
            } else @Suppress("DEPRECATION") object : FileObserver(dir.absolutePath, mask) {
                override fun onEvent(event: Int, p: String?) { onFileChurn() }
            }
            obs.startWatching(); observers += obs
        }
    }

    private fun onFileChurn() {
        val now = System.currentTimeMillis()
        burst.add(now)
        while (burst.peek()?.let { now - it > 15_000 } == true) burst.poll()
        if (burst.size > 150 && now - lastRansomAlert > 10 * 60_000) {
            lastRansomAlert = now
            val pm = packageManager
            @Suppress("DEPRECATION")
            val recent = pm.getInstalledPackages(0).filter { now - it.firstInstallTime < 48L * 3600_000 && it.packageName != packageName }
                .joinToString { runCatching { pm.getApplicationLabel(pm.getApplicationInfo(it.packageName, 0)).toString() }.getOrDefault(it.packageName) }
            val d = Detection("ransomware-alert", "Mass file changes", false, Verdict.SUSPICIOUS, "Ransom.Behavior.MassModification", "behavior", 70,
                listOf("${burst.size} files changed in 15 seconds in your personal folders",
                       if (recent.isNotEmpty()) "apps installed in the last 48 h: $recent" else "no recently installed apps"))
            Store.addThreat(d); alert(this, d)
            Store.log(this, "RANSOMWARE WARNING: ${burst.size} file changes in 15 s")
        }
    }

    private fun periodicScan() {
        var found = 0
        AppScanner(this).scanAll(false, { _, _, _ -> }) { Store.addThreat(it); alert(this, it); found++ }
        Store.setLastScan(this, Store.now() + " (scheduled) · " + if (found > 0) "$found threats" else "clean")
        Store.log(this, "Scheduled app scan finished: $found threats")
    }

    override fun onDestroy() {
        observers.forEach { it.stopWatching() }
        pkgReceiver?.let { runCatching { unregisterReceiver(it) } }
        worker.looper.quitSafely()
        Store.log(this, "Real-time protection stopped")
        super.onDestroy()
    }
}
