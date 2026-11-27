package com.aegisguard.antivirus

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.Settings
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : Activity() {
    private val bg = Color.parseColor("#0F1720")
    private val card = Color.parseColor("#1D2B3A")
    private val fg = Color.parseColor("#E6EDF3")
    private val muted = Color.parseColor("#8AA0B4")
    private val accent = Color.parseColor("#2F81F7")
    private val ok = Color.parseColor("#2EA043")
    private val warn = Color.parseColor("#D29922")
    private val bad = Color.parseColor("#F85149")

    private lateinit var status: TextView
    private lateinit var stats: TextView
    private lateinit var progressText: TextView
    private lateinit var progress: ProgressBar
    private lateinit var threatList: LinearLayout
    private lateinit var permBtn: Button
    private lateinit var rtSwitch: Switch
    private lateinit var webSwitch: Switch
    private lateinit var tools: Tools
    private lateinit var scanButtons: List<Button>
    private lateinit var stopBtn: Button
    private var cancel = AtomicBoolean(false)
    @Volatile private var scanning = false
    private val refresher: () -> Unit = { runOnUiThread { renderThreats(); renderStatus() } }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    private fun rounded(color: Int, r: Int = 14) = GradientDrawable().apply { setColor(color); cornerRadius = dp(r).toFloat() }

    private fun text(s: String, size: Float = 14f, color: Int = fg, bold: Boolean = false) = TextView(this).apply {
        text = s; textSize = size; setTextColor(color); if (bold) typeface = Typeface.DEFAULT_BOLD
    }

    private fun button(label: String, primary: Boolean = false, onClick: () -> Unit) = Button(this).apply {
        text = label; isAllCaps = false; setTextColor(Color.WHITE); textSize = 14f
        background = rounded(if (primary) accent else card, 10)
        setOnClickListener { onClick() }
        layoutParams = LinearLayout.LayoutParams(0, dp(48), 1f).apply { setMargins(dp(4), dp(4), dp(4), dp(4)) }
    }

    private fun row(vararg views: View) = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; views.forEach { addView(it) } }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = bg
        tools = Tools(this)
        Definitions.load(this)
        Blocklists.load(this)
        ProtectionService.channels(this)

        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(16), dp(20), dp(16), dp(24)) }
        root.addView(text("🛡 AegisGuard Antivirus", 22f, fg, true))
        root.addView(text("Real-time protection for apps and files", 13f, muted).apply { setPadding(0, dp(2), 0, dp(14)) })

        status = text("", 18f, Color.WHITE, true).apply { setPadding(dp(18), dp(20), dp(18), dp(20)) }
        root.addView(status)
        stats = text("", 13f, muted).apply { setPadding(dp(4), dp(10), dp(4), dp(8)) }
        root.addView(stats)

        permBtn = button("Grant file access (needed to scan & protect files)", false) { requestFileAccess() }.apply {
            background = rounded(warn, 10)
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(48)).apply { setMargins(dp(4), dp(4), dp(4), dp(8)) }
        }
        root.addView(permBtn)

        val quick = button("Quick scan", true) { startScan(full = false) }
        val full = button("Full scan") { startScan(full = true) }
        stopBtn = button("Stop") { cancel.set(true) }.apply { isEnabled = false; alpha = 0.5f }
        scanButtons = listOf(quick, full)
        root.addView(row(quick, full, stopBtn))

        progressText = text("Ready.", 13f, muted).apply { setPadding(dp(4), dp(8), dp(4), dp(4)) }
        root.addView(progressText)
        progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply { max = 100; progress = 0 }
        root.addView(progress)

        rtSwitch = Switch(this).apply {
            text = "Real-time protection"; setTextColor(fg); textSize = 16f
            isChecked = Store.realtime(this@MainActivity)
            setPadding(dp(4), dp(14), dp(4), dp(14))
            setOnCheckedChangeListener { sw, on ->
                if (on == Store.realtime(this@MainActivity)) return@setOnCheckedChangeListener
                val apply = {
                    Store.setRealtime(this@MainActivity, on)
                    if (on) ProtectionService.start(this@MainActivity) else ProtectionService.stop(this@MainActivity)
                    renderStatus()
                }
                if (!on) { sw.isChecked = true; tools.withPin { apply(); sw.isChecked = false } } else apply()
            }
        }
        root.addView(rtSwitch)

        webSwitch = Switch(this).apply {
            text = "Web Shield (blocks malware & phishing sites)"; setTextColor(fg); textSize = 16f
            isChecked = Store.bool(this@MainActivity, "web_shield")
            setPadding(dp(4), dp(6), dp(4), dp(14))
            setOnCheckedChangeListener { sw, on ->
                if (on == Store.bool(this@MainActivity, "web_shield")) return@setOnCheckedChangeListener
                if (on) startWebShield()
                else { sw.isChecked = true; tools.withPin { Store.setBool(this@MainActivity, "web_shield", false); ShieldVpnService.stop(this@MainActivity); sw.isChecked = false; renderStatus() } }
            }
        }
        root.addView(webSwitch)

        root.addView(text("Tools", 16f, fg, true).apply { setPadding(dp(4), dp(10), dp(4), dp(4)) })
        root.addView(row(button("Quarantine") { showQuarantine() }, button("Update") { showUpdate() }))
        root.addView(row(button("Scan a file…") { pickFile() }, button("Check a link") { tools.checkLink() }))
        root.addView(row(button("Passwords") { tools.openVault() }, button("Identity check") { tools.identity() }))
        root.addView(row(button("App firewall") { tools.appFirewall() }, button("Web filters") { tools.webCategories() }))
        root.addView(row(button("Anti-theft") { tools.antiTheft() }, button("Device protection") { tools.deviceProtection() }))
        root.addView(row(button("Blocked sites") { tools.blockedLog() }, button("Event log") { showLog() }))
        root.addView(row(button("Settings") { tools.settings() }))

        root.addView(text("Threats", 16f, fg, true).apply { setPadding(dp(4), dp(18), dp(4), dp(6)) })
        threatList = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(threatList)

        setContentView(ScrollView(this).apply { setBackgroundColor(bg); addView(root) })

        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        if (Store.realtime(this)) ProtectionService.start(this)
        if (Store.bool(this, "web_shield") && VpnService.prepare(this) == null) ShieldVpnService.start(this)
        Store.listeners += refresher
        handleShare(intent)
    }

    override fun onResume() {
        super.onResume()
        // Drop apps the user has uninstalled
        Store.threats.filter { it.isApp }.forEach { d ->
            val installed = runCatching { packageManager.getPackageInfo(d.target, 0); true }.getOrDefault(false)
            if (!installed) { Store.removeThreat(d.target); Store.log(this, "Removed app ${d.target}") }
        }
        permBtn.visibility = if (hasFileAccess()) View.GONE else View.VISIBLE
        renderStatus(); renderThreats()
    }

    override fun onDestroy() { Store.listeners -= refresher; super.onDestroy() }

    override fun onNewIntent(intent: Intent) { super.onNewIntent(intent); handleShare(intent) }

    private fun handleShare(i: Intent?) {
        if (i?.action != Intent.ACTION_SEND) return
        val text = i.getStringExtra(Intent.EXTRA_TEXT) ?: return
        val url = Regex("https?://\\S+").find(text)?.value ?: text.trim()
        tools.checkLink(url)
    }

    private fun startWebShield() {
        val consent = VpnService.prepare(this)
        if (consent != null) startActivityForResult(consent, 30)
        else { Store.setBool(this, "web_shield", true); ShieldVpnService.start(this); renderStatus() }
    }

    private fun hasFileAccess(): Boolean =
        if (Build.VERSION.SDK_INT >= 30) Environment.isExternalStorageManager()
        else checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED

    private fun requestFileAccess() {
        if (Build.VERSION.SDK_INT >= 30) {
            runCatching {
                startActivity(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:$packageName")))
            }.onFailure { startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)) }
        } else requestPermissions(arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE, Manifest.permission.WRITE_EXTERNAL_STORAGE), 2)
    }

    private fun renderStatus() {
        val active = Store.threats.size
        val rt = Store.realtime(this)
        val (msg, color) = when {
            active > 0 -> "⚠  $active threat(s) need attention" to bad
            !rt -> "⚠  Real-time protection is off" to warn
            !Store.bool(this, "web_shield") -> "✔  Device protected · turn on Web Shield for safe browsing" to warn
            !hasFileAccess() -> "✔  Apps protected · grant file access for full protection" to warn
            else -> "✔  Your device is protected" to ok
        }
        status.text = msg; status.background = rounded(color)
        val blocked = Blocklists.counts().filterKeys { it != "custom" }.values.sum()
        stats.text = "Definitions: ${Definitions.count} (v${Definitions.version}) · Web blocklist: $blocked domains · " +
            "Blocked: ${ShieldVpnService.blockedCount.get()} · Last scan: ${Store.lastScan(this)}"
        if (rtSwitch.isChecked != rt) rtSwitch.isChecked = rt
    }

    private fun renderThreats() {
        threatList.removeAllViews()
        if (Store.threats.isEmpty()) {
            threatList.addView(text("No threats found.", 14f, muted).apply { setPadding(dp(4), dp(4), dp(4), dp(4)) }); return
        }
        for (d in Store.threats.toList()) {
            val box = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL; background = rounded(card); setPadding(dp(14), dp(12), dp(14), dp(10))
                layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { setMargins(0, dp(4), 0, dp(6)) }
            }
            val c = if (d.verdict == Verdict.MALICIOUS) bad else warn
            box.addView(text((if (d.isApp) "📱 " else "📄 ") + d.label, 15f, fg, true))
            box.addView(text("${d.verdict.name.lowercase()} · ${d.threat} · ${d.method}", 13f, c))
            box.addView(text(d.target, 11f, muted))
            if (d.reasons.isNotEmpty()) box.addView(text("• " + d.reasons.joinToString("\n• "), 12f, fg).apply { setPadding(0, dp(6), 0, 0) })
            val actions = if (d.isApp) row(
                button("Uninstall", true) { startActivity(Intent(Intent.ACTION_DELETE, Uri.parse("package:${d.target}"))) },
                button("App info") { startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${d.target}"))) },
                button("Ignore") { Store.ignore(this, d.target) })
            else row(
                button("Quarantine", true) {
                    if (Quarantine.quarantine(this, d.target, d.threat)) { Store.removeThreat(d.target); Store.log(this, "Quarantined ${d.target}") }
                    else AlertDialog.Builder(this).setMessage("Could not quarantine this file. Grant file access and try again.").setPositiveButton("OK", null).show()
                },
                button("Ignore") { Store.ignore(this, d.target) })
            box.addView(actions)
            threatList.addView(box)
        }
    }

    private fun setScanning(on: Boolean) {
        scanning = on
        scanButtons.forEach { it.isEnabled = !on; it.alpha = if (on) 0.5f else 1f }
        stopBtn.isEnabled = on; stopBtn.alpha = if (on) 1f else 0.5f
    }

    private fun startScan(full: Boolean) {
        if (scanning) return
        cancel = AtomicBoolean(false)
        setScanning(true)
        val label = if (full) "Full scan" else "Quick scan"
        Store.log(this, "$label started")
        Thread {
            var found = 0
            val onDetect: (Detection) -> Unit = { found++; Store.addThreat(it) }
            val apps = AppScanner(this, cancel).scanAll(full, { i, n, pkg ->
                runOnUiThread { progress.progress = i * (if (full) 50 else 100) / maxOf(n, 1); progressText.text = "$label · apps $i/$n · $pkg" }
            }, onDetect)
            var files = 0
            if (full && hasFileAccess() && !cancel.get()) {
                files = FileScanner(this, cancel).scanStorage({ n, path ->
                    runOnUiThread { progress.progress = 75; progressText.text = "$label · files $n · ${path.takeLast(60)}" }
                }, onDetect)
            } else if (!full && hasFileAccess() && !cancel.get()) {
                // Quick scan also checks the Download folder
                val dl = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
                val fs = FileScanner(this, cancel)
                dl.walkTopDown().maxDepth(3).filter { it.isFile }.forEach { f ->
                    if (cancel.get()) return@forEach
                    files++; runCatching { fs.scanFile(f) }.getOrNull()?.let(onDetect)
                }
            }
            val summary = "$label ${if (cancel.get()) "stopped" else "finished"}: $apps apps, $files files, $found threats"
            Store.log(this, summary)
            Store.setLastScan(this, Store.now().substring(5, 16) + " · " + if (found > 0) "$found threats" else "clean")
            runOnUiThread {
                setScanning(false); progress.progress = 100; progressText.text = summary
                renderStatus(); renderThreats()
            }
        }.start()
    }

    private fun pickFile() {
        startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply { addCategory(Intent.CATEGORY_OPENABLE); type = "*/*" }, 10)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 30) {
            if (resultCode == RESULT_OK) { Store.setBool(this, "web_shield", true); ShieldVpnService.start(this) }
            else webSwitch.isChecked = false
            renderStatus(); return
        }
        val uri = data?.data ?: return
        if (requestCode != 10 || resultCode != RESULT_OK) return
        Thread {
            // Copy to cache, scan the copy
            val tmp = java.io.File(cacheDir, "scan_" + System.currentTimeMillis())
            val name = uri.lastPathSegment?.substringAfterLast('/') ?: "file"
            runCatching { contentResolver.openInputStream(uri)?.use { i -> tmp.outputStream().use { i.copyTo(it) } } }
            val target = java.io.File(cacheDir, name.replace(Regex("[^A-Za-z0-9._-]"), "_"))
            tmp.renameTo(target)
            val d = runCatching { FileScanner(this).scanFile(target) }.getOrNull()
            target.delete()
            runOnUiThread {
                AlertDialog.Builder(this).setTitle(name)
                    .setMessage(if (d == null) "✔ No threats found." else "⚠ ${d.verdict.name}: ${d.threat}\n\n${d.reasons.joinToString("\n")}\n\nDelete this file from its location to stay safe.")
                    .setPositiveButton("OK", null).show()
            }
        }.start()
    }

    private fun showQuarantine() {
        val items = Quarantine.list(this)
        if (items.isEmpty()) { AlertDialog.Builder(this).setTitle("Quarantine").setMessage("Quarantine is empty.").setPositiveButton("OK", null).show(); return }
        val labels = items.map { "${it.threat}\n${it.original}\n${it.date}" }.toTypedArray()
        AlertDialog.Builder(this).setTitle("Quarantine (${items.size})").setItems(labels) { _, which ->
            val item = items[which]
            AlertDialog.Builder(this).setTitle(item.threat).setMessage(item.original)
                .setPositiveButton("Delete permanently") { _, _ -> Quarantine.delete(this, item.id); Store.log(this, "Deleted quarantined ${item.original}") }
                .setNeutralButton("Restore") { _, _ ->
                    val p = Quarantine.restore(this, item.id); Store.log(this, "Restored $p")
                }
                .setNegativeButton("Cancel", null).show()
        }.setNegativeButton("Close", null).show()
    }

    private fun showUpdate() {
        progressText.text = "Updating definitions, hash feeds and Web Shield lists…"
        Thread {
            val msg = Updater.updateAll(this) { m -> runOnUiThread { progressText.text = m } }
            runOnUiThread { progressText.text = msg; renderStatus() }
        }.start()
    }

    private fun showLog() {
        val tv = text(Store.readLog(this).ifEmpty { "No events yet." }, 11f, fg).apply { setPadding(dp(16), dp(8), dp(16), dp(8)); gravity = Gravity.START }
        AlertDialog.Builder(this).setTitle("Event log").setView(ScrollView(this).apply { addView(tv) }).setPositiveButton("Close", null).show()
    }
}
