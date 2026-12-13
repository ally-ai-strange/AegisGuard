package com.aegisguard.antivirus

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.app.admin.DevicePolicyManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

/** Dialog-based tools for the Android app: links, vault, identity, app firewall, anti-theft, settings. */
class Tools(private val a: Activity) {
    private fun dp(v: Int) = (v * a.resources.displayMetrics.density).toInt()
    private fun bg(task: () -> String) {
        Thread { val msg = runCatching(task).getOrElse { "Error: ${it.message}" }; a.runOnUiThread { info("AegisGuard", msg) } }.start()
    }
    fun info(title: String, msg: String) = AlertDialog.Builder(a).setTitle(title).setMessage(msg).setPositiveButton("OK", null).show()

    private fun field(hint: String, password: Boolean = false, value: String = "") = EditText(a).apply {
        this.hint = hint; setText(value); textSize = 14f
        inputType = if (password) InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD else InputType.TYPE_CLASS_TEXT
    }
    private fun column(vararg v: android.view.View) = LinearLayout(a).apply {
        orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(8), dp(20), 0); v.forEach { addView(it) }
    }

    /** Runs [action] only after the correct PIN (if one is set). */
    fun withPin(action: () -> Unit) {
        if (!Store.hasPin(a)) { action(); return }
        val f = field("PIN", true).apply { inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD }
        AlertDialog.Builder(a).setTitle("Enter AegisGuard PIN").setView(column(f))
            .setPositiveButton("OK") { _, _ -> if (Store.checkPin(a, f.text.toString())) action() else info("AegisGuard", "Wrong PIN") }
            .setNegativeButton("Cancel", null).show()
    }

    // ------------------------------------------------------------ link checker
    fun checkLink(prefill: String = "") {
        val f = field("https://…", value = prefill)
        AlertDialog.Builder(a).setTitle("Check a link").setView(column(f)).setPositiveButton("Check") { _, _ ->
            val url = f.text.toString().trim()
            Blocklists.load(a)
            val (v, reasons) = Blocklists.analyzeUrl(url)
            val local = when (v) { Verdict.MALICIOUS -> "⛔ DANGEROUS"; Verdict.SUSPICIOUS -> "⚠ Suspicious"; else -> "✔ No known threat" }
            info(url, local + if (reasons.isNotEmpty()) "\n\n• " + reasons.joinToString("\n• ") else "")
        }.setNegativeButton("Cancel", null).show()
    }

    // ------------------------------------------------------------ password vault
    private var vault: Vault? = null

    fun openVault() {
        vault?.let { showVault(it); return }
        val f = field("Master password", true)
        val exists = Vault.exists(a)
        AlertDialog.Builder(a).setTitle(if (exists) "Unlock password vault" else "Create password vault")
            .setMessage(if (exists) null else "Choose a master password (8+ characters). It cannot be recovered if forgotten.")
            .setView(column(f))
            .setPositiveButton(if (exists) "Unlock" else "Create") { _, _ ->
                bg {
                    val v = if (exists) Vault.open(a, f.text.toString()) else Vault.create(a, f.text.toString())
                    vault = v
                    Handler(Looper.getMainLooper()).postDelayed({ vault = null }, 5 * 60_000)  // auto-lock
                    a.runOnUiThread { showVault(v) }
                    if (exists) "Vault unlocked (auto-locks in 5 minutes)" else "Vault created"
                }
            }.setNegativeButton("Cancel", null).show()
    }

    private fun showVault(v: Vault) {
        val issues = v.issues()
        val labels = v.entries.mapIndexed { i, e -> "${e.site}\n${e.user}${issues[i]?.let { "  ⚠ $it" } ?: ""}" }.toTypedArray()
        AlertDialog.Builder(a).setTitle("Passwords (${v.entries.size})")
            .setItems(labels) { _, i -> entryActions(v, i) }
            .setPositiveButton("Add") { _, _ -> addEntry(v) }
            .setNeutralButton("Check leaks") { _, _ -> bg {
                val leaked = v.entries.mapNotNull { e -> Cloud.pwnedCount(e.password).takeIf { it > 0 }?.let { "${e.site}: seen $it times" } }
                if (leaked.isEmpty()) "None of your passwords appear in known breaches." else "Change these now:\n\n" + leaked.joinToString("\n")
            } }
            .setNegativeButton("Lock") { _, _ -> vault = null }.show()
    }

    private fun addEntry(v: Vault) {
        val site = field("Website or app"); val user = field("Username / email"); val pw = field("Password", value = Vault.generate())
        AlertDialog.Builder(a).setTitle("Add password").setMessage("A strong password has been generated for you.")
            .setView(column(site, user, pw))
            .setPositiveButton("Save") { _, _ -> v.add(Vault.Entry(site.text.toString(), user.text.toString(), pw.text.toString())); showVault(v) }
            .setNegativeButton("Cancel", null).show()
    }

    private fun entryActions(v: Vault, i: Int) {
        val e = v.entries[i]
        AlertDialog.Builder(a).setTitle(e.site).setMessage("User: ${e.user}\nStrength: ${Vault.strength(e.password)}/4")
            .setPositiveButton("Copy password") { _, _ -> copy(e.password) }
            .setNeutralButton("Delete") { _, _ -> v.remove(i); showVault(v) }
            .setNegativeButton("Copy user") { _, _ -> copy(e.user) }.show()
    }

    private fun copy(text: String) {
        val cm = a.getSystemService(ClipboardManager::class.java)
        cm.setPrimaryClip(ClipData.newPlainText("AegisGuard", text))
        Handler(Looper.getMainLooper()).postDelayed({ runCatching { if (Build.VERSION.SDK_INT >= 28) cm.clearPrimaryClip() } }, 30_000)
    }

    // ------------------------------------------------------------ identity
    fun identity() {
        val pw = field("Password to check", true); val em = field("Email to check (needs HIBP key)")
        AlertDialog.Builder(a).setTitle("Identity monitoring")
            .setMessage("Passwords are checked privately: only 5 characters of their hash leave the phone.")
            .setView(column(pw, em))
            .setPositiveButton("Check") { _, _ -> bg {
                val sb = StringBuilder()
                if (pw.text.isNotEmpty()) {
                    val n = Cloud.pwnedCount(pw.text.toString())
                    sb.append(if (n > 0) "⚠ Password found in $n breaches - stop using it.\n" else "✔ Password not found in known breaches.\n")
                    sb.append("Strength: ${Vault.strength(pw.text.toString())}/4\n\n")
                }
                if (em.text.isNotEmpty()) {
                    val b = Cloud.breaches(a, em.text.toString())
                    sb.append(if (b.isEmpty()) "✔ No breaches for this email." else "⚠ Email found in:\n" + b.take(25).joinToString("\n"))
                }
                sb.toString().ifBlank { "Enter a password or email." }
            } }.setNegativeButton("Cancel", null).show()
    }

    // ------------------------------------------------------------ app firewall
    @Suppress("DEPRECATION")
    fun appFirewall() {
        if (Build.VERSION.SDK_INT < 29) { info("App firewall", "Requires Android 10 or newer."); return }
        val pm = a.packageManager
        val apps = pm.getInstalledApplications(0)
            .filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 && it.packageName != a.packageName }
            .map { it.packageName to pm.getApplicationLabel(it).toString() }.sortedBy { it.second.lowercase() }
        val blocked = Store.blockedApps(a).toMutableSet()
        val checked = apps.map { it.first in blocked }.toBooleanArray()
        AlertDialog.Builder(a).setTitle("Block internet for apps")
            .setMultiChoiceItems(apps.map { it.second }.toTypedArray(), checked) { _, i, on -> if (on) blocked += apps[i].first else blocked -= apps[i].first }
            .setPositiveButton("Apply") { _, _ ->
                Store.putSet(a, "blocked_apps", blocked)
                ShieldVpnService.reload(a)
                info("App firewall", "${blocked.size} app(s) blocked. Web Shield must be ON for blocking to work.")
            }.setNegativeButton("Cancel", null).show()
    }

    fun webCategories() {
        val cats = Blocklists.CATEGORIES
        val names = arrayOf("Malware sites", "Phishing / scam sites", "Adult content (parental control)")
        val sel = Store.webCategories(a).toMutableSet()
        val checked = cats.map { it in sel }.toBooleanArray()
        AlertDialog.Builder(a).setTitle("Web Shield blocks")
            .setMultiChoiceItems(names, checked) { _, i, on -> if (on) sel += cats[i] else sel -= cats[i] }
            .setPositiveButton("Save") { _, _ ->
                val removedAdult = "adult" in Store.webCategories(a) && "adult" !in sel
                val apply = { Store.putSet(a, "web_categories", sel); ShieldVpnService.reload(a) }
                if (removedAdult) withPin(apply) else apply()
            }.setNegativeButton("Cancel", null).show()
    }

    fun blockedLog() {
        val c = Blocklists.counts()
        val tv = TextView(a).apply {
            setPadding(dp(20), dp(8), dp(20), dp(8)); textSize = 12f
            text = "Blocked today: ${ShieldVpnService.blockedCount.get()}\nLists: malware ${c["malware"] ?: 0}, phishing ${c["phishing"] ?: 0}, adult ${c["adult"] ?: 0}\n\n" +
                ShieldVpnService.recent.joinToString("\n").ifEmpty { "Nothing blocked yet." }
        }
        AlertDialog.Builder(a).setTitle("Web Shield activity").setView(ScrollView(a).apply { addView(tv) }).setPositiveButton("Close", null).show()
    }

    // ------------------------------------------------------------ anti-theft
    fun antiTheft() {
        val on = CheckBox(a).apply { text = "Enable SMS anti-theft commands"; isChecked = Store.bool(a, "antitheft") }
        val wipe = CheckBox(a).apply { text = "Allow remote WIPE (factory reset)"; isChecked = Store.bool(a, "allow_wipe") }
        val num = field("Trusted phone number for alerts", value = Store.str(a, "trusted_number"))
        val help = TextView(a).apply {
            textSize = 12f; setPadding(0, dp(8), 0, 0)
            text = "From any phone text:\nAEGIS <PIN> LOCATE  - replies with a map link\nAEGIS <PIN> LOCK  - locks the screen\n" +
                   "AEGIS <PIN> ALARM  - rings loudly for 60 s\nAEGIS <PIN> WIPE  - erases the phone\n\nNeeds: a PIN (Settings), device protection, SMS and location permissions."
        }
        AlertDialog.Builder(a).setTitle("Anti-theft").setView(ScrollView(a).apply { addView(column(on, wipe, num, help)) })
            .setPositiveButton("Save") { _, _ ->
                withPin {
                    Store.setBool(a, "antitheft", on.isChecked); Store.setBool(a, "allow_wipe", wipe.isChecked)
                    Store.setStr(a, "trusted_number", num.text.toString().trim())
                    if (on.isChecked) {
                        val perms = mutableListOf(Manifest.permission.RECEIVE_SMS, Manifest.permission.SEND_SMS, Manifest.permission.ACCESS_FINE_LOCATION)
                        a.requestPermissions(perms.toTypedArray(), 20)
                        if (!Store.hasPin(a)) info("Anti-theft", "Set a PIN in Settings - commands only work with the PIN.")
                        if (!AntiTheft.isAdmin(a)) deviceProtection()
                        else if (Build.VERSION.SDK_INT >= 29) info("Anti-theft", "For LOCATE while the app is closed, set Location permission to \"Allow all the time\" in App info.")
                    }
                }
            }.setNegativeButton("Cancel", null).show()
    }

    fun deviceProtection() {
        if (AntiTheft.isAdmin(a)) { info("Device protection", "Already enabled: remote lock/wipe, failed-unlock alerts and uninstall protection are active."); return }
        a.startActivity(Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN)
            .putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, AntiTheft.admin(a))
            .putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION, "Lets AegisGuard lock or wipe a stolen phone, alert you on failed unlocks, and stops malware from uninstalling AegisGuard."))
    }

    // ------------------------------------------------------------ settings
    fun settings() {
        withPin {
            val vt = field("VirusTotal API key (free)", value = Store.str(a, "vt_key"))
            val hibp = field("Have I Been Pwned API key (optional)", value = Store.str(a, "hibp_key"))
            val abuse = field("abuse.ch Auth-Key (free, auth.abuse.ch)", value = Store.str(a, "abuse_key"))
            val pin = field("New PIN (blank = keep, 0000 = remove)", true).apply { inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD }
            val src = EditText(a).apply { setText(Store.sources(a).joinToString("\n")); textSize = 11f; minLines = 4 }
            val lbl = TextView(a).apply { text = "Update sources (one per line):"; setPadding(0, dp(10), 0, 0) }
            AlertDialog.Builder(a).setTitle("Settings").setView(ScrollView(a).apply { addView(column(vt, hibp, abuse, pin, lbl, src)) })
                .setPositiveButton("Save") { _, _ ->
                    Store.setStr(a, "vt_key", vt.text.toString().trim()); Store.setStr(a, "hibp_key", hibp.text.toString().trim())
                    Store.setStr(a, "abuse_key", abuse.text.toString().trim())
                    Store.setStr(a, "sources_v3", src.text.toString())
                    val p = pin.text.toString()
                    if (p == "0000") Store.setPin(a, "") else if (p.isNotEmpty()) Store.setPin(a, p)
                    info("Settings", "Saved.")
                }.setNegativeButton("Cancel", null).show()
        }
    }
}
