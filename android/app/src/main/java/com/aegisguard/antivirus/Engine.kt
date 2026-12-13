package com.aegisguard.antivirus

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import android.provider.Telephony
import android.view.accessibility.AccessibilityManager
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

enum class Verdict { CLEAN, SUSPICIOUS, MALICIOUS }

data class Detection(
    val target: String,          // file path or package name
    val label: String,           // app label or file name
    val isApp: Boolean,
    val verdict: Verdict,
    val threat: String,
    val method: String,
    val score: Int,
    val reasons: List<String> = emptyList(),
    val sha256: String = ""
)

data class Rule(
    val name: String, val severity: Verdict, val targets: Set<String>,
    val any: List<String>, val all: List<String>, val minAny: Int,
    val alsoAny: List<String> = emptyList(), val alsoMin: Int = 1,
    val withAny: List<String> = emptyList(), val withMin: Int = 1
) {
    /** Returns the matched indicators, or null if the rule does not match. */
    fun match(text: String): List<String>? {
        if (!all.all { text.contains(it) }) return null
        val hits = any.filter { text.contains(it) }.toMutableList()
        if (hits.size < minAny) return null
        if (alsoAny.isNotEmpty()) { val h = alsoAny.filter { text.contains(it) }; if (h.size < alsoMin) return null; hits += h }
        if (withAny.isNotEmpty()) { val h = withAny.filter { text.contains(it) }; if (h.size < withMin) return null; hits += h }
        return hits
    }
}

/** Threat definitions: bundled asset + downloaded updates. */
object Definitions {
    @Volatile var version = "0"; private set
    @Volatile var sha256: Map<String, String> = emptyMap(); private set
    @Volatile var patterns: List<Pair<String, ByteArray>> = emptyList(); private set
    @Volatile var rules: List<Rule> = emptyList(); private set
    @Volatile var packages: Map<String, String> = emptyMap(); private set
    @Volatile var certs: Map<String, String> = emptyMap(); private set

    val count get() = sha256.size + patterns.size + rules.size + packages.size + certs.size

    fun userFile(ctx: Context) = File(ctx.filesDir, "signatures.json")
    fun hashFile(ctx: Context) = File(ctx.filesDir, "hashes.txt")

    @Synchronized
    fun load(ctx: Context) {
        val sha = HashMap<String, String>()
        val pats = LinkedHashMap<String, ByteArray>()
        val rls = LinkedHashMap<String, Rule>()
        val pk = HashMap<String, String>()
        val ct = HashMap<String, String>()
        var ver = "0"
        val sources = mutableListOf<String>()
        runCatching { ctx.assets.open("signatures.json").bufferedReader().use { sources += it.readText() } }
        runCatching { userFile(ctx).takeIf { it.exists() }?.let { sources += it.readText() } }
        for (src in sources) {
            val j = runCatching { JSONObject(src) }.getOrNull() ?: continue
            val v = j.optString("version", "0"); if (v > ver) ver = v
            j.optJSONObject("sha256")?.let { o -> o.keys().forEach { sha[it.lowercase()] = o.getString(it) } }
            j.optJSONObject("android_packages")?.let { o -> o.keys().forEach { pk[it] = o.getString(it) } }
            j.optJSONObject("android_cert_sha256")?.let { o -> o.keys().forEach { ct[it.lowercase()] = o.getString(it) } }
            j.optJSONArray("patterns")?.let { a ->
                for (i in 0 until a.length()) {
                    val p = a.getJSONObject(i)
                    runCatching { pats[p.getString("name")] = hexToBytes(p.getString("hex")) }
                }
            }
            j.optJSONArray("rules")?.let { a ->
                for (i in 0 until a.length()) {
                    val r = a.getJSONObject(i)
                    fun list(k: String) = r.optJSONArray(k)?.let { arr -> (0 until arr.length()).map { dec(arr.getString(it)) } } ?: emptyList()
                    val sev = if (r.optString("severity") == "malicious") Verdict.MALICIOUS else Verdict.SUSPICIOUS
                    if (r.optBoolean("root_only")) continue   // drive-root rules only apply on Windows
                    rls[r.getString("name")] = Rule(r.getString("name"), sev, list("targets").toSet(),
                        list("any"), list("all"), r.optInt("min_any", 1),
                        list("also_any"), r.optInt("also_any_min", 1), list("with_any"), r.optInt("with_any_min", 1))
                }
            }
        }
        runCatching {
            hashFile(ctx).takeIf { it.exists() }?.forEachLine { l ->
                val h = l.trim().lowercase()
                if (h.length == 64) sha.putIfAbsent(h, "Malware.Generic")
            }
        }
        version = ver; sha256 = sha; patterns = pats.toList(); rules = rls.values.toList(); packages = pk; certs = ct
    }

    /** Rule keywords may be hex-encoded as "h:<hex>". */
    private fun dec(x: String): String = if (x.startsWith("h:")) runCatching { String(hexToBytes(x.substring(2)), Charsets.UTF_8) }.getOrDefault(x) else x

    private fun hexToBytes(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}

object Hash {
    fun sha256(file: File, maxBytes: Long = 300L * 1024 * 1024): String? {
        if (!file.canRead() || file.length() > maxBytes) return null
        val md = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { ins ->
            val buf = ByteArray(1 shl 16)
            while (true) { val n = ins.read(buf); if (n <= 0) break; md.update(buf, 0, n) }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }
    fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}

private fun ByteArray.findBytes(p: ByteArray): Int {
    if (p.isEmpty() || p.size > size) return -1
    outer@ for (i in 0..size - p.size) {
        for (j in p.indices) if (this[i + j] != p[j]) continue@outer
        return i
    }
    return -1
}

/** Deep analysis of APK / ZIP contents and DEX bytecode. */
object Deep {
    private data class DexRule(val reason: String, val all: List<String>, val score: Int)
    private val dexRules = listOf(
        DexRule("intercepts and sends SMS", listOf("sendTextMessage", "SMS_RECEIVED"), 20),
        DexRule("can lock the device and change its PIN (ransomware technique)", listOf("lockNow", "resetPassword"), 30),
        DexRule("automates taps via accessibility (banking-trojan technique)", listOf("dispatchGesture", "getRootInActiveWindow", "performGlobalAction"), 25),
        DexRule("tries to gain root access", listOf("/system/xbin/su"), 20),
        DexRule("loads hidden code at runtime", listOf("DexClassLoader", "loadClass", "getExternalStorage"), 10),
        DexRule("can hide its own app icon", listOf("setComponentEnabledSetting", "LAUNCHER"), 10),
        DexRule("records audio with call monitoring (spyware pattern)", listOf("setAudioSource", "PhoneStateListener", "MediaRecorder"), 15),
        DexRule("reads all notifications (OTP theft risk)", listOf("NotificationListenerService", "getActiveNotifications"), 10),
        DexRule("encrypts files on shared storage", listOf("Ljavax/crypto/Cipher;", "listFiles", "getExternalStorageDirectory", "delete"), 15),
        DexRule("captures the screen", listOf("createScreenCaptureIntent", "createVirtualDisplay"), 10)
    )

    fun dexRisk(dex: ByteArray): Pair<Int, List<String>> {
        val s = String(dex, Charsets.ISO_8859_1)
        var score = 0; val r = mutableListOf<String>()
        for (rule in dexRules) if (rule.all.all { s.contains(it) }) { score += rule.score; r += rule.reason }
        return score to r
    }

    /** Analyses the DEX code inside an APK file. */
    fun apkCodeRisk(apk: File): Pair<Int, List<String>> {
        var score = 0; val reasons = mutableListOf<String>()
        runCatching {
            java.util.zip.ZipFile(apk).use { z ->
                for (e in z.entries()) {
                    if (!e.name.matches(Regex("classes\\d*\\.dex")) || e.size > 40L * 1024 * 1024) continue
                    val (s, r) = dexRisk(z.getInputStream(e).use { it.readBytes() })
                    score += s; r.forEach { if (it !in reasons) reasons += it }
                }
            }
        }
        return minOf(score, 80) to reasons
    }
}

/** Scans files on shared storage. */
class FileScanner(private val ctx: Context, private val cancel: AtomicBoolean = AtomicBoolean(false)) {
    private val maxContent = 4 * 1024 * 1024
    private val docExt = setOf("pdf", "txt", "jpg", "jpeg", "png", "mp4", "mp3", "doc", "docx", "zip")
    private val execExt = setOf("apk", "exe", "scr", "bat", "cmd", "js", "vbs", "sh", "dex", "jar")

    fun scanFile(f: File): Detection? {
        if (!f.isFile || f.length() == 0L) return null
        if (Store.isIgnored(ctx, f.absolutePath)) return null
        val digest = runCatching { Hash.sha256(f) }.getOrNull() ?: return null
        Definitions.sha256[digest]?.let { return det(f, Verdict.MALICIOUS, it, "signature", 100, emptyList(), digest) }

        val len = minOf(f.length(), maxContent.toLong()).toInt()
        val head = ByteArray(len)
        runCatching { FileInputStream(f).use { var o = 0; while (o < len) { val n = it.read(head, o, len - o); if (n <= 0) break; o += n } } }
        for ((name, p) in Definitions.patterns) if (head.findBytes(p) >= 0) return det(f, Verdict.MALICIOUS, name, "pattern", 100, emptyList(), digest)

        val ext = f.extension.lowercase()
        var best: Detection? = null
        var textCache: String? = null
        for (r in Definitions.rules) {
            if ("*" !in r.targets && ".$ext" !in r.targets) continue
            val text = textCache ?: String(head, Charsets.ISO_8859_1).lowercase().also { textCache = it }
            val hits = r.match(text)
            if (hits != null) {
                val d = det(f, r.severity, r.name, "rule", if (r.severity == Verdict.MALICIOUS) 100 else 60, hits.take(5), digest)
                if (r.severity == Verdict.MALICIOUS) return d
                if (best == null) best = d
            }
        }

        // Archives / APKs: look inside every entry
        if (best == null || best.verdict != Verdict.MALICIOUS) {
            if (head.size > 4 && head[0] == 'P'.code.toByte() && head[1] == 'K'.code.toByte()) {
                scanZip(f)?.let { d -> if (d.verdict == Verdict.MALICIOUS) return d; if (best == null) best = d }
            }
        }

        // APK files on storage: check the package inside
        if (ext == "apk") {
            @Suppress("DEPRECATION")
            val pi = runCatching { ctx.packageManager.getPackageArchiveInfo(f.absolutePath, PackageManager.GET_PERMISSIONS) }.getOrNull()
            if (pi != null) {
                Definitions.packages[pi.packageName]?.let { return det(f, Verdict.MALICIOUS, it, "package", 100, listOf("package ${pi.packageName}"), digest) }
                val perms = pi.requestedPermissions?.toSet() ?: emptySet()
                val (pScore, pReasons) = AppScanner.permissionRisk(perms)
                val (cScore, cReasons) = Deep.apkCodeRisk(f)
                val score = pScore + cScore
                val reasons = pReasons + cReasons + "package ${pi.packageName}"
                if (score >= 70) return det(f, Verdict.MALICIOUS, "Android.Trojan.Heuristic", "heuristic", score, reasons, digest)
                if (score >= 40 && best == null)
                    best = det(f, Verdict.SUSPICIOUS, "Android.RiskyAPK", "heuristic", score, reasons, digest)
            }
        }

        // Name heuristics
        val parts = f.name.lowercase().split(".")
        if (best == null && parts.size >= 3 && parts.last() in execExt && parts[parts.size - 2] in docExt)
            best = det(f, Verdict.SUSPICIOUS, "Heur.DoubleExtension", "heuristic", 60, listOf("disguised as .${parts[parts.size - 2]}"), digest)
        if (best == null && head.size > 4 && head[0] == 'P'.code.toByte() && head[1] == 'K'.code.toByte() && ext in setOf("jpg", "png", "pdf", "mp4", "txt")) {
            // A zip/APK pretending to be a media file
            val s = String(head, 0, minOf(head.size, 65536), Charsets.ISO_8859_1)
            if (s.contains("AndroidManifest.xml") || s.contains("classes.dex"))
                best = det(f, Verdict.SUSPICIOUS, "Heur.HiddenAPK", "heuristic", 70, listOf("APK disguised as .$ext"), digest)
        }
        return best
    }

    /** Scans every entry of a ZIP/APK/JAR (nested archives up to 2 levels). */
    fun scanZip(f: File): Detection? {
        var best: Detection? = null
        runCatching {
            java.util.zip.ZipFile(f).use { z ->
                var total = 0L
                for (e in z.entries()) {
                    if (cancel.get() || e.isDirectory || e.size > 32L * 1024 * 1024) continue
                    total += e.size; if (total > 256L * 1024 * 1024) break
                    val data = try { z.getInputStream(e).use { it.readBytes() } } catch (ex: java.util.zip.ZipException) {
                        val x = e.name.substringAfterLast('.', "").lowercase()
                        if (x in execExt && best == null)
                            best = det(f, Verdict.SUSPICIOUS, "Archive.EncryptedExecutable", "deep", 55, listOf("password-protected archive hides ${e.name}"), "")
                        continue
                    }
                    val d = scanBytes(f, e.name, data, 1)
                    if (d != null) { if (d.verdict == Verdict.MALICIOUS) return d; if (best == null) best = d }
                }
            }
        }
        return best
    }

    private fun scanBytes(outer: File, name: String, data: ByteArray, depth: Int): Detection? {
        val digest = Hash.sha256(data)
        val where = listOf("inside: $name")
        Definitions.sha256[digest]?.let { return det(outer, Verdict.MALICIOUS, it, "signature", 100, where, digest) }
        for ((pn, p) in Definitions.patterns) if (data.findBytes(p) >= 0) return det(outer, Verdict.MALICIOUS, pn, "pattern", 100, where, digest)
        val ext = name.substringAfterLast('.', "").lowercase()
        val text = String(data, 0, minOf(data.size, maxContent), Charsets.ISO_8859_1).lowercase()
        for (r in Definitions.rules) {
            if ("*" !in r.targets && ".$ext" !in r.targets) continue
            val hits = r.match(text) ?: continue
            return det(outer, r.severity, r.name, "rule", 80, hits.take(4) + where, digest)
        }
        if (depth < 2 && data.size > 4 && data[0] == 'P'.code.toByte() && data[1] == 'K'.code.toByte()) {
            runCatching {
                java.util.zip.ZipInputStream(data.inputStream()).use { zin ->
                    var e = zin.nextEntry
                    while (e != null) {
                        if (!e.isDirectory) {
                            val inner = zin.readBytes()
                            if (inner.size <= 32 * 1024 * 1024) scanBytes(outer, "$name/${e.name}", inner, depth + 1)?.let { return it }
                        }
                        e = zin.nextEntry
                    }
                }
            }
        }
        return null
    }

    private fun det(f: File, v: Verdict, t: String, m: String, s: Int, r: List<String>, h: String) =
        Detection(f.absolutePath, f.name, false, v, t, m, s, r, h)

    fun scanStorage(onProgress: (Int, String) -> Unit, onDetect: (Detection) -> Unit): Int {
        val root = Environment.getExternalStorageDirectory()
        var count = 0
        val stack = ArrayDeque<File>().apply { add(root) }
        while (stack.isNotEmpty() && !cancel.get()) {
            val dir = stack.removeLast()
            val path = dir.absolutePath
            if (path.endsWith("/Android/data") || path.endsWith("/Android/obb")) continue
            val children = dir.listFiles() ?: continue
            for (c in children) {
                if (cancel.get()) break
                if (c.isDirectory) stack.add(c)
                else {
                    count++
                    if (count % 20 == 0) onProgress(count, c.absolutePath)
                    runCatching { scanFile(c) }.getOrNull()?.let(onDetect)
                }
            }
        }
        return count
    }
}

/** Scans installed apps: signatures, certificates and behaviour-risk heuristics. */
class AppScanner(private val ctx: Context, private val cancel: AtomicBoolean = AtomicBoolean(false)) {
    private val pm = ctx.packageManager
    private val trustedStores = setOf(
        "com.android.vending", "com.amazon.venezia", "com.sec.android.app.samsungapps", "com.huawei.appmarket",
        "com.xiaomi.market", "com.xiaomi.mipicks", "com.heytap.market", "com.oppo.market", "com.vivo.appstore",
        "org.fdroid.fdroid", "com.google.android.feedback"
    )
    private val enabledA11y: Set<String> by lazy {
        val am = ctx.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
        am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .mapNotNull { it.resolveInfo?.serviceInfo?.packageName }.toSet()
    }
    private val activeAdmins: Set<String> by lazy {
        val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        dpm.activeAdmins?.map { it.packageName }?.toSet() ?: emptySet()
    }
    private val defaultSms: String? by lazy { runCatching { Telephony.Sms.getDefaultSmsPackage(ctx) }.getOrNull() }

    companion object {
        fun permissionRisk(perms: Set<String>): Pair<Int, List<String>> {
            var s = 0; val r = mutableListOf<String>()
            fun has(p: String) = "android.permission.$p" in perms
            if (has("SEND_SMS") && (has("RECEIVE_SMS") || has("READ_SMS"))) { s += 20; r += "can read and send SMS" }
            if (has("SYSTEM_ALERT_WINDOW") && has("BIND_ACCESSIBILITY_SERVICE")) { s += 25; r += "screen overlay + accessibility (banking-trojan pattern)" }
            if (has("REQUEST_INSTALL_PACKAGES")) { s += 10; r += "can install other apps" }
            if (has("READ_CALL_LOG") && has("RECORD_AUDIO") && (has("ACCESS_FINE_LOCATION") || has("ACCESS_BACKGROUND_LOCATION"))) { s += 20; r += "calls + microphone + location (stalkerware pattern)" }
            if (has("BIND_DEVICE_ADMIN")) { s += 10; r += "requests device admin" }
            if (has("READ_CONTACTS") && has("SEND_SMS")) { s += 10; r += "contacts + SMS (spreads via SMS)" }
            return s to r
        }
    }

    @Suppress("DEPRECATION")
    fun installer(pkg: String): String? = runCatching {
        if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName else pm.getInstallerPackageName(pkg)
    }.getOrNull()

    @Suppress("DEPRECATION")
    private fun certHashes(pkg: String): List<String> = runCatching {
        if (Build.VERSION.SDK_INT >= 28) {
            val si = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo ?: return emptyList()
            val sigs = if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory
            sigs.map { Hash.sha256(it.toByteArray()) }
        } else pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES).signatures.map { Hash.sha256(it.toByteArray()) }
    }.getOrDefault(emptyList())

    @Suppress("DEPRECATION")
    fun scanPackage(pkg: String, hashApk: Boolean = true, deep: Boolean = false, cloud: Boolean = false): Detection? {
        if (pkg == ctx.packageName || Store.isIgnored(ctx, pkg)) return null
        val pi: PackageInfo = runCatching { pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES) }.getOrNull() ?: return null
        val ai = pi.applicationInfo ?: return null
        val label = runCatching { pm.getApplicationLabel(ai).toString() }.getOrDefault(pkg)
        fun d(v: Verdict, t: String, m: String, s: Int, r: List<String> = emptyList(), h: String = "") = Detection(pkg, label, true, v, t, m, s, r, h)

        Definitions.packages[pkg]?.let { return d(Verdict.MALICIOUS, it, "package", 100, listOf("known malicious package name")) }
        if (Definitions.certs.isNotEmpty()) certHashes(pkg).firstOrNull { it in Definitions.certs }?.let {
            return d(Verdict.MALICIOUS, Definitions.certs.getValue(it), "certificate", 100, listOf("signed with known malware certificate"))
        }
        var apkHash = ""
        if (hashApk) {
            val apk = File(ai.sourceDir ?: "")
            apkHash = runCatching { Hash.sha256(apk, 200L * 1024 * 1024) }.getOrNull() ?: ""
            Definitions.sha256[apkHash]?.let { return d(Verdict.MALICIOUS, it, "signature", 100, emptyList(), apkHash) }
        }

        val isSystem = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0 && (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
        if (isSystem) return null

        val perms = pi.requestedPermissions?.toMutableSet() ?: mutableSetOf()
        pi.services?.forEach { s -> s.permission?.let { perms += it } }   // declared services (accessibility, admin…)
        val risk = permissionRisk(perms)
        var score = risk.first
        val reasons = risk.second.toMutableList()

        val inst = installer(pkg)
        val sideloaded = inst == null || inst !in trustedStores
        if (sideloaded) { score += 15; reasons += "installed from outside an app store (${inst ?: "unknown source"})" }
        if (pkg in enabledA11y) { score += if (sideloaded) 40 else 10; reasons += "accessibility service is ENABLED (can read screen & tap for you)" }
        if (pkg in activeAdmins) { score += if (sideloaded) 30 else 5; reasons += "is an active device administrator" }
        val smsPerm = "android.permission.READ_SMS" in perms || "android.permission.RECEIVE_SMS" in perms
        if (smsPerm && pkg != defaultSms && sideloaded) { score += 10; reasons += "reads SMS but is not your SMS app (OTP theft risk)" }
        if (sideloaded && pm.getLaunchIntentForPackage(pkg) == null) { score += 20; reasons += "has no app icon (hidden app)" }
        if (deep && sideloaded) {
            val (cs, cr) = Deep.apkCodeRisk(File(ai.sourceDir ?: ""))
            score += cs; reasons += cr
        }
        if (cloud && sideloaded && apkHash.isNotEmpty()) {
            runCatching { Cloud.vtFile(ctx, apkHash) }.getOrNull()?.let { r ->
                Cloud.verdict(r, Store.str(ctx, "vt_threshold", "3").toIntOrNull() ?: 3)?.let { v ->
                    return d(v, "Cloud." + (r.label.ifBlank { "Android.Malware" }), "cloud", if (v == Verdict.MALICIOUS) 100 else 60,
                        listOf("${r.malicious} of the VirusTotal engines flag this app") + reasons, apkHash)
                }
            }
        }

        return when {
            score >= 70 -> d(Verdict.MALICIOUS, "Android.HighRisk.Behavior", "heuristic", score, reasons, apkHash)
            score >= 45 -> d(Verdict.SUSPICIOUS, "Android.PUA.Risky", "heuristic", score, reasons, apkHash)
            else -> null
        }
    }

    @Suppress("DEPRECATION")
    /** Full scans (includeSystem = true) also analyse the code inside sideloaded apps. */
    fun scanAll(includeSystem: Boolean, onProgress: (Int, Int, String) -> Unit, onDetect: (Detection) -> Unit): Int {
        val deep = includeSystem
        val apps = pm.getInstalledApplications(0).filter {
            includeSystem || (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 || (it.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        }
        apps.forEachIndexed { i, ai ->
            if (cancel.get()) return i
            onProgress(i + 1, apps.size, ai.packageName)
            runCatching { scanPackage(ai.packageName, deep = deep) }.getOrNull()?.let(onDetect)
        }
        return apps.size
    }
}
