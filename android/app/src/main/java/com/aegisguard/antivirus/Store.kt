package com.aegisguard.antivirus

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList

/** Shared state: active threats, ignore list, settings and event log. */
object Store {
    val threats = CopyOnWriteArrayList<Detection>()
    val listeners = CopyOnWriteArrayList<() -> Unit>()

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("aegis", Context.MODE_PRIVATE)

    fun addThreat(d: Detection) {
        threats.removeIf { it.target == d.target }
        threats.add(d)
        listeners.forEach { it() }
    }
    fun removeThreat(target: String) { threats.removeIf { it.target == target }; listeners.forEach { it() } }

    fun isIgnored(ctx: Context, target: String) = target in (prefs(ctx).getStringSet("ignored", emptySet()) ?: emptySet())
    fun ignore(ctx: Context, target: String) {
        val s = HashSet(prefs(ctx).getStringSet("ignored", emptySet()) ?: emptySet()); s += target
        prefs(ctx).edit().putStringSet("ignored", s).apply()
        removeThreat(target)
    }

    fun realtime(ctx: Context) = prefs(ctx).getBoolean("realtime", true)
    fun setRealtime(ctx: Context, on: Boolean) = prefs(ctx).edit().putBoolean("realtime", on).apply()
    fun updateUrl(ctx: Context) = prefs(ctx).getString("update_url",
        "https://raw.githubusercontent.com/ally-ai-strange/AegisGuard/main/definitions/signatures.json")!!
    fun setUpdateUrl(ctx: Context, url: String) = prefs(ctx).edit().putString("update_url", url).apply()
    fun lastScan(ctx: Context) = prefs(ctx).getString("last_scan", "Never")!!
    fun setLastScan(ctx: Context, s: String) = prefs(ctx).edit().putString("last_scan", s).apply()

    // ---- protection modules
    fun bool(ctx: Context, key: String, def: Boolean = false) = prefs(ctx).getBoolean(key, def)
    fun setBool(ctx: Context, key: String, v: Boolean) = prefs(ctx).edit().putBoolean(key, v).apply()
    fun str(ctx: Context, key: String, def: String = "") = prefs(ctx).getString(key, def) ?: def
    fun setStr(ctx: Context, key: String, v: String) = prefs(ctx).edit().putString(key, v).apply()
    fun set(ctx: Context, key: String) = prefs(ctx).getStringSet(key, emptySet())?.toSet() ?: emptySet()
    fun putSet(ctx: Context, key: String, v: Set<String>) = prefs(ctx).edit().putStringSet(key, v).apply()

    fun webCategories(ctx: Context): Set<String> =
        if (prefs(ctx).contains("web_categories")) set(ctx, "web_categories") else setOf("malware", "phishing")
    fun blockedApps(ctx: Context) = set(ctx, "blocked_apps")

    val DEFAULT_SOURCES = listOf(
        "defs:https://raw.githubusercontent.com/ally-ai-strange/AegisGuard/main/definitions/signatures.json",
        "hashes:https://mb-api.abuse.ch/v2/files/exports/{ABUSE_KEY}/recent.csv",
        "domains-malware:https://urlhaus-api.abuse.ch/v2/files/exports/{ABUSE_KEY}/recent.csv",
        "domains-phishing:https://phishing.army/download/phishing_army_blocklist.txt",
        "domains-adult:https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts"
    )
    fun sources(ctx: Context): List<String> {
        val s = str(ctx, "sources_v3")
        return if (s.isBlank()) DEFAULT_SOURCES else s.lines().map { it.trim() }.filter { it.isNotEmpty() }
    }

    // ---- PIN (app lock / anti-theft)
    fun hashPin(pin: String): String {
        val f = javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        val spec = javax.crypto.spec.PBEKeySpec(pin.toCharArray(), "AegisGuard-pin".toByteArray(), 50_000, 256)
        return f.generateSecret(spec).encoded.joinToString("") { "%02x".format(it) }
    }
    fun hasPin(ctx: Context) = str(ctx, "pin_hash").isNotEmpty()
    fun checkPin(ctx: Context, pin: String) = !hasPin(ctx) || hashPin(pin) == str(ctx, "pin_hash")
    fun setPin(ctx: Context, pin: String) = setStr(ctx, "pin_hash", if (pin.isEmpty()) "" else hashPin(pin))

    private val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
    fun now(): String = fmt.format(Date())

    fun log(ctx: Context, msg: String) {
        runCatching {
            val f = File(ctx.filesDir, "events.log")
            if (f.length() > 512 * 1024) f.writeText(f.readLines().takeLast(1000).joinToString("\n") + "\n")
            f.appendText("${now()}  $msg\n")
        }
    }
    fun readLog(ctx: Context): String = runCatching { File(ctx.filesDir, "events.log").readLines().takeLast(300).reversed().joinToString("\n") }.getOrDefault("")
}

/** Quarantine vault for files: XOR-encoded copy in private storage, original deleted. Restorable. */
object Quarantine {
    private const val KEY = 0xA7

    data class Item(val id: String, val original: String, val threat: String, val date: String)

    private fun dir(ctx: Context) = File(ctx.filesDir, "quarantine").apply { mkdirs() }
    private fun index(ctx: Context) = File(dir(ctx), "index.json")

    fun list(ctx: Context): List<Item> = runCatching {
        val a = JSONArray(index(ctx).readText())
        (0 until a.length()).map { a.getJSONObject(it).let { o -> Item(o.getString("id"), o.getString("original"), o.getString("threat"), o.getString("date")) } }
    }.getOrDefault(emptyList())

    private fun save(ctx: Context, items: List<Item>) {
        val a = JSONArray()
        items.forEach { a.put(JSONObject().put("id", it.id).put("original", it.original).put("threat", it.threat).put("date", it.date)) }
        index(ctx).writeText(a.toString(1))
    }

    private fun xorCopy(src: File, dst: File) {
        FileInputStream(src).use { ins -> FileOutputStream(dst).use { out ->
            val buf = ByteArray(1 shl 16)
            while (true) {
                val n = ins.read(buf); if (n <= 0) break
                for (i in 0 until n) buf[i] = (buf[i].toInt() xor KEY).toByte()
                out.write(buf, 0, n)
            }
        } }
    }

    @Synchronized
    fun quarantine(ctx: Context, path: String, threat: String): Boolean {
        val src = File(path)
        if (!src.exists()) return false
        val id = UUID.randomUUID().toString()
        val dst = File(dir(ctx), "$id.qtn")
        return runCatching {
            xorCopy(src, dst)
            if (!src.delete()) { dst.delete(); return false }
            save(ctx, list(ctx) + Item(id, path, threat, Store.now()))
            true
        }.getOrDefault(false)
    }

    @Synchronized
    fun restore(ctx: Context, id: String): String? {
        val item = list(ctx).firstOrNull { it.id == id } ?: return null
        var target = File(item.original)
        if (target.exists()) target = File(target.parentFile, "restored_" + target.name)
        target.parentFile?.mkdirs()
        return runCatching {
            xorCopy(File(dir(ctx), "$id.qtn"), target)
            File(dir(ctx), "$id.qtn").delete()
            save(ctx, list(ctx).filter { it.id != id })
            Store.ignore(ctx, target.absolutePath)
            target.absolutePath
        }.getOrNull()
    }

    @Synchronized
    fun delete(ctx: Context, id: String) {
        File(dir(ctx), "$id.qtn").delete()
        save(ctx, list(ctx).filter { it.id != id })
    }
}
