package com.aegisguard.antivirus

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest

/** Cloud reputation: VirusTotal (70+ engines) and Have I Been Pwned. Call from background threads only. */
object Cloud {
    private var lastCall = 0L
    private val lock = Any()

    data class VtResult(val known: Boolean, val malicious: Int = 0, val suspicious: Int = 0, val harmless: Int = 0, val label: String = "")

    private fun get(url: String, headers: Map<String, String>): Pair<Int, String> {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 15000; c.readTimeout = 30000
        c.setRequestProperty("User-Agent", "AegisGuard-Android/2.0")
        headers.forEach { (k, v) -> c.setRequestProperty(k, v) }
        val code = c.responseCode
        val body = (if (code in 200..299) c.inputStream else c.errorStream)?.bufferedReader()?.use { it.readText() } ?: ""
        return code to body
    }

    private fun cacheFile(ctx: Context) = File(ctx.filesDir, "vt_cache.json")

    /** Looks up a SHA-256 on VirusTotal (free key: 4 lookups/min). Returns null if no API key is set. */
    fun vtFile(ctx: Context, sha256: String): VtResult? {
        val key = Store.str(ctx, "vt_key")
        if (key.isBlank()) return null
        val cache = runCatching { JSONObject(cacheFile(ctx).readText()) }.getOrDefault(JSONObject())
        cache.optJSONObject(sha256)?.let { o ->
            if (System.currentTimeMillis() - o.optLong("t") < 7L * 86400_000)
                return VtResult(o.optBoolean("known"), o.optInt("m"), o.optInt("s"), o.optInt("h"), o.optString("l"))
        }
        synchronized(lock) {
            val wait = 15_500 - (System.currentTimeMillis() - lastCall)
            if (wait > 0) Thread.sleep(wait)
            lastCall = System.currentTimeMillis()
        }
        val (code, body) = get("https://www.virustotal.com/api/v3/files/$sha256", mapOf("x-apikey" to key))
        val res = when (code) {
            404 -> VtResult(false)
            in 200..299 -> {
                val a = JSONObject(body).getJSONObject("data").getJSONObject("attributes")
                val st = a.optJSONObject("last_analysis_stats") ?: JSONObject()
                val label = a.optJSONObject("popular_threat_classification")?.optString("suggested_threat_label") ?: ""
                VtResult(true, st.optInt("malicious"), st.optInt("suspicious"), st.optInt("harmless"), label)
            }
            else -> throw RuntimeException("VirusTotal HTTP $code")
        }
        cache.put(sha256, JSONObject().put("t", System.currentTimeMillis()).put("known", res.known)
            .put("m", res.malicious).put("s", res.suspicious).put("h", res.harmless).put("l", res.label))
        runCatching { cacheFile(ctx).writeText(cache.toString()) }
        return res
    }

    fun verdict(r: VtResult?, threshold: Int = 3): Verdict? = when {
        r == null || !r.known -> null
        r.malicious >= threshold -> Verdict.MALICIOUS
        r.malicious >= 1 || r.suspicious >= 2 -> Verdict.SUSPICIOUS
        else -> null
    }

    /** Count of times a password appears in breaches. Only 5 hash characters leave the device (k-anonymity). */
    fun pwnedCount(password: String): Int {
        val h = MessageDigest.getInstance("SHA-1").digest(password.toByteArray()).joinToString("") { "%02X".format(it) }
        val (code, body) = get("https://api.pwnedpasswords.com/range/${h.take(5)}", mapOf("Add-Padding" to "true"))
        if (code !in 200..299) throw RuntimeException("HTTP $code")
        return body.lineSequence().map { it.trim().split(":") }.firstOrNull { it.size == 2 && it[0] == h.substring(5) }?.get(1)?.toIntOrNull() ?: 0
    }

    /** Breaches for an email address. Requires a Have I Been Pwned API key. */
    fun breaches(ctx: Context, email: String): List<String> {
        val key = Store.str(ctx, "hibp_key")
        if (key.isBlank()) throw RuntimeException("Email breach checks need a Have I Been Pwned API key (Settings). Password checks are free.")
        val (code, body) = get("https://haveibeenpwned.com/api/v3/breachedaccount/${URLEncoder.encode(email, "UTF-8")}?truncateResponse=false",
            mapOf("hibp-api-key" to key))
        if (code == 404) return emptyList()
        if (code !in 200..299) throw RuntimeException("HTTP $code")
        val a = org.json.JSONArray(body)
        return (0 until a.length()).map { val o = a.getJSONObject(it); "${o.optString("Title")} (${o.optString("BreachDate")})" }
    }
}
