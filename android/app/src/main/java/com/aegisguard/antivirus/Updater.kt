package com.aegisguard.antivirus

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/** Downloads definitions (AegisGuard JSON or plain SHA-256 list) and merges them into local storage. */
object Updater {
    /** Updates from every configured source (definitions, hash feeds, Web Shield domain lists). */
    fun updateAll(ctx: Context, onLog: (String) -> Unit = {}): String {
        var ok = 0
        for (src in Store.sources(ctx)) {
            val kind = listOf("defs", "hashes", "domains-malware", "domains-phishing", "domains-adult").firstOrNull { src.startsWith("$it:") }
            var url = if (kind != null) src.substring(kind.length + 1).trim() else src.trim()
            if ("{ABUSE_KEY}" in url) {
                val key = Store.str(ctx, "abuse_key")
                if (key.isBlank()) { onLog("Skipped abuse.ch feed: add your free Auth-Key in Settings"); continue }
                url = url.replace("{ABUSE_KEY}", key)
            }
            if (kind != null && kind.startsWith("domains-")) {
                val text = fetch(url)
                if (text == null) { onLog("Failed: $url"); continue }
                val n = Blocklists.save(ctx, kind.removePrefix("domains-"), text)
                onLog("Web Shield ${kind.removePrefix("domains-")}: $n domains"); ok++
            } else {
                val msg = update(ctx, url)
                onLog(msg); if (!msg.startsWith("Update failed") && !msg.startsWith("Set your") && !msg.startsWith("No ") && !msg.startsWith("Invalid")) ok++
            }
        }
        ShieldVpnService.reload(ctx)
        Store.setStr(ctx, "last_update", System.currentTimeMillis().toString())
        val msg = "$ok sources updated · ${Definitions.count} signatures · Web Shield ${Blocklists.counts().filterKeys { it != "custom" }.values.sum()} domains"
        Store.log(ctx, msg)
        return msg
    }

    private fun fetch(url: String): String? = try {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 15000; c.readTimeout = 60000
        c.setRequestProperty("User-Agent", "AegisGuard-Android/2.0")
        if (c.responseCode in 200..299) c.inputStream.bufferedReader().use { it.readText() } else null
    } catch (e: Exception) { null }

    fun update(ctx: Context, url: String): String {
        if (url.isBlank() || url.contains("YOUR_GITHUB_USER"))
            return "Set your definitions URL first (tap the update URL field)."
        val text = try {
            val c = URL(url).openConnection() as HttpURLConnection
            c.connectTimeout = 15000; c.readTimeout = 30000
            c.setRequestProperty("User-Agent", "AegisGuard-Android/1.0")
            if (c.responseCode !in 200..299) return "Update failed: HTTP ${c.responseCode}" + if ("abuse.ch" in url) " (check your abuse.ch Auth-Key)" else ""
            c.inputStream.bufferedReader().use { it.readText() }
        } catch (e: Exception) {
            return "Update failed: ${e.message}"
        }
        val trimmed = text.trimStart()
        if (trimmed.startsWith("{")) {
            val incoming = runCatching { JSONObject(trimmed) }.getOrElse { return "Invalid definitions file" }
            val file = Definitions.userFile(ctx)
            val merged = runCatching { JSONObject(file.readText()) }.getOrDefault(JSONObject())
            if (incoming.optString("version", "0") > merged.optString("version", "0")) merged.put("version", incoming.optString("version"))
            for (key in listOf("sha256", "android_packages", "android_cert_sha256")) {
                val dst = merged.optJSONObject(key) ?: JSONObject()
                incoming.optJSONObject(key)?.let { src -> src.keys().forEach { dst.put(it, src.get(it)) } }
                merged.put(key, dst)
            }
            for (key in listOf("patterns", "rules")) {
                val byName = LinkedHashMap<String, JSONObject>()
                listOfNotNull(merged.optJSONArray(key), incoming.optJSONArray(key)).forEach { a ->
                    for (i in 0 until a.length()) a.getJSONObject(i).let { byName[it.getString("name")] = it }
                }
                merged.put(key, JSONArray(byName.values.toList()))
            }
            file.writeText(merged.toString())
        } else {
            val hashes = Regex("(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])").findAll(trimmed).map { it.value.lowercase() }.toSet()
            if (hashes.isEmpty()) return "No definitions found at that URL"
            val f = Definitions.hashFile(ctx)
            val all = (if (f.exists()) f.readLines().toSet() else emptySet()) + hashes
            f.writeText(all.joinToString("\n"))
        }
        Definitions.load(ctx)
        val msg = "Definitions updated: ${Definitions.count} signatures (v${Definitions.version})"
        Store.log(ctx, msg)
        return msg
    }
}
