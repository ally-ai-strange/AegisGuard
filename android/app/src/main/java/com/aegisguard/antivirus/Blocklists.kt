package com.aegisguard.antivirus

import android.content.Context
import java.io.File

/** Domain blocklists for Web Shield (malware, phishing, adult) + link analysis. */
object Blocklists {
    val CATEGORIES = listOf("malware", "phishing", "adult")
    @Volatile private var sets: Map<String, Set<String>> = emptyMap()
    private val ipRe = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    private fun file(ctx: Context, cat: String) = File(ctx.filesDir, "domains_$cat.txt")

    fun save(ctx: Context, cat: String, text: String): Int {
        val out = HashSet<String>()
        val urlHost = Regex("https?://([a-zA-Z0-9.-]+)")
        text.lineSequence().forEach { raw ->
            if ("http://" in raw || "https://" in raw) {           // CSV / URL lists (URLhaus exports)
                urlHost.findAll(raw).forEach { m ->
                    val h = m.groupValues[1].lowercase().trim('.')
                    if ('.' in h && !ipRe.matches(h)) out += h
                }
                return@forEach
            }
            val line = raw.substringBefore('#').trim().lowercase()
            if (line.isEmpty()) return@forEach
            val parts = line.split(Regex("\\s+"))
            val d = (if (parts.size >= 2 && (ipRe.matches(parts[0]) || parts[0] == "::")) parts[1] else parts[0]).trim('.')
            if ('.' in d && d != "localhost" && d != "0.0.0.0" && d != "broadcasthost") out += d
        }
        file(ctx, cat).writeText(out.joinToString("\n"))
        load(ctx)
        return out.size
    }

    @Synchronized
    fun load(ctx: Context) {
        val m = HashMap<String, Set<String>>()
        for (c in CATEGORIES + "custom") {
            val f = file(ctx, c)
            m[c] = if (f.exists()) f.readLines().map { it.trim() }.filter { it.isNotEmpty() }.toHashSet() else emptySet()
        }
        sets = m
    }

    fun counts(): Map<String, Int> = sets.mapValues { it.value.size }

    /** Category of a domain or any of its parent domains, or null. */
    fun category(domain: String): String? {
        val parts = domain.lowercase().trim('.').split('.')
        for (i in 0 until parts.size - 1) {
            val d = parts.subList(i, parts.size).joinToString(".")
            for ((c, s) in sets) if (d in s) return c
        }
        return null
    }

    private val brands = listOf("paypal", "apple", "microsoft", "google", "facebook", "instagram", "whatsapp", "amazon", "netflix",
        "binance", "coinbase", "gcash", "maya", "bdo", "bpi", "metrobank", "lazada", "shopee", "alrajhi", "stcpay", "absher", "dhl", "fedex")
    private val official = listOf("google.com", "googleapis.com", "gstatic.com", "youtube.com", "microsoft.com", "live.com", "office.com",
        "apple.com", "icloud.com", "amazon.com", "facebook.com", "fbcdn.net", "instagram.com", "whatsapp.com", "whatsapp.net", "netflix.com",
        "paypal.com", "binance.com", "coinbase.com", "gcash.com", "maya.ph", "bdo.com.ph", "bpi.com.ph", "metrobank.com.ph", "lazada.com.ph",
        "shopee.ph", "alrajhibank.com.sa", "stcpay.com.sa", "absher.sa", "dhl.com", "fedex.com")
    private val badTlds = listOf(".zip", ".mov", ".top", ".xyz", ".icu", ".cfd", ".sbs", ".click", ".tk", ".ml", ".gq", ".cf", ".ga")

    /** Returns (verdict or null, reasons). */
    fun analyzeUrl(url: String): Pair<Verdict?, List<String>> {
        val u = runCatching { android.net.Uri.parse(if ("://" in url) url else "http://$url") }.getOrNull() ?: return null to emptyList()
        val host = (u.host ?: "").lowercase()
        if (host.isEmpty()) return null to listOf("not a valid link")
        when (category(host)) {
            "malware", "custom" -> return Verdict.MALICIOUS to listOf("listed as a malware site")
            "phishing" -> return Verdict.MALICIOUS to listOf("listed as a phishing site")
        }
        var score = 0
        val r = mutableListOf<String>()
        if (ipRe.matches(host)) { score += 30; r += "uses a raw IP address" }
        if ("xn--" in host) { score += 35; r += "look-alike (internationalised) domain" }
        if ('@' in (u.encodedAuthority ?: "")) { score += 40; r += "'@' trick hides the real destination" }
        if (host.count { it == '.' } >= 4) { score += 15; r += "many sub-domains" }
        if (badTlds.any { host.endsWith(it) }) { score += 15; r += "high-abuse top-level domain" }
        val isOfficial = official.any { host == it || host.endsWith(".$it") }
        if (!isOfficial) brands.firstOrNull { it in host }?.let { score += 35; r += "mentions '$it' but is not its official site" }
        if (score > 0 && Regex("login|verify|secure|account|update|wallet|signin|unlock").containsMatchIn(host + (u.path ?: ""))) {
            score += 10; r += "credential-harvesting keywords"
        }
        if (category(host) == "adult") r += "adult content"
        return when {
            score >= 60 -> Verdict.MALICIOUS to r
            score >= 30 -> Verdict.SUSPICIOUS to r
            else -> null to r
        }
    }
}
