package com.aegisguard.antivirus

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URL
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * Web Shield + App Firewall, implemented as a local DNS-filtering VPN (no traffic leaves the phone through us
 * except DNS lookups, which are sent encrypted with DNS-over-HTTPS).
 *  - Blocks malware, phishing and (optionally) adult domains for every app and browser
 *  - Blocks internet access for chosen apps (Android 10+: every DNS lookup from those apps is refused)
 */
class ShieldVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    @Volatile private var running = false
    private val pool = Executors.newFixedThreadPool(8)
    private var out: FileOutputStream? = null
    private var blockedUids: Set<Int> = emptySet()
    private var categories: Set<String> = emptySet()

    companion object {
        private const val VPN_ADDR = "10.111.222.2"
        private const val DNS_ADDR = "10.111.222.1"
        val blockedCount = AtomicInteger(0)
        val recent = ConcurrentLinkedDeque<String>()
        @Volatile var active = false

        fun start(ctx: Context) { ctx.startService(Intent(ctx, ShieldVpnService::class.java)) }
        fun stop(ctx: Context) { ctx.startService(Intent(ctx, ShieldVpnService::class.java).setAction("stop")) }
        fun reload(ctx: Context) { if (active) ctx.startService(Intent(ctx, ShieldVpnService::class.java).setAction("reload")) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            "stop" -> { shutdown(); stopSelf(); return START_NOT_STICKY }
            "reload" -> { loadConfig(); return START_STICKY }
        }
        if (!running) startVpn()
        return START_STICKY
    }

    private fun loadConfig() {
        Blocklists.load(this)
        categories = Store.webCategories(this)
        blockedUids = Store.blockedApps(this).mapNotNull { pkg -> runCatching { packageManager.getApplicationInfo(pkg, 0).uid }.getOrNull() }.toSet()
    }

    private fun startVpn() {
        loadConfig()
        val b = Builder()
            .setSession("AegisGuard Web Shield")
            .addAddress(VPN_ADDR, 32)
            .addDnsServer(DNS_ADDR)
            .addRoute(DNS_ADDR, 32)
            .setBlocking(true)
        runCatching { b.addDisallowedApplication(packageName) }   // our own lookups (DoH) use the normal network
        tun = try { b.establish() } catch (e: Exception) { null }
        val fd = tun ?: run { Store.log(this, "Web Shield: VPN permission missing"); stopSelf(); return }
        running = true; active = true
        out = FileOutputStream(fd.fileDescriptor)
        Thread({ readLoop(FileInputStream(fd.fileDescriptor)) }, "aegis-dns").start()
        Store.log(this, "Web Shield started (${categories.joinToString()}; ${blockedUids.size} apps blocked)")
    }

    private fun shutdown() {
        running = false; active = false
        runCatching { tun?.close() }
        tun = null
        Store.log(this, "Web Shield stopped")
    }

    override fun onRevoke() { shutdown(); super.onRevoke() }
    override fun onDestroy() { shutdown(); pool.shutdownNow(); super.onDestroy() }

    private fun readLoop(input: FileInputStream) {
        val buf = ByteArray(32767)
        while (running) {
            val n = try { input.read(buf) } catch (e: Exception) { break }
            if (n <= 0) continue
            val pkt = buf.copyOf(n)
            pool.execute { runCatching { handle(pkt) } }
        }
    }

    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

    private fun handle(pkt: ByteArray) {
        if ((pkt[0].toInt() shr 4) != 4) return                 // IPv4 only (our DNS address is IPv4)
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        if (pkt[9].toInt() != 17 || pkt.size < ihl + 8 + 12) return  // UDP only
        val srcPort = u16(pkt, ihl); val dstPort = u16(pkt, ihl + 2)
        if (dstPort != 53) return
        val dns = pkt.copyOfRange(ihl + 8, minOf(pkt.size, u16(pkt, 2)))
        val (name, qEnd) = parseQuestion(dns) ?: return

        var block: String? = null
        if (Build.VERSION.SDK_INT >= 29 && blockedUids.isNotEmpty()) {
            val cm = getSystemService(ConnectivityManager::class.java)
            val src = InetSocketAddress(InetAddress.getByAddress(pkt.copyOfRange(12, 16)), srcPort)
            val dst = InetSocketAddress(InetAddress.getByAddress(pkt.copyOfRange(16, 20)), dstPort)
            val uid = runCatching { cm.getConnectionOwnerUid(OsConstants.IPPROTO_UDP, src, dst) }.getOrDefault(-1)
            if (uid in blockedUids) block = "app firewall"
        }
        if (block == null) {
            val cat = Blocklists.category(name)
            if (cat != null && (cat == "custom" || cat in categories)) block = cat
        }
        val reply = if (block != null) {
            blockedCount.incrementAndGet()
            recent.addFirst("${Store.now().substring(11)}  $name  ($block)")
            while (recent.size > 100) recent.pollLast()
            refused(dns, qEnd)
        } else resolve(dns) ?: return
        writeReply(pkt, ihl, reply)
    }

    /** Returns (qname, end offset of the question section). */
    private fun parseQuestion(d: ByteArray): Pair<String, Int>? {
        if (d.size < 17 || u16(d, 4) < 1) return null
        var o = 12
        val sb = StringBuilder()
        while (o < d.size) {
            val len = d[o].toInt() and 0xFF
            if (len == 0) { o++; break }
            if (len and 0xC0 != 0 || o + 1 + len > d.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(d, o + 1, len, Charsets.ISO_8859_1))
            o += 1 + len
        }
        if (o + 4 > d.size) return null
        return sb.toString().lowercase() to (o + 4)
    }

    /** NXDOMAIN answer containing only the header + question. */
    private fun refused(q: ByteArray, qEnd: Int): ByteArray {
        val r = q.copyOf(qEnd)
        r[2] = (0x80 or (q[2].toInt() and 0x79)).toByte()   // QR=1, keep opcode + RD
        r[3] = 0x83.toByte()                                  // RA=1, RCODE=3 (NXDOMAIN)
        for (i in 6..11) r[i] = 0                             // AN/NS/AR counts = 0
        return r
    }

    private fun upstream(): String = when {
        "adult" in categories -> "https://family.cloudflare-dns.com/dns-query"
        else -> "https://security.cloudflare-dns.com/dns-query"
    }

    /** Forwards the query with DNS-over-HTTPS (encrypted); falls back to plain UDP. */
    private fun resolve(q: ByteArray): ByteArray? {
        try {
            val c = URL(upstream()).openConnection() as HttpURLConnection
            c.requestMethod = "POST"; c.doOutput = true
            c.connectTimeout = 4000; c.readTimeout = 5000
            c.setRequestProperty("Content-Type", "application/dns-message")
            c.setRequestProperty("Accept", "application/dns-message")
            c.outputStream.use { it.write(q) }
            if (c.responseCode == 200) return c.inputStream.use { it.readBytes() }
        } catch (_: Exception) { }
        return try {
            DatagramSocket().use { s ->
                protect(s)
                s.soTimeout = 4000
                val server = InetAddress.getByName(if ("adult" in categories) "1.1.1.3" else "1.1.1.2")
                s.send(DatagramPacket(q, q.size, server, 53))
                val buf = ByteArray(4096)
                val p = DatagramPacket(buf, buf.size)
                s.receive(p)
                buf.copyOf(p.length)
            }
        } catch (_: Exception) { null }
    }

    private fun writeReply(req: ByteArray, ihl: Int, dns: ByteArray) {
        val total = 20 + 8 + dns.size
        val r = ByteArray(total)
        r[0] = 0x45; r[1] = 0
        r[2] = (total shr 8).toByte(); r[3] = total.toByte()
        r[4] = req[4]; r[5] = req[5]; r[6] = 0x40; r[7] = 0     // id, don't fragment
        r[8] = 64; r[9] = 17                                    // TTL, UDP
        System.arraycopy(req, 16, r, 12, 4)                     // src = original dst
        System.arraycopy(req, 12, r, 16, 4)                     // dst = original src
        var sum = 0
        for (i in 0 until 20 step 2) sum += u16(r, i)
        while (sum shr 16 != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        val cs = sum.inv() and 0xFFFF
        r[10] = (cs shr 8).toByte(); r[11] = cs.toByte()
        // UDP header: swap ports, checksum 0 (allowed for IPv4)
        r[20] = req[ihl + 2]; r[21] = req[ihl + 3]; r[22] = req[ihl]; r[23] = req[ihl + 1]
        val ulen = 8 + dns.size
        r[24] = (ulen shr 8).toByte(); r[25] = ulen.toByte(); r[26] = 0; r[27] = 0
        System.arraycopy(dns, 0, r, 28, dns.size)
        synchronized(this) { runCatching { out?.write(r) } }
    }
}
