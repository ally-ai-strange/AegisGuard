package com.aegisguard.antivirus

import android.content.Context
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/** Password vault: AES-256-GCM with a key derived from the master password (PBKDF2-SHA256, 150k iterations). */
class Vault private constructor(private val ctx: Context, private val master: String, private var salt: ByteArray) {
    data class Entry(val site: String, val user: String, val password: String)
    val entries = mutableListOf<Entry>()

    companion object {
        private const val ITER = 150_000
        fun file(ctx: Context) = File(ctx.filesDir, "vault.json")
        fun exists(ctx: Context) = file(ctx).exists()

        private fun key(master: String, salt: ByteArray): SecretKeySpec {
            val spec = PBEKeySpec(master.toCharArray(), salt, ITER, 256)
            return SecretKeySpec(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded, "AES")
        }

        fun create(ctx: Context, master: String): Vault {
            require(master.length >= 8) { "Master password must be at least 8 characters" }
            val v = Vault(ctx, master, ByteArray(16).also { SecureRandom().nextBytes(it) })
            v.save(); return v
        }

        fun open(ctx: Context, master: String): Vault {
            val doc = JSONObject(file(ctx).readText())
            val salt = Base64.decode(doc.getString("salt"), Base64.NO_WRAP)
            val iv = Base64.decode(doc.getString("iv"), Base64.NO_WRAP)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key(master, salt), GCMParameterSpec(128, iv))
            val plain = try { c.doFinal(Base64.decode(doc.getString("data"), Base64.NO_WRAP)) }
                        catch (e: Exception) { throw IllegalArgumentException("Wrong master password") }
            val v = Vault(ctx, master, salt)
            val a = JSONArray(String(plain))
            for (i in 0 until a.length()) a.getJSONObject(i).let { v.entries += Entry(it.getString("s"), it.getString("u"), it.getString("p")) }
            return v
        }

        fun generate(len: Int = 20): String {
            val chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#\$%^&*-_=+?"
            val r = SecureRandom()
            while (true) {
                val p = (1..len).map { chars[r.nextInt(chars.length)] }.joinToString("")
                if (p.any { it.isUpperCase() } && p.any { it.isLowerCase() } && p.any { it.isDigit() }) return p
            }
        }

        fun strength(p: String): Int {
            var s = 0
            if (p.length >= 8) s++
            if (p.length >= 12) s++
            if (listOf(p.any { it.isLowerCase() }, p.any { it.isUpperCase() }, p.any { it.isDigit() }, p.any { !it.isLetterOrDigit() }).count { it } >= 3) s++
            if (p.length >= 16) s++
            return s
        }
    }

    fun save() {
        val a = JSONArray()
        entries.forEach { a.put(JSONObject().put("s", it.site).put("u", it.user).put("p", it.password)) }
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key(master, salt), GCMParameterSpec(128, iv))
        val ct = c.doFinal(a.toString().toByteArray())
        file(ctx).writeText(JSONObject().put("v", 1).put("salt", Base64.encodeToString(salt, Base64.NO_WRAP))
            .put("iv", Base64.encodeToString(iv, Base64.NO_WRAP)).put("data", Base64.encodeToString(ct, Base64.NO_WRAP)).toString())
    }

    fun add(e: Entry) { entries += e; save() }
    fun remove(i: Int) { entries.removeAt(i); save() }
    fun issues(): Map<Int, String> {
        val m = HashMap<Int, String>(); val seen = HashMap<String, Int>()
        entries.forEachIndexed { i, e ->
            seen[e.password]?.let { m[i] = "reused (same as ${entries[it].site})" }
            seen.putIfAbsent(e.password, i)
            if (strength(e.password) < 3) m.putIfAbsent(i, "weak")
        }
        return m
    }
}
