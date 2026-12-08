package africa.adgroup.hakiflow.auth

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** RFC 6238 TOTP: HMAC-SHA1, 30-second steps, 6 digits (what authenticator apps expect). */
object Totp {
    const val STEP_SECONDS = 30L
    const val DIGITS = 6
    private val random = SecureRandom()

    fun newSecret(): ByteArray = ByteArray(20).also(random::nextBytes)

    fun code(secret: ByteArray, step: Long, digits: Int = DIGITS, algorithm: String = "HmacSHA1"): String {
        val mac = Mac.getInstance(algorithm).apply { init(SecretKeySpec(secret, algorithm)) }
        val h = mac.doFinal(ByteBuffer.allocate(8).putLong(step).array())
        val o = h.last().toInt() and 0x0f
        val bin = ((h[o].toInt() and 0x7f) shl 24) or ((h[o + 1].toInt() and 0xff) shl 16) or
            ((h[o + 2].toInt() and 0xff) shl 8) or (h[o + 3].toInt() and 0xff)
        var mod = 1
        repeat(digits) { mod *= 10 }
        return (bin % mod).toString().padStart(digits, '0')
    }

    fun step(epochSeconds: Long) = Math.floorDiv(epochSeconds, STEP_SECONDS)

    /**
     * Returns the matching step within ±1 step of now (clock drift), or null.
     * The caller must reject steps <= the last accepted one, so a code works once.
     */
    fun verify(secret: ByteArray, code: String, epochSeconds: Long): Long? {
        if (!code.matches(Regex("^\\d{$DIGITS}$"))) return null
        val now = step(epochSeconds)
        return (now - 1..now + 1).firstOrNull { MessageDigest.isEqual(code(secret, it).toByteArray(), code.toByteArray()) }
    }

    fun otpauthUri(secret: ByteArray, issuer: String, account: String): String {
        fun enc(s: String) = java.net.URLEncoder.encode(s, Charsets.UTF_8).replace("+", "%20")
        return "otpauth://totp/${enc(issuer)}:${enc(account)}?secret=${Base32.encode(secret)}&issuer=${enc(issuer)}&algorithm=SHA1&digits=$DIGITS&period=$STEP_SECONDS"
    }
}

object Base32 {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    fun encode(data: ByteArray): String {
        val sb = StringBuilder()
        var buffer = 0
        var bits = 0
        for (b in data) {
            buffer = (buffer shl 8) or (b.toInt() and 0xff)
            bits += 8
            while (bits >= 5) { sb.append(ALPHABET[(buffer shr (bits - 5)) and 31]); bits -= 5 }
        }
        if (bits > 0) sb.append(ALPHABET[(buffer shl (5 - bits)) and 31])
        return sb.toString()
    }
}

/**
 * AES-256-GCM for small secrets at rest (TOTP seeds). Output: base64(iv || ciphertext+tag).
 * The associated data binds a ciphertext to its row (the user id), so a seed copied
 * into another user's row fails to decrypt.
 */
class SecretBox(key: ByteArray) {
    init { require(key.size == 32) { "AES-256 key must be 32 bytes" } }
    private val key = SecretKeySpec(key.copyOf(), "AES")
    private val random = SecureRandom()

    fun seal(plaintext: ByteArray, aad: String): String {
        val iv = ByteArray(12).also(random::nextBytes)
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv)); updateAAD(aad.toByteArray()) }
        return Base64.getEncoder().encodeToString(iv + c.doFinal(plaintext))
    }

    fun open(sealed: String, aad: String): ByteArray {
        val raw = Base64.getDecoder().decode(sealed)
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, raw, 0, 12)); updateAAD(aad.toByteArray())
        }
        return c.doFinal(raw, 12, raw.size - 12)
    }
}

/** Single-use recovery codes: 10 random codes, shown once, stored as SHA-256. */
object BackupCodes {
    private const val ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789" // no look-alikes
    private val random = SecureRandom()

    fun generate(n: Int = 10): List<String> = List(n) {
        val s = (1..10).map { ALPHABET[random.nextInt(ALPHABET.length)] }.joinToString("")
        s.substring(0, 5) + "-" + s.substring(5)
    }

    fun normalize(code: String) = code.lowercase().filter { it.isLetterOrDigit() }
    fun hash(code: String): ByteArray = MessageDigest.getInstance("SHA-256").digest(normalize(code).toByteArray())
}
