package africa.adgroup.hakiflow

import africa.adgroup.hakiflow.auth.BackupCodes
import africa.adgroup.hakiflow.auth.Base32
import africa.adgroup.hakiflow.auth.SecretBox
import africa.adgroup.hakiflow.auth.Totp
import africa.adgroup.hakiflow.files.ClamdScanner
import africa.adgroup.hakiflow.files.ScanResult
import africa.adgroup.hakiflow.notify.Channel
import africa.adgroup.hakiflow.notify.Contacts
import java.net.ServerSocket
import java.security.SecureRandom
import kotlin.concurrent.thread
import kotlin.test.*

class ConfigAndCryptoTest {
    private fun hex(n: Int) = ByteArray(n).also(SecureRandom()::nextBytes).joinToString("") { "%02x".format(it) }

    private fun goodEnv() = mapOf(
        "HAKIFLOW_DB_URL" to "jdbc:postgresql://db:5432/hakiflow",
        "HAKIFLOW_DB_USER" to "haki_app",
        "HAKIFLOW_DB_PASSWORD" to hex(24),
        "HAKIFLOW_PUBLIC_URL" to "https://hakiflow.example.org",
        "HAKIFLOW_MFA_KEY" to hex(32),
        "HAKIFLOW_EMAIL_PROVIDER" to "resend",
        "RESEND_API_KEY" to "re_" + hex(20),
        "HAKIFLOW_EMAIL_FROM" to "HakiFlow <no-reply@hakiflow.example.org>",
    )

    @Test fun `valid production config loads`() {
        val c = Config.fromEnv(goodEnv())
        assertTrue(c.production)
        assertEquals(32, c.mfaKey.size)
        assertIs<EmailConfig.Resend>(c.email)
    }

    @Test fun `every problem is reported at once`() {
        val e = assertFailsWith<ConfigError> { Config.fromEnv(mapOf("HAKIFLOW_DB_URL" to "postgres://x")) }
        val all = e.problems.joinToString("\n")
        for (needle in listOf("jdbc:postgresql", "HAKIFLOW_DB_USER", "HAKIFLOW_DB_PASSWORD", "HAKIFLOW_PUBLIC_URL", "HAKIFLOW_MFA_KEY", "console"))
            assertTrue(needle in all, "missing problem about $needle in:\n$all")
    }

    @Test fun `weak and placeholder secrets are refused in production`() {
        fun problems(k: String, v: String) = runCatching { Config.fromEnv(goodEnv() + (k to v)) }.exceptionOrNull().let { (it as? ConfigError)?.problems.orEmpty() }
        assertTrue(problems("HAKIFLOW_DB_PASSWORD", "short").any { "at least" in it })
        assertTrue(problems("HAKIFLOW_DB_PASSWORD", "change-me-".repeat(3)).any { "placeholder" in it })
        assertTrue(problems("HAKIFLOW_DB_PASSWORD", "a".repeat(24)).any { "entropy" in it })
        assertTrue(problems("HAKIFLOW_MFA_KEY", "abcd").any { "HAKIFLOW_MFA_KEY" in it })
        assertTrue(problems("HAKIFLOW_PUBLIC_URL", "http://insecure.example.org").any { "https" in it })
        assertTrue(problems("HAKIFLOW_DB_USER", "postgres").any { "superuser" in it })
        assertTrue(problems("HAKIFLOW_SMS_PROVIDER", "africastalking").any { "AT_API_KEY" in it })
    }

    @Test fun `development mode is lenient but still needs the database`() {
        val c = Config.fromEnv(mapOf("HAKIFLOW_ENV" to "development", "HAKIFLOW_DB_URL" to "jdbc:postgresql://localhost/h",
            "HAKIFLOW_DB_USER" to "haki_app", "HAKIFLOW_DB_PASSWORD" to hex(4)))
        assertFalse(c.production)
        assertFailsWith<ConfigError> { Config.fromEnv(mapOf("HAKIFLOW_ENV" to "development")) }
    }

    // RFC 6238 appendix B (SHA-1 seed). 6-digit codes are the last 6 digits of the 8-digit vectors.
    @Test fun `totp matches RFC 6238 vectors`() {
        val seed = "12345678901234567890".toByteArray()
        assertEquals("94287082", Totp.code(seed, Totp.step(59), digits = 8))
        assertEquals("07081804", Totp.code(seed, Totp.step(1111111109), digits = 8))
        assertEquals("14050471", Totp.code(seed, Totp.step(1111111111), digits = 8))
        assertEquals("287082", Totp.code(seed, Totp.step(59)))
        assertEquals("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Base32.encode(seed))
    }

    @Test fun `totp accepts one step of drift and nothing more`() {
        val seed = Totp.newSecret()
        val t = 1_800_000_000L
        assertNotNull(Totp.verify(seed, Totp.code(seed, Totp.step(t) - 1), t))
        assertNotNull(Totp.verify(seed, Totp.code(seed, Totp.step(t) + 1), t))
        assertNull(Totp.verify(seed, Totp.code(seed, Totp.step(t) - 2), t))
        assertNull(Totp.verify(seed, "12345", t))
    }

    @Test fun `secret box is bound to its row`() {
        val box = SecretBox(ByteArray(32) { it.toByte() })
        val sealed = box.seal("seed".toByteArray(), "user-1")
        assertEquals("seed", String(box.open(sealed, "user-1")))
        assertNotEquals(sealed, box.seal("seed".toByteArray(), "user-1")) // random IV
        assertFails { box.open(sealed, "user-2") }
        assertFails { SecretBox(ByteArray(32)).open(sealed, "user-1") }
    }

    @Test fun `backup codes are normalised before hashing`() {
        val code = BackupCodes.generate().first()
        assertTrue(code.matches(Regex("^[a-z2-9]{5}-[a-z2-9]{5}$")))
        assertContentEquals(BackupCodes.hash(code), BackupCodes.hash(code.uppercase().replace("-", " ")))
    }

    @Test fun `contacts are parsed to a channel`() {
        assertEquals(Channel.sms to "+254712345678", Contacts.parse("0712 345 678"))
        assertEquals(Channel.sms to "+254112345678", Contacts.parse("+254-112-345-678"))
        assertEquals(Channel.email to "a@b.co.ke", Contacts.parse("a@b.co.ke"))
        assertNull(Contacts.parse("call the office"))
        assertNull(Contacts.parse(null))
    }

    @Test fun `clamd INSTREAM protocol`() {
        fun fakeClamd(reply: String): Pair<Int, () -> ByteArray> {
            val server = ServerSocket(0)
            var received = ByteArray(0)
            val t = thread {
                server.accept().use { s ->
                    val input = java.io.DataInputStream(s.getInputStream())
                    val cmd = ByteArray(10).also { input.readFully(it) }
                    check(String(cmd) == "zINSTREAM\u0000")
                    val body = java.io.ByteArrayOutputStream()
                    while (true) { val n = input.readInt(); if (n == 0) break; body.write(ByteArray(n).also { input.readFully(it) }) }
                    received = body.toByteArray()
                    s.getOutputStream().write("stream: $reply\u0000".toByteArray())
                }
                server.close()
            }
            return server.localPort to { t.join(); received }
        }
        val (port, got) = fakeClamd("OK")
        val data = ByteArray(200_000) { (it % 251).toByte() }
        assertEquals(ScanResult.Clean, ClamdScanner(ClamdConfig("127.0.0.1", port)).scan(data.inputStream()))
        assertContentEquals(data, got())

        val (port2, _) = fakeClamd("Win.Test.EICAR_HDB-1 FOUND")
        assertEquals(ScanResult.Infected("Win.Test.EICAR_HDB-1"), ClamdScanner(ClamdConfig("127.0.0.1", port2)).scan("x".byteInputStream()))

        val closed = ServerSocket(0).let { val p = it.localPort; it.close(); p }
        assertIs<ScanResult.Error>(ClamdScanner(ClamdConfig("127.0.0.1", closed)).scan("x".byteInputStream()))
        assertIs<ScanResult.Error>(ClamdScanner.parse("INSTREAM size limit exceeded. ERROR"))
    }
}
