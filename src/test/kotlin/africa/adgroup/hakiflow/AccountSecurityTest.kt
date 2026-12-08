package africa.adgroup.hakiflow

import africa.adgroup.hakiflow.auth.Totp
import io.ktor.http.HttpStatusCode
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.util.Base64
import kotlin.test.*

class AccountSecurityTest {

    private fun outbox(recipient: String) = TestDb.owner.tx(null) {
        query("select template, body, status from outbox_messages where recipient = ? order by created_at", recipient) {
            Triple(it.getString(1), it.getString(2), it.getString(3))
        }
    }

    private fun tokenFrom(body: String) = Regex("token=([A-Za-z0-9_-]+)").find(body)!!.groupValues[1]

    // ---------------------------------------------------------------- password reset

    @Test fun `forgot password answers the same for unknown accounts and queues nothing`() = runApp { w ->
        val (_, slug) = w.institution()
        val r1 = client.call("POST", "/v1/auth/forgot-password", body = mapOf("institution" to slug, "email" to "nobody@test.ke"))
        val r2 = client.call("POST", "/v1/auth/forgot-password", body = mapOf("institution" to "no-such-inst", "email" to "nobody@test.ke"))
        assertEquals(HttpStatusCode.OK, r1.status); assertEquals(r1.body, r2.body)
        assertTrue(outbox("nobody@test.ke").isEmpty())
    }

    @Test fun `reset is single use, revokes sessions and clears lockout`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (_, email) = w.user(inst, "intake_officer")
        val oldSession = client.login(slug, email)
        // Lock the account first.
        repeat(5) { client.call("POST", "/v1/auth/login", body = mapOf("institution" to slug, "email" to email, "password" to "wrong-password-x")) }
        assertEquals("account_locked", client.call("POST", "/v1/auth/login", body = mapOf("institution" to slug, "email" to email, "password" to TEST_PASSWORD)).error)

        assertEquals(HttpStatusCode.OK, client.call("POST", "/v1/auth/forgot-password", body = mapOf("institution" to slug, "email" to email.uppercase())).status)
        val (template, body, status) = outbox(email).single()
        assertEquals("password_reset", template); assertEquals("pending", status)
        assertTrue(body.contains("https://app.hakiflow.test/reset-password?institution=$slug&token="))
        val token = tokenFrom(body)
        // Only the hash is stored.
        val stored = TestDb.owner.tx(null) { query("select token_hash from password_reset_tokens where institution_id = ?", inst) { it.getBytes(1) } }
        assertEquals(1, stored.size)
        assertFalse(stored[0].contentEquals(token.toByteArray()))

        val newPassword = randomSecret()
        assertEquals("password_too_short", client.call("POST", "/v1/auth/reset-password", body = mapOf("institution" to slug, "token" to token, "newPassword" to "short")).error)
        assertEquals(HttpStatusCode.NoContent, client.call("POST", "/v1/auth/reset-password", body = mapOf("institution" to slug, "token" to token, "newPassword" to newPassword)).status)
        assertEquals(HttpStatusCode.Unauthorized, client.call("GET", "/v1/me", oldSession).status)
        assertEquals("invalid_token", client.call("POST", "/v1/auth/reset-password", body = mapOf("institution" to slug, "token" to token, "newPassword" to randomSecret())).error)
        assertEquals("invalid_credentials", client.call("POST", "/v1/auth/login", body = mapOf("institution" to slug, "email" to email, "password" to TEST_PASSWORD)).error)
        client.login(slug, email, newPassword) // lockout cleared
        assertTrue(client.call("GET", "/v1/audit", client.login(slug, w.user(inst, "institution_admin").second), null).body.contains("auth.password_reset"))
    }

    @Test fun `reset tokens expire and cannot cross institutions`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (_, slugB) = w.institution()
        val (_, email) = w.user(inst, "investigator")
        client.call("POST", "/v1/auth/forgot-password", body = mapOf("institution" to slug, "email" to email))
        val token = tokenFrom(outbox(email).single().second)
        assertEquals("invalid_token", client.call("POST", "/v1/auth/reset-password", body = mapOf("institution" to slugB, "token" to token, "newPassword" to randomSecret())).error)
        w.clock.now = w.clock.now.plusSeconds(31 * 60)
        assertEquals("invalid_token", client.call("POST", "/v1/auth/reset-password", body = mapOf("institution" to slug, "token" to token, "newPassword" to randomSecret())).error)
    }

    @Test fun `reset requests are throttled per user`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (_, email) = w.user(inst, "investigator")
        repeat(5) { client.call("POST", "/v1/auth/forgot-password", body = mapOf("institution" to slug, "email" to email)) }
        assertEquals(3, outbox(email).size)
    }

    @Test fun `outbox delivers the reset email and then forgets the link`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (_, email) = w.user(inst, "investigator")
        client.call("POST", "/v1/auth/forgot-password", body = mapOf("institution" to slug, "email" to email))
        w.deps.outbox.runOnce()
        val msg = w.sender.sent.single { it.to == email }
        assertTrue(msg.text.contains("reset-password"))
        val (_, body, status) = outbox(email).single()
        assertEquals("sent", status); assertNull(body)
    }

    // ---------------------------------------------------------------- TOTP MFA

    private fun codeAt(secretB32: String, w: World): String = Totp.code(base32Decode(secretB32), Totp.step(w.clock.now.epochSecond))

    @Test fun `enrol, log in with a code, codes are single use, backup codes work once`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (_, email) = w.user(inst, "supervisor")
        val first = client.login(slug, email)
        val other = client.login(slug, email)

        val setup = client.call("POST", "/v1/auth/mfa/setup", first)
        assertEquals(HttpStatusCode.OK, setup.status)
        val secret = setup["secret"]!!
        assertTrue(setup["otpauthUri"]!!.startsWith("otpauth://totp/") && setup["otpauthUri"]!!.contains("secret=$secret"))
        // The seed is stored encrypted, never in clear.
        val stored = TestDb.owner.tx(null) { one("select totp_pending_enc from users where email = ?", email) { it.getString(1) } }!!
        assertFalse(stored.contains(secret)); assertFalse(Base64.getDecoder().decode(stored).toString(Charsets.ISO_8859_1).contains(secret))

        assertEquals("invalid_otp", client.call("POST", "/v1/auth/mfa/enable", first, mapOf("code" to "000000")).error)
        val enable = client.call("POST", "/v1/auth/mfa/enable", first, mapOf("code" to codeAt(secret, w)))
        val backup = enable.json.jsonObject["backupCodes"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertEquals(10, backup.size)
        assertEquals(HttpStatusCode.Unauthorized, client.call("GET", "/v1/me", other).status) // other sessions revoked
        assertEquals("true", client.call("GET", "/v1/me", first)["mfaEnabled"])

        val creds = mapOf("institution" to slug, "email" to email, "password" to TEST_PASSWORD)
        assertEquals("mfa_required", client.call("POST", "/v1/auth/login", body = creds).error)
        // The code used to enable cannot be reused.
        assertEquals("invalid_otp", client.call("POST", "/v1/auth/login", body = creds + ("otp" to codeAt(secret, w))).error)
        w.clock.now = w.clock.now.plusSeconds(30)
        val code = codeAt(secret, w)
        assertEquals(HttpStatusCode.OK, client.call("POST", "/v1/auth/login", body = creds + ("otp" to code)).status)
        assertEquals("invalid_otp", client.call("POST", "/v1/auth/login", body = creds + ("otp" to code)).error)
        // Wrong password with a valid-looking code is still just invalid_credentials.
        assertEquals("invalid_credentials", client.call("POST", "/v1/auth/login", body = creds + ("password" to "nope-nope-nope") + ("otp" to code)).error)

        assertEquals(HttpStatusCode.OK, client.call("POST", "/v1/auth/login", body = creds + ("otp" to backup[0].uppercase())).status)
        assertEquals("invalid_otp", client.call("POST", "/v1/auth/login", body = creds + ("otp" to backup[0])).error)

        val session = client.call("POST", "/v1/auth/login", body = creds + ("otp" to backup[1]))["token"]!!
        assertEquals("invalid_otp", client.call("POST", "/v1/auth/mfa/disable", session, mapOf("code" to "123456")).error)
        assertEquals(HttpStatusCode.NoContent, client.call("POST", "/v1/auth/mfa/disable", session, mapOf("code" to backup[2])).status)
        assertEquals(HttpStatusCode.OK, client.call("POST", "/v1/auth/login", body = creds).status)
    }

    @Test fun `wrong codes count towards lockout`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (_, email) = w.user(inst, "supervisor")
        val t = client.login(slug, email)
        val secret = client.call("POST", "/v1/auth/mfa/setup", t)["secret"]!!
        client.call("POST", "/v1/auth/mfa/enable", t, mapOf("code" to codeAt(secret, w)))
        val creds = mapOf("institution" to slug, "email" to email, "password" to TEST_PASSWORD, "otp" to "999999")
        repeat(5) { client.call("POST", "/v1/auth/login", body = creds) }
        assertEquals("account_locked", client.call("POST", "/v1/auth/login", body = creds).error)
    }

    @Test fun `administrator can reset a user's MFA`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (uid, email) = w.user(inst, "investigator")
        val admin = client.login(slug, w.user(inst, "institution_admin").second)
        val t = client.login(slug, email)
        val secret = client.call("POST", "/v1/auth/mfa/setup", t)["secret"]!!
        client.call("POST", "/v1/auth/mfa/enable", t, mapOf("code" to codeAt(secret, w)))
        assertEquals(HttpStatusCode.NoContent, client.call("PATCH", "/v1/admin/users/$uid", admin, mapOf("resetMfa" to true)).status)
        assertEquals(HttpStatusCode.OK, client.call("POST", "/v1/auth/login", body = mapOf("institution" to slug, "email" to email, "password" to TEST_PASSWORD)).status)
    }
}

fun base32Decode(s: String): ByteArray {
    val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    val out = java.io.ByteArrayOutputStream()
    var buffer = 0; var bits = 0
    for (ch in s) {
        buffer = (buffer shl 5) or alphabet.indexOf(ch); bits += 5
        if (bits >= 8) { out.write((buffer shr (bits - 8)) and 0xff); bits -= 8 }
    }
    return out.toByteArray()
}
