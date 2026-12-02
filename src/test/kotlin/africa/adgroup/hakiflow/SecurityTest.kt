package africa.adgroup.hakiflow

import africa.adgroup.hakiflow.ai.AiSigning
import io.ktor.http.HttpStatusCode
import kotlinx.serialization.json.jsonArray
import java.time.Duration
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class SecurityTest {

    @Test
    fun `AI request signature matches the Python AI service byte for byte`() {
        // Reference value produced by hakiflow_ai.security.sign in the haki-ai repository.
        val body = """{"context":{"request_id":"r-1"}}""".toByteArray()
        val sig = AiSigning.sign("k".repeat(40).toByteArray(), "k1", "1764662400", "abcdef0123456789abcdef0123456789", "POST", "/v1/tasks/classify", body)
        assertEquals("401a1f5d6df4a987da655ce266272c57de721687beedd5add8619ffbe741c31c", sig)
    }

    @Test
    fun `login, me and logout`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (_, email) = w.user(inst, "supervisor")
        val token = client.login(slug, email)
        val me = client.call("GET", "/v1/me", token)
        assertEquals(HttpStatusCode.OK, me.status)
        assertEquals("supervisor", me["role"])
        assertEquals(HttpStatusCode.NoContent, client.call("POST", "/v1/auth/logout", token).status)
        assertEquals(HttpStatusCode.Unauthorized, client.call("GET", "/v1/me", token).status)
    }

    @Test
    fun `wrong password, unknown user and unknown institution all look the same`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (_, email) = w.user(inst, "supervisor")
        for (body in listOf(
            mapOf("institution" to slug, "email" to email, "password" to "wrong password!!"),
            mapOf("institution" to slug, "email" to "nobody@test.ke", "password" to "whatever123456"),
            mapOf("institution" to "no-such-inst", "email" to email, "password" to "correct horse battery"),
        )) {
            val r = client.call("POST", "/v1/auth/login", body = body)
            assertEquals(HttpStatusCode.Unauthorized, r.status)
            assertEquals("invalid_credentials", r.error)
        }
    }

    @Test
    fun `account locks after repeated failures`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (_, email) = w.user(inst, "supervisor")
        repeat(5) { client.call("POST", "/v1/auth/login", body = mapOf("institution" to slug, "email" to email, "password" to "wrong password!!")) }
        val r = client.call("POST", "/v1/auth/login", body = mapOf("institution" to slug, "email" to email, "password" to "correct horse battery"))
        assertEquals(HttpStatusCode.Locked, r.status)
        w.clock.now = w.clock.now.plus(Duration.ofMinutes(16))
        client.login(slug, email) // lock expired
    }

    @Test
    fun `session expires after idle timeout and after absolute timeout`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (_, email) = w.user(inst, "supervisor")
        val t1 = client.login(slug, email)
        w.clock.now = w.clock.now.plus(Duration.ofMinutes(31))
        assertEquals(HttpStatusCode.Unauthorized, client.call("GET", "/v1/me", t1).status)

        val t2 = client.login(slug, email)
        repeat(26) { // keep it active every 29 minutes, past the 12 hour limit
            w.clock.now = w.clock.now.plus(Duration.ofMinutes(29))
            client.call("GET", "/v1/me", t2)
        }
        assertEquals(HttpStatusCode.Unauthorized, client.call("GET", "/v1/me", t2).status)
    }

    @Test
    fun `deactivating a user ends their sessions`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (_, adminEmail) = w.user(inst, "institution_admin")
        val (userId, email) = w.user(inst, "investigator")
        val admin = client.login(slug, adminEmail)
        val user = client.login(slug, email)
        assertEquals(HttpStatusCode.NoContent, client.call("PATCH", "/v1/admin/users/$userId", admin, mapOf("active" to false)).status)
        assertEquals(HttpStatusCode.Unauthorized, client.call("GET", "/v1/me", user).status)
    }

    @Test
    fun `no token, bad token`() = runApp {
        assertEquals(HttpStatusCode.Unauthorized, client.call("GET", "/v1/cases").status)
        assertEquals(HttpStatusCode.Unauthorized, client.call("GET", "/v1/cases", "not-a-token").status)
    }

    @Test
    fun `tenant isolation - another institution's case is invisible`() = runApp { w ->
        val (instA, slugA) = w.institution()
        val (instB, slugB) = w.institution()
        val a = client.login(slugA, w.user(instA, "supervisor").second)
        val b = client.login(slugB, w.user(instB, "supervisor").second)
        val caseA = client.newCase(slugA, a)

        assertEquals(HttpStatusCode.NotFound, client.call("GET", "/v1/cases/$caseA", b).status)
        assertEquals(HttpStatusCode.NotFound, client.call("GET", "/v1/cases/$caseA/documents", b).status)
        assertEquals(HttpStatusCode.NotFound, client.call("POST", "/v1/cases/$caseA/transition", b, mapOf("to" to "rejected", "note" to "x")).status)
        assertEquals(HttpStatusCode.NotFound, client.call("POST", "/v1/cases/$caseA/ai/classify", b, mapOf<String, Any>()).status)
        assertTrue(client.call("GET", "/v1/cases", b).json.jsonArray.isEmpty())
    }

    @Test
    fun `row-level security hides other tenants even if a query forgets the filter`() {
        val w = World()
        val (instA, slugA) = w.institution()
        val (instB, _) = w.institution()
        runApp(w) { client.call("POST", "/v1/public/$slugA/complaints", body = mapOf("subject" to "Subject here", "text" to "Some complaint text")) }
        // Deliberately unfiltered queries, as the application role:
        assertTrue(TestDb.app.tx(instA) { query("select id from cases") { 1 } }.isNotEmpty())
        assertTrue(TestDb.app.tx(instB) { query("select id from cases") { 1 } }.isEmpty())
        assertTrue(TestDb.app.tx(null) { query("select id from cases") { 1 } }.isEmpty())
        // And it cannot write into another tenant.
        assertFailsWith<java.sql.SQLException> {
            TestDb.app.tx(instB) { update("insert into audit_log (institution_id, action, entity_type) values (?, 'x', 'y')", instA) }
        }
    }

    @Test
    fun `audit log and documents cannot be changed or deleted`() {
        val w = World()
        val (inst, slug) = w.institution()
        runApp(w) { client.call("POST", "/v1/public/$slug/complaints", body = mapOf("subject" to "Subject here", "text" to "Some complaint text")) }
        // Not even the table owner can edit history.
        assertFailsWith<java.sql.SQLException> { TestDb.owner.tx(inst) { update("update audit_log set action = 'edited'") } }
        assertFailsWith<java.sql.SQLException> { TestDb.owner.tx(inst) { update("delete from audit_log") } }
        assertFailsWith<java.sql.SQLException> { TestDb.owner.tx(inst) { update("update case_documents set text_content = 'changed'") } }
        // The application role has no DELETE at all.
        assertFailsWith<java.sql.SQLException> { TestDb.app.tx(inst) { update("delete from cases") } }
    }

    @Test
    fun `unknown JSON fields are rejected`() = runApp { w ->
        val (_, slug) = w.institution()
        val r = client.call("POST", "/v1/public/$slug/complaints", body = mapOf("subject" to "Subject here", "text" to "Some complaint text", "status" to "closed"))
        assertEquals(HttpStatusCode.BadRequest, r.status)
    }

    @Test
    fun `malformed ids are 404 not 500`() = runApp { w ->
        val (inst, slug) = w.institution()
        val t = client.login(slug, w.user(inst, "supervisor").second)
        assertEquals(HttpStatusCode.NotFound, client.call("GET", "/v1/cases/not-a-uuid", t).status)
        assertEquals(HttpStatusCode.NotFound, client.call("GET", "/v1/cases/${UUID.randomUUID()}", t).status)
    }
}
