package africa.adgroup.hakiflow

import africa.adgroup.hakiflow.notify.AfricasTalkingSms
import africa.adgroup.hakiflow.notify.PermanentFailure
import africa.adgroup.hakiflow.notify.ResendEmail
import com.sun.net.httpserver.HttpServer
import io.ktor.client.HttpClient
import io.ktor.client.request.*
import io.ktor.client.statement.bodyAsBytes
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import kotlinx.serialization.json.*
import java.net.InetSocketAddress
import java.nio.file.Files
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.test.*

private const val EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*"

private suspend fun HttpClient.upload(caseId: String, token: String, bytes: ByteArray, type: String = "application/pdf", name: String = "receipt.pdf"): Resp {
    val r = post("/v1/cases/$caseId/attachments?filename=$name") {
        header("Authorization", "Bearer $token")
        contentType(ContentType.parse(type))
        setBody(bytes)
    }
    return Resp(r.status, r.bodyAsText())
}

private fun hmacHex(secret: String, data: String) =
    Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(secret.toByteArray(), "HmacSHA256")) }.doFinal(data.toByteArray()).joinToString("") { "%02x".format(it) }

class EvidenceAndNotificationTest {

    // ---------------------------------------------------------------- attachments + ClamAV quarantine

    @Test fun `clean file is promoted and downloadable with safe headers`() = runApp { w ->
        val (inst, slug) = w.institution()
        val officer = client.login(slug, w.user(inst, "intake_officer").second)
        val caseId = client.newCase(slug, officer)
        val data = "%PDF-1.7 receipt for KES 250,000".toByteArray()
        val up = client.upload(caseId, officer, data, name = "../../etc/receipt.pdf")
        assertEquals(HttpStatusCode.Created, up.status, up.body)
        assertEquals("clean", up["scanStatus"]); assertEquals("receipt.pdf", up["filename"])
        val id = up["id"]!!
        assertTrue(Files.exists(w.storageDir.resolve("clean/$id")))
        assertFalse(Files.exists(w.storageDir.resolve("incoming/$id")))

        val r = client.get("/v1/attachments/$id/content") { header("Authorization", "Bearer $officer") }
        assertEquals(HttpStatusCode.OK, r.status)
        assertContentEquals(data, r.bodyAsBytes())
        assertEquals("nosniff", r.headers["X-Content-Type-Options"])
        assertTrue(r.headers["Content-Disposition"]!!.startsWith("attachment"))
        assertEquals(1, client.call("GET", "/v1/cases/$caseId/attachments", officer).json.jsonArray.size)
    }

    @Test fun `infected file is quarantined and never served`() = runApp { w ->
        val (inst, slug) = w.institution()
        val officer = client.login(slug, w.user(inst, "intake_officer").second)
        val caseId = client.newCase(slug, officer)
        val up = client.upload(caseId, officer, EICAR.toByteArray(), type = "text/plain", name = "eicar.txt")
        assertEquals("infected", up["scanStatus"]); assertEquals("Win.Test.EICAR_HDB-1", up["scanDetail"])
        assertTrue(Files.exists(w.storageDir.resolve("quarantine/${up["id"]}")))
        assertEquals("attachment_not_clean", client.call("GET", "/v1/attachments/${up["id"]}/content", officer).error)
    }

    @Test fun `scanner outage fails closed and is retried`() = runApp { w ->
        val (inst, slug) = w.institution()
        val officer = client.login(slug, w.user(inst, "intake_officer").second)
        val caseId = client.newCase(slug, officer)
        w.scanner.down = true
        val up = client.upload(caseId, officer, "plain evidence".toByteArray(), type = "text/plain")
        assertEquals("scan_error", up["scanStatus"])
        assertEquals("attachment_not_clean", client.call("GET", "/v1/attachments/${up["id"]}/content", officer).error)
        w.scanner.down = false
        w.deps.attachments.rescan()
        assertEquals(HttpStatusCode.OK, client.call("GET", "/v1/attachments/${up["id"]}/content", officer).status)
    }

    @Test fun `uploads are checked for type, size and scope`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (instB, slugB) = w.institution()
        val officer = client.login(slug, w.user(inst, "intake_officer").second)
        val outsider = client.login(slugB, w.user(instB, "intake_officer").second)
        val auditor = client.login(slug, w.user(inst, "auditor").second)
        val caseId = client.newCase(slug, officer)
        assertEquals("unsupported_type", client.upload(caseId, officer, "MZ".toByteArray(), type = "application/x-msdownload").error)
        assertEquals("file_too_large", client.upload(caseId, officer, ByteArray(1024 * 1024 + 1)).error)
        assertEquals("empty_file", client.upload(caseId, officer, ByteArray(0)).error)
        assertEquals(HttpStatusCode.Forbidden, client.upload(caseId, auditor, "x".toByteArray()).status)
        assertEquals(HttpStatusCode.NotFound, client.upload(caseId, outsider, "x".toByteArray()).status)
        val id = client.upload(caseId, officer, "ok".toByteArray())["id"]
        assertEquals(HttpStatusCode.NotFound, client.call("GET", "/v1/attachments/$id/content", outsider).status)
    }

    // ---------------------------------------------------------------- outbox + citizen notifications

    @Test fun `status changes notify the submitter, except protected disclosures`() = runApp { w ->
        val (inst, slug) = w.institution()
        val officer = client.login(slug, w.user(inst, "intake_officer").second)
        val phone = "0722" + (100000..999999).random()
        client.call("POST", "/v1/public/$slug/complaints", body = mapOf("subject" to "Bribe at registry", "text" to "Asked for money to process a title.",
            "submitterName" to "W. Kamau", "submitterContact" to phone))
        client.call("POST", "/v1/public/$slug/complaints", body = mapOf("subject" to "Procurement fraud", "text" to "Inflated tender for desks.",
            "submitterName" to "Insider", "submitterContact" to "0733000111", "protectedDisclosure" to true))
        val caseId = client.call("GET", "/v1/cases", officer).json.jsonArray.first { it.jsonObject["subject"]!!.jsonPrimitive.content == "Bribe at registry" }.jsonObject["id"]!!.jsonPrimitive.content
        client.call("PATCH", "/v1/cases/$caseId/classification", officer, mapOf("category" to "bribery", "priority" to "high"))
        client.call("POST", "/v1/cases/$caseId/transition", officer, mapOf("to" to "registered"))
        w.deps.outbox.runOnce()
        val msgs = w.sender.sent.filter { it.to == "+254" + phone.drop(1) }
        assertEquals(2, msgs.size)
        assertTrue(msgs[0].text.contains("has been received") && msgs[1].text.contains("registered"))
        assertFalse(msgs.any { it.text.contains("title") }) // never case content
        assertTrue(w.sender.sent.none { it.to == "+254733000111" })
    }

    @Test fun `failed sends back off, then go dead`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (_, email) = w.user(inst, "investigator")
        client.call("POST", "/v1/auth/forgot-password", body = mapOf("institution" to slug, "email" to email))
        fun row() = TestDb.owner.tx(null) {
            one("select status, attempts, next_attempt_at, body from outbox_messages where recipient = ?", email) {
                listOf(it.getString(1), it.getInt(2), it.getTimestamp(3).toInstant(), it.getString(4))
            }!!
        }
        w.sender.failWith = { java.io.IOException("provider down") }
        w.deps.outbox.runOnce()
        val first = row()
        assertEquals("failed", first[0]); assertEquals(1, first[1])
        val delay = java.time.Duration.between(w.clock.now, first[2] as java.time.Instant).seconds
        assertTrue(delay in 30..36, "first retry after ~30s, got $delay")
        w.deps.outbox.runOnce() // not due yet
        assertEquals(1, row()[1])
        repeat(7) { w.clock.now = w.clock.now.plusSeconds(3600 * 2); w.deps.outbox.runOnce() }
        val last = row()
        assertEquals("dead", last[0]); assertEquals(8, last[1]); assertNull(last[3])
        w.clock.now = w.clock.now.plusSeconds(3600 * 2); w.sender.failWith = null
        w.deps.outbox.runOnce()
        assertTrue(w.sender.sent.none { it.to == email })
    }

    @Test fun `provider rejections are not retried`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (_, email) = w.user(inst, "investigator")
        client.call("POST", "/v1/auth/forgot-password", body = mapOf("institution" to slug, "email" to email))
        w.sender.failWith = { PermanentFailure("HTTP 422") }
        w.deps.outbox.runOnce()
        assertEquals("dead", TestDb.owner.tx(null) { one("select status from outbox_messages where recipient = ?", email) { it.getString(1) } })
    }

    @Test fun `delivery reports need a valid signature or token and land in the audit chain`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (_, email) = w.user(inst, "investigator")
        val admin = client.login(slug, w.user(inst, "institution_admin").second)
        client.call("POST", "/v1/auth/forgot-password", body = mapOf("institution" to slug, "email" to email))
        w.deps.outbox.runOnce()
        val providerId = TestDb.owner.tx(null) { one("select provider_message_id from outbox_messages where recipient = ?", email) { it.getString(1) } }!!
        val form = "id=$providerId&status=Success&phoneNumber=%2B254700000000&networkCode=63902"

        suspend fun dlr(query: String = "", sig: String? = null, body: String = form, type: ContentType = ContentType.Application.FormUrlEncoded) =
            client.post("/webhooks/sms/dlr/$slug$query") { contentType(type); sig?.let { header("X-HakiFlow-Signature", it) }; setBody(body) }.status

        assertEquals(HttpStatusCode.Unauthorized, dlr())
        assertEquals(HttpStatusCode.Unauthorized, dlr("?token=" + hmacHex(WEBHOOK_SECRET, "dlr:other-inst")))
        assertEquals(HttpStatusCode.Unauthorized, dlr(sig = "sha256=" + hmacHex(WEBHOOK_SECRET, form + "x")))
        assertEquals(HttpStatusCode.OK, dlr("?token=" + hmacHex(WEBHOOK_SECRET, "dlr:$slug")))
        assertEquals("Success", TestDb.owner.tx(null) { one("select delivery_status from outbox_messages where recipient = ?", email) { it.getString(1) } })

        val json = """{"id":"$providerId","status":"Failed","failureReason":"AbsentSubscriber"}"""
        assertEquals(HttpStatusCode.OK, dlr(sig = "sha256=" + hmacHex(WEBHOOK_SECRET, json), body = json, type = ContentType.Application.Json))
        val audit = client.call("GET", "/v1/audit", admin).body
        assertTrue(audit.contains("notification.delivery_report") && audit.contains("AbsentSubscriber"))
        assertEquals("true", client.call("GET", "/v1/audit/verify", admin)["intact"])
    }

    // ---------------------------------------------------------------- provider adapters (fake HTTP servers)

    private fun fakeHttp(status: Int, reply: String, record: MutableList<Triple<String, Map<String, String>, String>>): HttpServer =
        HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/") { ex ->
                record += Triple(ex.requestURI.path, ex.requestHeaders.mapValues { it.value.first() }.mapKeys { it.key.lowercase() }, ex.requestBody.readBytes().decodeToString())
                ex.sendResponseHeaders(status, reply.length.toLong()); ex.responseBody.use { it.write(reply.toByteArray()) }
            }
            start()
        }

    @Test fun `africas talking request and response`() {
        val rec = mutableListOf<Triple<String, Map<String, String>, String>>()
        val ok = """{"SMSMessageData":{"Message":"Sent to 1/1","Recipients":[{"statusCode":101,"number":"+254711000000","status":"Success","cost":"KES 0.8000","messageId":"ATXid_abc"}]}}"""
        val server = fakeHttp(201, ok, rec)
        try {
            val key = randomSecret()
            val sent = AfricasTalkingSms("sandbox", key, "HAKIFLOW", "http://127.0.0.1:${server.address.port}").send("+254711000000", "Hello & welcome")
            assertEquals("ATXid_abc", sent.messageId)
            val (path, headers, body) = rec.single()
            assertEquals("/version1/messaging", path)
            assertEquals(key, headers["apikey"]); assertEquals("application/json", headers["accept"])
            assertEquals("username=sandbox&to=%2B254711000000&message=Hello+%26+welcome&from=HAKIFLOW", body)
        } finally { server.stop(0) }

        val bad = fakeHttp(201, """{"SMSMessageData":{"Recipients":[{"statusCode":403,"status":"InvalidPhoneNumber","number":"x"}]}}""", rec)
        try { assertFailsWith<PermanentFailure> { AfricasTalkingSms("sandbox", randomSecret(), null, "http://127.0.0.1:${bad.address.port}").send("x", "y") } } finally { bad.stop(0) }
    }

    @Test fun `resend request and retry classification`() {
        val rec = mutableListOf<Triple<String, Map<String, String>, String>>()
        val server = fakeHttp(200, """{"id":"re_123"}""", rec)
        val key = randomSecret()
        try {
            assertEquals("re_123", ResendEmail(key, "HakiFlow <no-reply@x.ke>", "http://127.0.0.1:${server.address.port}").send("a@b.ke", "S", "T").messageId)
            val (path, headers, body) = rec.single()
            assertEquals("/emails", path); assertEquals("Bearer $key", headers["authorization"])
            assertEquals(listOf("a@b.ke"), Json.parseToJsonElement(body).jsonObject["to"]!!.jsonArray.map { it.jsonPrimitive.content })
        } finally { server.stop(0) }
        val down = fakeHttp(503, "{}", rec)
        try { assertFailsWith<java.io.IOException> { ResendEmail(randomSecret(), "f@x.ke", "http://127.0.0.1:${down.address.port}").send("a@b.ke", "S", "T") } } finally { down.stop(0) }
    }

    // ---------------------------------------------------------------- audit hash chain

    @Test fun `audit chain verifies and detects tampering`() = runApp { w ->
        val (inst, slug) = w.institution()
        val admin = client.login(slug, w.user(inst, "institution_admin").second)
        client.call("POST", "/v1/admin/users", admin, mapOf("email" to "x${System.nanoTime()}@test.ke", "displayName" to "X", "role" to "auditor", "password" to randomSecret()))
        val ok = client.call("GET", "/v1/audit/verify", admin)
        assertEquals("true", ok["intact"]); assertTrue(ok["rows"]!!.toInt() >= 2); assertEquals(64, ok["headHash"]!!.length)

        TestDb.owner.tx(null) {
            update("alter table audit_log disable trigger audit_log_append_only")
            update("update audit_log set detail = '{\"role\":\"institution_admin\"}' where institution_id = ? and action = 'user.created'", inst)
            update("alter table audit_log enable trigger audit_log_append_only")
        }
        val bad = client.call("GET", "/v1/audit/verify", admin)
        assertEquals("false", bad["intact"])
        assertEquals("row contents changed", bad.json.jsonObject["breaks"]!!.jsonArray[0].jsonObject["problem"]!!.jsonPrimitive.content)
    }

    @Test fun `application role cannot rewrite audit rows`() {
        val w = World()
        val (inst, _) = w.institution()
        TestDb.app.tx(inst) { africa.adgroup.hakiflow.audit.Audit.write(this, inst, null, "test.event", "test", null) }
        assertFails { TestDb.app.tx(inst) { update("update audit_log set action = 'x' where institution_id = ?", inst) } }
        assertFails { TestDb.app.tx(inst) { update("delete from audit_log where institution_id = ?", inst) } }
    }

    // ---------------------------------------------------------------- AI integration

    @Test fun `submitter identity is sent for redaction and AI outages fall back to manual triage`() = runApp { w ->
        val (inst, slug) = w.institution()
        val officer = client.login(slug, w.user(inst, "intake_officer").second)
        client.call("POST", "/v1/public/$slug/complaints", body = mapOf("subject" to "Land grab", "text" to "My plot was taken by the chief.",
            "submitterName" to "Achieng Odhiambo", "submitterContact" to "0711222333"))
        val caseId = client.call("GET", "/v1/cases", officer).json.jsonArray.first().jsonObject["id"]!!.jsonPrimitive.content
        client.call("POST", "/v1/cases/$caseId/ai/classify", officer, mapOf<String, Any>())
        assertEquals(listOf("Achieng Odhiambo", "0711222333"), w.ai.calls.last().second.redaction_terms)

        w.ai.fallback = "manual_triage"; w.ai.status = "failed"
        val r = client.call("POST", "/v1/cases/$caseId/ai/classify", officer, mapOf<String, Any>())
        assertEquals(HttpStatusCode.ServiceUnavailable, r.status); assertEquals("ai_unavailable_manual_triage", r.error)
        assertEquals(1, client.call("GET", "/v1/cases/$caseId/ai-suggestions", officer).json.jsonArray.size)
    }
}
