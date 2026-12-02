package africa.adgroup.hakiflow

import africa.adgroup.hakiflow.auth.sha256Hex
import io.ktor.http.HttpStatusCode
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class CaseFlowTest {

    @Test
    fun `public complaint becomes a received case with a hashed submission and an audit entry`() = runApp { w ->
        val (inst, slug) = w.institution()
        val sup = client.login(slug, w.user(inst, "supervisor").second)
        val text = "The registrar asked me for KES 250,000 to process my title deed."
        val id = client.newCase(slug, sup, text)

        val case = client.call("GET", "/v1/cases/$id", sup)
        assertEquals("received", case["status"])
        assertTrue(case["reference"]!!.matches(Regex("HF-2026-\\d{6}")))

        val docs = client.call("GET", "/v1/cases/$id/documents?include=text", sup).json.jsonArray
        assertEquals(1, docs.size)
        assertEquals(sha256Hex(text), docs[0].jsonObject["sha256"]!!.jsonPrimitive.content)
        assertEquals(text, docs[0].jsonObject["text"]!!.jsonPrimitive.content)

        val audit = client.call("GET", "/v1/audit?entityId=$id", sup).json.jsonArray
        assertEquals("case.submitted", audit.single().jsonObject["action"]!!.jsonPrimitive.content)
        // Audit detail never carries complaint text.
        assertTrue(text !in audit.toString())
    }

    @Test
    fun `references are sequential per institution`() = runApp { w ->
        val (_, slug) = w.institution()
        val refs = (1..3).map {
            client.call("POST", "/v1/public/$slug/complaints", body = mapOf("subject" to "Subject $it", "text" to "Complaint number $it")).get("reference")
        }
        assertEquals(listOf("HF-2026-000001", "HF-2026-000002", "HF-2026-000003"), refs)
    }

    @Test
    fun `anonymous complaint stores no identity`() = runApp { w ->
        val (inst, slug) = w.institution()
        val sup = client.login(slug, w.user(inst, "supervisor").second)
        val r = client.call("POST", "/v1/public/$slug/complaints", body = mapOf(
            "subject" to "Anonymous report", "text" to "I saw the officer take money.", "anonymous" to true,
            "submitterName" to "Jane Wanjiku", "submitterContact" to "0700000000"))
        val case = client.call("GET", "/v1/cases", sup).json.jsonArray.first { it.jsonObject["reference"]!!.jsonPrimitive.content == r["reference"] }.jsonObject
        assertEquals(JsonNull, case["submitterName"])
        assertEquals(JsonNull, case["submitterContact"])
    }

    @Test
    fun `full lifecycle from intake to authorised closure`() = runApp { w ->
        val (inst, slug) = w.institution()
        val intake = client.login(slug, w.user(inst, "intake_officer").second)
        val sup = client.login(slug, w.user(inst, "supervisor").second)
        val (invId, invEmail) = w.user(inst, "investigator")
        val inv = client.login(slug, invEmail)
        val id = client.newCase(slug, intake)

        // Registration needs a classification first.
        assertEquals("classification_required", client.call("POST", "/v1/cases/$id/transition", intake, mapOf("to" to "registered")).error)
        assertEquals(HttpStatusCode.NoContent, client.call("PATCH", "/v1/cases/$id/classification", intake, mapOf("category" to "bribery", "priority" to "high")).status)
        assertEquals(HttpStatusCode.NoContent, client.call("POST", "/v1/cases/$id/transition", intake, mapOf("to" to "registered")).status)

        // Intake cannot assign or open an investigation.
        assertEquals(HttpStatusCode.Forbidden, client.call("POST", "/v1/cases/$id/assign", intake, mapOf("userId" to invId.toString())).status)
        assertEquals("assignee_required", client.call("POST", "/v1/cases/$id/transition", sup, mapOf("to" to "under_investigation")).error)
        assertEquals(HttpStatusCode.NoContent, client.call("POST", "/v1/cases/$id/assign", sup, mapOf("userId" to invId.toString())).status)
        assertEquals(HttpStatusCode.NoContent, client.call("POST", "/v1/cases/$id/transition", sup, mapOf("to" to "under_investigation")).status)

        // Investigator works the case, then hands it back with findings.
        assertEquals(HttpStatusCode.Created, client.call("POST", "/v1/cases/$id/documents", inv, mapOf("title" to "Interview", "kind" to "statement", "text" to "Witness confirms the demand.")).status)
        assertEquals("note_required", client.call("POST", "/v1/cases/$id/transition", inv, mapOf("to" to "resolution_pending")).error)
        assertEquals(HttpStatusCode.NoContent, client.call("POST", "/v1/cases/$id/transition", inv, mapOf("to" to "resolution_pending", "note" to "Allegation substantiated.")).status)

        // Only a supervisor closes, with a reason.
        assertEquals(HttpStatusCode.Forbidden, client.call("POST", "/v1/cases/$id/transition", inv, mapOf("to" to "closed", "note" to "done")).status)
        assertEquals(HttpStatusCode.NoContent, client.call("POST", "/v1/cases/$id/transition", sup, mapOf("to" to "closed", "note" to "Referred findings; closed.")).status)
        assertEquals("closed", client.call("GET", "/v1/cases/$id", sup)["status"])

        // Closed is final: no more documents, no skipping back.
        assertEquals(HttpStatusCode.Conflict, client.call("POST", "/v1/cases/$id/documents", sup, mapOf("title" to "Late", "kind" to "note", "text" to "x")).status)
        assertEquals(HttpStatusCode.Conflict, client.call("POST", "/v1/cases/$id/transition", sup, mapOf("to" to "registered")).status)

        val actions = client.call("GET", "/v1/audit?entityId=$id", sup).json.jsonArray.map { it.jsonObject["action"]!!.jsonPrimitive.content }
        assertTrue(actions.count { it == "case.status_changed" } == 4 && "case.assigned" in actions && "case.classified" in actions)
    }

    @Test
    fun `investigator sees only assigned cases`() = runApp { w ->
        val (inst, slug) = w.institution()
        val sup = client.login(slug, w.user(inst, "supervisor").second)
        val (invId, invEmail) = w.user(inst, "investigator")
        val inv = client.login(slug, invEmail)
        val mine = client.newCase(slug, sup)
        val other = client.newCase(slug, sup)
        client.call("POST", "/v1/cases/$mine/assign", sup, mapOf("userId" to invId.toString()))

        assertEquals(listOf(mine), client.call("GET", "/v1/cases", inv).json.jsonArray.map { it.jsonObject["id"]!!.jsonPrimitive.content })
        assertEquals(HttpStatusCode.OK, client.call("GET", "/v1/cases/$mine", inv).status)
        assertEquals(HttpStatusCode.NotFound, client.call("GET", "/v1/cases/$other", inv).status)
    }

    @Test
    fun `cannot assign to a user of another institution or a non-investigator`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (instB, _) = w.institution()
        val sup = client.login(slug, w.user(inst, "supervisor").second)
        val (foreignInv, _) = w.user(instB, "investigator")
        val (auditor, _) = w.user(inst, "auditor")
        val id = client.newCase(slug, sup)
        assertEquals("invalid_assignee", client.call("POST", "/v1/cases/$id/assign", sup, mapOf("userId" to foreignInv.toString())).error)
        assertEquals("invalid_assignee", client.call("POST", "/v1/cases/$id/assign", sup, mapOf("userId" to auditor.toString())).error)
    }

    @Test
    fun `auditor reads but cannot act and never sees submitter identity`() = runApp { w ->
        val (inst, slug) = w.institution()
        val aud = client.login(slug, w.user(inst, "auditor").second)
        val r = client.call("POST", "/v1/public/$slug/complaints", body = mapOf("subject" to "Named complaint", "text" to "Officer demanded money.", "submitterName" to "Jane Wanjiku"))
        val case = client.call("GET", "/v1/cases", aud).json.jsonArray.first { it.jsonObject["reference"]!!.jsonPrimitive.content == r["reference"] }.jsonObject
        assertEquals(JsonNull, case["submitterName"])
        val id = case["id"]!!.jsonPrimitive.content
        assertEquals(HttpStatusCode.Forbidden, client.call("PATCH", "/v1/cases/$id/classification", aud, mapOf("category" to "bribery")).status)
        assertEquals(HttpStatusCode.Forbidden, client.call("POST", "/v1/cases/$id/documents", aud, mapOf("title" to "t", "kind" to "note", "text" to "x")).status)
        assertEquals(HttpStatusCode.Forbidden, client.call("POST", "/v1/cases/$id/ai/summarize", aud, mapOf<String, Any>()).status)
    }

    @Test
    fun `administrator manages users but cannot read cases`() = runApp { w ->
        val (inst, slug) = w.institution()
        val admin = client.login(slug, w.user(inst, "institution_admin").second)
        assertEquals(HttpStatusCode.Forbidden, client.call("GET", "/v1/cases", admin).status)
        val newPassword = randomSecret()
        val created = client.call("POST", "/v1/admin/users", admin, mapOf("email" to "new.investigator@test.ke", "displayName" to "New Inv", "role" to "investigator", "password" to newPassword))
        assertEquals(HttpStatusCode.Created, created.status)
        client.login(slug, "new.investigator@test.ke", newPassword)
        assertEquals("email_taken", client.call("POST", "/v1/admin/users", admin, mapOf("email" to "NEW.investigator@test.ke", "displayName" to "Dup", "role" to "investigator", "password" to newPassword)).error)
        assertEquals("password_too_short", client.call("POST", "/v1/admin/users", admin, mapOf("email" to "x@test.ke", "displayName" to "X", "role" to "auditor", "password" to "short")).error)
    }

    @Test
    fun `classification only accepts the institution's own categories`() = runApp { w ->
        val (inst, slug) = w.institution()
        val sup = client.login(slug, w.user(inst, "supervisor").second)
        val id = client.newCase(slug, sup)
        assertEquals("unknown_category", client.call("PATCH", "/v1/cases/$id/classification", sup, mapOf("category" to "murder")).error)
        assertEquals("invalid_priority", client.call("PATCH", "/v1/cases/$id/classification", sup, mapOf("priority" to "extreme")).error)
        val case = client.call("GET", "/v1/cases/$id", sup)
        assertNull(case["category"])
    }
}
