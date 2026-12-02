package africa.adgroup.hakiflow

import io.ktor.http.HttpStatusCode
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class AiSuggestionTest {

    @Test
    fun `AI classification is stored as pending and changes nothing until accepted`() = runApp { w ->
        val (inst, slug) = w.institution()
        val (supId, supEmail) = w.user(inst, "supervisor")
        val sup = client.login(slug, supEmail)
        val id = client.newCase(slug, sup)

        val s = client.call("POST", "/v1/cases/$id/ai/classify", sup, mapOf<String, Any>())
        assertEquals(HttpStatusCode.Created, s.status)
        assertEquals("pending", s["decision"])
        assertEquals("completed", s["aiStatus"])

        // What was sent: this case's documents, this institution's taxonomy, signed identity.
        val (task, req) = w.ai.calls.single()
        assertEquals("classify", task)
        assertEquals(inst.toString(), req.context.tenant_id)
        assertEquals(supId.toString(), req.context.actor_id)
        assertEquals(s["id"], req.context.request_id)
        assertEquals(listOf("abuse_of_office", "bribery", "land_fraud", "maladministration"), req.taxonomy)

        assertEquals(JsonNull, client.call("GET", "/v1/cases/$id", sup).json.jsonObject["category"])

        val decided = client.call("POST", "/v1/ai-suggestions/${s["id"]}/decision", sup, mapOf("decision" to "accepted"))
        assertEquals(HttpStatusCode.OK, decided.status)
        assertEquals(supId.toString(), decided["decidedBy"])
        val case = client.call("GET", "/v1/cases/$id", sup)
        assertEquals("bribery", case["category"])
        assertEquals("high", case["priority"])

        // Audit shows the classification came from that suggestion, applied by that officer.
        val audit = client.call("GET", "/v1/audit?entityId=$id", sup).json.jsonArray.map { it.jsonObject }
        val classified = audit.first { it["action"]!!.jsonPrimitive.content == "case.classified" }
        assertEquals(supId.toString(), classified["actorUserId"]!!.jsonPrimitive.content)
        assertEquals("ai_suggestion:${s["id"]}", classified["detail"]!!.jsonObject["source"]!!.jsonPrimitive.content)

        // Decided once only.
        assertEquals(HttpStatusCode.Conflict, client.call("POST", "/v1/ai-suggestions/${s["id"]}/decision", sup, mapOf("decision" to "rejected", "note" to "x")).status)
    }

    @Test
    fun `officer can edit the suggestion, and the original AI output is kept`() = runApp { w ->
        val (inst, slug) = w.institution()
        val sup = client.login(slug, w.user(inst, "supervisor").second)
        val id = client.newCase(slug, sup)
        val s = client.call("POST", "/v1/cases/$id/ai/classify", sup, mapOf<String, Any>())
        val edited = client.call("POST", "/v1/ai-suggestions/${s["id"]}/decision", sup, mapOf(
            "decision" to "edited", "note" to "It is abuse of office, not bribery",
            "editedOutput" to mapOf("category" to "abuse_of_office", "suggested_priority" to "normal")))
        assertEquals(HttpStatusCode.OK, edited.status)
        val obj = edited.json.jsonObject
        assertEquals("bribery", obj["output"]!!.jsonObject["category"]!!.jsonPrimitive.content)
        assertEquals("abuse_of_office", obj["finalOutput"]!!.jsonObject["category"]!!.jsonPrimitive.content)
        assertEquals("abuse_of_office", client.call("GET", "/v1/cases/$id", sup)["category"])
    }

    @Test
    fun `accepting a flagged suggestion requires a note, rejecting always does`() = runApp { w ->
        val (inst, slug) = w.institution()
        val sup = client.login(slug, w.user(inst, "supervisor").second)
        val id = client.newCase(slug, sup)
        w.ai.status = "needs_review"; w.ai.reasons = listOf("ungrounded_quote")
        val s = client.call("POST", "/v1/cases/$id/ai/classify", sup, mapOf<String, Any>())
        assertEquals("ungrounded_quote", s.json.jsonObject["reviewReasons"]!!.jsonArray.single().jsonPrimitive.content)
        assertEquals("note_required", client.call("POST", "/v1/ai-suggestions/${s["id"]}/decision", sup, mapOf("decision" to "accepted")).error)
        assertEquals("note_required", client.call("POST", "/v1/ai-suggestions/${s["id"]}/decision", sup, mapOf("decision" to "rejected")).error)
        assertEquals(HttpStatusCode.OK, client.call("POST", "/v1/ai-suggestions/${s["id"]}/decision", sup, mapOf("decision" to "rejected", "note" to "Quote not in the complaint")).status)
        assertEquals(JsonNull, client.call("GET", "/v1/cases/$id", sup).json.jsonObject["category"])
    }

    @Test
    fun `declined or failed AI results cannot be accepted`() = runApp { w ->
        val (inst, slug) = w.institution()
        val sup = client.login(slug, w.user(inst, "supervisor").second)
        val id = client.newCase(slug, sup)
        w.ai.status = "declined"
        val s = client.call("POST", "/v1/cases/$id/ai/summarize", sup, mapOf<String, Any>())
        assertEquals(HttpStatusCode.Created, s.status)
        assertEquals("nothing_to_accept", client.call("POST", "/v1/ai-suggestions/${s["id"]}/decision", sup, mapOf("decision" to "accepted", "note" to "ok")).error)
    }

    @Test
    fun `AI suggestion that names a category outside the taxonomy cannot be applied`() = runApp { w ->
        val (inst, slug) = w.institution()
        val sup = client.login(slug, w.user(inst, "supervisor").second)
        val id = client.newCase(slug, sup)
        w.ai.output = buildJsonObject { put("category", "unclassified"); put("suggested_priority", "low") }
        val s = client.call("POST", "/v1/cases/$id/ai/classify", sup, mapOf<String, Any>())
        assertEquals("unknown_category", client.call("POST", "/v1/ai-suggestions/${s["id"]}/decision", sup, mapOf("decision" to "accepted")).error)
        assertEquals("pending", client.call("GET", "/v1/cases/$id/ai-suggestions", sup).json.jsonArray.single().jsonObject["decision"]!!.jsonPrimitive.content)
    }

    @Test
    fun `investigator cannot apply a classification even with AI`() = runApp { w ->
        val (inst, slug) = w.institution()
        val sup = client.login(slug, w.user(inst, "supervisor").second)
        val (invId, invEmail) = w.user(inst, "investigator")
        val inv = client.login(slug, invEmail)
        val id = client.newCase(slug, sup)
        client.call("POST", "/v1/cases/$id/assign", sup, mapOf("userId" to invId.toString()))
        val s = client.call("POST", "/v1/cases/$id/ai/classify", inv, mapOf<String, Any>())
        assertEquals(HttpStatusCode.Created, s.status)
        assertEquals(HttpStatusCode.Forbidden, client.call("POST", "/v1/ai-suggestions/${s["id"]}/decision", inv, mapOf("decision" to "accepted")).status)
    }

    @Test
    fun `investigator cannot run AI on a case not assigned to them`() = runApp { w ->
        val (inst, slug) = w.institution()
        val sup = client.login(slug, w.user(inst, "supervisor").second)
        val inv = client.login(slug, w.user(inst, "investigator").second)
        val id = client.newCase(slug, sup)
        assertEquals(HttpStatusCode.NotFound, client.call("POST", "/v1/cases/$id/ai/summarize", inv, mapOf<String, Any>()).status)
        assertTrue(w.ai.calls.isEmpty())
    }

    @Test
    fun `only the chosen documents are sent, and documents from another case are refused`() = runApp { w ->
        val (inst, slug) = w.institution()
        val sup = client.login(slug, w.user(inst, "supervisor").second)
        val c1 = client.newCase(slug, sup)
        val c2 = client.newCase(slug, sup)
        val extra = client.call("POST", "/v1/cases/$c1/documents", sup, mapOf("title" to "Statement", "kind" to "statement", "text" to "Witness text"))["id"]!!
        val otherDoc = client.call("GET", "/v1/cases/$c2/documents", sup).json.jsonArray.single().jsonObject["id"]!!.jsonPrimitive.content

        assertEquals(HttpStatusCode.Created, client.call("POST", "/v1/cases/$c1/ai/summarize", sup, mapOf("documentIds" to listOf(extra))).status)
        assertEquals(listOf(extra), w.ai.calls.single().second.documents.map { it.document_id })
        assertEquals("invalid_documents", client.call("POST", "/v1/cases/$c1/ai/summarize", sup, mapOf("documentIds" to listOf(otherDoc))).error)
    }

    @Test
    fun `AI response for a different institution is rejected`() = runApp { w ->
        val (inst, slug) = w.institution()
        val sup = client.login(slug, w.user(inst, "supervisor").second)
        val id = client.newCase(slug, sup)
        w.ai.tamperTenant = true
        assertEquals("ai_response_mismatch", client.call("POST", "/v1/cases/$id/ai/classify", sup, mapOf<String, Any>()).error)
        assertTrue(client.call("GET", "/v1/cases/$id/ai-suggestions", sup).json.jsonArray.isEmpty())
    }

    @Test
    fun `AI outage is reported and audited, not hidden`() = runApp { w ->
        val (inst, slug) = w.institution()
        val sup = client.login(slug, w.user(inst, "supervisor").second)
        val id = client.newCase(slug, sup)
        w.ai.fail = true
        val r = client.call("POST", "/v1/cases/$id/ai/classify", sup, mapOf<String, Any>())
        assertEquals(HttpStatusCode.BadGateway, r.status)
        assertTrue(client.call("GET", "/v1/audit?entityId=$id", sup).json.jsonArray.any { it.jsonObject["action"]!!.jsonPrimitive.content == "ai.unavailable" })
    }

    @Test
    fun `unknown AI task is 404`() = runApp { w ->
        val (inst, slug) = w.institution()
        val sup = client.login(slug, w.user(inst, "supervisor").second)
        val id = client.newCase(slug, sup)
        assertEquals(HttpStatusCode.NotFound, client.call("POST", "/v1/cases/$id/ai/close_case", sup, mapOf<String, Any>()).status)
    }
}
