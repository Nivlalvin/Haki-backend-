package africa.adgroup.hakiflow.ai

import africa.adgroup.hakiflow.api.ApiError
import africa.adgroup.hakiflow.audit.Audit
import africa.adgroup.hakiflow.auth.Permission
import africa.adgroup.hakiflow.auth.Principal
import africa.adgroup.hakiflow.cases.CaseService
import africa.adgroup.hakiflow.db.Db
import africa.adgroup.hakiflow.db.instant
import africa.adgroup.hakiflow.db.uuid
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.sql.ResultSet
import java.time.Clock
import java.util.UUID

val AI_TASKS = setOf("classify", "summarize", "extract", "detect_pii")

private fun JsonObject.str(k: String): String? = (this[k] as? JsonPrimitive)?.contentOrNull

@Serializable
data class SuggestionView(
    val id: String, val caseId: String, val task: String,
    val aiStatus: String, val reviewReasons: List<String>,
    /** AI output exactly as returned. Advisory. */
    val output: JsonObject?,
    val provenance: JsonObject,
    val documentIds: List<String>,
    val requestedBy: String, val requestedAt: String,
    val decision: String, val decidedBy: String?, val decidedAt: String?, val decisionNote: String?,
    /** What the officer actually adopted (the output, or their edited version). */
    val finalOutput: JsonObject?,
)

/**
 * Human authority over AI output: every AI result is stored as a pending
 * suggestion. Nothing changes on the case until a named officer with the
 * right permission accepts or edits it, and that decision is audited.
 */
class SuggestionService(private val db: Db, private val cases: CaseService, private val gateway: AiGateway?, private val clock: Clock) {

    suspend fun request(p: Principal, caseId: UUID, task: String, documentIds: List<UUID>?): SuggestionView {
        if (task !in AI_TASKS) throw ApiError(404, "unknown_task")
        if (!p.can(Permission.AI_REQUEST)) throw ApiError(403, "forbidden")
        val gw = gateway ?: throw ApiError(503, "ai_not_configured")
        val suggestionId = UUID.randomUUID()

        // 1. Gather only what this user may see. No transaction is held open during the AI call.
        val (aiRequest, docIds) = db.io(p.institutionId) {
            val case = cases.get(this, p, caseId)
            val docs = cases.documents(this, p, caseId, withText = true, ids = documentIds)
            if (docs.isEmpty() || (documentIds != null && docs.size != documentIds.toSet().size)) throw ApiError(422, "invalid_documents")
            val taxonomy = query("select code from institution_categories where institution_id = ? and active order by code", p.institutionId) { it.getString(1) }
            // Identity of the submitter, masked by the AI service before any external model sees the text.
            val terms = one("select submitter_name, submitter_contact from cases where id = ? and institution_id = ?", caseId, p.institutionId) {
                listOfNotNull(it.getString(1), it.getString(2))
            }.orEmpty().map(String::trim).filter { it.length >= 2 }
            AiTaskRequest(
                context = AiContext(suggestionId.toString(), p.institutionId.toString(), case.reference, p.userId.toString()),
                documents = docs.map { AiDocument(it.id, it.title, it.text!!) },
                taxonomy = taxonomy.ifEmpty { null },
                redaction_terms = terms,
            ) to docs.map { UUID.fromString(it.id) }
        }

        // 2. Call the AI service.
        val result = try {
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { gw.run(task, aiRequest) }
        } catch (e: AiUnavailable) {
            db.io(p.institutionId) { Audit.write(this, p.institutionId, p.userId, "ai.unavailable", "case", caseId, mapOf("task" to task)) }
            throw ApiError(502, "ai_unavailable")
        }
        // The response must be for this request and this institution, and advisory.
        if (result.request_id != suggestionId.toString() || result.tenant_id != p.institutionId.toString() || !result.advisory)
            throw ApiError(502, "ai_response_mismatch")
        if (result.status !in setOf("completed", "needs_review", "declined", "failed")) throw ApiError(502, "ai_response_invalid")
        // The model was unavailable: nothing is stored as a suggestion; the case goes to manual triage.
        if (result.fallback == "manual_triage") {
            db.io(p.institutionId) {
                Audit.write(this, p.institutionId, p.userId, "ai.unavailable", "case", caseId, mapOf("task" to task, "fallback" to "manual_triage",
                    "error" to (result.error as? JsonObject)?.get("code")?.jsonPrimitive?.contentOrNull,
                    "model_id" to result.provenance.str("model_requested"), "prompt_version" to result.provenance.str("prompt_version")))
            }
            throw ApiError(503, "ai_unavailable_manual_triage")
        }

        // 3. Store it as a pending suggestion.
        return db.io(p.institutionId) {
            cases.get(this, p, caseId) // still visible to this user?
            update(
                """insert into ai_suggestions (id, institution_id, case_id, task, ai_status, review_reasons, output, provenance, document_ids, requested_by, requested_at)
                   values (?, ?, ?, ?, ?, ?::jsonb, ?::jsonb, ?::jsonb, ?, ?, ?)""",
                suggestionId, p.institutionId, caseId, task, result.status,
                Json.encodeToString(JsonArray.serializer(), JsonArray(result.review_reasons.map(::JsonPrimitive))),
                result.output?.let { Json.encodeToString(JsonObject.serializer(), it) },
                Json.encodeToString(JsonObject.serializer(), result.provenance),
                docIds, p.userId, clock.instant(),
            )
            Audit.write(this, p.institutionId, p.userId, "ai.suggestion_created", "ai_suggestion", suggestionId,
                mapOf("case_id" to caseId.toString(), "task" to task, "ai_status" to result.status,
                    "prompt_version" to result.provenance.str("prompt_version"),
                    "model_id" to result.provenance.str("model_served"),
                    "input_hash" to result.provenance.str("input_sha256"),
                    "output_hash" to result.provenance.str("output_sha256"),
                    "latency_ms" to result.provenance.str("latency_ms"),
                    "redaction_applied" to result.provenance.str("redaction_applied")))
            get(this, p, suggestionId)
        }
    }

    fun list(tx: africa.adgroup.hakiflow.db.Tx, p: Principal, caseId: UUID): List<SuggestionView> {
        cases.get(tx, p, caseId)
        return tx.query("select * from ai_suggestions where institution_id = ? and case_id = ? order by requested_at desc", p.institutionId, caseId, map = ::toView)
    }

    fun decide(p: Principal, suggestionId: UUID, decision: String, note: String?, editedOutput: JsonObject?): SuggestionView = db.tx(p.institutionId) {
        if (!p.can(Permission.AI_DECIDE)) throw ApiError(403, "forbidden")
        if (decision !in setOf("accepted", "edited", "rejected")) throw ApiError(422, "invalid_decision")
        val s = one("select * from ai_suggestions where id = ? and institution_id = ? for update", suggestionId, p.institutionId, map = ::toView)
            ?: throw ApiError(404, "not_found")
        cases.get(this, p, UUID.fromString(s.caseId)) // object-level check on the case
        if (s.decision != "pending") throw ApiError(409, "already_decided")
        if (decision != "rejected") {
            if (s.aiStatus !in setOf("completed", "needs_review") || s.output == null) throw ApiError(409, "nothing_to_accept")
            // Accepting output the AI service itself flagged needs a reason on record.
            if (s.aiStatus == "needs_review" && note.isNullOrBlank()) throw ApiError(422, "note_required")
        }
        if (decision == "edited" && editedOutput == null) throw ApiError(422, "edited_output_required")
        if (decision == "rejected" && note.isNullOrBlank()) throw ApiError(422, "note_required")

        val final = when (decision) { "accepted" -> s.output; "edited" -> editedOutput; else -> null }

        // Applying a classification changes the case, so it needs the case permission too.
        if (s.task == "classify" && final != null) {
            val category = final["category"]?.jsonPrimitive?.contentOrNull
            val priority = final["suggested_priority"]?.jsonPrimitive?.contentOrNull
            if (category == null || priority == null) throw ApiError(422, "invalid_classification")
            cases.setClassification(this, p, UUID.fromString(s.caseId), category, priority, source = "ai_suggestion:$suggestionId")
        }

        update(
            "update ai_suggestions set decision = ?, decided_by = ?, decided_at = ?, decision_note = ?, final_output = ?::jsonb where id = ? and institution_id = ?",
            decision, p.userId, clock.instant(), note, final?.let { Json.encodeToString(JsonObject.serializer(), it) }, suggestionId, p.institutionId,
        )
        Audit.write(this, p.institutionId, p.userId, "ai.suggestion_$decision", "ai_suggestion", suggestionId, mapOf("case_id" to s.caseId, "task" to s.task))
        get(this, p, suggestionId)
    }

    private fun get(tx: africa.adgroup.hakiflow.db.Tx, p: Principal, id: UUID): SuggestionView =
        tx.one("select * from ai_suggestions where id = ? and institution_id = ?", id, p.institutionId, map = ::toView)!!

    private fun toView(rs: ResultSet): SuggestionView = SuggestionView(
        id = rs.uuid("id").toString(), caseId = rs.uuid("case_id").toString(), task = rs.getString("task"),
        aiStatus = rs.getString("ai_status"),
        reviewReasons = Json.decodeFromString(JsonArray.serializer(), rs.getString("review_reasons")).map { it.jsonPrimitive.content },
        output = rs.getString("output")?.let { Json.decodeFromString(JsonObject.serializer(), it) },
        provenance = Json.decodeFromString(JsonObject.serializer(), rs.getString("provenance")),
        documentIds = (rs.getArray("document_ids").array as Array<*>).map { it.toString() },
        requestedBy = rs.uuid("requested_by").toString(), requestedAt = rs.instant("requested_at").toString(),
        decision = rs.getString("decision"), decidedBy = rs.uuid("decided_by")?.toString(),
        decidedAt = rs.instant("decided_at")?.toString(), decisionNote = rs.getString("decision_note"),
        finalOutput = rs.getString("final_output")?.let { Json.decodeFromString(JsonObject.serializer(), it) },
    )
}
