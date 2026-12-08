package africa.adgroup.hakiflow.cases

import africa.adgroup.hakiflow.api.ApiError
import africa.adgroup.hakiflow.audit.Audit
import africa.adgroup.hakiflow.auth.Permission
import africa.adgroup.hakiflow.auth.Principal
import africa.adgroup.hakiflow.auth.sha256Hex
import africa.adgroup.hakiflow.cases.CaseStatus.*
import africa.adgroup.hakiflow.db.Tx
import africa.adgroup.hakiflow.db.instant
import africa.adgroup.hakiflow.db.uuid
import africa.adgroup.hakiflow.notify.Channel
import africa.adgroup.hakiflow.notify.Contacts
import africa.adgroup.hakiflow.notify.Outbox
import kotlinx.serialization.Serializable
import java.sql.ResultSet
import java.time.Clock
import java.time.ZoneOffset
import java.util.UUID

enum class CaseStatus { received, registered, rejected, under_investigation, resolution_pending, referred, closed }

val PRIORITIES = setOf("low", "normal", "high", "urgent")

/** What a citizen is told for each status. Statuses not listed send nothing. */
val CITIZEN_STATUS_TEXT = mapOf(
    received to "has been received",
    registered to "has been registered for review",
    rejected to "could not be taken up. You may contact the institution for the reasons",
    under_investigation to "is now under investigation",
    referred to "has been referred to another body",
    closed to "has been closed",
)

/**
 * Allowed transitions. Anything not listed is refused (409). Each rule names
 * the permission it needs; closing, referral and reopening need supervisor
 * authority, and every transition except registration needs a written note.
 */
data class Transition(val from: CaseStatus, val to: CaseStatus, val permission: Permission, val noteRequired: Boolean)

val TRANSITIONS: List<Transition> = run {
    listOf(
        Transition(received, registered, Permission.CASE_REGISTER, noteRequired = false),
        Transition(received, rejected, Permission.CASE_REGISTER, noteRequired = true),
        Transition(registered, under_investigation, Permission.CASE_DECIDE, noteRequired = false),
        Transition(registered, referred, Permission.CASE_DECIDE, noteRequired = true),
        Transition(under_investigation, resolution_pending, Permission.CASE_INVESTIGATE, noteRequired = true),
        Transition(resolution_pending, under_investigation, Permission.CASE_DECIDE, noteRequired = true),
        Transition(resolution_pending, closed, Permission.CASE_DECIDE, noteRequired = true),
    )
}

@Serializable
data class CaseView(
    val id: String, val reference: String, val status: String, val subject: String, val channel: String,
    val category: String?, val priority: String?, val isAnonymous: Boolean, val isProtectedDisclosure: Boolean,
    /** Null unless the viewer may see submitter identity (never for auditors). */
    val submitterName: String?, val submitterContact: String?,
    val assignedTo: String?, val statusNote: String?, val createdAt: String, val updatedAt: String,
)

@Serializable
data class DocumentView(val id: String, val title: String, val kind: String, val sha256: String, val createdBy: String?, val createdAt: String, val text: String? = null)

val DOCUMENT_KINDS = setOf("submission", "statement", "evidence", "correspondence", "note")

class CaseService(private val clock: Clock) {

    // ---------------------------------------------------------------- intake

    fun createFromPublic(
        tx: Tx, institutionId: UUID, subject: String, text: String, anonymous: Boolean, protectedDisclosure: Boolean,
        submitterName: String?, submitterContact: String?,
    ): String {
        val year = clock.instant().atZone(ZoneOffset.UTC).year
        val seq = tx.one(
            """insert into institution_counters (institution_id, year, last_value) values (?, ?, 1)
               on conflict (institution_id, year) do update set last_value = institution_counters.last_value + 1
               returning last_value""",
            institutionId, year,
        ) { it.getInt(1) }!!
        val reference = "HF-%d-%06d".format(year, seq)
        val caseId = UUID.randomUUID()
        tx.update(
            """insert into cases (id, institution_id, reference, status, subject, channel, is_anonymous, is_protected_disclosure, submitter_name, submitter_contact)
               values (?, ?, ?, 'received', ?, 'public_web', ?, ?, ?, ?)""",
            caseId, institutionId, reference, subject, anonymous, protectedDisclosure,
            if (anonymous) null else submitterName, if (anonymous) null else submitterContact,
        )
        insertDocument(tx, institutionId, caseId, "Original submission", "submission", text, createdBy = null)
        Audit.write(tx, institutionId, null, "case.submitted", "case", caseId, mapOf("channel" to "public_web", "anonymous" to anonymous.toString(), "protected" to protectedDisclosure.toString()))
        notifySubmitter(tx, institutionId, caseId, CaseStatus.received)
        return reference
    }

    // ---------------------------------------------------------------- access

    /** Object-level authorization. Out-of-scope cases look exactly like missing ones (404). */
    fun get(tx: Tx, p: Principal, caseId: UUID, forUpdate: Boolean = false): CaseView {
        val view = tx.query("select * from cases where id = ? and institution_id = ?" + (if (forUpdate) " for update" else ""), caseId, p.institutionId) { toView(it, p) }
            .firstOrNull() ?: throw ApiError(404, "not_found")
        if (!canSee(p, view)) throw ApiError(404, "not_found")
        return view
    }

    fun list(tx: Tx, p: Principal, status: String?): List<CaseView> {
        if (!p.can(Permission.CASE_READ_ALL) && !p.can(Permission.CASE_READ_ASSIGNED)) throw ApiError(403, "forbidden")
        val assignedOnly = !p.can(Permission.CASE_READ_ALL)
        val sql = buildString {
            append("select * from cases where institution_id = ?")
            if (assignedOnly) append(" and assigned_to = ?")
            if (status != null) append(" and status = ?")
            append(" order by created_at desc limit 200")
        }
        val params = listOfNotNull<Any>(p.institutionId, if (assignedOnly) p.userId else null, status).toTypedArray()
        return tx.query(sql, *params) { toView(it, p) }
    }

    private fun canSee(p: Principal, c: CaseView) =
        p.can(Permission.CASE_READ_ALL) || (p.can(Permission.CASE_READ_ASSIGNED) && c.assignedTo == p.userId.toString())

    // ---------------------------------------------------------------- changes

    fun setClassification(tx: Tx, p: Principal, caseId: UUID, category: String?, priority: String?, source: String) {
        require(p, Permission.CASE_REGISTER)
        val c = get(tx, p, caseId, forUpdate = true)
        if (c.status !in setOf("received", "registered")) throw ApiError(409, "classification_locked")
        if (priority != null && priority !in PRIORITIES) throw ApiError(422, "invalid_priority")
        if (category != null && tx.one("select 1 from institution_categories where institution_id = ? and code = ? and active", p.institutionId, category) { 1 } == null)
            throw ApiError(422, "unknown_category")
        tx.update(
            "update cases set category = coalesce(?, category), priority = coalesce(?, priority), updated_at = ? where id = ? and institution_id = ?",
            category, priority, clock.instant(), caseId, p.institutionId,
        )
        Audit.write(tx, p.institutionId, p.userId, "case.classified", "case", caseId,
            mapOf("category" to category, "priority" to priority, "previous_category" to c.category, "previous_priority" to c.priority, "source" to source))
    }

    fun assign(tx: Tx, p: Principal, caseId: UUID, assignee: UUID) {
        require(p, Permission.CASE_ASSIGN)
        val c = get(tx, p, caseId, forUpdate = true)
        if (c.status in setOf("rejected", "referred", "closed")) throw ApiError(409, "case_finished")
        val ok = tx.one("select 1 from users where id = ? and institution_id = ? and active and role in ('investigator','supervisor')", assignee, p.institutionId) { 1 }
        if (ok == null) throw ApiError(422, "invalid_assignee")
        tx.update("update cases set assigned_to = ?, updated_at = ? where id = ? and institution_id = ?", assignee, clock.instant(), caseId, p.institutionId)
        Audit.write(tx, p.institutionId, p.userId, "case.assigned", "case", caseId, mapOf("assignee" to assignee.toString(), "previous" to c.assignedTo))
    }

    fun transition(tx: Tx, p: Principal, caseId: UUID, to: String, note: String?) {
        val c = get(tx, p, caseId, forUpdate = true)
        val target = runCatching { CaseStatus.valueOf(to) }.getOrNull() ?: throw ApiError(422, "invalid_status")
        val rule = TRANSITIONS.find { it.from.name == c.status && it.to == target } ?: throw ApiError(409, "transition_not_allowed")
        require(p, rule.permission)
        if (rule.noteRequired && note.isNullOrBlank()) throw ApiError(422, "note_required")
        when (target) {
            registered -> if (c.category == null || c.priority == null) throw ApiError(422, "classification_required")
            under_investigation -> if (c.assignedTo == null) throw ApiError(422, "assignee_required")
            else -> {}
        }
        // Investigators may only move cases assigned to them.
        if (rule.permission == Permission.CASE_INVESTIGATE && !p.can(Permission.CASE_DECIDE) && c.assignedTo != p.userId.toString())
            throw ApiError(403, "forbidden")
        tx.update("update cases set status = ?, status_note = ?, updated_at = ? where id = ? and institution_id = ?", target.name, note, clock.instant(), caseId, p.institutionId)
        Audit.write(tx, p.institutionId, p.userId, "case.status_changed", "case", caseId, mapOf("from" to c.status, "to" to target.name))
        notifySubmitter(tx, p.institutionId, caseId, target)
    }

    // ---------------------------------------------------------------- citizen notifications

    /**
     * Queues a status message to the submitter's contact, in the same transaction
     * as the change. Only the reference and the new status are sent: never case
     * details. Anonymous submissions have no contact; protected disclosures get no
     * automatic messages (a text on a shared phone could expose the whistleblower).
     */
    private fun notifySubmitter(tx: Tx, institutionId: UUID, caseId: UUID, status: CaseStatus) {
        val phrase = CITIZEN_STATUS_TEXT[status] ?: return
        val row = tx.one(
            "select reference, submitter_contact, is_protected_disclosure from cases where id = ? and institution_id = ?", caseId, institutionId,
        ) { Triple(it.getString(1), it.getString(2), it.getBoolean(3)) } ?: return
        val (reference, contact, protectedDisclosure) = row
        if (protectedDisclosure) return
        val (channel, to) = Contacts.parse(contact) ?: return
        val text = "HakiFlow: your complaint $reference $phrase. Keep this reference for any follow-up."
        Outbox.enqueue(tx, institutionId, channel, to, if (channel == Channel.email) "Complaint $reference: update" else null, text, "case_status.${status.name}", clock.instant())
    }

    // ---------------------------------------------------------------- documents

    fun addDocument(tx: Tx, p: Principal, caseId: UUID, title: String, kind: String, text: String): UUID {
        require(p, Permission.DOCUMENT_ADD)
        val c = get(tx, p, caseId)
        if (c.status in setOf("rejected", "referred", "closed")) throw ApiError(409, "case_finished")
        if (kind !in DOCUMENT_KINDS - "submission") throw ApiError(422, "invalid_kind")
        return insertDocument(tx, p.institutionId, caseId, title, kind, text, p.userId).also {
            Audit.write(tx, p.institutionId, p.userId, "document.added", "document", it, mapOf("case_id" to caseId.toString(), "kind" to kind))
        }
    }

    fun documents(tx: Tx, p: Principal, caseId: UUID, withText: Boolean, ids: List<UUID>? = null): List<DocumentView> {
        get(tx, p, caseId)
        val sql = "select * from case_documents where institution_id = ? and case_id = ?" + (if (ids != null) " and id = any(?)" else "") + " order by created_at"
        val params = listOfNotNull<Any>(p.institutionId, caseId, ids).toTypedArray()
        return tx.query(sql, *params) {
            DocumentView(it.uuid("id").toString(), it.getString("title"), it.getString("kind"), it.getString("sha256"),
                it.uuid("created_by")?.toString(), it.instant("created_at").toString(), if (withText) it.getString("text_content") else null)
        }
    }

    private fun insertDocument(tx: Tx, institutionId: UUID, caseId: UUID, title: String, kind: String, text: String, createdBy: UUID?): UUID {
        val id = UUID.randomUUID()
        tx.update(
            "insert into case_documents (id, institution_id, case_id, title, kind, text_content, sha256, created_by) values (?, ?, ?, ?, ?, ?, ?, ?)",
            id, institutionId, caseId, title, kind, text, sha256Hex(text), createdBy,
        )
        return id
    }

    private fun require(p: Principal, perm: Permission) {
        if (!p.can(perm)) throw ApiError(403, "forbidden")
    }

    private fun toView(rs: ResultSet, p: Principal): CaseView {
        // Auditors check process, not people: submitter identity is withheld from them.
        val showIdentity = p.can(Permission.CASE_REGISTER) || p.can(Permission.CASE_INVESTIGATE)
        return CaseView(
            id = rs.uuid("id").toString(), reference = rs.getString("reference"), status = rs.getString("status"),
            subject = rs.getString("subject"), channel = rs.getString("channel"), category = rs.getString("category"),
            priority = rs.getString("priority"), isAnonymous = rs.getBoolean("is_anonymous"),
            isProtectedDisclosure = rs.getBoolean("is_protected_disclosure"),
            submitterName = if (showIdentity) rs.getString("submitter_name") else null,
            submitterContact = if (showIdentity) rs.getString("submitter_contact") else null,
            assignedTo = rs.uuid("assigned_to")?.toString(), statusNote = rs.getString("status_note"),
            createdAt = rs.instant("created_at").toString(), updatedAt = rs.instant("updated_at").toString(),
        )
    }
}
