package africa.adgroup.hakiflow.files

import africa.adgroup.hakiflow.api.ApiError
import africa.adgroup.hakiflow.audit.Audit
import africa.adgroup.hakiflow.auth.Permission
import africa.adgroup.hakiflow.auth.Principal
import africa.adgroup.hakiflow.cases.CaseService
import africa.adgroup.hakiflow.db.Db
import africa.adgroup.hakiflow.db.Tx
import africa.adgroup.hakiflow.db.instant
import africa.adgroup.hakiflow.db.uuid
import kotlinx.serialization.Serializable
import org.slf4j.LoggerFactory
import java.io.InputStream
import java.security.MessageDigest
import java.sql.ResultSet
import java.time.Clock
import java.util.UUID

private val log = LoggerFactory.getLogger("hakiflow.attachments")

@Serializable
data class AttachmentView(
    val id: String, val caseId: String, val filename: String, val contentType: String, val sizeBytes: Long, val sha256: String,
    /** pending | clean | infected | scan_error. Only clean files can be downloaded. */
    val scanStatus: String, val scanDetail: String?, val uploadedBy: String?, val createdAt: String, val scannedAt: String?,
)

class Download(val view: AttachmentView, val stream: InputStream)

/** Evidence files people commonly send. Anything else is refused at upload. */
val ALLOWED_CONTENT_TYPES = setOf(
    "application/pdf", "image/jpeg", "image/png", "image/webp", "image/heic", "text/plain", "text/csv",
    "audio/mpeg", "audio/mp4", "audio/ogg", "video/mp4",
    "application/msword", "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.ms-excel", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
)

/**
 * Quarantine pipeline, fail-closed:
 *  1. the upload is written to incoming/<id> and recorded as `pending`;
 *  2. it is streamed to clamd;
 *  3. clean -> moved to clean/<id>; infected -> moved to quarantine/<id>;
 *     no answer -> stays in incoming/ as `scan_error` and is retried by [rescan].
 * Downloads are served only for `clean` rows, and only from clean/.
 */
class AttachmentService(
    private val db: Db, private val cases: CaseService, private val storage: Storage, private val scanner: Scanner,
    private val clock: Clock, private val maxBytes: Long, private val maxScanAttempts: Int = 10,
) {
    fun upload(p: Principal, caseId: UUID, rawFilename: String?, contentType: String?, data: ByteArray): AttachmentView {
        if (!p.can(Permission.DOCUMENT_ADD)) throw ApiError(403, "forbidden")
        if (data.isEmpty()) throw ApiError(422, "empty_file")
        if (data.size > maxBytes) throw ApiError(413, "file_too_large")
        val type = contentType?.substringBefore(';')?.trim()?.lowercase()
        if (type !in ALLOWED_CONTENT_TYPES) throw ApiError(415, "unsupported_type")
        val filename = sanitizeFilename(rawFilename)
        val id = UUID.randomUUID()
        val sha = MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }

        db.tx(p.institutionId) {
            val c = cases.get(this, p, caseId)
            if (c.status in setOf("rejected", "referred", "closed")) throw ApiError(409, "case_finished")
        }
        storage.put("incoming/$id", data)
        db.tx(p.institutionId) {
            update(
                """insert into attachments (id, institution_id, case_id, filename, content_type, size_bytes, sha256, storage_key, uploaded_by, created_at)
                   values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                id, p.institutionId, caseId, filename, type, data.size.toLong(), sha, "incoming/$id", p.userId, clock.instant(),
            )
            Audit.write(this, p.institutionId, p.userId, "attachment.uploaded", "attachment", id,
                mapOf("case_id" to caseId.toString(), "sha256" to sha, "size" to data.size.toString()))
        }
        scanOne(p.institutionId, id)
        return db.tx(p.institutionId) { view(this, id)!! }
    }

    /** Scans one attachment that is still in incoming/. Safe to call repeatedly. */
    fun scanOne(institutionId: UUID, id: UUID) {
        val key = db.tx(institutionId) {
            one("select storage_key from attachments where id = ? and scan_status in ('pending','scan_error')", id) { it.getString(1) }
        } ?: return
        val result = try { storage.open(key).use(scanner::scan) } catch (e: Exception) { ScanResult.Error("storage: ${e.javaClass.simpleName}") }
        val now = clock.instant()
        db.tx(institutionId) {
            // Re-check under lock: another worker may have finished it meanwhile.
            one("select 1 from attachments where id = ? and scan_status in ('pending','scan_error') for update", id) { 1 } ?: return@tx
            when (result) {
                ScanResult.Clean -> {
                    storage.move(key, "clean/$id")
                    update("update attachments set scan_status = 'clean', storage_key = ?, scan_detail = null, scan_attempts = scan_attempts + 1, scanned_at = ? where id = ?", "clean/$id", now, id)
                }
                is ScanResult.Infected -> {
                    storage.move(key, "quarantine/$id")
                    update("update attachments set scan_status = 'infected', storage_key = ?, scan_detail = ?, scan_attempts = scan_attempts + 1, scanned_at = ? where id = ?", "quarantine/$id", result.signature, now, id)
                }
                is ScanResult.Error -> {
                    update("update attachments set scan_status = 'scan_error', scan_detail = ?, scan_attempts = scan_attempts + 1 where id = ?", result.reason, id)
                    log.warn("scan of attachment {} failed: {}", id, result.reason)
                }
            }
            Audit.write(this, institutionId, null, "attachment.scanned", "attachment", id, when (result) {
                ScanResult.Clean -> mapOf("result" to "clean")
                is ScanResult.Infected -> mapOf("result" to "infected", "signature" to result.signature)
                is ScanResult.Error -> mapOf("result" to "scan_error")
            })
        }
    }

    /** Background retry of files not yet scanned (clamd down, signatures updating, crash mid-upload). */
    fun rescan(): Int {
        val institutions = db.tx(null) { query("select id from institutions") { it.uuid("id")!! } }
        var n = 0
        for (inst in institutions) {
            val ids = db.tx(inst) {
                query("select id from attachments where scan_status in ('pending','scan_error') and scan_attempts < ? order by created_at limit 20", maxScanAttempts) { it.uuid("id")!! }
            }
            ids.forEach { scanOne(inst, it); n++ }
        }
        return n
    }

    fun list(tx: Tx, p: Principal, caseId: UUID): List<AttachmentView> {
        cases.get(tx, p, caseId)
        return tx.query("select * from attachments where institution_id = ? and case_id = ? order by created_at", p.institutionId, caseId, map = ::toView)
    }

    /** Fail-closed: anything but `clean` is refused, whatever the reason. */
    fun download(p: Principal, id: UUID): Download {
        val v = db.tx(p.institutionId) {
            val v = view(this, id) ?: throw ApiError(404, "not_found")
            cases.get(this, p, UUID.fromString(v.caseId)) // object-level check through the case
            if (v.scanStatus != "clean") {
                Audit.write(this, p.institutionId, p.userId, "attachment.download_refused", "attachment", id, mapOf("scan_status" to v.scanStatus))
                return@tx v
            }
            Audit.write(this, p.institutionId, p.userId, "attachment.downloaded", "attachment", id, mapOf("case_id" to v.caseId))
            v
        }
        if (v.scanStatus != "clean") throw ApiError(409, "attachment_not_clean")
        return Download(v, storage.open("clean/$id"))
    }

    private fun view(tx: Tx, id: UUID): AttachmentView? = tx.one("select * from attachments where id = ?", id, map = ::toView)

    private fun toView(rs: ResultSet) = AttachmentView(
        rs.uuid("id").toString(), rs.uuid("case_id").toString(), rs.getString("filename"), rs.getString("content_type"),
        rs.getLong("size_bytes"), rs.getString("sha256"), rs.getString("scan_status"), rs.getString("scan_detail"),
        rs.uuid("uploaded_by")?.toString(), rs.instant("created_at").toString(), rs.instant("scanned_at")?.toString(),
    )

    companion object {
        fun sanitizeFilename(name: String?): String {
            val base = (name ?: "").substringAfterLast('/').substringAfterLast('\\')
                .filter { !it.isISOControl() && it !in "\"<>|:*?" }.trim().trimStart('.')
            return base.take(200).ifEmpty { "attachment" }
        }
    }
}
