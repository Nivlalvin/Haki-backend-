package africa.adgroup.hakiflow

import africa.adgroup.hakiflow.ai.AiGateway
import africa.adgroup.hakiflow.ai.SuggestionService
import africa.adgroup.hakiflow.api.*
import africa.adgroup.hakiflow.audit.Audit
import africa.adgroup.hakiflow.auth.*
import africa.adgroup.hakiflow.cases.CaseService
import africa.adgroup.hakiflow.db.Db
import africa.adgroup.hakiflow.db.instant
import africa.adgroup.hakiflow.db.uuid
import africa.adgroup.hakiflow.files.*
import africa.adgroup.hakiflow.notify.NotificationAdapter
import africa.adgroup.hakiflow.notify.OutboxWorker
import io.ktor.http.ContentDisposition
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.request.contentType
import io.ktor.server.request.receiveChannel
import io.ktor.server.request.receiveText
import io.ktor.server.response.header
import io.ktor.server.response.respondOutputStream
import io.ktor.utils.io.readAvailable
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import java.security.MessageDigest
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.*
import io.ktor.server.plugins.BadRequestException
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.plugins.statuspages.StatusPages
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.*
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import org.slf4j.LoggerFactory
import java.time.Clock
import java.util.UUID

class Deps(
    val config: Config, val db: Db, val ai: AiGateway?, val clock: Clock = Clock.systemUTC(),
    val storage: Storage = Storage.from(config.storage),
    val scanner: Scanner = ClamdScanner(config.clamd),
    val notifier: NotificationAdapter = NotificationAdapter.from(config.email, config.sms, logBodies = !config.production),
) {
    val passwords = Passwords(config.passwordIterations)
    val auth = AuthService(db, config, passwords, clock)
    val cases = CaseService(clock)
    val suggestions = SuggestionService(db, cases, ai, clock)
    val attachments = AttachmentService(db, cases, storage, scanner, clock, config.maxUploadBytes)
    val outbox = OutboxWorker(db, notifier, clock)
}

private val appLog = LoggerFactory.getLogger("hakiflow")

fun Application.module(d: Deps) {
    install(ContentNegotiation) {
        json(Json { ignoreUnknownKeys = false; explicitNulls = true; encodeDefaults = true })
    }
    install(StatusPages) {
        exception<ApiError> { call, e -> call.respond(HttpStatusCode.fromValue(e.status), ErrorBody(e.code)) }
        exception<BadRequestException> { call, _ -> call.respond(HttpStatusCode.BadRequest, ErrorBody("invalid_request")) }
        exception<IllegalArgumentException> { call, _ -> call.respond(HttpStatusCode.BadRequest, ErrorBody("invalid_request")) }
        exception<Throwable> { call, e ->
            appLog.error("unhandled error", e)
            call.respond(HttpStatusCode.InternalServerError, ErrorBody("internal_error"))
        }
    }

    routing {
        get("/healthz") { call.respond(mapOf("ok" to true)) }

        route("/v1") {
            publicRoutes(d)
            authRoutes(d)
            adminRoutes(d)
            caseRoutes(d)
            aiRoutes(d)
            auditRoutes(d)
            attachmentRoutes(d)
        }
        webhookRoutes(d)
    }
}

// ---------------------------------------------------------------- helpers

private suspend fun ApplicationCall.principal(d: Deps): Principal =
    kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { d.auth.authenticate(request.headers["Authorization"]) }
        ?: throw ApiError(401, "unauthorized")

private fun ApplicationCall.uuidParam(name: String): UUID =
    runCatching { UUID.fromString(parameters[name]) }.getOrNull() ?: throw ApiError(404, "not_found")

private fun Principal.need(p: Permission) { if (!can(p)) throw ApiError(403, "forbidden") }

// ---------------------------------------------------------------- Module 2: public intake

private fun Route.publicRoutes(d: Deps) {
    // Unauthenticated. Needs edge rate limiting and bot protection before going public.
    post("/public/{institution}/complaints") {
        val body = call.receive<PublicComplaint>()
        requireLength(body.subject, Limits.SUBJECT, "subject", min = 3)
        requireLength(body.text, Limits.COMPLAINT_TEXT, "text", min = 10)
        requireLength(body.submitterName, Limits.NAME, "submitter_name")
        requireLength(body.submitterContact, Limits.NAME, "submitter_contact")
        val slug = call.parameters["institution"]!!
        val institutionId = d.db.io(null) { one("select id from institutions where slug = ?", slug) { it.uuid("id") } }
            ?: throw ApiError(404, "not_found")
        val reference = d.db.io(institutionId) {
            d.cases.createFromPublic(this, institutionId, body.subject.trim(), body.text, body.anonymous, body.protectedDisclosure,
                body.submitterName?.trim(), body.submitterContact?.trim())
        }
        call.respond(HttpStatusCode.Created, PublicComplaintReceipt(reference))
    }
}

// ---------------------------------------------------------------- auth

private fun Route.authRoutes(d: Deps) {
    post("/auth/login") {
        val b = call.receive<LoginBody>()
        val r = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { d.auth.login(b.institution, b.email, b.password, b.otp) }
        call.respond(LoginResponse(r.token, r.principal.userId.toString(), r.principal.role.name, r.principal.institutionId.toString()))
    }
    // Same response whether or not the account exists. Needs edge rate limiting too.
    post("/auth/forgot-password") {
        val b = call.receive<ForgotPasswordBody>()
        requireLength(b.email, Limits.NAME, "email", min = 3)
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { d.auth.forgotPassword(b.institution, b.email) }
        call.respond(Accepted())
    }
    post("/auth/reset-password") {
        val b = call.receive<ResetPasswordBody>()
        if (b.token.length > 100) throw ApiError(400, "invalid_token")
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { d.auth.resetPassword(b.institution, b.token, b.newPassword) }
        call.respond(HttpStatusCode.NoContent)
    }
    post("/auth/mfa/setup") {
        val p = call.principal(d)
        val s = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { d.auth.mfaSetup(p) }
        call.respond(MfaSetupResponse(s.secret, s.otpauthUri))
    }
    post("/auth/mfa/enable") {
        val p = call.principal(d)
        val b = call.receive<MfaCodeBody>()
        call.respond(BackupCodesResponse(kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { d.auth.mfaEnable(p, b.code) }))
    }
    post("/auth/mfa/disable") {
        val p = call.principal(d)
        val b = call.receive<MfaCodeBody>()
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { d.auth.mfaDisable(p, b.code) }
        call.respond(HttpStatusCode.NoContent)
    }
    post("/auth/logout") {
        val p = call.principal(d)
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { d.auth.logout(p) }
        call.respond(HttpStatusCode.NoContent)
    }
    get("/me") {
        val p = call.principal(d)
        val mfa = d.db.io(p.institutionId) { one("select totp_enabled from users where id = ?", p.userId) { it.getBoolean(1) } } ?: false
        call.respond(MeResponse(p.userId.toString(), p.institutionId.toString(), p.role.name, ROLE_PERMISSIONS.getValue(p.role).map { it.name }.sorted(), mfa))
    }
}

// ---------------------------------------------------------------- Module 1: institutional identity

private fun Route.adminRoutes(d: Deps) {
    route("/admin") {
        get("/users") {
            val p = call.principal(d).also { it.need(Permission.USERS_MANAGE) }
            call.respond(d.db.io(p.institutionId) {
                query("select * from users where institution_id = ? order by email", p.institutionId) {
                    UserView(it.uuid("id").toString(), it.getString("email"), it.getString("display_name"), it.getString("role"), it.getBoolean("active"))
                }
            })
        }
        post("/users") {
            val p = call.principal(d).also { it.need(Permission.USERS_MANAGE) }
            val b = call.receive<CreateUserBody>()
            val role = runCatching { Role.valueOf(b.role) }.getOrNull() ?: throw ApiError(422, "invalid_role")
            if (!b.email.matches(Regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$"))) throw ApiError(422, "invalid_email")
            requireLength(b.displayName, Limits.NAME, "display_name", min = 1)
            checkPasswordPolicy(b.password)
            val hash = d.passwords.hash(b.password)
            val id = UUID.randomUUID()
            d.db.io(p.institutionId) {
                if (one("select 1 from users where institution_id = ? and lower(email) = lower(?)", p.institutionId, b.email) { 1 } != null)
                    throw ApiError(409, "email_taken")
                update("insert into users (id, institution_id, email, display_name, password_hash, role) values (?, ?, ?, ?, ?, ?)",
                    id, p.institutionId, b.email.lowercase(), b.displayName, hash, role.name)
                Audit.write(this, p.institutionId, p.userId, "user.created", "user", id, mapOf("role" to role.name))
            }
            call.respond(HttpStatusCode.Created, Created(id.toString()))
        }
        patch("/users/{id}") {
            val p = call.principal(d).also { it.need(Permission.USERS_MANAGE) }
            val id = call.uuidParam("id")
            val b = call.receive<UpdateUserBody>()
            val role = b.role?.let { runCatching { Role.valueOf(it) }.getOrNull() ?: throw ApiError(422, "invalid_role") }
            if (id == p.userId) throw ApiError(409, "cannot_change_self")
            d.db.io(p.institutionId) {
                val n = update("update users set role = coalesce(?, role), active = coalesce(?, active) where id = ? and institution_id = ?",
                    role?.name, b.active, id, p.institutionId)
                if (n == 0) throw ApiError(404, "not_found")
                if (b.resetMfa == true) d.auth.clearMfa(this, p.institutionId, id)
                d.auth.revokeAllFor(this, id) // permissions changed: force a fresh login
                Audit.write(this, p.institutionId, p.userId, "user.updated", "user", id,
                    mapOf("role" to role?.name, "active" to b.active?.toString(), "mfa_reset" to (b.resetMfa == true).toString()))
            }
            call.respond(HttpStatusCode.NoContent)
        }
        get("/categories") {
            val p = call.principal(d)
            call.respond(d.db.io(p.institutionId) {
                query("select * from institution_categories where institution_id = ? order by code", p.institutionId) {
                    CategoryView(it.getString("code"), it.getString("label"), it.getBoolean("active"))
                }
            })
        }
        put("/categories/{code}") {
            val p = call.principal(d).also { it.need(Permission.CATEGORIES_MANAGE) }
            val b = call.receive<CategoryBody>()
            if (b.code != call.parameters["code"] || !b.code.matches(Regex("^[a-z0-9_]{2,64}$"))) throw ApiError(422, "invalid_code")
            requireLength(b.label, Limits.NAME, "label", min = 1)
            d.db.io(p.institutionId) {
                update("""insert into institution_categories (institution_id, code, label, active) values (?, ?, ?, ?)
                          on conflict (institution_id, code) do update set label = excluded.label, active = excluded.active""",
                    p.institutionId, b.code, b.label, b.active)
                Audit.write(this, p.institutionId, p.userId, "category.saved", "category", null, mapOf("code" to b.code, "active" to b.active.toString()))
            }
            call.respond(HttpStatusCode.NoContent)
        }
    }
}

// ---------------------------------------------------------------- Modules 3 and 4: cases and documents

private fun Route.caseRoutes(d: Deps) {
    route("/cases") {
        get {
            val p = call.principal(d)
            val status = call.request.queryParameters["status"]
            call.respond(d.db.io(p.institutionId) { d.cases.list(this, p, status) })
        }
        get("/{id}") {
            val p = call.principal(d)
            val id = call.uuidParam("id")
            call.respond(d.db.io(p.institutionId) { d.cases.get(this, p, id) })
        }
        patch("/{id}/classification") {
            val p = call.principal(d)
            val id = call.uuidParam("id")
            val b = call.receive<ClassificationBody>()
            d.db.io(p.institutionId) { d.cases.setClassification(this, p, id, b.category, b.priority, source = "manual") }
            call.respond(HttpStatusCode.NoContent)
        }
        post("/{id}/assign") {
            val p = call.principal(d)
            val id = call.uuidParam("id")
            val assignee = runCatching { UUID.fromString(call.receive<AssignBody>().userId) }.getOrNull() ?: throw ApiError(422, "invalid_assignee")
            d.db.io(p.institutionId) { d.cases.assign(this, p, id, assignee) }
            call.respond(HttpStatusCode.NoContent)
        }
        post("/{id}/transition") {
            val p = call.principal(d)
            val id = call.uuidParam("id")
            val b = call.receive<TransitionBody>()
            requireLength(b.note, Limits.NOTE, "note")
            d.db.io(p.institutionId) { d.cases.transition(this, p, id, b.to, b.note) }
            call.respond(HttpStatusCode.NoContent)
        }
        get("/{id}/documents") {
            val p = call.principal(d)
            val id = call.uuidParam("id")
            val withText = call.request.queryParameters["include"] == "text"
            call.respond(d.db.io(p.institutionId) { d.cases.documents(this, p, id, withText) })
        }
        post("/{id}/documents") {
            val p = call.principal(d)
            val id = call.uuidParam("id")
            val b = call.receive<DocumentBody>()
            requireLength(b.title, Limits.SUBJECT, "title", min = 1)
            requireLength(b.text, Limits.DOCUMENT_TEXT, "text", min = 1)
            val docId = d.db.io(p.institutionId) { d.cases.addDocument(this, p, id, b.title, b.kind, b.text) }
            call.respond(HttpStatusCode.Created, Created(docId.toString()))
        }
    }
}

// ---------------------------------------------------------------- Module 7: AI suggestions under human review

private fun Route.aiRoutes(d: Deps) {
    post("/cases/{id}/ai/{task}") {
        val p = call.principal(d)
        val id = call.uuidParam("id")
        val body = call.receive<AiRequestBody>()
        val docIds = body.documentIds?.map { runCatching { UUID.fromString(it) }.getOrNull() ?: throw ApiError(422, "invalid_documents") }
        call.respond(HttpStatusCode.Created, d.suggestions.request(p, id, call.parameters["task"]!!, docIds))
    }
    get("/cases/{id}/ai-suggestions") {
        val p = call.principal(d)
        val id = call.uuidParam("id")
        call.respond(d.db.io(p.institutionId) { d.suggestions.list(this, p, id) })
    }
    post("/ai-suggestions/{id}/decision") {
        val p = call.principal(d)
        val id = call.uuidParam("id")
        val b = call.receive<DecisionBody>()
        requireLength(b.note, Limits.NOTE, "note")
        call.respond(kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { d.suggestions.decide(p, id, b.decision, b.note, b.editedOutput) })
    }
}

// ---------------------------------------------------------------- Module 4: evidence files

private fun Route.attachmentRoutes(d: Deps) {
    // Raw body upload: Content-Type is the file's type, ?filename= its name.
    post("/cases/{id}/attachments") {
        val p = call.principal(d)
        val id = call.uuidParam("id")
        val max = d.config.maxUploadBytes
        call.request.headers[HttpHeaders.ContentLength]?.toLongOrNull()?.let { if (it > max) throw ApiError(413, "file_too_large") }
        val channel = call.receiveChannel()
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        while (true) {
            val n = channel.readAvailable(buf, 0, buf.size)
            if (n < 0) break
            out.write(buf, 0, n)
            if (out.size() > max) throw ApiError(413, "file_too_large")
        }
        val view = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            d.attachments.upload(p, id, call.request.queryParameters["filename"], call.request.headers[HttpHeaders.ContentType], out.toByteArray())
        }
        call.respond(HttpStatusCode.Created, view)
    }
    get("/cases/{id}/attachments") {
        val p = call.principal(d)
        val id = call.uuidParam("id")
        call.respond(d.db.io(p.institutionId) { d.attachments.list(this, p, id) })
    }
    get("/attachments/{id}/content") {
        val p = call.principal(d)
        val id = call.uuidParam("id")
        val dl = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { d.attachments.download(p, id) }
        call.response.header(HttpHeaders.ContentDisposition,
            ContentDisposition.Attachment.withParameter(ContentDisposition.Parameters.FileName, dl.view.filename).toString())
        call.response.header("X-Content-Type-Options", "nosniff")
        call.response.header("Content-Security-Policy", "default-src 'none'; sandbox")
        call.response.header(HttpHeaders.CacheControl, "no-store")
        call.respondOutputStream(ContentType.parse(dl.view.contentType)) { dl.stream.use { it.copyTo(this) } }
    }
}

// ---------------------------------------------------------------- provider webhooks

/**
 * SMS delivery reports. Accepted when either
 *  - X-HakiFlow-Signature: sha256=<hex HMAC-SHA256(secret, raw body)> (self-hosted gateway, relay), or
 *  - ?token=<hex HMAC-SHA256(secret, "dlr:" + institution slug)> (Africa's Talking, which cannot sign:
 *    register the callback URL including the token; see README).
 * Form-encoded (Africa's Talking) or JSON bodies with id, status, failureReason.
 */
private fun Route.webhookRoutes(d: Deps) {
    post("/webhooks/sms/dlr/{institution}") {
        val secret = d.config.smsWebhookSecret
        if (secret.isEmpty()) throw ApiError(503, "webhook_not_configured")
        val slug = call.parameters["institution"]!!
        val raw = call.receiveText()
        if (raw.length > 10_000) throw ApiError(413, "too_large")
        fun hmac(data: String) = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(secret.toByteArray(), "HmacSHA256")) }
            .doFinal(data.toByteArray()).joinToString("") { "%02x".format(it) }
        fun same(a: String?, b: String) = a != null && MessageDigest.isEqual(a.toByteArray(), b.toByteArray())
        val signed = same(call.request.headers["X-HakiFlow-Signature"]?.removePrefix("sha256="), hmac(raw))
        val tokened = same(call.request.queryParameters["token"], hmac("dlr:$slug"))
        if (!signed && !tokened) throw ApiError(401, "invalid_signature")

        val fields: Map<String, String> = if (call.request.contentType().match(ContentType.Application.Json)) {
            Json.parseToJsonElement(raw).let { it as? JsonObject ?: throw ApiError(400, "invalid_request") }
                .mapValues { (it.value as? kotlinx.serialization.json.JsonPrimitive)?.content ?: "" }
        } else {
            raw.split('&').filter { '=' in it }.associate {
                java.net.URLDecoder.decode(it.substringBefore('='), Charsets.UTF_8) to java.net.URLDecoder.decode(it.substringAfter('='), Charsets.UTF_8)
            }
        }
        val messageId = fields["id"]?.takeIf { it.isNotBlank() && it.length <= 200 } ?: throw ApiError(400, "invalid_request")
        val status = (fields["status"] ?: "").take(40)
        val institutionId = d.db.io(null) { one("select id from institutions where slug = ?", slug) { it.uuid("id") } } ?: throw ApiError(404, "not_found")
        d.db.io(institutionId) {
            val id = one("select id from outbox_messages where institution_id = ? and provider_message_id = ? for update", institutionId, messageId) { it.uuid("id") }
                ?: return@io // unknown id: acknowledge so the provider stops retrying
            update("update outbox_messages set delivery_status = ?, updated_at = ? where id = ?", status, d.clock.instant(), id)
            Audit.write(this, institutionId, null, "notification.delivery_report", "notification", id,
                mapOf("provider_message_id" to messageId, "status" to status, "failure_reason" to fields["failureReason"]?.take(100),
                    "verified_by" to if (signed) "signature" else "token"))
        }
        call.respond(Accepted())
    }
}

// ---------------------------------------------------------------- audit

@kotlinx.serialization.Serializable
data class ChainBreak(val chainSeq: Long, val auditId: Long, val problem: String)
@kotlinx.serialization.Serializable
data class ChainReport(val intact: Boolean, val rows: Long, val headSeq: Long?, val headHash: String?, val breaks: List<ChainBreak>)

private fun Route.auditRoutes(d: Deps) {
    // Recomputes this institution's hash chain. Compare headHash with the value kept outside the
    // database (backup manifests) to also detect deletion of the newest rows.
    get("/audit/verify") {
        val p = call.principal(d).also { it.need(Permission.AUDIT_READ) }
        call.respond(d.db.io(p.institutionId) {
            val breaks = query("select chain_seq, audit_id, problem from audit_chain_breaks() where institution_id = ? order by chain_seq limit 100", p.institutionId) {
                ChainBreak(it.getLong(1), it.getLong(2), it.getString(3))
            }
            val rows = one("select count(*) from audit_log where institution_id = ?", p.institutionId) { it.getLong(1) }!!
            val head = one("select chain_seq, row_hash from audit_chain_heads() where institution_id = ?", p.institutionId) { it.getLong(1) to it.getString(2) }
            ChainReport(breaks.isEmpty(), rows, head?.first, head?.second, breaks)
        })
    }
    get("/audit") {
        val p = call.principal(d).also { it.need(Permission.AUDIT_READ) }
        val entity = call.request.queryParameters["entityId"]?.let { runCatching { UUID.fromString(it) }.getOrNull() ?: throw ApiError(422, "invalid_entity") }
        call.respond(d.db.io(p.institutionId) {
            val sql = "select * from audit_log where institution_id = ?" + (if (entity != null) " and entity_id = ?" else "") + " order by id desc limit 500"
            query(sql, *listOfNotNull<Any>(p.institutionId, entity).toTypedArray()) {
                AuditEntry(it.getLong("id"), it.uuid("actor_user_id")?.toString(), it.getString("action"), it.getString("entity_type"),
                    it.uuid("entity_id")?.toString(), Json.decodeFromString(JsonObject.serializer(), it.getString("detail")), it.instant("created_at").toString())
            }
        })
    }
}
