package africa.adgroup.hakiflow

import africa.adgroup.hakiflow.ai.AiGateway
import africa.adgroup.hakiflow.ai.AiTaskRequest
import africa.adgroup.hakiflow.ai.AiTaskResult
import africa.adgroup.hakiflow.auth.Passwords
import africa.adgroup.hakiflow.db.Db
import io.ktor.client.HttpClient
import io.ktor.client.request.*
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.*
import java.sql.DriverManager
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.UUID

/**
 * One fresh PostgreSQL database per test JVM, migrated by the superuser (owner),
 * used by the API through the non-owner role `haki_app` so row-level security applies.
 */
object TestDb {
    private val adminUrl = System.getenv("HAKIFLOW_TEST_DB_URL") ?: "jdbc:postgresql://127.0.0.1:5432/postgres?user=postgres"
    const val APP_ROLE = "haki_app_test"
    // Generated per run: no credentials live in the repository.
    private val APP_PASSWORD = randomSecret()

    val name = "hf_test_" + UUID.randomUUID().toString().replace("-", "").take(12)
    private val base = adminUrl.substringBefore("/postgres")
    val url = "$base/$name"

    val owner: Db by lazy { Db(Db.pool(url + "?user=postgres", "postgres", "", size = 2)) }
    val app: Db by lazy {
        DriverManager.getConnection(adminUrl).use { c ->
            c.createStatement().use { st ->
                st.execute("do $$ begin if not exists (select from pg_roles where rolname = '$APP_ROLE') then create role $APP_ROLE login nosuperuser nobypassrls; end if; end $$")
                st.execute("alter role $APP_ROLE password '$APP_PASSWORD'")
                st.execute("create database $name")
            }
        }
        Db.migrate(url, "postgres", "", APP_ROLE)
        Db(Db.pool(url, APP_ROLE, APP_PASSWORD, size = 5))
    }
}

/** Random per test run; never a literal in the repository. */
fun randomSecret(): String = UUID.randomUUID().toString() + UUID.randomUUID().toString()

/** Login secret for every user the tests create. */
val TEST_PASSWORD: String = randomSecret()

class MutableClock(var now: Instant = Instant.parse("2026-12-02T09:00:00Z")) : Clock() {
    override fun getZone() = ZoneOffset.UTC
    override fun withZone(zone: java.time.ZoneId?) = this
    override fun instant() = now
}

/** Echoes request id and tenant like the real AI service; output and status are set per test. */
class FakeAi : AiGateway {
    var status = "completed"
    var reasons = listOf<String>()
    var output: JsonObject? = buildJsonObject {
        put("category", "bribery"); put("suggested_priority", "high"); put("confidence", "high")
    }
    var tamperTenant = false
    var fail = false
    var fallback: String? = null
    val calls = mutableListOf<Pair<String, AiTaskRequest>>()

    override fun run(task: String, request: AiTaskRequest): AiTaskResult {
        calls += task to request
        if (fail) throw africa.adgroup.hakiflow.ai.AiUnavailable("down")
        return AiTaskResult(
            request_id = request.context.request_id,
            tenant_id = if (tamperTenant) UUID.randomUUID().toString() else request.context.tenant_id,
            status = status, advisory = true, requires_human_review = true, review_reasons = reasons,
            output = if (status in setOf("completed", "needs_review")) output else null,
            fallback = fallback,
            provenance = buildJsonObject { put("task", task); put("prompt_version", "$task.v1"); put("model_served", "fake-model") },
        )
    }
}

/** Infected if the bytes contain the EICAR test signature; `down` simulates clamd being unreachable. */
class FakeScanner : africa.adgroup.hakiflow.files.Scanner {
    var down = false
    var scans = 0
    override fun scan(data: java.io.InputStream): africa.adgroup.hakiflow.files.ScanResult {
        scans++
        if (down) return africa.adgroup.hakiflow.files.ScanResult.Error("clamd unreachable")
        return if (String(data.readBytes(), Charsets.ISO_8859_1).contains("EICAR-STANDARD-ANTIVIRUS-TEST-FILE"))
            africa.adgroup.hakiflow.files.ScanResult.Infected("Win.Test.EICAR_HDB-1")
        else africa.adgroup.hakiflow.files.ScanResult.Clean
    }
}

/** Records messages instead of sending them; `failWith` makes every send throw. */
class RecordingSender : africa.adgroup.hakiflow.notify.EmailSender, africa.adgroup.hakiflow.notify.SmsSender {
    data class Msg(val to: String, val subject: String?, val text: String)
    val sent = mutableListOf<Msg>()
    var failWith: (() -> Exception)? = null
    private var n = 0
    override fun send(to: String, subject: String, text: String) = record(to, subject, text)
    override fun send(to: String, text: String) = record(to, null, text)
    private fun record(to: String, subject: String?, text: String): africa.adgroup.hakiflow.notify.Sent {
        failWith?.let { throw it() }
        sent += Msg(to, subject, text)
        return africa.adgroup.hakiflow.notify.Sent("recording", "rec-${UUID.randomUUID()}-${n++}")
    }
}

val MFA_TEST_KEY: ByteArray = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
val WEBHOOK_SECRET: String = randomSecret()

class World(val clock: MutableClock = MutableClock(), val ai: FakeAi = FakeAi(), val scanner: FakeScanner = FakeScanner()) {
    val storageDir: java.nio.file.Path = java.nio.file.Files.createTempDirectory("hf-objects")
    val sender = RecordingSender()
    val config = Config(
        dbUrl = TestDb.url, dbUser = TestDb.APP_ROLE, dbPassword = "", migrationUser = "", migrationPassword = "",
        appRole = TestDb.APP_ROLE, port = 0, ai = null, passwordIterations = 1_000, production = false,
        publicUrl = "https://app.hakiflow.test", mfaKey = MFA_TEST_KEY, smsWebhookSecret = WEBHOOK_SECRET,
        maxUploadBytes = 1024 * 1024, workersEnabled = false,
    )
    val deps = Deps(config, TestDb.app, ai, clock, africa.adgroup.hakiflow.files.FilesystemStorage(storageDir), scanner,
        africa.adgroup.hakiflow.notify.NotificationAdapter(sender, sender))
    private val passwords = Passwords(1_000)

    fun institution(slug: String = "inst-" + UUID.randomUUID().toString().take(8)): Pair<UUID, String> {
        val id = UUID.randomUUID()
        TestDb.owner.tx(null) { update("insert into institutions (id, slug, name) values (?, ?, ?)", id, slug, "Test $slug") }
        TestDb.app.tx(id) {
            for (code in listOf("bribery", "abuse_of_office", "maladministration", "land_fraud"))
                update("insert into institution_categories (institution_id, code, label) values (?, ?, ?)", id, code, code)
        }
        return id to slug
    }

    fun user(institutionId: UUID, role: String, email: String = "$role-${UUID.randomUUID().toString().take(6)}@test.ke", password: String = TEST_PASSWORD): Pair<UUID, String> {
        val id = UUID.randomUUID()
        TestDb.app.tx(institutionId) {
            update("insert into users (id, institution_id, email, display_name, password_hash, role) values (?, ?, ?, ?, ?, ?)",
                id, institutionId, email, role, passwords.hash(password), role)
        }
        return id to email
    }
}

fun runApp(world: World = World(), block: suspend ApplicationTestBuilder.(World) -> Unit) = testApplication {
    application { module(world.deps) }
    block(world)
}

data class Resp(val status: HttpStatusCode, val body: String) {
    val json: JsonElement get() = Json.parseToJsonElement(body)
    operator fun get(key: String): String? = json.jsonObject[key]?.jsonPrimitive?.contentOrNull
    val error get() = this["error"]
}

suspend fun HttpClient.call(method: String, path: String, token: String? = null, body: Any? = null): Resp {
    val r = request(path) {
        this.method = io.ktor.http.HttpMethod.parse(method)
        if (token != null) header("Authorization", "Bearer $token")
        if (body != null) {
            contentType(ContentType.Application.Json)
            setBody(if (body is String) body else toJson(body).toString())
        }
    }
    return Resp(r.status, r.bodyAsText())
}

fun toJson(v: Any?): JsonElement = when (v) {
    null -> JsonNull
    is JsonElement -> v
    is String -> JsonPrimitive(v)
    is Number -> JsonPrimitive(v)
    is Boolean -> JsonPrimitive(v)
    is Map<*, *> -> JsonObject(v.entries.associate { it.key.toString() to toJson(it.value) })
    is List<*> -> JsonArray(v.map(::toJson))
    else -> error("unsupported ${v::class}")
}

suspend fun HttpClient.login(slug: String, email: String, password: String = TEST_PASSWORD): String {
    val r = call("POST", "/v1/auth/login", body = mapOf("institution" to slug, "email" to email, "password" to password))
    check(r.status == HttpStatusCode.OK) { "login failed: ${r.status} ${r.body}" }
    return r["token"]!!
}

/** Submits a public complaint and returns the case id as seen by the given staff token. */
suspend fun HttpClient.newCase(slug: String, staffToken: String, text: String = "The registrar asked me for KES 250,000 to process my title deed."): String {
    val r = call("POST", "/v1/public/$slug/complaints", body = mapOf("subject" to "Bribe demanded at registry", "text" to text))
    check(r.status == HttpStatusCode.Created) { r.body }
    val ref = r["reference"]
    return call("GET", "/v1/cases", staffToken).json.jsonArray.first { it.jsonObject["reference"]!!.jsonPrimitive.content == ref }
        .jsonObject["id"]!!.jsonPrimitive.content
}
