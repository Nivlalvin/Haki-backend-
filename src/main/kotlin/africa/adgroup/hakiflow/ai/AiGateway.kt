package africa.adgroup.hakiflow.ai

import africa.adgroup.hakiflow.AiConfig
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

// ---- wire contract with the AI service (hakiflow_ai/schemas.py) ----

@Serializable data class AiDocument(val document_id: String, val title: String, val text: String)
@Serializable data class AiContext(val request_id: String, val tenant_id: String, val case_ref: String?, val actor_id: String)
@Serializable data class AiTaskRequest(
    val context: AiContext,
    val documents: List<AiDocument>,
    val taxonomy: List<String>?,
    /** Names and contacts to mask before text leaves for an external model (rehydrated by the AI service). */
    val redaction_terms: List<String> = emptyList(),
)

@Serializable
data class AiTaskResult(
    val request_id: String,
    val tenant_id: String,
    val status: String,
    val advisory: Boolean,
    val requires_human_review: Boolean,
    val review_reasons: List<String>,
    val output: JsonObject? = null,
    val provenance: JsonObject,
    val error: JsonElement? = null,
    /** "manual_triage" when the model was unavailable (rate limit, timeout, open circuit). */
    val fallback: String? = null,
)

class AiUnavailable(message: String) : Exception(message)

/** Seam for tests: the real implementation signs and sends over HTTP. */
fun interface AiGateway {
    fun run(task: String, request: AiTaskRequest): AiTaskResult
}

/**
 * Request signing, identical to hakiflow_ai/security.py:
 *   v1 \n keyId \n timestamp \n nonce \n METHOD \n path \n hex(sha256(body))
 *   signature = hex(HMAC-SHA256(secret, canonical))
 */
object AiSigning {
    fun canonical(keyId: String, timestamp: String, nonce: String, method: String, path: String, body: ByteArray): ByteArray {
        val bodyHash = MessageDigest.getInstance("SHA-256").digest(body).toHex()
        return listOf("v1", keyId, timestamp, nonce, method.uppercase(), path, bodyHash).joinToString("\n").toByteArray()
    }

    fun sign(secret: ByteArray, keyId: String, timestamp: String, nonce: String, method: String, path: String, body: ByteArray): String =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(secret, "HmacSHA256")) }
            .doFinal(canonical(keyId, timestamp, nonce, method, path, body)).toHex()

    private fun ByteArray.toHex() = joinToString("") { "%02x".format(it) }
}

class HttpAiGateway(private val cfg: AiConfig, private val clock: Clock = Clock.systemUTC()) : AiGateway {
    private val http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(10)).build()
    private val random = SecureRandom()
    private val json = Json { ignoreUnknownKeys = true }

    override fun run(task: String, request: AiTaskRequest): AiTaskResult {
        val path = "/v1/tasks/$task"
        val body = Json.encodeToString(AiTaskRequest.serializer(), request).toByteArray()
        val ts = clock.instant().epochSecond.toString()
        val nonce = ByteArray(16).also(random::nextBytes).joinToString("") { "%02x".format(it) }
        val req = HttpRequest.newBuilder(URI.create(cfg.baseUrl + path))
            .timeout(cfg.timeout)
            .header("Content-Type", "application/json")
            .header("x-hakiflow-key-id", cfg.keyId)
            .header("x-hakiflow-timestamp", ts)
            .header("x-hakiflow-nonce", nonce)
            .header("x-hakiflow-signature", AiSigning.sign(cfg.secret, cfg.keyId, ts, nonce, "POST", path, body))
            .POST(HttpRequest.BodyPublishers.ofByteArray(body))
            .build()
        val resp = try {
            http.send(req, HttpResponse.BodyHandlers.ofString())
        } catch (e: java.net.http.HttpTimeoutException) {
            throw AiUnavailable("AI service timed out")
        } catch (e: java.io.IOException) {
            throw AiUnavailable("AI service unreachable: ${e.javaClass.simpleName}")
        }
        if (resp.statusCode() != 200) throw AiUnavailable("AI service returned HTTP ${resp.statusCode()}")
        return json.decodeFromString(AiTaskResult.serializer(), resp.body())
    }
}
