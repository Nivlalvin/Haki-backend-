package africa.adgroup.hakiflow

import java.time.Duration
import java.util.Base64
import kotlin.math.ln

/**
 * All settings come from environment variables. The app never parses a .env
 * file: in production, inject them with a secrets manager, e.g.
 *     infisical run --env=prod -- haki-backend serve
 *     doppler run -- haki-backend serve
 *
 * [Config.fromEnv] validates everything at boot and refuses to start, listing
 * every problem, if a required value is missing, malformed, too short, too
 * low-entropy, or an obvious placeholder.
 */
data class Config(
    /** JDBC URL used by the running API. Must connect as the non-owner application role. */
    val dbUrl: String,
    val dbUser: String,
    val dbPassword: String,
    /** Owner credentials, used only to run migrations. */
    val migrationUser: String,
    val migrationPassword: String,
    val appRole: String,
    val port: Int,
    val ai: AiConfig?,
    val production: Boolean = true,
    /** Base URL of the web app, used in password-reset links. */
    val publicUrl: String = "http://localhost:3000",
    /** 32-byte AES-256-GCM key for TOTP secrets at rest. */
    val mfaKey: ByteArray = ByteArray(32),
    val storage: StorageConfig = StorageConfig.Filesystem(java.nio.file.Path.of("data/objects")),
    val clamd: ClamdConfig = ClamdConfig("127.0.0.1", 3310),
    val email: EmailConfig = EmailConfig.Console,
    val sms: SmsConfig = SmsConfig.Console,
    /** Shared secret that SMS delivery-report webhooks must present. */
    val smsWebhookSecret: String = "",
    val sessionIdle: Duration = Duration.ofMinutes(30),
    val sessionAbsolute: Duration = Duration.ofHours(12),
    val passwordIterations: Int = 600_000,
    val maxFailedLogins: Int = 5,
    val lockout: Duration = Duration.ofMinutes(15),
    val resetTokenTtl: Duration = Duration.ofMinutes(30),
    val maxUploadBytes: Long = 25L * 1024 * 1024,
    val workersEnabled: Boolean = true,
) {
    companion object {
        fun fromEnv(env: Map<String, String> = System.getenv()): Config = ConfigValidator(env).build()
    }
}

/** Must match HAKIFLOW_AI_SIGNING_KEYS="<keyId>:<secret>" on the AI service. */
data class AiConfig(val baseUrl: String, val keyId: String, val secret: ByteArray, val timeout: Duration = Duration.ofSeconds(15))

sealed interface StorageConfig {
    data class Filesystem(val root: java.nio.file.Path) : StorageConfig
    /** Any S3-compatible store: Cloudflare R2, Backblaze B2, MinIO, AWS S3. */
    data class S3(val endpoint: String, val region: String, val bucket: String, val accessKeyId: String, val secretAccessKey: String) : StorageConfig
}

data class ClamdConfig(val host: String, val port: Int, val timeout: Duration = Duration.ofSeconds(30))

sealed interface EmailConfig {
    data object Console : EmailConfig
    data class Resend(val apiKey: String, val from: String) : EmailConfig
    data class Brevo(val apiKey: String, val from: String) : EmailConfig
}

sealed interface SmsConfig {
    data object Console : SmsConfig
    data class AfricasTalking(val username: String, val apiKey: String, val senderId: String?, val sandbox: Boolean) : SmsConfig
}

class ConfigError(val problems: List<String>) : RuntimeException("invalid configuration:\n - " + problems.joinToString("\n - "))

/** Validates the environment. Collects every problem before failing. */
class ConfigValidator(private val env: Map<String, String>) {
    private val problems = mutableListOf<String>()
    private val production = (env["HAKIFLOW_ENV"] ?: "production").lowercase() != "development"

    private fun opt(k: String): String? = env[k]?.trim()?.takeIf { it.isNotEmpty() }
    private fun req(k: String): String = opt(k) ?: "".also { problems += "$k is required" }

    /** In production a secret must be long, varied and not a placeholder. */
    private fun secret(k: String, minLength: Int, required: Boolean = true): String {
        val v = if (required) req(k) else opt(k) ?: return ""
        if (v.isEmpty()) return v
        if (!production) return v
        if (v.length < minLength) problems += "$k must be at least $minLength characters"
        else if (PLACEHOLDERS.any { v.lowercase().contains(it) }) problems += "$k looks like a placeholder"
        else if (entropyBits(v) < minOf(128.0, minLength * 3.0)) problems += "$k is too predictable (low entropy); generate it with: openssl rand -hex 32"
        return v
    }

    private fun int(k: String, default: Int): Int = opt(k)?.let { it.toIntOrNull() ?: default.also { _ -> problems += "$k must be a number" } } ?: default

    fun build(): Config {
        val dbUrl = req("HAKIFLOW_DB_URL")
        if (dbUrl.isNotEmpty() && !dbUrl.startsWith("jdbc:postgresql://")) problems += "HAKIFLOW_DB_URL must start with jdbc:postgresql://"
        val dbUser = req("HAKIFLOW_DB_USER")
        val dbPassword = secret("HAKIFLOW_DB_PASSWORD", 16)
        if (production && dbUser == "postgres") problems += "HAKIFLOW_DB_USER must not be the superuser: row-level security would be bypassed"

        val publicUrl = opt("HAKIFLOW_PUBLIC_URL") ?: if (production) req("HAKIFLOW_PUBLIC_URL") else "http://localhost:3000"
        if (production && publicUrl.isNotEmpty() && !publicUrl.startsWith("https://")) problems += "HAKIFLOW_PUBLIC_URL must use https:// in production"

        val mfaKey = opt("HAKIFLOW_MFA_KEY")?.let(::decodeKey).also {
            if (it == null && (production || opt("HAKIFLOW_MFA_KEY") != null)) problems += "HAKIFLOW_MFA_KEY must be 32 bytes, hex (64 chars) or base64; generate with: openssl rand -hex 32"
        } ?: ByteArray(32) // development only: all-zero key, never valid in production

        val ai = opt("HAKIFLOW_AI_URL")?.let { url ->
            AiConfig(
                url.trimEnd('/'), req("HAKIFLOW_AI_SIGNING_KEY_ID"), secret("HAKIFLOW_AI_SIGNING_SECRET", 32).toByteArray(),
                Duration.ofSeconds(int("HAKIFLOW_AI_TIMEOUT_SECONDS", 15).toLong()),
            )
        }

        val storage = when (val kind = opt("HAKIFLOW_STORAGE") ?: "filesystem") {
            "filesystem" -> StorageConfig.Filesystem(java.nio.file.Path.of(opt("HAKIFLOW_STORAGE_DIR") ?: "data/objects"))
            "s3" -> StorageConfig.S3(req("S3_ENDPOINT"), opt("S3_REGION") ?: "auto", req("S3_BUCKET"), req("S3_ACCESS_KEY_ID"), secret("S3_SECRET_ACCESS_KEY", 20))
            else -> StorageConfig.Filesystem(java.nio.file.Path.of(".")).also { problems += "HAKIFLOW_STORAGE must be filesystem or s3, got $kind" }
        }

        val email = when (val kind = opt("HAKIFLOW_EMAIL_PROVIDER") ?: "console") {
            "console" -> EmailConfig.Console.also { if (production) problems += "HAKIFLOW_EMAIL_PROVIDER=console is for development only" }
            "resend" -> EmailConfig.Resend(secret("RESEND_API_KEY", 20), req("HAKIFLOW_EMAIL_FROM"))
            "brevo" -> EmailConfig.Brevo(secret("BREVO_API_KEY", 20), req("HAKIFLOW_EMAIL_FROM"))
            else -> EmailConfig.Console.also { problems += "HAKIFLOW_EMAIL_PROVIDER must be console, resend or brevo, got $kind" }
        }
        val sms = when (val kind = opt("HAKIFLOW_SMS_PROVIDER") ?: "console") {
            "console" -> SmsConfig.Console
            "africastalking" -> SmsConfig.AfricasTalking(req("AT_USERNAME"), secret("AT_API_KEY", 20), opt("AT_SENDER_ID"), (opt("AT_SANDBOX") ?: "true") == "true")
            else -> SmsConfig.Console.also { problems += "HAKIFLOW_SMS_PROVIDER must be console or africastalking, got $kind" }
        }
        val smsWebhookSecret = secret("HAKIFLOW_SMS_WEBHOOK_SECRET", 32, required = sms != SmsConfig.Console)

        val config = Config(
            dbUrl = dbUrl, dbUser = dbUser, dbPassword = dbPassword,
            migrationUser = opt("HAKIFLOW_DB_MIGRATION_USER") ?: "", migrationPassword = opt("HAKIFLOW_DB_MIGRATION_PASSWORD") ?: "",
            appRole = dbUser, port = int("PORT", 8080), ai = ai, production = production, publicUrl = publicUrl.trimEnd('/'),
            mfaKey = mfaKey, storage = storage,
            clamd = ClamdConfig(opt("HAKIFLOW_CLAMD_HOST") ?: "127.0.0.1", int("HAKIFLOW_CLAMD_PORT", 3310)),
            email = email, sms = sms, smsWebhookSecret = smsWebhookSecret,
            maxUploadBytes = int("HAKIFLOW_MAX_UPLOAD_MB", 25).toLong() * 1024 * 1024,
        )
        if (problems.isNotEmpty()) throw ConfigError(problems)
        return config
    }

    companion object {
        private val PLACEHOLDERS = listOf("change-me", "changeme", "replace", "example", "password", "secret", "your-", "xxxx", "test")

        /** Shannon entropy of the string, in bits, assuming characters are drawn independently. */
        fun entropyBits(s: String): Double {
            val counts = s.groupingBy { it }.eachCount().values
            val perChar = -counts.sumOf { c -> val p = c.toDouble() / s.length; p * ln(p) / ln(2.0) }
            return perChar * s.length
        }

        fun decodeKey(v: String): ByteArray? {
            val bytes = when {
                v.matches(Regex("^[0-9a-fA-F]{64}$")) -> v.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
                else -> runCatching { Base64.getDecoder().decode(v) }.getOrNull()
            }
            return bytes?.takeIf { it.size == 32 }
        }
    }
}
