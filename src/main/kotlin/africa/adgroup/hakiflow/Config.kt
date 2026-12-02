package africa.adgroup.hakiflow

import java.time.Duration

/** All settings come from the environment; nothing secret is hard-coded. */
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
    val sessionIdle: Duration = Duration.ofMinutes(30),
    val sessionAbsolute: Duration = Duration.ofHours(12),
    val passwordIterations: Int = 600_000,
    val maxFailedLogins: Int = 5,
    val lockout: Duration = Duration.ofMinutes(15),
) {
    companion object {
        fun fromEnv(env: Map<String, String> = System.getenv()): Config {
            fun req(k: String) = env[k]?.takeIf { it.isNotBlank() } ?: error("environment variable $k is required")
            val ai = env["HAKIFLOW_AI_URL"]?.takeIf { it.isNotBlank() }?.let {
                val secret = req("HAKIFLOW_AI_SIGNING_SECRET")
                require(secret.length >= 32) { "HAKIFLOW_AI_SIGNING_SECRET must be at least 32 characters" }
                AiConfig(it.trimEnd('/'), req("HAKIFLOW_AI_SIGNING_KEY_ID"), secret.toByteArray())
            }
            return Config(
                dbUrl = req("HAKIFLOW_DB_URL"),
                dbUser = req("HAKIFLOW_DB_USER"),
                dbPassword = req("HAKIFLOW_DB_PASSWORD"),
                migrationUser = env["HAKIFLOW_DB_MIGRATION_USER"] ?: "",
                migrationPassword = env["HAKIFLOW_DB_MIGRATION_PASSWORD"] ?: "",
                appRole = env["HAKIFLOW_DB_USER"] ?: "haki_app",
                port = env["PORT"]?.toInt() ?: 8080,
                ai = ai,
            )
        }
    }
}

/** Must match HAKIFLOW_AI_SIGNING_KEYS="<keyId>:<secret>" on the AI service. */
data class AiConfig(val baseUrl: String, val keyId: String, val secret: ByteArray)
