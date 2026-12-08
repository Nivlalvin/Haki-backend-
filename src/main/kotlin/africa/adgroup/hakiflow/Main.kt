package africa.adgroup.hakiflow

import africa.adgroup.hakiflow.ai.HttpAiGateway
import africa.adgroup.hakiflow.audit.Audit
import africa.adgroup.hakiflow.auth.Passwords
import africa.adgroup.hakiflow.auth.Role
import africa.adgroup.hakiflow.auth.Tokens
import africa.adgroup.hakiflow.db.Db
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import java.util.UUID
import kotlin.system.exitProcess

/**
 * Commands:
 *   serve                                   run the API
 *   migrate                                 apply database migrations (owner credentials)
 *   bootstrap <slug> <name> <admin-email>   create an institution and its first administrator
 */
fun main(args: Array<String>) {
    val config = try {
        Config.fromEnv()
    } catch (e: ConfigError) {
        // Refuse to start: list every problem at once, never the values.
        System.err.println(e.message)
        exitProcess(78) // EX_CONFIG
    }
    when (args.firstOrNull() ?: "serve") {
        "migrate" -> {
            require(config.migrationUser.isNotBlank()) { "HAKIFLOW_DB_MIGRATION_USER is required for migrate" }
            Db.migrate(config.dbUrl, config.migrationUser, config.migrationPassword, config.appRole)
            println("migrations applied")
        }
        "bootstrap" -> {
            if (args.size != 4) { System.err.println("usage: bootstrap <slug> <name> <admin-email>"); exitProcess(2) }
            bootstrap(config, args[1], args[2], args[3])
        }
        "serve" -> {
            val db = Db(Db.pool(config.dbUrl, config.dbUser, config.dbPassword))
            val deps = Deps(config, db, config.ai?.let { HttpAiGateway(it) })
            if (config.ai == null) println("HAKIFLOW_AI_URL not set: AI endpoints will return 503")
            if (config.workersEnabled) startWorkers(deps)
            embeddedServer(Netty, port = config.port) { module(deps) }.start(wait = true)
        }
        else -> { System.err.println("unknown command"); exitProcess(2) }
    }
}

/** Background delivery of the outbox and re-scanning of unscanned uploads. */
fun startWorkers(d: Deps) {
    val log = org.slf4j.LoggerFactory.getLogger("hakiflow.workers")
    val pool = java.util.concurrent.Executors.newScheduledThreadPool(2) { r -> Thread(r, "hakiflow-worker").apply { isDaemon = true } }
    fun every(seconds: Long, name: String, job: () -> Unit) = pool.scheduleWithFixedDelay({
        try { job() } catch (e: Exception) { log.error("$name failed", e) }
    }, seconds, seconds, java.util.concurrent.TimeUnit.SECONDS)
    every(5, "outbox") { d.outbox.runOnce() }
    every(60, "rescan") { d.attachments.rescan() }
}

/** Creates the institution, a starter category list, and an administrator whose one-time password is printed once. */
fun bootstrap(config: Config, slug: String, name: String, adminEmail: String) {
    // Runs as the application role: institutions are insertable only by the owner, so
    // the owner credentials are used for that one statement.
    val owner = Db(Db.pool(config.dbUrl, config.migrationUser, config.migrationPassword, size = 1))
    val password = Tokens.newToken().take(20)
    val hash = Passwords(config.passwordIterations).hash(password)
    val institutionId = UUID.randomUUID()
    owner.tx(null) { update("insert into institutions (id, slug, name) values (?, ?, ?)", institutionId, slug, name) }
    val app = Db(Db.pool(config.dbUrl, config.dbUser, config.dbPassword, size = 1))
    app.tx(institutionId) {
        listOf(
            "bribery" to "Bribery", "abuse_of_office" to "Abuse of office", "maladministration" to "Maladministration",
            "procurement_fraud" to "Procurement fraud", "land_fraud" to "Land fraud",
        ).forEach { (code, label) ->
            update("insert into institution_categories (institution_id, code, label) values (?, ?, ?)", institutionId, code, label)
        }
        val adminId = UUID.randomUUID()
        update(
            "insert into users (id, institution_id, email, display_name, password_hash, role) values (?, ?, ?, ?, ?, ?)",
            adminId, institutionId, adminEmail.lowercase(), "Administrator", hash, Role.institution_admin.name,
        )
        Audit.write(this, institutionId, null, "institution.bootstrapped", "institution", institutionId, mapOf("admin" to adminId.toString()))
    }
    println("institution $slug created ($institutionId)")
    println("admin $adminEmail one-time password: $password")
    println("Log in, create a named administrator, then deactivate this bootstrap account.")
}
