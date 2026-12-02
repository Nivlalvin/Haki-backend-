package africa.adgroup.hakiflow.auth

import africa.adgroup.hakiflow.Config
import africa.adgroup.hakiflow.api.ApiError
import africa.adgroup.hakiflow.audit.Audit
import africa.adgroup.hakiflow.db.Db
import africa.adgroup.hakiflow.db.instant
import africa.adgroup.hakiflow.db.uuid
import java.time.Clock
import java.util.UUID

data class LoginResult(val token: String, val principal: Principal)

/**
 * Session lifecycle: opaque random token (only its hash is stored), idle
 * timeout, absolute timeout, explicit revocation, revocation when the user is
 * deactivated, and account lockout after repeated failures.
 */
class AuthService(private val db: Db, private val config: Config, private val passwords: Passwords, private val clock: Clock) {

    fun login(institutionSlug: String, email: String, password: String): LoginResult {
        val now = clock.instant()
        val institutionId = db.tx(null) {
            one("select id from institutions where slug = ?", institutionSlug) { it.uuid("id") }
        } ?: run { passwords.verify(password, passwords.dummyHash); throw ApiError(401, "invalid_credentials") }

        // Failures are recorded in a transaction that commits; the error is raised afterwards.
        // (Throwing inside the transaction would roll back the failed-login counter.)
        val outcome: Any = db.tx(institutionId) {
            val user = one(
                "select id, password_hash, role, active, failed_logins, locked_until from users where institution_id = ? and lower(email) = lower(?) for update",
                institutionId, email,
            ) { rs ->
                object {
                    val id = rs.uuid("id")!!
                    val hash = rs.getString("password_hash")
                    val role = Role.valueOf(rs.getString("role"))
                    val active = rs.getBoolean("active")
                    val failed = rs.getInt("failed_logins")
                    val lockedUntil = rs.instant("locked_until")
                }
            }
            if (user == null) {
                passwords.verify(password, passwords.dummyHash)
                return@tx ApiError(401, "invalid_credentials")
            }
            if (user.lockedUntil != null && user.lockedUntil.isAfter(now)) return@tx ApiError(423, "account_locked")
            if (!passwords.verify(password, user.hash) || !user.active) {
                val failed = user.failed + 1
                val lock = if (failed >= config.maxFailedLogins) now.plus(config.lockout) else null
                update("update users set failed_logins = ?, locked_until = ? where id = ?", if (lock != null) 0 else failed, lock, user.id)
                Audit.write(this, institutionId, null, "auth.login_failed", "user", user.id, mapOf("locked" to (lock != null).toString()))
                return@tx ApiError(401, "invalid_credentials")
            }
            update("update users set failed_logins = 0, locked_until = null where id = ?", user.id)
            val token = Tokens.newToken()
            val sessionId = UUID.randomUUID()
            update(
                "insert into sessions (id, token_hash, user_id, institution_id, created_at, last_seen_at, expires_at) values (?, ?, ?, ?, ?, ?, ?)",
                sessionId, Tokens.hash(token), user.id, institutionId, now, now, now.plus(config.sessionAbsolute),
            )
            Audit.write(this, institutionId, user.id, "auth.login", "session", sessionId)
            LoginResult(token, Principal(user.id, institutionId, user.role, sessionId))
        }
        if (outcome is ApiError) throw outcome
        return outcome as LoginResult
    }

    /** Returns the principal for a bearer token, or null if the session is missing, expired, revoked or the user is inactive. */
    fun authenticate(authorization: String?): Principal? {
        val token = authorization?.removePrefix("Bearer ")?.takeIf { it != authorization && it.isNotBlank() } ?: return null
        val now = clock.instant()
        val session = db.tx(null) {
            one("select id, user_id, institution_id, last_seen_at, expires_at, revoked_at from sessions where token_hash = ?", Tokens.hash(token)) { rs ->
                Triple(rs.uuid("id")!!, rs.uuid("user_id")!! to rs.uuid("institution_id")!!, Triple(rs.instant("last_seen_at")!!, rs.instant("expires_at")!!, rs.instant("revoked_at")))
            }
        } ?: return null
        val (sessionId, ids, times) = session
        val (lastSeen, expires, revoked) = times
        if (revoked != null || !now.isBefore(expires) || !now.isBefore(lastSeen.plus(config.sessionIdle))) return null

        return db.tx(ids.second) {
            val role = one("select role from users where id = ? and institution_id = ? and active", ids.first, ids.second) { Role.valueOf(it.getString("role")) }
            if (role == null) {
                update("update sessions set revoked_at = ? where id = ?", now, sessionId)
                return@tx null
            }
            update("update sessions set last_seen_at = ? where id = ?", now, sessionId)
            Principal(ids.first, ids.second, role, sessionId)
        }
    }

    fun logout(p: Principal) = db.tx(p.institutionId) {
        update("update sessions set revoked_at = ? where id = ? and revoked_at is null", clock.instant(), p.sessionId)
        Audit.write(this, p.institutionId, p.userId, "auth.logout", "session", p.sessionId)
    }

    /** Called when a user is deactivated or their role changes. */
    fun revokeAllFor(tx: africa.adgroup.hakiflow.db.Tx, userId: UUID) =
        tx.update("update sessions set revoked_at = ? where user_id = ? and revoked_at is null", clock.instant(), userId)
}
