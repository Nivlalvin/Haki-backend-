package africa.adgroup.hakiflow.auth

import africa.adgroup.hakiflow.Config
import africa.adgroup.hakiflow.api.ApiError
import africa.adgroup.hakiflow.audit.Audit
import africa.adgroup.hakiflow.db.Db
import africa.adgroup.hakiflow.db.instant
import africa.adgroup.hakiflow.db.Tx
import africa.adgroup.hakiflow.db.uuid
import africa.adgroup.hakiflow.notify.Channel
import africa.adgroup.hakiflow.notify.Outbox
import java.net.URLEncoder
import java.time.Clock
import java.util.UUID

data class LoginResult(val token: String, val principal: Principal)
data class MfaSetup(val secret: String, val otpauthUri: String)

const val MIN_PASSWORD = 12
const val MAX_PASSWORD = 256

fun checkPasswordPolicy(password: String) {
    if (password.length < MIN_PASSWORD) throw ApiError(422, "password_too_short")
    if (password.length > MAX_PASSWORD) throw ApiError(422, "password_too_long")
}

/**
 * Session lifecycle: opaque random token (only its hash is stored), idle
 * timeout, absolute timeout, explicit revocation, revocation when the user is
 * deactivated, and account lockout after repeated failures.
 */
class AuthService(private val db: Db, private val config: Config, private val passwords: Passwords, private val clock: Clock) {
    private val box = SecretBox(config.mfaKey)

    /**
     * Password, then (if enrolled) a TOTP code or a backup code. A correct password
     * without a code returns 401 mfa_required and does not count as a failure;
     * a wrong code does.
     */
    fun login(institutionSlug: String, email: String, password: String, otp: String? = null): LoginResult {
        val now = clock.instant()
        val institutionId = db.tx(null) {
            one("select id from institutions where slug = ?", institutionSlug) { it.uuid("id") }
        } ?: run { passwords.verify(password, passwords.dummyHash); throw ApiError(401, "invalid_credentials") }

        // Failures are recorded in a transaction that commits; the error is raised afterwards.
        // (Throwing inside the transaction would roll back the failed-login counter.)
        val outcome: Any = db.tx(institutionId) {
            val user = one(
                "select id, password_hash, role, active, failed_logins, locked_until, totp_enabled, totp_secret_enc, totp_last_step from users where institution_id = ? and lower(email) = lower(?) for update",
                institutionId, email,
            ) { rs ->
                object {
                    val id = rs.uuid("id")!!
                    val hash = rs.getString("password_hash")
                    val role = Role.valueOf(rs.getString("role"))
                    val active = rs.getBoolean("active")
                    val failed = rs.getInt("failed_logins")
                    val lockedUntil = rs.instant("locked_until")
                    val mfa = rs.getBoolean("totp_enabled")
                    val secretEnc: String? = rs.getString("totp_secret_enc")
                }
            }
            if (user == null) {
                passwords.verify(password, passwords.dummyHash)
                return@tx ApiError(401, "invalid_credentials")
            }
            if (user.lockedUntil != null && user.lockedUntil.isAfter(now)) return@tx ApiError(423, "account_locked")
            val passwordOk = passwords.verify(password, user.hash) && user.active
            if (passwordOk && user.mfa && otp.isNullOrBlank()) return@tx ApiError(401, "mfa_required")
            val secondOk = !passwordOk || !user.mfa || checkSecondFactor(this, institutionId, user.id, user.secretEnc!!, otp!!)
            if (!passwordOk || !secondOk) {
                val failed = user.failed + 1
                val lock = if (failed >= config.maxFailedLogins) now.plus(config.lockout) else null
                update("update users set failed_logins = ?, locked_until = ? where id = ?", if (lock != null) 0 else failed, lock, user.id)
                Audit.write(this, institutionId, null, "auth.login_failed", "user", user.id,
                    mapOf("locked" to (lock != null).toString(), "factor" to if (passwordOk) "otp" else "password"))
                return@tx ApiError(401, if (passwordOk) "invalid_otp" else "invalid_credentials")
            }
            update("update users set failed_logins = 0, locked_until = null where id = ?", user.id)
            val token = Tokens.newToken()
            val sessionId = UUID.randomUUID()
            update(
                "insert into sessions (id, token_hash, user_id, institution_id, created_at, last_seen_at, expires_at) values (?, ?, ?, ?, ?, ?, ?)",
                sessionId, Tokens.hash(token), user.id, institutionId, now, now, now.plus(config.sessionAbsolute),
            )
            Audit.write(this, institutionId, user.id, "auth.login", "session", sessionId, mapOf("mfa" to user.mfa.toString()))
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

    // ---------------------------------------------------------------- second factor

    /** TOTP code (6 digits, each step usable once) or an unused backup code (consumed). */
    private fun checkSecondFactor(tx: Tx, institutionId: UUID, userId: UUID, secretEnc: String, code: String): Boolean {
        val c = code.trim()
        if (c.matches(Regex("^\\d{6}$"))) {
            val secret = box.open(secretEnc, userId.toString())
            val step = Totp.verify(secret, c, clock.instant().epochSecond) ?: return false
            // Atomic replay check: a step at or before the last accepted one is refused.
            return tx.update("update users set totp_last_step = ? where id = ? and (totp_last_step is null or totp_last_step < ?)", step, userId, step) == 1
        }
        val used = tx.update(
            "update mfa_backup_codes set used_at = ? where institution_id = ? and user_id = ? and code_hash = ? and used_at is null",
            clock.instant(), institutionId, userId, BackupCodes.hash(c),
        ) == 1
        if (used) Audit.write(tx, institutionId, userId, "auth.backup_code_used", "user", userId)
        return used
    }

    /** Starts enrolment: a new secret is stored encrypted as pending until confirmed with a code. */
    fun mfaSetup(p: Principal): MfaSetup = db.tx(p.institutionId) {
        val (email, enabled, issuer) = one(
            "select u.email, u.totp_enabled, i.name from users u join institutions i on i.id = u.institution_id where u.id = ? and u.institution_id = ?",
            p.userId, p.institutionId,
        ) { Triple(it.getString(1), it.getBoolean(2), it.getString(3)) } ?: throw ApiError(404, "not_found")
        if (enabled) throw ApiError(409, "mfa_already_enabled")
        val secret = Totp.newSecret()
        update("update users set totp_pending_enc = ? where id = ?", box.seal(secret, p.userId.toString()), p.userId)
        Audit.write(this, p.institutionId, p.userId, "auth.mfa_setup_started", "user", p.userId)
        MfaSetup(Base32.encode(secret), Totp.otpauthUri(secret, "HakiFlow ($issuer)", email))
    }

    /** Confirms enrolment with a first code; returns 10 single-use backup codes, shown once. */
    fun mfaEnable(p: Principal, code: String): List<String> = db.tx(p.institutionId) {
        val pending = one("select totp_pending_enc from users where id = ? and institution_id = ? and not totp_enabled for update", p.userId, p.institutionId) {
            it.getString(1)
        } ?: throw ApiError(409, "mfa_setup_required")
        val step = Totp.verify(box.open(pending, p.userId.toString()), code.trim(), clock.instant().epochSecond) ?: throw ApiError(422, "invalid_otp")
        update("update users set totp_secret_enc = totp_pending_enc, totp_pending_enc = null, totp_enabled = true, totp_last_step = ? where id = ?", step, p.userId)
        val codes = replaceBackupCodes(this, p.institutionId, p.userId)
        // Other sessions were opened with the password alone.
        update("update sessions set revoked_at = ? where user_id = ? and id <> ? and revoked_at is null", clock.instant(), p.userId, p.sessionId)
        Audit.write(this, p.institutionId, p.userId, "auth.mfa_enabled", "user", p.userId)
        codes
    }

    fun mfaDisable(p: Principal, code: String) {
        val outcome = db.tx(p.institutionId) {
            val secretEnc = one("select totp_secret_enc from users where id = ? and institution_id = ? and totp_enabled for update", p.userId, p.institutionId) {
                it.getString(1)
            } ?: return@tx ApiError(409, "mfa_not_enabled")
            if (!checkSecondFactor(this, p.institutionId, p.userId, secretEnc, code)) return@tx ApiError(422, "invalid_otp")
            clearMfa(this, p.institutionId, p.userId)
            Audit.write(this, p.institutionId, p.userId, "auth.mfa_disabled", "user", p.userId)
            null
        }
        if (outcome != null) throw outcome
    }

    /** Administrator recovery for a user who lost their device and backup codes. */
    fun clearMfa(tx: Tx, institutionId: UUID, userId: UUID) {
        tx.update("update users set totp_enabled = false, totp_secret_enc = null, totp_pending_enc = null, totp_last_step = null where id = ?", userId)
        tx.update("update mfa_backup_codes set used_at = ? where institution_id = ? and user_id = ? and used_at is null", clock.instant(), institutionId, userId)
    }

    private fun replaceBackupCodes(tx: Tx, institutionId: UUID, userId: UUID): List<String> {
        tx.update("update mfa_backup_codes set used_at = ? where institution_id = ? and user_id = ? and used_at is null", clock.instant(), institutionId, userId)
        return BackupCodes.generate().onEach {
            tx.update("insert into mfa_backup_codes (id, institution_id, user_id, code_hash) values (?, ?, ?, ?)", UUID.randomUUID(), institutionId, userId, BackupCodes.hash(it))
        }
    }

    // ---------------------------------------------------------------- password reset

    /**
     * Always succeeds from the caller's point of view, so it cannot be used to find
     * out which emails have accounts. For an active user, a single-use token (only its
     * hash is stored) is created and the email is queued in the same transaction.
     */
    fun forgotPassword(institutionSlug: String, email: String) {
        val now = clock.instant()
        val inst = db.tx(null) { one("select id, name from institutions where slug = ?", institutionSlug) { it.uuid("id")!! to it.getString("name") } } ?: return
        db.tx(inst.first) {
            val user = one("select id, email from users where institution_id = ? and lower(email) = lower(?) and active", inst.first, email) {
                it.uuid("id")!! to it.getString("email")
            } ?: return@tx
            // At most 3 live tokens per user per hour: limits mailbox flooding.
            val recent = one("select count(*) from password_reset_tokens where institution_id = ? and user_id = ? and created_at > ?",
                inst.first, user.first, now.minusSeconds(3600)) { it.getInt(1) }!!
            if (recent >= 3) {
                Audit.write(this, inst.first, null, "auth.password_reset_throttled", "user", user.first)
                return@tx
            }
            val token = Tokens.newToken()
            val id = UUID.randomUUID()
            update("insert into password_reset_tokens (id, institution_id, user_id, token_hash, created_at, expires_at) values (?, ?, ?, ?, ?, ?)",
                id, inst.first, user.first, Tokens.hash(token), now, now.plus(config.resetTokenTtl))
            val link = "${config.publicUrl}/reset-password?institution=${URLEncoder.encode(institutionSlug, Charsets.UTF_8)}&token=$token"
            Outbox.enqueue(this, inst.first, Channel.email, user.second, "Reset your HakiFlow password",
                "A password reset was requested for your HakiFlow account at ${inst.second}.\n\n" +
                    "Open this link within ${config.resetTokenTtl.toMinutes()} minutes to choose a new password:\n$link\n\n" +
                    "If you did not ask for this, ignore this email. Your password has not changed.",
                template = "password_reset", now = now)
            Audit.write(this, inst.first, null, "auth.password_reset_requested", "password_reset", id, mapOf("user_id" to user.first.toString()))
        }
    }

    /**
     * Single use: the token is consumed, the password changed, failed-login
     * lockout cleared and every session revoked, all in one transaction.
     */
    fun resetPassword(institutionSlug: String, token: String, newPassword: String) {
        checkPasswordPolicy(newPassword)
        val now = clock.instant()
        val inst = db.tx(null) { one("select id from institutions where slug = ?", institutionSlug) { it.uuid("id") } } ?: throw ApiError(400, "invalid_token")
        val hash = passwords.hash(newPassword) // slow; outside the transaction
        db.tx(inst) {
            val row = one(
                "select id, user_id from password_reset_tokens where institution_id = ? and token_hash = ? and used_at is null and expires_at > ? for update",
                inst, Tokens.hash(token), now,
            ) { it.uuid("id")!! to it.uuid("user_id")!! } ?: throw ApiError(400, "invalid_token")
            val (tokenId, userId) = row
            if (update("update users set password_hash = ?, failed_logins = 0, locked_until = null where id = ? and institution_id = ? and active", hash, userId, inst) == 0)
                throw ApiError(400, "invalid_token")
            // This token and any other outstanding ones for the user.
            update("update password_reset_tokens set used_at = ? where institution_id = ? and user_id = ? and used_at is null", now, inst, userId)
            revokeAllFor(this, userId)
            Audit.write(this, inst, userId, "auth.password_reset", "password_reset", tokenId, mapOf("user_id" to userId.toString()))
        }
    }
}
