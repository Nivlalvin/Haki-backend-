package africa.adgroup.hakiflow.auth

import africa.adgroup.hakiflow.auth.Permission.*
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

enum class Role { institution_admin, supervisor, intake_officer, investigator, auditor }

enum class Permission {
    USERS_MANAGE, CATEGORIES_MANAGE, AUDIT_READ,
    CASE_READ_ALL, CASE_READ_ASSIGNED,
    CASE_REGISTER,      // received -> registered/rejected, set category and priority
    CASE_ASSIGN,
    CASE_INVESTIGATE,   // under_investigation -> resolution_pending (own cases)
    CASE_DECIDE,        // close, refer, reopen: supervisor authority
    DOCUMENT_ADD,
    AI_REQUEST, AI_DECIDE,
}

/**
 * Least privilege: the administrator manages people and settings but cannot
 * read cases; the auditor reads but cannot change; investigators see only
 * the cases assigned to them.
 */
val ROLE_PERMISSIONS: Map<Role, Set<Permission>> = run {
    mapOf(
        Role.institution_admin to setOf(USERS_MANAGE, CATEGORIES_MANAGE, AUDIT_READ),
        Role.supervisor to setOf(CASE_READ_ALL, CASE_REGISTER, CASE_ASSIGN, CASE_INVESTIGATE, CASE_DECIDE, DOCUMENT_ADD, AI_REQUEST, AI_DECIDE, AUDIT_READ),
        Role.intake_officer to setOf(CASE_READ_ALL, CASE_REGISTER, DOCUMENT_ADD, AI_REQUEST, AI_DECIDE),
        Role.investigator to setOf(CASE_READ_ASSIGNED, CASE_INVESTIGATE, DOCUMENT_ADD, AI_REQUEST, AI_DECIDE),
        Role.auditor to setOf(CASE_READ_ALL, AUDIT_READ),
    )
}

data class Principal(val userId: UUID, val institutionId: UUID, val role: Role, val sessionId: UUID) {
    fun can(p: Permission) = p in ROLE_PERMISSIONS.getValue(role)
}

/** PBKDF2-HMAC-SHA256 from the JDK; no native dependency. */
class Passwords(private val iterations: Int) {
    private val random = SecureRandom()

    fun hash(password: String): String {
        val salt = ByteArray(16).also(random::nextBytes)
        return "pbkdf2_sha256$$iterations$${b64(salt)}$${b64(derive(password, salt, iterations))}"
    }

    fun verify(password: String, stored: String): Boolean {
        val parts = stored.split('$')
        if (parts.size != 4 || parts[0] != "pbkdf2_sha256") return false
        val expected = Base64.getDecoder().decode(parts[3])
        val actual = derive(password, Base64.getDecoder().decode(parts[2]), parts[1].toInt())
        return MessageDigest.isEqual(expected, actual)
    }

    /** Run on unknown accounts too, so response time does not reveal which emails exist. */
    val dummyHash: String by lazy { hash("not-a-real-password") }

    private fun derive(password: String, salt: ByteArray, iter: Int): ByteArray =
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            .generateSecret(PBEKeySpec(password.toCharArray(), salt, iter, 256)).encoded

    private fun b64(b: ByteArray) = Base64.getEncoder().withoutPadding().encodeToString(b)
}

object Tokens {
    private val random = SecureRandom()
    fun newToken(): String = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32).also(random::nextBytes))
    fun hash(token: String): ByteArray = MessageDigest.getInstance("SHA-256").digest(token.toByteArray())
}

fun sha256Hex(s: String): String =
    MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }
