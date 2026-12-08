package africa.adgroup.hakiflow.api

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

/** Thrown anywhere; rendered as {"error": code} with the status. Codes are stable and safe to show. */
class ApiError(val status: Int, val code: String) : RuntimeException(code)

@Serializable data class ErrorBody(val error: String)

// ---- request bodies (unknown fields are rejected) ----

@Serializable data class PublicComplaint(
    val subject: String,
    val text: String,
    val anonymous: Boolean = false,
    val protectedDisclosure: Boolean = false,
    val submitterName: String? = null,
    val submitterContact: String? = null,
)
@Serializable data class PublicComplaintReceipt(val reference: String)

@Serializable data class LoginBody(val institution: String, val email: String, val password: String, val otp: String? = null)
@Serializable data class ForgotPasswordBody(val institution: String, val email: String)
@Serializable data class ResetPasswordBody(val institution: String, val token: String, val newPassword: String)
@Serializable data class MfaCodeBody(val code: String)
@Serializable data class MfaSetupResponse(val secret: String, val otpauthUri: String)
@Serializable data class BackupCodesResponse(val backupCodes: List<String>)
@Serializable data class Accepted(val ok: Boolean = true)
@Serializable data class LoginResponse(val token: String, val userId: String, val role: String, val institutionId: String)
@Serializable data class MeResponse(val userId: String, val institutionId: String, val role: String, val permissions: List<String>, val mfaEnabled: Boolean)

@Serializable data class CreateUserBody(val email: String, val displayName: String, val role: String, val password: String)
@Serializable data class UpdateUserBody(val role: String? = null, val active: Boolean? = null, val resetMfa: Boolean? = null)
@Serializable data class UserView(val id: String, val email: String, val displayName: String, val role: String, val active: Boolean)

@Serializable data class CategoryBody(val code: String, val label: String, val active: Boolean = true)
@Serializable data class CategoryView(val code: String, val label: String, val active: Boolean)

@Serializable data class ClassificationBody(val category: String? = null, val priority: String? = null)
@Serializable data class AssignBody(val userId: String)
@Serializable data class TransitionBody(val to: String, val note: String? = null)
@Serializable data class DocumentBody(val title: String, val kind: String, val text: String)
@Serializable data class Created(val id: String)

@Serializable data class AiRequestBody(val documentIds: List<String>? = null)
@Serializable data class DecisionBody(val decision: String, val note: String? = null, val editedOutput: JsonObject? = null)

@Serializable data class AuditEntry(val id: Long, val actorUserId: String?, val action: String, val entityType: String, val entityId: String?, val detail: JsonObject, val createdAt: String)

object Limits {
    const val SUBJECT = 300
    const val COMPLAINT_TEXT = 100_000
    const val DOCUMENT_TEXT = 400_000
    const val NOTE = 5_000
    const val NAME = 200
}

fun requireLength(value: String?, max: Int, field: String, min: Int = 0) {
    if (value == null) return
    if (value.trim().length < min || value.length > max) throw ApiError(422, "invalid_$field")
}
