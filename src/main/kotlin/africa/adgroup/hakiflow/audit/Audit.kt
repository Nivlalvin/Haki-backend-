package africa.adgroup.hakiflow.audit

import africa.adgroup.hakiflow.db.Tx
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.JsonObject
import java.util.UUID

/**
 * Append-only audit trail, written in the same transaction as the change it
 * records, so a change can never commit without its audit row. The table
 * rejects UPDATE and DELETE at the database level.
 *
 * Detail values must be identifiers, codes and statuses, never complaint text.
 */
object Audit {
    fun write(tx: Tx, institutionId: UUID, actor: UUID?, action: String, entityType: String, entityId: UUID?, detail: Map<String, String?> = emptyMap()) {
        val json = Json.encodeToString(JsonObject.serializer(), JsonObject(detail.mapValues { JsonPrimitive(it.value) }))
        tx.update(
            "insert into audit_log (institution_id, actor_user_id, action, entity_type, entity_id, detail) values (?, ?, ?, ?, ?, ?::jsonb)",
            institutionId, actor, action, entityType, entityId, json,
        )
    }
}
