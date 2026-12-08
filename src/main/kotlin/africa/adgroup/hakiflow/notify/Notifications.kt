package africa.adgroup.hakiflow.notify

import africa.adgroup.hakiflow.EmailConfig
import africa.adgroup.hakiflow.SmsConfig
import africa.adgroup.hakiflow.audit.Audit
import africa.adgroup.hakiflow.db.Db
import africa.adgroup.hakiflow.db.Tx
import africa.adgroup.hakiflow.db.uuid
import kotlinx.serialization.json.*
import org.slf4j.LoggerFactory
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.util.UUID

private val log = LoggerFactory.getLogger("hakiflow.notify")

enum class Channel { email, sms }

/**
 * Transactional outbox. A notification is a row written in the same transaction
 * as the change that causes it (a reset token, a status change), so a message is
 * sent if and only if that change commits. [OutboxWorker] delivers rows with
 * retries and exponential backoff.
 */
object Outbox {
    fun enqueue(tx: Tx, institutionId: UUID, channel: Channel, recipient: String, subject: String?, body: String, template: String, now: java.time.Instant): UUID {
        val id = UUID.randomUUID()
        tx.update(
            """insert into outbox_messages (id, institution_id, channel, recipient, subject, body, template, created_at, next_attempt_at, updated_at)
               values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            id, institutionId, channel.name, recipient, subject, body, template, now, now, now,
        )
        return id
    }
}

/** Contact details as typed by citizens: an email address or a Kenyan mobile number. */
object Contacts {
    private val EMAIL = Regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$")
    private val KE_MOBILE = Regex("^(?:\\+?254|0)([17]\\d{8})$")

    fun parse(contact: String?): Pair<Channel, String>? {
        val c = contact?.trim() ?: return null
        if (EMAIL.matches(c)) return Channel.email to c
        val digits = c.replace(Regex("[\\s()-]"), "")
        return KE_MOBILE.matchEntire(digits)?.let { Channel.sms to "+254" + it.groupValues[1] }
    }

    fun mask(recipient: String): String =
        if ('@' in recipient) recipient.take(2) + "***@" + recipient.substringAfter('@') else recipient.take(5) + "****" + recipient.takeLast(2)
}

// ---------------------------------------------------------------- adapters

data class Sent(val provider: String, val messageId: String?)

/** Not worth retrying: the provider rejected the message itself (bad recipient, malformed request). */
class PermanentFailure(message: String) : Exception(message)

interface EmailSender { fun send(to: String, subject: String, text: String): Sent }
interface SmsSender { fun send(to: String, text: String): Sent }

/** One seam for every channel; the worker does not know which providers are behind it. */
class NotificationAdapter(val email: EmailSender, val sms: SmsSender) {
    fun send(channel: Channel, to: String, subject: String?, body: String): Sent = when (channel) {
        Channel.email -> email.send(to, subject ?: "HakiFlow", body)
        Channel.sms -> sms.send(to, body)
    }

    companion object {
        fun from(email: EmailConfig, sms: SmsConfig, logBodies: Boolean): NotificationAdapter = NotificationAdapter(
            when (email) {
                EmailConfig.Console -> ConsoleSender(logBodies)
                is EmailConfig.Resend -> ResendEmail(email.apiKey, email.from)
                is EmailConfig.Brevo -> BrevoEmail(email.apiKey, email.from)
            },
            when (sms) {
                SmsConfig.Console -> ConsoleSender(logBodies)
                is SmsConfig.AfricasTalking -> AfricasTalkingSms(sms.username, sms.apiKey, sms.senderId,
                    if (sms.sandbox) AfricasTalkingSms.SANDBOX else AfricasTalkingSms.LIVE)
            },
        )
    }
}

/** Development only (rejected for email in production by config validation). */
class ConsoleSender(private val logBodies: Boolean) : EmailSender, SmsSender {
    override fun send(to: String, subject: String, text: String): Sent = send(to, "[$subject] $text")
    override fun send(to: String, text: String): Sent {
        log.info("notification to {}: {}", Contacts.mask(to), if (logBodies) text else "(${text.length} chars)")
        return Sent("console", null)
    }
}

private val http: HttpClient = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(5)).build()

private fun post(req: HttpRequest.Builder, body: String): HttpResponse<String> {
    val r = req.timeout(Duration.ofSeconds(10)).POST(HttpRequest.BodyPublishers.ofString(body)).build()
    val resp = http.send(r, HttpResponse.BodyHandlers.ofString())
    when (resp.statusCode()) {
        in 200..299 -> return resp
        400, 404, 422 -> throw PermanentFailure("HTTP ${resp.statusCode()}")
        else -> throw java.io.IOException("HTTP ${resp.statusCode()}")
    }
}

private fun json(vararg pairs: Pair<String, JsonElement>) = JsonObject(mapOf(*pairs)).toString()
private fun String.j() = JsonPrimitive(this)

/** https://resend.com/docs/api-reference/emails/send-email */
class ResendEmail(private val apiKey: String, private val from: String, private val baseUrl: String = "https://api.resend.com") : EmailSender {
    override fun send(to: String, subject: String, text: String): Sent {
        val resp = post(
            HttpRequest.newBuilder(URI.create("$baseUrl/emails")).header("Authorization", "Bearer $apiKey").header("Content-Type", "application/json"),
            json("from" to from.j(), "to" to JsonArray(listOf(to.j())), "subject" to subject.j(), "text" to text.j()),
        )
        return Sent("resend", Json.parseToJsonElement(resp.body()).jsonObject["id"]?.jsonPrimitive?.contentOrNull)
    }
}

/** https://developers.brevo.com/reference/sendtransacemail */
class BrevoEmail(private val apiKey: String, private val from: String, private val baseUrl: String = "https://api.brevo.com") : EmailSender {
    override fun send(to: String, subject: String, text: String): Sent {
        val resp = post(
            HttpRequest.newBuilder(URI.create("$baseUrl/v3/smtp/email")).header("api-key", apiKey).header("Content-Type", "application/json")
                .header("Accept", "application/json"),
            json("sender" to JsonObject(mapOf("email" to from.j())), "to" to JsonArray(listOf(JsonObject(mapOf("email" to to.j())))),
                "subject" to subject.j(), "textContent" to text.j()),
        )
        return Sent("brevo", Json.parseToJsonElement(resp.body()).jsonObject["messageId"]?.jsonPrimitive?.contentOrNull)
    }
}

/**
 * Africa's Talking bulk SMS. The sandbox (username "sandbox") is free and
 * delivers to the simulator at https://simulator.africastalking.com.
 */
class AfricasTalkingSms(private val username: String, private val apiKey: String, private val senderId: String?, private val baseUrl: String = LIVE) : SmsSender {
    companion object {
        const val SANDBOX = "https://api.sandbox.africastalking.com"
        const val LIVE = "https://api.africastalking.com"
        private val OK_STATUS = setOf(100, 101, 102) // processed, sent, queued
    }

    override fun send(to: String, text: String): Sent {
        fun enc(s: String) = URLEncoder.encode(s, Charsets.UTF_8)
        val form = buildList {
            add("username=${enc(username)}"); add("to=${enc(to)}"); add("message=${enc(text)}")
            senderId?.let { add("from=${enc(it)}") }
        }.joinToString("&")
        val resp = post(
            HttpRequest.newBuilder(URI.create("$baseUrl/version1/messaging")).header("apiKey", apiKey)
                .header("Accept", "application/json").header("Content-Type", "application/x-www-form-urlencoded"),
            form,
        )
        val recipient = Json.parseToJsonElement(resp.body()).jsonObject["SMSMessageData"]?.jsonObject?.get("Recipients")?.jsonArray?.firstOrNull()?.jsonObject
            ?: throw PermanentFailure("no recipient accepted")
        val code = recipient["statusCode"]?.jsonPrimitive?.intOrNull
        if (code !in OK_STATUS) throw PermanentFailure("rejected: ${recipient["status"]?.jsonPrimitive?.contentOrNull}")
        return Sent("africastalking", recipient["messageId"]?.jsonPrimitive?.contentOrNull)
    }
}

// ---------------------------------------------------------------- worker

/**
 * Delivers due outbox rows. Rows are locked with SKIP LOCKED, so several API
 * instances can run workers without sending a message twice. Each institution
 * is processed in its own transaction so row-level security still applies.
 * Delivery is at-least-once: if the process dies after the provider accepted a
 * message but before the commit, it is sent again.
 */
class OutboxWorker(private val db: Db, private val adapter: NotificationAdapter, private val clock: Clock, private val maxAttempts: Int = 8) {
    private val random = SecureRandom()

    fun backoff(attempts: Int): Duration {
        val base = minOf(30L shl minOf(attempts - 1, 20), 3600L)
        return Duration.ofSeconds(base + random.nextLong(base / 5 + 1))
    }

    /** Returns the number of messages handled. */
    fun runOnce(batch: Int = 20): Int {
        val institutions = db.tx(null) { query("select id from institutions") { it.uuid("id")!! } }
        return institutions.sumOf { inst -> db.tx(inst) { processInstitution(this, inst, batch) } }
    }

    private fun processInstitution(tx: Tx, inst: UUID, batch: Int): Int {
        val now = clock.instant()
        val due = tx.query(
            """select id, channel, recipient, subject, body, template, attempts from outbox_messages
               where institution_id = ? and status in ('pending', 'failed') and next_attempt_at <= ?
               order by next_attempt_at limit ? for update skip locked""",
            inst, now, batch,
        ) { rs ->
            Due(rs.uuid("id")!!, Channel.valueOf(rs.getString("channel")), rs.getString("recipient"), rs.getString("subject"),
                rs.getString("body"), rs.getString("template"), rs.getInt("attempts"))
        }
        for (m in due) {
            val attempts = m.attempts + 1
            try {
                val sent = adapter.send(m.channel, m.recipient, m.subject, m.body ?: "")
                // The body is cleared once delivered: it may hold a reset link.
                tx.update(
                    """update outbox_messages set status = 'sent', attempts = ?, sent_at = ?, updated_at = ?, body = null, last_error = null,
                       provider = ?, provider_message_id = ? where id = ?""",
                    attempts, now, now, sent.provider, sent.messageId, m.id,
                )
                Audit.write(tx, inst, null, "notification.sent", "notification", m.id,
                    mapOf("channel" to m.channel.name, "template" to m.template, "provider" to sent.provider, "provider_message_id" to sent.messageId))
            } catch (e: Exception) {
                val permanent = e is PermanentFailure
                val dead = permanent || attempts >= maxAttempts
                val error = "${e.javaClass.simpleName}: ${e.message}".take(300)
                tx.update(
                    "update outbox_messages set status = ?, attempts = ?, next_attempt_at = ?, last_error = ?, updated_at = ?, body = case when ? then null else body end where id = ?",
                    if (dead) "dead" else "failed", attempts, now.plus(backoff(attempts)), error, now, dead, m.id,
                )
                if (dead) Audit.write(tx, inst, null, "notification.dead", "notification", m.id,
                    mapOf("channel" to m.channel.name, "template" to m.template, "attempts" to attempts.toString(), "error" to error))
                log.warn("notification {} attempt {} failed: {}", m.id, attempts, error)
            }
        }
        return due.size
    }

    private data class Due(val id: UUID, val channel: Channel, val recipient: String, val subject: String?, val body: String?, val template: String, val attempts: Int)
}
