package africa.adgroup.hakiflow.files

import africa.adgroup.hakiflow.ClamdConfig
import java.io.DataOutputStream
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket

sealed interface ScanResult {
    data object Clean : ScanResult
    data class Infected(val signature: String) : ScanResult
    /** The scanner could not give an answer. The file stays unservable and is retried. */
    data class Error(val reason: String) : ScanResult
}

fun interface Scanner {
    fun scan(data: InputStream): ScanResult
}

/**
 * ClamAV daemon over TCP (default port 3310), INSTREAM command:
 * "zINSTREAM\0", then chunks of <4-byte big-endian length><bytes>, then a zero length.
 * Replies "stream: OK", "stream: <Signature> FOUND" or "... ERROR".
 * Run clamd with the official clamav/clamav image; freshclam keeps signatures current.
 */
class ClamdScanner(private val cfg: ClamdConfig) : Scanner {
    override fun scan(data: InputStream): ScanResult = try {
        Socket().use { s ->
            s.connect(InetSocketAddress(cfg.host, cfg.port), 5_000)
            s.soTimeout = cfg.timeout.toMillis().toInt()
            val out = DataOutputStream(s.getOutputStream().buffered())
            out.write("zINSTREAM\u0000".toByteArray())
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = data.read(buf)
                if (n < 0) break
                out.writeInt(n)
                out.write(buf, 0, n)
            }
            out.writeInt(0)
            out.flush()
            val reply = s.getInputStream().readBytes().toString(Charsets.US_ASCII).trimEnd('\u0000', '\n', ' ')
            parse(reply)
        }
    } catch (e: java.io.IOException) {
        ScanResult.Error("clamd unreachable: ${e.javaClass.simpleName}")
    }

    companion object {
        fun parse(reply: String): ScanResult = when {
            reply.endsWith(": OK") -> ScanResult.Clean
            reply.endsWith(" FOUND") -> ScanResult.Infected(reply.substringAfter(": ").removeSuffix(" FOUND").take(200))
            else -> ScanResult.Error(reply.take(200).ifEmpty { "empty reply" })
        }
    }
}
