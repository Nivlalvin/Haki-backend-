package africa.adgroup.hakiflow.db

import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.flywaydb.core.Flyway
import java.sql.Connection
import java.sql.ResultSet
import java.sql.Timestamp
import java.time.Instant
import java.util.UUID
import javax.sql.DataSource

/**
 * Thin JDBC layer. Every transaction states which institution it acts for;
 * that value is set as `app.institution_id`, which the row-level security
 * policies read. A transaction with no institution sees no tenant rows.
 */
class Db(private val ds: DataSource) {

    fun <T> tx(institutionId: UUID?, block: Tx.() -> T): T =
        ds.connection.use { c ->
            c.autoCommit = false
            try {
                c.prepareStatement("select set_config('app.institution_id', ?, true)").use {
                    it.setString(1, institutionId?.toString() ?: "")
                    it.execute()
                }
                val result = Tx(c).block()
                c.commit()
                result
            } catch (e: Throwable) {
                c.rollback()
                throw e
            }
        }

    /** Same as [tx], off the request thread. */
    suspend fun <T> io(institutionId: UUID?, block: Tx.() -> T): T =
        withContext(Dispatchers.IO) { tx(institutionId, block) }

    companion object {
        fun pool(url: String, user: String, password: String, size: Int = 10): HikariDataSource =
            HikariDataSource(HikariConfig().apply {
                jdbcUrl = url
                username = user
                this.password = password
                maximumPoolSize = size
                isAutoCommit = false
            })

        fun migrate(url: String, user: String, password: String, appRole: String) {
            Flyway.configure()
                .dataSource(url, user, password)
                .locations("classpath:db/migration")
                .placeholders(mapOf("appRole" to appRole))
                .load()
                .migrate()
        }
    }
}

class Tx(val c: Connection) {
    fun update(sql: String, vararg params: Any?): Int =
        c.prepareStatement(sql).use { st -> bind(st, params); st.executeUpdate() }

    fun <T> query(sql: String, vararg params: Any?, map: (ResultSet) -> T): List<T> =
        c.prepareStatement(sql).use { st ->
            bind(st, params)
            st.executeQuery().use { rs -> buildList { while (rs.next()) add(map(rs)) } }
        }

    fun <T> one(sql: String, vararg params: Any?, map: (ResultSet) -> T): T? = query(sql, *params, map = map).firstOrNull()

    private fun bind(st: java.sql.PreparedStatement, params: Array<out Any?>) {
        params.forEachIndexed { i, p ->
            when (p) {
                is Instant -> st.setTimestamp(i + 1, Timestamp.from(p))
                is List<*> -> st.setArray(i + 1, c.createArrayOf("uuid", p.toTypedArray()))
                else -> st.setObject(i + 1, p)
            }
        }
    }
}

fun ResultSet.uuid(col: String): UUID? = getObject(col, UUID::class.java)
fun ResultSet.instant(col: String): Instant? = getTimestamp(col)?.toInstant()
