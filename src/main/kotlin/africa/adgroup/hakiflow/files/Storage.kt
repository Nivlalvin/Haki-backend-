package africa.adgroup.hakiflow.files

import africa.adgroup.hakiflow.StorageConfig
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider
import software.amazon.awssdk.core.sync.RequestBody
import software.amazon.awssdk.http.urlconnection.UrlConnectionHttpClient
import software.amazon.awssdk.regions.Region
import software.amazon.awssdk.services.s3.S3Client
import software.amazon.awssdk.services.s3.model.CopyObjectRequest
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest
import software.amazon.awssdk.services.s3.model.GetObjectRequest
import software.amazon.awssdk.services.s3.model.PutObjectRequest
import java.io.InputStream
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption

/**
 * Object storage with three prefixes:
 *   incoming/   uploaded, not yet scanned: never served
 *   clean/      scanned clean: the only prefix downloads read from
 *   quarantine/ infected: kept for investigation, never served
 */
interface Storage {
    fun put(key: String, data: ByteArray)
    fun open(key: String): InputStream
    fun move(from: String, to: String)

    companion object {
        fun from(cfg: StorageConfig): Storage = when (cfg) {
            is StorageConfig.Filesystem -> FilesystemStorage(cfg.root)
            is StorageConfig.S3 -> S3Storage(cfg)
        }
    }
}

class FilesystemStorage(private val root: Path) : Storage {
    private fun path(key: String): Path {
        require(key.matches(Regex("^(incoming|clean|quarantine)/[0-9a-f-]{36}$"))) { "bad storage key" }
        return root.resolve(key).normalize().also { require(it.startsWith(root.normalize())) }
    }

    override fun put(key: String, data: ByteArray) {
        val p = path(key)
        Files.createDirectories(p.parent)
        val tmp = Files.createTempFile(p.parent, ".up", null)
        Files.write(tmp, data)
        Files.move(tmp, p, StandardCopyOption.ATOMIC_MOVE)
    }

    override fun open(key: String): InputStream = Files.newInputStream(path(key))

    override fun move(from: String, to: String) {
        val target = path(to)
        Files.createDirectories(target.parent)
        Files.move(path(from), target, StandardCopyOption.ATOMIC_MOVE)
    }
}

/** Cloudflare R2, Backblaze B2, MinIO or AWS S3 (path-style addressing). */
class S3Storage(private val cfg: StorageConfig.S3) : Storage {
    private val s3: S3Client = S3Client.builder()
        .endpointOverride(URI.create(cfg.endpoint))
        .region(Region.of(cfg.region))
        .credentialsProvider(StaticCredentialsProvider.create(AwsBasicCredentials.create(cfg.accessKeyId, cfg.secretAccessKey)))
        .forcePathStyle(true)
        .httpClient(UrlConnectionHttpClient.create())
        .build()

    override fun put(key: String, data: ByteArray) {
        s3.putObject(PutObjectRequest.builder().bucket(cfg.bucket).key(key).build(), RequestBody.fromBytes(data))
    }

    override fun open(key: String): InputStream = s3.getObject(GetObjectRequest.builder().bucket(cfg.bucket).key(key).build())

    override fun move(from: String, to: String) {
        s3.copyObject(CopyObjectRequest.builder().sourceBucket(cfg.bucket).sourceKey(from).destinationBucket(cfg.bucket).destinationKey(to).build())
        s3.deleteObject(DeleteObjectRequest.builder().bucket(cfg.bucket).key(from).build())
    }
}
