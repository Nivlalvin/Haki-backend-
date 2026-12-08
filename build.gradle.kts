plugins {
    kotlin("jvm") version "2.4.21"
    kotlin("plugin.serialization") version "2.4.21"
    application
}

group = "africa.adgroup.hakiflow"
version = "0.1.0"

repositories { mavenCentral() }

val ktor = "3.6.2"

dependencies {
    implementation("io.ktor:ktor-server-core-jvm:$ktor")
    implementation("io.ktor:ktor-server-netty-jvm:$ktor")
    implementation("io.ktor:ktor-server-content-negotiation-jvm:$ktor")
    implementation("io.ktor:ktor-server-status-pages-jvm:$ktor")
    implementation("io.ktor:ktor-serialization-kotlinx-json-jvm:$ktor")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
    implementation("org.postgresql:postgresql:42.7.15")
    implementation("com.zaxxer:HikariCP:7.1.0")
    implementation("org.flywaydb:flyway-core:13.13.0")
    implementation("org.flywaydb:flyway-database-postgresql:13.13.0")
    implementation("ch.qos.logback:logback-classic:1.6.8")
    implementation(platform("software.amazon.awssdk:bom:2.58.0"))
    implementation("software.amazon.awssdk:s3") { exclude(group = "software.amazon.awssdk", module = "apache-client"); exclude(group = "software.amazon.awssdk", module = "netty-nio-client") }
    implementation("software.amazon.awssdk:url-connection-client")

    testImplementation(kotlin("test"))
    testImplementation("io.ktor:ktor-server-test-host-jvm:$ktor")
    testImplementation("org.junit.jupiter:junit-jupiter:6.1.3")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

kotlin { jvmToolchain(21) }

application { mainClass.set("africa.adgroup.hakiflow.MainKt") }

tasks.test {
    useJUnitPlatform()
    // Tests run against a real PostgreSQL; see README.
    environment("HAKIFLOW_TEST_DB_URL", System.getenv("HAKIFLOW_TEST_DB_URL") ?: "jdbc:postgresql://127.0.0.1:5432/postgres?user=postgres")
    testLogging { events("failed"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}
