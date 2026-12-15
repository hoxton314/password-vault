// Versions checked 2026-11-17: Kotlin 2.4.21 (plugin portal), JNA 5.19.1 and
// kotlinx-coroutines 1.11.0 (Maven Central). The Android app uses the same JNA (as `@aar`) and
// coroutines for the generated `suspend` functions.
plugins {
    kotlin("jvm") version "2.4.21"
}

// The generated bindings (`gen-kotlin.sh`) and the directory holding libpvault_ffi.so.
val bindingsDir: String = providers.gradleProperty("pvaultBindingsDir").get()
val libDir: String = providers.gradleProperty("pvaultLibDir").get()

kotlin {
    jvmToolchain(21)
    sourceSets["test"].kotlin.srcDir(bindingsDir)
}

dependencies {
    testImplementation("net.java.dev.jna:jna:5.19.1")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0")
    testImplementation(kotlin("test"))
}

tasks.test {
    useJUnitPlatform()
    systemProperty("jna.library.path", libDir)
    // The dev server the script started (`Endpoint.devUnixSocket`), if any.
    environment("PVAULT_DEV_SOCKET", System.getenv("PVAULT_DEV_SOCKET") ?: "")
    environment("PVAULT_DEV_PEER", System.getenv("PVAULT_DEV_PEER") ?: "")
    testLogging {
        events("passed", "failed", "skipped")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
