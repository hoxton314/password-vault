// JVM smoke test of the generated Kotlin bindings (JNA + the host libpvault_ffi.so).
// Run it with crates/pvault-ffi/scripts/kotlin-smoke.sh, which generates the bindings first.
pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositories {
        mavenCentral()
    }
}

rootProject.name = "pvault-ffi-kotlin-smoke"
