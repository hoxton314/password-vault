// Password Vault for Android (Phase 8). One app module; the Rust core (crates/pvault-ffi) is built
// by Gradle tasks in app/build.gradle.kts (cargo-ndk + UniFFI bindings, never committed).
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "password-vault-android"
include(":app")
