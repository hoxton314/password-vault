import javax.inject.Inject
import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.process.ExecOperations

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

// --- Rust: crates/pvault-ffi through scripts/build-rust.sh ------------------------------------------
// The .so files and the Kotlin bindings are generated into build/ and never committed. Inputs are
// the workspace's Rust sources, so Gradle reruns cargo only when they change (cargo itself is
// incremental on top of that).

/** Runs scripts/build-rust.sh with the given mode. */
abstract class RustBuildTask : DefaultTask() {
    @get:Inject abstract val exec: ExecOperations

    @get:InputFile @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val script: RegularFileProperty

    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val rustSources: ConfigurableFileCollection

    protected fun run(vararg args: Any) {
        exec.exec { commandLine(listOf(script.get().asFile.absolutePath) + args.map { it.toString() }) }
    }
}

/** libpvault_ffi.so for arm64-v8a + x86_64 (cargo-ndk, release, no dev-server feature). */
abstract class CargoNdkTask : RustBuildTask() {
    @get:OutputDirectory abstract val outputDir: DirectoryProperty

    @TaskAction fun build() = run("android-libs", outputDir.get().asFile)
}

/** The UniFFI Kotlin bindings + the matching host .so for the JVM unit tests. */
abstract class UniffiBindingsTask : RustBuildTask() {
    @get:OutputDirectory abstract val outputDir: DirectoryProperty
    @get:OutputDirectory abstract val hostLibDir: DirectoryProperty

    @TaskAction fun build() = run("bindings", outputDir.get().asFile, hostLibDir.get().asFile)
}

val repoRoot = rootDir.resolve("../..").canonicalFile
val rustInputs = fileTree(repoRoot) {
    include("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "crates/**")
    exclude("**/target/**", "**/build/**", "**/.gradle/**", "**/.kotlin/**")
}
val buildRustScript = rootDir.resolve("scripts/build-rust.sh")

val cargoNdk = tasks.register<CargoNdkTask>("cargoNdk") {
    description = "Builds libpvault_ffi.so for the app's ABIs with cargo-ndk."
    script.set(buildRustScript)
    rustSources.from(rustInputs)
    outputDir.set(layout.buildDirectory.dir("rust/jniLibs"))
}

val uniffiBindings = tasks.register<UniffiBindingsTask>("uniffiBindings") {
    description = "Generates the UniFFI Kotlin bindings and the host library for unit tests."
    script.set(buildRustScript)
    rustSources.from(rustInputs)
    outputDir.set(layout.buildDirectory.dir("generated/uniffi/kotlin"))
    hostLibDir.set(layout.buildDirectory.dir("rust/host"))
}

// --- Release signing: from outside the repo only (README "Release signing", D14) --------------------
// Gradle properties (e.g. ~/.gradle/gradle.properties) or environment variables. Without them the
// release APK is built unsigned; no key is ever generated or stored here.
fun signingValue(name: String): String? =
    (findProperty(name) as String?) ?: System.getenv(name)

val releaseStore = signingValue("PVAULT_RELEASE_STORE_FILE")

// The deployment profile (docs/SELF-HOSTING.md, deploy/profile.env.example): the server pin and the
// app id, the same values cargoNdk compiles into the Rust core (crates/pvault-core/build.rs). The
// environment wins, then the file named by PVAULT_PROFILE, then deploy/profile.env; else the
// placeholder (the app then reaches no server).
val profileFile: File = (System.getenv("PVAULT_PROFILE")?.takeIf { it.isNotEmpty() }?.let { File(it) })
    ?: repoRoot.resolve("deploy/profile.env")
val profileText: String = if (profileFile.isFile) profileFile.readText() else ""
fun profileValue(key: String, placeholder: String): String =
    System.getenv(key)?.takeIf { it.isNotEmpty() }
        ?: Regex("""(?m)^\s*$key=(\S+)\s*$""").findAll(profileText).lastOrNull()?.groupValues?.get(1)
        ?: placeholder
val pvaultServerHost = profileValue("PVAULT_SERVER_HOST", "vault.example.com")
// The pinned addresses (optional, api.md §21.3) and PVAULT_ROUTE_CHECK are read by the Rust core's
// build.rs only; the app asks the library (pinnedAddresses(), routeCheck()), so the two can't
// disagree and an empty address can't turn into a placeholder here.
val pvaultAppId = profileValue("PVAULT_APP_ID", "org.example.pvault")
if (pvaultServerHost == "vault.example.com") {
    logger.warn("pvault: no deployment profile: this build is pinned to the PLACEHOLDER server vault.example.com and reaches no server")
}

android {
    namespace = "org.example.pvault"
    compileSdk = 37

    defaultConfig {
        // From the deployment profile (PVAULT_APP_ID; no store listing, README). Changing it later
        // means a reinstall. The Kotlin package (namespace) stays org.example.pvault.
        applicationId = pvaultAppId
        // The server's host name (api.md §2, TM-R34), as compiled into the Rust core. The addresses
        // and the route check come from the library at run time (api.md §21.3).
        buildConfigField("String", "PVAULT_SERVER_HOST", "\"$pvaultServerHost\"")
        // Android 14: the Credential Manager provider APIs, Cleaner for the bindings, BOOT_COUNT.
        minSdk = 34
        targetSdk = 36
        versionCode = 1
        versionName = "0.8.0"
        ndk {
            // The ABIs cargo-ndk builds; keeps JNA's 32-bit dispatch libraries out of the APK.
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    signingConfigs {
        if (releaseStore != null) {
            create("release") {
                storeFile = file(releaseStore)
                storePassword = signingValue("PVAULT_RELEASE_STORE_PASSWORD")
                keyAlias = signingValue("PVAULT_RELEASE_KEY_ALIAS")
                keyPassword = signingValue("PVAULT_RELEASE_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (releaseStore != null) signingConfig = signingConfigs.getByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        // BuildConfig carries only the deployment profile's server pin (defaultConfig).
        buildConfig = true
    }

    packaging {
        resources.excludes += listOf("META-INF/*.kotlin_module", "META-INF/AL2.0", "META-INF/LGPL2.1")
    }

    testOptions {
        // Unit tests cover the platform-free logic; android.jar stubs return defaults.
        unitTests.isReturnDefaultValues = true
    }

    lint {
        abortOnError = true
        checkDependencies = false
        // Lint's own report lands in build/reports/lint-results-debug.*
    }
}

androidComponents {
    onVariants { variant ->
        variant.sources.jniLibs?.addGeneratedSourceDirectory(cargoNdk, CargoNdkTask::outputDir)
        variant.sources.kotlin?.addGeneratedSourceDirectory(uniffiBindings, UniffiBindingsTask::outputDir)
    }
}

tasks.withType<Test>().configureEach {
    dependsOn(uniffiBindings)
    // JNA loads the host build of libpvault_ffi.so (same features as the app) in the unit tests.
    systemProperty("jna.library.path", layout.buildDirectory.dir("rust/host").get().asFile.absolutePath)
    testLogging {
        events("passed", "failed", "skipped")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

dependencies {
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.foundation)
    implementation(libs.compose.material3)
    implementation(libs.activity.compose)
    implementation(libs.browser)
    implementation(libs.autofill)
    implementation(libs.credentials)
    implementation(libs.coroutines.android)
    implementation(libs.jna) { artifact { type = "aar" } }
    implementation(libs.zxing.core)

    testImplementation(libs.junit)
    testImplementation(libs.jna)
}
