// swift-tools-version:5.10
// macOS smoke test of the generated Swift bindings against a host (aarch64-apple-darwin) build of
// pvault-ffi. Run it with crates/pvault-ffi/scripts/swift-smoke.sh, which generates `Generated/`
// and sets PVAULT_FFI_LIB_DIR. The iOS app links the static library through an XCFramework
// instead; the Swift API is the same.
import PackageDescription

let libDir = Context.environment["PVAULT_FFI_LIB_DIR"] ?? "../../../../target/debug"

let package = Package(
    name: "PvaultFFISmoke",
    platforms: [.macOS(.v14)],
    targets: [
        // The C side: pvault_ffiFFI.h + module.modulemap from uniffi-bindgen.
        .systemLibrary(name: "pvault_ffiFFI", path: "Generated/ffi"),
        // The generated Swift (PvaultFFI.swift).
        .target(
            name: "PvaultFFI",
            dependencies: ["pvault_ffiFFI"],
            path: "Generated/swift",
            linkerSettings: [
                .linkedLibrary("pvault_ffi"),
                .unsafeFlags(["-L", libDir, "-Xlinker", "-rpath", "-Xlinker", libDir]),
            ]
        ),
        .testTarget(name: "PvaultFFISmokeTests", dependencies: ["PvaultFFI"]),
    ]
)
