// Windows exe metadata (Phase 9): an application manifest and a version resource, compiled with
// llvm-mingw's `windres` (llvm-windres) and linked into the binary as a COFF object. Shared by the
// `build.rs` of pvault-desktop and pvault-winsvc through `include!`; does nothing unless the
// target OS is Windows, so Linux builds are unaffected.
//
// Manifest: `asInvoker` (never asks for elevation), PerMonitorV2 DPI awareness (with the
// `true/pm` fallback for older Windows 10), long-path aware, Windows 10/11 compatibility GUID, and
// Common Controls v6 (themed message boxes / task dialogs).
//
// The assembly identity is `<app id>.<bin>`, the app id being the deployment profile's
// `PVAULT_APP_ID` as pvault-core's build script compiled it in: that script hands it to the build
// scripts of its direct dependents as `DEP_PVAULT_PROFILE_APP_ID` (pvault-core's `links` key), so the
// including crate must depend on pvault-core directly.
//
// The tool is `$PVAULT_WINDRES`, else `<arch>-w64-mingw32-windres` on PATH (llvm-mingw, see
// $PVAULT_TARGET_ROOT/win-cache/env.sh). A missing tool fails the build: a Windows exe
// without its manifest would silently run DPI-virtualised.

fn embed_windows_resources(bin: &str, description: &str) {
    use std::path::PathBuf;
    use std::process::Command;

    println!("cargo:rerun-if-env-changed=PVAULT_WINDRES");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let (mingw_arch, manifest_arch) = match arch.as_str() {
        "aarch64" => ("aarch64", "arm64"),
        "x86" => ("i686", "x86"),
        _ => ("x86_64", "amd64"),
    };
    let v = |k: &str| {
        std::env::var(k)
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0)
    };
    let (major, minor, patch) = (
        v("CARGO_PKG_VERSION_MAJOR"),
        v("CARGO_PKG_VERSION_MINOR"),
        v("CARGO_PKG_VERSION_PATCH"),
    );
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let app_id = std::env::var("DEP_PVAULT_PROFILE_APP_ID").expect(
        "DEP_PVAULT_PROFILE_APP_ID (set by pvault-core's build script for its direct dependents)",
    );

    let manifest = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <assemblyIdentity type="win32" name="{app_id}.{bin}" version="{major}.{minor}.{patch}.0" processorArchitecture="{manifest_arch}"/>
  <description>{description}</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
    </application>
  </compatibility>
  <asmv3:application>
    <asmv3:windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </asmv3:windowsSettings>
  </asmv3:application>
</assembly>
"#
    );
    let manifest_path = out.join(format!("{bin}.manifest"));
    std::fs::write(&manifest_path, manifest).expect("writing the manifest");

    // rc string literals treat `\` as an escape: use forward slashes (Windows accepts both).
    let manifest_rc_path = manifest_path.display().to_string().replace('\\', "/");
    let rc = format!(
        r#"1 VERSIONINFO
FILEVERSION {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
FILEFLAGSMASK 0x3f
FILEFLAGS 0x0
FILEOS 0x40004
FILETYPE 0x1
FILESUBTYPE 0x0
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "FileDescription", "{description}"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "{bin}"
      VALUE "OriginalFilename", "{bin}.exe"
      VALUE "ProductName", "Password Vault"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END

1 24 "{manifest_rc_path}"
"#
    );
    let rc_path = out.join(format!("{bin}.rc"));
    std::fs::write(&rc_path, rc).expect("writing the .rc file");
    let obj = out.join(format!("{bin}-res.o"));
    let tool = std::env::var("PVAULT_WINDRES")
        .unwrap_or_else(|_| format!("{mingw_arch}-w64-mingw32-windres"));
    let status = Command::new(&tool)
        .arg("--no-preprocess")
        .arg("-O")
        .arg("coff")
        .arg("-i")
        .arg(&rc_path)
        .arg("-o")
        .arg(&obj)
        .status()
        .unwrap_or_else(|e| {
            panic!("cannot run {tool} (llvm-mingw's windres; set PVAULT_WINDRES): {e}")
        });
    assert!(status.success(), "{tool} failed on {}", rc_path.display());
    println!("cargo:rustc-link-arg-bin={bin}={}", obj.display());
}
