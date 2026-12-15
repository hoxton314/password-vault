//! `pvault-nm-host --register <extension-id>` / `--unregister`: installs the host for Edge and
//! Chrome on Windows (Phase 9). The manifest and config text are built by pure functions here
//! (tested on Linux); the file and registry writes are Windows only.
//!
//! `--register <id>`:
//! 1. checks the id (32 letters `a`–`p`) **before writing anything**;
//! 2. adds it to `allowed_extension_ids` in `native-messaging.toml` next to `config.toml`
//!    (`%LOCALAPPDATA%\PasswordVault\native-messaging.toml`; ids already there stay, so the Edge
//!    and Chrome builds of the extension, whose ids differ, can both be registered);
//! 3. writes `%LOCALAPPDATA%\PasswordVault\native-messaging\<app id>.json` from
//!    `dist/native-messaging-host.json`: `path` = this exe's absolute path, `allowed_origins` =
//!    `chrome-extension://<id>/` for every allowed id;
//! 4. sets the default value of `HKCU\Software\Microsoft\Edge\NativeMessagingHosts\<app id>`
//!    and `HKCU\Software\Google\Chrome\NativeMessagingHosts\<app id>` to the manifest's
//!    path.
//!
//! `--unregister` deletes both registry keys and the manifest; `native-messaging.toml` is left
//! (without the manifest no browser starts the host).
//!
//! SPEC-DEVIATION: TM-R42 wants the host manifest registered system-wide and admin-owned. On
//! Windows that is `HKLM\Software\…\NativeMessagingHosts` with the manifest under Program Files,
//! which needs admin rights. Like Linux (see `main.rs`), this registers per user (`HKCU`), so any
//! process of the user can repoint it. Same reasoning: the pairing (TM-R42 Phase 4) authenticates
//! the extension, not the registration.

use serde_json::Value;

use crate::config::{HostConfig, is_extension_id};

/// The host's name (the manifest's `name` and the registry key's last component): the deployment
/// profile's app id (`PVAULT_APP_ID`).
pub const HOST_NAME: &str = pvault_core::deployment::APP_ID;

/// The manifest template from `dist/` (`name` is `@HOST_NAME@`, filled in here).
pub const MANIFEST_TEMPLATE: &str = include_str!("../dist/native-messaging-host.json");

/// The registry keys under `HKCU` whose default value points at the manifest (Edge first).
pub fn registry_keys() -> [String; 2] {
    [
        format!(r"Software\Microsoft\Edge\NativeMessagingHosts\{HOST_NAME}"),
        format!(r"Software\Google\Chrome\NativeMessagingHosts\{HOST_NAME}"),
    ]
}

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// `--register <id>`.
    Register(String),
    /// `--unregister`.
    Unregister,
}

/// Registration problems.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    /// Bad command line.
    #[error("usage: pvault-nm-host --register <extension-id> | --unregister")]
    Usage,
    /// Not an extension id.
    #[error("{0:?} is not an extension id (32 letters a-p)")]
    BadId(String),
    /// The manifest template is broken (a build problem).
    #[error("manifest template: {0}")]
    Template(String),
    /// The existing `native-messaging.toml` is unreadable or invalid.
    #[error("{0}")]
    Config(#[from] crate::config::ConfigError),
    /// A file or registry write failed.
    #[error("{what}: {source}")]
    Io {
        /// What was being written.
        what: String,
        /// The error.
        source: std::io::Error,
    },
    /// Registration only exists on Windows (Linux installs the manifest with a script).
    #[error("--register / --unregister are for Windows; on Linux see docs/linux-fill.md")]
    NotWindows,
}

/// `Some(action)` when the first argument is `--register` or `--unregister` (then the host does
/// not run as a native-messaging host); `None` otherwise (normal start: the origin is first).
pub fn parse_args(args: &[String]) -> Option<Result<Action, RegisterError>> {
    match args.first().map(String::as_str) {
        Some("--register") => Some(match args.get(1..) {
            Some([id]) if is_extension_id(id) => Ok(Action::Register(id.clone())),
            Some([id]) => Err(RegisterError::BadId(id.clone())),
            _ => Err(RegisterError::Usage),
        }),
        Some("--unregister") => Some(if args.len() == 1 {
            Ok(Action::Unregister)
        } else {
            Err(RegisterError::Usage)
        }),
        _ => None,
    }
}

/// `existing` plus `id` (no duplicates, order kept).
pub fn merged_ids(existing: &HostConfig, id: &str) -> Vec<String> {
    let mut ids = existing.allowed_extension_ids.clone();
    if !ids.iter().any(|i| i == id) {
        ids.push(id.to_owned());
    }
    ids
}

/// `\\?\C:\…` → `C:\…` (browsers expect an ordinary absolute path in the manifest).
pub fn strip_verbatim(path: &str) -> &str {
    path.strip_prefix(r"\\?\").unwrap_or(path)
}

/// The manifest JSON for `host_path` (absolute path of `pvault-nm-host.exe`) allowing `ids`.
pub fn manifest_json(host_path: &str, ids: &[String]) -> Result<String, RegisterError> {
    if let Some(bad) = ids.iter().find(|i| !is_extension_id(i)) {
        return Err(RegisterError::BadId(bad.clone()));
    }
    let mut v: Value = serde_json::from_str(MANIFEST_TEMPLATE)
        .map_err(|e| RegisterError::Template(e.to_string()))?;
    let obj = v
        .as_object_mut()
        .ok_or_else(|| RegisterError::Template("not an object".into()))?;
    if obj.get("name").and_then(Value::as_str) != Some("@HOST_NAME@") {
        return Err(RegisterError::Template("unexpected name".into()));
    }
    obj.insert("name".into(), Value::String(HOST_NAME.to_owned()));
    obj.insert("path".into(), Value::String(host_path.to_owned()));
    obj.insert(
        "allowed_origins".into(),
        Value::Array(
            ids.iter()
                .map(|i| Value::String(format!("chrome-extension://{i}/")))
                .collect(),
        ),
    );
    let mut s =
        serde_json::to_string_pretty(&v).map_err(|e| RegisterError::Template(e.to_string()))?;
    s.push('\n');
    Ok(s)
}

/// `native-messaging.toml` allowing `ids` (all already validated).
pub fn config_toml(ids: &[String]) -> String {
    let list: Vec<String> = ids.iter().map(|i| format!("\"{i}\"")).collect();
    format!(
        "# Written by `pvault-nm-host --register`. The pinned ids of the Password Vault extension\n\
         # (TM-R45); the browser manifest allows the same ids.\n\
         allowed_extension_ids = [{}]\n",
        list.join(", ")
    )
}

/// Runs `action` and returns what to tell the user.
#[cfg(windows)]
pub fn run(action: &Action) -> Result<String, RegisterError> {
    use crate::config::FILE_NAME;
    let io = |what: &str| {
        let what = what.to_owned();
        move |source| RegisterError::Io { what, source }
    };
    let win = pvault_win::paths::WinPaths::from_env().ok_or_else(|| RegisterError::Io {
        what: "LOCALAPPDATA".into(),
        source: std::io::Error::other("not set or not absolute"),
    })?;
    let manifest_dir = win.base_dir.join("native-messaging");
    let manifest = manifest_dir.join(format!("{HOST_NAME}.json"));
    let config_file = win.base_dir.join(FILE_NAME);
    match action {
        Action::Register(id) => {
            if !is_extension_id(id) {
                return Err(RegisterError::BadId(id.clone()));
            }
            let ids = merged_ids(&HostConfig::load(&config_file)?, id);
            let exe = std::env::current_exe().map_err(io("this exe's path"))?;
            let exe = exe
                .to_str()
                .ok_or_else(|| RegisterError::Template("exe path is not Unicode".into()))?;
            let json = manifest_json(strip_verbatim(exe), &ids)?;
            std::fs::create_dir_all(&manifest_dir).map_err(io("the manifest folder"))?;
            std::fs::write(&manifest, json).map_err(io("the manifest"))?;
            let manifest_str = manifest
                .to_str()
                .ok_or_else(|| RegisterError::Template("manifest path is not Unicode".into()))?;
            for key in registry_keys() {
                let key = key.as_str();
                pvault_win::registry::set_hkcu_default_string(key, manifest_str)
                    .map_err(io(&format!(r"HKCU\{key}")))?;
            }
            std::fs::write(&config_file, config_toml(&ids)).map_err(io("native-messaging.toml"))?;
            Ok(format!(
                "Registered {HOST_NAME} for Edge and Chrome (per user).\nManifest: {}\nAllowed extensions: {}",
                manifest.display(),
                ids.join(", ")
            ))
        }
        Action::Unregister => {
            for key in registry_keys() {
                let key = key.as_str();
                pvault_win::registry::delete_hkcu_key(key).map_err(io(&format!(r"HKCU\{key}")))?;
            }
            match std::fs::remove_file(&manifest) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io("the manifest")(e)),
            }
            Ok(format!(
                "Unregistered {HOST_NAME} from Edge and Chrome. {} was left in place.",
                config_file.display()
            ))
        }
    }
}

/// Not on Windows: registration is done by the Linux install script.
#[cfg(not(windows))]
pub fn run(_action: &Action) -> Result<String, RegisterError> {
    Err(RegisterError::NotWindows)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "abcdefghijklmnopabcdefghijklmnop";
    const ID2: &str = "ponmlkjihgfedcbaponmlkjihgfedcba";

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn command_line() {
        assert_eq!(
            parse_args(&args(&["--register", ID])).unwrap().unwrap(),
            Action::Register(ID.into())
        );
        assert_eq!(
            parse_args(&args(&["--unregister"])).unwrap().unwrap(),
            Action::Unregister
        );
        assert!(matches!(
            parse_args(&args(&["--register", "ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP"])),
            Some(Err(RegisterError::BadId(_)))
        ));
        assert!(matches!(
            parse_args(&args(&["--register", "../evil\\path"])),
            Some(Err(RegisterError::BadId(_)))
        ));
        assert!(matches!(
            parse_args(&args(&["--register"])),
            Some(Err(RegisterError::Usage))
        ));
        assert!(matches!(
            parse_args(&args(&["--register", ID, "x"])),
            Some(Err(RegisterError::Usage))
        ));
        assert!(matches!(
            parse_args(&args(&["--unregister", "x"])),
            Some(Err(RegisterError::Usage))
        ));
        // A normal browser start: origin first, then Edge/Chrome's `--parent-window=`.
        assert!(
            parse_args(&args(&[
                &format!("chrome-extension://{ID}/"),
                "--parent-window=1234"
            ]))
            .is_none()
        );
        assert!(parse_args(&[]).is_none());
    }

    #[test]
    fn manifest_from_template() {
        let exe = r"C:\Users\test\AppData\Local\Programs\PasswordVault\pvault-nm-host.exe";
        let json = manifest_json(exe, &[ID.to_owned(), ID2.to_owned()]).unwrap();
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["name"], HOST_NAME);
        assert_eq!(v["type"], "stdio");
        assert_eq!(v["path"], exe, "backslashes survive JSON escaping");
        assert_eq!(
            v["allowed_origins"],
            serde_json::json!([
                format!("chrome-extension://{ID}/"),
                format!("chrome-extension://{ID2}/")
            ])
        );
        assert!(!json.contains('@'), "no template placeholder left");
        assert!(manifest_json(exe, &["nope".to_owned()]).is_err());
    }

    #[test]
    fn config_round_trips_and_merges() {
        let p = std::path::Path::new("native-messaging.toml");
        let c = HostConfig::parse(&config_toml(&[ID.to_owned()]), p).unwrap();
        assert_eq!(c.allowed_extension_ids, vec![ID.to_owned()]);
        assert_eq!(merged_ids(&c, ID), vec![ID.to_owned()]);
        let both = merged_ids(&c, ID2);
        assert_eq!(both, vec![ID.to_owned(), ID2.to_owned()]);
        let c2 = HostConfig::parse(&config_toml(&both), p).unwrap();
        assert!(c2.allows_origin(&format!("chrome-extension://{ID2}/")));
        assert_eq!(
            HostConfig::parse(&config_toml(&[]), p)
                .unwrap()
                .allowed_extension_ids,
            Vec::<String>::new()
        );
    }

    #[test]
    fn verbatim_prefix() {
        assert_eq!(strip_verbatim(r"\\?\C:\x\y.exe"), r"C:\x\y.exe");
        assert_eq!(strip_verbatim(r"C:\x\y.exe"), r"C:\x\y.exe");
    }

    #[test]
    fn not_windows_refuses() {
        #[cfg(not(windows))]
        assert!(matches!(
            run(&Action::Unregister),
            Err(RegisterError::NotWindows)
        ));
    }
}
