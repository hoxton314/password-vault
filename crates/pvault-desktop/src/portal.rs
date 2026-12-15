//! The desktop's file dialogs through the XDG desktop portal (`org.freedesktop.portal.FileChooser`,
//! paste.md §8.4: a paste's "Save as…", the composer's "Choose file…"). The portal shows the
//! desktop's own dialog in its own process; the window only gets back the path the user chose (a
//! `file://` URI). Nothing is read or written here: the daemon reads a file to send and writes a
//! saved one (create-new, 0600).
//!
//! Over the session bus with zbus (already in the tree through the daemon): call `SaveFile` /
//! `OpenFile` with a `handle_token`, then wait for `Response` on the request object that token
//! names (subscribed before the call, so a fast answer isn't missed). No portal (or no session bus):
//! an error, and the screen falls back to typing a path.

/// What the user chose.
// No portal on Windows: the dialogs there always answer with an error (a typed path).
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chosen {
    /// A local path.
    Path(String),
    /// The dialog was cancelled.
    Cancelled,
}

/// The local path of a `file://` URI (percent-decoded); `None` for anything else.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn path_of_uri(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("file://")?;
    // `file:///abs` (empty host) or `file://localhost/abs`.
    let rest = rest.strip_prefix("localhost").unwrap_or(rest);
    if !rest.starts_with('/') {
        return None;
    }
    let b = rest.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    let p = String::from_utf8(out).ok()?;
    (!p.contains('\0')).then_some(p)
}

#[cfg(unix)]
mod imp {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    use iced::futures::StreamExt;
    use zbus::match_rule::MatchRule;
    use zbus::message::Type as MsgType;
    use zbus::{Connection, MessageStream};
    use zbus::{OwnedVariant as OwnedValue, Variant as Value};

    use super::{Chosen, path_of_uri};

    const DEST: &str = "org.freedesktop.portal.Desktop";
    const PATH: &str = "/org/freedesktop/portal/desktop";
    const IFACE: &str = "org.freedesktop.portal.FileChooser";

    static NEXT: AtomicU64 = AtomicU64::new(1);

    async fn ask(
        method: &str,
        title: &str,
        mut opts: HashMap<&str, Value<'_>>,
    ) -> Result<Chosen, String> {
        let e = |e: zbus::Error| e.to_string();
        let conn = Connection::session().await.map_err(e)?;
        let token = format!(
            "pvault{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let sender = conn
            .unique_name()
            .ok_or("no bus name")?
            .trim_start_matches(':')
            .replace('.', "_");
        let request = format!("{PATH}/request/{sender}/{token}");
        let rule = MatchRule::builder()
            .msg_type(MsgType::Signal)
            .interface("org.freedesktop.portal.Request")
            .member("Response")
            .path(request.as_str())
            .build()
            .map_err(e)?;
        let mut stream = MessageStream::for_match_rule(rule, &conn, None)
            .await
            .map_err(e)?;
        opts.insert("handle_token", Value::from(token.as_str()));
        opts.insert("modal", Value::from(true));
        conn.call_method(Some(DEST), PATH, Some(IFACE), method, &("", title, opts))
            .await
            .map_err(e)?;
        let msg = stream
            .next()
            .await
            .ok_or("the portal didn't answer")?
            .map_err(e)?;
        let (code, results): (u32, HashMap<String, OwnedValue>) =
            msg.body().deserialize().map_err(e)?;
        if code != 0 {
            return Ok(Chosen::Cancelled);
        }
        let uris: Vec<String> = results
            .get("uris")
            .and_then(|v| Vec::<String>::try_from(v.try_clone().ok()?).ok())
            .unwrap_or_default();
        let uri = uris.first().ok_or("the portal returned no file")?;
        path_of_uri(uri)
            .map(Chosen::Path)
            .ok_or_else(|| "the portal returned a location that isn't a local file".into())
    }

    /// "Save as…": the portal's save dialog, `name` suggested.
    pub async fn save_file(title: String, name: String) -> Result<Chosen, String> {
        let mut o = HashMap::new();
        o.insert("current_name", Value::from(name.as_str()));
        ask("SaveFile", &title, o).await
    }

    /// "Choose file…": one existing file.
    pub async fn open_file(title: String) -> Result<Chosen, String> {
        let mut o = HashMap::new();
        o.insert("multiple", Value::from(false));
        o.insert("directory", Value::from(false));
        ask("OpenFile", &title, o).await
    }
}

#[cfg(not(unix))]
mod imp {
    use super::Chosen;

    /// No portal on this platform: the screen offers a typed path.
    pub async fn save_file(_title: String, _name: String) -> Result<Chosen, String> {
        Err("no file dialog here; type a path".into())
    }

    /// No portal on this platform.
    pub async fn open_file(_title: String) -> Result<Chosen, String> {
        Err("no file dialog here; type a path".into())
    }
}

pub use imp::{open_file, save_file};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_uris_only() {
        assert_eq!(
            path_of_uri("file:///home/u/a.txt").as_deref(),
            Some("/home/u/a.txt")
        );
        assert_eq!(
            path_of_uri("file:///home/u/My%20File%E2%9C%93.png").as_deref(),
            Some("/home/u/My File✓.png")
        );
        assert_eq!(
            path_of_uri("file://localhost/tmp/x").as_deref(),
            Some("/tmp/x")
        );
        assert_eq!(path_of_uri("file://host/tmp/x"), None);
        assert_eq!(path_of_uri("https://example.com/x"), None);
        assert_eq!(path_of_uri("file:///a%00b"), None);
        assert_eq!(path_of_uri("file:///a%zz"), None);
    }
}
