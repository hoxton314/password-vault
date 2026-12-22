//! The web viewer e2e harness (Phase 5, `web/`): a throwaway dev server that serves the built viewer,
//! with a synthetic account seeded with items of several kinds. **Test only** (fake gate, synthetic
//! secrets).
//!
//! ```text
//! web-harness --dir <private dir> --port <p> --static <built viewer dir> --out <state.json>
//! ```
//!
//! Starts the dev server (test CA trusted, default `web_origin = https://vault.example.com`,
//! `[outbound] static_dir = <built viewer dir>`), signs up a synthetic account as a `linux` device
//! with two synthetic YubiKeys, seeds a login with TOTP, a sensitive (D24) login, a login with a
//! hidden custom field and two passkeys, a secure note, a card, an identity, a keyring secret and a trashed note,
//! writes the MP to `<dir>/mp` and `state.json` (both 0600), then serves `http://127.0.0.1:<p>` by
//! proxying to the server's socket with `X-Pvault-Peer` set (`/`, `/assets/*`, `/ceremony` and the
//! API). Prints only `ready <state.json>` on stdout; runs until SIGTERM or Ctrl-C and removes nothing.
//!
//! `state.json`: `{api_base, web_origin, username, mp_file, account_id, vault_id, totp_uri, items:
//! {<key>: {item_id, type, title, …the synthetic values to expect}}, credentials: [{credential_id
//! (b64url), private_key_pkcs8 (base64), user_handle (b64url), rp_id, sign_count}]}`. Item keys:
//! `login`, `sensitive_login`, `login_custom_field`, `secure_note`, `card`, `identity`,
//! `keyring_secret`, `trashed`. For CDP `WebAuthn.addCredential`, convert the b64url ids to standard
//! base64 (as `web/ceremony/e2e/support.ts` does). The browser has no device yet: the viewer's
//! first sign-in enrols it as `web` (api.md §4.4), later ones use the `login` ceremony (§4.3).
//!
//! **What the Playwright e2e must do about the cookie** (`__Host-pvault`, `Secure; HttpOnly;
//! SameSite=Strict; Path=/`, api.md §1.5):
//!
//! - Route `https://vault.example.com/**` to `api_base` exactly as `web/ceremony/e2e/support.ts`
//!   does (fetch the front with the request's method, headers and body, then `route.fulfill` with
//!   the answer's status, headers and body). The page runs at the https origin, so `Secure` and the
//!   `__Host-` prefix are satisfied for the browser; the server never looks at the scheme.
//! - Forward the request's `cookie` header: `request.allHeaders()` includes it (copy every header
//!   but `host`/`connection`/`content-length`). Forward `set-cookie` from the answer to `fulfill`.
//!   With Node's `fetch`, read it with `res.headers.getSetCookie()` (the server sends one per
//!   response), not only `forEach` (which can fold several into one).
//! - **Check that Chromium stored it** (`context.cookies("https://vault.example.com")` holds
//!   `__Host-pvault` after the first sign-in, and loses it after `lock`/`signOut`): a cookie from a
//!   fulfilled response is applied by Chromium's network stack, but this harness can't prove that
//!   without a browser. If it isn't stored, the route handler must mirror it itself: on a
//!   `set-cookie` call `context.addCookies([{name: "__Host-pvault", value, url:
//!   "https://vault.example.com/", secure: true, httpOnly: true, sameSite: "Strict"}])` (for the
//!   `Max-Age=0` one, `context.clearCookies({name: "__Host-pvault"})`), and keep forwarding the
//!   request's `cookie` header.
//! - The viewer's `send` uses `fetch(path, {credentials: "same-origin"})`, never an `Authorization`
//!   header; an e2e assertion that no request carries `authorization` checks it.

#[path = "../tests/support/authenticator.rs"]
mod authenticator;
#[path = "../tests/support/dev_server.rs"]
mod dev_server;
#[path = "../tests/support/ext_harness.rs"]
mod ext_harness;
#[path = "../tests/support/web_harness.rs"]
mod web_harness;

use std::io::Write;
use std::path::PathBuf;

fn usage() -> ! {
    eprintln!("usage: web-harness --dir <dir> --port <p> --static <dir> --out <state.json>");
    std::process::exit(2);
}

#[tokio::main]
async fn main() {
    let (mut dir, mut port, mut static_dir, mut out) = (None, None, None, None);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let v = args.next().unwrap_or_else(|| usage());
        match a.as_str() {
            "--dir" => dir = Some(PathBuf::from(v)),
            "--port" => port = Some(v.parse::<u16>().unwrap_or_else(|_| usage())),
            "--static" => static_dir = Some(PathBuf::from(v)),
            "--out" => out = Some(PathBuf::from(v)),
            _ => usage(),
        }
    }
    let (Some(dir), Some(port), Some(static_dir), Some(out)) = (dir, port, static_dir, out) else {
        usage()
    };
    pvault_whois::unix::set_umask(0o077);
    let fail = |e: String| -> ! {
        eprintln!("web-harness: {e}");
        std::process::exit(1);
    };
    let harness = web_harness::start(web_harness::Options {
        dir,
        port,
        static_dir,
        out,
    })
    .await
    .unwrap_or_else(|e| fail(e));

    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(stdout, "ready {}", harness.state_path.display());
    let _ = stdout.flush();
    drop(stdout);

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .unwrap_or_else(|e| fail(format!("SIGTERM handler: {e}")));
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    harness.stop().await;
}
