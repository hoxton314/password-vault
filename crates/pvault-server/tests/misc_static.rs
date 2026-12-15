//! Static web app and apple-app-site-association (api.md §1.10, §4.5a).

mod common;

use common::*;
use http::Method;
use pvault_server::config::AppleAssociation;
use pvault_server::routes::misc::statics::CSP;

fn static_dir() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    std::fs::write(p.join("index.html"), "<!doctype html><title>viewer</title>").unwrap();
    std::fs::write(
        p.join("ceremony.html"),
        "<!doctype html><title>ceremony</title>",
    )
    .unwrap();
    std::fs::write(p.join("bundle-manifest.json"), r#"{"manifest":"AAAA"}"#).unwrap();
    std::fs::write(p.join(".secret"), "no").unwrap();
    std::fs::create_dir_all(p.join("assets/sub")).unwrap();
    std::fs::write(p.join("assets/app-1a2b.js"), "console.log(1)").unwrap();
    std::fs::write(p.join("assets/sub/core-3c4d.wasm"), b"\0asm").unwrap();
    std::fs::write(p.join("assets/page.html"), "<p>x</p>").unwrap();
    std::os::unix::fs::symlink("/etc/hostname", p.join("assets/escape")).unwrap();
    d
}

async fn app(dir: &std::path::Path, apple: bool) -> TestApp {
    let dir = dir.to_owned();
    TestApp::with_config(move |c| {
        c.outbound.static_dir = dir;
        if apple {
            c.apple = Some(AppleAssociation {
                team_id: "ABCDE12345".into(),
                bundle_id: "dev.example.pvault".into(),
            });
        }
    })
    .await
}

fn assert_security_headers(r: &TestResponse) {
    assert_eq!(r.headers["content-security-policy"], CSP);
    assert_eq!(r.headers["cross-origin-opener-policy"], "same-origin");
    assert_eq!(r.headers["x-content-type-options"], "nosniff");
    assert_eq!(r.headers["referrer-policy"], "no-referrer");
}

#[tokio::test]
async fn serves_the_bundle_with_headers() {
    let d = static_dir();
    let app = app(d.path(), false).await;
    // Browsers send no Pvault-Client header; static files aren't versioned.
    let get = |p: &str| app.req(Method::GET, p).client(None).send();

    let r = get("/").await;
    r.assert_status(200);
    assert_eq!(&r.body[..], b"<!doctype html><title>viewer</title>");
    assert_eq!(r.headers["content-type"], "text/html; charset=utf-8");
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_security_headers(&r);
    assert!(r.headers.get("set-cookie").is_none());
    assert!(r.headers.get("access-control-allow-origin").is_none());

    let r = get("/ceremony").await;
    r.assert_status(200);
    assert!(String::from_utf8_lossy(&r.body).contains("ceremony"));
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_security_headers(&r);

    let r = get("/assets/app-1a2b.js").await;
    r.assert_status(200);
    assert_eq!(r.headers["content-type"], "text/javascript; charset=utf-8");
    assert_eq!(
        r.headers["cache-control"],
        "public, max-age=31536000, immutable"
    );
    assert_security_headers(&r);
    let r = get("/assets/sub/core-3c4d.wasm").await;
    assert_eq!(r.headers["content-type"], "application/wasm");
    let r = get("/assets/page.html").await;
    assert_eq!(r.headers["cache-control"], "no-store");

    let r = get("/bundle-manifest.json").await;
    r.assert_status(200);
    assert_eq!(&r.body[..], br#"{"manifest":"AAAA"}"#);
    assert_eq!(r.headers["content-type"], "application/json");
    assert_eq!(r.headers["cache-control"], "no-store");

    // HEAD works without a body.
    let r = app.req(Method::HEAD, "/").client(None).send().await;
    r.assert_status(200);
    assert!(r.body.is_empty());

    for bad in [
        "/assets/missing.js",
        "/assets/../index.html",
        "/assets/%2e%2e/index.html",
        "/assets/..%2Findex.html",
        "/assets/sub/..%2F..%2F.secret",
        "/assets/.secret",
        "/assets/escape",
        "/assets/sub",
        "/assets/a%5Cb",
        "/index.html",
        "/.secret",
    ] {
        get(bad).await.assert_error(404, "not_found");
    }
    // Only GET/HEAD.
    app.req(Method::POST, "/").send().await.assert_status(405);
}

#[tokio::test]
async fn behind_the_gate() {
    let d = static_dir();
    let app = app(d.path(), true).await;
    for p in [
        "/",
        "/assets/app-1a2b.js",
        "/.well-known/apple-app-site-association",
    ] {
        app.req(Method::GET, p)
            .client(None)
            .from(&MAC)
            .send()
            .await
            .assert_error(403, "gate_denied");
        app.req(Method::GET, p)
            .client(None)
            .peer(None)
            .send()
            .await
            .assert_error(403, "gate_denied");
    }
}

/// The **built** `/ceremony` page (`web/ceremony`, `node build.mjs`), served by the real static
/// routes: the CSP and the other headers on the page and on each asset it names, the assets resolve
/// under `/assets/` as immutable hashed files, their SRI matches, and the HTML has no inline script
/// or style (the CSP would block them). That the script actually runs under this CSP in a browser is
/// `web/ceremony/e2e/ceremony.test.ts` ("enrolment handoff completes end to end under the real CSP").
///
/// The bundle comes from `PVAULT_CEREMONY_DIST`, else `web/ceremony/dist`; without one the test is
/// skipped unless `PVAULT_CEREMONY_DIST_REQUIRED=1` (the ceremony CI job sets it after building).
#[tokio::test]
async fn serves_the_built_ceremony_page() {
    let Some(dir) = ceremony_dist() else { return };
    check_ceremony(&app(&dir, false).await, true).await;
}

/// A built bundle: `$<var>`, else `web/<name>/dist`, if it holds `<page>`. `None` (the test is
/// skipped) without one, unless `$<required>=1`, which makes a missing bundle a failure.
fn built_dist(
    var: &str,
    name: &str,
    page: &str,
    required: &str,
    how: &str,
) -> Option<std::path::PathBuf> {
    let dir = std::env::var_os(var)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../web/{name}/dist"))
        });
    if dir.join(page).is_file() {
        return Some(dir);
    }
    assert!(
        std::env::var(required).as_deref() != Ok("1"),
        "no built {name} page at {}",
        dir.display()
    );
    eprintln!("skipped: no built {name} page at {} ({how})", dir.display());
    None
}

fn ceremony_dist() -> Option<std::path::PathBuf> {
    built_dist(
        "PVAULT_CEREMONY_DIST",
        "ceremony",
        "ceremony.html",
        "PVAULT_CEREMONY_DIST_REQUIRED",
        "cd web/ceremony && npm ci && npm run build",
    )
}

fn viewer_dist() -> Option<std::path::PathBuf> {
    built_dist(
        "PVAULT_VIEWER_DIST",
        "viewer",
        "index.html",
        "PVAULT_VIEWER_DIST_REQUIRED",
        "cd web/viewer && ./build-wasm.sh && npm ci && npm run build",
    )
}

/// The `/ceremony` checks; `alone`: the bundle is the ceremony's only (no viewer at `/`).
async fn check_ceremony(app: &TestApp, alone: bool) {
    let get = |p: String| app.req(Method::GET, &p).client(None).send();

    let r = get("/ceremony".into()).await;
    r.assert_status(200);
    assert_eq!(r.headers["content-type"], "text/html; charset=utf-8");
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_security_headers(&r);
    assert!(r.headers.get("set-cookie").is_none());
    let html = String::from_utf8(r.body.to_vec()).unwrap();

    assert_no_inline(&html);

    // Each referenced asset: /assets/ceremony.<16 hex>.{js,css}, immutable, SRI matches.
    let mut seen = Vec::new();
    for (attr, ext, ctype) in [
        ("src", "js", "text/javascript; charset=utf-8"),
        ("href", "css", "text/css; charset=utf-8"),
    ] {
        let start = html
            .find(&format!("{attr}=\"/assets/ceremony."))
            .unwrap_or_else(|| panic!("no {ext} asset in the page"));
        let rest = &html[start + attr.len() + 2..];
        let path = &rest[..rest.find('"').unwrap()];
        let name = path.strip_prefix("/assets/ceremony.").unwrap();
        let (hash, e) = name.split_once('.').unwrap();
        assert_eq!(e, ext);
        assert!(hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()));
        let tag_end = rest.find('>').unwrap();
        let integrity = rest[..tag_end]
            .split("integrity=\"")
            .nth(1)
            .and_then(|t| t.split('"').next())
            .unwrap_or_else(|| panic!("no SRI on {path}"));

        let r = get(path.to_owned()).await;
        r.assert_status(200);
        assert_eq!(r.headers["content-type"], ctype);
        assert_eq!(
            r.headers["cache-control"],
            "public, max-age=31536000, immutable"
        );
        assert_security_headers(&r);
        let digest = <sha2::Sha384 as sha2::Digest>::digest(&r.body);
        assert_eq!(integrity, format!("sha384-{}", b64_std(&digest)), "{path}");
        seen.push(path.to_owned());
    }
    assert_eq!(seen.len(), 2);

    // No manifest in this bundle (TM-R7: the owner's file), and alone no viewer at `/`.
    for p in ["/", "/bundle-manifest.json"] {
        if p == "/" && !alone {
            continue;
        }
        app.req(Method::GET, p)
            .client(None)
            .send()
            .await
            .assert_error(404, "not_found");
    }
}

/// No inline script or style in a built page: every <script> has a src under /assets/ and no body,
/// no <style>, no style= attributes, no inline event handlers (CSP of api.md §1.10).
fn assert_no_inline(html: &str) {
    let lower = html.to_ascii_lowercase();
    assert!(!lower.contains("<style"), "inline <style>");
    assert!(!lower.contains(" style="), "style attribute");
    let handler = lower.match_indices(" on").any(|(i, _)| {
        let name: String = lower[i + 3..]
            .chars()
            .take_while(char::is_ascii_lowercase)
            .collect();
        !name.is_empty() && lower[i + 3 + name.len()..].starts_with('=')
    });
    assert!(!handler, "inline event handler attribute");
    for tag in lower.split("<script").skip(1) {
        let open = tag.split('>').next().unwrap();
        assert!(
            open.contains(" src=\"/assets/"),
            "inline or foreign <script>: {open}"
        );
        assert!(
            tag[open.len() + 1..].starts_with("</script>"),
            "script body"
        );
    }
}

/// The built web viewer (`web/viewer`, Phase 5) through the real static routes: `GET /` is
/// `index.html` with the security headers, no inline script or style, its JS and CSS hashed under
/// `/assets/` with matching SRI, and the WASM core and fonts the bundle names served immutable with
/// the right types (the WASM's SHA-384 matches the SRI the page fetches it with).
///
/// The bundle comes from `PVAULT_VIEWER_DIST`, else `web/viewer/dist`; without one the test is
/// skipped unless `PVAULT_VIEWER_DIST_REQUIRED=1` (the viewer CI job sets it after building).
#[tokio::test]
async fn serves_the_built_viewer_page() {
    let Some(dir) = viewer_dist() else { return };
    check_viewer(&app(&dir, false).await).await;
}

/// The image's static dir (deploy/Containerfile, `web` stage): both built pages copied into one
/// directory, the ceremony's first, then the viewer's. Every file the two bundles share (the hashed
/// fonts and their OFL texts) must be the same bytes under the same name, so neither copy changes the
/// other page, and both pages pass their own checks from the merged directory. Skipped unless both
/// bundles are built (required when both `*_DIST_REQUIRED=1`).
#[tokio::test]
async fn serves_both_pages_from_one_merged_dir() {
    let (Some(ceremony), Some(viewer)) = (ceremony_dist(), viewer_dist()) else {
        return;
    };
    let merged = tempfile::tempdir().unwrap();
    merge_into(&ceremony, merged.path());
    merge_into(&viewer, merged.path());
    let app = app(merged.path(), false).await;
    check_ceremony(&app, false).await;
    check_viewer(&app).await;
}

/// `cp -R from/. to/`, refusing to overwrite a file with different bytes.
fn merge_into(from: &std::path::Path, to: &std::path::Path) {
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let (src, dst) = (e.path(), to.join(e.file_name()));
        if e.file_type().unwrap().is_dir() {
            std::fs::create_dir_all(&dst).unwrap();
            merge_into(&src, &dst);
        } else if dst.exists() {
            assert_eq!(
                std::fs::read(&src).unwrap(),
                std::fs::read(&dst).unwrap(),
                "{} differs between the two bundles",
                dst.display()
            );
        } else {
            std::fs::copy(&src, &dst).unwrap();
        }
    }
}

/// The viewer checks at `/`.
async fn check_viewer(app: &TestApp) {
    let get = |p: String| app.req(Method::GET, &p).client(None).send();

    let r = get("/".into()).await;
    r.assert_status(200);
    assert_eq!(r.headers["content-type"], "text/html; charset=utf-8");
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_security_headers(&r);
    assert!(r.headers.get("set-cookie").is_none());
    let html = String::from_utf8(r.body.to_vec()).unwrap();
    assert_no_inline(&html);

    let immutable = |r: &TestResponse| {
        assert_eq!(
            r.headers["cache-control"],
            "public, max-age=31536000, immutable"
        );
        assert_security_headers(r);
        assert!(r.headers.get("set-cookie").is_none());
    };
    let mut bodies = Vec::new();
    for (attr, ext, ctype) in [
        ("src", "js", "text/javascript; charset=utf-8"),
        ("href", "css", "text/css; charset=utf-8"),
    ] {
        let start = html
            .find(&format!("{attr}=\"/assets/viewer."))
            .unwrap_or_else(|| panic!("no {ext} asset in the page"));
        let rest = &html[start + attr.len() + 2..];
        let path = &rest[..rest.find('"').unwrap()];
        let name = path.strip_prefix("/assets/viewer.").unwrap();
        let (hash, e) = name.split_once('.').unwrap();
        assert_eq!(e, ext);
        assert!(hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()));
        let tag_end = rest.find('>').unwrap();
        let integrity = rest[..tag_end]
            .split("integrity=\"")
            .nth(1)
            .and_then(|t| t.split('"').next())
            .unwrap_or_else(|| panic!("no SRI on {path}"));
        let r = get(path.to_owned()).await;
        r.assert_status(200);
        assert_eq!(r.headers["content-type"], ctype);
        immutable(&r);
        let digest = <sha2::Sha384 as sha2::Digest>::digest(&r.body);
        assert_eq!(integrity, format!("sha384-{}", b64_std(&digest)), "{path}");
        bodies.push(String::from_utf8(r.body.to_vec()).unwrap());
    }
    let (js, css) = (&bodies[0], &bodies[1]);

    // The WASM core: named in the JS with its SRI, served as application/wasm.
    let at = js
        .find("/assets/pvault_wasm_bg.")
        .expect("the WASM path in the bundle");
    let path = &js[at..at + js[at..].find(".wasm").unwrap() + 5];
    let r = get(path.to_owned()).await;
    r.assert_status(200);
    assert_eq!(r.headers["content-type"], "application/wasm");
    immutable(&r);
    assert_eq!(&r.body[..4], b"\0asm");
    let digest = <sha2::Sha384 as sha2::Digest>::digest(&r.body);
    assert!(
        js.contains(&format!("sha384-{}", b64_std(&digest))),
        "the WASM's SRI in the bundle"
    );

    // The fonts the stylesheet names (relative to /assets/).
    let mut fonts = 0;
    for part in css.split("url(").skip(1) {
        let rel = &part[..part.find(')').unwrap()];
        assert!(rel.starts_with("fonts/") && rel.ends_with(".ttf"), "{rel}");
        let r = get(format!("/assets/{rel}")).await;
        r.assert_status(200);
        assert_eq!(r.headers["content-type"], "font/ttf");
        immutable(&r);
        fonts += 1;
    }
    assert!(fonts > 0);

    // No manifest in a built bundle (TM-R7: the owner's file).
    app.req(Method::GET, "/bundle-manifest.json")
        .client(None)
        .send()
        .await
        .assert_error(404, "not_found");
}

fn b64_std(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            out.push(if i <= c.len() {
                char::from(A[((n >> shift) & 63) as usize])
            } else {
                '='
            });
        }
    }
    out
}

#[tokio::test]
async fn missing_bundle_is_404() {
    let d = tempfile::tempdir().unwrap();
    let app = app(&d.path().join("nope"), false).await;
    for p in ["/", "/ceremony", "/bundle-manifest.json", "/assets/x.js"] {
        app.req(Method::GET, p)
            .client(None)
            .send()
            .await
            .assert_error(404, "not_found");
    }
}

#[tokio::test]
async fn apple_app_site_association() {
    let d = static_dir();
    let app = app(d.path(), true).await;
    let expected = br#"{"webcredentials":{"apps":["ABCDE12345.dev.example.pvault"]}}"#;
    for p in [
        "/.well-known/apple-app-site-association",
        "/.well-known/apple-app-site-association?mode=developer",
    ] {
        let r = app
            .req(Method::GET, p)
            .client(None)
            .header("cookie", "__Host-pvault=pvs1.x.y")
            .send()
            .await;
        r.assert_status(200);
        assert_eq!(&r.body[..], expected);
        assert_eq!(r.headers["content-type"], "application/json");
        assert!(r.headers.get("location").is_none());
    }
    // Not configured → 404.
    let app = TestApp::with_config(|_| {}).await;
    app.req(Method::GET, "/.well-known/apple-app-site-association")
        .client(None)
        .send()
        .await
        .assert_error(404, "not_found");
}

#[test]
fn apple_config_is_validated() {
    let base = |apple: &str| {
        format!(
            r#"
[paths]
db = "/x/db"
blobs = "/x/b"
clients_conf = "/x/c"
[listen]
caddy_gid = 0
[whois]
shim_uid = 0
self_ip = "100.64.0.10"
[server]
rp_id = "vault.example.com"
owner_login = "alice@example.com"
[webauthn]
web_origin = "https://vault.example.com"
{apple}
"#
        )
    };
    use pvault_server::config::Config;
    assert!(
        Config::from_toml(&base(
            "[apple]\nteam_id = \"ABCDE12345\"\nbundle_id = \"dev.example.pvault\""
        ))
        .is_ok()
    );
    for bad in [
        "[apple]\nteam_id = \"abcde12345\"\nbundle_id = \"dev.example.pvault\"",
        "[apple]\nteam_id = \"ABCDE1234\"\nbundle_id = \"dev.example.pvault\"",
        "[apple]\nteam_id = \"ABCDE12345\"\nbundle_id = \"*\"",
        "[apple]\nteam_id = \"ABCDE12345\"\nbundle_id = \"dev.example.*\"",
        "[apple]\nteam_id = \"ABCDE12345\"\nbundle_id = \"nodots\"",
        "[apple]\nteam_id = \"ABCDE12345\"\nbundle_id = \"dev..pvault\"",
        "[apple]\nteam_id = \"ABCDE12345\"\nbundle_id = \"dev.example.pvault\"\napplinks = 1",
    ] {
        assert!(Config::from_toml(&base(bad)).is_err(), "{bad}");
    }
}
