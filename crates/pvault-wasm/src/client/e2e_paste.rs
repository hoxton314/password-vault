//! Pastes in the standalone extension (D72, paste.md §8.6), natively against the real server
//! in-process: the binding's paste functions (`crate::client::pastes`) on an enrolled extension
//! session, with a Linux laptop (the core client) as the other device. Root creation and status, the
//! list views (Secret masked, one-time not opened, files without content), text on an explicit call
//! only (Secret with `reveal`), take, file download, auto-Secret on send, pin, lifetime, delete,
//! "Save to vault", the socket's auth message, the prepared-paste limit and a reset.

use pvault_core::client::{DraftContent, PasteDraft};
use pvault_core::paste::{DEFAULT_LIFETIME_MS, SECRET_LIFETIME_MS};
use pvault_core::secret::SecretBytes;
use serde_json::json;

use super::*;
use crate::client::pastes::{self, PasteRam};

async fn enrol(app: &Arc<TestApp>, keys: &mut [Key]) -> Session<InProc> {
    let e = Enrolling::begin(
        InProc {
            app: app.clone(),
            node: LAPTOP,
        },
        config(app, "extension"),
        "owner",
        secret(MP),
        "Edge",
        None,
        ext_signer(),
    )
    .await
    .unwrap();
    let cer = json(&e.ceremony_json());
    let cred = keys[0].assert(&cer["options"], &Knobs::ok(wa::EXT));
    e.finish(&cred.to_string()).await.unwrap()
}

/// A text draft as the composer sends it.
fn draft_json(extra: Value) -> String {
    let mut d = json!({
        "file": null, "secret": false, "once": false, "pinned": false,
        "lifetime_ms": DEFAULT_LIFETIME_MS, "lifetime_chosen": false, "target": null,
        "title": null, "source": "typed", "page_url": null, "auto_secret": true,
        "max_file_bytes": null,
    });
    for (k, v) in extra.as_object().unwrap() {
        d[k] = v.clone();
    }
    d.to_string()
}

/// Sends a text paste from the laptop; its id.
async fn laptop_send(
    laptop: &mut Client<InProc, SoftwareSigner>,
    text: &str,
    f: impl FnOnce(&mut PasteDraft),
) -> String {
    let mut d = PasteDraft::new(DraftContent::Text(secret(text)));
    f(&mut d);
    let p = laptop.prepare_paste(d).unwrap();
    laptop.upload_paste(&p).await.unwrap().paste_id.to_b64url()
}

fn entry<'a>(list: &'a Value, id: &str) -> &'a Value {
    list["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["paste_id"] == id)
        .unwrap_or_else(|| panic!("{id} listed"))
}

fn listed(list: &Value, id: &str) -> bool {
    list["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["paste_id"] == id)
}

/// Sends from the extension (prepare + upload, as the offscreen document does); `(prepared, summary)`.
async fn ext_send(
    c: &mut Client<InProc, ExtSigner>,
    ram: &mut PasteRam,
    text: &str,
    extra: Value,
) -> (Value, Value) {
    let d = pastes::draft(&draft_json(extra), SecretBytes::from_slice(text.as_bytes())).unwrap();
    let prepared = json(&pastes::prepare(c, ram, d).unwrap());
    let id = prepared["paste_id"].as_str().unwrap().to_owned();
    let summary = json(&pastes::upload(c, ram, &id).await.unwrap());
    (prepared, summary)
}

#[tokio::test]
async fn standalone_pastes() {
    let app = Arc::new(wa::app_with_extension().await);
    let (mut laptop, v, _item, mut keys) = signup(&app).await;
    let mut s = enrol(&app, &mut keys).await;
    let me = decode_state(&s.device_state()).unwrap().device_id;
    let (c, ram) = s.paste_parts();

    // The extension creates the root; the laptop verifies and uses it.
    let st = json(&pastes::root_status(c).await.unwrap());
    assert_eq!(st["state"], "missing");
    assert_eq!(pastes::ensure_root(c).await.unwrap(), 1);
    let st = json(&pastes::root_status(c).await.unwrap());
    assert_eq!(st["state"], "ready");
    assert_eq!(st["paste_root_epoch"], 1);
    assert_eq!(
        pastes::max_file_bytes(c).await.unwrap(),
        pvault_core::paste::DEFAULT_MAX_FILE_BYTES
    );
    assert_eq!(
        pastes::max_lifetime_s(c).await.unwrap(),
        Some(366 * 24 * 3600),
        "Strict's paste lifetime cap"
    );
    laptop.ensure_paste_root().await.unwrap();
    // Targets and sender names (api §18.5a): this device and the laptop.
    let devs = json(&pastes::devices(c).await.unwrap());
    assert_eq!(devs["device_id"], me.to_b64url());
    let mut names: Vec<&str> = devs["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["Edge", "Laptop"]);

    // From the laptop: a plain text, a Secret one, a one-time one targeted here, an image.
    let plain = laptop_send(&mut laptop, "https://example.test/shared", |_| {}).await;
    let hidden = laptop_send(&mut laptop, "synthetic-secret-value", |d| {
        d.secret = true;
        d.title = Some("Wi-Fi".into());
    })
    .await;
    let once = laptop_send(&mut laptop, "one-time words", |d| {
        d.once = true;
        d.target = Some(me);
    })
    .await;
    let png = tiny_png([1, 2, 3]);
    let image = {
        let d = PasteDraft::new(DraftContent::File {
            name: "../../shot.png".into(),
            mime: "image/png".into(),
            bytes: SecretBytes::from_slice(&png),
            width: Some(1),
            height: Some(1),
        });
        let p = laptop.prepare_paste(d).unwrap();
        laptop.upload_paste(&p).await.unwrap().paste_id.to_b64url()
    };

    let list = json(&pastes::list(c).await.unwrap());
    assert_eq!(list["device_id"], me.to_b64url());
    assert_eq!(list["entries"].as_array().unwrap().len(), 4);
    assert_eq!(pastes::seq(c), list["seq"].as_u64());
    let e = entry(&list, &plain);
    assert_eq!(e["state"], "opened");
    assert_eq!(e["kind"], "text");
    assert_eq!(e["preview"], "https://example.test/shared");
    assert_eq!(e["link"], true);
    assert_eq!(e["secret"], false);
    assert_eq!(e["from_this_device"], false);
    let e = entry(&list, &hidden);
    assert_eq!(e["secret"], true);
    assert_eq!(e["preview"], Value::Null, "Secret: masked");
    assert_eq!(e["link"], false);
    assert_eq!(
        e["title"],
        Value::Null,
        "a Secret paste's title is masked too"
    );
    let e = entry(&list, &once);
    assert_eq!(e["one_time"], true);
    assert_eq!(
        e["state"], "not_opened",
        "one-time pastes are taken on a user action only"
    );
    assert_eq!(e["to_this_device"], true);
    let e = entry(&list, &image);
    assert_eq!(e["kind"], "image");
    assert_eq!(
        e["file_name"], "../../shot.png",
        "shown as sent; the page cleans it to save"
    );
    assert_eq!(e["has_file"], true);
    assert_eq!(e["preview"], Value::Null);

    // Content only on explicit calls; Secret only with reveal.
    let t = json(&pastes::text(c, &plain, false).await.unwrap());
    assert_eq!(t["text"], "https://example.test/shared");
    assert_eq!(
        pastes::text(c, &hidden, false).await.err(),
        Some("reveal_required")
    );
    let t = json(&pastes::text(c, &hidden, true).await.unwrap());
    assert_eq!(t["text"], "synthetic-secret-value");
    assert_eq!(t["secret"], true);
    assert_eq!(
        pastes::text(c, &once, false).await.err(),
        Some("paste_one_time")
    );
    assert_eq!(
        pastes::text(c, &image, false).await.err(),
        Some("paste_not_text")
    );
    assert_eq!(
        pastes::text(c, "!!", false).await.err(),
        Some("bad_paste_id")
    );

    // Take: gone on the server for every device, kept here until lock.
    let taken = json(&pastes::take(c, &once).await.unwrap());
    assert_eq!(taken["taken"], true);
    assert_eq!(taken["preview"], "one-time words");
    assert_eq!(
        json(&pastes::text(c, &once, false).await.unwrap())["text"],
        "one-time words"
    );
    assert!(
        !laptop
            .list_pastes()
            .await
            .unwrap()
            .entries
            .iter()
            .any(|e| e.header.paste_id.to_b64url() == once),
        "taken on one device, gone on the others"
    );

    // The file, decrypted and checked.
    assert_eq!(
        pastes::file(c, &image, false)
            .await
            .unwrap()
            .expose_secret(),
        &png[..]
    );
    assert_eq!(
        pastes::file(c, &plain, false).await.err(),
        Some("paste_not_file")
    );

    // Sending: a text equal to a vault password is marked Secret (one-time, 10 min).
    let (prep, sum) = ext_send(c, ram, "synthetic-pw-1", json!({})).await;
    assert_eq!(prep["auto_secret"], true);
    assert_eq!(prep["one_time"], true);
    assert_eq!(prep["lifetime_ms"], SECRET_LIFETIME_MS);
    assert_eq!(sum["secret"], true);
    assert_eq!(sum["from_this_device"], true);
    assert_eq!(sum["preview"], Value::Null);
    // A chosen lifetime stays; a text that isn't a vault secret stays plain.
    let (prep, sum) = ext_send(
        c,
        ram,
        "hello from the browser",
        json!({"lifetime_ms": 3_600_000, "lifetime_chosen": true, "pinned": true, "title": "Hi"}),
    )
    .await;
    assert_eq!(prep["auto_secret"], false);
    assert_eq!(sum["pinned"], true);
    assert_eq!(sum["title"], "Hi");
    let sent = sum["paste_id"].as_str().unwrap().to_owned();
    let l = laptop.list_pastes().await.unwrap();
    let theirs = l
        .entries
        .iter()
        .find(|e| e.header.paste_id.to_b64url() == sent)
        .unwrap();
    assert_eq!(theirs.header.sender_device_id, me);
    assert!(theirs.header.pinned);
    let theirs = theirs.header.paste_id;
    let opened = laptop.open_paste(theirs).await.unwrap();
    assert_eq!(opened.body.text_value(), Some("hello from the browser"));

    // Steps (review fix M2): a 9 MiB file goes up in parts and comes down in 8 MiB ranges, the
    // session free between the steps; a Secret file's name is masked in its summary.
    let big: Vec<u8> = (0..9 * 1024 * 1024 + 17).map(|i| (i % 251) as u8).collect();
    let d = pastes::draft(
        &draft_json(json!({"file": {"name": "big.bin", "mime": "application/octet-stream"}, "secret": true})),
        SecretBytes::from_slice(&big),
    )
    .unwrap();
    let prep = json(&pastes::prepare(c, ram, d).unwrap());
    let big_id = prep["paste_id"].as_str().unwrap().to_owned();
    let mut steps = 0;
    let summary = loop {
        steps += 1;
        let st = json(&pastes::upload_step(c, ram, &big_id).await.unwrap());
        if st["done"] == true {
            break st["paste"].clone();
        }
        assert!(st["sent"].as_u64().unwrap() < st["total"].as_u64().unwrap());
    };
    assert_eq!(steps, 2, "two parts, the last step completes");
    assert_eq!(summary["file_name"], Value::Null, "masked");
    assert_eq!(summary["size"], big.len());
    assert_eq!(
        pastes::file_step(c, ram, &big_id, false).await.err(),
        Some("reveal_required")
    );
    let mut downs = 0;
    loop {
        downs += 1;
        let st = json(&pastes::file_step(c, ram, &big_id, true).await.unwrap());
        if st["done"] == true {
            break;
        }
    }
    assert_eq!(downs, 2, "two 8 MiB ranges");
    let got = pastes::file_take(c, ram, &big_id).unwrap();
    assert_eq!(got.expose_secret(), &big[..]);
    assert_eq!(
        pastes::file_take(c, ram, &big_id).err(),
        Some("unknown_paste")
    );
    pastes::delete(c, &big_id).await.unwrap();

    // Pin, lifetime, delete.
    let p = json(&pastes::pin(c, &plain, true).await.unwrap());
    assert_eq!(p["pinned"], true);
    let list = json(&pastes::list(c).await.unwrap());
    assert!(
        list["entries"][0]["pinned"] == true && list["entries"][1]["pinned"] == true,
        "pinned first"
    );
    // D90 (2): the test server runs Strict's 366-day cap, so "keep forever" is refused.
    assert!(
        pastes::expiry(c, &plain, None).await.is_err(),
        "keep forever under a cap"
    );
    assert_eq!(
        pastes::expiry(c, &plain, Some(1_000)).await.err(),
        Some("paste_invalid_lifetime")
    );
    let x = json(&pastes::expiry(c, &plain, Some(3_600_000)).await.unwrap());
    assert!(x["expires_at"].as_u64().is_some());
    pastes::delete(c, &plain).await.unwrap();
    let list = json(&pastes::list(c).await.unwrap());
    assert!(!listed(&list, &plain));

    // "Save to vault": a secure note; a Secret paste's note is sensitive (D24).
    let note = json(&pastes::to_note(c, &hidden, v).await.unwrap());
    let item = ItemId::from_b64url(note["item_id"].as_str().unwrap()).unwrap();
    laptop.sync().await.unwrap();
    let (ov, det) = login_details(&laptop, v, item);
    assert!(ov.common.sensitive);
    assert_eq!(ov.common.title, "Wi-Fi");
    assert!(
        matches!(&det.body, DetailsBody::SecureNote(n) if n.body.expose_secret() == "synthetic-secret-value")
    );
    assert_eq!(
        pastes::to_note(c, &image, v).await.err(),
        Some("paste_not_text")
    );

    // The socket's auth message carries the bearer token.
    let auth = json(&pastes::ws_auth_message(c).unwrap());
    assert_eq!(auth["t"], "auth");
    assert!(auth["token"].as_str().unwrap().starts_with("pvs1"));

    // Prepared pastes: dropped on request, at most MAX_PREPARED waiting.
    let d = || pastes::draft(&draft_json(json!({})), SecretBytes::from_slice(b"x")).unwrap();
    let first = json(&pastes::prepare(c, ram, d()).unwrap());
    assert!(pastes::drop_prepared(ram, first["paste_id"].as_str().unwrap()).unwrap());
    for _ in 0..pastes::MAX_PREPARED {
        pastes::prepare(c, ram, d()).unwrap();
    }
    assert_eq!(
        pastes::prepare(c, ram, d()).err(),
        Some("too_many_prepared")
    );
    assert_eq!(
        pastes::upload(c, ram, &plain).await.err(),
        Some("unknown_paste")
    );

    // A file above the server's limit is refused before it is sealed.
    let big =
        json!({"file": {"name": "a.bin", "mime": "application/octet-stream"}, "max_file_bytes": 4});
    let d = pastes::draft(&draft_json(big), SecretBytes::from_slice(&[0; 5])).unwrap();
    assert_eq!(
        pastes::prepare(c, &mut PasteRam::default(), d).err(),
        Some("paste_file_too_large")
    );

    // A reset: a new root, every older paste gone, the sealed ones dropped.
    assert_eq!(pastes::reset_root(c, ram).await.unwrap(), 2);
    let list = json(&pastes::list(c).await.unwrap());
    assert!(
        list["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["taken"] == true),
        "only this session's taken paste is left (RAM)"
    );
    assert_eq!(
        json(&pastes::root_status(c).await.unwrap())["paste_root_epoch"],
        2
    );
    let stored = decode_state(&s.device_state()).unwrap();
    assert_eq!(
        stored.verifier.paste_root_epoch,
        Some(2),
        "HWM in the device state"
    );
    s.lock().await;
}
