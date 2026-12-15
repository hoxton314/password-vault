//! ctap-spike: settles client-platforms OPEN B-3 (`authenticator` vs `libfido2`) with real keys.
//!
//! Every ceremony is run against a *local* webauthn-rs relying party configured like
//! pvault-server (never the live server). Output on stdout is a non-secret report; the PIN is
//! read from the terminal without echo and never printed or logged.

mod backend;
#[cfg(feature = "authenticator")]
mod be_authenticator;
#[cfg(feature = "libfido2")]
mod be_fido2;
mod rp;
// The server's own D58 allowlist and pinned roots, compiled in unchanged.
#[allow(dead_code)]
#[path = "../../../crates/pvault-server/src/webauthn/yubikey.rs"]
mod yubikey;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ciborium::Value as Cbor;
use serde_json::{Value, json};
use webauthn_rs::prelude::{
    AttestedPasskey, AuthenticatorAttachment, PublicKeyCredential, RegisterPublicKeyCredential,
    Uuid,
};

use backend::{AssertReq, Backend, MakeCredReq, SpikeError};
use rp::AuthData;

const USAGE: &str = "\
ctap-spike <command> [options]

  info     [--lib authenticator|libfido2]          list keys, getInfo, PIN retries (no touch, no PIN)
  register  --lib L [--cred-protect 1|2|3] [--out FILE]
                                                   makeCredential (PIN + touch), verify locally,
                                                   save the public credential (default cred-<lib>.json)
  assert    --lib L <cred file>                    getAssertion with UV (PIN + touch), verify locally
  touch     --lib L <cred file>                    getAssertion with UP only (touch, no PIN): the D46
                                                   approval-touch candidate

  common: --device /dev/hidrawN (libfido2 only; needed with two keys)
          --timeout SECONDS (authenticator only; default 30)
";

struct Opts {
    cmd: String,
    lib: Option<String>,
    device: Option<String>,
    timeout_s: u64,
    cred_protect: u8,
    out: Option<PathBuf>,
    file: Option<PathBuf>,
}

fn parse_args() -> Result<Opts, String> {
    let mut a = std::env::args().skip(1);
    let cmd = a.next().ok_or("missing command")?;
    let mut o = Opts {
        cmd,
        lib: None,
        device: None,
        timeout_s: 30,
        cred_protect: 3,
        out: None,
        file: None,
    };
    while let Some(x) = a.next() {
        let mut val = || a.next().ok_or(format!("{x} needs a value"));
        match x.as_str() {
            "--lib" => o.lib = Some(val()?),
            "--device" => o.device = Some(val()?),
            "--timeout" => o.timeout_s = val()?.parse().map_err(|_| "bad --timeout")?,
            "--cred-protect" => {
                o.cred_protect = val()?.parse().map_err(|_| "bad --cred-protect")?;
                if !(1..=3).contains(&o.cred_protect) {
                    return Err("--cred-protect is 1, 2 or 3".into());
                }
            }
            "--out" => o.out = Some(val()?.into()),
            "-h" | "--help" => return Err(String::new()),
            s if !s.starts_with("--") && o.file.is_none() => o.file = Some(s.into()),
            s => return Err(format!("unknown argument {s}")),
        }
    }
    Ok(o)
}

fn backends(o: &Opts) -> Result<Vec<Box<dyn Backend>>, String> {
    let mut v: Vec<Box<dyn Backend>> = Vec::new();
    let want = |n: &str| o.lib.as_deref().is_none_or(|l| l == n);
    #[cfg(feature = "authenticator")]
    if want("authenticator") {
        v.push(Box::new(be_authenticator::AuthRs {
            timeout_ms: o.timeout_s * 1000,
        }));
    }
    #[cfg(feature = "libfido2")]
    if want("libfido2") {
        v.push(Box::new(be_fido2::Fido2 {
            device: o.device.clone(),
        }));
    }
    if v.is_empty() {
        return Err(format!(
            "backend {:?} not compiled in (features: authenticator={}, libfido2={})",
            o.lib,
            cfg!(feature = "authenticator"),
            cfg!(feature = "libfido2")
        ));
    }
    let _ = want;
    Ok(v)
}

fn main() -> ExitCode {
    let o = match parse_args() {
        Ok(o) => o,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("error: {e}\n");
            }
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let bs = match backends(&o) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    println!(
        "ctap-spike {} | RP ID {} | origin label {}",
        env!("CARGO_PKG_VERSION"),
        rp::RP_ID,
        rp::LINUX_ORIGIN
    );
    let need_one = o.cmd != "info";
    if need_one && bs.len() != 1 {
        eprintln!("error: {} needs --lib authenticator|libfido2", o.cmd);
        return ExitCode::from(2);
    }
    let mut ok = true;
    for b in &bs {
        println!("\n=== {} / {} ===", o.cmd, b.name());
        let r = match o.cmd.as_str() {
            "info" => b
                .info()
                .map(|()| println!("RESULT: OK"))
                .map_err(|e| e.to_string()),
            "register" => register(b.as_ref(), &o),
            "assert" => assert(b.as_ref(), &o, true),
            "touch" => assert(b.as_ref(), &o, false),
            c => Err(format!("unknown command {c}")),
        };
        if let Err(e) = r {
            println!("RESULT: FAILED: {e}");
            ok = false;
        }
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn lib_err(e: SpikeError) -> String {
    format!("library error: {e}")
}

fn s<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = v;
    for p in path {
        cur = cur.get(p)?;
    }
    cur.as_str()
}

fn register(b: &dyn Backend, o: &Opts) -> Result<(), String> {
    let wa = rp::webauthn();
    let seed = rp::sha256(format!("{:?}", std::time::SystemTime::now()).as_bytes());
    let user = Uuid::from_slice(&seed[..16]).map_err(|e| e.to_string())?;
    let (ccr, state) = wa
        .start_attested_passkey_registration(
            user,
            "ctap-spike",
            "ctap-spike",
            None,
            rp::ca_list(),
            Some(AuthenticatorAttachment::CrossPlatform),
        )
        .map_err(|e| format!("start_attested_passkey_registration: {e:?}"))?;
    let v = serde_json::to_value(&ccr).map_err(|e| e.to_string())?;
    let opts = &v["publicKey"];
    println!(
        "server options: attestation={} userVerification={} residentKey={} attachment={} extensions={}",
        opts["attestation"],
        opts["authenticatorSelection"]["userVerification"],
        opts["authenticatorSelection"]["residentKey"],
        opts["authenticatorSelection"]["authenticatorAttachment"],
        opts["extensions"]
    );
    let challenge = s(opts, &["challenge"]).ok_or("no challenge")?;
    let cdj = rp::client_data("webauthn.create", challenge, rp::LINUX_ORIGIN);
    let algs = opts["pubKeyCredParams"]
        .as_array()
        .map(|a| a.iter().filter_map(|p| p["alg"].as_i64()).collect())
        .unwrap_or_default();
    let exclude = opts["excludeCredentials"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|c| c["id"].as_str().and_then(|i| rp::unb64(i).ok()))
                .collect()
        })
        .unwrap_or_default();
    let req = MakeCredReq {
        client_data_hash: rp::sha256(&cdj),
        rp_id: s(opts, &["rp", "id"]).ok_or("no rp.id")?.to_owned(),
        rp_name: s(opts, &["rp", "name"]).unwrap_or(rp::RP_NAME).to_owned(),
        user_id: rp::unb64(s(opts, &["user", "id"]).ok_or("no user.id")?)?,
        user_name: s(opts, &["user", "name"])
            .unwrap_or("ctap-spike")
            .to_owned(),
        user_display: s(opts, &["user", "displayName"])
            .unwrap_or("ctap-spike")
            .to_owned(),
        algs,
        exclude,
        cred_protect: o.cred_protect,
        rk: false,
    };
    println!(
        "client request: credProtect={} rk=false uv=PIN clientDataJSON.origin={}",
        o.cred_protect,
        rp::LINUX_ORIGIN
    );

    let att_obj = b.make_credential(&req).map_err(lib_err)?;

    // Pull authData and attStmt out of the attestationObject for the report.
    let obj: Cbor =
        ciborium::from_reader(att_obj.as_slice()).map_err(|e| format!("attObj: {e}"))?;
    let field = |k: &str| match &obj {
        Cbor::Map(m) => m
            .iter()
            .find(|(kk, _)| matches!(kk, Cbor::Text(t) if t == k))
            .map(|(_, v)| v.clone()),
        _ => None,
    };
    let auth_raw = match field("authData") {
        Some(Cbor::Bytes(b)) => b,
        _ => return Err("attestationObject has no authData".into()),
    };
    let fmt = match field("fmt") {
        Some(Cbor::Text(t)) => t,
        _ => "?".into(),
    };
    let x5c = match field("attStmt") {
        Some(Cbor::Map(m)) => m
            .iter()
            .find(|(k, _)| matches!(k, Cbor::Text(t) if t == "x5c"))
            .and_then(|(_, v)| v.as_array().map(Vec::len))
            .unwrap_or(0),
        _ => 0,
    };
    let ad = AuthData::parse(&auth_raw)?;
    let cred_id = ad.cred_id.clone().ok_or("no attested credential data")?;
    println!(
        "authData: rpIdHash ok={} {}",
        ad.rp_id_hash_ok,
        ad.flags_text()
    );
    println!(
        "authData: counter={} aaguid={} extensions={:?} credProtect returned={}",
        ad.counter,
        ad.aaguid.as_deref().unwrap_or("-"),
        ad.extension_keys(),
        ad.cred_protect().unwrap_or_else(|| "NONE".into())
    );
    println!("attestation: fmt={fmt} x5c certificates={x5c}");
    println!(
        "credential id: {} bytes, fingerprint {}",
        cred_id.len(),
        rp::fingerprint(&cred_id)
    );

    let resp: RegisterPublicKeyCredential = serde_json::from_value(json!({
        "id": rp::b64(&cred_id),
        "rawId": rp::b64(&cred_id),
        "type": "public-key",
        "response": {
            "attestationObject": rp::b64(&att_obj),
            "clientDataJSON": rp::b64(&cdj),
            "transports": ["usb"],
        },
        "clientExtensionResults": {},
    }))
    .map_err(|e| format!("building RegisterPublicKeyCredential: {e}"))?;

    let passkey = wa
        .finish_attested_passkey_registration(&resp, &state)
        .map_err(|e| format!("webauthn-rs finish_attested_passkey_registration REFUSED: {e:?}"))?;
    println!("webauthn-rs: registration VERIFIED (UV required, BE refused, attestation chain)");
    let origin_ok = cdj_origin(&cdj) == rp::LINUX_ORIGIN;
    println!(
        "D38 origin check (linux/cli -> {}): {}",
        rp::LINUX_ORIGIN,
        ok_text(origin_ok)
    );
    let aaguid = rp::attested_aaguid(&passkey).map(|u| u.hyphenated().to_string());
    let model = aaguid.as_deref().and_then(yubikey::model);
    println!(
        "attested AAGUID {} -> D58 allowlist: {}",
        aaguid.as_deref().unwrap_or("NONE"),
        model.map_or("NOT LISTED (server would refuse)".to_string(), |m| format!(
            "{} (MDS firmware {})",
            m.description, m.firmware
        ))
    );
    println!(
        "attestation verified by pinned cert(s): {:?}",
        rp::verifying_roots(&passkey)
    );

    let out = o
        .out
        .clone()
        .unwrap_or_else(|| format!("cred-{}.json", b.name()).into());
    let file = json!({
        "note": "public credential only (no secret); ctap-spike",
        "registered_with": b.name(),
        "rp_id": rp::RP_ID,
        "origin": rp::LINUX_ORIGIN,
        "cred_protect_requested": o.cred_protect,
        "credential_id": rp::b64(&cred_id),
        "fingerprint": rp::fingerprint(&cred_id),
        "passkey": passkey,
    });
    write_json(&out, &file)?;
    println!("RESULT: OK, saved {}", out.display());
    Ok(())
}

fn cdj_origin(cdj: &[u8]) -> String {
    serde_json::from_slice::<Value>(cdj)
        .ok()
        .and_then(|v| v["origin"].as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn ok_text(b: bool) -> &'static str {
    if b { "ok" } else { "MISMATCH" }
}

fn write_json(p: &Path, v: &Value) -> Result<(), String> {
    let s = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    std::fs::write(p, s + "\n").map_err(|e| format!("write {}: {e}", p.display()))
}

fn assert(b: &dyn Backend, o: &Opts, uv: bool) -> Result<(), String> {
    let path = o.file.clone().ok_or("missing <cred file>")?;
    let mut file: Value = serde_json::from_slice(
        &std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?,
    )
    .map_err(|e| format!("parse {}: {e}", path.display()))?;
    let mut passkey: AttestedPasskey =
        serde_json::from_value(file["passkey"].clone()).map_err(|e| format!("passkey: {e}"))?;
    println!(
        "credential {} (registered with {}, credProtect requested {})",
        file["fingerprint"].as_str().unwrap_or("?"),
        file["registered_with"].as_str().unwrap_or("?"),
        file["cred_protect_requested"]
    );
    let wa = rp::webauthn();
    let (rcr, state) = wa
        .start_attested_passkey_authentication(std::slice::from_ref(&passkey))
        .map_err(|e| format!("start_attested_passkey_authentication: {e:?}"))?;
    let v = serde_json::to_value(&rcr).map_err(|e| e.to_string())?;
    let opts = &v["publicKey"];
    println!(
        "server options: userVerification={} extensions={}",
        opts["userVerification"], opts["extensions"]
    );
    let challenge = s(opts, &["challenge"]).ok_or("no challenge")?;
    let cdj = rp::client_data("webauthn.get", challenge, rp::LINUX_ORIGIN);
    let allow = opts["allowCredentials"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|c| c["id"].as_str().and_then(|i| rp::unb64(i).ok()))
                .collect()
        })
        .unwrap_or_default();
    let req = AssertReq {
        client_data_hash: rp::sha256(&cdj),
        rp_id: s(opts, &["rpId"]).ok_or("no rpId")?.to_owned(),
        allow,
        uv,
    };
    println!(
        "client request: {} with the credential id in allowCredentials",
        if uv {
            "UV via PIN + UP"
        } else {
            "UP only (no PIN, no uv option)"
        }
    );
    let out = match b.get_assertion(&req) {
        Ok(a) => a,
        Err(e) if !uv => {
            println!("touch-only getAssertion did NOT return an assertion");
            return Err(lib_err(e));
        }
        Err(e) => return Err(lib_err(e)),
    };
    let ad = AuthData::parse(&out.auth_data)?;
    println!(
        "authData: rpIdHash ok={} {}",
        ad.rp_id_hash_ok,
        ad.flags_text()
    );
    println!(
        "authData: counter={} extensions={:?}; credential {}; userHandle {}",
        ad.counter,
        ad.extension_keys(),
        rp::fingerprint(&out.credential_id),
        if out.user_handle.is_some() {
            "present"
        } else {
            "absent"
        }
    );
    let resp: PublicKeyCredential = serde_json::from_value(json!({
        "id": rp::b64(&out.credential_id),
        "rawId": rp::b64(&out.credential_id),
        "type": "public-key",
        "response": {
            "authenticatorData": rp::b64(&out.auth_data),
            "clientDataJSON": rp::b64(&cdj),
            "signature": rp::b64(&out.signature),
            "userHandle": out.user_handle.as_deref().map(rp::b64),
        },
        "clientExtensionResults": {},
    }))
    .map_err(|e| format!("building PublicKeyCredential: {e}"))?;
    match wa.finish_attested_passkey_authentication(&resp, &state) {
        Ok(r) => {
            println!(
                "webauthn-rs: assertion VERIFIED (signature, UV required): counter={} user_verified={}",
                r.counter(),
                r.user_verified()
            );
            if passkey.update_credential(&r).is_some() {
                file["passkey"] = serde_json::to_value(&passkey).map_err(|e| e.to_string())?;
                write_json(&path, &file)?;
            }
            println!("RESULT: OK");
            Ok(())
        }
        Err(e) if !uv => {
            println!(
                "webauthn-rs (UV required, as the server) refuses it: {e:?} -- expected for a touch; \
                 a D46 approval would verify the signature locally instead"
            );
            println!("RESULT: OK (the key DID sign with UP only)");
            Ok(())
        }
        Err(e) => Err(format!(
            "webauthn-rs finish_attested_passkey_authentication REFUSED: {e:?}"
        )),
    }
}
