//! The install policy for the extension and the web viewer (install-policy.md, api.md §21.3):
//! the compiled anchors, the approval-code format and the server pin. Bindings only.

use wasm_bindgen::prelude::*;

/// The policy of this build alone (its compiled anchors, install-policy.md §1), as JSON:
/// `{allow_keyless, mp_min_bits, mp_max_age_s, idle_lock_s, clipboard_clear_s, paste, passkeys,
/// fill_cards_ids, client_anchor_sha256}`.
#[wasm_bindgen(js_name = compiledPolicyJson)]
pub fn compiled_policy_json() -> String {
    let c = pvault_core::policy::COMPILED;
    format!(
        "{{\"allow_keyless\":{},\"mp_min_bits\":{},\"mp_max_age_s\":{},\"idle_lock_s\":{},\
         \"clipboard_clear_s\":{},\"paste\":{},\"passkeys\":{},\"fill_cards_ids\":{},\
         \"client_anchor_sha256\":\"{}\"}}",
        c.allow_keyless,
        c.mp_min_bits,
        c.mp_max_age_s,
        c.idle_lock_s,
        c.clipboard_clear_s,
        c.paste,
        c.passkeys,
        c.fill_cards_ids,
        c.anchor_sha256_hex()
    )
}

/// Normalises a typed approval code to its 8 canonical characters (Crockford: case, `I`/`L` → 1,
/// `O` → 0, spaces and hyphens dropped). Error: `approval_code_malformed`.
#[wasm_bindgen(js_name = approvalCodeNormalise)]
pub fn approval_code_normalise(typed: &str) -> Result<String, JsError> {
    pvault_core::device::ApprovalCode::parse(typed)
        .map(|c| c.as_str().to_owned())
        .map_err(|e| JsError::new(e.code()))
}

/// Whether this build pins the server's addresses (api.md §21.3). The extension's `ip` check runs
/// only then; without a pin it relies on Web PKI and says so in its about page.
#[wasm_bindgen(js_name = serverPinned)]
pub fn server_pinned() -> bool {
    pvault_core::deployment::PINNED
}

/// The pinned addresses as strings (IPv4 first), empty without a pin.
#[wasm_bindgen(js_name = serverAddresses)]
pub fn server_addresses() -> Vec<String> {
    let mut out = Vec::new();
    if let Some(o) = pvault_core::deployment::SERVER_IPV4 {
        out.push(std::net::Ipv4Addr::from(o).to_string());
    }
    if let Some(s) = pvault_core::deployment::SERVER_IPV6 {
        out.push(std::net::Ipv6Addr::from(s).to_string());
    }
    out
}

/// The route check of this build: `tailscale`, `vpn:<interface>` or `none`.
#[wasm_bindgen(js_name = routeCheck)]
pub fn route_check() -> String {
    pvault_core::deployment::ROUTE_CHECK.to_profile_value()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_json_parses() {
        let j = compiled_policy_json();
        assert!(
            j.starts_with("{\"allow_keyless\":") && j.ends_with("\"}"),
            "{j}"
        );
        assert!(j.contains(&pvault_core::policy::COMPILED.anchor_sha256_hex()));
        assert_eq!(server_addresses().is_empty(), !server_pinned());
    }
}
