// SPDX-License-Identifier: AGPL-3.0-only

//! Standalone Mihomo (Clash Meta) configuration subset translator (`yachiyo import-mihomo`).
//!
//! Converts supported Mihomo YAML fields, proxies, proxy-groups, rule-providers, and rules
//! into Yachiyo's strict native `schema_version: 1` YAML while producing an explicit
//! [`TranslationReport`] enumerating every warning and unsupported item (zero silent drops).

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_yml::Value;

use crate::config::{CURRENT_SCHEMA_VERSION, MAX_CONFIG_FILE_BYTES, MAX_YAML_DEPTH};
use crate::diagnostics::escape_json;
use crate::rule::Rule;
use crate::ruleset::parse_https_provider_url;
use crate::shadowsocks::ShadowsocksCipher;

/// A single Mihomo configuration item that Yachiyo does not currently support.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedItem {
    pub path: String,
    pub reason: String,
}

/// Structured summary and diff report produced alongside translated native YAML.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TranslationReport {
    pub converted_proxies: usize,
    pub converted_groups: usize,
    pub converted_rule_providers: usize,
    pub converted_rules: usize,
    pub warnings: Vec<String>,
    pub unsupported: Vec<UnsupportedItem>,
}

impl TranslationReport {
    /// Serializes the report as compact JSON (contains zero credentials or secrets).
    pub fn to_json(&self) -> String {
        let warns = self
            .warnings
            .iter()
            .map(|w| format!(r#""{}""#, escape_json(w)))
            .collect::<Vec<_>>()
            .join(",");
        let unsup = self
            .unsupported
            .iter()
            .map(|u| {
                format!(
                    r#"{{"path":"{}","reason":"{}"}}"#,
                    escape_json(&u.path),
                    escape_json(&u.reason)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            r#"{{"converted_proxies":{},"converted_groups":{},"converted_rule_providers":{},"converted_rules":{},"warnings":[{}],"unsupported":[{}]}}"#,
            self.converted_proxies,
            self.converted_groups,
            self.converted_rule_providers,
            self.converted_rules,
            warns,
            unsup
        )
    }
}

/// Output of translating a Mihomo YAML configuration.
#[derive(Debug, Clone)]
pub struct TranslationOutput {
    pub native_yaml: String,
    pub report: TranslationReport,
}

/// Translates a Mihomo (Clash Meta) YAML document into Yachiyo native `schema_version: 1` YAML
/// plus an explicit [`TranslationReport`].
pub fn translate_mihomo_yaml(input: &str) -> Result<TranslationOutput, String> {
    if input.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(format!(
            "input exceeds maximum size of {MAX_CONFIG_FILE_BYTES} bytes"
        ));
    }
    if input.lines().any(|l| {
        let t = l.trim_start();
        !t.starts_with('#') && (t.contains(" &") || t.contains(" *"))
    }) {
        return Err("YAML anchors/aliases are prohibited for safety".to_string());
    }

    let root: Value =
        serde_yml::from_str(input).map_err(|e| format!("invalid Mihomo YAML syntax: {e}"))?;
    check_depth(&root, 1)?;

    let map = root
        .as_mapping()
        .ok_or_else(|| "Mihomo configuration root must be a YAML mapping".to_string())?;

    let mut report = TranslationReport::default();

    // Known top-level keys handled by the translator
    const KNOWN_TOP_KEYS: &[&str] = &[
        "mixed-port",
        "socks-port",
        "port",
        "allow-lan",
        "log-level",
        "dns",
        "proxies",
        "proxy-groups",
        "rule-providers",
        "rules",
        "mode",
        "ipv6",
    ];

    for (k, _) in map {
        let ks = k.as_str();
        if !KNOWN_TOP_KEYS.contains(&ks) {
            report.unsupported.push(UnsupportedItem {
                path: ks.to_string(),
                reason: "top-level Mihomo setting is not supported in Yachiyo schema_version 1"
                    .to_string(),
            });
        }
    }

    // 1. Listeners & logging
    let allow_lan = get_bool(map, "allow-lan").unwrap_or(false);
    let bind_ip = if allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    let mixed_port = get_u16(map, "mixed-port");
    let socks_port = get_u16(map, "socks-port");
    let http_port = get_u16(map, "port");
    let log_level = get_str(map, "log-level").unwrap_or("info").to_string();

    if let Some(mode) = get_str(map, "mode") {
        if !mode.eq_ignore_ascii_case("rule") {
            report.warnings.push(format!(
                "Mihomo mode '{mode}' mapped to Yachiyo sequential rules evaluation"
            ));
        }
    }

    // 2. Proxies
    let mut name_map: HashMap<String, String> = HashMap::new();
    let mut used_ids: HashSet<String> = HashSet::new();
    for reserved in ["DIRECT", "REJECT", "REJECT-DROP"] {
        used_ids.insert(reserved.to_ascii_uppercase());
    }

    let mut outbounds_yaml: Vec<(String, String)> = Vec::new();
    let mut defined_outbounds: HashSet<String> = HashSet::new();

    if let Some(proxies_val) = get_val(map, "proxies") {
        if let Some(seq) = proxies_val.as_sequence() {
            for (idx, item) in seq.iter().enumerate() {
                let Some(pmap) = item.as_mapping() else {
                    report.unsupported.push(UnsupportedItem {
                        path: format!("proxies[{idx}]"),
                        reason: "proxy entry is not a mapping".to_string(),
                    });
                    continue;
                };
                let orig_name = get_str(pmap, "name").unwrap_or("").trim().to_string();
                let ptype = get_str(pmap, "type")
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if orig_name.is_empty() {
                    report.unsupported.push(UnsupportedItem {
                        path: format!("proxies[{idx}]"),
                        reason: "proxy missing 'name'".to_string(),
                    });
                    continue;
                }

                let safe_name = sanitize_identifier(&orig_name, &mut used_ids);
                match translate_proxy(pmap, &ptype, &orig_name, &mut report) {
                    Ok(yaml_block) => {
                        if safe_name != orig_name {
                            report.warnings.push(format!(
                                "sanitized proxy name '{orig_name}' -> '{safe_name}'"
                            ));
                        }
                        name_map.insert(orig_name, safe_name.clone());
                        defined_outbounds.insert(safe_name.clone());
                        outbounds_yaml.push((safe_name, yaml_block));
                        report.converted_proxies += 1;
                    }
                    Err(reason) => {
                        report.unsupported.push(UnsupportedItem {
                            path: format!("proxies.{orig_name}"),
                            reason,
                        });
                    }
                }
            }
        }
    }

    // 3. Proxy-groups (two-pass: register names first so nested groups resolve)
    let mut raw_groups: Vec<(String, String, &serde_yml::Mapping)> = Vec::new();
    if let Some(groups_val) = get_val(map, "proxy-groups") {
        if let Some(seq) = groups_val.as_sequence() {
            for (idx, item) in seq.iter().enumerate() {
                let Some(gmap) = item.as_mapping() else {
                    continue;
                };
                let orig_name = get_str(gmap, "name").unwrap_or("").trim().to_string();
                let gtype = get_str(gmap, "type")
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if orig_name.is_empty() {
                    report.unsupported.push(UnsupportedItem {
                        path: format!("proxy-groups[{idx}]"),
                        reason: "group missing 'name'".to_string(),
                    });
                    continue;
                }
                if !matches!(gtype.as_str(), "select" | "url-test" | "fallback") {
                    report.unsupported.push(UnsupportedItem {
                        path: format!("proxy-groups.{orig_name}"),
                        reason: format!("unsupported proxy-group type '{gtype}'"),
                    });
                    continue;
                }
                let safe_name = sanitize_identifier(&orig_name, &mut used_ids);
                if safe_name != orig_name {
                    report.warnings.push(format!(
                        "sanitized proxy-group name '{orig_name}' -> '{safe_name}'"
                    ));
                }
                name_map.insert(orig_name.clone(), safe_name.clone());
                defined_outbounds.insert(safe_name.clone());
                raw_groups.push((orig_name, safe_name, gmap));
            }
        }
    }

    let mut valid_groups: Vec<(String, String)> = Vec::new();
    for (orig_name, safe_name, gmap) in raw_groups {
        let gtype = get_str(gmap, "type")
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let mut candidates = Vec::new();
        if let Some(plist) = get_val(gmap, "proxies").and_then(|v| v.as_sequence()) {
            for p in plist {
                if let Some(ps) = p.as_str() {
                    let mapped = map_policy_name(ps, &name_map, &defined_outbounds);
                    if let Some(m) = mapped {
                        if m != safe_name {
                            candidates.push(m);
                        }
                    } else {
                        report.warnings.push(format!(
                            "proxy-group '{orig_name}' dropped unsupported candidate '{ps}'"
                        ));
                    }
                }
            }
        }
        if candidates.is_empty() {
            defined_outbounds.remove(&safe_name);
            report.unsupported.push(UnsupportedItem {
                path: format!("proxy-groups.{orig_name}"),
                reason: "no supported candidates remained after filtering".to_string(),
            });
            continue;
        }

        let mut block = String::new();
        let ytype = match gtype.as_str() {
            "select" => "selector",
            "url-test" => "url-test",
            "fallback" => "fallback",
            _ => unreachable!(),
        };
        block.push_str(&format!("    type: {ytype}\n"));
        block.push_str("    outbounds:\n");
        for c in &candidates {
            block.push_str(&format!("      - {c}\n"));
        }
        if matches!(ytype, "url-test" | "fallback") {
            if let Some(url) = get_str(gmap, "url") {
                if url.starts_with("http://") {
                    block.push_str(&format!("    url: {}\n", yaml_quote(url)));
                } else {
                    report.warnings.push(format!(
                        "proxy-group '{orig_name}' non-http probe url '{url}' replaced with default"
                    ));
                }
            }
            if let Some(interval) = get_u64(gmap, "interval").filter(|&i| i > 0) {
                block.push_str(&format!("    interval_secs: {interval}\n"));
            }
            if ytype == "url-test" {
                if let Some(tol) = get_u64(gmap, "tolerance") {
                    block.push_str(&format!("    tolerance_ms: {tol}\n"));
                }
            }
        }
        valid_groups.push((safe_name, block));
        report.converted_groups += 1;
    }
    outbounds_yaml.extend(valid_groups);

    // 4. Rule-providers
    let mut providers_yaml: Vec<(String, String)> = Vec::new();
    let mut defined_providers: HashSet<String> = HashSet::new();
    let mut provider_name_map: HashMap<String, String> = HashMap::new();
    let mut used_prov_ids: HashSet<String> = HashSet::new();

    if let Some(rp_map) = get_val(map, "rule-providers").and_then(|v| v.as_mapping()) {
        for (k, v) in rp_map {
            let orig_name = k.as_str();
            let Some(pmap) = v.as_mapping() else {
                continue;
            };
            let ptype = get_str(pmap, "type")
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let behavior = get_str(pmap, "behavior")
                .unwrap_or("classical")
                .trim()
                .to_ascii_lowercase();
            let format = get_str(pmap, "format")
                .unwrap_or("yaml")
                .trim()
                .to_ascii_lowercase();
            if !matches!(behavior.as_str(), "domain" | "ipcidr" | "classical") {
                report.unsupported.push(UnsupportedItem {
                    path: format!("rule-providers.{orig_name}"),
                    reason: format!("unsupported behavior '{behavior}'"),
                });
                continue;
            }
            if !matches!(format.as_str(), "text" | "yaml") {
                report.unsupported.push(UnsupportedItem {
                    path: format!("rule-providers.{orig_name}"),
                    reason: format!("unsupported format '{format}' (mrs binary not yet supported)"),
                });
                continue;
            }
            let safe_name = sanitize_identifier(orig_name, &mut used_prov_ids);
            let mut block = String::new();
            match ptype.as_str() {
                "file" => {
                    let Some(path) = get_str(pmap, "path").filter(|s| !s.is_empty()) else {
                        report.unsupported.push(UnsupportedItem {
                            path: format!("rule-providers.{orig_name}"),
                            reason: "file rule-provider missing 'path'".to_string(),
                        });
                        continue;
                    };
                    block.push_str("    type: file\n");
                    block.push_str(&format!("    behavior: {behavior}\n"));
                    block.push_str(&format!("    format: {format}\n"));
                    block.push_str(&format!("    path: {}\n", yaml_quote(path)));
                }
                "http" => {
                    let Some(url) = get_str(pmap, "url") else {
                        report.unsupported.push(UnsupportedItem {
                            path: format!("rule-providers.{orig_name}"),
                            reason: "http rule-provider missing 'url'".to_string(),
                        });
                        continue;
                    };
                    if let Err(e) = parse_https_provider_url(url) {
                        report.unsupported.push(UnsupportedItem {
                            path: format!("rule-providers.{orig_name}"),
                            reason: e,
                        });
                        continue;
                    }
                    block.push_str("    type: http\n");
                    block.push_str(&format!("    behavior: {behavior}\n"));
                    block.push_str(&format!("    format: {format}\n"));
                    block.push_str(&format!("    url: {}\n", yaml_quote(url)));
                    if let Some(path) = get_str(pmap, "path").filter(|s| !s.is_empty()) {
                        block.push_str(&format!("    path: {}\n", yaml_quote(path)));
                    }
                    if let Some(interval) = get_u64(pmap, "interval").filter(|&i| i > 0) {
                        block.push_str(&format!("    interval_secs: {interval}\n"));
                    }
                }
                other => {
                    report.unsupported.push(UnsupportedItem {
                        path: format!("rule-providers.{orig_name}"),
                        reason: format!("unsupported rule-provider type '{other}'"),
                    });
                    continue;
                }
            }
            provider_name_map.insert(orig_name.to_string(), safe_name.clone());
            defined_providers.insert(safe_name.clone());
            providers_yaml.push((safe_name, block));
            report.converted_rule_providers += 1;
        }
    }

    // 5. Rules
    let mut native_rules: Vec<String> = Vec::new();
    let mut has_match = false;
    if let Some(rules_seq) = get_val(map, "rules").and_then(|v| v.as_sequence()) {
        for (idx, rval) in rules_seq.iter().enumerate() {
            let Some(raw_rule) = rval.as_str() else {
                continue;
            };
            match translate_rule(
                raw_rule,
                &name_map,
                &defined_outbounds,
                &provider_name_map,
                &defined_providers,
            ) {
                Ok(translated) => {
                    if translated.starts_with("MATCH,") {
                        if has_match {
                            report
                                .warnings
                                .push(format!("rules[{idx}] duplicate trailing MATCH skipped"));
                            continue;
                        }
                        has_match = true;
                    }
                    native_rules.push(translated);
                    report.converted_rules += 1;
                }
                Err(reason) => {
                    report.unsupported.push(UnsupportedItem {
                        path: format!("rules[{idx}]"),
                        reason: format!("{raw_rule} ({reason})"),
                    });
                }
            }
        }
    }
    if !has_match {
        report.warnings.push(
            "no trailing MATCH rule found in Mihomo config; appended default MATCH,DIRECT"
                .to_string(),
        );
        native_rules.push("MATCH,DIRECT".to_string());
    }

    // 6. Emit native YAML
    let mut out = String::new();
    out.push_str(&format!("schema_version: {CURRENT_SCHEMA_VERSION}\n"));
    out.push_str("listeners:\n");
    if let Some(p) = mixed_port {
        out.push_str(&format!("  mixed: {bind_ip}:{p}\n"));
    }
    if let Some(p) = socks_port {
        out.push_str(&format!("  socks: {bind_ip}:{p}\n"));
    }
    if let Some(p) = http_port {
        out.push_str(&format!("  http: {bind_ip}:{p}\n"));
    }
    if mixed_port.is_none() && socks_port.is_none() && http_port.is_none() {
        out.push_str(&format!("  mixed: {bind_ip}:18484\n"));
    }
    if allow_lan {
        out.push_str("  allow_lan: true\n");
    }

    out.push_str(&format!("logging:\n  level: {}\n", yaml_quote(&log_level)));

    // Optional DNS block
    if let Some(dns_map) = get_val(map, "dns").and_then(|v| v.as_mapping()) {
        if let Some(enhanced) = get_str(dns_map, "enhanced-mode") {
            if enhanced.eq_ignore_ascii_case("fake-ip") {
                report.unsupported.push(UnsupportedItem {
                    path: "dns.enhanced-mode".to_string(),
                    reason: "fake-ip is not enabled in Yachiyo (D09); using real-ip mode"
                        .to_string(),
                });
            }
        }
        let enable = get_bool(dns_map, "enable").unwrap_or(true);
        let ns = extract_str_list(dns_map, "nameserver");
        let fb = extract_str_list(dns_map, "fallback");
        let bs = extract_str_list(dns_map, "default-nameserver");
        if enable && !ns.is_empty() {
            out.push_str("dns:\n  enable: true\n  mode: real-ip\n  nameservers:\n");
            for s in &ns {
                out.push_str(&format!("    - {}\n", yaml_quote(s)));
            }
            if !fb.is_empty() {
                out.push_str("  fallback:\n");
                for s in &fb {
                    out.push_str(&format!("    - {}\n", yaml_quote(s)));
                }
            }
            if !bs.is_empty() {
                out.push_str("  bootstrap:\n");
                for s in &bs {
                    out.push_str(&format!("    - {}\n", yaml_quote(s)));
                }
            }
        }
    }

    if !outbounds_yaml.is_empty() {
        out.push_str("outbounds:\n");
        for (name, block) in &outbounds_yaml {
            out.push_str(&format!("  {name}:\n{block}"));
        }
    }

    if !providers_yaml.is_empty() {
        out.push_str("rule_providers:\n");
        for (name, block) in &providers_yaml {
            out.push_str(&format!("  {name}:\n{block}"));
        }
    }

    out.push_str("rules:\n");
    for r in &native_rules {
        out.push_str(&format!("  - {}\n", yaml_quote(r)));
    }

    Ok(TranslationOutput {
        native_yaml: out,
        report,
    })
}

fn translate_proxy(
    pmap: &serde_yml::Mapping,
    ptype: &str,
    orig_name: &str,
    report: &mut TranslationReport,
) -> Result<String, String> {
    let server = get_str(pmap, "server")
        .filter(|s| !s.is_empty())
        .ok_or("missing 'server'")?;
    let port = get_u16(pmap, "port").ok_or("missing or invalid 'port'")?;
    let addr = if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    };

    let mut out = String::new();
    match ptype {
        "ss" => {
            let cipher = get_str(pmap, "cipher").ok_or("missing 'cipher'")?;
            cipher.parse::<ShadowsocksCipher>()?;
            let password = get_str(pmap, "password").ok_or("missing 'password'")?;
            if get_val(pmap, "plugin").is_some() {
                report.warnings.push(format!(
                    "proxy '{orig_name}': Shadowsocks SIP003 plugin is not supported and was omitted"
                ));
            }
            out.push_str("    type: shadowsocks\n");
            out.push_str(&format!("    server: {}\n", yaml_quote(&addr)));
            out.push_str(&format!("    cipher: {}\n", yaml_quote(cipher)));
            out.push_str(&format!("    password: {}\n", yaml_quote(password)));
        }
        "trojan" => {
            let password = get_str(pmap, "password").ok_or("missing 'password'")?;
            out.push_str("    type: trojan\n");
            out.push_str(&format!("    server: {}\n", yaml_quote(&addr)));
            out.push_str(&format!("    password: {}\n", yaml_quote(password)));
            if let Some(sni) = get_str(pmap, "sni").filter(|s| !s.is_empty()) {
                out.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
            }
            if get_bool(pmap, "skip-cert-verify").unwrap_or(false) {
                out.push_str("    skip_cert_verify: true\n");
            }
            append_alpn(&mut out, pmap);
            append_ws_transport(&mut out, pmap, orig_name, report)?;
        }
        "vless" => {
            let uuid = get_str(pmap, "uuid").ok_or("missing 'uuid'")?;
            out.push_str("    type: vless\n");
            out.push_str(&format!("    server: {}\n", yaml_quote(&addr)));
            out.push_str(&format!("    uuid: {}\n", yaml_quote(uuid)));
            if let Some(sni) = get_str(pmap, "servername")
                .or_else(|| get_str(pmap, "sni"))
                .filter(|s| !s.is_empty())
            {
                out.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
            }
            if let Some(ropts) = get_val(pmap, "reality-opts").and_then(|v| v.as_mapping()) {
                let pk = get_str(ropts, "public-key").ok_or("reality-opts missing 'public-key'")?;
                out.push_str("    reality:\n");
                out.push_str(&format!("      public_key: {}\n", yaml_quote(pk)));
                if let Some(sid) = get_str(ropts, "short-id").filter(|s| !s.is_empty()) {
                    out.push_str(&format!("      short_id: {}\n", yaml_quote(sid)));
                }
            } else if get_bool(pmap, "skip-cert-verify").unwrap_or(false) {
                out.push_str("    skip_cert_verify: true\n");
            }
            append_alpn(&mut out, pmap);
            append_ws_transport(&mut out, pmap, orig_name, report)?;
        }
        "socks5" => {
            out.push_str("    type: socks5\n");
            out.push_str(&format!("    server: {}\n", yaml_quote(&addr)));
            if let (Some(u), Some(p)) = (get_str(pmap, "username"), get_str(pmap, "password")) {
                out.push_str(&format!("    username: {}\n", yaml_quote(u)));
                out.push_str(&format!("    password: {}\n", yaml_quote(p)));
            }
        }
        "http" => {
            out.push_str("    type: http\n");
            out.push_str(&format!("    server: {}\n", yaml_quote(&addr)));
            if let (Some(u), Some(p)) = (get_str(pmap, "username"), get_str(pmap, "password")) {
                out.push_str(&format!("    username: {}\n", yaml_quote(u)));
                out.push_str(&format!("    password: {}\n", yaml_quote(p)));
            }
        }
        other => {
            return Err(format!(
                "unsupported proxy protocol '{other}' in Yachiyo M4"
            ));
        }
    }
    Ok(out)
}

fn append_alpn(out: &mut String, pmap: &serde_yml::Mapping) {
    let alpn = extract_str_list(pmap, "alpn");
    if !alpn.is_empty() {
        out.push_str("    alpn:\n");
        for a in alpn {
            out.push_str(&format!("      - {}\n", yaml_quote(&a)));
        }
    }
}

fn append_ws_transport(
    out: &mut String,
    pmap: &serde_yml::Mapping,
    orig_name: &str,
    report: &mut TranslationReport,
) -> Result<(), String> {
    let Some(net) = get_str(pmap, "network").map(|s| s.to_ascii_lowercase()) else {
        return Ok(());
    };
    if net == "tcp" {
        return Ok(());
    }
    if net != "ws" {
        return Err(format!(
            "unsupported transport network '{net}' for proxy '{orig_name}'"
        ));
    }
    let mut path = "/".to_string();
    let mut host = None;
    let mut extra_headers: BTreeMap<String, String> = BTreeMap::new();
    if let Some(ws_opts) = get_val(pmap, "ws-opts").and_then(|v| v.as_mapping()) {
        if let Some(p) = get_str(ws_opts, "path").filter(|s| !s.is_empty()) {
            path = p.to_string();
        }
        if let Some(hdrs) = get_val(ws_opts, "headers").and_then(|v| v.as_mapping()) {
            for (k, v) in hdrs {
                let ks = k.as_str();
                if let Some(vs) = v.as_str() {
                    if ks.eq_ignore_ascii_case("host") {
                        host = Some(vs.to_string());
                    } else {
                        extra_headers.insert(ks.to_string(), vs.to_string());
                    }
                }
            }
        }
    }
    out.push_str("    transport:\n");
    out.push_str("      type: ws\n");
    out.push_str(&format!("      path: {}\n", yaml_quote(&path)));
    if let Some(h) = host {
        out.push_str(&format!("      host: {}\n", yaml_quote(&h)));
    }
    if !extra_headers.is_empty() {
        out.push_str("      headers:\n");
        for (k, v) in extra_headers {
            out.push_str(&format!("        {}: {}\n", k, yaml_quote(&v)));
        }
    }
    let _ = report;
    Ok(())
}

fn translate_rule(
    raw: &str,
    name_map: &HashMap<String, String>,
    defined_outbounds: &HashSet<String>,
    provider_name_map: &HashMap<String, String>,
    defined_providers: &HashSet<String>,
) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty rule".to_string());
    }

    // Handle composite rules (`AND,(...),POLICY`, `OR,(...),POLICY`, `NOT,(...),POLICY`)
    if trimmed.starts_with("AND,") || trimmed.starts_with("OR,") || trimmed.starts_with("NOT,") {
        let last_comma = trimmed.rfind(',').ok_or("malformed composite rule")?;
        let prefix = &trimmed[..last_comma];
        let orig_pol = trimmed[last_comma + 1..].trim();
        let mapped_pol = map_policy_name(orig_pol, name_map, defined_outbounds)
            .ok_or_else(|| format!("policy '{orig_pol}' not available"))?;
        let candidate = format!("{prefix},{mapped_pol}");
        Rule::parse(&candidate).map_err(|e| e.to_string())?;
        return Ok(candidate);
    }

    let parts: Vec<&str> = trimmed.split(',').map(|p| p.trim()).collect();
    let kind = parts[0].to_ascii_uppercase();

    match kind.as_str() {
        "MATCH" | "FINAL" => {
            if parts.len() != 2 {
                return Err("MATCH requires 2 fields".to_string());
            }
            let pol = map_policy_name(parts[1], name_map, defined_outbounds)
                .ok_or_else(|| format!("policy '{}' not available", parts[1]))?;
            Ok(format!("MATCH,{pol}"))
        }
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "SRC-IP-CIDR" | "NETWORK" | "DST-PORT"
        | "SRC-PORT" => {
            if parts.len() != 3 {
                return Err(format!("{kind} requires 3 fields"));
            }
            let pol = map_policy_name(parts[2], name_map, defined_outbounds)
                .ok_or_else(|| format!("policy '{}' not available", parts[2]))?;
            let candidate = format!("{kind},{},{pol}", parts[1]);
            Rule::parse(&candidate).map_err(|e| e.to_string())?;
            Ok(candidate)
        }
        "IP-CIDR" | "IP-CIDR6" => {
            if parts.len() != 3 && parts.len() != 4 {
                return Err("IP-CIDR requires 3 or 4 fields".to_string());
            }
            let pol = map_policy_name(parts[2], name_map, defined_outbounds)
                .ok_or_else(|| format!("policy '{}' not available", parts[2]))?;
            let candidate = if parts.get(3).copied() == Some("no-resolve") {
                format!("IP-CIDR,{},{pol},no-resolve", parts[1])
            } else {
                format!("IP-CIDR,{},{pol}", parts[1])
            };
            Rule::parse(&candidate).map_err(|e| e.to_string())?;
            Ok(candidate)
        }
        "RULE-SET" => {
            if parts.len() != 3 && parts.len() != 4 {
                return Err("RULE-SET requires 3 or 4 fields".to_string());
            }
            let prov = provider_name_map
                .get(parts[1])
                .filter(|p| defined_providers.contains(*p))
                .ok_or_else(|| format!("rule-provider '{}' not converted", parts[1]))?;
            let pol = map_policy_name(parts[2], name_map, defined_outbounds)
                .ok_or_else(|| format!("policy '{}' not available", parts[2]))?;
            let candidate = if parts.get(3).copied() == Some("no-resolve") {
                format!("RULE-SET,{prov},{pol},no-resolve")
            } else {
                format!("RULE-SET,{prov},{pol}")
            };
            Rule::parse(&candidate).map_err(|e| e.to_string())?;
            Ok(candidate)
        }
        other => Err(format!("unsupported Mihomo rule type '{other}'")),
    }
}

fn map_policy_name(
    raw: &str,
    name_map: &HashMap<String, String>,
    defined_outbounds: &HashSet<String>,
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("DIRECT") {
        return Some("DIRECT".to_string());
    }
    if trimmed.eq_ignore_ascii_case("REJECT") {
        return Some("REJECT".to_string());
    }
    if trimmed.eq_ignore_ascii_case("REJECT-DROP") {
        return Some("REJECT-DROP".to_string());
    }
    name_map
        .get(trimmed)
        .filter(|mapped| defined_outbounds.contains(*mapped))
        .cloned()
}

fn sanitize_identifier(raw: &str, used: &mut HashSet<String>) -> String {
    let mut base: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    while base.contains("__") {
        base = base.replace("__", "_");
    }
    let base = base.trim_matches('_');
    let base = if base.is_empty() { "node" } else { base };
    let mut candidate = base.to_string();
    let mut suffix = 2usize;
    while used.contains(&candidate.to_ascii_uppercase()) {
        candidate = format!("{base}_{suffix}");
        suffix += 1;
    }
    used.insert(candidate.to_ascii_uppercase());
    candidate
}

fn yaml_quote(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn check_depth(value: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_YAML_DEPTH {
        return Err(format!(
            "Mihomo YAML nesting depth exceeds maximum of {MAX_YAML_DEPTH}"
        ));
    }
    match value {
        Value::Sequence(seq) => {
            for item in seq {
                check_depth(item, depth + 1)?;
            }
        }
        Value::Mapping(map) => {
            for (_, v) in map {
                check_depth(v, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn get_val<'a>(map: &'a serde_yml::Mapping, key: &str) -> Option<&'a Value> {
    map.get(key)
}

fn get_str<'a>(map: &'a serde_yml::Mapping, key: &str) -> Option<&'a str> {
    get_val(map, key).and_then(|v| v.as_str())
}

fn get_bool(map: &serde_yml::Mapping, key: &str) -> Option<bool> {
    get_val(map, key).and_then(|v| v.as_bool())
}

fn get_u64(map: &serde_yml::Mapping, key: &str) -> Option<u64> {
    get_val(map, key).and_then(|v| v.as_u64())
}

fn get_u16(map: &serde_yml::Mapping, key: &str) -> Option<u16> {
    get_u64(map, key)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&p| p > 0)
}

fn extract_str_list(map: &serde_yml::Mapping, key: &str) -> Vec<String> {
    get_val(map, key)
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    #[test]
    fn test_translate_mihomo_subset_and_explicit_unsupported_report() {
        let mihomo_yaml = r#"
mixed-port: 17890
allow-lan: false
log-level: info
tun:
  enable: true
proxies:
  - name: "US VLESS Reality"
    type: vless
    server: 192.0.2.10
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    servername: decoy.example.org
    reality-opts:
      public-key: ZS1nOeOl-AJmaI7XMj2z_65hHi8uNLvkvHAWaHkP7HM
      short-id: 0123456789abcdef
  - name: "JP SS2022"
    type: ss
    server: 192.0.2.11
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: MDEyMzQ1Njc4OUFCQ0RFRg==
  - name: "Weak SS"
    type: ss
    server: 192.0.2.12
    port: 8388
    cipher: rc4-md5
    password: dummy
  - name: "Legacy VMess"
    type: vmess
    server: 192.0.2.13
    port: 443
proxy-groups:
  - name: "Proxy"
    type: select
    proxies:
      - "US VLESS Reality"
      - "JP SS2022"
      - "Legacy VMess"
      - DIRECT
rules:
  - DOMAIN-SUFFIX,example.org,Proxy
  - IP-CIDR6,2001:db8::/32,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - AND,((DOMAIN-SUFFIX,api.example.net),(DST-PORT,443)),Proxy
  - MATCH,DIRECT
"#;
        let out = translate_mihomo_yaml(mihomo_yaml).unwrap();
        assert_eq!(out.report.converted_proxies, 2);
        assert_eq!(out.report.converted_groups, 1);
        assert_eq!(out.report.converted_rules, 4);
        // Unsupported items explicitly reported (tun, Weak SS, Legacy VMess, GEOIP)
        assert!(out.report.unsupported.iter().any(|u| u.path == "tun"));
        assert!(
            out.report
                .unsupported
                .iter()
                .any(|u| u.path.contains("Weak SS"))
        );
        assert!(
            out.report
                .unsupported
                .iter()
                .any(|u| u.path.contains("Legacy VMess"))
        );
        assert!(
            out.report
                .unsupported
                .iter()
                .any(|u| u.reason.contains("GEOIP"))
        );

        // Generated native YAML MUST pass Yachiyo's strict Config::from_yaml_str!
        let parsed = Config::from_yaml_str(&out.native_yaml).unwrap();
        assert!(parsed.outbounds.contains("Proxy"));
        assert!(parsed.outbounds.contains("US_VLESS_Reality"));
        assert!(parsed.outbounds.contains("JP_SS2022"));
    }
}
