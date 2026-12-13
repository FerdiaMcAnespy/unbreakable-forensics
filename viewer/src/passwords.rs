//! Unified password and login view model: each recovered secret with what the tool recorded
//! beside it (Wi-Fi network, website, app or process) and its source. A web address or name taken
//! from the memory around a RAM value is labelled as text near it: co-location is not proof that
//! the value belongs to it (no association by proximity; review of 9 December 2026, finding 5).

use crate::bundle::PhoneRecord;
use crate::model::{Category, Row};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordEntry {
    /// What the password or login is for (e.g. "Wi-Fi: HomeNet", "App: Chrome", URL, or unknown).
    pub target: String,
    /// Optional username / email / account paired with the password.
    pub account: String,
    /// Human-readable kind (e.g. "Wi-Fi password", "Password", "PIN", "Token", "Username").
    pub kind: String,
    /// The actual password / PIN / token / username value.
    pub secret: String,
    /// True when the value should be masked unless "Show passwords" is ticked.
    pub is_secret: bool,
    /// Where it came from ("Phone storage" or "RAM").
    pub source: String,
    /// Optional RAM row index for jumping to the Inspector / Raw hex.
    pub ram_row: Option<usize>,
    /// Optional physical address in RAM.
    pub physical_address: Option<u64>,
}

fn json_obj(raw: &str) -> Option<serde_json::Map<String, Value>> {
    match serde_json::from_str::<Value>(raw).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

fn first_non_empty(map: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(v) = map.get(k) {
            let s = match v {
                Value::String(s) => s.trim().to_string(),
                Value::Number(n) => n.to_string(),
                _ => String::new(),
            };
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

/// The prefix of a target taken from the memory around a RAM value: co-location only.
pub const NEAR_IN_MEMORY: &str = "Text near it in memory: ";

fn target_from_context(ctx: &str) -> Option<String> {
    for token in
        ctx.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ',' | ';'))
    {
        let t = token.trim();
        if t.starts_with("https://") || t.starts_with("http://") {
            return Some(t.to_string());
        }
    }
    let lower = ctx.to_ascii_lowercase();
    for key in ["ssid=", "host=", "domain=", "site=", "service=", "origin="] {
        if let Some(idx) = lower.find(key) {
            let rest = &ctx[idx + key.len()..];
            let val: String = rest
                .chars()
                .take_while(|c| {
                    !c.is_whitespace() && !matches!(c, '&' | ';' | ',' | '"' | '\'' | '}' | ']')
                })
                .collect();
            let val = val.trim();
            if !val.is_empty() {
                if key == "ssid=" {
                    return Some(format!("Wi-Fi: {val}"));
                }
                return Some(val.to_string());
            }
        }
    }
    None
}

fn friendly_kind(raw: &str) -> (String, bool) {
    let k = raw.to_ascii_lowercase();
    let named = |name: &str, secret: bool| (name.to_string(), secret);
    if k.contains("preshared") || k.contains("psk") || k.contains("wep") {
        named("Wi-Fi password", true)
    } else if k.contains("pin") || k.contains("passcode") {
        named("PIN", true)
    } else if k.contains("token") || k.contains("session") || k.contains("key") {
        named("Token / key", true)
    } else if k.contains("user") || k.contains("login") || k.contains("email") {
        named("Username", false)
    } else if k.contains("pass") || k.contains("pwd") {
        named("Password", true)
    } else {
        // an unknown kind stays the kind the tool recorded; masked, to be safe
        (raw.trim().to_string(), true)
    }
}

/// Build a unified list of passwords and logins from phone storage records and RAM findings.
pub fn collect(phone_records: &[PhoneRecord], rows: &[Row]) -> Vec<PasswordEntry> {
    let mut out = Vec::new();

    for rec in phone_records {
        let sensitive: BTreeSet<String> = serde_json::from_str::<Vec<String>>(&rec.sensitive)
            .unwrap_or_default()
            .into_iter()
            .collect();
        if sensitive.is_empty() {
            continue;
        }
        let Some(map) = json_obj(&rec.fields) else {
            continue;
        };
        let target = if let Some(ssid) = first_non_empty(&map, &["ssid", "SSID", "network"]) {
            format!("Wi-Fi: {ssid}")
        } else if let Some(url) =
            first_non_empty(&map, &["origin_url", "url", "host", "domain", "site"])
        {
            url
        } else if let Some(app) = first_non_empty(&map, &["app", "package", "service", "name"]) {
            app
        } else if !rec.summary.trim().is_empty() {
            rec.summary.trim().to_string()
        } else if !rec.artefact.trim().is_empty() {
            rec.artefact.trim().to_string()
        } else {
            "Phone storage record".to_string()
        };

        let account = first_non_empty(
            &map,
            &[
                "username",
                "username_value",
                "user",
                "email",
                "account",
                "account_name",
            ],
        )
        .unwrap_or_default();

        for (k, v) in &map {
            if !sensitive.contains(k) {
                continue;
            }
            let secret = match v {
                Value::String(s) => s.trim().to_string(),
                Value::Number(n) => n.to_string(),
                _ => String::new(),
            };
            if secret.is_empty() {
                continue;
            }
            let (kind, is_secret) = friendly_kind(k);
            out.push(PasswordEntry {
                target: target.clone(),
                account: account.clone(),
                kind,
                secret,
                is_secret,
                source: "Phone storage".to_string(),
                ram_row: None,
                physical_address: None,
            });
        }
    }

    for (idx, r) in rows.iter().enumerate() {
        let is_login = r.category == Category::Logins;
        let is_wifi_psk = r.category == Category::WiFi
            && (r.finding.kind.to_ascii_lowercase().contains("psk")
                || r.finding.kind.to_ascii_lowercase().contains("pass"));
        if !is_login && !is_wifi_psk {
            continue;
        }
        let secret = r.finding.value.trim().to_string();
        if secret.is_empty() {
            continue;
        }
        let map = json_obj(&r.finding.fields);
        let mut target = None;
        let mut account = String::new();
        if let Some(m) = &map {
            if let Some(ssid) = first_non_empty(m, &["ssid", "SSID", "network"]) {
                target = Some(format!("Wi-Fi: {ssid}"));
            } else if let Some(url) =
                first_non_empty(m, &["url", "origin_url", "host", "domain", "site"])
            {
                target = Some(url);
            } else if let Some(ctx) = first_non_empty(m, &["context", "snippet", "line"]) {
                target = target_from_context(&ctx).map(|t| format!("{NEAR_IN_MEMORY}{t}"));
            }
            if let Some(acc) = first_non_empty(m, &["username", "user", "email", "login"]) {
                account = acc;
            }
        }
        if target.is_none() {
            if !r.finding.app.trim().is_empty() {
                target = Some(format!("In the memory of app: {}", r.finding.app.trim()));
            } else if !r.finding.process.trim().is_empty() {
                target = Some(format!(
                    "In the memory of process: {}",
                    r.finding.process.trim()
                ));
            } else {
                target = Some("Unknown app or site (RAM)".to_string());
            }
        }
        let (kind, is_secret) = friendly_kind(&r.finding.kind);
        out.push(PasswordEntry {
            target: target.unwrap_or_else(|| "Unknown app or site (RAM)".to_string()),
            account,
            kind,
            secret,
            is_secret,
            source: "RAM".to_string(),
            ram_row: Some(idx),
            physical_address: r.finding.physical_address,
        });
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::Finding;

    #[test]
    fn pairs_phone_wifi_password_with_ssid() {
        let rec = PhoneRecord {
            artefact: "wifi".into(),
            summary: "Saved Wi-Fi".into(),
            fields: r#"{"ssid":"LabNet","preSharedKey":"secret123"}"#.into(),
            sensitive: r#"["preSharedKey"]"#.into(),
            ..Default::default()
        };
        let entries = collect(&[rec], &[]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].target, "Wi-Fi: LabNet");
        assert_eq!(entries[0].kind, "Wi-Fi password");
        assert_eq!(entries[0].secret, "secret123");
        assert!(entries[0].is_secret);
        assert_eq!(entries[0].source, "Phone storage");
    }

    #[test]
    fn pairs_ram_password_with_context_url_or_app() {
        let f1 = Finding {
            finder: "keyboard".into(),
            kind: "password".into(),
            value: "hunter2".into(),
            fields: r#"{"context":"POST https://mail.example.test/login password=hunter2"}"#.into(),
            ..Default::default()
        };
        let f2 = Finding {
            finder: "keyboard".into(),
            kind: "pin".into(),
            value: "4829".into(),
            app: "com.android.systemui".into(),
            ..Default::default()
        };
        let rows = crate::model::rows(vec![f1, f2]);
        let entries = collect(&[], &rows);
        assert_eq!(entries.len(), 2);
        // an address from the memory around a value is co-location only, and says so
        assert_eq!(
            entries[0].target,
            "Text near it in memory: https://mail.example.test/login"
        );
        assert_eq!(entries[0].kind, "Password");
        assert_eq!(entries[0].secret, "hunter2");
        assert_eq!(
            entries[1].target,
            "In the memory of app: com.android.systemui"
        );
        assert_eq!(entries[1].kind, "PIN");
        assert_eq!(entries[1].secret, "4829");
    }

    #[test]
    fn an_unknown_kind_stays_as_recorded_and_masked() {
        let rec = PhoneRecord {
            artefact: "app".into(),
            fields: r#"{"app":"com.example","otp_seed":"ABC"}"#.into(),
            sensitive: r#"["otp_seed"]"#.into(),
            ..Default::default()
        };
        let entries = collect(&[rec], &[]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].kind, "otp_seed");
        assert!(entries[0].is_secret);
    }
}
