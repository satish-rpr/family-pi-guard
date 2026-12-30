use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Config {
    pub bind_addr: String,
    pub adguard_base_url: String,
    pub adguard_username: String,
    pub adguard_password: String,
    pub force_demo: bool,
    pub ssid: String,
    pub active_window_minutes: i64,
    pub session_gap_minutes: i64,
    pub recent_window_hours: i64,
    pub querylog_limit: u32,
    pub kids_config_path: String,
    pub frontend_dir: String,
    /// Optional API token required for add/remove/kick mutations (header X-Admin-Token).
    /// Empty = mutations allowed without a token (LAN-only home use).
    pub admin_token: String,
    /// Enforcement-loop tick interval for time limits (seconds).
    pub tick_seconds: u64,
    /// Cap on query-log entries scanned per kid-stats request.
    pub stats_max_entries: usize,
    /// Local HTTP port serving the "Internet closed" page that blocked
    /// kids' port‑80 traffic is redirected to. 0 disables the server.
    pub block_page_port: u16,
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| default.to_string())
}
fn env_i64(key: &str, default: i64) -> i64 {
    std::env::var(key).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(default)
}
fn env_bool(key: &str) -> bool {
    matches!(std::env::var(key).map(|v| v.trim().to_ascii_lowercase()), Ok(v) if v == "true" || v == "1" || v == "yes")
}

impl Config {
    pub fn from_env() -> Self {
        Self {
            bind_addr: env_or("BIND_ADDR", "0.0.0.0:8088"),
            adguard_base_url: env_or("ADGUARD_BASE_URL", "http://192.168.0.221").trim_end_matches('/').to_string(),
            adguard_username: std::env::var("ADGUARD_USERNAME").unwrap_or_default(),
            adguard_password: std::env::var("ADGUARD_PASSWORD").unwrap_or_default(),
            force_demo: env_bool("FORCE_DEMO"),
            ssid: env_or("SSID", "Family Pi Guard"),
            active_window_minutes: env_i64("ACTIVE_WINDOW_MINUTES", 5),
            session_gap_minutes: env_i64("SESSION_GAP_MINUTES", 10),
            recent_window_hours: env_i64("RECENT_WINDOW_HOURS", 24),
            querylog_limit: env_i64("QUERYLOG_LIMIT", 1000).max(1) as u32,
            kids_config_path: env_or("KIDS_CONFIG", "config/kids.json"),
            frontend_dir: std::env::var("FRONTEND_DIR").unwrap_or_default(),
            admin_token: std::env::var("ADMIN_TOKEN").unwrap_or_default(),
            tick_seconds: env_i64("TIMELIMIT_TICK_SECONDS", 30).max(1) as u64,
            stats_max_entries: env_i64("QUERYLOG_STATS_MAX", 50000).max(1000) as usize,
            block_page_port: env_i64("BLOCK_PAGE_PORT", 8089).clamp(0, 65535) as u16,
        }
    }

    pub fn has_credentials(&self) -> bool {
        !self.adguard_username.trim().is_empty() && !self.adguard_password.trim().is_empty()
    }

    pub fn use_demo(&self) -> bool {
        self.force_demo || !self.has_credentials()
    }

    /// Locate kids.json whether we are started from the project root,
    /// from backend/, or from the deployed folder on the Pi.
    pub fn find_kids_config(&self) -> Option<PathBuf> {
        let mut candidates = vec![PathBuf::from(&self.kids_config_path)];
        candidates.push(PathBuf::from("../config/kids.json"));
        candidates.push(PathBuf::from("config/kids.json"));
        candidates.push(PathBuf::from("../kids.json"));
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("config/kids.json"));
                candidates.push(dir.join("../config/kids.json"));
                candidates.push(dir.join("kids.json"));
            }
        }
        candidates.into_iter().find(|p| p.exists())
    }

    pub fn find_frontend_dir(&self) -> Option<PathBuf> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if !self.frontend_dir.trim().is_empty() {
            candidates.push(PathBuf::from(&self.frontend_dir));
        }
        for c in [
            "frontend/dist/frontend/browser",
            "frontend/dist/family-pi-guard/browser",
            "frontend/dist/browser",
            "../frontend/dist/frontend/browser",
            "../frontend/dist/family-pi-guard/browser",
            "dist",
            "frontend/dist",
        ] {
            candidates.push(PathBuf::from(c));
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("frontend/dist/frontend/browser"));
                candidates.push(dir.join("../frontend/dist/frontend/browser"));
                candidates.push(dir.join("frontend"));
                candidates.push(dir.join("dist"));
            }
        }
        candidates.into_iter().find(|p| p.join("index.html").exists())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct KidProfile {
    pub id: String,
    pub name: String,
    #[serde(default = "default_color")]
    pub color: String,
    #[serde(default)]
    pub identifiers: Vec<String>,
}

fn default_color() -> String { "#6366f1".to_string() }

/// Per-kid time limit, stored in kids.json under "limits": {profileId: {...}}.
/// dailyMinutes: active-session seconds budget per local day (null/0 = none).
/// quietStart/quietEnd: "HH:MM" local window (may wrap midnight) when the
/// kid is auto-blocked regardless of remaining daily budget.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KidLimit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_start: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_end: Option<String>,
}

impl KidLimit {
    pub fn is_enabled(&self) -> bool {
        self.daily_minutes.map(|m| m > 0).unwrap_or(false) || self.quiet_start.is_some()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct KidsConfig {
    pub profiles: Vec<KidProfile>,
    #[serde(default)]
    pub limits: HashMap<String, KidLimit>,
}

impl Default for KidsConfig {
    fn default() -> Self {
        Self {
            profiles: vec![
                KidProfile { id: "kid-one".into(), name: "Kid One".into(), color: "#ec4899".into(),
                             identifiers: vec!["192.168.0.11".into(), "192.168.50.11".into(), "KidOneTablet".into(), "kid-one".into()] },
                KidProfile { id: "kid-two".into(), name: "Kid Two".into(), color: "#3b82f6".into(),
                             identifiers: vec!["192.168.0.22".into(), "192.168.50.22".into(), "kid-two".into()] },
                KidProfile { id: "shared-laptop".into(), name: "Shared laptop".into(), color: "#64748b".into(),
                             identifiers: vec!["SharedLaptop".into()] },
            ],
            limits: HashMap::from([
                ("kid-one".to_string(), KidLimit { daily_minutes: Some(60), quiet_start: Some("21:00".into()), quiet_end: Some("07:00".into()) }),
                ("kid-two".to_string(), KidLimit { daily_minutes: Some(60), quiet_start: Some("21:00".into()), quiet_end: Some("07:00".into()) }),
            ]),
        }
    }
}

pub fn load_kids(cfg: &Config) -> KidsConfig {
    if let Some(path) = cfg.find_kids_config() {
        match std::fs::read_to_string(&path) {
            // Tolerate a UTF-8 BOM (PowerShell 5.1 `Set-Content -Encoding UTF8` writes one).
            Ok(text) => match serde_json::from_str::<KidsConfig>(text.trim_start_matches('\u{feff}')) {
                Ok(mut kc) => {
                    if kc.profiles.is_empty() { return KidsConfig::default(); }
                    for p in &mut kc.profiles { p.identifiers.retain(|s| !s.trim().is_empty()); }
                    let known: std::collections::HashSet<String> = kc.profiles.iter().map(|p| p.id.clone()).collect();
                    kc.limits.retain(|id, _| known.contains(id));
                    tracing::info!("loaded {} kid profile(s) from {}", kc.profiles.len(), path.display());
                    return kc;
                }
                Err(e) => tracing::warn!("kids config {} parse failed ({e}), using defaults", path.display()),
            },
            Err(e) => tracing::warn!("kids config {} unreadable ({e}), using defaults", path.display()),
        }
    } else {
        tracing::warn!("kids config not found (looked for {}) - using built-in Kid One/Kid Two defaults", cfg.kids_config_path);
    }
    KidsConfig::default()
}

/// True for identifiers that pin a device to a network lease:
/// an IPv4 address, a MAC address, or an IPv6 address. Hostnames
/// ("KidOneTablet", "SharedLaptop") and label words ("kid-one") are not.
pub fn is_network_identifier(s: &str) -> bool {
    let s = s.trim();
    if s.contains('.') && s.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return true; // IPv4 dotted quad
    }
    s.contains(':') // MAC (aa:bb:...) or IPv6 — hostnames never contain ':'
}

/// Match a client (ip / AdGuard client name / MAC) to a profile.
///
/// Two passes, network identity first. This matters for the shared family
/// laptop: it is Kid Two's *SharedLaptop* machine, but only its Family Pi Guard lease
/// (192.168.0.22) is Kid Two. On the parents' other SSID the same laptop
/// has a different IP, so its hostname alone matches the separate
/// "Shared laptop" profile — parent sessions are never attributed to Kid Two.
pub fn match_profile(profiles: &[KidProfile], client_ip: &str, client_name: Option<&str>) -> Option<KidProfile> {
    let ip = client_ip.trim().to_ascii_lowercase();
    let name = client_name.unwrap_or("").trim().to_ascii_lowercase();

    // Pass 1: exact network identifier (IP / MAC) — strongest signal, wins outright.
    for p in profiles {
        for id in &p.identifiers {
            let needle = id.trim().to_ascii_lowercase();
            if !needle.is_empty() && is_network_identifier(&needle) && (needle == ip || needle == name) {
                return Some(p.clone());
            }
        }
    }

    // Pass 2: hostname / client-name match (case-insensitive equality or contains),
    // then the profile's own id/name appearing in the client name.
    for p in profiles {
        for id in &p.identifiers {
            let needle = id.trim().to_ascii_lowercase();
            if needle.is_empty() || is_network_identifier(&needle) { continue; }
            if !name.is_empty() && (needle == name || name.contains(&needle)) {
                return Some(p.clone());
            }
        }
        if !name.is_empty() && (name.contains(&p.id.to_ascii_lowercase()) || name.contains(&p.name.to_ascii_lowercase())) {
            return Some(p.clone());
        }
    }
    None
}

#[allow(dead_code)]
pub fn _unused(_: &HashMap<String, String>, _: &Path) {}

pub const PROFILE_COLORS: [&str; 7] = ["#ec4899", "#3b82f6", "#f59e0b", "#10b981", "#8b5cf6", "#ef4444", "#06b6d4"];

/// "Kid One S." -> "kid-one-s"; anything unusable -> "kid".
pub fn slugify(name: &str) -> String {
    let mut out = String::new();
    for c in name.trim().to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_matches('-').to_string();
    if out.is_empty() { "kid".to_string() } else { out }
}

/// Validate + normalise a new kid profile coming from the UI.
/// Identifiers may arrive comma/space separated inside array items.
pub fn validate_new_profile(
    name: &str,
    identifiers: &[String],
    color: Option<&str>,
    existing: &[KidProfile],
) -> Result<KidProfile, String> {
    let name = name.trim();
    if name.is_empty() { return Err("Kid name is required.".into()); }
    if name.chars().count() > 40 { return Err("Kid name is too long (max 40 characters).".into()); }

    let mut seen = std::collections::HashSet::new();
    let mut ids: Vec<String> = Vec::new();
    for raw in identifiers {
        for part in raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
            let p = part.trim();
            if p.is_empty() { continue; }
            if p.chars().count() > 64 { return Err(format!("Identifier '{p}' is too long.")); }
            if seen.insert(p.to_ascii_lowercase()) { ids.push(p.to_string()); }
        }
    }
    if ids.is_empty() {
        return Err("Add at least one device identifier: an IP (e.g. 192.168.50.11), a MAC address, or a hostname (e.g. KidOneTablet).".into());
    }

    let color = match color.map(|c| c.trim()).filter(|c| !c.is_empty()) {
        Some(c) => {
            if !c.starts_with('#') || c.len() > 9 { return Err("Color must look like #ec4899.".into()); }
            c.to_string()
        }
        None => PROFILE_COLORS[existing.len() % PROFILE_COLORS.len()].to_string(),
    };

    let base = slugify(name);
    let mut candidate = base.clone();
    let mut n = 2;
    while existing.iter().any(|p| p.id == candidate) {
        candidate = format!("{base}-{n}");
        n += 1;
    }

    Ok(KidProfile { id: candidate, name: name.to_string(), color, identifiers: ids })
}

/// Persist profiles + limits to kids.json (pretty JSON, no BOM). Any human
/// `note` fields already in the file are preserved by profile id.
pub fn save_kids(path: &Path, profiles: &[KidProfile], limits: &HashMap<String, KidLimit>) -> anyhow::Result<()> {
    use anyhow::Context;
    let mut notes: HashMap<String, String> = HashMap::new();
    if let Ok(text) = std::fs::read_to_string(path) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(text.trim_start_matches('\u{feff}')) {
            if let Some(arr) = v.get("profiles").and_then(|p| p.as_array()) {
                for p in arr {
                    if let (Some(id), Some(note)) = (p.get("id").and_then(|x| x.as_str()), p.get("note").and_then(|x| x.as_str())) {
                        notes.insert(id.to_string(), note.to_string());
                    }
                }
            }
        }
    }
    let arr: Vec<serde_json::Value> = profiles.iter().map(|p| {
        let mut m = serde_json::json!({"id": p.id, "name": p.name, "color": p.color, "identifiers": p.identifiers});
        if let Some(note) = notes.get(&p.id) { m["note"] = serde_json::json!(note); }
        m
    }).collect();
    let mut limits_obj = serde_json::Map::new();
    for (id, lim) in limits {
        if lim.is_enabled() && profiles.iter().any(|p| &p.id == id) {
            limits_obj.insert(id.clone(), serde_json::to_value(lim).unwrap_or(serde_json::Value::Null));
        }
    }
    let root = if limits_obj.is_empty() {
        serde_json::json!({"profiles": arr})
    } else {
        serde_json::json!({"profiles": arr, "limits": limits_obj})
    };
    let text = serde_json::to_string_pretty(&root)? + "\n";
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
    }
    std::fs::write(path, text).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    fn existing() -> Vec<KidProfile> {
        vec![KidProfile { id: "kid-one".into(), name: "Kid One".into(), color: "#ec4899".into(), identifiers: vec!["192.168.50.11".into()] }]
    }

    #[test]
    fn slugifies_names() {
        assert_eq!(slugify("Kid One S."), "kid-one-s");
        assert_eq!(slugify("  Aarav  Verma "), "aarav-verma");
        assert_eq!(slugify("!!!"), "kid");
    }

    #[test]
    fn validate_dedupes_and_makes_unique_id() {
        let p = validate_new_profile("Kid One", &["192.168.50.11, kid-one-tablet".into(), "192.168.50.11".into()], None, &existing()).unwrap();
        assert_eq!(p.id, "kid-one-2");
        assert_eq!(p.identifiers, vec!["192.168.50.11", "kid-one-tablet"]);
        assert!(p.color.starts_with('#'));
    }

    #[test]
    fn validate_rejects_empty() {
        assert!(validate_new_profile("  ", &["1.2.3.4".into()], None, &existing()).is_err());
        assert!(validate_new_profile("Aarav", &["  ".into()], None, &existing()).is_err());
    }
}
