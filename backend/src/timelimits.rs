//! Per-kid time limits: daily active-time budget + nightly quiet hours.
//!
//! A background loop ticks every `TIMELIMIT_TICK_SECONDS` (default 30s):
//!   * accounts active-session seconds into a persistent daily ledger
//!     (survives restarts; resets at local midnight),
//!   * blocks a kid in AdGuard when their daily budget is spent or quiet
//!     hours are active, and lifts *its own* blocks when the window ends,
//!   * never lifts a manual (parent) kick — those have no ledger entry,
//!   * honours a +30 minute override after a parent taps "Allow back".
//!
//! Usage is DNS-active time on Family Pi Guard (sessions from the query log):
//! the standard proxy for screen time in an AdGuard/Pi-hole setup.

use crate::config::KidLimit;
use crate::AppState;
use anyhow::Result;
use chrono::{DateTime, Local, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

/// "21:00" -> 1260 (minutes since midnight). Rejects anything else.
pub fn parse_hhmm(s: &str) -> Result<u16, String> {
    let s = s.trim();
    let (h, m) = s.split_once(':').ok_or_else(|| format!("Time '{s}' must look like HH:MM"))?;
    let h: u32 = h.parse().map_err(|_| format!("Time '{s}' must look like HH:MM"))?;
    let m: u32 = m.parse().map_err(|_| format!("Time '{s}' must look like HH:MM"))?;
    if h > 23 || m > 59 { return Err(format!("Time '{s}' is not a valid clock time")); }
    Ok((h * 60 + m) as u16)
}

/// Is `now_min` inside [start, end)? Windows wrapping midnight (21:00-07:00)
/// are supported; start == end means "never".
pub fn quiet_active(start_min: u16, end_min: u16, now_min: u16) -> bool {
    if start_min == end_min { return false; }
    if start_min < end_min {
        now_min >= start_min && now_min < end_min
    } else {
        now_min >= start_min || now_min < end_min
    }
}

/// Validate a limits update from the portal. Daily 0/null clears the daily
/// cap; quiet start/end must be provided together (or both cleared).
pub fn validate_kid_limit(daily_minutes: Option<u32>, quiet_start: Option<String>, quiet_end: Option<String>) -> Result<KidLimit, String> {
    if let Some(m) = daily_minutes {
        if m > 1440 { return Err("Daily limit cannot exceed 1440 minutes (24h).".into()); }
    }
    let clean = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let quiet_start = clean(quiet_start);
    let quiet_end = clean(quiet_end);
    match (&quiet_start, &quiet_end) {
        (Some(s), Some(e)) => {
            parse_hhmm(s)?;
            parse_hhmm(e)?;
        }
        (None, None) => {}
        _ => return Err("Quiet hours need both a start and an end time (or clear both).".into()),
    }
    Ok(KidLimit {
        daily_minutes: daily_minutes.filter(|m| *m > 0),
        quiet_start,
        quiet_end,
    })
}

/// Should this kid be blocked right now? Returns (blocked, reason).
pub fn evaluate(limit: &KidLimit, used_secs: u64, now_local: NaiveDateTime, override_until: Option<DateTime<Utc>>, now_utc: DateTime<Utc>) -> (bool, Option<&'static str>) {
    use chrono::Timelike;
    if override_until.map(|t| now_utc < t).unwrap_or(false) {
        return (false, None); // parent granted +30 minutes
    }
    if let (Some(s), Some(e)) = (&limit.quiet_start, &limit.quiet_end) {
        if let (Ok(sm), Ok(em)) = (parse_hhmm(s), parse_hhmm(e)) {
            let now_min = (now_local.hour() as u16) * 60 + now_local.minute() as u16;
            if quiet_active(sm, em, now_min) {
                return (true, Some("quiet"));
            }
        }
    }
    if let Some(m) = limit.daily_minutes.filter(|m| *m > 0) {
        if used_secs >= (m as u64) * 60 {
            return (true, Some("daily"));
        }
    }
    (false, None)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UsageLedger {
    /// Local date (YYYY-MM-DD) the counters belong to.
    pub date: String,
    /// profileId -> active seconds accumulated today.
    pub seconds: HashMap<String, u64>,
    /// profileId -> "daily" | "quiet": blocks WE imposed (auto-lifted later).
    pub auto_blocked: HashMap<String, String>,
    /// profileId -> ISO timestamp: blocks a parent imposed manually via
    /// Kick off. Persisted so the tick reconciler keeps the MAC blocked
    /// (and applies it when the device next connects) until Allow back.
    pub manual_blocked: HashMap<String, String>,
    /// profileId -> when a timed extension expires and the manual block
    /// resumes (set when Allow-back/Extend is used on a blocked account).
    pub resume_block_at: HashMap<String, DateTime<Utc>>,
    /// profileId -> allow-back override expiry (+30 min grants).
    pub override_until: HashMap<String, DateTime<Utc>>,
}

pub fn load_ledger(path: &Path) -> UsageLedger {
    match std::fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<UsageLedger>(text.trim_start_matches('\u{feff}')) {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!("usage ledger {} parse failed ({e}), starting fresh", path.display());
                UsageLedger::default()
            }
        },
        Err(_) => UsageLedger::default(),
    }
}

pub fn save_ledger(path: &Path, ledger: &UsageLedger) -> Result<()> {
    use anyhow::Context;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
    }
    let text = serde_json::to_string_pretty(ledger)? + "\n";
    std::fs::write(path, text).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// Midnight rollover: clear today's counters, drop daily auto-blocks
/// (returned for unblocking), keep quiet auto-blocks (window may span
/// midnight; the tick will lift them when the window actually ends).
/// Extensions that have expired: convert them back into manual blocks.
/// Returns the profile ids whose timed extension just ran out.
pub fn due_resumes(ledger: &mut UsageLedger, now: DateTime<Utc>) -> Vec<String> {
    let due: Vec<String> = ledger.resume_block_at.iter()
        .filter(|(_, at)| **at <= now)
        .map(|(id, _)| id.clone())
        .collect();
    for id in &due {
        ledger.resume_block_at.remove(id);
        ledger.manual_blocked.entry(id.clone()).or_insert_with(|| now.to_rfc3339());
    }
    due
}

pub fn rollover(ledger: &mut UsageLedger, today: &str) -> Vec<String> {
    if ledger.date == today { return Vec::new(); }
    let mut to_unblock = Vec::new();
    ledger.auto_blocked.retain(|id, reason| {
        if reason == "daily" {
            to_unblock.push(id.clone());
            false
        } else {
            true
        }
    });
    ledger.seconds.clear();
    ledger.override_until.retain(|_, t| *t > Utc::now());
    ledger.date = today.to_string();
    to_unblock
}

pub async fn run(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(state.cfg.tick_seconds.max(1)));
    let mut last = std::time::Instant::now();
    // Profiles whose AdGuard block was cleared because their MAC became
    // nft-active (cleared once per blocked episode, pruned on unblock).
    let mut mac_cleared: HashSet<String> = HashSet::new();
    loop {
        tick.tick().await;
        let elapsed = last.elapsed().as_secs().min(300);
        last = std::time::Instant::now();
        if let Err(e) = tick_once(&state, elapsed, &mut mac_cleared).await {
            tracing::warn!("time-limit tick failed: {e:#}");
        }
    }
}

type BlockAction = (crate::config::KidProfile, bool, Option<String>);

async fn tick_once(state: &AppState, elapsed_secs: u64, mac_cleared: &mut HashSet<String>) -> Result<()> {
    let now_local = Local::now();
    let today = now_local.format("%Y-%m-%d").to_string();
    let profiles = state.profile_list().await;
    let limits = state.limits.read().await.clone();

    // Profiles currently blocked in AdGuard (manual kick or a previous
    // auto-block): their DNS retries must not keep inflating usage.
    let blocked_ids: HashSet<String> = if state.cfg.use_demo() || limits.is_empty() {
        HashSet::new()
    } else {
        match state.adguard.fetch_clients_raw().await {
            Ok(v) => {
                let mut set = HashSet::new();
                if let Some(arr) = v.get("clients").and_then(|c| c.as_array()) {
                    for c in arr {
                        if c.get("blocked").and_then(|b| b.as_bool()).unwrap_or(false) {
                            let name = c.get("name").and_then(|n| n.as_str()).unwrap_or("");
                            let first_id = c.get("ids").and_then(|i| i.as_array()).and_then(|a| a.first()).and_then(|x| x.as_str()).unwrap_or("");
                            if let Some(p) = crate::config::match_profile(&profiles, first_id, Some(name)) {
                                set.insert(p.id);
                            }
                        }
                    }
                }
                set
            }
            Err(_) => HashSet::new(),
        }
    };

    // --- accounting + decision making under the ledger lock ---
    let mut actions: Vec<BlockAction> = Vec::new();
    {
        let mut ledger = state.usage.write().await;
        for id in rollover(&mut ledger, &today) {
            if let Some(p) = profiles.iter().find(|p| p.id == id) {
                actions.push((p.clone(), false, Some("daily".to_string())));
            }
        }
        if elapsed_secs > 0 {
            let (queries, _source) = state.load_queries().await;
            let cfg_snapshot = (*state.cfg).clone();
            let (active, _recent) = crate::sessions::sessionize(queries, &profiles, &cfg_snapshot, Utc::now());
            for s in &active {
                if let Some(pid) = &s.profile_id {
                    if limits.get(pid).map(|l| l.is_enabled()).unwrap_or(false)
                        && !ledger.auto_blocked.contains_key(pid)
                        && !ledger.manual_blocked.contains_key(pid)
                        && !blocked_ids.contains(pid)
                    {
                        *ledger.seconds.entry(pid.clone()).or_insert(0) += elapsed_secs;
                    }
                }
            }
        }
        // Timed extensions that just expired become manual blocks again.
        for id in due_resumes(&mut ledger, Utc::now()) {
            if let Some(p) = profiles.iter().find(|p| p.id == id) {
                tracing::info!("time limit: extension expired for {} - resuming block", p.id);
                actions.push((p.clone(), true, None));
            }
        }
        let now_naive = now_local.naive_local();
        for p in &profiles {
            let Some(lim) = limits.get(&p.id) else { continue };
            if !lim.is_enabled() { continue; }
            let used = *ledger.seconds.get(&p.id).unwrap_or(&0);
            let ov = ledger.override_until.get(&p.id).copied();
            let (desired, reason) = evaluate(lim, used, now_naive, ov, Utc::now());
            let currently = ledger.auto_blocked.get(&p.id).cloned();
            match (desired, currently) {
                (true, None) => {
                    let r = reason.unwrap_or("daily").to_string();
                    actions.push((p.clone(), true, None));
                    ledger.auto_blocked.insert(p.id.clone(), r);
                }
                (true, Some(cur)) => {
                    if let Some(r) = reason {
                        if cur != r { ledger.auto_blocked.insert(p.id.clone(), r.to_string()); }
                    }
                }
                (false, Some(cur)) => {
                    actions.push((p.clone(), false, Some(cur)));
                    ledger.auto_blocked.remove(&p.id);
                }
                _ => {}
            }
        }
        ledger.override_until.retain(|_, t| *t > Utc::now());
        save_ledger(&state.usage_path, &ledger)?;
    }

    // --- apply block/unblock outside the lock (AdGuard + nft MAC layers) ---
    for (profile, block, restore_reason) in actions {
        if state.cfg.use_demo() {
            tracing::debug!("time-limit {} {} (demo, not applied)", profile.id, if block { "block" } else { "unblock" });
            continue;
        }
        let outcome = state.adguard.apply_block_layers(&profile.identifiers, &profile.name, block, false, state.cfg.block_page_port).await;
        if outcome.adguard_applied || outcome.nft_applied {
            tracing::info!("time limit: {} {} (adguard={}, nft macs={:?})", profile.id, if block { "blocked" } else { "unblocked" }, outcome.adguard_applied, outcome.macs);
        } else {
            tracing::warn!("time limit: block for {} failed: {} (will retry next tick)", profile.id, outcome.adguard_error.as_deref().unwrap_or("no layer applied"));
            let mut ledger = state.usage.write().await;
            if block {
                ledger.auto_blocked.remove(&profile.id);
            } else if let Some(r) = restore_reason {
                ledger.auto_blocked.insert(profile.id.clone(), r);
            }
            let _ = save_ledger(&state.usage_path, &ledger);
        }
    }

    // --- reconcile nft MAC set with desired blocked state (auto + manual):
    // applies persistent manual blocks when a device comes online, and
    // keeps manual kicks in place (previously the set was synced only to
    // time-limit blocks, so a manual kick evaporated within one tick). ---
    if !state.cfg.use_demo() {
        let desired_profiles: Vec<crate::config::KidProfile> = {
            let ledger = state.usage.read().await;
            let mut ids: HashSet<String> = ledger.auto_blocked.keys().cloned().collect();
            ids.extend(ledger.manual_blocked.keys().cloned());
            profiles.iter().filter(|p| ids.contains(&p.id)).cloned().collect()
        };
        let mut desired_macs: HashSet<String> = HashSet::new();
        for p in &desired_profiles {
            let macs = crate::adguard::resolve_profile_macs(&p.identifiers).await;
            if !macs.is_empty() {
                desired_macs.extend(macs);
                // MAC layer active: DNS must stay answerable for the block
                // page redirect, so clear any AdGuard block once per episode.
                if !mac_cleared.contains(&p.id) {
                    match state.adguard.set_client_blocked(&p.identifiers, &p.name, false).await {
                        Ok(_) => { mac_cleared.insert(p.id.clone()); }
                        Err(e) => tracing::warn!("nft active for {} but clearing AdGuard block failed: {e:#} (will retry)", p.id),
                    }
                }
            }
        }
        let desired_ids: HashSet<String> = desired_profiles.iter().map(|p| p.id.clone()).collect();
        mac_cleared.retain(|id| desired_ids.contains(id));
        if !crate::adguard::sync_blocked_macs(&desired_macs, state.cfg.block_page_port).await {
            tracing::warn!("nft MAC sync incomplete (desired {} macs)", desired_macs.len());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    fn at(h: u32, m: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(2026, 12, 29).unwrap().and_hms_opt(h, m, 0).unwrap()
    }

    #[test]
    fn hhmm_parsing() {
        assert_eq!(parse_hhmm("21:00").unwrap(), 1260);
        assert_eq!(parse_hhmm("7:05").unwrap(), 425);
        assert!(parse_hhmm("24:00").is_err());
        assert!(parse_hhmm("21:60").is_err());
        assert!(parse_hhmm("9pm").is_err());
        assert!(parse_hhmm("").is_err());
    }

    #[test]
    fn quiet_window_wraps_midnight() {
        // 21:00 -> 07:00
        assert!(quiet_active(1260, 420, 1320)); // 22:00
        assert!(quiet_active(1260, 420, 180)); // 03:00
        assert!(!quiet_active(1260, 420, 720)); // 12:00
        assert!(quiet_active(1260, 420, 1260)); // start inclusive
        assert!(!quiet_active(1260, 420, 420)); // end exclusive
        assert!(!quiet_active(600, 600, 600)); // empty window
        assert!(quiet_active(540, 1020, 600)); // plain daytime window
    }

    #[test]
    fn evaluate_daily_quiet_and_override() {
        let lim = KidLimit { daily_minutes: Some(60), quiet_start: Some("21:00".into()), quiet_end: Some("07:00".into()) };
        let now = Utc::now();
        // noon, 59m used -> ok; 60m used -> daily block
        assert_eq!(evaluate(&lim, 59 * 60, at(12, 0), None, now), (false, None));
        assert_eq!(evaluate(&lim, 60 * 60, at(12, 0), None, now), (true, Some("daily")));
        // 22:00 -> quiet regardless of usage
        assert_eq!(evaluate(&lim, 0, at(22, 0), None, now), (true, Some("quiet")));
        // override suppresses everything
        let ov = now + chrono::Duration::minutes(30);
        assert_eq!(evaluate(&lim, 9999, at(22, 0), Some(ov), now), (false, None));
        // expired override no longer suppresses
        let past = now - chrono::Duration::minutes(1);
        assert_eq!(evaluate(&lim, 9999, at(12, 0), Some(past), now), (true, Some("daily")));
    }

    #[test]
    fn rollover_clears_daily_keeps_quiet() {
        let mut l = UsageLedger {
            date: "2026-12-28".into(),
            seconds: HashMap::from([("n".into(), 3600)]),
            auto_blocked: HashMap::from([("n".into(), "daily".to_string()), ("q".into(), "quiet".to_string())]),
            manual_blocked: HashMap::new(),
            resume_block_at: HashMap::new(),
            override_until: HashMap::new(),
        };
        let unblock = rollover(&mut l, "2026-12-29");
        assert_eq!(unblock, vec!["n".to_string()]);
        assert!(l.seconds.is_empty());
        assert_eq!(l.date, "2026-12-29");
        assert_eq!(l.auto_blocked.len(), 1);
        assert!(l.auto_blocked.contains_key("q"));
        // same-day rollover is a no-op
        assert!(rollover(&mut l, "2026-12-29").is_empty());
    }

    #[test]
    fn due_resumes_reblocks_expired_extensions() {
        let now = Utc::now();
        let mut l = UsageLedger {
            date: "2026-12-30".into(),
            seconds: HashMap::new(),
            auto_blocked: HashMap::new(),
            manual_blocked: HashMap::new(),
            resume_block_at: HashMap::from([
                ("n".into(), now - chrono::Duration::seconds(1)),
                ("f".into(), now + chrono::Duration::minutes(30)),
            ]),
            override_until: HashMap::new(),
        };
        let due = due_resumes(&mut l, now);
        assert_eq!(due, vec!["n".to_string()]);
        assert!(l.manual_blocked.contains_key("n"));
        assert!(!l.resume_block_at.contains_key("n"));
        assert!(l.resume_block_at.contains_key("f"), "future extension untouched");
        assert!(due_resumes(&mut l, now).is_empty(), "second call is a no-op");
    }

    #[test]
    fn validate_limits_inputs() {
        let ok = validate_kid_limit(Some(60), Some("21:00".into()), Some("07:00".into())).unwrap();
        assert!(ok.is_enabled());
        let cleared = validate_kid_limit(Some(0), None, None).unwrap();
        assert!(!cleared.is_enabled());
        assert!(validate_kid_limit(None, Some("21:00".into()), None).is_err());
        assert!(validate_kid_limit(None, Some("25:00".into()), Some("07:00".into())).is_err());
        assert!(validate_kid_limit(Some(1441), None, None).is_err());
    }
}
