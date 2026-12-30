//! Exhaustive per-kid statistics over the AdGuard query log.
//! Pure aggregation over already-fetched queries (see main.rs for the
//! paged fetch + 60s cache), so it is unit-testable without AdGuard.

use crate::config::{match_profile, Config, KidProfile};
use crate::models::DnsQuery;
use chrono::{DateTime, Local, Utc};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatsDomain {
    pub domain: String,
    pub queries: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReasonCount {
    pub reason: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientBreakdown {
    pub client_ip: String,
    pub client_name: Option<String>,
    pub queries: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SeriesPoint {
    pub label: String,
    pub queries: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Visit {
    pub time: DateTime<Utc>,
    pub domain: String,
    pub blocked: bool,
    pub reason: String,
    pub client_ip: String,
    pub client_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KidStats {
    pub profile_id: String,
    pub profile_name: String,
    pub window_hours: u64,
    pub generated_at: DateTime<Utc>,
    pub source: String,
    pub entries_scanned: usize,
    pub truncated: bool,
    pub oldest_entry: Option<DateTime<Utc>>,
    pub total_queries: u64,
    pub blocked_queries: u64,
    pub allowed_queries: u64,
    pub blocked_percent: f64,
    pub unique_domains: u64,
    pub session_count: u64,
    pub total_active_secs: i64,
    pub top_domains: Vec<StatsDomain>,
    pub top_blocked_domains: Vec<StatsDomain>,
    pub by_reason: Vec<ReasonCount>,
    pub by_client: Vec<ClientBreakdown>,
    pub series: Vec<SeriesPoint>,
    pub recent_visits: Vec<Visit>,
}

pub fn build_kid_stats(
    profile: &KidProfile,
    profiles: &[KidProfile],
    all_queries: &[DnsQuery],
    cfg: &Config,
    window_hours: u64,
    source: &str,
    entries_scanned: usize,
    truncated: bool,
    now: DateTime<Utc>,
) -> KidStats {
    let matched: Vec<DnsQuery> = all_queries.iter()
        .filter(|q| match_profile(profiles, &q.client_ip, q.client_name.as_deref()).map(|p| p.id == profile.id).unwrap_or(false))
        .cloned()
        .collect();

    let total = matched.len() as u64;
    let blocked = matched.iter().filter(|q| q.blocked).count() as u64;

    // Domain aggregates.
    let mut dom_map: HashMap<String, (u64, u64)> = HashMap::new(); // domain -> (queries, blocked)
    for q in &matched {
        let e = dom_map.entry(q.domain.clone()).or_insert((0, 0));
        e.0 += 1;
        if q.blocked { e.1 += 1; }
    }
    let unique_domains = dom_map.len() as u64;
    let mut top_domains: Vec<StatsDomain> = dom_map.iter().map(|(d, (n, b))| StatsDomain { domain: d.clone(), queries: *n, blocked: *b }).collect();
    top_domains.sort_by(|a, b| b.queries.cmp(&a.queries).then(a.domain.cmp(&b.domain)));
    top_domains.truncate(50);
    let mut top_blocked_domains: Vec<StatsDomain> = dom_map.iter()
        .filter(|(_, (_, b))| *b > 0)
        .map(|(d, (n, b))| StatsDomain { domain: d.clone(), queries: *n, blocked: *b })
        .collect();
    top_blocked_domains.sort_by(|a, b| b.blocked.cmp(&a.blocked).then(a.domain.cmp(&b.domain)));
    top_blocked_domains.truncate(50);

    // Status/reason breakdown.
    let mut reason_map: HashMap<String, u64> = HashMap::new();
    for q in &matched {
        let label = if q.reason.trim().is_empty() { "(no reason)".to_string() } else { q.reason.clone() };
        *reason_map.entry(label).or_insert(0) += 1;
    }
    let mut by_reason: Vec<ReasonCount> = reason_map.into_iter().map(|(reason, count)| ReasonCount { reason, count }).collect();
    by_reason.sort_by(|a, b| b.count.cmp(&a.count).then(a.reason.cmp(&b.reason)));

    // Per-device (IP) breakdown.
    let mut client_map: HashMap<String, (Option<String>, u64, u64)> = HashMap::new();
    for q in &matched {
        let e = client_map.entry(q.client_ip.clone()).or_insert((q.client_name.clone(), 0, 0));
        if e.0.is_none() { e.0 = q.client_name.clone(); }
        e.1 += 1;
        if q.blocked { e.2 += 1; }
    }
    let mut by_client: Vec<ClientBreakdown> = client_map.into_iter()
        .map(|(ip, (name, queries, blocked))| ClientBreakdown { client_ip: ip, client_name: name, queries, blocked })
        .collect();
    by_client.sort_by(|a, b| b.queries.cmp(&a.queries).then(a.client_ip.cmp(&b.client_ip)));
    by_client.truncate(20);

    // Time series: hourly buckets up to 72h, then daily (local date).
    let hourly = window_hours <= 72;
    let mut series_map: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for q in &matched {
        let local = q.time.with_timezone(&Local);
        let label = if hourly {
            local.format("%Y-%m-%d %H:00").to_string()
        } else {
            local.format("%Y-%m-%d").to_string()
        };
        let e = series_map.entry(label).or_insert((0, 0));
        e.0 += 1;
        if q.blocked { e.1 += 1; }
    }
    // Include empty buckets across the window so gaps are visible.
    let series: Vec<SeriesPoint> = {
        let mut out = Vec::new();
        // Iterate bucket starts from window start to now.
        let step_hours = if hourly { 1 } else { 24 };
        let mut cur = now - chrono::Duration::hours(window_hours as i64);
        // Align cur down to bucket boundary (local).
        loop {
            let local = cur.with_timezone(&Local);
            let label = if hourly {
                local.format("%Y-%m-%d %H:00").to_string()
            } else {
                local.format("%Y-%m-%d").to_string()
            };
            let (n, b) = series_map.get(&label).copied().unwrap_or((0, 0));
            out.push(SeriesPoint { label, queries: n, blocked: b });
            if cur >= now { break; }
            cur += chrono::Duration::hours(step_hours);
            if out.len() > 4000 { break; }
        }
        out
    };

    // Sessions within the window (reuse the sessionizer with a wide recent window).
    let mut cfg2 = cfg.clone();
    cfg2.recent_window_hours = window_hours as i64;
    let (active, recent) = crate::sessions::sessionize(matched.clone(), profiles, &cfg2, now);
    let session_count = (active.len() + recent.len()) as u64;
    let total_active_secs: i64 = active.iter().chain(recent.iter()).map(|s| s.duration_secs).sum();

    // Latest visits, newest first.
    let mut sorted = matched.clone();
    sorted.sort_by_key(|q| std::cmp::Reverse(q.time));
    let recent_visits: Vec<Visit> = sorted.iter().take(100).map(|q| Visit {
        time: q.time,
        domain: q.domain.clone(),
        blocked: q.blocked,
        reason: q.reason.clone(),
        client_ip: q.client_ip.clone(),
        client_name: q.client_name.clone(),
    }).collect();

    KidStats {
        profile_id: profile.id.clone(),
        profile_name: profile.name.clone(),
        window_hours,
        generated_at: now,
        source: source.to_string(),
        entries_scanned,
        truncated,
        oldest_entry: matched.iter().map(|q| q.time).min(),
        total_queries: total,
        blocked_queries: blocked,
        allowed_queries: total - blocked,
        blocked_percent: if total > 0 { (blocked as f64 * 100.0 / total as f64 * 10.0).round() / 10.0 } else { 0.0 },
        unique_domains,
        session_count,
        total_active_secs,
        top_domains,
        top_blocked_domains,
        by_reason,
        by_client,
        series,
        recent_visits,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use chrono::TimeZone;

    fn test_cfg() -> Config {
        Config {
            bind_addr: "127.0.0.1:0".into(), adguard_base_url: "http://x".into(),
            adguard_username: String::new(), adguard_password: String::new(),
            force_demo: true, ssid: "Family Pi Guard".into(),
            active_window_minutes: 5, session_gap_minutes: 10, recent_window_hours: 24,
            querylog_limit: 100, kids_config_path: String::new(), frontend_dir: String::new(),
            admin_token: String::new(), tick_seconds: 30, stats_max_entries: 50000, block_page_port: 8089,
        }
    }

    fn profiles() -> Vec<KidProfile> {
        vec![
            KidProfile { id: "kid-one".into(), name: "Kid One".into(), color: "#ec4899".into(), identifiers: vec!["192.168.50.11".into()] },
            KidProfile { id: "kid-two".into(), name: "Kid Two".into(), color: "#3b82f6".into(), identifiers: vec!["192.168.50.22".into()] },
        ]
    }

    fn q(ip: &str, domain: &str, at: DateTime<Utc>, blocked: bool) -> DnsQuery {
        DnsQuery {
            client_ip: ip.into(), client_name: Some("KidOneTablet".into()), domain: domain.into(),
            qtype: "A".into(), time: at, blocked,
            reason: if blocked { "FilteredBlackList".into() } else { "NotFilteredNotFound".into() },
        }
    }

    #[test]
    fn aggregates_only_that_kid() {
        let now = Utc.with_ymd_and_hms(2026, 12, 29, 12, 0, 0).unwrap();
        let h = chrono::Duration::hours(1);
        let queries = vec![
            q("192.168.50.11", "youtube.com", now - h, false),
            q("192.168.50.11", "youtube.com", now - h * 2, false),
            q("192.168.50.11", "ads.example.com", now - h * 3, true),
            q("192.168.50.22", "khanacademy.org", now - h, false), // kid-two — excluded
        ];
        let profs = profiles();
        let stats = build_kid_stats(&profs[0], &profs, &queries, &test_cfg(), 24, "adguard", queries.len(), false, now);
        assert_eq!(stats.total_queries, 3);
        assert_eq!(stats.blocked_queries, 1);
        assert_eq!(stats.allowed_queries, 2);
        assert_eq!(stats.unique_domains, 2);
        assert_eq!(stats.top_domains[0].domain, "youtube.com");
        assert_eq!(stats.top_domains[0].queries, 2);
        assert_eq!(stats.top_blocked_domains.len(), 1);
        assert_eq!(stats.top_blocked_domains[0].domain, "ads.example.com");
        assert!(stats.by_reason.iter().any(|r| r.reason == "FilteredBlackList" && r.count == 1));
        assert_eq!(stats.by_client.len(), 1);
        assert_eq!(stats.recent_visits.len(), 3);
        assert_eq!(stats.recent_visits[0].domain, "youtube.com"); // newest first
        assert!(!stats.series.is_empty());
        assert!(stats.series.iter().map(|p| p.queries).sum::<u64>() == 3);
    }
}
