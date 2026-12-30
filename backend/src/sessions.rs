use crate::config::{match_profile, Config, KidProfile};
use crate::models::{DnsQuery, DomainCount, Session};
use chrono::{DateTime, Utc};
use std::collections::HashMap;

/// Sessionize raw DNS queries into per-device sessions, then split them
/// into two strictly separate buckets:
///
/// * ACTIVE — last query was within `active_window_minutes` (default 5m).
/// * RECENT — last query was earlier, but inside the recent window (default 24h).
///
/// A new session starts when a device is quiet for longer than
/// `session_gap_minutes` (default 10m). This is the core logic that the old
/// Python page blurred together — here the split happens on the server,
/// so the UI never has to guess.
pub fn sessionize(queries: Vec<DnsQuery>, profiles: &[KidProfile], cfg: &Config, now: DateTime<Utc>) -> (Vec<Session>, Vec<Session>) {
    // Group by device (ip + client name).
    let mut by_client: HashMap<(String, String), Vec<DnsQuery>> = HashMap::new();
    for q in queries {
        let key = (q.client_ip.clone(), q.client_name.clone().unwrap_or_default());
        by_client.entry(key).or_default().push(q);
    }

    let gap = chrono::Duration::minutes(cfg.session_gap_minutes.max(1));
    let active_window = chrono::Duration::minutes(cfg.active_window_minutes.max(1));
    let recent_window = chrono::Duration::hours(cfg.recent_window_hours.max(1));

    let mut active: Vec<Session> = Vec::new();
    let mut recent: Vec<Session> = Vec::new();

    for ((ip, client_name), mut qs) in by_client {
        qs.sort_by_key(|q| q.time);
        let profile = match_profile(profiles, &ip, if client_name.is_empty() { None } else { Some(&client_name) });

        // Split into chunks wherever the gap exceeds the session gap.
        let mut chunks: Vec<Vec<DnsQuery>> = Vec::new();
        let mut cur: Vec<DnsQuery> = Vec::new();
        for q in qs {
            if let Some(last) = cur.last() {
                if q.time - last.time > gap {
                    chunks.push(std::mem::take(&mut cur));
                }
            }
            cur.push(q);
        }
        if !cur.is_empty() { chunks.push(cur); }

        for chunk in chunks {
            let started_at = chunk.first().unwrap().time;
            let last_seen_at = chunk.last().unwrap().time;
            let age = now - last_seen_at;

            let (status, bucket) = if age <= active_window {
                ("active", &mut active)
            } else if age <= recent_window {
                ("recent", &mut recent)
            } else {
                continue; // older than the recent window: not shown
            };

            let mut domain_map: HashMap<String, DomainCount> = HashMap::new();
            let mut blocked_count: u64 = 0;
            for q in &chunk {
                if q.blocked { blocked_count += 1; }
                let e = domain_map.entry(q.domain.clone()).or_insert(DomainCount { domain: q.domain.clone(), count: 0, blocked: 0 });
                e.count += 1;
                if q.blocked { e.blocked += 1; }
            }
            let mut top: Vec<DomainCount> = domain_map.values().cloned().collect();
            top.sort_by(|a, b| b.count.cmp(&a.count).then(a.domain.cmp(&b.domain)));
            let unique = top.len() as u64;
            top.truncate(5);

            // Latest domains, most recent first, de-duplicated, max 5.
            let mut latest: Vec<String> = Vec::new();
            for q in chunk.iter().rev() {
                if !latest.contains(&q.domain) {
                    latest.push(q.domain.clone());
                    if latest.len() >= 5 { break; }
                }
            }

            let query_count = chunk.len() as u64;
            bucket.push(Session {
                id: format!("{}-{}", ip.replace('.', "-").replace(':', "-"), started_at.timestamp()),
                profile_id: profile.as_ref().map(|p| p.id.clone()),
                // Unmatched devices show their hostname (AdGuard client name
                // or DHCP lease hostname) instead of a generic "Other device".
                profile_name: profile.as_ref().map(|p| p.name.clone()).unwrap_or_else(|| {
                    if client_name.trim().is_empty() { "Other device".to_string() } else { client_name.clone() }
                }),
                profile_color: profile.as_ref().map(|p| p.color.clone()).unwrap_or_else(|| "#64748b".to_string()),
                client_ip: ip.clone(),
                client_name: if client_name.is_empty() { None } else { Some(client_name.clone()) },
                started_at,
                last_seen_at,
                duration_secs: (last_seen_at - started_at).num_seconds().max(0),
                query_count,
                blocked_count,
                allowed_count: query_count.saturating_sub(blocked_count),
                unique_domain_count: unique,
                top_domains: top,
                latest_domains: latest,
                status: status.to_string(),
            });
        }
    }

    active.sort_by_key(|s| std::cmp::Reverse(s.last_seen_at));
    recent.sort_by_key(|s| std::cmp::Reverse(s.last_seen_at));
    (active, recent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use chrono::TimeZone;

    fn cfg() -> Config {
        Config {
            bind_addr: "127.0.0.1:0".into(), adguard_base_url: "http://x".into(),
            adguard_username: String::new(), adguard_password: String::new(),
            force_demo: true, ssid: "Family Pi Guard".into(),
            active_window_minutes: 5, session_gap_minutes: 10, recent_window_hours: 24,
            querylog_limit: 100, kids_config_path: String::new(), frontend_dir: String::new(), admin_token: String::new(), tick_seconds: 30, stats_max_entries: 50000, block_page_port: 8089,
        }
    }
    fn profiles() -> Vec<KidProfile> {
        vec![
            KidProfile { id: "kid-one".into(), name: "Kid One".into(), color: "#ec4899".into(), identifiers: vec!["kid-one".into(), "192.168.0.101".into()] },
            KidProfile { id: "kid-two".into(), name: "Kid Two".into(), color: "#3b82f6".into(), identifiers: vec!["kid-two".into(), "192.168.0.102".into()] },
        ]
    }
    fn q(ip: &str, name: &str, domain: &str, mins_ago: i64, now: DateTime<Utc>, blocked: bool) -> DnsQuery {
        DnsQuery { client_ip: ip.into(), client_name: Some(name.into()), domain: domain.into(), qtype: "A".into(),
                   time: now - chrono::Duration::minutes(mins_ago), blocked,
                   reason: if blocked { "FilteredBlackList".into() } else { "NotFilteredNotFound".into() } }
    }

    #[test]
    fn active_is_last_5_minutes_recent_is_earlier() {
        let now = Utc.with_ymd_and_hms(2026, 12, 28, 12, 0, 0).unwrap();
        let queries = vec![
            // Kid One: continuous session (gaps < 10m), last query 2 min ago -> ACTIVE
            q("192.168.0.101", "Kid One-iPad", "youtube.com", 20, now, false),
            q("192.168.0.101", "Kid One-iPad", "ads.example.com", 12, now, true),
            q("192.168.0.101", "Kid One-iPad", "googlevideo.com", 2, now, false),
            // Kid Two: continuous session (gaps < 10m), last query 47 min ago -> RECENT
            q("192.168.0.102", "Kid Two-Tablet", "khanacademy.org", 95, now, false),
            q("192.168.0.102", "Kid Two-Tablet", "cdn.example.com", 87, now, false),
            q("192.168.0.102", "Kid Two-Tablet", "tracker.example.com", 47, now, true),
        ];
        // Kid Two entries at 87m -> 47m are 40m apart, so the gap rule DOES
        // split those into two recent sessions. Both must still be Kid Two's.
        let (active, recent) = sessionize(queries, &profiles(), &cfg(), now);
        assert_eq!(active.len(), 1, "exactly one active session");
        assert_eq!(active[0].profile_id.as_deref(), Some("kid-one"));
        assert_eq!(active[0].status, "active");
        assert_eq!(active[0].blocked_count, 1);
        assert!(!recent.is_empty());
        assert!(recent.iter().all(|s| s.status == "recent" && s.profile_id.as_deref() == Some("kid-two")));
    }

    #[test]
    fn gap_over_10_minutes_starts_new_session() {
        let now = Utc.with_ymd_and_hms(2026, 12, 28, 12, 0, 0).unwrap();
        let queries = vec![
            q("192.168.0.101", "Kid One-iPad", "a.com", 100, now, false),
            q("192.168.0.101", "Kid One-iPad", "b.com", 96, now, false),
            q("192.168.0.101", "Kid One-iPad", "c.com", 30, now, false), // 66m gap -> new session
            q("192.168.0.101", "Kid One-iPad", "d.com", 28, now, false),
        ];
        let (active, recent) = sessionize(queries, &profiles(), &cfg(), now);
        assert!(active.is_empty(), "last query 28m ago is not active with a 5m window");
        assert_eq!(recent.len(), 2, "gap rule must produce two separate recent sessions");
    }

    #[test]
    fn shared_laptop_hostname_does_not_steal_kid_two() {
        // Real household mapping: Kid Two = Family Pi Guard lease 192.168.0.22 of the
        // shared laptop SharedLaptop. The same laptop on the parents' other
        // SSID has a different IP and must land on "Shared laptop", NOT Kid Two.
        let now = Utc.with_ymd_and_hms(2026, 12, 28, 12, 0, 0).unwrap();
        let household = vec![
            KidProfile { id: "kid-one".into(), name: "Kid One".into(), color: "#ec4899".into(),
                         identifiers: vec!["192.168.0.11".into(), "KidOneTablet".into()] },
            KidProfile { id: "kid-two".into(), name: "Kid Two".into(), color: "#3b82f6".into(),
                         identifiers: vec!["192.168.0.22".into(), "192.168.50.22".into()] },
            KidProfile { id: "shared-laptop".into(), name: "Shared laptop".into(), color: "#64748b".into(),
                         identifiers: vec!["SharedLaptop".into()] },
        ];
        let queries = vec![
            // Kid Two on Family Pi Guard: .22 + hostname SharedLaptop -> Kid Two (IP wins)
            q("192.168.0.22", "SharedLaptop", "khanacademy.org", 60, now, false),
            // Parent on other SSID: same hostname, different IP -> Shared laptop
            q("192.168.0.55", "SharedLaptop", "www.bbc.com", 50, now, false),
            q("192.168.0.55", "SharedLaptop", "outlook.office365.com", 44, now, false),
            // Kid One by IP and by hostname-only
            q("192.168.0.11", "KidOneTablet", "youtube.com", 1, now, false),
            q("192.168.0.77", "KidOneTablet", "googlevideo.com", 30, now, false),
        ];
        let (active, recent) = sessionize(queries, &household, &cfg(), now);
        let by_ip = |ip: &str| -> Option<String> {
            active.iter().chain(recent.iter()).find(|s| s.client_ip == ip)
                .and_then(|s| s.profile_id.clone())
        };
        assert_eq!(by_ip("192.168.0.22").as_deref(), Some("kid-two"), "Family Pi Guard IP must win over shared hostname");
        assert_eq!(by_ip("192.168.0.55").as_deref(), Some("shared-laptop"), "other-SSID IP + same hostname must not be Kid Two");
        assert_eq!(by_ip("192.168.0.11").as_deref(), Some("kid-one"));
        assert_eq!(by_ip("192.168.0.77").as_deref(), Some("kid-one"), "hostname fallback still maps Kid One");
    }

    #[test]
    fn hostname_used_when_no_profile_match() {
        let now = Utc.with_ymd_and_hms(2026, 12, 28, 12, 0, 0).unwrap();
        let queries = vec![q("192.168.50.27", "OnePlus-15", "example.com", 1, now, false)];
        let (active, _recent) = sessionize(queries, &profiles(), &cfg(), now);
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].profile_id, None);
        assert_eq!(active[0].profile_name, "OnePlus-15", "unmatched devices must show hostname, not 'Other device'");
    }

    #[test]
    fn boundary_exactly_5_minutes_is_still_active() {
        let now = Utc.with_ymd_and_hms(2026, 12, 28, 12, 0, 0).unwrap();
        let queries = vec![q("192.168.0.102", "Kid Two", "x.com", 5, now, false)];
        let (active, recent) = sessionize(queries, &profiles(), &cfg(), now);
        assert_eq!(active.len(), 1);
        assert!(recent.is_empty());
    }
}
