use crate::models::DnsQuery;
use chrono::{DateTime, Duration, Utc};

fn q(ip: &str, name: &str, domain: &str, mins_ago: i64, now: DateTime<Utc>, blocked: bool) -> DnsQuery {
    DnsQuery {
        client_ip: ip.into(),
        client_name: Some(name.into()),
        domain: domain.into(),
        qtype: "A".into(),
        time: now - Duration::minutes(mins_ago),
        blocked,
        reason: if blocked { "FilteredBlackList".into() } else { "NotFilteredNotFound".into() },
    }
}

/// Deterministic demo dataset (relative to "now") used ONLY when real
/// AdGuard credentials are missing/unreachable. The API marks it
/// source="demo" and the UI shows a DEMO badge — it is never silently
/// presented as live data.
///
/// Kid One      : 192.168.0.11 / KidOneTablet, last query <1m ago      -> ACTIVE
/// Kid Two         : 192.168.0.22 / SharedLaptop on Family Pi Guard, ended 47m   -> RECENT
/// Kid Two         : earlier Family Pi Guard session ~4h ago                  -> RECENT
/// Shared laptop : SharedLaptop on the OTHER SSID (different IP .55),
///                 ended ~2.8h ago                                  -> RECENT
///                 (hostname alone must NOT be attributed to Kid Two;
///                  the .22 IP match wins for Kid Two — see config.rs)
/// Guest         : unknown device, ~2h ago                          -> RECENT (Other)
pub fn demo_queries(now: DateTime<Utc>) -> Vec<DnsQuery> {
    let n_ip = "192.168.0.11"; // Kid One, Family Pi Guard
    let t_ip = "192.168.0.22"; // Kid Two, Family Pi Guard lease of the shared laptop
    let s_ip = "192.168.0.55"; // same laptop (SharedLaptop), parent/other SSID
    let mut v = vec![
        // --- Kid One (KidOneTablet), active session (started 18 min ago) ---
        q(n_ip, "KidOneTablet", "www.youtube.com", 18, now, false),
        q(n_ip, "KidOneTablet", "i.ytimg.com", 17, now, false),
        q(n_ip, "KidOneTablet", "googlevideo.com", 15, now, false),
        q(n_ip, "KidOneTablet", "ads.doubleclick.net", 12, now, true),
        q(n_ip, "KidOneTablet", "www.google.com", 9, now, false),
        q(n_ip, "KidOneTablet", "kids.britannica.com", 6, now, false),
        q(n_ip, "KidOneTablet", "googlevideo.com", 3, now, false),
        q(n_ip, "KidOneTablet", "i.ytimg.com", 1, now, false),
        q(n_ip, "KidOneTablet", "safebrowsing.googleapis.com", 0, now, false),
        // --- Kid Two (SharedLaptop @ 192.168.0.22, Family Pi Guard), recent session ---
        q(t_ip, "SharedLaptop", "www.khanacademy.org", 95, now, false),
        q(t_ip, "SharedLaptop", "cdn.khanacademy.org", 88, now, false),
        q(t_ip, "SharedLaptop", "api.mixpanel.com", 79, now, true),
        q(t_ip, "SharedLaptop", "www.mathway.com", 71, now, false),
        q(t_ip, "SharedLaptop", "www.google.com", 63, now, false),
        q(t_ip, "SharedLaptop", "graph.facebook.com", 55, now, true),
        q(t_ip, "SharedLaptop", "www.khanacademy.org", 47, now, false),
        // --- Kid Two, earlier Family Pi Guard session (~4h ago) ---
        q(t_ip, "SharedLaptop", "www.youtube.com", 245, now, false),
        q(t_ip, "SharedLaptop", "googlevideo.com", 238, now, false),
        q(t_ip, "SharedLaptop", "safebrowsing.googleapis.com", 231, now, false),
        // --- Shared laptop (SharedLaptop, OTHER SSID/IP) — parent, NOT Kid Two ---
        q(s_ip, "SharedLaptop", "www.bbc.com", 182, now, false),
        q(s_ip, "SharedLaptop", "outlook.office365.com", 174, now, false),
        q(s_ip, "SharedLaptop", "px.ads.linkedin.com", 166, now, true),
        // --- Unknown guest device, ~2h ago ---
        q("192.168.0.120", "unknown-device", "www.netflix.com", 125, now, false),
        q("192.168.0.120", "unknown-device", "api-global.netflix.com", 118, now, false),
    ];
    // Spread the "0 minutes ago" query a few seconds into the past.
    if let Some(last) = v.iter_mut().find(|x| x.client_ip == n_ip && x.domain.contains("safebrowsing")) {
        last.time = now - Duration::seconds(42);
    }
    v
}
