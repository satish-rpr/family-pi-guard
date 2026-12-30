use chrono::{DateTime, Utc};
use serde::Serialize;

#[derive(Debug, Clone)]
#[allow(dead_code)] // qtype is parsed for completeness/future filtering
pub struct DnsQuery {
    pub client_ip: String,
    pub client_name: Option<String>,
    pub domain: String,
    pub qtype: String,
    pub time: DateTime<Utc>,
    pub blocked: bool,
    /// Raw AdGuard reason (e.g. FilteredBlackList, NotFilteredNotFound); "" if absent.
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainCount {
    pub domain: String,
    pub count: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    pub id: String,
    /// "kid-one" | "kid-two" | null (unknown/other device)
    pub profile_id: Option<String>,
    pub profile_name: String,
    pub profile_color: String,
    pub client_ip: String,
    pub client_name: Option<String>,
    pub started_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub duration_secs: i64,
    pub query_count: u64,
    pub blocked_count: u64,
    pub allowed_count: u64,
    pub unique_domain_count: u64,
    pub top_domains: Vec<DomainCount>,
    /// Most recent domains first (live ticker in the Active view).
    pub latest_domains: Vec<String>,
    /// "active" = last query within ACTIVE_WINDOW_MINUTES (5m by default)
    /// "recent" = ended earlier, inside the recent window
    pub status: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionsResponse {
    pub source: String, // "adguard" | "demo"
    pub generated_at: DateTime<Utc>,
    pub active_window_minutes: i64,
    pub session_gap_minutes: i64,
    pub ssid: String,
    pub active: Vec<Session>,
    pub recent: Vec<Session>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionListResponse {
    pub source: String,
    pub generated_at: DateTime<Utc>,
    pub active_window_minutes: i64,
    pub sessions: Vec<Session>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSummary {
    pub profile_id: String,
    pub name: String,
    pub color: String,
    pub active_now: bool,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub current_session_id: Option<String>,
    pub total_queries: u64,
    pub total_blocked: u64,
    pub session_count: u64,
    pub active_session_count: u64,
    pub recent_session_count: u64,
    pub top_domains: Vec<DomainCount>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientInfo {
    pub name: String,
    pub ids: Vec<String>,
    pub profile_id: Option<String>,
    pub profile_name: Option<String>,
    pub use_global_settings: bool,
    /// AdGuard client-level block ("kick off"): true = this client's DNS is blocked.
    pub blocked: bool,
    pub filtering_enabled: Option<bool>,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddProfileRequest {
    pub name: String,
    #[serde(default)]
    pub identifiers: Vec<String>,
    #[serde(default)]
    pub color: Option<String>,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KickRequest {
    /// true = kick off (block in AdGuard); false = allow back
    pub blocked: bool,
    /// Allow-back override length in minutes (default 30 when omitted).
    #[serde(default)]
    pub extend_minutes: Option<u32>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KickResponse {
    pub profile_id: String,
    pub profile_name: String,
    pub blocked: bool,
    /// true when AdGuard actually applied and verified the change.
    pub adguard_applied: bool,
    pub demo: bool,
    pub macs_blocked: Vec<String>,
    pub nft_applied: bool,
    pub message: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateLimitsRequest {
    /// null/missing/0 = no daily cap
    #[serde(default)]
    pub daily_minutes: Option<u32>,
    #[serde(default)]
    pub quiet_start: Option<String>,
    #[serde(default)]
    pub quiet_end: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LimitStatus {
    pub profile_id: String,
    pub profile_name: String,
    pub daily_limit_minutes: Option<u32>,
    pub quiet_start: Option<String>,
    pub quiet_end: Option<String>,
    pub used_seconds_today: u64,
    pub remaining_seconds: Option<i64>,
    pub quiet_active_now: bool,
    pub auto_blocked: bool,
    pub manual_blocked: bool,
    /// "daily" | "quiet" when auto-blocked by a time limit.
    pub block_reason: Option<String>,
    pub override_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kick_request_extend_minutes_camel_case() {
        // Frontend sends extendMinutes (camelCase); without rename_all this
        // was silently ignored and every extension fell back to 30m.
        let r: KickRequest = serde_json::from_str(r#"{"blocked":false,"extendMinutes":45}"#).unwrap();
        assert_eq!(r.extend_minutes, Some(45));
        let r2: KickRequest = serde_json::from_str(r#"{"blocked":true}"#).unwrap();
        assert_eq!(r2.extend_minutes, None);
        let r0: KickRequest = serde_json::from_str(r#"{"blocked":false,"extendMinutes":0}"#).unwrap();
        assert_eq!(r0.extend_minutes, Some(0));
    }
}
