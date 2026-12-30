mod adguard;
mod config;
mod demo;
mod models;
mod sessions;
mod blockpage;
mod kidstats;
mod timelimits;

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json},
    routing::{delete, get, post, put},
    Router,
};
use chrono::{Local, Timelike, Utc};
use config::{match_profile, Config, KidLimit, KidProfile};
use models::*;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};

#[derive(Clone)]
pub struct SessionInfo {
    pub username: String,
    pub expires: chrono::DateTime<Utc>,
}

fn gen_token() -> String {
    // Production (Linux/Pi): OS randomness. Fallback: hash time+pid+counter
    // with freshly-keyed SipHash (RandomState draws OS-random keys).
    let mut buf = [0u8; 32];
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut buf).is_ok() {
                return buf.iter().map(|b| format!("{b:02x}")).collect();
            }
        }
    }
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hash, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static CTR: AtomicU64 = AtomicU64::new(0);
    let c = CTR.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let mut out = String::new();
    for i in 0..4u64 {
        let mut h = RandomState::new().build_hasher();
        nanos.hash(&mut h);
        (std::process::id() as u128).hash(&mut h);
        c.hash(&mut h);
        i.hash(&mut h);
        out.push_str(&format!("{:016x}", h.finish()));
    }
    out.truncate(64);
    out
}

fn cookie_value_from_str(cookie_header: &str, name: &str) -> Option<String> {
    cookie_header.split(';').map(|p| p.trim()).find_map(|p| {
        p.strip_prefix(&format!("{name}=")).map(|v| v.trim().to_string())
    })
}

#[derive(Clone)]
pub struct AppState {
    cfg: Arc<Config>,
    profiles: Arc<RwLock<Vec<KidProfile>>>,
    limits: Arc<RwLock<std::collections::HashMap<String, KidLimit>>>,
    usage: Arc<RwLock<timelimits::UsageLedger>>,
    usage_path: Arc<std::path::PathBuf>,
    sessions: Arc<RwLock<std::collections::HashMap<String, SessionInfo>>>,
    stats_cache: Arc<RwLock<Option<(std::time::Instant, chrono::DateTime<Utc>, Vec<crate::models::DnsQuery>, bool)>>> ,
    kids_path: Arc<std::path::PathBuf>,
    adguard: adguard::AdGuardClient,
}

type ApiErr = (StatusCode, Json<serde_json::Value>);

fn err_json(status: StatusCode, msg: impl Into<String>) -> ApiErr {
    (status, Json(serde_json::json!({"error": msg.into()})))
}

impl AppState {
    async fn profile_list(&self) -> Vec<KidProfile> {
        self.profiles.read().await.clone()
    }

    /// Mutations (add/remove/kick) require X-Admin-Token only when
    /// ADMIN_TOKEN is configured on the server; empty token = LAN-trusted.
    fn require_admin(&self, headers: &HeaderMap) -> Result<(), ApiErr> {
        if self.cfg.admin_token.is_empty() { return Ok(()); }
        let given = headers.get("x-admin-token").and_then(|v| v.to_str().ok()).unwrap_or("");
        if given == self.cfg.admin_token {
            Ok(())
        } else {
            Err(err_json(StatusCode::UNAUTHORIZED, "Admin token required for this change. Set ADMIN_TOKEN in .env on the server, then enter the same token in the portal (it is stored only in this browser)."))
        }
    }

    async fn persist_state(&self, profiles: &[KidProfile], limits: &std::collections::HashMap<String, KidLimit>) -> Result<(), ApiErr> {
        config::save_kids(&self.kids_path, profiles, limits).map_err(|e| {
            err_json(StatusCode::INTERNAL_SERVER_ERROR, format!("Could not save profiles to {}: {e:#}", self.kids_path.display()))
        })
    }

    /// Load queries from AdGuard, falling back to labelled demo data.
    async fn load_queries(&self) -> (Vec<crate::models::DnsQuery>, String) {
        if self.cfg.use_demo() {
            tracing::debug!("demo mode (FORCE_DEMO or missing ADGUARD_USERNAME/PASSWORD)");
            return (demo::demo_queries(Utc::now()), "demo".to_string());
        }
        match self.adguard.fetch_querylog(self.cfg.querylog_limit).await {
            Ok(qs) => (qs, "adguard".to_string()),
            Err(e) => {
                tracing::warn!("AdGuard fetch failed ({e:#}); falling back to DEMO data");
                (demo::demo_queries(Utc::now()), "demo".to_string())
            }
        }
    }

    async fn load_split(&self, recent_hours_override: Option<i64>) -> SessionsResponse {
        let (queries, source) = self.load_queries().await;
        let mut cfg = (*self.cfg).clone();
        if let Some(h) = recent_hours_override {
            if h > 0 { cfg.recent_window_hours = h; }
        }
        let profs = self.profile_list().await;
        let (active, recent) = sessions::sessionize(queries, &profs, &cfg, Utc::now());
        SessionsResponse {
            source,
            generated_at: Utc::now(),
            active_window_minutes: cfg.active_window_minutes,
            session_gap_minutes: cfg.session_gap_minutes,
            ssid: self.cfg.ssid.clone(),
            active,
            recent,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HealthResponse {
    status: String,
    version: String,
    ssid: String,
    source: String, // "adguard" | "demo" - what /api/sessions would serve right now (credential-based)
    demo_mode: bool,
    adguard_base_url: String,
    adguard_reachable: bool,
    active_window_minutes: i64,
    profiles: Vec<String>,
    generated_at: chrono::DateTime<Utc>,
}

async fn health(State(s): State<AppState>) -> Json<HealthResponse> {
    let reachable = if s.cfg.use_demo() { false } else { s.adguard.reachable().await };
    let profs = s.profile_list().await;
    Json(HealthResponse {
        status: "ok".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        ssid: s.cfg.ssid.clone(),
        source: if s.cfg.use_demo() { "demo".into() } else { "adguard".into() },
        demo_mode: s.cfg.use_demo(),
        adguard_base_url: s.cfg.adguard_base_url.clone(),
        adguard_reachable: reachable,
        active_window_minutes: s.cfg.active_window_minutes,
        profiles: profs.iter().map(|p| p.name.clone()).collect(),
        generated_at: Utc::now(),
    })
}

async fn profiles(State(s): State<AppState>) -> Json<Vec<KidProfile>> {
    Json(s.profile_list().await)
}

/// POST /api/profiles — add a kid account (persisted to kids.json).
async fn add_profile(State(s): State<AppState>, headers: HeaderMap, Json(req): Json<AddProfileRequest>) -> impl IntoResponse {
    if let Err(e) = s.require_admin(&headers) { return e.into_response(); }
    let limits_snap = s.limits.read().await.clone();
    let mut profs = s.profiles.write().await;
    let profile = match config::validate_new_profile(&req.name, &req.identifiers, req.color.as_deref(), &profs) {
        Ok(p) => p,
        Err(m) => return err_json(StatusCode::BAD_REQUEST, m).into_response(),
    };
    profs.push(profile.clone());
    if let Err(e) = s.persist_state(&profs, &limits_snap).await {
        profs.pop();
        return e.into_response();
    }
    tracing::info!("added kid profile '{}' ({})", profile.name, profile.id);
    (StatusCode::CREATED, Json(profile)).into_response()
}

/// DELETE /api/profiles/{id} — remove an account from tracking.
/// (The AdGuard client itself and any block state are left untouched;
///  the device(s) simply become "Other device" in the dashboard.)
async fn delete_profile(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    if let Err(e) = s.require_admin(&headers) { return e.into_response(); }
    let mut limits_snap = s.limits.read().await.clone();
    let mut profs = s.profiles.write().await;
    if !profs.iter().any(|p| p.id == id) {
        return err_json(StatusCode::NOT_FOUND, format!("No account with id '{id}'")).into_response();
    }
    if profs.len() <= 1 {
        return err_json(StatusCode::BAD_REQUEST, "Keep at least one account in the portal.").into_response();
    }
    let backup = profs.clone();
    profs.retain(|p| p.id != id);
    limits_snap.remove(&id);
    if let Err(e) = s.persist_state(&profs, &limits_snap).await {
        *profs = backup;
        return e.into_response();
    }
    *s.limits.write().await = limits_snap;
    {
        let mut ledger = s.usage.write().await;
        ledger.manual_blocked.remove(&id);
        ledger.resume_block_at.remove(&id);
        ledger.auto_blocked.remove(&id);
        ledger.override_until.remove(&id);
        let _ = timelimits::save_ledger(&s.usage_path, &ledger);
    }
    tracing::info!("removed kid profile '{id}'");
    Json(serde_json::json!({"deleted": id, "profiles": profs.clone()})).into_response()
}

/// Record a manual kick/allow-back in the usage ledger: manual blocks are
/// never auto-lifted by time limits, and allow-back grants the +30 minute
/// override during which limits stay suppressed.
async fn apply_manual_ledger(s: &AppState, profile: &KidProfile, blocked: bool, extend_minutes: Option<u32>) {
    let mut ledger = s.usage.write().await;
    let was_blocked = ledger.auto_blocked.contains_key(&profile.id) || ledger.manual_blocked.contains_key(&profile.id);
    ledger.auto_blocked.remove(&profile.id);
    if blocked {
        ledger.manual_blocked.insert(profile.id.clone(), Utc::now().to_rfc3339());
        ledger.override_until.remove(&profile.id);
        ledger.resume_block_at.remove(&profile.id);
    } else {
        ledger.manual_blocked.remove(&profile.id);
        let mins = extend_minutes.filter(|m| *m > 0).unwrap_or(30) as i64;
        let until = Utc::now() + chrono::Duration::minutes(mins);
        ledger.override_until.insert(profile.id.clone(), until);
        if was_blocked {
            // Timed extension of an active block: re-apply the manual
            // block automatically when the extension expires.
            ledger.resume_block_at.insert(profile.id.clone(), until);
        }
    }
    if let Err(e) = timelimits::save_ledger(&s.usage_path, &ledger) {
        tracing::warn!("could not persist usage ledger: {e:#}");
    }
}

/// POST /api/profiles/{id}/block {blocked:bool} — kick off / allow back.
/// Blocking sets the matching AdGuard client's `blocked` flag: the device
/// stays associated to Family Pi Guard Wi-Fi but its DNS/internet is refused until
/// allowed back. Verified against AdGuard before reporting success.
async fn set_kick(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<String>, Json(req): Json<KickRequest>) -> impl IntoResponse {
    if let Err(e) = s.require_admin(&headers) { return e.into_response(); }
    let Some(profile) = s.profile_list().await.into_iter().find(|p| p.id == id) else {
        return err_json(StatusCode::NOT_FOUND, format!("No account with id '{id}'")).into_response();
    };
    if let Some(m) = req.extend_minutes {
        if m == 0 || m > 1440 {
            return err_json(StatusCode::BAD_REQUEST, "Extend minutes must be between 1 and 1440.").into_response();
        }
    }
    // Record intent first: manual blocks persist in the ledger and the
    // tick reconciler applies the MAC block whenever the device appears,
    // even if it is offline right now.
    apply_manual_ledger(&s, &profile, req.blocked, req.extend_minutes).await;
    if s.cfg.use_demo() {
        return Json(KickResponse {
            profile_id: profile.id.clone(), profile_name: profile.name.clone(), blocked: req.blocked,
            adguard_applied: false, demo: true, macs_blocked: vec![], nft_applied: false,
            message: format!("Demo mode: {} is {} (simulated - no AdGuard/nft change was made).", profile.name, if req.blocked { "kicked off" } else { "allowed back" }),
        }).into_response();
    }
    let outcome = s.adguard.apply_block_layers(&profile.identifiers, &profile.name, req.blocked, false, s.cfg.block_page_port).await;
    if req.blocked && !outcome.adguard_applied && !outcome.nft_applied && !outcome.macs.is_empty() {
        return err_json(StatusCode::BAD_GATEWAY, format!("Could not block {}: AdGuard: {} | nft MAC block failed for [{}]. The block intent is saved and will keep retrying automatically every 30s.", profile.name, outcome.adguard_error.as_deref().unwrap_or("not applied"), outcome.macs.join(", "))).into_response();
    }
    let extend_note = match req.extend_minutes {
        Some(m) if !req.blocked => format!(" (+{m} min extension)"),
        _ => String::new(),
    };
    let message = if req.blocked {
        if outcome.nft_applied {
            format!("{} kicked off: internet blocked on Family Pi Guard Wi-Fi for [{}]{}.", profile.name, outcome.macs.join(", "), if outcome.adguard_applied { " AdGuard client also blocked" } else { "" })
        } else if outcome.adguard_applied {
            format!("{} kicked off: AdGuard client blocked - no internet/DNS on Family Pi Guard until you tap Allow back.", profile.name)
        } else {
            format!("Block saved for {}: internet will shut off as soon as their device connects to Family Pi Guard (no device seen yet).", profile.name)
        }
    } else {
        format!("{} allowed back: internet restored{}.", profile.name, extend_note)
    };
    Json(KickResponse {
        profile_id: profile.id.clone(), profile_name: profile.name.clone(), blocked: req.blocked,
        adguard_applied: outcome.adguard_applied, demo: false,
        macs_blocked: outcome.macs.clone(), nft_applied: outcome.nft_applied,
        message,
    }).into_response()
}

async fn current_session(s: &AppState, headers: &HeaderMap) -> Option<SessionInfo> {
    let cookie = headers.get("cookie")?.to_str().ok()?;
    let token = cookie_value_from_str(cookie, "fpg_session")?;
    let mut map = s.sessions.write().await;
    let sess = map.get(&token)?.clone();
    if sess.expires <= Utc::now() {
        map.remove(&token);
        return None;
    }
    Some(sess)
}

/// Auth gate for /api/* (whitelist: health check, login, session probe).
/// Overview's server-side proxy logs in here with the AdGuard credentials
/// from its own session, so the kid-sessions tab works there too.
async fn require_auth(
    State(s): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = req.uri().path().to_string();
    if path == "/api/health" || path == "/api/auth/login" || path == "/api/auth/me" {
        return next.run(req).await;
    }
    if current_session(&s, req.headers()).await.is_some() {
        return next.run(req).await;
    }
    (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "Login required", "code": "auth_required"}))).into_response()
}

/// POST /api/auth/login — verify against AdGuard, issue session cookie.
async fn login(State(s): State<AppState>, Json(req): Json<LoginRequest>) -> impl IntoResponse {
    let user = req.username.trim().to_string();
    if user.is_empty() || req.password.is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "Username and password required").into_response();
    }
    let valid = if s.cfg.use_demo() {
        true // demo mode: no AdGuard to verify against (credentials missing by design)
    } else {
        match s.adguard.validate_credentials(&user, &req.password).await {
            Ok(v) => v,
            Err(e) => return err_json(StatusCode::BAD_GATEWAY, format!("Cannot reach AdGuard to verify login: {e:#}")).into_response(),
        }
    };
    if !valid {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "AdGuard rejected those credentials", "code": "auth_invalid"}))).into_response();
    }
    let token = gen_token();
    let expires = Utc::now() + chrono::Duration::hours(12);
    {
        let mut map = s.sessions.write().await;
        let now = Utc::now();
        map.retain(|_, v| v.expires > now);
        map.insert(token.clone(), SessionInfo { username: user.clone(), expires });
    }
    let mut resp = Json(serde_json::json!({"ok": true, "user": user})).into_response();
    resp.headers_mut().insert(
        axum::http::header::SET_COOKIE,
        format!("fpg_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200").parse().unwrap(),
    );
    resp
}

/// POST /api/auth/logout — drop the session server-side + clear cookie.
async fn logout(State(s): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Some(cookie) = headers.get("cookie").and_then(|v| v.to_str().ok()) {
        if let Some(token) = cookie_value_from_str(cookie, "fpg_session") {
            s.sessions.write().await.remove(&token);
        }
    }
    let mut resp = Json(serde_json::json!({"ok": true})).into_response();
    resp.headers_mut().insert(
        axum::http::header::SET_COOKIE,
        "fpg_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0".parse().unwrap(),
    );
    resp
}

/// GET /api/auth/me — session probe for the portal login gate (always 200).
async fn me(State(s): State<AppState>, headers: HeaderMap) -> Json<serde_json::Value> {
    match current_session(&s, &headers).await {
        Some(sess) => Json(serde_json::json!({"authenticated": true, "username": sess.username})),
        None => Json(serde_json::json!({"authenticated": false})),
    }
}

/// GET /api/kids/{id}/stats?hours=168 — exhaustive per-kid query-log stats
/// (top domains, blocked, by-reason, by-device, time series, recent visits).
/// Fetches are cached 60s because a 90-day window can page through the
/// whole query log.
async fn kid_stats(State(s): State<AppState>, Path(id): Path<String>, Query(params): Query<HashMap<String, String>>) -> impl IntoResponse {
    let hours: u64 = params.get("hours").and_then(|v| v.parse().ok()).unwrap_or(168);
    if hours == 0 || hours > 2160 {
        return err_json(StatusCode::BAD_REQUEST, "hours must be between 1 and 2160 (90 days).").into_response();
    }
    let profs = s.profile_list().await;
    let Some(profile) = profs.iter().find(|p| p.id == id).cloned() else {
        return err_json(StatusCode::NOT_FOUND, format!("No account with id '{id}'")).into_response();
    };
    let since = Utc::now() - chrono::Duration::hours(hours as i64);
    let (queries, truncated, source): (Vec<crate::models::DnsQuery>, bool, &str) = if s.cfg.use_demo() {
        (demo::demo_queries(Utc::now()).into_iter().filter(|q| q.time >= since).collect(), false, "demo")
    } else {
        let cached = {
            let c = s.stats_cache.read().await.clone();
            c.filter(|(at, csince, _, _)| at.elapsed().as_secs() < 300 && *csince <= since)
        };
        match cached {
            Some((_, _, qs, trunc)) => (qs, trunc, "adguard"),
            None => match s.adguard.fetch_querylog_window(since, s.cfg.stats_max_entries).await {
                Ok((qs, trunc)) => {
                    *s.stats_cache.write().await = Some((std::time::Instant::now(), since, qs.clone(), trunc));
                    (qs, trunc, "adguard")
                }
                Err(e) => return err_json(StatusCode::BAD_GATEWAY, format!("AdGuard query log fetch failed: {e:#}")).into_response(),
            },
        }
    };
    let cfg_snapshot = (*s.cfg).clone();
    // Filter to this kid first, then enrich only their queries (reverse
    // lookups for the whole household were a major part of the latency).
    let total_scanned = queries.len();
    let mut matched: Vec<crate::models::DnsQuery> = queries.into_iter()
        .filter(|q| config::match_profile(&profs, &q.client_ip, q.client_name.as_deref()).map(|p| p.id == profile.id).unwrap_or(false))
        .collect();
    s.adguard.fill_unknown_names(&mut matched).await;
    let stats = kidstats::build_kid_stats(&profile, &profs, &matched, &cfg_snapshot, hours, source, total_scanned, truncated, Utc::now());
    Json(stats).into_response()
}

/// GET /api/limits/status — per-kid usage today, quiet state, auto-block state.
async fn limits_status(State(s): State<AppState>) -> Json<Vec<LimitStatus>> {
    let profs = s.profile_list().await;
    let limits = s.limits.read().await.clone();
    let ledger = s.usage.read().await.clone();
    let now_local = Local::now();
    let today = now_local.format("%Y-%m-%d").to_string();
    let now_min = (now_local.hour() as u16) * 60 + now_local.minute() as u16;
    let now_utc = Utc::now();
    let out = profs.iter().map(|p| {
        let lim = limits.get(&p.id).cloned().unwrap_or_default();
        let used = if ledger.date == today { *ledger.seconds.get(&p.id).unwrap_or(&0) } else { 0 };
        let quiet_active_now = match (&lim.quiet_start, &lim.quiet_end) {
            (Some(a), Some(b)) => match (timelimits::parse_hhmm(a), timelimits::parse_hhmm(b)) {
                (Ok(sm), Ok(em)) => timelimits::quiet_active(sm, em, now_min),
                _ => false,
            },
            _ => false,
        };
        let auto_reason = ledger.auto_blocked.get(&p.id).cloned();
        LimitStatus {
            profile_id: p.id.clone(),
            profile_name: p.name.clone(),
            daily_limit_minutes: lim.daily_minutes.filter(|m| *m > 0),
            quiet_start: lim.quiet_start.clone(),
            quiet_end: lim.quiet_end.clone(),
            used_seconds_today: used,
            remaining_seconds: lim.daily_minutes.filter(|m| *m > 0).map(|m| ((m as i64) * 60 - used as i64).max(0)),
            quiet_active_now,
            auto_blocked: auto_reason.is_some(),
            manual_blocked: ledger.manual_blocked.contains_key(&p.id),
            block_reason: auto_reason,
            override_until: ledger.override_until.get(&p.id).copied().filter(|t| *t > now_utc),
        }
    }).collect();
    Json(out)
}

/// PUT /api/limits/{id} — set/clear a kid's daily cap + quiet hours.
/// Null/empty fields clear that part; changes apply within one tick (30s).
async fn update_limits(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<String>, Json(req): Json<UpdateLimitsRequest>) -> impl IntoResponse {
    if let Err(e) = s.require_admin(&headers) { return e.into_response(); }
    let profs = s.profile_list().await;
    if !profs.iter().any(|p| p.id == id) {
        return err_json(StatusCode::NOT_FOUND, format!("No account with id '{id}'")).into_response();
    }
    let limit = match timelimits::validate_kid_limit(req.daily_minutes, req.quiet_start, req.quiet_end) {
        Ok(l) => l,
        Err(m) => return err_json(StatusCode::BAD_REQUEST, m).into_response(),
    };
    let mut limits = s.limits.write().await;
    if limit.is_enabled() {
        limits.insert(id.clone(), limit.clone());
    } else {
        limits.remove(&id);
    }
    if let Err(e) = s.persist_state(&profs, &limits).await { return e.into_response(); }
    tracing::info!("updated time limits for '{id}': daily={:?} quiet={:?}-{:?}", limit.daily_minutes, limit.quiet_start, limit.quiet_end);
    Json(serde_json::json!({"profileId": id, "limits": limit})).into_response()
}

async fn sessions_all(State(s): State<AppState>, Query(params): Query<HashMap<String, String>>) -> Json<SessionsResponse> {
    let hours = params.get("hours").and_then(|v| v.parse().ok());
    Json(s.load_split(hours).await)
}

/// ACTIVE ONLY: last DNS query within ACTIVE_WINDOW_MINUTES (default 5m).
async fn sessions_active(State(s): State<AppState>) -> Json<SessionListResponse> {
    let r = s.load_split(None).await;
    Json(SessionListResponse { source: r.source, generated_at: r.generated_at, active_window_minutes: r.active_window_minutes, sessions: r.active })
}

/// RECENT ONLY: sessions that ended earlier, inside the recent window (default 24h).
async fn sessions_recent(State(s): State<AppState>, Query(params): Query<HashMap<String, String>>) -> Json<SessionListResponse> {
    let hours = params.get("hours").and_then(|v| v.parse().ok());
    let r = s.load_split(hours).await;
    Json(SessionListResponse { source: r.source, generated_at: r.generated_at, active_window_minutes: r.active_window_minutes, sessions: r.recent })
}

async fn summary(State(s): State<AppState>) -> Json<Vec<ProfileSummary>> {
    let r = s.load_split(None).await;
    let mut out = Vec::new();
    let profs = s.profile_list().await;
    for p in profs.iter() {
        let mine_active: Vec<&Session> = r.active.iter().filter(|x| x.profile_id.as_deref() == Some(p.id.as_str())).collect();
        let mine_recent: Vec<&Session> = r.recent.iter().filter(|x| x.profile_id.as_deref() == Some(p.id.as_str())).collect();
        let all: Vec<&&Session> = mine_active.iter().chain(mine_recent.iter()).collect();
        let last_seen = all.iter().map(|x| x.last_seen_at).max();
        let mut doms: HashMap<String, DomainCount> = HashMap::new();
        for sess in &all {
            for d in &sess.top_domains {
                let e = doms.entry(d.domain.clone()).or_insert(DomainCount { domain: d.domain.clone(), count: 0, blocked: 0 });
                e.count += d.count; e.blocked += d.blocked;
            }
        }
        let mut top: Vec<DomainCount> = doms.into_values().collect();
        top.sort_by(|a, b| b.count.cmp(&a.count));
        top.truncate(5);
        out.push(ProfileSummary {
            profile_id: p.id.clone(), name: p.name.clone(), color: p.color.clone(),
            active_now: !mine_active.is_empty(),
            last_seen_at: last_seen,
            current_session_id: mine_active.first().map(|x| x.id.clone()),
            total_queries: all.iter().map(|x| x.query_count).sum(),
            total_blocked: all.iter().map(|x| x.blocked_count).sum(),
            session_count: all.len() as u64,
            active_session_count: mine_active.len() as u64,
            recent_session_count: mine_recent.len() as u64,
            top_domains: top,
        });
    }
    Json(out)
}

async fn clients(State(s): State<AppState>) -> impl IntoResponse {
    let profs = s.profile_list().await;
    if !s.cfg.use_demo() {
        if let Ok(v) = s.adguard.fetch_clients_raw().await {
            let arr = v.get("clients").and_then(|c| c.as_array()).cloned().unwrap_or_default();
            let out: Vec<ClientInfo> = arr.iter().map(|c| {
                let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let ids: Vec<String> = c.get("ids").and_then(|i| i.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                    .unwrap_or_default();
                let first_ip = ids.first().cloned().unwrap_or_default();
                let prof = match_profile(&profs, &first_ip, Some(&name));
                ClientInfo {
                    name, ids,
                    profile_id: prof.as_ref().map(|p| p.id.clone()),
                    profile_name: prof.as_ref().map(|p| p.name.clone()),
                    use_global_settings: c.get("use_global_settings").and_then(|v| v.as_bool()).unwrap_or(false),
                    blocked: c.get("blocked").and_then(|v| v.as_bool()).unwrap_or(false),
                    filtering_enabled: c.get("filtering_enabled").and_then(|v| v.as_bool()),
                }
            }).collect();
            return (StatusCode::OK, Json(serde_json::json!({"source": "adguard", "clients": out}))).into_response();
        }
    }
    // Demo fallback: synthetic clients matching demo IPs.
    let now = Utc::now();
    let qs = demo::demo_queries(now);
    let mut seen: HashMap<String, String> = HashMap::new();
    for q in &qs {
        if let Some(n) = &q.client_name { seen.entry(q.client_ip.clone()).or_insert(n.clone()); }
    }
    let out: Vec<ClientInfo> = seen.iter().map(|(ip, name)| {
        let prof = match_profile(&profs, ip, Some(name));
        ClientInfo {
            name: name.clone(), ids: vec![ip.clone()],
            profile_id: prof.as_ref().map(|p| p.id.clone()),
            profile_name: prof.as_ref().map(|p| p.name.clone()),
            use_global_settings: false,
            blocked: false,
            filtering_enabled: None,
        }
    }).collect();
    (StatusCode::OK, Json(serde_json::json!({"source": "demo", "clients": out}))).into_response()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Load .env from cwd or project root (backend/..) if present; real env vars win.
    for p in [".env", "../.env"] {
        if std::path::Path::new(p).exists() { let _ = dotenvy::from_path(p); break; }
    }
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "family_pi_guard=info,tower_http=warn".into()))
        .init();

    let cfg = Config::from_env();
    let kids = config::load_kids(&cfg);
    let bind = cfg.bind_addr.clone();
    let frontend_dir = cfg.find_frontend_dir();
    let adguard = adguard::AdGuardClient::new(&cfg);

    tracing::info!("Family Pi Guard (Rust) v{}", env!("CARGO_PKG_VERSION"));
    tracing::info!("AdGuard: {} (credentials: {}, demo: {})", cfg.adguard_base_url,
        if cfg.has_credentials() { "set" } else { "MISSING - will serve DEMO data" }, cfg.use_demo());
    tracing::info!("Active window: {}m | session gap: {}m | recent window: {}h | SSID: {}",
        cfg.active_window_minutes, cfg.session_gap_minutes, cfg.recent_window_hours, cfg.ssid);
    if cfg.admin_token.is_empty() {
        tracing::warn!("ADMIN_TOKEN not set: add/remove/kick endpoints are open to anyone who can reach this portal (LAN-only use).");
    } else {
        tracing::info!("ADMIN_TOKEN set: add/remove/kick require the X-Admin-Token header.");
    }
    match &frontend_dir {
        Some(d) => tracing::info!("Serving Angular frontend from {}", d.display()),
        None => tracing::warn!("Angular frontend build not found yet (run: cd frontend && npm run build). API-only mode."),
    }

    let kids_path = cfg.find_kids_config().unwrap_or_else(|| std::path::PathBuf::from(&cfg.kids_config_path));
    let usage_path = kids_path.with_file_name("usage.json");
    let ledger = timelimits::load_ledger(&usage_path);
    let state = AppState {
        cfg: Arc::new(cfg),
        profiles: Arc::new(RwLock::new(kids.profiles)),
        limits: Arc::new(RwLock::new(kids.limits)),
        usage: Arc::new(RwLock::new(ledger)),
        usage_path: Arc::new(usage_path),
        sessions: Arc::new(RwLock::new(std::collections::HashMap::new())),
        stats_cache: Arc::new(RwLock::new(None)),
        kids_path: Arc::new(kids_path),
        adguard,
    };
    tokio::spawn(crate::adguard::ensure_nft_guard_with_port(state.cfg.block_page_port));
    tokio::spawn(blockpage::run(state.cfg.block_page_port));
    tokio::spawn(timelimits::run(state.clone()));

    let api = Router::new()
        .route("/api/health", get(health))
        .route("/api/profiles", get(profiles).post(add_profile))
        .route("/api/profiles/{id}", delete(delete_profile))
        .route("/api/profiles/{id}/block", post(set_kick))
        .route("/api/sessions", get(sessions_all))
        .route("/api/sessions/active", get(sessions_active))
        .route("/api/sessions/recent", get(sessions_recent))
        .route("/api/stats/summary", get(summary))
        .route("/api/clients", get(clients))
        .route("/api/limits/status", get(limits_status))
        .route("/api/limits/{id}", put(update_limits))
        .route("/api/kids/{id}/stats", get(kid_stats))
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/me", get(me))
        .layer(axum::middleware::from_fn_with_state(state.clone(), require_auth));

    let mut app = api.layer(CorsLayer::new().allow_origin(Any).allow_methods(Any).allow_headers(Any));

    if let Some(dir) = frontend_dir {
        // SPA: serve static files, fall back to index.html for client routes.
        let serve = ServeDir::new(&dir).fallback(ServeFile::new(dir.join("index.html")));
        app = app.fallback_service(serve);
    } else {
        app = app.route("/", get(|| async { "Family Pi Guard API is running. Build the frontend (cd frontend && npm run build) or run the Angular dev server on :4200." }));
    }

    let app = app.with_state(state);

    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!("listening on http://{bind}");
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod auth_tests {
    use super::*;

    #[test]
    fn cookie_parsing() {
        let h = "foo=1; fpg_session=abc123; other=x";
        assert_eq!(cookie_value_from_str(h, "fpg_session").as_deref(), Some("abc123"));
        assert_eq!(cookie_value_from_str(h, "missing"), None);
        assert_eq!(cookie_value_from_str("fpg_session=tok; Path=/", "fpg_session").as_deref(), Some("tok"));
    }

    #[test]
    fn tokens_are_64_hex_and_unique() {
        let a = gen_token();
        let b = gen_token();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }
}
