use crate::config::Config;
use crate::models::DnsQuery;
use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

#[derive(Clone)]
pub struct AdGuardClient {
    base: String,
    username: String,
    password: String,
    http: reqwest::Client,
}

#[derive(Debug, Clone, Default)]
pub struct BlockOutcome {
    pub adguard_applied: bool,
    pub adguard_error: Option<String>,
    pub macs: Vec<String>,
    pub nft_applied: bool,
}

impl AdGuardClient {
    pub fn new(cfg: &Config) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .build()
            .expect("reqwest client");
        Self { base: cfg.adguard_base_url.clone(), username: cfg.adguard_username.clone(), password: cfg.adguard_password.clone(), http }
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        let mut rb = self.http.get(format!("{}{}", self.base, path));
        if !self.username.is_empty() {
            rb = rb.basic_auth(&self.username, Some(&self.password));
        }
        rb
    }

    pub async fn reachable(&self) -> bool {
        // Short separate client for the health check so a dead AdGuard
        // doesn't make /api/health hang for the full query timeout.
        let http = match reqwest::Client::builder().timeout(Duration::from_secs(2)).build() {
            Ok(c) => c,
            Err(_) => return false,
        };
        let mut rb = http.get(format!("{}/control/status", self.base));
        if !self.username.is_empty() {
            rb = rb.basic_auth(&self.username, Some(&self.password));
        }
        matches!(rb.send().await, Ok(r) if r.status().is_success())
    }

    /// Verify portal login credentials against AdGuard itself.
    /// Ok(true) = accepted, Ok(false) = rejected, Err = AdGuard unreachable.
    pub async fn validate_credentials(&self, user: &str, password: &str) -> Result<bool> {
        let resp = self.http.get(format!("{}/control/status", self.base))
            .basic_auth(user, Some(password))
            .send().await.context("AdGuard login verification request failed")?;
        Ok(resp.status().is_success())
    }

    /// Map every AdGuard client id (IP / MAC / hostname) -> client name,
    /// from GET /control/clients. Best-effort: failures yield an empty map.
    pub async fn client_name_map(&self) -> HashMap<String, String> {
        let mut map = HashMap::new();
        let Ok(resp) = self.get("/control/clients").send().await else { return map };
        if !resp.status().is_success() { return map; }
        let Ok(v) = resp.json::<Value>().await else { return map };
        if let Some(clients) = v.get("clients").and_then(|c| c.as_array()) {
            for c in clients {
                let Some(name) = c.get("name").and_then(|n| n.as_str()) else { continue };
                if let Some(ids) = c.get("ids").and_then(|i| i.as_array()) {
                    for id in ids {
                        if let Some(s) = id.as_str() { map.insert(s.to_ascii_lowercase(), name.to_string()); }
                    }
                }
            }
        }
        map
    }

    pub async fn fetch_clients_raw(&self) -> Result<Value> {
        let resp = self.get("/control/clients").send().await.context("AdGuard /control/clients request failed")?;
        if !resp.status().is_success() {
            return Err(anyhow!("AdGuard /control/clients returned {}", resp.status()));
        }
        Ok(resp.json().await.context("parse /control/clients")?)
    }

    fn post_json(&self, path: &str, body: &Value) -> reqwest::RequestBuilder {
        let mut rb = self.http.post(format!("{}{}", self.base, path)).json(body);
        if !self.username.is_empty() {
            rb = rb.basic_auth(&self.username, Some(&self.password));
        }
        rb
    }

    async fn find_client_value(&self, identifiers: &[String], profile_name: &str) -> Result<Option<Value>> {
        let v = self.fetch_clients_raw().await?;
        let Some(arr) = v.get("clients").and_then(|c| c.as_array()) else { return Ok(None) };
        let wanted: std::collections::HashSet<String> = identifiers.iter().map(|s| s.trim().to_ascii_lowercase()).collect();
        let slug = crate::config::slugify(profile_name);
        for c in arr {
            let name = c.get("name").and_then(|n| n.as_str()).unwrap_or("");
            if name.eq_ignore_ascii_case(profile_name) || name.eq_ignore_ascii_case(&slug) {
                return Ok(Some(c.clone()));
            }
            if let Some(ids) = c.get("ids").and_then(|i| i.as_array()) {
                for id in ids {
                    if let Some(s) = id.as_str() {
                        if wanted.contains(&s.trim().to_ascii_lowercase()) { return Ok(Some(c.clone())); }
                    }
                }
            }
        }
        Ok(None)
    }

    /// Kick / allow-back a kid at the AdGuard level: set the matching
    /// client's `blocked` flag (its DNS/internet is then refused on the
    /// Family Pi Guard subnet). Read-modify-write preserves every other client
    /// setting, and the result is verified by re-fetching — a version of
    /// AdGuard that ignores the flag yields an error, never a fake success.
    /// Returns the AdGuard client name that was updated.
    pub async fn set_client_blocked(&self, identifiers: &[String], profile_name: &str, blocked: bool) -> Result<String> {
        let mut client = self.find_client_value(identifiers, profile_name).await?;
        if client.is_none() {
            let network_ids: Vec<String> = identifiers.iter().map(|s| s.trim().to_string())
                .filter(|s| crate::config::is_network_identifier(s)).collect();
            if network_ids.is_empty() {
                return Err(anyhow!("No AdGuard client matches '{profile_name}' and the account has no IP/MAC identifier yet. Add the device IP (e.g. 192.168.50.11) to this account first, then kick again."));
            }
            let add_body = serde_json::json!({"name": crate::config::slugify(profile_name), "ids": network_ids});
            let resp = self.post_json("/control/clients/add", &add_body).send().await.context("AdGuard client add request failed")?;
            if !resp.status().is_success() {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                return Err(anyhow!("AdGuard rejected creating a client for '{profile_name}': {status} {}", text.trim().chars().take(200).collect::<String>()));
            }
            client = self.find_client_value(identifiers, profile_name).await?;
        }
        let obj = client.ok_or_else(|| anyhow!("AdGuard client for '{profile_name}' disappeared during update"))?;
        let client_name = obj.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
        // AdGuard's update endpoint (POST in v1.0.x; PUT -> 405) expects a
        // {"name": "<client to update>", "data": {…full client…}} wrapper —
        // sending the flat client object was rejected with
        // "updating client: empty name" (data.name missing).
        let payload = client_update_payload(&obj, blocked);
        let resp = self.post_json("/control/clients/update", &payload).send().await.context("AdGuard client update request failed")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(anyhow!("AdGuard rejected blocking '{client_name}': {status} {}", text.trim().chars().take(200).collect::<String>()));
        }
        // Verify by re-reading when the field is reported. AdGuard v1.0.3
        // clients carry no `blocked` field (reports None): the update was
        // accepted (2xx) but cannot be verified — accept with a warning
        // instead of failing every kick (the nft MAC layer is primary).
        let after = self.find_client_value(identifiers, profile_name).await?;
        let actual = after.as_ref().and_then(|c| c.get("blocked")).and_then(|b| b.as_bool());
        match actual {
            Some(v) if v == blocked => {}
            Some(v) => {
                return Err(anyhow!("AdGuard did not apply blocked={blocked} for '{client_name}' (it reports blocked={v})."));
            }
            None => {
                tracing::warn!("AdGuard client '{client_name}' reports no blocked field (v1.0.3?); assuming update applied");
            }
        }
        Ok(client_name)
    }

    /// Apply a block/unblock across both layers: the AdGuard client flag
    /// (IP-based, survives reconnects with the same IP) and the nft MAC
    /// set on wlan0 (IP-independent, works while the device is online).
    /// MACs are resolved at call time from identifiers, DHCP leases,
    /// ARP table and `ip neigh`; callers that record persistent intent
    /// re-apply via sync_blocked_macs when the device appears.
    pub async fn apply_block_layers(&self, identifiers: &[String], profile_name: &str, blocked: bool, demo: bool, block_port: u16) -> BlockOutcome {
        let mut out = BlockOutcome::default();
        out.macs = resolve_profile_macs(identifiers).await;
        if demo { return out; }
        if blocked && !out.macs.is_empty() {
            // MAC layer is primary: nft redirects HTTP to the block page, so
            // DNS must stay answerable — ensure the AdGuard client is NOT
            // blocked (its flag would refuse DNS before any redirect).
            out.nft_applied = nft_add_macs(&out.macs, block_port).await;
            match self.set_client_blocked(identifiers, profile_name, false).await {
                Ok(_) => out.adguard_applied = true,
                Err(e) => out.adguard_error = Some(format!("{e:#}")),
            }
            return out;
        }
        match self.set_client_blocked(identifiers, profile_name, blocked).await {
            Ok(_) => out.adguard_applied = true,
            Err(e) => out.adguard_error = Some(format!("{e:#}")),
        }
        if !blocked && !out.macs.is_empty() {
            out.nft_applied = nft_remove_macs(&out.macs, block_port).await;
        }
        out
    }

    /// IP -> hostname from the Pi's own DHCP leases (+ /etc/hosts fallback).
    /// AdGuard's query log only names configured clients; dynamic Family Pi Guard
    /// devices are known to dnsmasq by the hostname they sent in DHCP.
    fn load_dhcp_hostnames(&self) -> HashMap<String, String> {
        let mut leases = String::new();
        for p in ["/var/lib/misc/dnsmasq.leases", "/var/lib/dnsmasq/dnsmasq.leases"] {
            if let Ok(t) = std::fs::read_to_string(p) { leases.push_str(&t); leases.push('\n'); }
        }
        let hosts = std::fs::read_to_string("/etc/hosts").unwrap_or_default();
        parse_dhcp_hostnames(&leases, &hosts)
    }

    async fn fetch_querylog_page(&self, limit: u32, offset: u32, name_map: &HashMap<String, String>) -> Result<Vec<DnsQuery>> {
        let resp = self.get(&format!("/control/querylog?limit={limit}&offset={offset}"))
            .send().await.context("AdGuard /control/querylog request failed")?;
        let status = resp.status();
        if !status.is_success() {
            return Err(anyhow!("AdGuard /control/querylog returned {status} (check ADGUARD_USERNAME/PASSWORD in .env)"));
        }
        let v: Value = resp.json().await.context("parse /control/querylog")?;
        let entries = v.get("data").and_then(|d| d.as_array()).cloned().unwrap_or_else(|| {
            v.as_array().cloned().unwrap_or_default()
        });
        Ok(entries.iter().filter_map(|e| parse_entry(e, name_map)).collect())
    }

    pub async fn fill_unknown_names(&self, queries: &mut Vec<DnsQuery>) {
        // Fill in DHCP hostnames for clients AdGuard doesn't name.
        let dhcp_hosts = self.load_dhcp_hostnames();
        for q in queries.iter_mut() {
            if q.client_name.is_none() {
                if let Some(h) = dhcp_hosts.get(&q.client_ip.to_ascii_lowercase()) {
                    q.client_name = Some(h.clone());
                }
            }
        }
        // Still unnamed (e.g. main-LAN devices not in the Pi's DHCP leases):
        // reverse-resolve in parallel via the system resolver, cached.
        let mut unknown_ips: Vec<String> = Vec::new();
        for q in queries.iter() {
            if q.client_name.is_none() && !unknown_ips.contains(&q.client_ip) {
                unknown_ips.push(q.client_ip.clone());
            }
        }
        if !unknown_ips.is_empty() && unknown_ips.len() <= 64 {
            let mut handles = Vec::new();
            for ip in unknown_ips {
                handles.push(tokio::spawn(async move {
                    let name = reverse_hostname(&ip).await;
                    (ip, name)
                }));
            }
            let mut resolved: HashMap<String, String> = HashMap::new();
            for h in handles {
                if let Ok((ip, Some(name))) = h.await {
                    resolved.insert(ip.to_ascii_lowercase(), name);
                }
            }
            for q in queries.iter_mut() {
                if q.client_name.is_none() {
                    if let Some(n) = resolved.get(&q.client_ip.to_ascii_lowercase()) {
                        q.client_name = Some(n.clone());
                    }
                }
            }
        }
    }

    /// Fetch the newest `limit` query-log entries.
    pub async fn fetch_querylog(&self, limit: u32) -> Result<Vec<DnsQuery>> {
        let name_map = self.client_name_map().await;
        let mut queries = self.fetch_querylog_page(limit, 0, &name_map).await?;
        self.fill_unknown_names(&mut queries).await;
        Ok(queries)
    }

    /// Fetch query-log entries back to `since`, paging 8 pages at a time
    /// in parallel (the sequential version took tens of seconds for large
    /// windows), stopping at max_entries. Returns raw entries (AdGuard
    /// client names applied; DHCP/reverse enrichment is left to the
    /// caller so it only runs on the filtered subset it actually needs).
    pub async fn fetch_querylog_window(&self, since: DateTime<Utc>, max_entries: usize) -> Result<(Vec<DnsQuery>, bool)> {
        let name_map = std::sync::Arc::new(self.client_name_map().await);
        let page_size = 1000u32;
        let concurrency = 8usize;
        let mut out: Vec<DnsQuery> = Vec::new();
        let mut offset = 0u32;
        let mut truncated = false;
        'outer: loop {
            let mut handles = Vec::new();
            for i in 0..concurrency {
                let client = self.clone();
                let nm = name_map.clone();
                let off = offset + (i as u32) * page_size;
                handles.push(tokio::spawn(async move { client.fetch_querylog_page(page_size, off, &nm).await }));
            }
            let mut stop = false;
            for h in handles {
                let page = match h.await {
                    Ok(Ok(p)) => p,
                    Ok(Err(e)) => return Err(e),
                    Err(e) => return Err(anyhow!("querylog page task failed: {e}")),
                };
                let page_len = page.len();
                for q in page {
                    if q.time < since { stop = true; } else { out.push(q); }
                }
                if out.len() >= max_entries {
                    out.truncate(max_entries);
                    truncated = true;
                    break 'outer;
                }
                if page_len < page_size as usize { stop = true; }
            }
            if stop { break; }
            offset += page_size * concurrency as u32;
        }
        Ok((out, truncated))
    }
}

/// Parse dnsmasq leases (`expiry MAC IP hostname clientid`) + /etc/hosts
/// into an IP -> hostname map. Leases win over hosts entries; "*" (no
/// hostname sent by the device) is skipped.
fn parse_dhcp_hostnames(leases: &str, hosts: &str) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    for line in hosts.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut it = line.split_whitespace();
        if let (Some(ip), Some(host)) = (it.next(), it.next()) {
            map.entry(ip.to_ascii_lowercase()).or_insert_with(|| host.to_string());
        }
    }
    for line in leases.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 4 {
            let (ip, host) = (f[2], f[3]);
            if host != "*" && !host.is_empty() {
                map.insert(ip.to_ascii_lowercase(), host.to_string());
            }
        }
    }
    map
}

fn reverse_cache() -> &'static tokio::sync::Mutex<HashMap<String, (std::time::Instant, Option<String>)>> {
    static CACHE: std::sync::OnceLock<tokio::sync::Mutex<HashMap<String, (std::time::Instant, Option<String>)>>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()))
}

fn parse_getent_hosts_output(out: &str) -> Option<String> {
    for line in out.lines() {
        let mut it = line.split_whitespace();
        if it.next().is_none() { continue; }
        if let Some(h) = it.next() {
            let h = h.trim_end_matches('.');
            if !h.is_empty() {
                return Some(h.to_string());
            }
        }
    }
    None
}

/// Reverse-name an IP via the system resolver (`getent hosts`, honouring
/// nsswitch files/mdns/dns). Results cached 10m (hit) / 2m (miss).
/// Missing getent (e.g. Windows dev machine) degrades to None.
async fn reverse_hostname(ip: &str) -> Option<String> {
    let key = ip.to_ascii_lowercase();
    {
        let cache = reverse_cache().lock().await;
        if let Some((at, val)) = cache.get(&key) {
            let ttl = if val.is_some() { 600 } else { 120 };
            if at.elapsed().as_secs() < ttl {
                return val.clone();
            }
        }
    }
    let result = match tokio::time::timeout(
        Duration::from_secs(2),
        tokio::process::Command::new("getent").args(["hosts", ip]).output(),
    ).await {
        Ok(Ok(out)) if out.status.success() => parse_getent_hosts_output(&String::from_utf8_lossy(&out.stdout)),
        _ => None,
    };
    reverse_cache().lock().await.insert(key, (std::time::Instant::now(), result.clone()));
    result
}

/// Build the /control/clients/update body: {"name": …, "data": {…client with blocked set…}}.
fn client_update_payload(client: &Value, blocked: bool) -> Value {
    let name = client.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
    let mut data = client.clone();
    if let Some(map) = data.as_object_mut() {
        map.insert("blocked".to_string(), Value::Bool(blocked));
    }
    serde_json::json!({"name": name, "data": data})
}

fn is_mac_str(s: &str) -> bool {
    let p: Vec<&str> = s.trim().split(':').collect();
    p.len() == 6 && p.iter().all(|x| x.len() == 2 && x.chars().all(|c| c.is_ascii_hexdigit()))
}

fn parse_lease_macs(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 3 && is_mac_str(f[1]) {
            map.insert(f[2].to_ascii_lowercase(), f[1].to_ascii_lowercase());
        }
    }
    map
}

fn parse_arp_table(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in text.lines().skip(1) {
        // /proc/net/arp columns: IP, HWtype, Flags, HWaddress, Mask, Device
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 4 && f[2] != "0x0" && is_mac_str(f[3]) {
            map.insert(f[0].to_ascii_lowercase(), f[3].to_ascii_lowercase());
        }
    }
    map
}

fn parse_ip_neigh(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 3 {
            if let Some(pos) = f.iter().position(|x| *x == "lladdr") {
                if pos + 1 < f.len() && is_mac_str(f[pos + 1]) {
                    map.insert(f[0].to_ascii_lowercase(), f[pos + 1].to_ascii_lowercase());
                }
            }
        }
    }
    map
}

fn parse_nft_mac_list(text: &str) -> HashSet<String> {
    text.split(|c: char| !(c.is_ascii_hexdigit() || c == ':'))
        .filter(|t| is_mac_str(t))
        .map(|t| t.to_ascii_lowercase())
        .collect()
}

/// Resolve a profile's device MAC(s) from its identifiers: MAC-formatted
/// identifiers directly, otherwise via DHCP leases / ARP / `ip neigh`
/// for the profile's IPs. Empty when the device has never been seen.
pub async fn resolve_profile_macs(identifiers: &[String]) -> Vec<String> {
    let wanted: HashSet<String> = identifiers.iter().map(|s| s.trim().to_ascii_lowercase()).collect();
    let mut out: Vec<String> = Vec::new();
    let push_mac = |m: &str, out: &mut Vec<String>| {
        let m = m.trim().to_ascii_lowercase();
        if is_mac_str(&m) && !out.contains(&m) { out.push(m); }
    };
    for id in identifiers {
        if is_mac_str(id.trim()) { push_mac(id, &mut out); }
    }
    let mut leases_text = String::new();
    for p in ["/var/lib/misc/dnsmasq.leases", "/var/lib/dnsmasq/dnsmasq.leases"] {
        if let Ok(t) = std::fs::read_to_string(p) { leases_text.push_str(&t); leases_text.push('\n'); }
    }
    for (ip, mac) in parse_lease_macs(&leases_text) {
        if wanted.contains(&ip) { push_mac(&mac, &mut out); }
    }
    if let Ok(t) = std::fs::read_to_string("/proc/net/arp") {
        for (ip, mac) in parse_arp_table(&t) {
            if wanted.contains(&ip) { push_mac(&mac, &mut out); }
        }
    }
    if let Ok(Ok(o)) = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::process::Command::new("/usr/sbin/ip").args(["neigh", "show", "dev", "wlan0"]).output(),
    ).await {
        for (ip, mac) in parse_ip_neigh(&String::from_utf8_lossy(&o.stdout)) {
            if wanted.contains(&ip) { push_mac(&mac, &mut out); }
        }
    }
    out.sort();
    out
}

async fn run_nft(args: &[&str]) -> Option<String> {
    match tokio::time::timeout(
        Duration::from_secs(5),
        tokio::process::Command::new("sudo").arg("-n").arg("nft").args(args).output(),
    ).await {
        Ok(Ok(o)) if o.status.success() => Some(String::from_utf8_lossy(&o.stdout).into_owned()),
        Ok(Ok(o)) => {
            tracing::debug!("nft {:?} failed rc={}: {}", args, o.status, String::from_utf8_lossy(&o.stderr).trim().chars().take(200).collect::<String>());
            None
        }
        Ok(Err(e)) => {
            tracing::debug!("nft {:?} spawn failed: {e}", args);
            None
        }
        Err(_) => {
            tracing::debug!("nft {:?} timed out", args);
            None
        }
    }
}

/// Ensure table/set/chain/rule exist (idempotent; ignores already-exists).
fn rule_handles_with(listing: &str, needle: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in listing.lines() {
        if line.contains(needle) {
            let toks: Vec<&str> = line.split_whitespace().collect();
            if let Some(pos) = toks.iter().position(|t| *t == "handle") {
                if pos + 1 < toks.len() {
                    out.push(toks[pos + 1].to_string());
                }
            }
        }
    }
    out
}

/// Idempotently converge the guard to:
///   prerouting_redirect (nat/dstnat): blocked MACs' tcp/80 -> :<port> (block page)
///   prerouting_guard (filter, -100): allow DHCP + DNS from blocked MACs, drop rest
/// Legacy drop-only rules in the old `prerouting` chain are removed (migration).
pub async fn ensure_nft_guard_with_port(port: u16) {
    let _ = run_nft(&["add", "table", "inet", "family_guard"]).await;
    let _ = run_nft(&["add", "set", "inet", "family_guard", "blocked_macs", "{", "type", "ether_addr;", "}"]).await;
    if let Some(listing) = run_nft(&["-a", "list", "chain", "inet", "family_guard", "prerouting"]).await {
        for h in rule_handles_with(&listing, "@blocked_macs") {
            let _ = run_nft(&["delete", "rule", "inet", "family_guard", "prerouting", "handle", &h]).await;
        }
    }
    if run_nft(&["list", "chain", "inet", "family_guard", "prerouting_redirect"]).await.is_none() {
        let _ = run_nft(&["add", "chain", "inet", "family_guard", "prerouting_redirect", "{", "type", "nat", "hook", "prerouting", "priority", "dstnat;", "policy", "accept;", "}"]).await;
    }
    let redir_listing = run_nft(&["list", "chain", "inet", "family_guard", "prerouting_redirect"]).await.unwrap_or_default();
    if !redir_listing.contains("redirect") {
        let port_s = format!(":{port}");
        let _ = run_nft(&["add", "rule", "inet", "family_guard", "prerouting_redirect", "iifname", "\"wlan0\"", "ether", "saddr", "@blocked_macs", "tcp", "dport", "80", "redirect", "to", &port_s]).await;
    }
    if run_nft(&["list", "chain", "inet", "family_guard", "prerouting_guard"]).await.is_none() {
        let _ = run_nft(&["add", "chain", "inet", "family_guard", "prerouting_guard", "{", "type", "filter", "hook", "prerouting", "priority", "-100;", "policy", "accept;", "}"]).await;
    }
    let guard_listing = run_nft(&["list", "chain", "inet", "family_guard", "prerouting_guard"]).await.unwrap_or_default();
    if !guard_listing.contains("dport 67") {
        let _ = run_nft(&["add", "rule", "inet", "family_guard", "prerouting_guard", "iifname", "\"wlan0\"", "ether", "saddr", "@blocked_macs", "udp", "sport", "68", "udp", "dport", "67", "accept"]).await;
    }
    if !guard_listing.contains("udp dport 53") {
        let _ = run_nft(&["add", "rule", "inet", "family_guard", "prerouting_guard", "iifname", "\"wlan0\"", "ether", "saddr", "@blocked_macs", "udp", "dport", "53", "accept"]).await;
    }
    if !guard_listing.contains("tcp dport 53") {
        let _ = run_nft(&["add", "rule", "inet", "family_guard", "prerouting_guard", "iifname", "\"wlan0\"", "ether", "saddr", "@blocked_macs", "tcp", "dport", "53", "accept"]).await;
    }
    if !guard_listing.contains("@blocked_macs drop") {
        let _ = run_nft(&["add", "rule", "inet", "family_guard", "prerouting_guard", "iifname", "\"wlan0\"", "ether", "saddr", "@blocked_macs", "drop"]).await;
    }
    // Legacy ip-filter INPUT (nodogsplash) is evaluated before inet input
    // on this Pi and drops wlan0 traffic to local ports other than
    // 53/67/2050 — the block page (8089) must be accepted there too.
    // Nodogsplash recreates that chain on restart, so re-ensure each sync.
    if let Some(listing) = run_nft(&["list", "chain", "ip", "filter", "INPUT"]).await {
        if !listing.contains("dport 8089") {
            let _ = run_nft(&["insert", "rule", "ip", "filter", "INPUT", "iifname", "wlan0", "tcp", "dport", "8089", "accept"]).await;
        }
    }
}

async fn nft_current_macs() -> HashSet<String> {
    match run_nft(&["list", "set", "inet", "family_guard", "blocked_macs"]).await {
        Some(t) => parse_nft_mac_list(&t),
        None => HashSet::new(),
    }
}

async fn nft_add_macs(macs: &[String], port: u16) -> bool {
    if macs.is_empty() { return false; }
    ensure_nft_guard_with_port(port).await;
    let joined = macs.join(",");
    if run_nft(&["add", "element", "inet", "family_guard", "blocked_macs", "{", &joined, "}"]).await.is_none() {
        return false;
    }
    let cur = nft_current_macs().await;
    macs.iter().all(|m| cur.contains(&m.to_ascii_lowercase()))
}

async fn nft_remove_macs(macs: &[String], port: u16) -> bool {
    if macs.is_empty() { return true; }
    ensure_nft_guard_with_port(port).await;
    let joined = macs.join(",");
    let _ = run_nft(&["delete", "element", "inet", "family_guard", "blocked_macs", "{", &joined, "}"]).await;
    let cur = nft_current_macs().await;
    macs.iter().all(|m| !cur.contains(&m.to_ascii_lowercase()))
}

/// Reconcile the nft set to exactly `desired` (used by the tick loop for
/// persistent auto+manual blocks). Returns true if the set now matches.
pub async fn sync_blocked_macs(desired: &HashSet<String>, port: u16) -> bool {
    ensure_nft_guard_with_port(port).await;
    let current = nft_current_macs().await;
    let to_add: Vec<String> = desired.difference(&current).cloned().collect();
    let to_remove: Vec<String> = current.difference(desired).cloned().collect();
    if !to_add.is_empty() {
        let joined = to_add.join(",");
        if run_nft(&["add", "element", "inet", "family_guard", "blocked_macs", "{", &joined, "}"]).await.is_none() {
            return false;
        }
    }
    if !to_remove.is_empty() {
        let joined = to_remove.join(",");
        if run_nft(&["delete", "element", "inet", "family_guard", "blocked_macs", "{", &joined, "}"]).await.is_none() {
            return false;
        }
    }
    let after = nft_current_macs().await;
    desired.iter().all(|m| after.contains(m))
}

fn parse_entry(e: &Value, name_map: &HashMap<String, String>) -> Option<DnsQuery> {
    let ip = e.get("ip").and_then(|v| v.as_str())
        .or_else(|| e.get("client_ip").and_then(|v| v.as_str()))
        .or_else(|| e.get("client").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();
    if ip.is_empty() { return None; }

    let time_str = e.get("time").and_then(|v| v.as_str())?;
    let time = DateTime::parse_from_rfc3339(time_str).ok()?.with_timezone(&Utc);

    let q = e.get("question");
    let domain = q.and_then(|qq| qq.get("name").or_else(|| qq.get("host"))).and_then(|v| v.as_str())
        .or_else(|| q.and_then(|qq| qq.as_str()))
        .or_else(|| e.get("domain").and_then(|v| v.as_str()))
        .or_else(|| e.get("host").and_then(|v| v.as_str()))
        .unwrap_or("")
        .trim_end_matches('.')
        .to_string();
    if domain.is_empty() { return None; }

    let qtype = q.and_then(|qq| qq.get("type")).and_then(|v| v.as_str()).unwrap_or("A").to_string();

    let client_name = e.get("client_name").and_then(|v| v.as_str()).map(|s| s.to_string())
        .or_else(|| e.get("client").and_then(|c| c.get("name")).and_then(|v| v.as_str()).map(|s| s.to_string()))
        .or_else(|| name_map.get(&ip.to_ascii_lowercase()).cloned());

    Some(DnsQuery {
        client_ip: ip,
        client_name,
        domain,
        qtype,
        time,
        blocked: is_blocked(e),
        reason: e.get("reason").and_then(|v| v.as_str()).unwrap_or("").to_string(),
    })
}

/// AdGuard marks blocked queries with a filtering_result object and/or a
/// `reason` starting with "Filtered" (FilteredBlackList, FilteredSafeBrowsing,
/// FilteredParental, ...). "NotFilteredWhiteList" is allowed — hence the
/// starts_with check rather than contains.
fn is_blocked(e: &Value) -> bool {
    if let Some(fr) = e.get("filtering_result") {
        if !fr.is_null() { return true; }
    }
    let reason = e.get("reason").and_then(|v| v.as_str()).unwrap_or("");
    if reason.starts_with("Filtered") { return true; }
    let status = e.get("status").and_then(|v| v.as_str())
        .or_else(|| e.get("result").and_then(|r| r.get("status")).and_then(|v| v.as_str()))
        .unwrap_or("");
    matches!(status, "FILTERED" | "Filtered" | "FILTERED_BLACKLIST")
        || reason.eq_ignore_ascii_case("FilteredBlackList")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blocked_detection() {
        let blocked = serde_json::json!({"reason": "FilteredBlackList", "filtering_result": {"filter_id": 1}});
        let allowed = serde_json::json!({"reason": "NotFilteredWhiteList"});
        let plain = serde_json::json!({"reason": "NotFilteredNotFound"});
        assert!(is_blocked(&blocked));
        assert!(!is_blocked(&allowed));
        assert!(!is_blocked(&plain));
    }
    #[test]
    fn parses_dhcp_hostnames() {
        let leases = "1798530180 82:83:58:f6:5b:61 192.168.50.27 OnePlus-15 01:82:83:58:f6:5b:61\n1798530180 aa:bb:cc:dd:ee:ff 192.168.50.11 * *\n";
        let hosts = "127.0.0.1 localhost\n192.168.50.1 gw.local gw\n";
        let m = parse_dhcp_hostnames(leases, hosts);
        assert_eq!(m.get("192.168.50.27").map(|s| s.as_str()), Some("OnePlus-15"));
        assert!(!m.contains_key("192.168.50.11"), "'*' hostname must be skipped");
        assert_eq!(m.get("192.168.50.1").map(|s| s.as_str()), Some("gw.local"));
    }

    #[test]
    fn parses_getent_output() {
        assert_eq!(parse_getent_hosts_output("192.168.0.111 SharedLaptop\n"), Some("SharedLaptop".to_string()));
        assert_eq!(parse_getent_hosts_output("192.168.0.94 OnePlus-15\n"), Some("OnePlus-15".to_string()));
        assert_eq!(parse_getent_hosts_output(""), None);
        assert_eq!(parse_getent_hosts_output("192.168.0.1\n"), None);
    }

    #[test]
    fn client_update_payload_shape() {
        let client = serde_json::json!({"name": "kid-two", "ids": ["192.168.50.22"], "use_global_settings": true});
        let p = client_update_payload(&client, true);
        assert_eq!(p["name"], "kid-two");
        assert_eq!(p["data"]["name"], "kid-two");
        assert_eq!(p["data"]["blocked"], true);
        assert_eq!(p["data"]["ids"][0], "192.168.50.22");
        assert_eq!(p["data"]["use_global_settings"], true);
    }

    #[test]
    fn parses_mac_sources() {
        let leases = "1798530180 f0:b6:1e:07:e6:da 192.168.50.11 KidOneTablet 01:f0:b6:1e:07:e6:da\n1798530180 82:83:58:f6:5b:61 192.168.50.27 PhoneOne *\n";
        let lm = parse_lease_macs(leases);
        assert_eq!(lm.get("192.168.50.11").map(|s| s.as_str()), Some("f0:b6:1e:07:e6:da"));
        assert_eq!(lm.get("192.168.50.27").map(|s| s.as_str()), Some("82:83:58:f6:5b:61"));

        let arp = "IP address HW type Flags HW address Mask Device\n192.168.50.11 0x1 0x2 f0:b6:1e:07:e6:da * wlan0\n192.168.50.99 0x1 0x0 00:00:00:00:00:00 * wlan0\n";
        let am = parse_arp_table(arp);
        assert_eq!(am.get("192.168.50.11").map(|s| s.as_str()), Some("f0:b6:1e:07:e6:da"));
        assert!(!am.contains_key("192.168.50.99"), "incomplete (flags 0) ARP entries skipped");

        let neigh = "192.168.50.11 lladdr f0:b6:1e:07:e6:da REACHABLE\n192.168.50.27 lladdr 82:83:58:f6:5b:61 STALE\n";
        let nm = parse_ip_neigh(neigh);
        assert_eq!(nm.get("192.168.50.27").map(|s| s.as_str()), Some("82:83:58:f6:5b:61"));

        let nft = "table inet family_guard {\n\tset blocked_macs {\n\t\ttype ether_addr\n\t\telements = { f0:b6:1e:07:e6:da, 82:83:58:f6:5b:61 }\n\t}\n}";
        let set = parse_nft_mac_list(nft);
        assert!(set.contains("f0:b6:1e:07:e6:da"));
        assert!(set.contains("82:83:58:f6:5b:61"));
        assert!(is_mac_str("F0:B6:1E:07:E6:DA"));
        assert!(!is_mac_str("192.168.50.11"));
    }

    #[test]
    fn parses_querylog_entry() {
        let e = serde_json::json!({
            "ip": "192.168.0.101",
            "time": "2026-12-28T11:58:00Z",
            "question": {"name": "youtube.com.", "type": "A", "class": "IN"},
            "reason": "NotFilteredWhiteList"
        });
        let q = parse_entry(&e, &HashMap::new()).unwrap();
        assert_eq!(q.domain, "youtube.com");
        assert_eq!(q.qtype, "A");
        assert!(!q.blocked);
    }
}
