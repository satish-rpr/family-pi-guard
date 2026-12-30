export interface KidProfile {
  id: string;
  name: string;
  color: string;
  identifiers: string[];
}

export interface DomainCount {
  domain: string;
  count: number;
  blocked: number;
}

/** One continuous period of DNS activity from a single device.
 *  status "active"  = last query within ACTIVE_WINDOW_MINUTES (5m by default)
 *  status "recent"  = ended earlier, inside the recent window (24h by default)
 *  The backend splits these server-side; the UI renders them in separate sections. */
export interface Session {
  id: string;
  profileId: string | null;
  profileName: string;
  profileColor: string;
  clientIp: string;
  clientName: string | null;
  startedAt: string;
  lastSeenAt: string;
  durationSecs: number;
  queryCount: number;
  blockedCount: number;
  allowedCount: number;
  uniqueDomainCount: number;
  topDomains: DomainCount[];
  latestDomains: string[];
  status: 'active' | 'recent';
}

export interface SessionsResponse {
  source: 'adguard' | 'demo';
  generatedAt: string;
  activeWindowMinutes: number;
  sessionGapMinutes: number;
  ssid: string;
  active: Session[];
  recent: Session[];
}

export interface ProfileSummary {
  profileId: string;
  name: string;
  color: string;
  activeNow: boolean;
  lastSeenAt: string | null;
  currentSessionId: string | null;
  totalQueries: number;
  totalBlocked: number;
  sessionCount: number;
  activeSessionCount: number;
  recentSessionCount: number;
  topDomains: DomainCount[];
}

export interface Health {
  status: string;
  version: string;
  ssid: string;
  source: 'adguard' | 'demo';
  demoMode: boolean;
  adguardBaseUrl: string;
  adguardReachable: boolean;
  activeWindowMinutes: number;
  profiles: string[];
  generatedAt: string;
}

export interface ClientInfo {
  name: string;
  ids: string[];
  profileId: string | null;
  profileName: string | null;
  useGlobalSettings: boolean;
  /** AdGuard client-level block (kid kicked off) */
  blocked: boolean;
  filteringEnabled: boolean | null;
}

export interface ClientsResponse {
  source: string;
  clients: ClientInfo[];
}

export interface AddProfileRequest {
  name: string;
  identifiers: string[];
  color?: string;
}

export interface KickResponse {
  profileId: string;
  profileName: string;
  blocked: boolean;
  adguardApplied: boolean;
  demo: boolean;
  macsBlocked?: string[];
  nftApplied?: boolean;
  message: string;
}

export interface LimitStatus {
  profileId: string;
  profileName: string;
  dailyLimitMinutes: number | null;
  quietStart: string | null;
  quietEnd: string | null;
  usedSecondsToday: number;
  remainingSeconds: number | null;
  quietActiveNow: boolean;
  autoBlocked: boolean;
  manualBlocked: boolean;
  blockReason: string | null;
  overrideUntil: string | null;
}

export interface UpdateLimitsRequest {
  dailyMinutes: number | null;
  quietStart: string | null;
  quietEnd: string | null;
}

export interface StatsDomain {
  domain: string;
  queries: number;
  blocked: number;
}

export interface ReasonCount {
  reason: string;
  count: number;
}

export interface ClientBreakdown {
  clientIp: string;
  clientName: string | null;
  queries: number;
  blocked: number;
}

export interface SeriesPoint {
  label: string;
  queries: number;
  blocked: number;
}

export interface Visit {
  time: string;
  domain: string;
  blocked: boolean;
  reason: string;
  clientIp: string;
  clientName: string | null;
}

export interface KidStats {
  profileId: string;
  profileName: string;
  windowHours: number;
  generatedAt: string;
  source: string;
  entriesScanned: number;
  truncated: boolean;
  oldestEntry: string | null;
  totalQueries: number;
  blockedQueries: number;
  allowedQueries: number;
  blockedPercent: number;
  uniqueDomains: number;
  sessionCount: number;
  totalActiveSecs: number;
  topDomains: StatsDomain[];
  topBlockedDomains: StatsDomain[];
  byReason: ReasonCount[];
  byClient: ClientBreakdown[];
  series: SeriesPoint[];
  recentVisits: Visit[];
}
