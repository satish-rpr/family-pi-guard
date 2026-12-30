import { Component, OnInit, computed, DestroyRef, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { interval } from 'rxjs';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { SessionsService } from './sessions.service';
import { ClientInfo, Health, KidProfile, KidStats, LimitStatus, ProfileSummary, Session, SessionsResponse } from './models';

type ModalKind = 'none' | 'add' | 'confirm';
type PendingKind = 'kick' | 'unkick' | 'remove';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './app.html',
  styleUrl: './app.css',
})
export class App implements OnInit {
  private readonly svc = inject(SessionsService);
  private readonly destroyRef = inject(DestroyRef);

  readonly data = signal<SessionsResponse | null>(null);
  readonly summary = signal<ProfileSummary[]>([]);
  readonly health = signal<Health | null>(null);
  readonly clients = signal<ClientInfo[]>([]);
  readonly fullProfiles = signal<KidProfile[]>([]);
  readonly loading = signal(true);
  readonly error = signal<string | null>(null);
  readonly notice = signal<string | null>(null);
  readonly lastUpdated = signal<Date | null>(null);

  /** Incremented every second so "x sec ago" labels stay live between polls. */
  readonly tick = signal(0);

  // (Session lists + their filters moved to Pi Overview "Live" tab.)

  // ---- Add kid / kick / remove state ----
  readonly palette = ['#ec4899', '#3b82f6', '#f59e0b', '#10b981', '#8b5cf6', '#ef4444', '#06b6d4'];
  readonly modal = signal<ModalKind>('none');
  readonly pending = signal<{ kind: PendingKind; profile: ProfileSummary } | null>(null);
  readonly formName = signal('');
  readonly formIds = signal('');
  readonly formColor = signal('#ec4899');
  readonly modalExtend = signal('30');
  readonly extendDrafts = signal<Record<string, string>>({});
  readonly formError = signal<string | null>(null);
  /** profileId currently being kicked/removed, or 'new' while adding */
  readonly actionBusy = signal<string | null>(null);

  // ---- Login (validated against AdGuard by the backend) ----
  readonly overviewUrl = `http://${window.location.hostname}:8060/#kids`;
  readonly authChecked = signal(false);
  readonly authenticated = signal(false);
  readonly authUser = signal<string | null>(null);
  readonly authError = signal<string | null>(null);
  readonly authBusy = signal(false);
  readonly loginUser = signal('');
  readonly loginPass = signal('');
  private pollingStarted = false;

  // ---- Time limits ----
  readonly limitsStatus = signal<LimitStatus[]>([]);
  readonly limitDrafts = signal<Record<string, { minutes: string; start: string; end: string }>>({});
  readonly limitError = signal<{ id: string; msg: string } | null>(null);

  // ---- Per-kid exhaustive stats sheet ----
  readonly statsProfile = signal<ProfileSummary | null>(null);
  readonly statsHours = signal(168);
  readonly statsData = signal<KidStats | null>(null);
  readonly statsLoading = signal(false);
  readonly statsError = signal<string | null>(null);

  // Session lists live in Pi Overview ("Live" tab) now; this portal
  // polls only for profile cards/status, via summary+limits+clients above.

  readonly isDemo = computed(() => this.data()?.source === 'demo' || this.health()?.demoMode === true);

  /** Dashboard cards: kids only. The shared-laptop pseudo-profile exists
   *  for session attribution (parent on the other SSID) in Overview's Live
   *  tab, but is not a kid account to manage here. */
  readonly visibleSummary = computed(() =>
    this.summary().filter((p) => p.profileId !== 'shared-laptop'));

  /** Profile ids whose AdGuard client is currently blocked (kicked off). */
  readonly blockedIds = computed(() =>
    new Set(this.clients().filter((c) => c.blocked && c.profileId).map((c) => c.profileId as string)));

  ngOnInit(): void {
    // 1s heartbeat for live "time ago" labels.
    interval(1_000)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe(() => this.tick.update((v) => v + 1));
    this.checkAuth();
  }

  private startPolling(): void {
    if (this.pollingStarted) return;
    this.pollingStarted = true;
    this.load();
    // Auto-refresh every 10 seconds (silent after the first load).
    interval(10_000)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe(() => this.load(true));
  }

  private checkAuth(): void {
    this.svc.me().subscribe({
      next: (r) => {
        this.authChecked.set(true);
        if (r.authenticated) {
          this.authenticated.set(true);
          this.authUser.set(r.username ?? null);
          this.startPolling();
        }
      },
      error: () => { this.authChecked.set(true); this.authenticated.set(false); },
    });
  }

  loginSubmit(): void {
    const user = this.loginUser().trim();
    const pass = this.loginPass();
    if (!user || !pass) {
      this.authError.set('Enter your AdGuard username and password.');
      return;
    }
    this.authBusy.set(true);
    this.authError.set(null);
    this.svc.login(user, pass).subscribe({
      next: (r) => {
        this.authBusy.set(false);
        this.authenticated.set(true);
        this.authUser.set(r.user ?? user);
        this.loginPass.set('');
        this.startPolling();
      },
      error: (err) => {
        this.authBusy.set(false);
        this.authError.set(this.errMsg(err));
      },
    });
  }

  logout(): void {
    this.svc.logout().subscribe({
      next: () => { this.authenticated.set(false); this.authUser.set(null); },
      error: () => { this.authenticated.set(false); this.authUser.set(null); },
    });
  }

  load(silent = false): void {
    if (!silent) this.loading.set(true);
    this.svc.loadDashboard(24).subscribe({
      next: (res) => {
        this.data.set(res.sessions);
        this.summary.set(res.summary);
        this.health.set(res.health);
        this.clients.set(res.clients ?? []);
        this.fullProfiles.set(res.profiles ?? []);
        this.limitsStatus.set(res.limits ?? []);
        this.error.set(null);
        this.lastUpdated.set(new Date());
        this.loading.set(false);
      },
      error: (err) => {
        this.loading.set(false);
        if (err?.status === 401) { this.authenticated.set(false); return; }
        this.error.set(
          'Could not reach Family Pi Guard backend on /api. ' +
          'Is the Rust service running? (cd backend && cargo run) — ' +
          (err?.status ? `HTTP ${err.status}` : 'network error'),
        );
      },
    });
  }

  // (Recent-window selection moved to Pi Overview with the lists.)

  // ---------- Add kid account ----------

  openAdd(): void {
    this.formName.set('');
    this.formIds.set('');
    this.formColor.set(this.palette[this.fullProfiles().length % this.palette.length]);
    this.formError.set(null);
    this.modal.set('add');
  }

  closeModal(): void {
    if (this.actionBusy()) return;
    this.modal.set('none');
    this.pending.set(null);
    this.formError.set(null);
  }

  submitAdd(retried = false): void {
    const name = this.formName().trim();
    const identifiers = this.formIds().split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
    if (!name || identifiers.length === 0) {
      this.formError.set('Enter a kid name and at least one device IP, MAC or hostname.');
      return;
    }
    this.actionBusy.set('new');
    this.svc.addProfile({ name, identifiers, color: this.formColor() }).subscribe({
      next: (p) => {
        this.actionBusy.set(null);
        this.modal.set('none');
        this.notice.set(`Account "${p.name}" added. Devices matching ${p.identifiers.join(', ')} will now show under this name.`);
        this.load(true);
      },
      error: (err) => {
        this.actionBusy.set(null);
        if (this.handle401(err, retried, () => this.submitAdd(true))) return;
        this.formError.set(this.errMsg(err));
      },
    });
  }

  // ---------- Kick off / allow back / remove ----------

  isBlocked(profileId: string): boolean {
    return this.blockedIds().has(profileId);
  }

  identifiersFor(profileId: string): string {
    return this.fullProfiles().find((p) => p.id === profileId)?.identifiers.join(', ') || '—';
  }

  askKick(p: ProfileSummary): void {
    this.modalExtend.set('30');
    this.pending.set({ kind: this.isBlocked(p.profileId) ? 'unkick' : 'kick', profile: p });
    this.formError.set(null);
    this.modal.set('confirm');
  }

  askRemove(p: ProfileSummary): void {
    this.pending.set({ kind: 'remove', profile: p });
    this.formError.set(null);
    this.modal.set('confirm');
  }

  confirmAction(retried = false): void {
    const pend = this.pending();
    if (!pend) return;
    const id = pend.profile.profileId;
    let extendMins: number | null = null;
    if (pend.kind === 'unkick') {
      const raw = this.modalExtend().trim();
      extendMins = raw === '' ? 30 : parseInt(raw, 10);
      if (Number.isNaN(extendMins) || extendMins < 1 || extendMins > 1440) {
        this.formError.set('Extend minutes must be a whole number between 1 and 1440.');
        return;
      }
    }
    this.actionBusy.set(id);
    const done = (msg: string) => {
      this.actionBusy.set(null);
      this.notice.set(msg);
      this.pending.set(null);
      this.modal.set('none');
      this.load(true);
    };
    const fail = (err: unknown) => {
      this.actionBusy.set(null);
      if (this.handle401(err, retried, () => this.confirmAction(true))) return;
      this.formError.set(this.errMsg(err));
    };
    if (pend.kind === 'remove') {
      this.svc.deleteProfile(id).subscribe({
        next: () => done(`Account "${pend.profile.name}" removed. Their devices will now show as "Other device" (the AdGuard client itself was not deleted).`),
        error: fail,
      });
    } else {
      this.svc.setBlocked(id, pend.kind === 'kick', extendMins).subscribe({
        next: (r) => done(r.message),
        error: fail,
      });
    }
  }

  /** If the server requires ADMIN_TOKEN, prompt once, stash in this
   *  browser only (localStorage), then let the caller retry. */
  private handle401(err: any, retried: boolean, retry: () => void): boolean {
    if (err?.status !== 401 || retried) return false;
    // Distinguish an expired login (show the login screen) from an
    // ADMIN_TOKEN challenge (prompt once, store in this browser, retry).
    this.svc.me().subscribe({
      next: (r) => {
        if (!r.authenticated) { this.authenticated.set(false); return; }
        const tok = window.prompt('This portal requires an admin token (ADMIN_TOKEN set on the server). Enter it once — stored only in this browser:');
        if (tok) { localStorage.setItem('family-pi-guard-token', tok); retry(); }
      },
      error: () => this.authenticated.set(false),
    });
    return true;
  }

  private errMsg(err: any): string {
    return err?.error?.error || err?.error?.message ||
      (err?.status ? `Request failed (HTTP ${err.status}).` : 'Network error — is the backend running?');
  }

  // ---------- Time limits (daily budget + quiet hours) ----------

  limitFor(profileId: string): LimitStatus | undefined {
    return this.limitsStatus().find((l) => l.profileId === profileId);
  }

  draftFor(profileId: string): { minutes: string; start: string; end: string } {
    const existing = this.limitDrafts()[profileId];
    if (existing) return existing;
    const s = this.limitFor(profileId);
    return {
      minutes: s?.dailyLimitMinutes?.toString() ?? '',
      start: s?.quietStart ?? '',
      end: s?.quietEnd ?? '',
    };
  }

  updateDraft(profileId: string, field: 'minutes' | 'start' | 'end', value: string): void {
    const cur = this.draftFor(profileId);
    this.limitDrafts.update((m) => ({ ...m, [profileId]: { ...cur, [field]: value } }));
  }

  usedPercent(profileId: string): number {
    const s = this.limitFor(profileId);
    if (!s?.dailyLimitMinutes) return 0;
    return Math.min(100, (s.usedSecondsToday / (s.dailyLimitMinutes * 60)) * 100);
  }

  extendFor(profileId: string): string {
    return this.extendDrafts()[profileId] ?? '30';
  }

  updateExtend(profileId: string, value: string): void {
    this.extendDrafts.update((m) => ({ ...m, [profileId]: value }));
  }

  /** Allow back with a custom extension (from the time-limit panel). */
  extendLimits(p: ProfileSummary, retried = false): void {
    const mins = parseInt(this.extendFor(p.profileId).trim(), 10);
    if (Number.isNaN(mins) || mins < 1 || mins > 1440) {
      this.limitError.set({ id: p.profileId, msg: 'Extend must be a whole number of minutes (1-1440).' });
      return;
    }
    this.limitError.set(null);
    this.actionBusy.set('limit:' + p.profileId);
    this.svc.setBlocked(p.profileId, false, mins).subscribe({
      next: (r) => {
        this.actionBusy.set(null);
        this.notice.set(r.message);
        this.load(true);
      },
      error: (err) => {
        this.actionBusy.set(null);
        if (this.handle401(err, retried, () => this.extendLimits(p, true))) return;
        this.limitError.set({ id: p.profileId, msg: this.errMsg(err) });
      },
    });
  }

  openStats(p: ProfileSummary): void {
    this.statsProfile.set(p);
    this.statsData.set(null);
    this.statsError.set(null);
    this.loadStats();
  }

  closeStats(): void {
    this.statsProfile.set(null);
  }

  setStatsHours(h: number): void {
    this.statsHours.set(h);
    this.loadStats();
  }

  loadStats(): void {
    const p = this.statsProfile();
    if (!p) return;
    this.statsLoading.set(true);
    this.statsError.set(null);
    this.svc.getKidStats(p.profileId, this.statsHours()).subscribe({
      next: (d) => { this.statsLoading.set(false); this.statsData.set(d); },
      error: (err) => {
        this.statsLoading.set(false);
        if (err?.status === 401) { this.authenticated.set(false); return; }
        this.statsError.set(this.errMsg(err));
      },
    });
  }

  seriesMax(): number {
    const s = this.statsData()?.series ?? [];
    return Math.max(1, ...s.map((pt) => pt.queries));
  }

  saveLimits(p: ProfileSummary, retried = false): void {
    const d = this.draftFor(p.profileId);
    const minutesRaw = d.minutes.trim();
    const daily = minutesRaw === '' ? null : parseInt(minutesRaw, 10);
    if (daily !== null && (Number.isNaN(daily) || daily < 0 || daily > 1440)) {
      this.limitError.set({ id: p.profileId, msg: 'Daily limit must be a whole number of minutes (0-1440); empty = no limit.' });
      return;
    }
    this.limitError.set(null);
    this.actionBusy.set('limit:' + p.profileId);
    this.svc.updateLimits(p.profileId, {
      dailyMinutes: daily,
      quietStart: d.start.trim() || null,
      quietEnd: d.end.trim() || null,
    }).subscribe({
      next: () => {
        this.actionBusy.set(null);
        this.limitDrafts.update((m) => { const n = { ...m }; delete n[p.profileId]; return n; });
        this.notice.set(`Time limit updated for ${p.name}. Changes apply within 30 seconds.`);
        this.load(true);
      },
      error: (err) => {
        this.actionBusy.set(null);
        if (this.handle401(err, retried, () => this.saveLimits(p, true))) return;
        this.limitError.set({ id: p.profileId, msg: this.errMsg(err) });
      },
    });
  }

  // (Session list filtering moved to Pi Overview "Live" tab.)

  // ---------- formatting helpers (re-evaluated each tick for ACTIVE labels) ----------

  timeAgo(iso: string | null | undefined): string {
    void this.tick(); // tie to the 1s heartbeat
    if (!iso) return 'never';
    const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
    if (diffSec < 5) return 'just now';
    if (diffSec < 60) return `${diffSec}s ago`;
    const mins = Math.floor(diffSec / 60);
    if (mins < 60) return `${mins}m ago`;
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return `${hrs}h ${mins % 60}m ago`;
    return `${Math.floor(hrs / 24)}d ago`;
  }

  duration(secs: number): string {
    if (secs < 60) return `${secs}s`;
    const m = Math.floor(secs / 60);
    if (m < 60) return `${m}m`;
    return `${Math.floor(m / 60)}h ${m % 60}m`;
  }

  clock(iso: string): string {
    return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }

  dayTime(iso: string): string {
    const d = new Date(iso);
    const today = new Date();
    const sameDay = d.toDateString() === today.toDateString();
    const time = this.clock(iso);
    return sameDay ? time : `${d.toLocaleDateString([], { day: 'numeric', month: 'short' })} ${time}`;
  }

  initials(name: string): string {
    return (name || '?').split(/\s+/).map((w) => w[0]).join('').slice(0, 2).toUpperCase();
  }

  deviceLabel(s: Session): string {
    return s.clientName || s.clientIp;
  }
}
