import { Injectable, inject } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { forkJoin, Observable, catchError, map, of } from 'rxjs';
import {
  AddProfileRequest,
  ClientInfo,
  ClientsResponse,
  Health,
  KidProfile,
  KidStats,
  KickResponse,
  LimitStatus,
  ProfileSummary,
  SessionsResponse,
  UpdateLimitsRequest,
} from './models';

@Injectable({ providedIn: 'root' })
export class SessionsService {
  private readonly http = inject(HttpClient);

  /** Dashboard payload: strictly-separated sessions + per-kid summaries +
   *  AdGuard clients (kick state) + full kid profiles + time-limit status
   *  + health. Secondary failures degrade to empty lists, never blank the page. */
  loadDashboard(recentHours: number): Observable<{
    sessions: SessionsResponse;
    summary: ProfileSummary[];
    health: Health;
    clients: ClientInfo[];
    profiles: KidProfile[];
    limits: LimitStatus[];
  }> {
    return forkJoin({
      sessions: this.http.get<SessionsResponse>(`/api/sessions?hours=${recentHours}`),
      summary: this.http.get<ProfileSummary[]>('/api/stats/summary'),
      health: this.http.get<Health>('/api/health'),
      clients: this.http.get<ClientsResponse>('/api/clients').pipe(
        map((r) => r.clients ?? []),
        catchError(() => of<ClientInfo[]>([])),
      ),
      profiles: this.http.get<KidProfile[]>('/api/profiles').pipe(
        catchError(() => of<KidProfile[]>([])),
      ),
      limits: this.http.get<LimitStatus[]>('/api/limits/status').pipe(
        catchError(() => of<LimitStatus[]>([])),
      ),
    });
  }

  private mutationOptions(): { headers: Record<string, string> } {
    const token = localStorage.getItem('family-pi-guard-token');
    return { headers: token ? { 'X-Admin-Token': token } : {} };
  }

  /** POST /api/profiles — add a kid account (persisted server-side). */
  addProfile(req: AddProfileRequest): Observable<KidProfile> {
    return this.http.post<KidProfile>('/api/profiles', req, this.mutationOptions());
  }

  /** DELETE /api/profiles/{id} — remove an account from tracking. */
  deleteProfile(id: string): Observable<unknown> {
    return this.http.delete(`/api/profiles/${id}`, this.mutationOptions());
  }

  /** POST /api/profiles/{id}/block — kick off (blocked=true) or allow back
   *  (false, optionally extending a time-limit block by extendMinutes). */
  setBlocked(id: string, blocked: boolean, extendMinutes?: number | null): Observable<KickResponse> {
    return this.http.post<KickResponse>(`/api/profiles/${id}/block`, { blocked, extendMinutes: extendMinutes ?? null }, this.mutationOptions());
  }

  /** PUT /api/limits/{id} — set/clear daily cap + quiet hours for a kid. */
  updateLimits(id: string, req: UpdateLimitsRequest): Observable<unknown> {
    return this.http.put(`/api/limits/${id}`, req, this.mutationOptions());
  }

  /** GET /api/kids/{id}/stats?hours=… — exhaustive per-kid query-log stats. */
  getKidStats(id: string, hours: number): Observable<KidStats> {
    return this.http.get<KidStats>(`/api/kids/${id}/stats?hours=${hours}`);
  }

  /** GET /api/auth/me — session probe (200 either way). */
  me(): Observable<{ authenticated: boolean; username?: string | null }> {
    return this.http.get<{ authenticated: boolean; username?: string | null }>('/api/auth/me');
  }

  /** POST /api/auth/login — credentials are verified against AdGuard by the backend. */
  login(username: string, password: string): Observable<{ ok: boolean; user?: string }> {
    return this.http.post<{ ok: boolean; user?: string }>('/api/auth/login', { username, password });
  }

  /** POST /api/auth/logout */
  logout(): Observable<unknown> {
    return this.http.post('/api/auth/logout', {});
  }
}
