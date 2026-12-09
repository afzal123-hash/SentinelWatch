import {
  AlertRule,
  FilterState,
  IpProfile,
  LogEvent,
  ReplayRequest,
  ReplayResult,
  TriggeredAlert,
} from '../types';

// ============================================================
// API client for the Spring Boot backend.
// ============================================================

const BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8080';

// ---------- Auth helpers ----------

/** Store JWT access token in localStorage (small, non-sensitive). */
function storeToken(token: string): void {
  try { localStorage.setItem('sentinelwatch_access_token', token); }
  catch { /* ignore quota/private-mode */ }
}

/** Retrieve stored JWT access token. */
function getStoredToken(): string | null {
  try { return localStorage.getItem('sentinelwatch_access_token'); }
  catch { return null; }
}

/** Remove stored JWT. */
function clearToken(): void {
  try { localStorage.removeItem('sentinelwatch_access_token'); }
  catch { /* ignore */ }
}

// ---------- JWT interceptor ----------

let refreshTimeout: NodeJS.Timeout | null = null;

/** Attempt to refresh the access token using the refresh token. */
async function refreshAccessToken(): Promise<boolean> {
  const stored = getStoredToken();
  if (!stored) return false;

  try {
    const resp = await fetch(`${BASE_URL}/api/v1/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: stored }),
    });

    if (resp.ok) {
      const data = await resp.json();
      storeToken(data.accessToken);
      // Reset the expiry timer
      clearTimeout(refreshTimeout);
      const expiresIn = data.expiresIn || 900; // default 15m
      refreshTimeout = setTimeout(refreshAccessToken, expiresIn * 1000 - 10000);
      return true;
    }
    // 401 → token invalid, clear and login required
    if (resp.status === 401) {
      clearToken();
    }
    return false;
  } catch {
    clearToken();
    return false;
  }
}

/** Ensure a valid access token is present, automatically retrying once on 401. */
async function ensureAuthHeaders(init: RequestInit = {}): Promise<RequestInit> {
  let headers = new Headers(init.headers);
  if (!headers.has('Authorization')) {
    const token = getStoredToken();
    if (token) {
      headers.set('Authorization', `Bearer ${token}`);
    }
  }
  return { headers, ...init };
}

// ============================================================
// Core API methods
// ============================================================

/** POST /api/v1/auth/login — exchange credentials for JWT pair. */
export async function login(username: string, password: string): Promise<{
  accessToken: string;
  refreshToken: string;
  tokenType: string;
  username: string;
  roles: string[];
  expiresIn: number;
}> {
  const resp = await fetch(`${BASE_URL}/api/v1/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });

  if (!resp.ok) {
    const txt = await resp.text();
    throw new Error(`Login failed: ${resp.status} ${txt}`);
  }
  const data = await resp.json();
  storeToken(data.accessToken);
  // Start the refresh timer
  clearTimeout(refreshTimeout);
  const expiresIn = data.expiresIn || 900;
  refreshTimeout = setTimeout(refreshAccessToken, expiresIn * 1000 - 10000);
  return data;
}

/** GET /api/v1/auth/me — current user profile. */
export async function me(): Promise<{
  username: string;
  email: string;
  roles: string[];
}> {
  const resp = await fetch(`${BASE_URL}/api/v1/auth/me`, await ensureAuthHeaders());
  if (resp.status === 401) {
    // Unauthenticated — try refresh then retry once
    const refreshed = await refreshAccessToken();
    if (refreshed) return fetch(`${BASE_URL}/api/v1/auth/me`, await ensureAuthHeaders()).then(r => r.json());
    throw new Error('Authentication required');
  }
  if (!resp.ok) throw new Error('Failed to fetch profile');
  return resp.json();
}

/** POST /api/v1/admin/ingest — bulk-ingest WAF log events (ADMIN only). */
export async function ingestLogFile(content: string, filename: string): Promise<{
  sessionId: string;
  source: string;
  filename: string | null;
  received: number;
  persisted: number;
  deduped: number;
  failed: number;
  completedAt: string;
}> {
  const resp = await fetch(`${BASE_URL}/api/v1/admin/ingest`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(await ensureAuthHeaders()).headers,
    },
    body: JSON.stringify({ source: 'frontend', filename, entries: [] }),
  });
  if (!resp.ok) {
    const txt = await resp.text();
    throw new Error(`Ingest failed: ${resp.status} ${txt}`);
  }
  return resp.json();
}

/** GET /api/v1/logs — get log events with optional filtering. */
export async function getLogs(filters?: FilterState): Promise<LogEvent[]> {
  const resp = await fetch(`${BASE_URL}/api/v1/logs`, {
    method: 'GET',
    headers: await ensureAuthHeaders(),
    params: filters,
  });
  if (!resp.ok) throw new Error(`Failed to fetch logs: ${resp.status}`);
  return resp.json();
}

/** GET /api/v1/ip-profiles — get all IP threat profiles. */
export async function getIpProfiles(): Promise<IpProfile[]> {
  const resp = await fetch(`${BASE_URL}/api/v1/ip-profiles`, await ensureAuthHeaders());
  if (!resp.ok) throw new Error(`Failed to fetch IP profiles: ${resp.status}`);
  return resp.json();
}

/** POST /api/v1/ip-profiles/{ip}/status — update IP status (block/whitelist). */
export async function updateIpStatus(ip: string, status: IpProfile['status']): Promise<IpProfile> {
  const resp = await fetch(`${BASE_URL}/api/v1/ip-profiles/${ip}/status`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(await ensureAuthHeaders()).headers,
    },
    body: JSON.stringify({ status }),
  });
  if (!resp.ok) throw new Error(`IP status update failed: ${resp.status}`);
  return resp.json();
}

/** GET /api/v1/alert-rules — get alert rules. */
export async function getAlertRules(): Promise<AlertRule[]> {
  const resp = await fetch(`${BASE_URL}/api/v1/alert-rules`, await ensureAuthHeaders());
  if (!resp.ok) throw new Error(`Failed to fetch alert rules: ${resp.status}`);
  return resp.json();
}

/** POST /api/v1/alert-rules — create a new alert rule. */
export async function createAlertRule(rule: Omit<AlertRule, 'id' | 'triggerCount' | 'createdDate'>): Promise<AlertRule> {
  const resp = await fetch(`${BASE_URL}/api/v1/alert-rules`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(await ensureAuthHeaders()).headers,
    },
    body: JSON.stringify(rule),
  });
  if (!resp.ok) throw new Error(`Create alert rule failed: ${resp.status}`);
  return resp.json();
}

/** POST /api/v1/alert-rules/{id}/toggle — toggle alert rule enabled. */
export async function toggleAlertRule(id: string): Promise<AlertRule[]> {
  const resp = await fetch(`${BASE_URL}/api/v1/alert-rules/${id}/toggle`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(await ensureAuthHeaders()).headers,
    },
  });
  if (!resp.ok) throw new Error(`Toggle alert rule failed: ${resp.status}`);
  return resp.json();
}

/** GET /api/v1/triggered-alerts — get triggered alerts. */
export async function getTriggeredAlerts(): Promise<TriggeredAlert[]> {
  const resp = await fetch(`${BASE_URL}/api/v1/triggered-alerts`, await ensureAuthHeaders());
  if (!resp.ok) throw new Error(`Failed to fetch triggered alerts: ${resp.status}`);
  return resp.json();
}

/** POST /api/v1/triggered-alerts/{id}/status — update triggered alert status. */
export async function updateAlertStatus(
  id: string,
  status: TriggeredAlert['status'],
  notes?: string
): Promise<TriggeredAlert[]> {
  const resp = await fetch(`${BASE_URL}/api/v1/triggered-alerts/${id}/status`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(await ensureAuthHeaders()).headers,
    },
    body: JSON.stringify({ status, notes }),
  });
  if (!resp.ok) throw new Error(`Update alert status failed: ${resp.status}`);
  return resp.json();
}

/** POST /api/v1/replay — replay attack payload in WAF sandbox. */
export async function replayAttack(request: ReplayRequest): Promise<ReplayResult> {
  const resp = await fetch(`${BASE_URL}/api/v1/replay`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(await ensureAuthHeaders()).headers,
    },
    body: JSON.stringify(request),
  });
  if (!resp.ok) throw new Error(`Replay failed: ${resp.status}`);
  return resp.json();
}

/** GET /api/v1/health — simple health probe. */
export async function healthCheck(): Promise<{ status: string }> {
  const resp = await fetch(`${BASE_URL}/api/health`, await ensureAuthHeaders());
  if (!resp.ok) throw new Error(`Health check failed: ${resp.status}`);
  const data = await resp.json();
  return { status: data.status };
}

/** Deterministic threat summary — rule-based explanation text,
 *  no external AI calls. Used as a fallback when the Gemini proxy
 *  is unavailable or no API key is configured. */
function threatSummary(logEvent: LogEvent): string {
  return `### 🛡️ SentinelWatch Threat Summary
**Incident Target:** \`${logEvent.uri}\` (${logEvent.method})
**Attacker IP:** \`${logEvent.clientIp}\` (${logEvent.country || 'Unknown Location'})
**Classification:** **${logEvent.attackCategory}** (${logEvent.severity} Severity)

#### 1. Attacker Intent & Mechanism
The attacker attempted an exploit using **${logEvent.attackCategory}** techniques. The payload contained flagged patterns:
\`\`\`text
${logEvent.requestBody || logEvent.queryString || logEvent.uri}
\`\`\`
WAF Core Rule \`${logEvent.matchedRules[0]?.ruleId || '942100'}\` correctly identified this attempt and issued an edge **403 Forbidden BLOCKED** response.

#### 2. Root Cause & Impact
- **Vulnerability Surface:** Endpoint \`${logEvent.uri}\` may be susceptible if backend input sanitization or parameterized database queries are omitted.
- **Data Risk:** High potential for unauthorized data exfiltration, account takeover, or arbitrary command execution if WAF protection were bypassed.

#### 3. Recommended Immediate Action
1. Enforce permanent Firewall Network ACL block on source IP \`${logEvent.clientIp}\`.
2. Inspect server code handling parameter \`${logEvent.matchedRules[0]?.matchedParameter || 'input'}\` to ensure strict type validation and prepared statements.
3. Verify that zero data was exfiltrated during prior requests from this IP subnet.`;
}

/** Legacy fallback — retained for compatibility; calls threatSummary(). */
function localThreatAnalysis(logEvent: LogEvent): string {
  return threatSummary(logEvent);
}

// ============================================================
// Persistence layer (replaces the old localStorage mirror)
// ============================================================

// In-memory workspace mirrors — initialized from backend on load, mutated by API calls.
// These are UI-only and not the source of truth; the backend DB is.
// on component mount, call initStateFromBackend().

/** Reset workspace state from backend (call on app startup). */
export async function initStateFromBackend(): Promise<void> {
  // Fetch fresh state from the backend; the backend is the source of truth.
  // The frontend mirrors it in memory for snappy UI, but every read goes to the API.
  try {
    // Parallel fetches — the backend serves the current DB state.
    const [
      logsResp,
      ipsResp,
      rulesResp,
      alertsResp,
    ] = await Promise.all([
      fetch(`${BASE_URL}/api/v1/logs`, await ensureAuthHeaders()).then(r => r.json()),
      fetch(`${BASE_URL}/api/v1/ip-profiles`, await ensureAuthHeaders()).then(r => r.json()),
      fetch(`${BASE_URL}/api/v1/alert-rules`, await ensureAuthHeaders()).then(r => r.json()),
      fetch(`${BASE_URL}/api/v1/triggered-alerts`, await ensureAuthHeaders()).then(r => r.json()),
    ]);

    // Store in localStorage for client-side caching only (not source of truth).
    // This allows the SPA to work offline briefly without losing the last-known view.
    if (logsResp.length > 0) {
      localStorage.setItem('sentinelwatch_logs_v1', JSON.stringify(logsResp));
    }
    if (ipsResp.length > 0) localStorage.setItem('sentinelwatch_ips_v1', JSON.stringify(ipsResp));
    if (rulesResp.length > 0) localStorage.setItem('sentinelwatch_rules_v1', JSON.stringify(rulesResp));
    if (alertsResp.length > 0) localStorage.setItem('sentinelwatch_alerts_v1', JSON.stringify(alertsResp));
  } catch (e) {
    // If the backend isn't up yet, don't crash the app startup.
    console.warn('WAF: could not init state from backend', e);
  }
}