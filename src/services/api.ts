import {
  AlertRule,
  FilterState,
  IpProfile,
  LogEvent,
  ReplayRequest,
  ReplayResult,
  TriggeredAlert,
} from '../types';
import {
  INITIAL_ALERT_RULES,
  INITIAL_IP_PROFILES,
  INITIAL_SAMPLE_LOGS,
  INITIAL_TRIGGERED_ALERTS,
} from '../data/sampleLogs';
import { classifyRequest } from '../utils/classifier';
import { parseWafLogFile } from '../utils/parser';

/**
 * Typed application error for the client-side engine. Carries a stable
 * `kind` so UI code can branch on failure modes instead of string matching.
 */
export class ApiError extends Error {
  readonly kind: 'validation' | 'storage' | 'network' | 'unknown';

  constructor(message: string, kind: ApiError['kind'] = 'unknown') {
    super(message);
    this.name = 'ApiError';
    this.kind = kind;
  }
}

// In-Memory Local State with LocalStorage Persistence
const STORAGE_KEY_LOGS = 'sentinelwatch_logs_v1';
const STORAGE_KEY_IPS = 'sentinelwatch_ips_v1';
const STORAGE_KEY_RULES = 'sentinelwatch_rules_v1';
const STORAGE_KEY_ALERTS = 'sentinelwatch_alerts_v1';

function getStoredData<T>(key: string, defaultData: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (raw) return JSON.parse(raw);
  } catch {
    // ignore corrupt/missing cache — fall back to defaults
  }
  return defaultData;
}

function setStoredData<T>(key: string, data: T): void {
  try {
    localStorage.setItem(key, JSON.stringify(data));
  } catch {
    // Quota / private-mode failures must not crash the engine.
  }
}

let logsState: LogEvent[] = getStoredData(STORAGE_KEY_LOGS, INITIAL_SAMPLE_LOGS);
let ipsState: IpProfile[] = getStoredData(STORAGE_KEY_IPS, INITIAL_IP_PROFILES);
let rulesState: AlertRule[] = getStoredData(STORAGE_KEY_RULES, INITIAL_ALERT_RULES);
let alertsState: TriggeredAlert[] = getStoredData(
  STORAGE_KEY_ALERTS,
  INITIAL_TRIGGERED_ALERTS
);

function recalculateIpProfiles(): IpProfile[] {
  const ipMap = new Map<string, Partial<IpProfile>>();

  for (const log of logsState) {
    const existing = ipMap.get(log.clientIp) || {
      ip: log.clientIp,
      country: log.country || 'Unknown',
      countryCode: log.countryCode || 'XX',
      city: log.city || 'Unknown',
      isp: log.isp || 'Unknown Provider',
      asn: log.asn || 'AS0',
      riskScore: 0,
      totalRequests: 0,
      blockedRequests: 0,
      attackCount: 0,
      firstSeen: log.timestamp,
      lastSeen: log.timestamp,
      categories: [],
      threatTags: [],
      status: 'ACTIVE_ATTACKER',
    };

    existing.totalRequests = (existing.totalRequests || 0) + 1;
    if (log.action === 'BLOCKED') {
      existing.blockedRequests = (existing.blockedRequests || 0) + 1;
    }
    if (log.attackCategory !== 'Benign') {
      existing.attackCount = (existing.attackCount || 0) + 1;
      if (!existing.categories?.includes(log.attackCategory)) {
        existing.categories?.push(log.attackCategory);
      }
    }

    if (
      new Date(log.timestamp).getTime() <
      new Date(existing.firstSeen || log.timestamp).getTime()
    ) {
      existing.firstSeen = log.timestamp;
    }
    if (
      new Date(log.timestamp).getTime() >
      new Date(existing.lastSeen || log.timestamp).getTime()
    ) {
      existing.lastSeen = log.timestamp;
    }

    const baseRisk = Math.max(existing.riskScore || 0, log.riskScore);
    existing.riskScore = Math.min(
      100,
      baseRisk + (existing.attackCount || 0) * 2
    );

    ipMap.set(log.clientIp, existing);
  }

  const updatedIps: IpProfile[] = Array.from(ipMap.values()).map((p) => {
    const savedProfile = ipsState.find((prev) => prev.ip === p.ip);
    const tags: string[] = p.threatTags || [];

    if (p.categories?.includes('SQLi')) tags.push('SQLi Payload Vector');
    if (p.categories?.includes('SSRF')) tags.push('Cloud IMDS Target');
    if (p.categories?.includes('Command Injection')) tags.push('RCE Threat');
    if ((p.attackCount || 0) > 10) tags.push('High Velocity Source');

    return {
      ip: p.ip!,
      country: p.country || savedProfile?.country || 'Unknown',
      countryCode: p.countryCode || savedProfile?.countryCode || 'XX',
      city: p.city || savedProfile?.city || 'Unknown',
      isp: p.isp || savedProfile?.isp || 'Unknown ISP',
      asn: p.asn || savedProfile?.asn || 'AS0',
      riskScore: p.riskScore ?? 0,
      totalRequests: p.totalRequests ?? 0,
      blockedRequests: p.blockedRequests ?? 0,
      attackCount: p.attackCount ?? 0,
      firstSeen: p.firstSeen || new Date().toISOString(),
      lastSeen: p.lastSeen || new Date().toISOString(),
      categories: p.categories || ['SQLi'],
      threatTags: Array.from(new Set(tags)),
      status: savedProfile?.status || (p.riskScore! > 80 ? 'ACTIVE_ATTACKER' : 'INVESTIGATING'),
    };
  });

  ipsState = updatedIps;
  setStoredData(STORAGE_KEY_IPS, ipsState);
  return updatedIps;
}

// Enforce the "profiles derive from logs" invariant on every load: recompute
// all counts from the persisted/seed events so stale or tampered localStorage
// state can never surface fabricated statistics on the dashboard, IP page, or
// exported reports.
ipsState = recalculateIpProfiles();

export const api = {
  /**
   * Get log events with optional filtering
   */
  async getLogs(filters?: FilterState): Promise<LogEvent[]> {
    let result = [...logsState];

    const sortNewestFirst = (events: LogEvent[]) =>
      events.sort(
        (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
      );

    if (!filters) return sortNewestFirst(result);

    if (filters.searchQuery) {
      const q = filters.searchQuery.toLowerCase();
      result = result.filter(
        (e) =>
          e.clientIp.toLowerCase().includes(q) ||
          e.uri.toLowerCase().includes(q) ||
          e.queryString.toLowerCase().includes(q) ||
          e.requestBody.toLowerCase().includes(q) ||
          e.userAgent.toLowerCase().includes(q) ||
          e.attackCategory.toLowerCase().includes(q) ||
          e.matchedRules.some((r) => r.ruleMessage.toLowerCase().includes(q))
      );
    }

    if (filters.category && filters.category !== 'ALL') {
      result = result.filter((e) => e.attackCategory === filters.category);
    }

    if (filters.severity && filters.severity !== 'ALL') {
      result = result.filter((e) => e.severity === filters.severity);
    }

    if (filters.action && filters.action !== 'ALL') {
      result = result.filter((e) => e.action === filters.action);
    }

    if (filters.ipFilter) {
      result = result.filter((e) => e.clientIp === filters.ipFilter);
    }

    if (filters.dateRange && filters.dateRange !== 'ALL') {
      const now = Date.now();
      let ms = 3600 * 1000 * 24; // 24h
      if (filters.dateRange === '1H') ms = 3600 * 1000;
      if (filters.dateRange === '7D') ms = 3600 * 1000 * 24 * 7;
      result = result.filter(
        (e) => new Date(e.timestamp).getTime() >= now - ms
      );
    }

    // Sort newest first
    return sortNewestFirst(result);
  },

  /**
   * Parse and ingest WAF log file content
   */
  async ingestLogFile(content: string, filename: string): Promise<LogEvent[]> {
    const parsedEvents = parseWafLogFile(content, filename);
    if (parsedEvents.length === 0) {
      throw new ApiError(
        'No valid WAF log entries could be parsed from the uploaded file.',
        'validation'
      );
    }

    logsState = [...parsedEvents, ...logsState];
    setStoredData(STORAGE_KEY_LOGS, logsState);

    recalculateIpProfiles();

    return parsedEvents;
  },

  /**
   * Reset logs to initial sample dataset
   */
  async resetToSampleLogs(): Promise<LogEvent[]> {
    logsState = [...INITIAL_SAMPLE_LOGS];
    ipsState = [...INITIAL_IP_PROFILES];
    rulesState = [...INITIAL_ALERT_RULES];
    alertsState = [...INITIAL_TRIGGERED_ALERTS];
    ipsState = recalculateIpProfiles();

    setStoredData(STORAGE_KEY_LOGS, logsState);
    setStoredData(STORAGE_KEY_IPS, ipsState);
    setStoredData(STORAGE_KEY_RULES, rulesState);
    setStoredData(STORAGE_KEY_ALERTS, alertsState);

    return logsState;
  },

  /**
   * Get all IP Threat Profiles
   */
  async getIpProfiles(): Promise<IpProfile[]> {
    return [...ipsState].sort((a, b) => b.riskScore - a.riskScore);
  },

  /**
   * Update IP status (e.g. Block / Whitelist)
   */
  async updateIpStatus(
    ip: string,
    status: IpProfile['status']
  ): Promise<IpProfile> {
    const index = ipsState.findIndex((p) => p.ip === ip);
    if (index !== -1) {
      ipsState[index] = { ...ipsState[index], status };
    } else {
      ipsState.push({
        ip,
        country: 'Unknown',
        countryCode: 'XX',
        city: 'Unknown',
        isp: 'Unknown',
        asn: 'AS0',
        riskScore: 75,
        totalRequests: 1,
        blockedRequests: 1,
        attackCount: 1,
        firstSeen: new Date().toISOString(),
        lastSeen: new Date().toISOString(),
        categories: ['SQLi'],
        threatTags: ['Manual Status Override'],
        status,
      });
    }

    setStoredData(STORAGE_KEY_IPS, ipsState);
    return ipsState.find((p) => p.ip === ip)!;
  },

  /**
   * Get Alert Rules
   */
  async getAlertRules(): Promise<AlertRule[]> {
    return [...rulesState];
  },

  /**
   * Create new Alert Rule
   */
  async createAlertRule(rule: Omit<AlertRule, 'id' | 'triggerCount' | 'createdDate'>): Promise<AlertRule> {
    const newRule: AlertRule = {
      ...rule,
      id: `rule-${Date.now()}`,
      triggerCount: 0,
      createdDate: new Date().toISOString().split('T')[0],
    };

    rulesState.unshift(newRule);
    setStoredData(STORAGE_KEY_RULES, rulesState);
    return newRule;
  },

  /**
   * Toggle Alert Rule enabled
   */
  async toggleAlertRule(id: string): Promise<AlertRule[]> {
    rulesState = rulesState.map((r) =>
      r.id === id ? { ...r, enabled: !r.enabled } : r
    );
    setStoredData(STORAGE_KEY_RULES, rulesState);
    return rulesState;
  },

  /**
   * Get Triggered Alerts
   */
  async getTriggeredAlerts(): Promise<TriggeredAlert[]> {
    return [...alertsState].sort(
      (a, b) =>
        new Date(b.triggeredAt).getTime() - new Date(a.triggeredAt).getTime()
    );
  },

  /**
   * Update Triggered Alert Status
   */
  async updateAlertStatus(
    id: string,
    status: TriggeredAlert['status'],
    notes?: string
  ): Promise<TriggeredAlert[]> {
    alertsState = alertsState.map((a) =>
      a.id === id ? { ...a, status, notes: notes || a.notes } : a
    );
    setStoredData(STORAGE_KEY_ALERTS, alertsState);
    return alertsState;
  },

  /**
   * Replay Attack Payload in Sandbox
   */
  async replayAttack(request: ReplayRequest): Promise<ReplayResult> {
    const startTime = performance.now();
    const classification = classifyRequest(
      request.method,
      request.uri,
      '',
      request.headers,
      request.body,
      403
    );

    const isBlocked = classification.riskScore >= 50;
    const executionTimeMs = Math.round((performance.now() - startTime) * 10) / 10 + 1.2;

    const simulatedResponseHeaders: Record<string, string> = {
      Server: 'SentinelWatch-WAF/3.2.0 (Cloud Run)',
      'X-WAF-Rule-Match': classification.matchedRules.map((r) => r.ruleId).join(', ') || 'NONE',
      'X-WAF-Risk-Score': `${classification.riskScore}/100`,
      'Content-Type': isBlocked ? 'text/html; charset=utf-8' : 'application/json',
    };

    const simulatedResponseBody = isBlocked
      ? `<!DOCTYPE html>
<html>
<head><title>403 Forbidden - SentinelWatch WAF</title></head>
<body style="font-family:sans-serif; background:#0f172a; color:#f8fafc; padding:40px;">
  <h1 style="color:#ef4444;">🛡️ 403 Forbidden - WAF Mitigation Enforced</h1>
  <p>Your request was flagged and blocked by SentinelWatch Web Application Firewall.</p>
  <hr style="border-color:#334155; margin:20px 0;">
  <ul>
    <li><strong>Client IP:</strong> ${request.clientIp || '127.0.0.1'}</li>
    <li><strong>Attack Vector:</strong> ${classification.attackCategory}</li>
    <li><strong>Risk Score:</strong> ${classification.riskScore}/100</li>
    <li><strong>Rules Triggered:</strong> ${classification.matchedRules.map((r) => `${r.ruleId} (${r.ruleMessage})`).join('; ') || 'None'}</li>
  </ul>
</body>
</html>`
      : `{\n  "status": "success",\n  "message": "Request processed by backend web server",\n  "waf_verdict": "ALLOWED",\n  "risk_score": ${classification.riskScore}\n}`;

    return {
      blocked: isBlocked,
      statusCode: isBlocked ? 403 : 200,
      action: isBlocked ? 'BLOCKED' : 'ALLOWED',
      matchedRules: classification.matchedRules,
      attackCategory: classification.attackCategory,
      attackType: classification.attackType,
      riskScore: classification.riskScore,
      simulatedResponseHeaders,
      simulatedResponseBody,
      executionTimeMs,
    };
  },

  /**
   * Live Attack Generator for realistic real-time simulation
   */
  async generateLiveSimulatedEvent(): Promise<LogEvent> {
    const attackTemplates = [
      {
        ip: '185.220.101.5',
        method: 'POST' as const,
        uri: '/api/v1/auth/login',
        body: '{"user":"\' UNION SELECT null,version(),user()--","pass":"123"}',
        category: 'SQLi' as const,
        country: 'Germany',
        code: 'DE',
      },
      {
        ip: '103.251.167.12',
        method: 'GET' as const,
        uri: '/search',
        queryString: 'q=%3Cscript%3Ealert%28document.domain%29%3C%2Fscript%3E',
        body: '',
        category: 'XSS' as const,
        country: 'Vietnam',
        code: 'VN',
      },
      {
        ip: '45.154.255.88',
        method: 'GET' as const,
        uri: '/api/files/download',
        queryString: 'file=..%2f..%2f..%2f..%2fetc%2fshadow',
        body: '',
        category: 'Path Traversal' as const,
        country: 'Russia',
        code: 'RU',
      },
      {
        ip: '198.51.100.42',
        method: 'POST' as const,
        uri: '/api/v1/preview',
        body: '{"url":"http://169.254.169.254/computeMetadata/v1/"}',
        category: 'SSRF' as const,
        country: 'United States',
        code: 'US',
      },
      {
        ip: '91.240.118.172',
        method: 'POST' as const,
        uri: '/tools/ping',
        body: 'ip=8.8.8.8%20%7C%20whoami',
        category: 'Command Injection' as const,
        country: 'Netherlands',
        code: 'NL',
      },
      {
        ip: '194.26.29.110',
        method: 'GET' as const,
        uri: '/.env',
        queryString: '',
        body: '',
        category: 'Scanner / Bot' as const,
        country: 'China',
        code: 'CN',
      },
    ];

    const template =
      attackTemplates[Math.floor(Math.random() * attackTemplates.length)];

    const classification = classifyRequest(
      template.method,
      template.uri,
      template.queryString || '',
      { 'User-Agent': 'Mozilla/5.0 SentinelWatch Live Engine' },
      template.body,
      403
    );

    const newEvent: LogEvent = {
      id: `live-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      timestamp: new Date().toISOString(),
      clientIp: template.ip,
      method: template.method,
      uri: template.uri,
      queryString: template.queryString || '',
      headers: {
        'User-Agent': 'SentinelWatch Live Attack Simulator',
        Host: 'api.sentinelwatch.io',
      },
      requestBody: template.body,
      statusCode: 403,
      action: 'BLOCKED',
      responseSize: 512,
      userAgent: 'SentinelWatch Live Attack Simulator',
      attackCategory: classification.attackCategory,
      attackType: classification.attackType,
      severity: classification.severity,
      riskScore: classification.riskScore,
      matchedRules: classification.matchedRules,
      country: template.country,
      countryCode: template.code,
      logFormat: 'ModSecurity',
    };

    logsState.unshift(newEvent);
    if (logsState.length > 200) logsState.pop(); // keep last 200
    setStoredData(STORAGE_KEY_LOGS, logsState);

    recalculateIpProfiles();

    return newEvent;
  },

  /**
   * Request AI Security Analysis via Gemini. Returns the generated text.
   */
  async getAiAnalysis(logEvent: LogEvent): Promise<string> {
    return (await requestAiAnalysis(logEvent)).text;
  },

  /**
   * Like {@link getAiAnalysis} but also reports whether the text came from
   * the Gemini proxy or the built-in local fallback engine.
   */
  async getAiAnalysisWithSource(
    logEvent: LogEvent
  ): Promise<{ text: string; source: 'gemini' | 'fallback' }> {
    return requestAiAnalysis(logEvent);
  },
};

/**
 * Runs the AI triage pipeline: try the Express Gemini proxy, and transparently
 * fall back to the deterministic local threat engine when no key is configured
 * or the proxy is unreachable.
 */
async function requestAiAnalysis(
  logEvent: LogEvent
): Promise<{ text: string; source: 'gemini' | 'fallback' }> {
  try {
    const response = await fetch('/api/gemini/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ logEvent }),
    });

    if (response.ok) {
      const data = await response.json();
      if (data.analysis) return { text: data.analysis, source: 'gemini' };
    }
  } catch {
    // fallback to the local threat engine if the server endpoint is
    // unavailable or no API key is configured
  }

  return { text: localThreatAnalysis(logEvent), source: 'fallback' };
}

/** Deterministic local fallback analysis (no API key required). */
function localThreatAnalysis(logEvent: LogEvent): string {
  return `### 🛡️ SentinelWatch AI Triage Analysis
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
