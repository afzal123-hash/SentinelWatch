export type AttackCategory =
  | 'SQLi'
  | 'XSS'
  | 'Path Traversal'
  | 'SSRF'
  | 'Command Injection'
  | 'Scanner / Bot'
  | 'Benign';

export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'BENIGN';

export type WafAction = 'BLOCKED' | 'ALLOWED' | 'LOGGED' | 'CHALLENGED';

export interface WafRuleMatch {
  ruleId: string;
  ruleMessage: string;
  category: AttackCategory;
  severity: SeverityLevel;
  patternMatched: string;
  matchedParameter?: string;
  attackType?: string;
  confidenceScore?: number;
  mitreTechnique?: string;
  mitreName?: string;
  description?: string;
  mitigation?: string;
  matchedLocation?: 'url' | 'body' | 'user-agent';
  decodeDepth?: number;
  heuristic?: boolean;
}

export interface LogEvent {
  id: string;
  timestamp: string; // ISO String
  clientIp: string;
  method: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH' | 'HEAD' | 'OPTIONS';
  uri: string;
  queryString: string;
  headers: Record<string, string>;
  requestBody: string;
  statusCode: number;
  action: WafAction;
  responseSize: number;
  userAgent: string;
  attackCategory: AttackCategory;
  severity: SeverityLevel;
  riskScore: number; // 0 - 100
  matchedRules: WafRuleMatch[];
  attackType?: string;
  country?: string;
  countryCode?: string;
  city?: string;
  isp?: string;
  asn?: string;
  logFormat?: 'ModSecurity' | 'AWS_WAF' | 'NGINX_Combined' | 'Custom_JSON';
}

export interface IpProfile {
  ip: string;
  country: string;
  countryCode: string;
  city: string;
  isp: string;
  asn: string;
  riskScore: number; // 0 - 100
  totalRequests: number;
  blockedRequests: number;
  attackCount: number;
  firstSeen: string;
  lastSeen: string;
  categories: AttackCategory[];
  threatTags: string[]; // e.g. ['Tor Exit Node', 'Known Scanner', 'VPN/Proxy', 'High Velocity']
  status: 'ACTIVE_ATTACKER' | 'INVESTIGATING' | 'BLOCKED' | 'WHITELISTED';
}

export interface AlertRule {
  id: string;
  name: string;
  description: string;
  categoryFilter?: AttackCategory | 'ANY';
  severityFilter?: SeverityLevel | 'ANY';
  thresholdCount: number;
  timeWindowMinutes: number;
  action: 'NOTIFY_SOC' | 'AUTO_BLOCK_IP' | 'LOG_ONLY';
  enabled: boolean;
  triggerCount: number;
  createdDate: string;
}

export interface TriggeredAlert {
  id: string;
  ruleId: string;
  ruleName: string;
  severity: SeverityLevel;
  triggeredAt: string;
  clientIp: string;
  message: string;
  matchedEventsCount: number;
  status: 'NEW' | 'INVESTIGATING' | 'RESOLVED' | 'FALSE_POSITIVE';
  notes?: string;
}

export interface ReplayRequest {
  method: string;
  uri: string;
  headers: Record<string, string>;
  body: string;
  clientIp: string;
}

export interface ReplayResult {
  blocked: boolean;
  statusCode: number;
  action: WafAction;
  matchedRules: WafRuleMatch[];
  attackCategory: AttackCategory;
  attackType?: string;
  riskScore: number;
  simulatedResponseHeaders: Record<string, string>;
  simulatedResponseBody: string;
  executionTimeMs: number;
}

export interface FilterState {
  searchQuery: string;
  category: string;
  severity: string;
  action: string;
  ipFilter: string;
  dateRange: 'ALL' | '1H' | '24H' | '7D';
}
