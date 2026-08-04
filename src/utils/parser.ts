import { LogEvent, WafAction } from '../types';
import { classifyRequest } from './classifier';

/**
 * Parses raw text content into an array of LogEvents.
 */
export function parseWafLogFile(fileContent: string, _fileName: string = ''): LogEvent[] {
  const events: LogEvent[] = [];
  const lines = fileContent.split('\n');

  // Try JSON Array first
  if (fileContent.trim().startsWith('[') && fileContent.trim().endsWith(']')) {
    try {
      const parsed = JSON.parse(fileContent);
      if (Array.isArray(parsed)) {
        for (let i = 0; i < parsed.length; i++) {
          const item = parsed[i];
          const ev = parseJsonObjectToLogEvent(item, i);
          if (ev) events.push(ev);
        }
        if (events.length > 0) return events;
      }
    } catch {
      // Fall through to line-by-line parsing
    }
  }

  // Parse line by line
  let lineIndex = 0;
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    lineIndex++;
    let ev: LogEvent | null = null;

    // 1. Try JSON Line
    if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
      try {
        const item = JSON.parse(trimmed);
        ev = parseJsonObjectToLogEvent(item, lineIndex);
      } catch {
        // Not valid JSON
      }
    }

    // 2. Try AWS WAF log JSON
    if (!ev && (trimmed.includes('timestamp') || trimmed.includes('httpRequest'))) {
      try {
        const item = JSON.parse(trimmed);
        if (item.httpRequest) {
          ev = parseAwsWafLog(item, lineIndex);
        }
      } catch {
        // Not AWS WAF JSON
      }
    }

    // 3. Try NGINX / Apache Combined Log line regex
    if (!ev) {
      ev = parseCombinedLogLine(trimmed, lineIndex);
    }

    // 4. Try ModSecurity line or fallback regex parser
    if (!ev) {
      ev = parseGenericLogLine(trimmed, lineIndex);
    }

    if (ev) {
      events.push(ev);
    }
  }

  return events;
}

function parseJsonObjectToLogEvent(obj: any, index: number): LogEvent | null {
  try {
    const clientIp = obj.clientIp || obj.ip || obj.client_ip || obj.remote_addr || '192.168.1.100';
    const method = (obj.method || obj.httpMethod || obj.request_method || 'GET').toUpperCase() as any;
    const uri = obj.uri || obj.path || obj.url || obj.request_uri || '/';
    const queryString = obj.queryString || obj.query || obj.query_string || '';
    const headers = obj.headers || { 'User-Agent': obj.userAgent || obj.user_agent || 'Mozilla/5.0' };
    const body = obj.requestBody || obj.body || obj.payload || '';
    const statusCode = Number(obj.statusCode || obj.status || obj.httpStatus || 403);
    const timestamp = obj.timestamp
      ? new Date(obj.timestamp).toISOString()
      : new Date(Date.now() - index * 60000).toISOString();

    const classification = classifyRequest(
      method,
      uri,
      queryString,
      headers,
      body,
      statusCode
    );

    const action: WafAction = obj.action
      ? (obj.action.toUpperCase() as WafAction)
      : classification.suggestedAction;

    return {
      id: obj.id || `evt-${Date.now()}-${index}-${Math.floor(Math.random() * 1000)}`,
      timestamp,
      clientIp,
      method,
      uri,
      queryString,
      headers,
      requestBody: body,
      statusCode,
      action,
      responseSize: Number(obj.responseSize || obj.bytes || 1240),
      userAgent: headers['user-agent'] || headers['User-Agent'] || 'Mozilla/5.0',
      attackCategory: obj.attackCategory || classification.attackCategory,
      attackType: obj.attackType || classification.attackType,
      severity: obj.severity || classification.severity,
      riskScore: obj.riskScore !== undefined ? obj.riskScore : classification.riskScore,
      matchedRules: obj.matchedRules || classification.matchedRules,
      country: obj.country || 'Unknown',
      city: obj.city || 'Unknown',
      isp: obj.isp || 'Unknown ISP',
      logFormat: 'Custom_JSON',
    };
  } catch {
    return null;
  }
}

function parseAwsWafLog(item: any, index: number): LogEvent {
  const req = item.httpRequest || {};
  const clientIp = req.clientIp || '185.220.101.5';
  const method = (req.method || 'GET').toUpperCase() as any;
  const uri = req.uri || '/';
  const queryString = req.args || '';
  const headersObj: Record<string, string> = {};

  if (Array.isArray(req.headers)) {
    for (const h of req.headers) {
      if (h.name && h.value) headersObj[h.name] = h.value;
    }
  }

  const classification = classifyRequest(
    method,
    uri,
    queryString,
    headersObj,
    req.body || '',
    403
  );

  return {
    id: `aws-${item.timestamp || Date.now()}-${index}`,
    timestamp: new Date(item.timestamp || Date.now()).toISOString(),
    clientIp,
    method,
    uri,
    queryString,
    headers: headersObj,
    requestBody: req.body || '',
    statusCode: item.action === 'BLOCK' ? 403 : 200,
    action: item.action === 'BLOCK' ? 'BLOCKED' : 'ALLOWED',
    responseSize: 1540,
    userAgent: headersObj['user-agent'] || 'AWS-WAF-Collector',
    attackCategory: classification.attackCategory,
    attackType: classification.attackType,
    severity: classification.severity,
    riskScore: classification.riskScore,
    matchedRules: classification.matchedRules,
    logFormat: 'AWS_WAF',
  };
}

function parseCombinedLogLine(line: string, index: number): LogEvent | null {
  // Matches: 192.168.1.1 - - [26/Jul/2026:04:30:00 +0000] "GET /search?q=%27+OR+1%3D1-- HTTP/1.1" 403 1240 "http://example.com" "Mozilla/5.0"
  const regex = /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)?\s*([^\s"]+)?\s*(HTTP\/[0-9\.]+)?\s*"\s+(\d{3})\s+(\d+|-)\s*"([^"]*)"\s*"([^"]*)"/i;
  const match = line.match(regex);

  if (!match) return null;

  const clientIp = match[1];
  const dateStr = match[2];
  const method = (match[3] || 'GET').toUpperCase() as any;
  const fullUri = match[4] || '/';
  const statusCode = parseInt(match[6], 10) || 403;
  const bytes = match[7] === '-' ? 0 : parseInt(match[7], 10);
  const referer = match[8];
  const userAgent = match[9];

  const [uri, queryString = ''] = fullUri.split('?');

  const headers = {
    'User-Agent': userAgent,
    Referer: referer,
  };

  const classification = classifyRequest(
    method,
    uri,
    queryString,
    headers,
    '',
    statusCode
  );

  return {
    id: `log-${Date.now()}-${index}`,
    timestamp: parseApacheDate(dateStr),
    clientIp,
    method,
    uri,
    queryString,
    headers,
    requestBody: '',
    statusCode,
    action: statusCode >= 400 ? 'BLOCKED' : 'ALLOWED',
    responseSize: bytes,
    userAgent,
    attackCategory: classification.attackCategory,
    attackType: classification.attackType,
    severity: classification.severity,
    riskScore: classification.riskScore,
    matchedRules: classification.matchedRules,
    logFormat: 'NGINX_Combined',
  };
}

function parseGenericLogLine(line: string, index: number): LogEvent | null {
  // Extract IP if present
  const ipMatch = line.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
  if (!ipMatch) return null;

  const clientIp = ipMatch[1];
  const methodMatch = line.match(/(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)/i);
  const method = (methodMatch ? methodMatch[1] : 'GET').toUpperCase() as any;

  // Extract URI path
  const uriMatch = line.match(/(?:\s|\")(\/[^\s\?"]*)(\?[^\s"]*)?/);
  const uri = uriMatch ? uriMatch[1] : '/';
  const queryString = uriMatch && uriMatch[2] ? uriMatch[2].substring(1) : '';

  const classification = classifyRequest(
    method,
    uri,
    queryString,
    { 'User-Agent': 'ModSecurity/3.0 Log' },
    line,
    403
  );

  return {
    id: `gen-${Date.now()}-${index}`,
    timestamp: new Date().toISOString(),
    clientIp,
    method,
    uri,
    queryString,
    headers: { 'User-Agent': 'ModSecurity/3.0 WAF Engine' },
    requestBody: line,
    statusCode: 403,
    action: 'BLOCKED',
    responseSize: 1024,
    userAgent: 'ModSecurity WAF',
    attackCategory: classification.attackCategory,
    attackType: classification.attackType,
    severity: classification.severity,
    riskScore: classification.riskScore,
    matchedRules: classification.matchedRules,
    logFormat: 'ModSecurity',
  };
}

function parseApacheDate(str: string): string {
  try {
    // Format: 26/Jul/2026:04:30:00 +0000
    const parts = str.split(/[:\s\/]/);
    if (parts.length >= 6) {
      const day = parts[0];
      const month = parts[1];
      const year = parts[2];
      const hour = parts[3];
      const min = parts[4];
      const sec = parts[5];
      const d = new Date(`${month} ${day}, ${year} ${hour}:${min}:${sec} UTC`);
      if (!isNaN(d.getTime())) return d.toISOString();
    }
  } catch {
    // fallback
  }
  return new Date().toISOString();
}
