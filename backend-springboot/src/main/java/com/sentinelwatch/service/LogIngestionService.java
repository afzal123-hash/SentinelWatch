package com.sentinelwatch.service;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Regex-based detection engine. Mirrors the frontend engine (src/utils/classifier.ts)
 * for parity: same rule IDs, categories, severities, confidence scoring and
 * multi-level decoding behavior.
 *
 * <p>The engine is stateless and dependency-free so it can be unit-tested and
 * embedded anywhere. Classification is split into small, single-responsibility
 * steps ({@link #matchRules}, {@link #aggregateByCategory},
 * {@link #computeDominantCategory}, {@link #computeSeverity},
 * {@link #computeConfidence}, {@link #computeRiskScore}).
 */
@Slf4j
@Service
public class LogIngestionService {

    public record RuleMatch(
        String ruleId,
        String ruleMessage,
        String attackType,
        String category,
        String severity,
        String patternMatched,
        int confidenceScore,
        String mitreTechnique,
        String description,
        String mitigation,
        boolean heuristic
    ) {}

    public record ClassificationResult(
        String attackCategory,
        String severity,
        int riskScore,
        List<String> matchedRules,
        String attackType,
        int confidenceScore,
        String mitreTechnique,
        List<RuleMatch> ruleDetails
    ) {}

    private record RuleDef(
        String id,
        String attackType,
        String category,
        String msg,
        Pattern pattern,
        String sev,
        String mitreTechnique,
        String description,
        String mitigation,
        int confidence,
        String target,
        boolean heuristic
    ) {}

    /**
     * Best rule hit for a single rule: which decode view matched and the text
     * that triggered. Lower {@code viewIndex} = stronger evidence.
     */
    private record MatchCandidate(int viewIndex, String text) {}

    private static final Pattern BASE64_BLOB_PATTERN = Pattern.compile("[A-Za-z0-9+/]{16,4096}={0,2}");
    private static final Pattern PRINTABLE_ASCII_PATTERN = Pattern.compile("[\\x20-\\x7E\\s]{4,}");

    /**
     * Resource bounds for payload analysis.
     *
     * <p>Several rules contain nested quantifiers whose worst case is super-linear
     * in the subject length, so an unbounded attacker-controlled payload could
     * otherwise dominate batch-ingest CPU time. These bounds mirror the frontend
     * engine ({@code src/utils/decoder.ts}) so both classify at constant cost per
     * event: the same policy a production WAF applies via request-size limits,
     * enforced here at the analysis boundary.
     */
    private static final int MAX_SCAN_LENGTH = 8192;
    private static final int MAX_VIEW_BUDGET = 32768;
    private static final int MAX_BLOB_LENGTH = 4096;
    private static final int MAX_BLOB_COUNT = 32;

    private static final Map<String, Integer> SPECIFICITY = new LinkedHashMap<>();
    private static final List<RuleDef> RULES = buildRules();

    static {
        SPECIFICITY.put("933210", 7);
        SPECIFICITY.put("933220", 7);
        SPECIFICITY.put("930200", 6);
        SPECIFICITY.put("930210", 6);
        SPECIFICITY.put("934200", 6);
        SPECIFICITY.put("934210", 6);
        SPECIFICITY.put("930110", 5);
        SPECIFICITY.put("930140", 5);
        SPECIFICITY.put("933200", 5);
        SPECIFICITY.put("933201", 5);
        SPECIFICITY.put("935100", 5);
        SPECIFICITY.put("935110", 5);
        SPECIFICITY.put("933100", 5);
        SPECIFICITY.put("933110", 5);
        SPECIFICITY.put("934140", 5);
        SPECIFICITY.put("934100", 5);
        SPECIFICITY.put("934110", 5);
        SPECIFICITY.put("934120", 5);
        SPECIFICITY.put("934130", 5);
        SPECIFICITY.put("930120", 4);
        SPECIFICITY.put("930100", 3);
        SPECIFICITY.put("930130", 3);
    }

    private static void add(List<RuleDef> rules, String id, String attackType, String category,
                            String msg, String regex, String sev, String mitre,
                            String description, String mitigation, int confidence, String target) {
        add(rules, id, attackType, category, msg, regex, sev, mitre, description, mitigation,
            confidence, target, false);
    }

    private static void add(List<RuleDef> rules, String id, String attackType, String category,
                            String msg, String regex, String sev, String mitre,
                            String description, String mitigation, int confidence, String target,
                            boolean heuristic) {
        rules.add(new RuleDef(id, attackType, category, msg,
            Pattern.compile(regex, Pattern.CASE_INSENSITIVE), sev, mitre,
            description, mitigation, confidence, target, heuristic));
    }

    private static List<RuleDef> buildRules() {
        List<RuleDef> rules = new ArrayList<>();

        // SQL Injection
        add(rules, "942100", "SQL Injection (Tautology / UNION)", "SQLi",
            "SQLi: Common Attack Pattern (OR 1=1 / UNION SELECT)",
            "(union\\s+select|select\\s+[^\\n\\r]{0,512}?\\sfrom|or\\s+['\"]?1['\"]?\\s*=\\s*['\"]?1|and\\s+['\"]?1['\"]?\\s*=\\s*['\"]?1|'\\s*or\\s*')",
            "CRITICAL", "T1190",
            "Classic SQL injection tautology or UNION-based exfiltration pattern.",
            "Use parameterized queries/prepared statements and validate input strictly.",
            85, "url");
        add(rules, "942110", "SQL Injection (Quoted Tautology)", "SQLi",
            "SQLi: Quoted Boolean Bypass (OR/AND in string literal)",
            "(['\"])?\\s*(or|and)\\s[\\s\"']*\\w+[\\s\"']*=[\\s\"']*\\w+\\s*['\"]?",
            "HIGH", "T1190",
            "Boolean-based SQL injection inside a quoted string literal used to bypass filters.",
            "Never concatenate user input into SQL; use parameterized queries.",
            86, "url");
        add(rules, "942120", "SQL Injection (Blind / Time-based)", "SQLi",
            "SQLi: Blind & Time-Based Injection (SLEEP / BENCHMARK)",
            "(sleep\\(\\d+\\)|benchmark\\(\\d+,|pg_sleep|waitfor\\s+delay)",
            "CRITICAL", "T1190",
            "Blind SQL injection using time-delay primitives to infer data.",
            "Parameterize queries, rate-limit errors, and block delay functions.",
            94, "url");
        add(rules, "942130", "SQL Injection (Stacked Queries)", "SQLi",
            "SQLi: Stacked Query Execution (;DROP/;DELETE/;UPDATE)",
            ";\\s*(drop|delete|update|insert|alter|exec|truncate|create)\\b",
            "CRITICAL", "T1190",
            "Stacked-query injection executing extra statements after the original query.",
            "Disallow multiple statements per prepared query and restrict DB privileges.",
            92, "url");
        add(rules, "942150", "SQL Injection (Schema Probe)", "SQLi",
            "SQLi: Schema Probe & Admin Table Access",
            "(information_schema|sys\\.tables|pg_catalog|sys\\.objects|drop\\s+table|insert\\s+into)",
            "HIGH", "T1190",
            "Probing database schema/metadata to map the backend.",
            "Restrict DB access from app accounts and monitor schema queries.",
            88, "url");
        add(rules, "942160", "SQL Injection (Error-based)", "SQLi",
            "SQLi: Database Error Signature Leakage",
            "(mysql_fetch_array|ORA-[0-9]{5}|PostgreSQL\\s+.*ERROR|SQLite.*syntax error|Microsoft.*OLE DB|unclosed quotation mark|you have an error in your sql)",
            "HIGH", "T1190",
            "Error-based injection forcing the database to echo data in errors.",
            "Disable verbose DB errors in production responses and parameterize queries.",
            87, "url");
        add(rules, "942180", "SQL Injection (Comment Sequence)", "SQLi",
            "SQLi: SQL Comment Injection Sequence",
            "(--\\s*$|/\\*.*?\\*/|#\\s*$)",
            "MEDIUM", "T1190",
            "SQL comment terminator used to truncate the query tail.",
            "Treat as supporting evidence; parameterized queries fully neutralize SQLi.",
            68, "url");

        // XSS
        add(rules, "941100", "Cross-Site Scripting (Script Tag / JS URI)", "XSS",
            "XSS: HTML Script Tag or JavaScript URI Injection",
            "(<script[^>]*>|javascript:|data:text/html)",
            "CRITICAL", "T1059.007",
            "Direct script injection, javascript: URI, or data:text/html payload.",
            "Context-aware output encoding plus a strict Content-Security-Policy.",
            93, "url");
        add(rules, "941120", "Cross-Site Scripting (Event Handler)", "XSS",
            "XSS: Inline Event Handler Injection (onerror/onload/onclick)",
            "(onerror\\s*=|onload\\s*=|onclick\\s*=|onmouseover\\s*=<svg[^>]*onload|<iframe[^>]*src)",
            "HIGH", "T1059.007",
            "XSS via inline HTML event handlers that fire on render.",
            "Sanitize HTML with an allowlist library and disable inline handlers via CSP.",
            88, "url");
        add(rules, "941150", "Cross-Site Scripting (DOM Manipulation / Cookie Theft)", "XSS",
            "XSS: DOM Manipulation & Cookie Theft Attempt",
            "(document\\.cookie|eval\\(|alert\\(|prompt\\(|window\\.location)",
            "HIGH", "T1059.007",
            "Client-side script referencing DOM/cookie primitives for data theft.",
            "Set HttpOnly+Secure cookies, apply CSP, and sanitize unsafe DOM sinks.",
            85, "url");
        add(rules, "941160", "Cross-Site Scripting (Non-img Tag Vector)", "XSS",
            "XSS: SVG/Body/Details/Video Event Vector",
            "(<svg[^>]*onload|<body[^>]*onload|<details[^>]*ontoggle|<math[^>]*onclick|<video[^>]*onerror|<audio[^>]*onerror)",
            "HIGH", "T1189",
            "XSS vector using event handlers on non-img elements that survive naive filters.",
            "Use a hardened HTML sanitizer (e.g. DOMPurify) and strict CSP.",
            87, "url");
        add(rules, "941170", "Cross-Site Scripting (Embedded / Plugin Vector)", "XSS",
            "XSS: iframe srcdoc / object data / embed src Injection",
            "(<iframe[^>]*srcdoc|<object[^>]*data\\s*=|data:text/javascript|vbscript:)",
            "HIGH", "T1189",
            "XSS via embedded content elements or alternative script URIs.",
            "Restrict plugin/embed elements via CSP and sanitize user URLs against script schemes.",
            86, "url");

        // Path Traversal / LFI / RFI / XXE
        add(rules, "930100", "Path Traversal", "Path Traversal",
            "Path Traversal: Directory Traversal Sequence (../)",
            "(\\.\\./|\\.\\.\\\\|%2e%2e%2f|%2e%2e/)",
            "HIGH", "T1083",
            "Directory traversal sequence attempting to escape the web root.",
            "Canonicalize and validate paths against an allowlist root.",
            88, "url");
        add(rules, "930110", "Local File Inclusion (LFI)", "Path Traversal",
            "LFI: Sensitive System File Access (/etc/passwd, win.ini)",
            "(/etc/passwd|c:\\\\windows\\\\win\\.ini|boot\\.ini|/etc/shadow)",
            "CRITICAL", "T1005",
            "Request targeting sensitive OS files, indicating local file disclosure.",
            "Block sensitive paths at the web server and validate file-path inputs.",
            95, "url");
        add(rules, "930120", "Remote File Inclusion (RFI)", "Path Traversal",
            "RFI: Remote File Stream Wrapper (php://filter, file://)",
            "(php://filter|php://input|file://|expect://|data://|phar://|zip://|compress\\.zlib://)",
            "CRITICAL", "T1190",
            "Stream-wrapper abuse used to include remote/local content or execute code.",
            "Disable dangerous stream wrappers and validate include paths against an allowlist.",
            94, "url");
        add(rules, "930130", "Path Traversal (Null Byte / Encoded Backslash)", "Path Traversal",
            "Path Traversal: Null Byte & Encoded Backslash Bypass",
            "(%00|\\.\\.\\\\|\\.\\.%5c|%252e%252e)",
            "HIGH", "T1083",
            "Traversal variant using null bytes, encoded backslashes, or double-encoding.",
            "Strip null bytes, decode recursively, and reject traversal sequences.",
            84, "url");
        add(rules, "930140", "LFI (Proc & Secret File Disclosure)", "Path Traversal",
            "LFI: /proc & Credential File Access (/proc/self, ~/.ssh)",
            "(/proc/self/|/var/lib/mysql|/home/[a-z0-9_\\-]+/\\.ssh|/root/\\.ssh|~\\.ssh)",
            "CRITICAL", "T1005",
            "Access to process memory or credential material for high-impact disclosure.",
            "Block /proc and credential paths at the reverse proxy and confine services.",
            93, "url");
        add(rules, "930200", "XXE (DOCTYPE / ENTITY Declaration)", "Path Traversal",
            "XXE: XML DOCTYPE / ENTITY Declaration Injection",
            "(<!DOCTYPE\\s+[a-zA-Z0-9_:]+|<!ENTITY\\s+[a-zA-Z0-9_:]+\\s+(SYSTEM|PUBLIC)|\\\\x3c!DOCTYPE|&#x3c;!DOCTYPE)",
            "CRITICAL", "T1190",
            "XML external entity declaration injected to read files or probe internal hosts.",
            "Disable DTD/entity expansion in the XML parser and reject DOCTYPE entirely.",
            92, "body");
        add(rules, "930210", "XXE (External Entity Fetch)", "Path Traversal",
            "XXE: External Entity Reference to file/http/expect",
            "(&[a-zA-Z0-9_:]+;\\s*(SYSTEM|PUBLIC)|<!ENTITY[^>]*(file|http|expect|ftp)://)",
            "CRITICAL", "T1190",
            "External entity reference resolving to file://, http:// or expect://.",
            "Reject XML with DOCTYPE and disable external entity resolution.",
            91, "body");

        // SSRF / Open Redirect
        add(rules, "932100", "SSRF (Cloud Metadata / IMDS)", "SSRF",
            "SSRF: Cloud Provider IMDS Metadata Endpoint Access (169.254.169.254)",
            "(169\\.254\\.169\\.254|metadata\\.google\\.internal|latest/meta-data)",
            "CRITICAL", "T1190",
            "Request targeting the cloud instance-metadata service (credential theft).",
            "Block link-local/metadata IPs and enforce outbound egress allowlists.",
            97, "url");
        add(rules, "932120", "SSRF (Loopback / Private Network Probe)", "SSRF",
            "SSRF: Internal Loopback / Private Network Probe (localhost, 127.0.0.1)",
            "(localhost|127\\.0\\.0\\.1|0\\.0\\.0\\.0|10\\.\\d+\\.\\d+\\.\\d+|192\\.168\\.\\d+\\.\\d+)",
            "HIGH", "T1190",
            "SSRF attempt against loopback or private RFC1918 ranges.",
            "Validate URL host resolution and block non-public destinations.",
            86, "url");
        add(rules, "934100", "SSRF (Internal URL with Scheme)", "SSRF",
            "SSRF: http(s) URL Pointing to Internal/Private Target",
            "(https?://)(127\\.|10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|0\\.0\\.0\\.0|localhost|metadata\\.google|169\\.254)",
            "CRITICAL", "T1190",
            "URL-carrying parameter resolving to an internal/private destination.",
            "Resolve and validate target hosts, blocking loopback and private ranges.",
            92, "url");
        add(rules, "934110", "SSRF (Alternate URL Scheme)", "SSRF",
            "SSRF: Non-HTTP Scheme (gopher://, dict://, ftp://)",
            "(gopher://|dict://|ftp://)",
            "HIGH", "T1190",
            "Non-HTTP URL schemes that can smuggle raw TCP payloads into internal services.",
            "Restrict URL fetching to http(s) and reject all other schemes.",
            90, "url");
        add(rules, "934120", "SSRF (Obfuscated IP)", "SSRF",
            "SSRF: Obfuscated IP Addressing (decimal/hex/octal)",
            "(2130706433|0x7f000001|017700000001|0x7f\\.[0-9a-f]+|0177\\.0\\.0\\.1|127\\.1\\b|127\\.0\\.0\\.2)",
            "HIGH", "T1190",
            "IP obfuscation (decimal/hex/octal forms) used to bypass literal blocklists.",
            "Normalize hosts to canonical dotted-quad and re-check after resolution.",
            89, "url");
        add(rules, "934130", "SSRF (Internal Hostname)", "SSRF",
            "SSRF: Internal Hostname Reference (.internal/.local/.corp)",
            "(\\b\\w+\\.(internal|local|lan|corp|intranet)\\b|\\.internal\\b|\\.corp\\b|\\.intranet\\b)",
            "HIGH", "T1190",
            "Reference to an internal DNS namespace never expected from external clients.",
            "Use split-horizon DNS and block resolution of internal namespaces.",
            84, "url");
        add(rules, "934140", "Open Redirect", "SSRF",
            "Open Redirect: External URL in Redirect Parameter",
            "((?:url|redirect|return|next|target|dest(?:ination)?|continue|rurl|out|go|link|path|forward|uri)\\s*[=:]\\s*)(https?://|//|\\\\/\\\\/)",
            "MEDIUM", "T1566.002",
            "Redirect parameter pointing to an external or protocol-relative URL.",
            "Only allow relative redirects or validate destinations against an allowlist.",
            76, "url");

        // Command Injection / RCE
        add(rules, "932110", "Command Injection (Shell Command Chain)", "Command Injection",
            "RCE: OS Shell Command Execution Chain (cat, ls, whoami, id)",
            "(;\\s*(cat|ls|whoami|id|pwd|curl|wget|nc|bash)|\\|\\s*(cat|whoami|id|bash)|\\$\\(whoami\\)|`whoami`)",
            "CRITICAL", "T1059.004",
            "Shell command chaining (;, |, $(), backticks) indicating OS command injection.",
            "Never pass user input to a shell; use execve-style argument arrays.",
            93, "url");
        add(rules, "932130", "RCE (Reverse Shell / Interpreter)", "Command Injection",
            "RCE: Reverse Shell / Remote Execution Primitive (/bin/sh, powershell)",
            "(/bin/sh|/bin/bash|powershell\\.exe|nc\\s+-e)",
            "CRITICAL", "T1059.004",
            "Reverse-shell or interpreter-launch primitive for interactive RCE.",
            "Egress restrictions plus strict validation and non-shell process execution.",
            94, "url");
        add(rules, "932140", "Command Injection (Windows / Newline)", "Command Injection",
            "RCE: Windows Command or Newline Injection (cmd /c, whoami)",
            "((?:\\r?\\n|%0a|;|&&|\\|\\||\\|)\\s*(cmd\\.exe|cmd\\s+/c|powershell|whoami|systeminfo|tasklist|net\\s+user|del\\s+|rmdir\\s+))",
            "CRITICAL", "T1059.003",
            "Windows or newline-separated command injection targeting PowerShell/cmd.",
            "Block command separators, use argument-array execution, harden host shell policy.",
            90, "url");
        add(rules, "932150", "Command Injection (Substitution)", "Command Injection",
            "RCE: Command Substitution ($(...) / backticks)",
            "(\\$\\((?:id|whoami|cat|ls|pwd|uname|ifconfig|hostname|wget|curl|bash)\\)|`(?:id|whoami|ls|cat|uname|pwd)`)",
            "HIGH", "T1059.004",
            "Command substitution via $(...) or backticks executing a command inline.",
            "Validate input against strict allowlists and avoid shell evaluation.",
            85, "url");

        // Scanner / Bot / Probing
        add(rules, "913100", "Scanner/Bot (Vulnerability Scanner User-Agent)", "Scanner / Bot",
            "Bot Detection: Known Security Vulnerability Scanner User-Agent",
            "(sqlmap|nikto|nmap|gobuster|dirbuster|wpscan|nuclei|acunetix|masscan|zgrab|dirsearch|ffuf|hydra|metasploit|nessus|burpsuite|owasp|zap|shodan|censys|fofa|gophish|jaeger|whatweb|fimap)",
            "HIGH", "T1595.002",
            "User-Agent identifying a known vulnerability scanner or exploitation framework.",
            "Auto-block scanner fingerprints and rate-limit unfamiliar traffic.",
            90, "user-agent");
        add(rules, "913110", "Scanner/Bot (Automated Client Fingerprint)", "Scanner / Bot",
            "Bot Detection: Headless/Automated Client User-Agent",
            "(python-requests|scrapy|Go-http-client|libwww-perl|Wget/|Apache-HttpClient|Java/[0-9]|okhttp|PhantomJS|HeadlessChrome|axios/)",
            "LOW", "T1595.001",
            "Automated HTTP client fingerprint. May be a bot/scrAPI or benign tooling.",
            "Treat as low-confidence; combine with behavior before enforcing blocks.",
            55, "user-agent", true);
        add(rules, "913130", "Scanner/Bot (Sensitive Path Probe)", "Scanner / Bot",
            "Scanner: Sensitive File/Path Probing (.env, .git, config)",
            "(^|/)(\\.env|\\.git|\\.aws|\\.ssh|\\.svn|\\.hg|\\.DS_Store|\\.htaccess|\\.bashrc|\\.bash_history|config\\.php|wp-config\\.php|adminer\\.php|phpmyadmin|web\\.config|backup\\.(zip|tar|gz|sql)|composer\\.(json|lock)|package-lock\\.json|\\.gitlab-ci\\.yml|\\.terraform|\\.kube)",
            "MEDIUM", "T1595.001",
            "Probing for sensitive paths or exposed configuration/credential files.",
            "Block sensitive paths at the edge and monitor repeated probing.",
            78, "uri");

        // CRLF / Header Injection
        add(rules, "933100", "CRLF Injection (Response Splitting)", "Command Injection",
            "CRLF: Response Splitting / Line Break Injection",
            "(%0d%0a|\\r\\n|\\r|\\n)",
            "HIGH", "T1190",
            "CR/LF sequence injected into a value reflected into HTTP headers.",
            "Reject CR/LF in header values and encode user input reflected in responses.",
            88, "url");
        add(rules, "933110", "CRLF Injection (Header Injection)", "Command Injection",
            "CRLF: HTTP Header Injection (Set-Cookie/Location)",
            "(\\r?\\n\\s*(set-cookie|location|content-type|refresh)\\s*:|%0d%0a\\s*(set-cookie|location|content-type|refresh)\\s*:)",
            "HIGH", "T1190",
            "Line-break followed by a spoofed HTTP header, poisoning responses/sessions.",
            "Strip CR/LF from header values and forbid user-controlled header names.",
            90, "url");

        // LDAP Injection
        add(rules, "935100", "LDAP Injection", "Command Injection",
            "LDAP: Filter Injection Primitive (*)(|(objectClass=)",
            "(\\*\\)\\s*(\\(|\\))|\\(\\|\\s*\\(objectclass|\\|\\(\\s*uid\\s*=\\s*\\*|member\\s*=\\s*\\*\\)\\))",
            "HIGH", "T1190",
            "LDAP filter injection using wildcard/boolean primitives to alter directory queries.",
            "Escape LDAP special characters and use parameterized directory queries.",
            84, "url");
        add(rules, "935110", "LDAP Injection (Filter Bypass)", "Command Injection",
            "LDAP: Authentication Filter Bypass (&(uid=*))",
            "(\\(\\s*(uid|cn|userPassword|objectclass)\\s*=\\s*\\*|&\\s*\\(\\s*(uid|cn)\\s*=)",
            "HIGH", "T1190",
            "Wildcard-anchored LDAP bind filter to bypass directory authentication.",
            "Use an LDAP SDK with filter escaping and strict input validation.",
            84, "url");

        // File Upload Attacks
        add(rules, "933200", "File Upload (Executable Extension)", "Command Injection",
            "File Upload: Executable / Double Extension Bypass",
            "(\\.[a-z0-9]{2,6}(\\.[a-z0-9]{1,6}){1,}\\s*$|\\.(php[0-9]?|phtml|asp|aspx|jsp|jspx|cgi|pl|py|sh|exe|jar|war|msi|dll)\\s*$|\\.(php|asp|jsp|cgi|pl|py|sh)\\.[a-z0-9]{1,6})",
            "HIGH", "T1190",
            "Upload filename with executable or double extension to enable code execution.",
            "Validate content-type/magic bytes and store uploads outside the web root.",
            82, "url");
        add(rules, "933201", "File Upload (Script Content)", "Command Injection",
            "File Upload: Server-Side Script Content (<?php)",
            "(<\\?php|<\\?=|<\\?php\\s|<script[^>]*language\\s*=\\s*['\"]?php)",
            "HIGH", "T1190",
            "Uploaded content containing server-side script markers (web shell/polyglot).",
            "Scan upload content, store outside web root, deny execution on uploads.",
            84, "body");

        // Deserialization
        add(rules, "934200", "Deserialization (Java / ViewState)", "Command Injection",
            "Deserialization: Java Serialized Stream / ASP.NET ViewState Marker",
            "(rO0AB|AC ED 00 05|\\x{ac}\\x{ed}\\x{00}\\x{05}|%ac%ed%00%05|__VIEWSTATE|_VIEWSTATE)",
            "HIGH", "T1190",
            "Java-serialized stream or ASP.NET ViewState marker — deserialization tooling signature.",
            "Disable deserialization of untrusted data and sign ViewState with HMAC.",
            90, "url");
        add(rules, "934210", "Deserialization (Known Gadget)", "Command Injection",
            "Deserialization: Exploit Gadget / Type Injection Marker",
            "(ysoserial|commons-collections|commons-beanutils|gadget|py/object|pickle|json\\.net.*?type|\\$type['\"]?\\s*[:=]\\s*['\"]?system\\.)",
            "HIGH", "T1190",
            "Deserialization gadget chain or polymorphic type marker for RCE.",
            "Do not deserialize untrusted input; restrict types via allowlists and patch libraries.",
            86, "url");

        // Web Shells
        add(rules, "933210", "Web Shell (Named Backdoor)", "Command Injection",
            "Web Shell: Known Backdoor Filename (c99/r57/b374k/wso)",
            "(c99\\.php|r57\\.php|b374k|wso\\.php|alfa\\.php|shell\\.php|cmd\\.php|webshell|backdoor\\.php|safemode\\.php|bobkat\\.php|jaws\\.php|minishop)",
            "CRITICAL", "T1505.003",
            "Request for a known web-shell/backdoor filename.",
            "Locate and remove the backdoor, rotate credentials, and remediate the compromise vector.",
            93, "uri");
        add(rules, "933220", "Web Shell (Code Execution Marker)", "Command Injection",
            "Web Shell: PHP Code Execution Marker (eval($_POST))",
            "(eval\\s*\\(?\\s*\\$_(get|post|request|cookie)|assert\\s*\\(\\s*\\$_(get|post|request)|system\\s*\\(\\s*\\$_(get|post|request)|shell_exec\\s*\\(\\s*\\$_(get|post|request)|passthru\\s*\\(\\s*\\$_(get|post|request)|base64_decode\\s*\\(\\s*\\$_(get|post|request)|gzuncompress\\s*\\(\\s*\\$_(get|post|request)|preg_replace\\s*\\([^)]*/[a-z]*e/)",
            "CRITICAL", "T1505.003",
            "PHP code-execution construct characteristic of obfuscated web shells.",
            "Disable dangerous PHP functions in production and scan uploads for execution markers.",
            92, "body");

        return rules;
    }

    private static String urlDecode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return value;
        }
    }

    private static List<String> base64Blobs(String text) {
        List<String> decoded = new ArrayList<>();
        Matcher m = BASE64_BLOB_PATTERN.matcher(bound(text, MAX_SCAN_LENGTH));
        while (m.find() && decoded.size() < MAX_BLOB_COUNT) {
            if (m.group().length() > MAX_BLOB_LENGTH) continue;
            try {
                String out = new String(Base64.getDecoder().decode(m.group()), StandardCharsets.UTF_8);
                if (out.length() >= 4 && PRINTABLE_ASCII_PATTERN.matcher(out).find()
                        && !decoded.contains(out)) {
                    decoded.add(out);
                }
            } catch (IllegalArgumentException ignored) {
                // not valid base64
            }
        }
        return decoded;
    }

    private static String bound(String value, int maxLength) {
        if (value == null) {
            return "";
        }
        return value.length() > maxLength ? value.substring(0, maxLength) : value;
    }

    /**
     * Builds the decode views for a payload: the raw value, up to four recursive
     * URL-decode layers, and any embedded base64 blob contents. Bounded by
     * {@link #MAX_SCAN_LENGTH} and {@link #MAX_VIEW_BUDGET} so analysis cost does
     * not grow with payload size.
     */
    private static List<String> buildViews(String raw) {
        List<String> views = new ArrayList<>();
        String bounded = bound(raw, MAX_SCAN_LENGTH);
        views.add(bounded);
        String current = bounded;
        long budget = bounded.length();
        for (int i = 0; i < 4; i++) {
            String next = urlDecode(current);
            if (next.equals(current)) break;
            if (budget + next.length() > MAX_VIEW_BUDGET) break;
            views.add(next);
            budget += next.length();
            current = next;
        }
        List<String> blobs = base64Blobs(raw);
        if (!blobs.isEmpty()) {
            String joined = String.join(" ", blobs);
            views.add(joined.length() > MAX_VIEW_BUDGET ? joined.substring(0, MAX_VIEW_BUDGET) : joined);
        }
        return views;
    }

    private static int sevRank(String sev) {
        switch (sev) {
            case "CRITICAL": return 5;
            case "HIGH": return 4;
            case "MEDIUM": return 3;
            case "LOW": return 2;
            default: return 1;
        }
    }

    private static String sevName(int rank) {
        switch (rank) {
            case 5: return "CRITICAL";
            case 4: return "HIGH";
            case 3: return "MEDIUM";
            case 2: return "LOW";
            default: return "BENIGN";
        }
    }

    /**
     * Regex-based pattern matching & classification engine (parity with frontend).
     */
    public ClassificationResult classifyPayload(String uri, String queryString, String requestBody) {
        String fullUrl = buildFullUrl(uri, queryString);
        String body = requestBody == null ? "" : requestBody;

        List<RuleMatch> matched = matchRules(fullUrl, uri, body);

        if (matched.isEmpty()) {
            log.debug("Classified payload as Benign");
            return benignResult();
        }

        matched.sort((a, b) -> {
            int sev = sevRank(b.severity()) - sevRank(a.severity());
            if (sev != 0) return sev;
            int spec = (SPECIFICITY.getOrDefault(b.ruleId(), 0)) - (SPECIFICITY.getOrDefault(a.ruleId(), 0));
            if (spec != 0) return spec;
            return b.confidenceScore() - a.confidenceScore();
        });

        Map<String, int[]> categoryStats = aggregateByCategory(matched);
        String dominant = computeDominantCategory(matched, categoryStats);

        List<RuleMatch> categoryRules = matched.stream()
            .filter(rule -> rule.category().equals(dominant))
            .toList();
        RuleMatch primary = categoryRules.get(0);
        int dominantCount = categoryStats.get(dominant)[0];

        String severity = computeSeverity(matched, categoryStats, dominant);
        int confidence = computeConfidence(categoryRules, dominantCount);
        int riskScore = computeRiskScore(severity, confidence, dominantCount);

        List<String> legacyRules = matched.stream()
            .map(rule -> rule.ruleId() + ": " + rule.ruleMessage())
            .toList();

        log.debug("Classified payload as {} ({}, risk={}) with {} rule matches",
            dominant, severity, riskScore, matched.size());

        return new ClassificationResult(
            dominant, severity, riskScore, legacyRules,
            primary.attackType(), confidence, primary.mitreTechnique(),
            matched.subList(0, Math.min(matched.size(), 6))
        );
    }

    private static String buildFullUrl(String uri, String queryString) {
        return (uri == null ? "/" : uri)
            + ((queryString != null && !queryString.isEmpty()) ? "?" + queryString : "");
    }

    /**
     * Runs every rule against the multi-layer decoded views, applying the
     * confidence boost for encoded matches and the heuristic corroboration rule.
     */
    private List<RuleMatch> matchRules(String fullUrl, String uri, String body) {
        List<String> urlViews = buildViews(fullUrl);
        List<String> uriViews = buildViews(uri == null ? "/" : uri);
        List<String> bodyViews = buildViews(body);

        List<RuleMatch> matched = new ArrayList<>();

        for (RuleDef rule : RULES) {
            MatchCandidate candidate = findBestMatch(rule, urlViews, uriViews, bodyViews);
            if (candidate == null) continue;

            int confidence = rule.confidence();
            if (candidate.viewIndex() > 0) confidence = Math.min(99, confidence + 15);
            if (rule.heuristic()) {
                boolean corroborated = matched.stream()
                    .anyMatch(r -> r.category().equals(rule.category()));
                if (!corroborated) confidence = Math.max(40, confidence - 20);
            }

            String patternMatched = candidate.text().length() > 120
                ? candidate.text().substring(0, 120) + "…"
                : candidate.text();

            matched.add(new RuleMatch(
                rule.id(), rule.msg(), rule.attackType(), rule.category(), rule.sev(),
                patternMatched, confidence, rule.mitreTechnique(),
                rule.description(), rule.mitigation(), rule.heuristic()
            ));
        }

        return matched;
    }

    private static MatchCandidate findBestMatch(
        RuleDef rule,
        List<String> urlViews,
        List<String> uriViews,
        List<String> bodyViews
    ) {
        List<List<String>> groups = switch (rule.target()) {
            case "user-agent" -> List.of(List.of(""));
            case "uri" -> List.of(uriViews);
            case "body" -> List.of(bodyViews);
            default -> List.of(urlViews, bodyViews);
        };

        int bestView = Integer.MAX_VALUE;
        String bestText = null;

        for (List<String> views : groups) {
            for (int viewIndex = 0; viewIndex < views.size(); viewIndex++) {
                Matcher matcher = rule.pattern().matcher(views.get(viewIndex));
                if (matcher.find()) {
                    if (viewIndex < bestView) {
                        bestView = viewIndex;
                        bestText = matcher.group().isEmpty() ? rule.id() : matcher.group();
                    }
                    break;
                }
            }
        }

        return bestText == null ? null : new MatchCandidate(bestView, bestText);
    }

    /**
     * Category -> [matchCount, maxSeverityRank] in first-seen order.
     */
    private static Map<String, int[]> aggregateByCategory(List<RuleMatch> matched) {
        Map<String, int[]> categoryStats = new LinkedHashMap<>();
        for (RuleMatch rule : matched) {
            int[] stats = categoryStats.computeIfAbsent(rule.category(), k -> new int[]{0, 1});
            stats[0]++;
            if (sevRank(rule.severity()) > stats[1]) stats[1] = sevRank(rule.severity());
        }
        return categoryStats;
    }

    /**
     * Picks the dominant attack category by severity weight, match volume and
     * rule specificity (ties resolved by first-seen order).
     */
    private static String computeDominantCategory(List<RuleMatch> matched, Map<String, int[]> categoryStats) {
        String dominant = null;
        double bestValue = -1;
        for (Map.Entry<String, int[]> entry : categoryStats.entrySet()) {
            int maxSpecificity = 0;
            for (RuleMatch rule : matched) {
                if (rule.category().equals(entry.getKey())) {
                    maxSpecificity = Math.max(maxSpecificity, SPECIFICITY.getOrDefault(rule.ruleId(), 0));
                }
            }
            double value = entry.getValue()[1] * 10 + Math.min(entry.getValue()[0], 9) + maxSpecificity / 100.0;
            if (value > bestValue) {
                bestValue = value;
                dominant = entry.getKey();
            }
        }
        return dominant;
    }

    /**
     * Resolves the final severity from the dominant category rank, escalating
     * on volume and demoting purely heuristic-only detections.
     */
    private static String computeSeverity(
        List<RuleMatch> matched,
        Map<String, int[]> categoryStats,
        String dominant
    ) {
        int maxSeverityRank = categoryStats.get(dominant)[1];
        int dominantCount = categoryStats.get(dominant)[0];

        String severity = sevName(maxSeverityRank);
        if (dominantCount >= 3 && maxSeverityRank < 5) {
            severity = maxSeverityRank == 4 ? "CRITICAL" : maxSeverityRank == 3 ? "HIGH" : severity;
        }
        if (matched.stream().allMatch(RuleMatch::heuristic) && maxSeverityRank > 2) {
            severity = "LOW";
        }
        return severity;
    }

    private static int computeConfidence(List<RuleMatch> categoryRules, int dominantCount) {
        int confidenceSum = 0;
        for (RuleMatch rule : categoryRules) confidenceSum += rule.confidenceScore();
        int averageConfidence = Math.round((float) confidenceSum / categoryRules.size());

        int confidence = dominantCount >= 2 ? Math.min(99, averageConfidence + 5) : averageConfidence;
        return Math.max(5, Math.min(99, confidence));
    }

    private static int computeRiskScore(String severity, int confidence, int dominantCount) {
        int score = switch (sevRank(severity)) {
            case 5 -> 90;
            case 4 -> 70;
            case 3 -> 50;
            default -> 30;
        };
        score += Math.round((confidence - 60) * 0.4f);
        score += Math.min(dominantCount * 4, 12);
        return Math.max(0, Math.min(100, score));
    }

    private static ClassificationResult benignResult() {
        return new ClassificationResult("Benign", "BENIGN", 0, List.of(),
            "None", 0, "", List.of());
    }
}
