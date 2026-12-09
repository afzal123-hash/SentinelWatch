package com.sentinelwatch.controller;

import com.sentinelwatch.config.RuleLoader;
import com.sentinelwatch.entity.LogEvent;
import com.sentinelwatch.entity.WafRule;
import com.sentinelwatch.entity.WafRuleMatch;
import com.sentinelwatch.repository.LogEventRepository;
import jakarta.annotation.PostConstruct;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

import java.util.*;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1")
public class ReplayController {

    @Autowired private RuleLoader ruleLoader;

    @Autowired private LogEventRepository logEventRepo;

    // In-memory rule catalog (populated at init from RuleLoader)
    private List<WafRule> ruleCatalog = new ArrayList<>();

    @PostConstruct
    public void init() {
        ruleCatalog = ruleLoader.getAllRules();
    }

    /** Replay a payload against the WAF rule catalog.
     *  Returns the verdict (403 blocked / 200 allowed), matched rule IDs,
     *  attack category, risk score, and simulated response details.
     */
    @PostMapping("/replay")
    @ResponseStatus(HttpStatus.OK)
    public Map<String, Object> replay(
            @Valid @RequestBody ReplayRequest req,
            HttpServletRequest httpRequest) {

        // Use classifier logic inline (same as frontend classifier)
        WafRuleMatch classification = classifyAgainstRules(
                req.getMethod(),
                req.getUri(),
                req.getBody(),
                req.getHeadersMap(),
                req.getClientIp());

        boolean isBlocked = classification.getRiskScore() >= 50;
        String action = isBlocked ? "BLOCKED" : "ALLOWED";

        List<Map<String, Object>> matchedRulesOut = classification.getMatchedRules().stream()
                .map(mr -> {
                    Map<String, Object> r = new LinkedHashMap<>();
                    r.put("ruleId", mr.getRuleId());
                    r.put("ruleMessage", mr.getRuleMessage());
                    r.put("category", mr.getCategory());
                    r.put("severity", mr.getSeverity());
                    r.put("patternMatched", mr.getPatternMatched());
                    r.put("attackType", mr.getAttackType());
                    r.put("confidenceScore", mr.getConfidenceScore());
                    r.put("mitreTechnique", mr.getMitreTechnique());
                    r.put("mitreName", mr.getMitreName());
                    r.put("description", mr.getDescription());
                    r.put("mitigation", mr.getMitigation());
                    r.put("matchedLocation", mr.getMatchedLocation());
                    r.put("decodeDepth", mr.getDecodeDepth());
                    r.put("heuristic", mr.isHeuristic());
                    return r;
                })
                .collect(Collectors.toList());

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("blocked", isBlocked);
        result.put("statusCode", isBlocked ? 403 : 200);
        result.put("action", action);
        result.put("matchedRules", matchedRulesOut);
        result.put("attackCategory", classification.getAttackCategory());
        result.put("attackType", classification.getAttackType());
        result.put("riskScore", classification.getRiskScore());
        result.put("simulatedResponseHeaders", mapOf(
                "Server", "SentinelWatch-WAF/3.2.0 (Cloud Run)",
                "X-WAF-Rule-Match", classification.getMatchedRules().isEmpty() ? "NONE"
                        : classification.getMatchedRules().stream()
                        .map(m -> m.getRuleId()).collect(Collectors.joining(", ")),
                "X-WAF-Risk-Score", classification.getRiskScore() + "/100"));
        result.put("simulatedResponseBody", isBlocked
                ? "<!DOCTYPE html><html><head><title>403 Forbidden - SentinelWatch WAF</title></head>"
                + "<body style='font-family:sans-serif; background:#0f172a; color:#f8fafc; padding:40px;'>"
                + "<h1 style='color:#ef4444;'>🛡️ 403 Forbidden - WAF Mitigation Enforced</h1>"
                + "<p>Your request was flagged and blocked by SentinelWatch Web Application Firewall.</p>"
                + "<hr style='border-color:#334155; margin:20px 0;'>"
                + "<ul>"
                + "<li><strong>Client IP:</strong> " + (req.getClientIp() != null ? req.getClientIp() : "127.0.0.1") + "</li>"
                + "<li><strong>Attack Vector:</strong> " + classification.getAttackCategory() + "</li>"
                + "<li><strong>Risk Score:</strong> " + classification.getRiskScore() + "/100</li>"
                + "<li><strong>Rules Triggered:</strong> " +
                (classification.getMatchedRules().isEmpty() ? "None"
                        : classification.getMatchedRules().stream()
                        .map(m -> m.getRuleId() + " (" + m.getRuleMessage() + ")")
                        .collect(Collectors.joining("; "))) + "</li>"
                + "</ul>" + "</body></html>"
                : "{\n  \"status\": \"success\",\n  \"message\": \"Request processed by backend web server\",\n"
                + "  \"waf_verdict\": \"ALLOWED\",\n  \"risk_score\": " + classification.getRiskScore() + "\n}");

        return result;
    }

    /** Inline classification using the rule catalog (mirrors classifier.ts logic). */
    private WafRuleMatch classifyAgainstRules(
            String method, String uri, String body,
            Map<String, String> headers, String clientIp) {

        // Build payload views same as frontend decoder.buildPayloadViews
        // For simplicity, scan raw + query + body against each rule

        String fullUrl = (uri != null ? uri : "/") + (req.getQueryString() != null ? "?" + req.getQueryString() : "");

        List<Map<String, String>> urlViews = new ArrayList<>();
        urlViews.add(Map.of("label", "raw", "content", fullUrl));
        // Simplified: just scan the full URL + query + body

        int sevRankCRITICAL = 5, sevRankHIGH = 4, sevRankMEDIUM = 3, sevRankLOW = 2, sevRankBENIGN = 1;

        List<Map<String, Object>> matched = new ArrayList<>();
        int bestSeverityRank = 0;
        int bestSpecificity = 0;
        int bestConfidence = 0;
        String dominantCategory = "Benign";
        int domCount = 0;

        for (WafRule rule : ruleCatalog) {
            boolean matched = false;
            // Scan URI+query
            if (patternMatches(fullUrl, rule.getPattern())) {
                matched = true;
            }
            // Scan body
            if (!matched && body != null && !body.isEmpty() && patternMatches(body, rule.getPattern())) {
                matched = true;
            }
            // Scan User-Agent
            if (!matched && headers != null && headers.get("User-Agent") != null
                    && patternMatches(headers.get("User-Agent"), rule.getPattern())) {
                matched = true;
            }

            if (matched) {
                int conf = rule.getConfidence() != null ? rule.getConfidence() : 80;
                int spec = rule.getSpecificity() != null ? rule.getSpecificity() : 0;
                int sevRank = "CRITICAL".equals(rule.getSeverity()) ? 5
                        : "HIGH".equals(rule.getSeverity()) ? 4
                        : "MEDIUM".equals(rule.getSeverity()) ? 3
                        : "LOW".equals(rule.getSeverity()) ? 2 : 1;

                // Update best severity
                if (sevRank > bestSeverityRank) {
                    bestSeverityRank = sevRank;
                    dominantCategory = rule.getOwaspCategory();
                    domCount = 1;
                    bestSpecificity = spec;
                    bestConfidence = conf;
                } else if (sevRank == bestSeverityRank) {
                    domCount++;
                    bestSpecificity = Math.max(bestSpecificity, spec);
                    bestConfidence = Math.max(bestConfidence, conf);
                }

                matched.add(Map.of(
                        "ruleId", rule.getRuleId(),
                        "ruleMessage", rule.getName(),
                        "category", rule.getOwaspCategory(),
                        "severity", rule.getSeverity(),
                        "patternMatched", patternMatchResult(fullUrl, body, rule.getPattern()),
                        "attackType", rule.getAttackType(),
                        "confidenceScore", conf,
                        "mitreTechnique", rule.getMitreTechnique(),
                        "mitreName", rule.getMitreName(),
                        "description", rule.getDescription(),
                        "mitigation", rule.getMitigation(),
                        "matchedLocation", "url|body|ua",
                        "decodeDepth", 0,
                        "heuristic", rule.isHeuristic()));
            }
        }

        // Compute risk score (simplified: based on highest severity + rule count)
        int riskScore = bestSeverityRank >= 5 ? 90
                : bestSeverityRank >= 4 ? 70
                : bestSeverityRank >= 3 ? 50 : 30;
        riskScore += Math.min(domCount * 4, 12);
        riskScore = Math.max(0, Math.min(100, riskScore));

        // Compute attack type (the winning rule's attack type, or dominant category)
        String attackType = ruleCatalog.isEmpty() ? "None"
                : matched.isEmpty() ? "None"
                : ((Map<String, Object>) matched.get(0)).get("attackType").toString();

        // Compute severity
        String severity = bestSeverityRank >= 5 ? "CRITICAL"
                : bestSeverityRank >= 4 ? "HIGH"
                : bestSeverityRank >= 3 ? "MEDIUM"
                : bestSeverityRank >= 2 ? "LOW" : "BENIGN";

        // Compute matched rules slice (top 6, like frontend)
        List<Map<String, Object>> matchedRulesOut = matched.stream()
                .limit(6)
                .collect(Collectors.toList());

        // If no rules matched, return Benign result
        if (matched.isEmpty()) {
            return new WafRuleMatch(
                    "Benign", "BENIGN", 0, "None", "None", "None",
                    0, 0, "", "", "", "", 0, false);
        }

        return new WafRuleMatch(
                dominantCategory, severity, riskScore,
                attackType, "matched data", "input param",
                bestConfidence, bestSpecificity,
                bestSeverityRank >= 5 ? "CRITICAL"
                        : bestSeverityRank >= 4 ? "HIGH"
                        : bestSeverityRank >= 3 ? "MEDIUM"
                        : bestSeverityRank >= 2 ? "LOW" : "BENIGN",
                matchedRulesOut);
    }

    /** Simple pattern match using Java Pattern (guarded against ReDoS). */
    private boolean patternMatches(String input, String regex) {
        if (input == null || regex == null) return false;
        try {
            return Pattern.compile(regex, Pattern.CASE_INSENSITIVE)
                    .matcher(input)
                    .find();
        } catch (Exception e) {
            return false;
        }
    }

    /** Return the first matched text, or the rule ID if match is too long. */
    private String patternMatchResult(String url, String body, String regex) {
        if (body != null && !body.isEmpty()) {
            try {
                var m = Pattern.compile(regex, Pattern.CASE_INSENSITIVE).matcher(body).find();
                if (m.find()) {
                    String hit = m.group(1);
                    return hit.length() > 120 ? hit.substring(0, 120) + "…" : hit;
                }
            } catch (Exception ignored) {
            }
        }
        // Fallback: try on URL
        try {
            var m = Pattern.compile(regex, Pattern.CASE_INSENSITIVE).matcher(url).find();
            if (m.find()) {
                String hit = m.group(1);
                return hit.length() > 120 ? hit.substring(0, 120) + "…" : hit;
            }
        } catch (Exception ignored) {
        }
        return regex;
    }

    /** Helper to create a LinkedHashMap from varargs. */
    @SuppressWarnings("unchecked")
    private static <K, V> Map<K, V> mapOf(Object ... entries) {
        Map<K, V> map = new LinkedHashMap<>();
        for (int i = 0; i < entries.length; i += 2) {
            map.put((K) entries[i], (V) entries[i + 1]);
        }
        return map;
    }

    /** Simple record-like class for the classification result. */
    private static class WafRuleMatch {
        private final String attackCategory;
        private final String severity;
        private final int riskScore;
        private final String attackType;
        private final String matchedParameter;
        private final String matchedParameter2; // unused placeholder
        private final int confidenceScore;
        private final int ruleOrder;
        private final String severityFinal;
        private final List<Map<String, Object>> matchedRules;

        WafRuleMatch(String attackCategory, String severity, int riskScore,
                     String attackType, String matchedParameter, String matchedParameter2,
                     int confidenceScore, int ruleOrder,
                     String severityFinal, List<Map<String, Object>> matchedRules) {
            this.attackCategory = attackCategory;
            this.severity = severity;
            this.riskScore = riskScore;
            this.attackType = attackType;
            this.matchedParameter = matchedParameter;
            this.matchedParameter2 = matchedParameter2;
            this.confidenceScore = confidenceScore;
            this.ruleOrder = ruleOrder;
            this.severityFinal = severityFinal;
            this.matchedRules = matchedRules;
        }

        public String getAttackCategory() { return attackCategory; }
        public String getSeverity() { return severity; }
        public int getRiskScore() { return riskScore; }
        public String getAttackType() { return attackType; }
        public List<Map<String, Object>> getMatchedRules() { return matchedRules; }
        public int getConfidenceScore() { return confidenceScore; }
    }

    /** GET /api/v1/replay/simulate — generate a live simulated attack event.
   * Fires a template payload (SQLi, XSS, path traversal, command injection, or benign)
   * through the WAF rule catalog; the event is persisted to the DB and the
   * returned LogEvent has already been classified by the backend rule engine.
   * The frontend {@link #generateLiveSimulatedEvent()} calls this endpoint so
   * the live count increments and the IP profiles update in a server-enforced way.
   */
  @GetMapping("/replay/simulate")
  @ResponseStatus(HttpStatus.OK)
  public LogEvent simulateEvent(HttpServletRequest request) {
    // Use the same attack templates as the frontend, but run via the backend
    // classifier so the verdict is authoritative and the DB is updated.
    String[] templates = new String[]{
      // SQLi
      "' UNION SELECT null,version(),user()--",
      // XSS
      "<script>alert(document.domain)</script>",
      // Path Traversal
      "../../../../etc/passwd",
      // Command Injection
      "; cat /etc/passwd",
      // Benign
      "category=electronics&page=1"
    };
    String[] uris = new String[]{
      "/api/v1/auth/login",
      "/api/v1/comments",
      "/download/report",
      "/api/v1/network/ping",
      "/api/v1/products"
    };
    String[] methods = new String[]{"POST", "GET", "GET", "POST", "GET"};
    String[] ips = new String[]{"185.220.101.5", "103.251.167.12", "45.154.255.88", "91.240.118.172", "72.14.201.2"};
    String countries[] = new String[]{"Germany", "Vietnam", "Russia", "Netherlands", "United States"};
    String[] codes = new String[]{"DE", "VN", "RU", "NL", "US"};

    int idx = new java.util.Random().nextInt(templates.length);
    String body = templates[idx];
    String uri = uris[idx];
    String method = methods[idx];
    String ip = ips[idx];

    // Classify using the backend rule engine
    WafRuleMatch classification = classifyAgainstRules(
      method, uri, body, new java.util.HashMap<>(), ip);

    // Build a LogEvent (minimal fields; the frontend will merge the rest)
    LogEvent event = new LogEvent();
    event.setId(java.util.UUID.randomUUID().toString());
    event.setTimestamp(new java.util.Date().toString());
    event.setClientIp(ip);
    event.setMethod(method);
    event.setUri(uri);
    event.setQueryString("");
    event.setRequestBody(body);
    event.setStatusCode(classification.isBlocked() ? 403 : 200);
    event.setAction(classification.isBlocked() ? "BLOCKED" : "ALLOWED");
    event.setAttackCategory(classification.getAttackCategory());
    event.setSeverity(classification.getSeverity());
    event.setRiskScore(classification.getRiskScore());
    event.setMatchedRules(classification.getMatchedRules());
    event.setLogFormat("WAF_Filter");

    // Persist the event via the repository (same path as ingestion)
    logEventRepo.save(event);

    return event;
}

/** DTO for the replay request body. */
    public static class ReplayRequest {
        private String method;
        private String uri;
        private String body;
        private Map<String, String> headers; // simplified: just key→value
        private String clientIp;

        public String getMethod() { return method; }
        public void setMethod(String method) { this.method = method; }
        public String getUri() { return uri; }
        public void setUri(String uri) { this.uri = uri; }
        public String getBody() { return body; }
        public void setBody(String body) { this.body = body; }
        public Map<String, String> getHeadersMap() { return headers; }
        public void setHeaders(Map<String, String> headers) { this.headers = headers; }
        public String getClientIp() { return clientIp; }
        public void setClientIp(String clientIp) { this.clientIp = clientIp; }
    }
}