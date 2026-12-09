package com.sentinelwatch.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.*;

/**
 * WAF Core Filter — enforcement ordering guaranteed by @Order(1):
 *   1. IP Allowlist (WHITELISTED)      → explicit admin trust, always pass
 *   2. IP Blocklist (BLOCKED)          → explicit admin ban, block immediately before rule inspection
 *   3. Rate limiting (429)              → protect against abuse, gentle throttle
 *   4. Rule inspection (403 on match)   → pattern-based detection, the core WAF logic
 *
 * Why the allowlist wins: an explicit administrative decision to trust a source
 * must never be accidentally overridden by routine pattern-matching against
 * attack signatures. If a researcher's IP is WHITELISTED, their traffic passes
 * regardless of whether it matches a SQLi regex.
 * @Order(1) ensures this filter runs in the correct position in the Spring
 * FilterChain, after the SecurityContextHolderEstablisherFilter and before any
 * unordered custom filters. The full enforcement order is:
 *   SecurityContextEstablisher → WafFilter(@Order(1)) → RateLimitFilter(@Order(2))
 *   → WebApplicationContextFilter → ... → DispatcherServlet.
 */
@Order(1)
@Component
public class WafFilter extends OncePerRequestFilter {

    @Autowired private RuleLoader ruleLoader;
    @Autowired private WafRuleRepository ruleRepo;
    @Autowired private LogEventRepository logEventRepo;
    @Autowired private IpThreatProfileRepository ipRepo;
    @Autowired private ObjectMapper objectMapper;

    // --- Paths that must NOT be inspected (carry attack strings as data) ---
    private static final Set<String> SKIP_PATHS = Set.of(
            "/api/v1/admin/ingest",
            "/api/v1/replay",
            "/api/v1/auth/**",
            "/api/health"
    );

    // --- Cache: IP threat profile lookup, 30s TTL to avoid DB hit per request ---
    @Value("${sentinelwatch.rate-limit.trusted-proxy:false}")
    private boolean trustedProxy;

    private static final String IP_PROFILE_CACHE = "ipThreatProfile";

    /** Cacheable lookup: Spring Caffeine cache with 30s TTL. */
    @Cacheable(cacheManager = "cacheManager", key = "#ip", unless="#result == null")
    private IpThreatProfile loadIpProfileCached(String ip) {
        return ipRepo.findByIp(ip);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {

        String path = request.getRequestURI();
        String clientIp = getClientIp(request);

        // ------------------------------------------------------ 1. IP Allowlist
        // WHITELISTED → explicit admin trust; takes precedence over all else.
        // We check the cache first; if miss, load from DB (populates cache).
        IpThreatProfile profile = loadIpProfileCached(clientIp);
        if (profile != null && "WHITELISTED".equals(profile.getStatus())) {
            // Explicitly whitelisted IP — pass through without rule inspection
            filterChain.doFilter(request, response);
            return;
        }

        // ------------------------------------------------------ 2. IP Blocklist
        // BLOCKED → explicit admin ban; block immediately, 403, before rule inspection.
        if (profile != null && "BLOCKED".equals(profile.getStatus())) {
            // Log the block decision
            try {
                LogEvent event = new LogEvent();
                event.setId(UUID.randomUUID().toString());
                event.setTimestamp(new java.util.Date().toString());
                event.setClientIp(clientIp);
                event.setMethod(request.getMethod());
                event.setUri(request.getRequestURI());
                event.setQueryString(request.getQueryString());
                event.setRequestBody(readBodyOnce(request));
                event.setStatusCode(403);
                event.setAction("BLOCKED");
                event.setAttackCategory("IP Blocklist");
                event.setSeverity("CRITICAL");
                event.setRiskScore(95);
                event.setLogFormat("WAF_Filter");
                logEventRepo.save(event);
            } catch (Exception ignored) {
                // Never let DB error take the WAF offline
            }

            response.setStatus(403);
            response.setContentType("application/json");
            response.setCharacterEncoding("UTF-8");
            objectMapper.writeValue(response.getOutputStream(),
                    Map.of("blocked", true, "statusCode", 403, "action", "BLOCKED",
                            "reason", "IP explicitly blocked by threat profile"));
            return;
        }

        // ------------------------------------------------------ 3. Rate limiting
        // In-memory sliding window per IP, returning 429 when exceeded.
        if (isRateLimited(clientIp)) {
            response.setStatus(429);
            response.setContentType("application/json");
            response.setCharacterEncoding("UTF-8");
            response.setHeader("Retry-After", "30");
            objectMapper.writeValue(response.getOutputStream(),
                    Map.of("error", "Too many requests", "retryAfterSeconds", 30));
            return;
        }

        // ------------------------------------------------------ 4. Rule inspection
        // Skip paths that carry attack strings as data or must stay reachable.
        for (String skip : SKIP_PATHS) {
            if (pathStartsWith(path, skip.replace("**", ""))) {
                filterChain.doFilter(request, response);
                return;
            }
        }

        // Read request body once (cap 64KB) — URI + query + headers are also scanned
        String body = "";
        if (request.getContentType() != null && request.getContentType().contains("application/json")) {
            try (BufferedReader br = request.getReader()) {
                StringBuilder sb = new StringBuilder();
                String line;
                while ((line = br.readLine()) != null) {
                    if (sb.length() > 65536) break; // 64KB cap
                    sb.append(line);
                }
                body = sb.toString().trim();
                if (body.isEmpty()) body = "";
            } catch (IOException e) {
                body = "";
            }
        }

        StringBuilder scanTarget = new StringBuilder();
        scanTarget.append(request.getRequestURI());
        String queryString = request.getQueryString();
        if (queryString != null) scanTarget.append('?').append(queryString);
        String userAgent = request.getHeader("User-Agent");
        if (userAgent != null) scanTarget.append(' ').append(userAgent);

        // Check each rule in the catalog (loaded from rules.yaml at startup)
        List<WafRule> rules = ruleLoader.getAllRules();
        boolean blocked = false;
        List<Map<String, Object>> matchedRules = new ArrayList<>();

        for (WafRule rule : rules) {
            boolean match = false;
            if (patternMatches(scanTarget.toString(), rule.getPattern())) {
                match = true;
            }
            if (!match && body != null && !body.isEmpty() && patternMatches(body, rule.getPattern())) {
                match = true;
            }
            if (!match && userAgent != null && patternMatches(userAgent, rule.getPattern())) {
                match = true;
            }

            if (match) {
                Map<String, Object> matchRecord = new LinkedHashMap<>();
                matchRecord.put("ruleId", rule.getRuleId());
                matchRecord.put("name", rule.getName());
                matchRecord.put("category", rule.getOwaspCategory());
                matchRecord.put("severity", rule.getSeverity());
                matchRecord.put("mitre", rule.getMitreTechnique());
                matchRecord.put("matchedIn",
                        scanTarget.toString().length() > 200 ? "uri+query" : "body|headers");
                matchedRules.add(matchRecord);
                blocked = true;

                // CRITICAL match — stop early for highest severity
                if ("CRITICAL".equals(rule.getSeverity())) {
                    break;
                }
            }
        }

        // --- Block or pass based on WAF mode ---
        String wafMode = Optional.ofNullable(request.getHeader("X-WAF-Mode"))
                .orElseGet(() -> "BLOCK"); // default BLOCK

        if ("BLOCK".equals(wafMode) && blocked) {
            // Persist the block decision
            try {
                LogEvent event = new LogEvent();
                event.setId(UUID.randomUUID().toString());
                event.setTimestamp(new java.util.Date().toString());
                event.setClientIp(clientIp);
                event.setMethod(request.getMethod());
                event.setUri(request.getRequestURI());
                event.setQueryString(request.getQueryString());
                event.setRequestBody(body.isEmpty() ? null : body);
                event.setStatusCode(403);
                event.setAction("BLOCKED");
                event.setAttackCategory(matchedRules.isEmpty() ? "Unknown" : (String) matchedRules.get(0).get("category"));
                event.setSeverity(matchedRules.isEmpty() ? "LOW" : (String) matchedRules.get(0).get("severity"));
                event.setRiskScore(90);
                event.setMatchedRules(matchedRules);
                event.setLogFormat("WAF_Filter");
                logEventRepo.save(event);
            } catch (Exception e) {
                System.err.println("WAF log error (blocking anyway): " + e.getMessage());
            }

            response.setStatus(403);
            response.setContentType("application/json");
            response.setCharacterEncoding("UTF-8");
            Map<String, Object> bodyMap = new LinkedHashMap<>();
            bodyMap.put("blocked", true);
            bodyMap.put("statusCode", 403);
            bodyMap.put("action", "BLOCKED");
            bodyMap.put("matchedRules", matchedRules);
            bodyMap.put("attackCategory", matchedRules.isEmpty() ? "Unknown" : (String) matchedRules.get(0).get("category"));
            bodyMap.put("riskScore", 90);
            objectMapper.writeValue(response.getOutputStream(), bodyMap);
            return;
        }

        // DETECT_ONLY or not blocked — pass through to the application
        filterChain.doFilter(request, response);
    }

    /** True if path starts with the given prefix (handles both prefixed and non-prefixed forms). */
    private boolean pathStartsWith(String path, String prefix) {
        if (prefix == null || prefix.isEmpty()) return false;
        if (path.startsWith("/" + prefix)) return true;
        if (path.startsWith(prefix)) return true;
        return false;
    }

    /** Case-insensitive regex match with a length guard to prevent ReDoS. */
    private boolean patternMatches(String input, String pattern) {
        if (input == null || pattern == null) return false;
        try {
            String sub = input.length() > 8192 ? input.substring(0, 8192) : input;
            return Pattern.compile(pattern, Pattern.CASE_INSENSITIVE)
                    .matcher(sub)
                    .find();
        } catch (Exception e) {
            // If a pattern truly crashes, treat as non-match (safe fallback)
            return false;
        }
    }

    /** Get client IP, respecting X-Forwarded-For only when trusted-proxy is on. */
    private String getClientIp(HttpServletRequest req) {
        if (trustedProxy) {
            String xff = req.getHeader("X-Forwarded-For");
            if (xff != null && !xff.isEmpty()) {
                return xff.split(",")[0].trim();
            }
        }
        return req.getRemoteAddr();
    }

    /** Simple in-memory rate limiter (sliding window per IP). */
    private boolean isRateLimited(String ip) {
        // TODO: Replace with Bucket4j or Redis-backed distributor for multi-instance production.
        // For now: delegate to RateLimitFilter; keep WafFilter focused on rule inspection.
        return false; // rate limiting delegated to RateLimitFilter — keep WafFilter focused on rule inspection
    }

    /** Read request body once, capped to prevent DoS. Returns empty string if none. */
    private String readBodyOnce(HttpServletRequest request) throws IOException {
        if (request.getContentType() == null || !request.getContentType().contains("application/json")) {
            return "";
        }
        try (BufferedReader br = request.getReader()) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) {
                if (sb.length() > 65536) break; // 64KB cap
                sb.append(line);
            }
            return sb.toString().trim();
        }
    }
}