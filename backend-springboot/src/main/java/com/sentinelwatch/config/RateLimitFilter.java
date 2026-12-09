package com.sentinelwatch.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

@Component
public class RateLimitFilter extends OncePerRequestFilter {

    // Per-IP request timestamps (sliding window)
    // Key: IP, Value: deque of request timestamps (epoch milliseconds)
    private final Map<String, Deque<Long>> ipRequests = new ConcurrentHashMap<>();

    @Value("${sentinelwatch.rate-limit.window-ms:60000}")
    private long windowMs;

    @Value("${sentinelwatch.rate-limit.max-requests:100}")
    private int maxRequests;

    @Value("${sentinelwatch.rate-limit.trusted-proxy:false}")
    private boolean trustedProxy;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {

        String ip = getClientIp(request);
        long now = System.currentTimeMillis();

        ipRequests.computeIfAbsent(ip, k -> new java.util.ArrayDeque<>());

        Deque<Long> timestamps = ipRequests.get(ip);

        // Remove timestamps outside the window
        while (!timestamps.isEmpty() && now - timestamps.peekFirst() > windowMs) {
            timestamps.pollFirst();
        }

        // Check if over limit
        if (timestamps.size() >= maxRequests) {
            response.setStatus(429);
            response.setContentType("application/json");
            response.setCharacterEncoding("UTF-8");
            response.setHeader("Retry-After", Long.toString(windowMs / 1000));
            var mapper = new com.fasterxml.jackson.databind.ObjectMapper();
            try {
                mapper.writeValue(response.getOutputStream(),
                        Map.of("error", "Rate limit exceeded", "limit", maxRequests, "windowSeconds", windowMs / 1000));
            } catch (IOException e) {
                // ignore — headers already set
            }
            return;
        }

        // Record this request timestamp
        timestamps.addLast(now);

        // Also prune old entries for this IP to prevent unbounded growth
        ipRequests.keySet().forEach(k -> {
            if (ipRequests.get(k).size() > 1000) {
                Deque<Long> q = ipRequests.get(k);
                while (q.size() > 500) q.pollFirst();
            }
        });

        filterChain.doFilter(request, response);
    }

    /** Get client IP, respecting X-Forwarded-Only when trusted-proxy is on. */
    private String getClientIp(HttpServletRequest req) {
        if (trustedProxy) {
            // Only use X-Forwarded-For when behind a configured trusted reverse proxy
            String xff = req.getHeader("X-Forwarded-For");
            if (xff != null && !xff.isEmpty()) {
                return xff.split(",")[0].trim();
            }
        }
        // Fallback: direct remote address (direct connection or untrusted proxy)
        return req.getRemoteAddr();
    }
}