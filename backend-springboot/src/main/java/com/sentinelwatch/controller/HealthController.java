package com.sentinelwatch.controller;

import org.springframework.dao.DataAccessException;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Liveness/readiness endpoint for orchestrators, load balancers and container
 * health checks. Returns {@code 200 UP} when the application can serve traffic
 * and {@code 503 DOWN} when a critical dependency (PostgreSQL) is unreachable,
 * so an unhealthy instance is drained and restarted instead of receiving
 * traffic. Public per {@code SecurityConfig} ({@code /api/health}).
 */
@RestController
public class HealthController {

    private final JdbcTemplate jdbcTemplate;

    public HealthController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/api/health")
    public ResponseEntity<Map<String, Object>> health() {
        boolean databaseUp = true;
        try {
            jdbcTemplate.queryForObject("SELECT 1", Integer.class);
        } catch (DataAccessException ex) {
            databaseUp = false;
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", databaseUp ? "UP" : "DOWN");
        body.put("database", databaseUp ? "UP" : "DOWN");
        body.put("timestamp", Instant.now());

        return databaseUp
            ? ResponseEntity.ok(body)
            : ResponseEntity.status(503).body(body);
    }
}
