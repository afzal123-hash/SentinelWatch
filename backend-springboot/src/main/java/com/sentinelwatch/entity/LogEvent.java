package com.sentinelwatch.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;
import java.util.UUID;

/**
 * JPA mapping of the {@code log_events} table — one row per ingested WAF log
 * line. The schema is owned by {@code schema.sql}; this entity only needs to
 * satisfy Hibernate at runtime, so no {@code ddl-auto} generation is used.
 */
@Entity
@Table(name = "log_events")
@Getter
@Setter
@NoArgsConstructor
public class LogEvent {

    @Id
    @Column(name = "id", length = 64)
    private String id;

    @Column(name = "timestamp", nullable = false)
    private Instant timestamp;

    @Column(name = "client_ip", length = 45)
    private String clientIp;

    @Column(name = "http_method", nullable = false, length = 10)
    private String httpMethod;

    @Column(name = "uri", nullable = false, columnDefinition = "text")
    private String uri;

    @Column(name = "query_string", columnDefinition = "text")
    private String queryString;

    @Column(name = "request_body", columnDefinition = "text")
    private String requestBody;

    @Column(name = "status_code", nullable = false)
    private int statusCode;

    @Column(name = "waf_action", nullable = false, length = 20)
    private String wafAction;

    @Column(name = "response_size")
    private int responseSize;

    @Column(name = "user_agent", columnDefinition = "text")
    private String userAgent;

    @Column(name = "attack_category", nullable = false, length = 50)
    private String attackCategory;

    @Column(name = "severity", nullable = false, length = 20)
    private String severity;

    @Column(name = "risk_score", nullable = false)
    private int riskScore;

    @Column(name = "log_format", nullable = false, length = 30)
    private String logFormat;

    @Column(name = "attack_type", length = 100)
    private String attackType;

    @Column(name = "confidence_score")
    private Integer confidenceScore;

    @Column(name = "mitre_technique", length = 20)
    private String mitreTechnique;

    @Column(name = "ingestion_session_id")
    private UUID ingestionSessionId;

    @Column(name = "created_at")
    private Instant createdAt = Instant.now();
}
