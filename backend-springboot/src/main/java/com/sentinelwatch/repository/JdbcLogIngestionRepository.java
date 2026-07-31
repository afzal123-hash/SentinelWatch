package com.sentinelwatch.repository;

import com.sentinelwatch.entity.LogEvent;
import org.springframework.jdbc.core.BatchPreparedStatementSetter;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * High-throughput JDBC persistence for the WAF ingestion pipeline.
 *
 * <p>Deliberately bypasses Hibernate for the hot path: batched
 * {@code INSERT ... ON CONFLICT (id) DO NOTHING} statements give idempotent,
 * deduplicated writes that scale to millions of rows, while the analytics
 * read-model keeps using JPA in {@link LogAnalyticsRepository}.
 */
@Repository
public class JdbcLogIngestionRepository {

    private static final String INSERT_LOG_EVENT_SQL = """
        INSERT INTO log_events (
            id, timestamp, client_ip, http_method, uri, query_string, request_body,
            status_code, waf_action, response_size, user_agent, attack_category,
            severity, risk_score, log_format, attack_type, confidence_score,
            mitre_technique, ingestion_session_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (id) DO NOTHING
        """;

    private static final String INSERT_MATCHED_RULE_SQL = """
        INSERT INTO matched_rules (
            log_event_id, rule_id, rule_name, attack_type, category, severity,
            pattern_matched, confidence_score, mitre_technique, description,
            mitigation, heuristic, rule_order)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (log_event_id, rule_id) DO NOTHING
        """;

    private static final String UPSERT_IP_PROFILE_SQL = """
        INSERT INTO ip_threat_profiles (
            ip, country, country_code, city, isp, asn, risk_score,
            total_requests, blocked_requests, attack_count, status,
            first_seen, last_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'INVESTIGATING', ?, ?)
        ON CONFLICT (ip) DO UPDATE SET
            country         = COALESCE(EXCLUDED.country, ip_threat_profiles.country),
            country_code    = COALESCE(EXCLUDED.country_code, ip_threat_profiles.country_code),
            city            = COALESCE(EXCLUDED.city, ip_threat_profiles.city),
            isp             = COALESCE(EXCLUDED.isp, ip_threat_profiles.isp),
            asn             = COALESCE(EXCLUDED.asn, ip_threat_profiles.asn),
            risk_score      = GREATEST(ip_threat_profiles.risk_score, EXCLUDED.risk_score),
            total_requests  = ip_threat_profiles.total_requests + EXCLUDED.total_requests,
            blocked_requests = ip_threat_profiles.blocked_requests + EXCLUDED.blocked_requests,
            attack_count    = ip_threat_profiles.attack_count + EXCLUDED.attack_count,
            last_seen       = GREATEST(ip_threat_profiles.last_seen, EXCLUDED.last_seen)
        """;

    private final JdbcTemplate jdbcTemplate;

    public JdbcLogIngestionRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    /**
     * Batched idempotent event insert. Returns one row-count per statement:
     * {@code 1} when the row was inserted, {@code 0} when the deterministic ID
     * already existed (duplicate). Index order matches {@code events}.
     */
    public int[] insertLogEvents(List<LogEvent> events) {
        return jdbcTemplate.batchUpdate(INSERT_LOG_EVENT_SQL, new BatchPreparedStatementSetter() {
            @Override
            public void setValues(PreparedStatement ps, int i) throws SQLException {
                LogEvent e = events.get(i);
                ps.setString(1, e.getId());
                ps.setTimestamp(2, Timestamp.from(e.getTimestamp()));
                ps.setString(3, e.getClientIp());
                ps.setString(4, e.getHttpMethod());
                ps.setString(5, e.getUri());
                ps.setString(6, e.getQueryString());
                ps.setString(7, e.getRequestBody());
                ps.setInt(8, e.getStatusCode());
                ps.setString(9, e.getWafAction());
                ps.setInt(10, e.getResponseSize());
                ps.setString(11, e.getUserAgent());
                ps.setString(12, e.getAttackCategory());
                ps.setString(13, e.getSeverity());
                ps.setInt(14, e.getRiskScore());
                ps.setString(15, e.getLogFormat());
                ps.setString(16, e.getAttackType());
                ps.setObject(17, e.getConfidenceScore(), Types.INTEGER);
                ps.setString(18, e.getMitreTechnique());
                ps.setObject(19, e.getIngestionSessionId());
            }

            @Override
            public int getBatchSize() {
                return events.size();
            }
        });
    }

    /**
     * Batched idempotent insert of matched WAF rule detail rows.
     *
     * @return number of rows actually inserted
     */
    public int insertMatchedRules(List<MatchedRuleInsert> rules) {
        if (rules.isEmpty()) {
            return 0;
        }
        int[] results = jdbcTemplate.batchUpdate(INSERT_MATCHED_RULE_SQL,
            new BatchPreparedStatementSetter() {
                @Override
                public void setValues(PreparedStatement ps, int i) throws SQLException {
                    MatchedRuleInsert r = rules.get(i);
                    ps.setString(1, r.logEventId());
                    ps.setString(2, r.ruleId());
                    ps.setString(3, r.ruleName());
                    ps.setString(4, r.attackType());
                    ps.setString(5, r.category());
                    ps.setString(6, r.severity());
                    ps.setString(7, r.patternMatched());
                    ps.setObject(8, r.confidenceScore(), Types.INTEGER);
                    ps.setString(9, r.mitreTechnique());
                    ps.setString(10, r.description());
                    ps.setString(11, r.mitigation());
                    ps.setBoolean(12, r.heuristic());
                    ps.setInt(13, r.ruleOrder());
                }

                @Override
                public int getBatchSize() {
                    return rules.size();
                }
            });
        int inserted = 0;
        for (int rowCount : results) {
            inserted += rowCount;
        }
        return inserted;
    }

    /**
     * Batched IP profile upsert. Counters are accumulated per flush batch by
     * the caller, so each IP is touched at most once per batch. Existing rows
     * are only ever incremented or enriched — never reset.
     */
    public void upsertIpProfiles(List<IpProfileUpsert> profiles) {
        if (profiles.isEmpty()) {
            return;
        }
        jdbcTemplate.batchUpdate(UPSERT_IP_PROFILE_SQL, new BatchPreparedStatementSetter() {
            @Override
            public void setValues(PreparedStatement ps, int i) throws SQLException {
                IpProfileUpsert p = profiles.get(i);
                ps.setString(1, p.ip());
                ps.setString(2, p.country());
                ps.setString(3, p.countryCode());
                ps.setString(4, p.city());
                ps.setString(5, p.isp());
                ps.setString(6, p.asn());
                ps.setInt(7, p.riskScore());
                ps.setInt(8, p.totalRequests());
                ps.setInt(9, p.blockedRequests());
                ps.setInt(10, p.attackCount());
                ps.setTimestamp(11, Timestamp.from(p.firstSeen()));
                ps.setTimestamp(12, Timestamp.from(p.lastSeen()));
            }

            @Override
            public int getBatchSize() {
                return profiles.size();
            }
        });
    }

    public UUID createSession(String source, String filename) {
        return jdbcTemplate.queryForObject(
            """
            INSERT INTO log_ingestion_sessions (source, filename, status)
            VALUES (?, ?, 'RUNNING')
            RETURNING id
            """,
            UUID.class, source, filename);
    }

    public void completeSession(UUID sessionId, int received, int persisted, int deduped, int failed) {
        jdbcTemplate.update("""
            UPDATE log_ingestion_sessions
            SET status = 'COMPLETED', completed_at = CURRENT_TIMESTAMP,
                events_received = ?, events_persisted = ?, events_deduped = ?, events_failed = ?
            WHERE id = ?
            """, received, persisted, deduped, failed, sessionId);
    }

    public void failSession(UUID sessionId, int received, int persisted, int deduped, int failed) {
        jdbcTemplate.update("""
            UPDATE log_ingestion_sessions
            SET status = 'FAILED', completed_at = CURRENT_TIMESTAMP,
                events_received = ?, events_persisted = ?, events_deduped = ?, events_failed = ?
            WHERE id = ?
            """, received, persisted, deduped, failed, sessionId);
    }

    /**
     * One matched WAF rule row to persist for an event.
     */
    public record MatchedRuleInsert(
        String logEventId,
        String ruleId,
        String ruleName,
        String attackType,
        String category,
        String severity,
        String patternMatched,
        Integer confidenceScore,
        String mitreTechnique,
        String description,
        String mitigation,
        boolean heuristic,
        int ruleOrder
    ) {
    }

    /**
     * Aggregated per-IP counters for a single flush batch.
     */
    public record IpProfileUpsert(
        String ip,
        String country,
        String countryCode,
        String city,
        String isp,
        String asn,
        int riskScore,
        int totalRequests,
        int blockedRequests,
        int attackCount,
        Instant firstSeen,
        Instant lastSeen
    ) {
    }
}
