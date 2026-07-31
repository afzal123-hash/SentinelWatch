package com.sentinelwatch.repository;

import com.sentinelwatch.entity.LogEvent;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;

/**
 * Analytics read-model over the WAF {@code log_events} and
 * {@code ip_threat_profiles} tables.
 *
 * <p>Queries are single-pass aggregate SQL statements executed straight on
 * PostgreSQL (no N+1, no client-side aggregation) and are exposed through
 * interface projections instead of raw {@code Object[]} rows for compile-time
 * type safety.
 */
@Repository
public interface LogAnalyticsRepository extends JpaRepository<LogEvent, String> {

    /**
     * Per-attack-category aggregate summary driving the dashboard threat
     * distribution (Benign traffic excluded). Full-range variant kept for
     * backward compatibility.
     */
    @Query(value = """
        SELECT
            l.attack_category                              AS "category",
            COUNT(l.id)                                    AS "totalEvents",
            COUNT(CASE WHEN l.waf_action = 'BLOCKED' THEN 1 END) AS "blockedEvents",
            ROUND(AVG(l.risk_score), 2)                    AS "avgRiskScore",
            COUNT(DISTINCT l.client_ip)                    AS "uniqueAttackingIps"
        FROM log_events l
        WHERE l.attack_category != 'Benign'
        GROUP BY l.attack_category
        ORDER BY "totalEvents" DESC
        """, nativeQuery = true)
    List<CategoryThreatSummary> getCategoryThreatAnalyticsSummary();

    /**
     * Time-bounded variant. Bounds the scan with the
     * {@code idx_log_events_ts_cat (timestamp DESC, attack_category)} index and
     * uses a partial index when the caller additionally filters BLOCKED events.
     */
    @Query(value = """
        SELECT
            l.attack_category                              AS "category",
            COUNT(l.id)                                    AS "totalEvents",
            COUNT(CASE WHEN l.waf_action = 'BLOCKED' THEN 1 END) AS "blockedEvents",
            ROUND(AVG(l.risk_score), 2)                    AS "avgRiskScore",
            COUNT(DISTINCT l.client_ip)                    AS "uniqueAttackingIps"
        FROM log_events l
        WHERE l.attack_category != 'Benign'
          AND l.timestamp >= :start AND l.timestamp < :end
        GROUP BY l.attack_category
        ORDER BY "totalEvents" DESC
        """, nativeQuery = true)
    List<CategoryThreatSummary> getCategoryThreatAnalyticsSummary(
        @Param("start") Instant start,
        @Param("end") Instant end
    );

    /**
     * Top attacking IP profiles ordered by total attack volume.
     *
     * <p>Served entirely from the denormalized {@code ip_threat_profiles}
     * counters (maintained by the ingestion pipeline) instead of joining
     * {@code log_events} and aggregating per query — a small, indexed table
     * scan regardless of event volume. Output shape is unchanged.
     */
    @Query(value = """
        SELECT
            ip.ip                                        AS "ip",
            ip.country                                   AS "country",
            ip.isp                                       AS "isp",
            ip.risk_score                                AS "riskScore",
            ip.attack_count                              AS "totalAttacks",
            ip.blocked_requests                          AS "totalBlocked"
        FROM ip_threat_profiles ip
        WHERE ip.status != 'WHITELISTED'
        ORDER BY ip.attack_count DESC, ip.risk_score DESC
        LIMIT 5
        """, nativeQuery = true)
    List<TopIpSummary> getTopAttackingIpProfiles();

    /**
     * Projection for per-category threat analytics.
     */
    interface CategoryThreatSummary {
        String getCategory();

        long getTotalEvents();

        long getBlockedEvents();

        BigDecimal getAvgRiskScore();

        long getUniqueAttackingIps();
    }

    /**
     * Projection for the top attacking IP profiles.
     */
    interface TopIpSummary {
        String getIp();

        String getCountry();

        String getIsp();

        int getRiskScore();

        long getTotalAttacks();

        long getTotalBlocked();
    }
}
