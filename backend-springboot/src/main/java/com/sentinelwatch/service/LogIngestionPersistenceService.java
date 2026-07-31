package com.sentinelwatch.service;

import com.sentinelwatch.dto.ingest.IngestLogEntry;
import com.sentinelwatch.dto.ingest.IngestionSummary;
import com.sentinelwatch.entity.LogEvent;
import com.sentinelwatch.ingest.IngestionIdGenerator;
import com.sentinelwatch.repository.JdbcLogIngestionRepository;
import com.sentinelwatch.repository.JdbcLogIngestionRepository.IpProfileUpsert;
import com.sentinelwatch.repository.JdbcLogIngestionRepository.MatchedRuleInsert;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * End-to-end ingestion pipeline: classifies each raw WAF log entry with
 * {@link LogIngestionService}, assigns a deterministic content-addressed ID
 * (idempotent dedup), and persists events, matched-rule details and per-IP
 * aggregates in JDBC batches of {@code sentinelwatch.ingest.batch-size} rows.
 *
 * <p>Each flush batch commits in its own transaction, so a crash mid-file keeps
 * everything persisted so far; re-ingesting the same input then dedups via the
 * primary key. Progress and outcome are tracked in
 * {@code log_ingestion_sessions} for auditability and backfill.
 */
@Slf4j
@Service
public class LogIngestionPersistenceService {

    private static final String DEFAULT_SCHEME = "api";
    private static final String BENIGN_CATEGORY = "Benign";
    private static final String DEFAULT_ACTION = "LOGGED";
    private static final int DEFAULT_STATUS_CODE = 200;

    private final LogIngestionService classifier;
    private final JdbcLogIngestionRepository repository;
    private final TransactionTemplate transactionTemplate;
    private final int batchSize;

    public LogIngestionPersistenceService(
        LogIngestionService classifier,
        JdbcLogIngestionRepository repository,
        PlatformTransactionManager transactionManager,
        @Value("${sentinelwatch.ingest.batch-size:5000}") int batchSize
    ) {
        this.classifier = classifier;
        this.repository = repository;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
        this.batchSize = Math.max(1, batchSize);
    }

    /**
     * Runs the full classify → dedup → persist pipeline for a batch of raw
     * log entries.
     *
     * @throws RuntimeException if a flush batch cannot be committed; the
     *                          session is marked {@code FAILED} and already
     *                          committed batches remain (re-ingest dedups them)
     */
    public IngestionSummary ingest(String source, String filename, List<IngestLogEntry> entries) {
        String scheme = normalize(source, DEFAULT_SCHEME);
        int received = entries.size();
        int persisted = 0;
        int deduped = 0;
        int failed = 0;

        UUID sessionId = repository.createSession(scheme, filename);
        List<PendingEvent> pending = new ArrayList<>(batchSize);
        Map<String, ProfileAccumulator> profiles = new LinkedHashMap<>();

        try {
            for (IngestLogEntry entry : entries) {
                PendingEvent next;
                try {
                    next = classify(entry, scheme, sessionId);
                } catch (RuntimeException ex) {
                    failed++;
                    log.warn("Skipping unclassifiable entry {} {} {}: {}",
                        entry.method(), entry.uri(), entry.clientIp(), ex.getMessage());
                    continue;
                }

                pending.add(next);
                if (pending.size() >= batchSize) {
                    FlushOutcome outcome = flush(pending, profiles);
                    persisted += outcome.persisted();
                    deduped += outcome.deduped();
                    pending.clear();
                    profiles.clear();
                }
            }

            if (!pending.isEmpty()) {
                FlushOutcome outcome = flush(pending, profiles);
                persisted += outcome.persisted();
                deduped += outcome.deduped();
            }

            repository.completeSession(sessionId, received, persisted, deduped, failed);
        } catch (RuntimeException ex) {
            try {
                repository.failSession(sessionId, received, persisted, deduped, failed);
            } catch (RuntimeException ignored) {
                log.warn("Could not mark ingestion session {} as FAILED", sessionId);
            }
            throw ex;
        }

        log.info("Ingestion session {} complete: {} received, {} persisted, {} deduped, {} failed",
            sessionId, received, persisted, deduped, failed);
        return new IngestionSummary(sessionId, scheme, filename, received,
            persisted, deduped, failed, Instant.now());
    }

    private PendingEvent classify(IngestLogEntry entry, String scheme, UUID sessionId) {
        LogIngestionService.ClassificationResult result =
            classifier.classifyPayload(entry.uri(), entry.queryString(), entry.requestBody());

        LogEvent event = new LogEvent();
        String content = concat(entry.queryString(), entry.requestBody());
        event.setId(IngestionIdGenerator.generate(
            scheme, entry.clientIp(), entry.timestamp(), entry.method(), entry.uri(), content));
        event.setTimestamp(parseTimestamp(entry.timestamp()));
        event.setClientIp(entry.clientIp());
        event.setHttpMethod(entry.method());
        event.setUri(entry.uri());
        event.setQueryString(entry.queryString());
        event.setRequestBody(entry.requestBody());
        event.setStatusCode(entry.statusCode() == 0 ? DEFAULT_STATUS_CODE : entry.statusCode());
        event.setWafAction(normalize(entry.action(), DEFAULT_ACTION));
        event.setResponseSize(entry.responseSize());
        event.setUserAgent(entry.userAgent());
        event.setAttackCategory(result.attackCategory());
        event.setSeverity(result.severity());
        event.setRiskScore(result.riskScore());
        event.setLogFormat(normalize(entry.logFormat(), scheme));
        event.setAttackType(result.attackType());
        event.setConfidenceScore(result.confidenceScore());
        event.setMitreTechnique(result.mitreTechnique());
        event.setIngestionSessionId(sessionId);
        event.setCreatedAt(Instant.now());

        return new PendingEvent(event, toMatchedRules(event.getId(), result));
    }

    /**
     * Commits one batch: events, then their matched-rule rows, then the
     * aggregated IP profiles — all inside a single transaction. Only events
     * actually inserted (not deduped) contribute to rule/profile writes, so
     * re-ingestion never double-counts.
     */
    private FlushOutcome flush(
        List<PendingEvent> pending,
        Map<String, ProfileAccumulator> profiles
    ) {
        List<LogEvent> events = pending.stream().map(PendingEvent::event).toList();

        return transactionTemplate.execute(status -> {
            int[] rowCounts = repository.insertLogEvents(events);

            int inserted = 0;
            List<MatchedRuleInsert> insertedRules = new ArrayList<>();
            for (int i = 0; i < rowCounts.length; i++) {
                if (rowCounts[i] == 1) {
                    inserted++;
                    insertedRules.addAll(pending.get(i).rules());
                    accumulateProfile(profiles, pending.get(i).event());
                }
            }

            repository.insertMatchedRules(insertedRules);
            repository.upsertIpProfiles(
                profiles.values().stream().map(ProfileAccumulator::toUpsert).toList());

            return new FlushOutcome(inserted, rowCounts.length - inserted);
        });
    }

    private static List<MatchedRuleInsert> toMatchedRules(
        String eventId,
        LogIngestionService.ClassificationResult result
    ) {
        List<LogIngestionService.RuleMatch> details = result.ruleDetails();
        if (details == null || details.isEmpty()) {
            return List.of();
        }
        List<MatchedRuleInsert> rules = new ArrayList<>(details.size());
        for (int i = 0; i < details.size(); i++) {
            LogIngestionService.RuleMatch r = details.get(i);
            rules.add(new MatchedRuleInsert(
                eventId, r.ruleId(), r.ruleMessage(), r.attackType(), r.category(),
                r.severity(), r.patternMatched(), r.confidenceScore(), r.mitreTechnique(),
                r.description(), r.mitigation(), r.heuristic(), i));
        }
        return rules;
    }

    private static void accumulateProfile(
        Map<String, ProfileAccumulator> profiles,
        LogEvent event
    ) {
        String ip = event.getClientIp();
        if (ip == null || ip.isBlank()) {
            return;
        }
        profiles.computeIfAbsent(ip, ProfileAccumulator::new).accumulate(event);
    }

    private static Instant parseTimestamp(String value) {
        if (value == null || value.isBlank()) {
            return Instant.now();
        }
        try {
            return Instant.parse(value);
        } catch (DateTimeParseException e) {
            try {
                return OffsetDateTime.parse(value).toInstant();
            } catch (DateTimeParseException ex) {
                return Instant.now();
            }
        }
    }

    private static String concat(String queryString, String requestBody) {
        return (queryString == null ? "" : queryString)
            + (requestBody == null ? "" : requestBody);
    }

    private static String normalize(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value;
    }

    private record PendingEvent(LogEvent event, List<MatchedRuleInsert> rules) {
    }

    private record FlushOutcome(int persisted, int deduped) {
    }

    /**
     * Per-IP counters aggregated from the events that were actually inserted
     * during one flush batch.
     */
    private static final class ProfileAccumulator {

        private final String ip;
        private int riskScore;
        private int totalRequests;
        private int blockedRequests;
        private int attackCount;
        private Instant firstSeen;
        private Instant lastSeen;

        private ProfileAccumulator(String ip) {
            this.ip = ip;
        }

        private void accumulate(LogEvent event) {
            riskScore = Math.max(riskScore, event.getRiskScore());
            totalRequests++;
            if ("BLOCKED".equalsIgnoreCase(event.getWafAction())) {
                blockedRequests++;
            }
            if (!BENIGN_CATEGORY.equals(event.getAttackCategory())) {
                attackCount++;
            }
            Instant ts = event.getTimestamp();
            if (firstSeen == null || ts.isBefore(firstSeen)) {
                firstSeen = ts;
            }
            if (lastSeen == null || ts.isAfter(lastSeen)) {
                lastSeen = ts;
            }
        }

        private IpProfileUpsert toUpsert() {
            return new IpProfileUpsert(
                ip, null, null, null, null, null,
                riskScore, totalRequests, blockedRequests, attackCount, firstSeen, lastSeen);
        }
    }
}
