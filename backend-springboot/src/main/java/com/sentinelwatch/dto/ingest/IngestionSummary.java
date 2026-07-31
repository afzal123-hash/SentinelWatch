package com.sentinelwatch.dto.ingest;

import java.time.Instant;
import java.util.UUID;

/**
 * Result of an ingestion run, keyed to the tracking session row.
 *
 * @param sessionId  {@code log_ingestion_sessions.id}
 * @param source     ingestion source scheme
 * @param filename   source file name, if any
 * @param received   entries accepted into the pipeline
 * @param persisted  rows actually inserted (deduplicated)
 * @param deduped    rows skipped because the deterministic ID already existed
 * @param failed     entries that failed classification/persistence
 * @param completedAt session completion timestamp
 */
public record IngestionSummary(
    UUID sessionId,
    String source,
    String filename,
    int received,
    int persisted,
    int deduped,
    int failed,
    Instant completedAt
) {
}
