package com.sentinelwatch.dto.ingest;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.List;

/**
 * Bulk ingestion request: one or more raw WAF log entries attributed to an
 * optional source scheme and file name (both used for audit traceability).
 */
public record IngestRequest(
    @Size(max = 100, message = "source must be at most 100 characters") String source,
    String filename,
    @Valid
    @NotEmpty(message = "entries must not be empty")
    @Size(max = 100_000, message = "at most 100_000 entries per request")
    List<@NotNull(message = "entries must not contain null") IngestLogEntry> entries
) {
}
