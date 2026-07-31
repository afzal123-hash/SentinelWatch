package com.sentinelwatch.dto.ingest;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * One raw WAF log event received from the ingestion endpoint. The classifier
 * ({@code LogIngestionService}) derives category/severity/risk/rule details at
 * persist time; only the raw HTTP observation is required here.
 *
 * <p>Field constraints mirror the database column limits ({@code schema.sql})
 * so invalid input surfaces as a 400 with a precise field error instead of a
 * misleading conflict/500 from the database layer.
 */
public record IngestLogEntry(
    String timestamp,
    @NotBlank(message = "clientIp is required")
    @Size(max = 45, message = "clientIp must be at most 45 characters") String clientIp,
    @NotBlank(message = "method is required")
    @Size(max = 10, message = "method must be at most 10 characters") String method,
    @NotBlank(message = "uri is required") String uri,
    String queryString,
    String requestBody,
    @Min(value = 0, message = "statusCode must be 0 (unset) or between 100 and 599")
    @Max(value = 599, message = "statusCode must be between 100 and 599") int statusCode,
    @Size(max = 20, message = "action must be at most 20 characters") String action,
    int responseSize,
    String userAgent,
    @Size(max = 30, message = "logFormat must be at most 30 characters") String logFormat
) {
}
