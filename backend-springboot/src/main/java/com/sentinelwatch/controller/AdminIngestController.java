package com.sentinelwatch.controller;

import com.sentinelwatch.dto.ingest.IngestRequest;
import com.sentinelwatch.dto.ingest.IngestionSummary;
import com.sentinelwatch.service.LogIngestionPersistenceService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Admin-only bulk WAF log ingestion. Protected by the
 * {@code /api/v1/admin/**} → ROLE_ADMIN rule in {@code SecurityConfig}.
 */
@RestController
@RequestMapping("/api/v1/admin")
public class AdminIngestController {

    private final LogIngestionPersistenceService persistenceService;

    public AdminIngestController(LogIngestionPersistenceService persistenceService) {
        this.persistenceService = persistenceService;
    }

    @PostMapping("/ingest")
    public ResponseEntity<IngestionSummary> ingest(@Valid @RequestBody IngestRequest request) {
        return ResponseEntity.ok(persistenceService.ingest(
            request.source(), request.filename(), request.entries()));
    }
}
