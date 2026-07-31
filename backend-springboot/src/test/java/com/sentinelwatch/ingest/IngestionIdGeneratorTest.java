package com.sentinelwatch.ingest;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IngestionIdGeneratorTest {

    @Test
    @DisplayName("Produces the same ID for identical events (idempotent re-ingest)")
    void generatesDeterministicIds() {
        String first = IngestionIdGenerator.generate(
            "ModSecurity", "185.220.101.5", "2026-07-31T10:00:00Z",
            "POST", "/api/v1/auth/login", "{\"user\":\"' OR 1=1--\"}");
        String second = IngestionIdGenerator.generate(
            "ModSecurity", "185.220.101.5", "2026-07-31T10:00:00Z",
            "POST", "/api/v1/auth/login", "{\"user\":\"' OR 1=1--\"}");

        assertEquals(first, second);
    }

    @Test
    @DisplayName("Fits the VARCHAR(64) column")
    void staysWithinMaxLength() {
        String id = IngestionIdGenerator.generate(
            "ModSecurity", "185.220.101.5", "2026-07-31T10:00:00Z",
            "POST", "/api/v1/auth/login",
            "{\"user\":\"' UNION SELECT null,version(),user()--\",\"pass\":\"x\"}");

        assertEquals(IngestionIdGenerator.MAX_LENGTH, id.length());
        assertTrue(id.matches("[0-9a-f]{64}"), "expected lowercase hex digest");
    }

    @Test
    @DisplayName("Different payload content yields a different ID")
    void differsWhenContentChanges() {
        String sql = IngestionIdGenerator.generate(
            "ModSecurity", "185.220.101.5", "2026-07-31T10:00:00Z",
            "POST", "/api/v1/auth/login", "' OR 1=1--");
        String xss = IngestionIdGenerator.generate(
            "ModSecurity", "185.220.101.5", "2026-07-31T10:00:00Z",
            "POST", "/api/v1/auth/login", "<script>alert(1)</script>");

        assertNotEquals(sql, xss);
    }

    @Test
    @DisplayName("Field-boundary collisions are impossible (length-prefixed)")
    void differsWhenFieldsShift() {
        String uriHasContent = IngestionIdGenerator.generate(
            "ModSecurity", "1.2.3.4", "2026-07-31T10:00:00Z",
            "GET", "a|b", "");
        String contentHasUri = IngestionIdGenerator.generate(
            "ModSecurity", "1.2.3.4", "2026-07-31T10:00:00Z",
            "GET", "a", "b");

        assertNotEquals(uriHasContent, contentHasUri);
    }

    @Test
    @DisplayName("Handles null fields without failing")
    void toleratesNullFields() {
        String id = IngestionIdGenerator.generate(null, null, null, null, "/", null);

        assertEquals(IngestionIdGenerator.MAX_LENGTH, id.length());
        assertEquals(id, IngestionIdGenerator.generate(null, null, null, null, "/", null));
    }
}
