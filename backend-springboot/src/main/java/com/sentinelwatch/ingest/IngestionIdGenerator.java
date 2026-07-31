package com.sentinelwatch.ingest;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Deterministic, content-addressed event IDs for the {@code log_events.id}
 * column (VARCHAR(64)).
 *
 * <p>The ID is a SHA-256 hex digest (exactly 64 chars) over a length-prefixed,
 * ambiguity-free encoding of the event's own stable invariants: scheme, client
 * IP, timestamp, HTTP method, URI and payload content. Because the digest is a
 * pure function of the event's content, re-ingesting the same log line (same
 * file, replay, retry after a partial failure) reproduces the same ID — which
 * makes the ingestion pipeline naturally idempotent via
 * {@code INSERT ... ON CONFLICT (id) DO NOTHING} without any separate dedup
 * pass.
 *
 * <p>Deliberately <em>not</em> a function of line index, file name or wall
 * clock, so a reprocessed batch cannot fabricate duplicate rows.
 */
public final class IngestionIdGenerator {

    /** Hard ceiling of the {@code log_events.id} column. SHA-256 hex is 64. */
    public static final int MAX_LENGTH = 64;

    private IngestionIdGenerator() {
    }

    /**
     * Builds the deterministic event ID.
     *
     * @param scheme    log format / source scheme (e.g. {@code ModSecurity})
     * @param clientIp  client IP address
     * @param timestamp event timestamp (ISO-8601 preferred)
     * @param method    HTTP method
     * @param uri       request URI
     * @param content   payload content (query string + body concatenation)
     */
    public static String generate(
        String scheme,
        String clientIp,
        String timestamp,
        String method,
        String uri,
        String content
    ) {
        String canonical = canonical(scheme, clientIp, timestamp, method, uri, content);
        return sha256Hex(canonical);
    }

    /**
     * Length-prefixed, NUL-free encoding. Each field is written as
     * {@code <len>:<value>;}, which is unambiguous for any field contents
     * (no separator-collision risk when, e.g., the URI itself contains the
     * payload text).
     */
    private static String canonical(Object... fields) {
        StringBuilder sb = new StringBuilder();
        for (Object field : fields) {
            String value = field == null ? "" : String.valueOf(field);
            sb.append(value.length()).append(':').append(value).append(';');
        }
        return sb.toString();
    }

    private static String sha256Hex(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            String hex = HexFormat.of().formatHex(hash);
            return hex.length() <= MAX_LENGTH ? hex : hex.substring(0, MAX_LENGTH);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 digest unavailable", e);
        }
    }
}
