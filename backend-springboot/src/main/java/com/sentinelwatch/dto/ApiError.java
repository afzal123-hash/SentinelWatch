package com.sentinelwatch.dto;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;

import java.time.Instant;
import java.util.Map;

/**
 * Uniform error envelope returned by the REST API. Every exception handler in
 * {@link com.sentinelwatch.exception.GlobalExceptionHandler} produces this
 * shape, so clients never see Spring's HTML error pages or ad-hoc bodies.
 *
 * @param timestamp   when the error occurred
 * @param status      HTTP status code
 * @param error       HTTP status reason phrase (e.g. "Bad Request")
 * @param message     human-readable error summary
 * @param path        request URI that produced the error
 * @param fieldErrors optional per-field validation messages
 */
public record ApiError(
    Instant timestamp,
    int status,
    String error,
    String message,
    String path,
    Map<String, String> fieldErrors
) {
    public static ApiError of(HttpServletRequest request, HttpStatus status, String message) {
        return of(request, status, message, null);
    }

    public static ApiError of(
        HttpServletRequest request,
        HttpStatus status,
        String message,
        Map<String, String> fieldErrors
    ) {
        return new ApiError(
            Instant.now(),
            status.value(),
            status.getReasonPhrase(),
            message,
            request.getRequestURI(),
            fieldErrors);
    }
}
