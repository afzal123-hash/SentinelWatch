package com.sentinelwatch.dto.auth;

import java.util.List;

/**
 * Successful authentication response containing a fresh JWT token pair.
 *
 * @param accessToken  short-lived bearer token (minutes)
 * @param refreshToken long-lived rotation token (days)
 * @param tokenType    always {@code Bearer}
 * @param username     authenticated subject
 * @param roles        granted authorities (e.g. {@code ROLE_ADMIN})
 * @param expiresIn    access token lifetime in seconds
 */
public record AuthResponse(
    String accessToken,
    String refreshToken,
    String tokenType,
    String username,
    List<String> roles,
    long expiresIn
) {
    public static final String TOKEN_TYPE_BEARER = "Bearer";
}
