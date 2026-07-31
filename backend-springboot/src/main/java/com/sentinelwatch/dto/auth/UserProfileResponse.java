package com.sentinelwatch.dto.auth;

import java.util.List;

/**
 * Profile of the currently authenticated user (used by {@code GET /me}).
 */
public record UserProfileResponse(
    String username,
    String email,
    List<String> roles
) {
}
